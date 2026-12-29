// SPDX-License-Identifier: GPL-2.0
/* port.authority eBPF agent: kernel-side programs.
 *
 * Detection (fentry/tp_btf, always loaded):
 *   - executable memory: mprotect/mmap with PROT_EXEC on anonymous or memfd memory, by watched
 *     processes; reports the user instruction pointer and return address so userspace can tell
 *     whether the request came from code that itself lives in anonymous memory (shellcode)
 *   - memory access: ptrace attach, process_vm_readv/writev and /proc/<pid>/mem all pass the
 *     PTRACE_MODE_ATTACH check: reported when the target is a protected process
 *   - credentials: commit_creds() turning a non-root task into root, system-wide (kernel
 *     exploits call commit_creds directly and produce no setuid syscall event)
 *   - sensitive files: opens by watched processes of configured path prefixes (+ ~/.ssh)
 *   - connections: connect() by watched processes
 *   - site boundaries: a process running as a site's user (PHP-FPM pool, Node/Python app) opening a file
 *     inside another site's folders. Checked for every process whose real uid userspace mapped to a site,
 *     watched or not, with one hash lookup per open for everyone else
 *
 * Each detection hook exists twice: an fentry version (fast, kernel 5.15+ trampolines) and a kprobe
 * version (works where fentry is unavailable or not permitted). The agent attaches the fentry one
 * and falls back per hook. The kprobe file hook cannot use bpf_d_path(), so it rebuilds the path
 * by walking dentries and mount points.
 *
 * Blocking (LSM programs, only loaded when blocking is enabled and the BPF LSM is active):
 *   - deny executable anonymous/memfd memory to processes userspace marked BLOCK_EXECMEM
 *   - deny attach-mode access (injection, memory reads/writes) to processes marked BLOCK_INJECT,
 *     except from configured debuggers run by root
 *   - deny a site's processes opening files in another site's folders (site_mode = 2)
 *
 * Shields (always loadable; no BPF LSM needed): narrow blocks for specific known vulnerabilities, each
 * with its own mode (off / count / block) and exemptions by user id and cgroup. See the end of this file.
 *
 * Watch flags are set by userspace per process (tgid) and inherited across fork; blocking
 * flags are dropped on exec, so a blocked service that execs a JIT runtime is not broken.
 */
#include "pa_types.h"
#include <bpf_helpers.h>
#include <bpf_tracing.h>
#include <bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define PROT_EXEC 0x4
#define FMODE_WRITE 0x2
#define PTRACE_MODE_ATTACH 0x02
#define EPERM 1
#define EACCES 13
#define AF_UNIX 1
#define AF_INET 2
#define UNIX_PATH_MAX 108
#define AF_INET6 10

#define F_WATCH 1u          /* report memory/file/connect activity */
#define F_PROTECT 2u        /* report attach-mode access into this process */
#define F_BLOCK_EXECMEM 4u  /* LSM: deny executable anonymous/memfd memory */
#define F_BLOCK_INJECT 8u   /* LSM: deny attach-mode access from non-debuggers */

enum event_type {
	EV_EXECMEM = 1,
	EV_MEMACCESS = 2,
	EV_CREDS = 3,
	EV_FILE = 4,
	EV_CONNECT = 5,
	EV_BLOCKED_EXECMEM = 6,
	EV_BLOCKED_INJECT = 7,
	EV_SHIELD = 8,       /* flags = shield id, prot = 1 blocked / 0 counted / 2 could not check, target = userns level */
	EV_SITE = 9,         /* target = own site id, flags = the other site's id, len = 1 opened for writing */
	EV_BLOCKED_SITE = 10,
};

#define PATH_LEN 256
#define PREFIX_LEN 64
#define MAX_PREFIXES 32

struct event {
	__u32 type;
	__u32 pid;          /* tgid of the acting process */
	__u32 uid;
	__u32 target;       /* target tgid (memaccess) */
	__u64 addr;         /* start of the memory range (execmem) */
	__u64 len;
	__u64 ip;           /* user instruction pointer at the syscall */
	__u64 ret;          /* return address (x86: [sp], arm64: lr) */
	__u32 prot;
	__u32 flags;        /* execmem: 1 = anonymous, 2 = memfd; file: 1 = write; memaccess: ptrace mode */
	__u32 old_uid;
	__u32 new_uid;
	__u32 new_euid;
	__u16 family;
	__u16 port;
	__u8 daddr[16];
	char comm[16];
	char target_comm[16];
	char path[PATH_LEN];
};

struct prefix {
	__u32 len;
	char s[PREFIX_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u32);
} watched SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_PREFIXES);
	__type(key, __u32);
	__type(value, struct prefix);
} prefixes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, char[16]);
	__type(value, __u8);
} debuggers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct event);
} scratch SEC(".maps");

#define MAX_DEPTH 16
struct pathbuf {
	__u64 names[MAX_DEPTH];
	char buf[PATH_LEN * 2]; /* headroom so the verifier can prove every masked write is in bounds */
	/* walk_path_bounded keeps its state here, not on the stack: values read back from a map are not
	 * tracked exactly, so the verifier sees each loop step's branches as the same state and prunes them
	 * (on the stack, every distinct depth was a new state and the 1M-instruction limit was hit) */
	__u64 d, mnt, vm;
	__u32 n, off;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pathbuf);
} pathscratch SEC(".maps");

/* ----------------------------------------------------------------- site boundaries (maps)
 * site_uids: real uid -> site id (1..). site_roots: longest-prefix match of a path's first SITE_KEY_LEN bytes
 * -> the id of the site that owns it (0 = shared, never reported). site_pairs: (own << 32 | other) the admin
 * allowed. site_mode[0]: 0 off, 1 report, 2 block (only set while pa_lsm_file_open is attached). */
#define SITE_KEY_LEN 128
#define LPM_F_NO_PREALLOC 1

struct site_key {
	__u32 prefixlen; /* bits */
	char data[SITE_KEY_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u32);
	__type(value, __u32);
} site_uids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 16384);
	__uint(map_flags, LPM_F_NO_PREALLOC);
	__type(key, struct site_key);
	__type(value, __u32);
} site_roots SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} site_pairs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} site_mode SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct site_key);
} sitescratch SEC(".maps");

static __always_inline __u32 flags_of(__u32 tgid)
{
	__u32 *f = bpf_map_lookup_elem(&watched, &tgid);
	return f ? *f : 0;
}

static __always_inline __u32 current_tgid(void)
{
	return bpf_get_current_pid_tgid() >> 32;
}

static __always_inline struct event *new_event(__u32 type)
{
	__u32 zero = 0;
	struct event *e = bpf_map_lookup_elem(&scratch, &zero);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->type = type;
	e->pid = current_tgid();
	e->uid = bpf_get_current_uid_gid() & 0xffffffff;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	return e;
}

static __always_inline void emit(struct event *e)
{
	bpf_ringbuf_output(&events, e, sizeof(*e), 0);
}

static __always_inline void user_regs(struct event *e)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct pt_regs *regs = (struct pt_regs *)bpf_task_pt_regs(task);
	if (!regs)
		return;
	e->ip = PA_USER_IP(regs);
#if defined(__TARGET_ARCH_x86)
	__u64 sp = PA_USER_SP(regs);
	bpf_probe_read_user(&e->ret, sizeof(e->ret), (void *)sp);
#else
	e->ret = BPF_CORE_READ(regs, user_regs.regs[30]);
#endif
}

/* 0 = file-backed, 1 = anonymous, 2 = memfd */
static __always_inline __u32 memory_kind(struct file *file)
{
	char name[6] = {};
	const unsigned char *n;
	if (!file)
		return 1;
	n = BPF_CORE_READ(file, f_path.dentry, d_name.name);
	bpf_probe_read_kernel(name, sizeof(name), n);
	if (name[0] == 'm' && name[1] == 'e' && name[2] == 'm' && name[3] == 'f' && name[4] == 'd' && name[5] == ':')
		return 2;
	return 0;
}

static __always_inline bool is_debugger(void)
{
	char comm[16] = {};
	bpf_get_current_comm(comm, sizeof(comm));
	return bpf_map_lookup_elem(&debuggers, comm) != 0;
}

/* ----------------------------------------------------------------- process tracking */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(pa_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 ptgid = BPF_CORE_READ(parent, tgid);
	__u32 ctgid = BPF_CORE_READ(child, tgid);
	__u32 f;
	if (ptgid == ctgid)
		return 0; /* new thread, same process */
	f = flags_of(ptgid);
	if (f)
		bpf_map_update_elem(&watched, &ctgid, &f, 0);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(pa_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
	__u32 tgid = BPF_CORE_READ(p, tgid);
	__u32 f = flags_of(tgid);
	if (f & (F_BLOCK_EXECMEM | F_BLOCK_INJECT)) {
		f &= ~(F_BLOCK_EXECMEM | F_BLOCK_INJECT); /* userspace re-decides for the new program */
		bpf_map_update_elem(&watched, &tgid, &f, 0);
	}
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(pa_exit, struct task_struct *p)
{
	__u32 pid = BPF_CORE_READ(p, pid);
	__u32 tgid = BPF_CORE_READ(p, tgid);
	if (pid == tgid)
		bpf_map_delete_elem(&watched, &tgid);
	return 0;
}

/* ----------------------------------------------------------------- executable memory */
static __always_inline int report_execmem(struct file *file, unsigned long start, unsigned long end,
					  unsigned long prot)
{
	__u32 kind;
	struct event *e;
	if (!(prot & PROT_EXEC) || !(flags_of(current_tgid()) & F_WATCH))
		return 0;
	kind = memory_kind(file);
	if (!kind)
		return 0;
	e = new_event(EV_EXECMEM);
	if (!e)
		return 0;
	e->addr = start;
	e->len = end - start;
	e->prot = prot;
	e->flags = kind;
	user_regs(e);
	if (kind == 2) {
		const unsigned char *n = BPF_CORE_READ(file, f_path.dentry, d_name.name);
		bpf_probe_read_kernel_str(e->path, sizeof(e->path), n);
	}
	emit(e);
	return 0;
}

SEC("fentry/security_file_mprotect")
int BPF_PROG(pa_mprotect, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot)
{
	return report_execmem(BPF_CORE_READ(vma, vm_file), BPF_CORE_READ(vma, vm_start), BPF_CORE_READ(vma, vm_end),
			      prot);
}

SEC("kprobe/security_file_mprotect")
int BPF_KPROBE(pa_kp_mprotect, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot)
{
	return report_execmem(BPF_CORE_READ(vma, vm_file), BPF_CORE_READ(vma, vm_start), BPF_CORE_READ(vma, vm_end),
			      prot);
}

SEC("fentry/security_mmap_file")
int BPF_PROG(pa_mmap, struct file *file, unsigned long prot, unsigned long flags)
{
	return report_execmem(file, 0, 0, prot);
}

SEC("kprobe/security_mmap_file")
int BPF_KPROBE(pa_kp_mmap, struct file *file, unsigned long prot, unsigned long flags)
{
	return report_execmem(file, 0, 0, prot);
}

/* ----------------------------------------------------------------- memory access / injection */
static __always_inline int memaccess(struct task_struct *child, unsigned int mode)
{
	__u32 target = BPF_CORE_READ(child, tgid);
	struct event *e;
	if (!(mode & PTRACE_MODE_ATTACH) || target == current_tgid())
		return 0;
	if (!(flags_of(target) & F_PROTECT))
		return 0;
	e = new_event(EV_MEMACCESS);
	if (!e)
		return 0;
	e->target = target;
	e->flags = mode;
	BPF_CORE_READ_STR_INTO(&e->target_comm, child, comm);
	emit(e);
	return 0;
}

SEC("fentry/security_ptrace_access_check")
int BPF_PROG(pa_ptrace_check, struct task_struct *child, unsigned int mode)
{
	return memaccess(child, mode);
}

SEC("kprobe/security_ptrace_access_check")
int BPF_KPROBE(pa_kp_ptrace_check, struct task_struct *child, unsigned int mode)
{
	return memaccess(child, mode);
}

/* ----------------------------------------------------------------- credentials */
static __always_inline int creds(struct cred *new)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u32 old_uid = BPF_CORE_READ(task, real_cred, uid.val);
	__u32 old_euid = BPF_CORE_READ(task, real_cred, euid.val);
	__u32 new_uid = BPF_CORE_READ(new, uid.val);
	__u32 new_euid = BPF_CORE_READ(new, euid.val);
	struct file *exe;
	struct event *e;
	/* already root (real or effective, e.g. a setuid program calling setuid(0)): nothing is gained */
	if (old_uid == 0 || old_euid == 0 || (new_uid != 0 && new_euid != 0))
		return 0;
	e = new_event(EV_CREDS);
	if (!e)
		return 0;
	e->old_uid = old_uid;
	e->new_uid = new_uid;
	e->new_euid = new_euid;
	/* flags 1: the task's program is a setuid-root file. execve() of such a program commits its new
	 * credentials after the new executable is installed (begin_new_exec), so this is the ordinary setuid
	 * path; judged here because user space often cannot see the file (a container without the host's
	 * filesystem, or /proc/<pid>/exe of a non-dumpable setuid process). */
	exe = BPF_CORE_READ(task, mm, exe_file);
	if (exe) {
		__u16 mode = BPF_CORE_READ(exe, f_inode, i_mode);
		__u32 owner = BPF_CORE_READ(exe, f_inode, i_uid.val);
		if ((mode & 04000) && owner == 0)
			e->flags = 1;
	}
	emit(e);
	return 0;
}

SEC("fentry/commit_creds")
int BPF_PROG(pa_commit_creds, struct cred *new)
{
	return creds(new);
}

SEC("kprobe/commit_creds")
int BPF_KPROBE(pa_kp_commit_creds, struct cred *new)
{
	return creds(new);
}

/* ----------------------------------------------------------------- sensitive files */
/* Compare 8 bytes at a time in unrolled, straight-line code: cheap for the verifier. */
static __always_inline bool has_prefix(const char *path, struct prefix *p)
{
	__u32 len = p->len;
	if (len == 0 || len > PREFIX_LEN)
		return false;
#pragma unroll
	for (int k = 0; k < PREFIX_LEN / 8; k++) {
		__u64 a, b, mask = ~0ULL;
		int rem = (int)len - k * 8;
		if (rem <= 0)
			return true;
		__builtin_memcpy(&a, path + k * 8, 8);
		__builtin_memcpy(&b, p->s + k * 8, 8);
		if (rem < 8)
			mask = (1ULL << (rem * 8)) - 1; /* little-endian: low bytes come first */
		if ((a & mask) != (b & mask))
			return false;
	}
	return true;
}

static __always_inline bool interesting(const char *path, bool write)
{
	/* ~/.ssh in any home directory */
	if (path[0] == '/' && path[1] == 'h' && path[2] == 'o' && path[3] == 'm' && path[4] == 'e' && path[5] == '/') {
		for (int i = 6; i < 120; i++) {
			if (path[i] == 0)
				break;
			if (path[i] == '/' && path[i + 1] == '.' && path[i + 2] == 's' && path[i + 3] == 's' &&
			    path[i + 4] == 'h' && path[i + 5] == '/')
				return true;
		}
	}
	/* writes to /proc/<pid>/mem */
	if (write && path[0] == '/' && path[1] == 'p' && path[2] == 'r' && path[3] == 'o' && path[4] == 'c' &&
	    path[5] == '/')
		return true;
	for (__u32 i = 0; i < MAX_PREFIXES; i++) {
		__u32 key = i;
		struct prefix *p = bpf_map_lookup_elem(&prefixes, &key);
		if (!p || p->len == 0)
			break;
		if (has_prefix(path, p))
			return true;
	}
	return false;
}

/* ----------------------------------------------------------------- site boundaries */
static __always_inline __u32 site_mode_now(void)
{
	__u32 zero = 0;
	__u32 *m = bpf_map_lookup_elem(&site_mode, &zero);
	return m ? *m : 0;
}

/* The site of the current task (by real uid), 0 when it belongs to none. */
static __always_inline __u32 current_site(void)
{
	__u32 uid = bpf_get_current_uid_gid() & 0xffffffff;
	__u32 *id = bpf_map_lookup_elem(&site_uids, &uid);
	return id ? *id : 0;
}

/* Does e->path lie in another site's folders (and not in a pair the admin allowed)? Fills the site fields. */
static __always_inline bool site_cross(struct event *e, __u32 own, bool write)
{
	__u32 zero = 0, other;
	__u64 pair;
	struct site_key *k = bpf_map_lookup_elem(&sitescratch, &zero);
	__u32 *hit;
	if (!k)
		return false;
	k->prefixlen = SITE_KEY_LEN * 8;
	__builtin_memcpy(k->data, e->path, SITE_KEY_LEN);
	hit = bpf_map_lookup_elem(&site_roots, k);
	if (!hit)
		return false;
	other = *hit;
	if (other == 0 || other == own)
		return false;
	pair = ((__u64)own << 32) | other;
	if (bpf_map_lookup_elem(&site_pairs, &pair))
		return false;
	e->target = own;
	e->flags = other;
	e->len = write ? 1 : 0;
	return true;
}

/* Detection side (fentry/kprobe): report a crossing; then reset the event for the sensitive-file check. */
static __always_inline void site_report(struct event *e, __u32 own, struct file *file)
{
	bool write = BPF_CORE_READ(file, f_mode) & FMODE_WRITE;
	if (!own || !site_cross(e, own, write))
		return;
	e->type = EV_SITE;
	emit(e);
	e->type = EV_FILE;
	e->target = 0;
	e->flags = 0;
	e->len = 0;
}

static __always_inline int file_event(struct event *e, struct file *file)
{
	bool write = BPF_CORE_READ(file, f_mode) & FMODE_WRITE;
	if (!interesting(e->path, write))
		return 0;
	e->flags = write ? 1 : 0;
	emit(e);
	return 0;
}

SEC("fentry/security_file_open")
int BPF_PROG(pa_file_open, struct file *file)
{
	struct event *e;
	bool watch = flags_of(current_tgid()) & F_WATCH;
	__u32 own = site_mode_now() == 1 ? current_site() : 0; /* mode 2: the LSM program reports and blocks */
	if (!watch && !own)
		return 0;
	e = new_event(EV_FILE);
	if (!e)
		return 0;
	if (bpf_d_path(&file->f_path, e->path, sizeof(e->path)) < 0)
		return 0;
	site_report(e, own, file);
	if (!watch)
		return 0;
	return file_event(e, file);
}

/* Field offsets are resolved (CO-RE) in the main program and handed to the bpf_loop callback as plain
 * numbers: relocations inside loop callbacks are not reliably applied by every loader version. */
struct walker {
	struct pathbuf *pb;
	void *d;
	void *mnt;
	void *vm;
	__u32 n;
	__u32 o_mnt_root, o_mnt_parent, o_mnt_mountpoint, o_mount_mnt, o_d_parent, o_d_name_ptr;
};

static __always_inline void *rd_ptr(void *base, __u32 off)
{
	void *v = 0;
	bpf_probe_read_kernel(&v, sizeof(v), base + off);
	return v;
}

/* bpf_loop callback: one step up the dentry tree, crossing into the parent mount at a mount root. */
static long walk_step(__u32 i, void *ctx)
{
	struct walker *w = ctx;
	void *parent, *mnt_root = rd_ptr(w->vm, w->o_mnt_root);
	if (!w->d || !w->mnt)
		return 1;
	if (w->d == mnt_root) {
		void *mnt_parent = rd_ptr(w->mnt, w->o_mnt_parent);
		if (!mnt_parent || mnt_parent == w->mnt)
			return 1; /* the real root */
		w->d = rd_ptr(w->mnt, w->o_mnt_mountpoint);
		w->mnt = mnt_parent;
		w->vm = mnt_parent + w->o_mount_mnt;
		return 0;
	}
	parent = rd_ptr(w->d, w->o_d_parent);
	if (!parent || parent == w->d || w->n >= MAX_DEPTH)
		return 1;
	w->pb->names[w->n & (MAX_DEPTH - 1)] = (__u64)rd_ptr(w->d, w->o_d_name_ptr);
	w->n++;
	w->d = parent;
	return 0;
}

struct writer {
	struct pathbuf *pb;
	__u32 n;
	__u32 off;
};

/* bpf_loop callback: append one path component (root first). Verified once, not per iteration. */
static long write_component(__u32 j, void *ctx)
{
	struct writer *w = ctx;
	struct pathbuf *pb = w->pb;
	__u32 idx;
	long r;
	if (j >= w->n || w->off >= PATH_LEN - 1)
		return 1;
	idx = w->off & (PATH_LEN - 1);
	pb->buf[idx] = '/';
	idx = (w->off + 1) & (PATH_LEN - 1);
	r = bpf_probe_read_kernel_str(pb->buf + idx, 64, (const void *)pb->names[(w->n - 1 - j) & (MAX_DEPTH - 1)]);
	if (r <= 0)
		return 1;
	w->off += r;
	return 0;
}

/* Rebuild the absolute path of an open file by walking dentries, crossing mount points. */
static __always_inline int walk_path(struct file *file, char *out)
{
	__u32 zero = 0;
	struct pathbuf *pb = bpf_map_lookup_elem(&pathscratch, &zero);
	struct vfsmount *vm;
	__u32 n = 0, off = 0;
	if (!pb)
		return -1;
	vm = BPF_CORE_READ(file, f_path.mnt);
	struct walker wk = {
		.pb = pb,
		.d = BPF_CORE_READ(file, f_path.dentry),
		.vm = vm,
		.mnt = (void *)vm - bpf_core_field_offset(struct mount, mnt),
		.o_mnt_root = bpf_core_field_offset(struct vfsmount, mnt_root),
		.o_mnt_parent = bpf_core_field_offset(struct mount, mnt_parent),
		.o_mnt_mountpoint = bpf_core_field_offset(struct mount, mnt_mountpoint),
		.o_mount_mnt = bpf_core_field_offset(struct mount, mnt),
		.o_d_parent = bpf_core_field_offset(struct dentry, d_parent),
		.o_d_name_ptr = bpf_core_field_offset(struct dentry, d_name) + bpf_core_field_offset(struct qstr, name),
	};
	bpf_loop(MAX_DEPTH * 2, walk_step, &wk, 0);
	n = wk.n;
	struct writer w = {.pb = pb, .n = n, .off = 0};
	bpf_loop(MAX_DEPTH, write_component, &w, 0);
	off = w.off;
	if (off == 0) {
		pb->buf[0] = '/';
		off = 1;
	}
	off &= PATH_LEN - 1;
	pb->buf[off] = 0;
	bpf_probe_read_kernel(out, PATH_LEN, pb->buf);
	out[PATH_LEN - 1] = 0;
	return 0;
}

/* The same walk without bpf_loop (Linux 5.17): plain bounded loops, which every kernel with the BPF LSM
 * (5.7) verifies. Used by pa_lsm_file_open_bounded where pa_lsm_file_open is refused ("invalid func
 * unknown#181" on 5.15). */
static __always_inline int walk_path_bounded(struct file *file, char *out)
{
	__u32 zero = 0;
	struct pathbuf *pb = bpf_map_lookup_elem(&pathscratch, &zero);
	__u32 o_mnt_root = bpf_core_field_offset(struct vfsmount, mnt_root);
	__u32 o_mnt_parent = bpf_core_field_offset(struct mount, mnt_parent);
	__u32 o_mnt_mountpoint = bpf_core_field_offset(struct mount, mnt_mountpoint);
	__u32 o_mount_mnt = bpf_core_field_offset(struct mount, mnt);
	__u32 o_d_parent = bpf_core_field_offset(struct dentry, d_parent);
	__u32 o_d_name_ptr = bpf_core_field_offset(struct dentry, d_name) + bpf_core_field_offset(struct qstr, name);
	__u32 off;
	if (!pb)
		return -1;
	pb->vm = (__u64)BPF_CORE_READ(file, f_path.mnt);
	pb->mnt = pb->vm - o_mount_mnt;
	pb->d = (__u64)BPF_CORE_READ(file, f_path.dentry);
	pb->n = 0;
	pb->off = 0;
	for (int i = 0; i < MAX_DEPTH * 2; i++) {
		void *d = (void *)pb->d, *mnt = (void *)pb->mnt, *parent;
		__u32 n = pb->n;
		if (!d || !mnt)
			break;
		if (d == rd_ptr((void *)pb->vm, o_mnt_root)) {
			void *mnt_parent = rd_ptr(mnt, o_mnt_parent);
			if (!mnt_parent || mnt_parent == mnt)
				break; /* the real root */
			pb->d = (__u64)rd_ptr(mnt, o_mnt_mountpoint);
			pb->mnt = (__u64)mnt_parent;
			pb->vm = (__u64)mnt_parent + o_mount_mnt;
			continue;
		}
		parent = rd_ptr(d, o_d_parent);
		if (!parent || parent == d || n >= MAX_DEPTH)
			break;
		pb->names[n & (MAX_DEPTH - 1)] = (__u64)rd_ptr(d, o_d_name_ptr);
		pb->n = n + 1;
		pb->d = (__u64)parent;
	}
	for (int j = 0; j < MAX_DEPTH; j++) {
		__u32 n = pb->n, idx;
		long r;
		off = pb->off;
		if (j >= n || off >= PATH_LEN - 1)
			break;
		/* hide off's range from the compiler so it keeps the masks below: the check above already implies
		 * them, and without the barrier clang drops them and bounds only a copy of off, which the 5.15
		 * verifier does not carry back (live, 26 Dec 2026: "R1 unbounded memory access" at the read below) */
		barrier_var(off);
		idx = off & (PATH_LEN - 1);
		pb->buf[idx] = '/';
		idx = (off + 1) & (PATH_LEN - 1);
		barrier_var(idx);
		r = bpf_probe_read_kernel_str(pb->buf + idx, 64, (const void *)pb->names[(n - 1 - j) & (MAX_DEPTH - 1)]);
		if (r <= 0)
			break;
		pb->off = off + r;
	}
	off = pb->off;
	if (off == 0) {
		pb->buf[0] = '/';
		off = 1;
	}
	off &= PATH_LEN - 1;
	pb->buf[off] = 0;
	bpf_probe_read_kernel(out, PATH_LEN, pb->buf);
	out[PATH_LEN - 1] = 0;
	return 0;
}

SEC("kprobe/security_file_open")
int BPF_KPROBE(pa_kp_file_open, struct file *file)
{
	struct event *e;
	bool watch = flags_of(current_tgid()) & F_WATCH;
	__u32 own = site_mode_now() == 1 ? current_site() : 0;
	if (!watch && !own)
		return 0;
	e = new_event(EV_FILE);
	if (!e)
		return 0;
	if (walk_path(file, e->path) < 0)
		return 0;
	site_report(e, own, file);
	if (!watch)
		return 0;
	return file_event(e, file);
}

/* ----------------------------------------------------------------- connections */
static __always_inline int connect_event(struct sockaddr *address)
{
	struct event *e;
	unsigned short family;
	if (!(flags_of(current_tgid()) & F_WATCH))
		return 0;
	family = BPF_CORE_READ(address, sa_family);
	if (family == AF_UNIX) {
		/* Unix sockets by path (abstract names start with a NUL and are skipped). Only paths under
		 * sensitive_paths are reported: the container runtimes' API sockets (docker, containerd, podman,
		 * kubelet) give whoever reaches them root on the host. */
		e = new_event(EV_CONNECT);
		if (!e)
			return 0;
		if (bpf_probe_read_kernel_str(e->path, UNIX_PATH_MAX, ((char *)address) + 2) <= 1 || e->path[0] != '/' ||
		    !interesting(e->path, false))
			return 0;
		e->family = family;
		emit(e);
		return 0;
	}
	if (family != AF_INET && family != AF_INET6)
		return 0;
	e = new_event(EV_CONNECT);
	if (!e)
		return 0;
	e->family = family;
	if (family == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)address;
		e->port = __builtin_bswap16(BPF_CORE_READ(in, sin_port));
		bpf_probe_read_kernel(e->daddr, 4, &in->sin_addr);
	} else {
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)address;
		e->port = __builtin_bswap16(BPF_CORE_READ(in6, sin6_port));
		bpf_probe_read_kernel(e->daddr, 16, &in6->sin6_addr);
	}
	emit(e);
	return 0;
}

SEC("fentry/security_socket_connect")
int BPF_PROG(pa_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	return connect_event(address);
}

SEC("kprobe/security_socket_connect")
int BPF_KPROBE(pa_kp_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	return connect_event(address);
}

/* ----------------------------------------------------------------- blocking (BPF LSM) */
static __always_inline int deny_execmem(struct file *file, unsigned long start, unsigned long end,
					unsigned long prot)
{
	__u32 kind;
	struct event *e;
	if (!(prot & PROT_EXEC) || !(flags_of(current_tgid()) & F_BLOCK_EXECMEM))
		return 0;
	kind = memory_kind(file);
	if (!kind)
		return 0;
	e = new_event(EV_BLOCKED_EXECMEM);
	if (e) {
		e->addr = start;
		e->len = end - start;
		e->prot = prot;
		e->flags = kind;
		user_regs(e);
		emit(e);
	}
	return -EPERM;
}

SEC("lsm/file_mprotect")
int BPF_PROG(pa_lsm_mprotect, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot, int ret)
{
	if (ret)
		return ret;
	return deny_execmem(BPF_CORE_READ(vma, vm_file), BPF_CORE_READ(vma, vm_start), BPF_CORE_READ(vma, vm_end),
			    prot);
}

/* Refuse a site's process opening another site's files. The dentry walk gives the path from the real root, so
 * a chrooted or jailed process (CageFS) is judged by where the file really is. */
static __always_inline int site_file_open(struct file *file, int ret, bool bounded)
{
	struct event *e;
	__u32 own;
	bool write;
	if (ret)
		return ret;
	if (site_mode_now() != 2)
		return 0;
	own = current_site();
	if (!own)
		return 0;
	e = new_event(EV_BLOCKED_SITE);
	if (!e)
		return 0;
	if ((bounded ? walk_path_bounded(file, e->path) : walk_path(file, e->path)) < 0)
		return 0;
	write = BPF_CORE_READ(file, f_mode) & FMODE_WRITE;
	if (!site_cross(e, own, write))
		return 0;
	e->prot = 1;
	emit(e);
	return -EACCES;
}

SEC("lsm/file_open")
int BPF_PROG(pa_lsm_file_open, struct file *file, int ret)
{
	return site_file_open(file, ret, false);
}

/* For kernels without bpf_loop (before 5.17). */
SEC("lsm/file_open")
int BPF_PROG(pa_lsm_file_open_bounded, struct file *file, int ret)
{
	return site_file_open(file, ret, true);
}

SEC("lsm/mmap_file")
int BPF_PROG(pa_lsm_mmap, struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags, int ret)
{
	if (ret)
		return ret;
	return deny_execmem(file, 0, 0, prot);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(pa_lsm_ptrace, struct task_struct *child, unsigned int mode, int ret)
{
	__u32 target;
	struct event *e;
	if (ret)
		return ret;
	if (!(mode & PTRACE_MODE_ATTACH))
		return 0;
	target = BPF_CORE_READ(child, tgid);
	if (target == current_tgid() || !(flags_of(target) & F_BLOCK_INJECT))
		return 0;
	if ((bpf_get_current_uid_gid() & 0xffffffff) == 0 && is_debugger())
		return 0;
	e = new_event(EV_BLOCKED_INJECT);
	if (e) {
		e->target = target;
		e->flags = mode;
		BPF_CORE_READ_STR_INTO(&e->target_comm, child, comm);
		emit(e);
	}
	return -EPERM;
}

/* ================================================================= shields
 * Each shield closes one *class* of attack: the operation that a whole family of bugs (the known ones and
 * the ones not found yet) needs, chosen so that ordinary software does not need it. CVEs are listed as
 * examples of the class, not as the reason the shield exists.
 *
 *  SH_SOCKPROG   socket programs   replacing or detaching a classic-BPF SO_REUSEPORT program while packets
 *                                  may still run it (CVE-2026-52910). Refused: SO_ATTACH_REUSEPORT_CBPF/EBPF
 *                                  and SO_DETACH_REUSEPORT_BPF on a socket whose group has a classic program.
 *                                  A first attach, and eBPF programs, are untouched.
 *  SH_ULP        kernel socket     TCP upper-layer protocols (kernel TLS, ESP-in-TCP) and SOL_TLS options run
 *                protocols         large, rarely used kernel code on data the caller controls; page-cache
 *                                  writes and use-after-frees keep being found there (CVE-2026-145930 Dirty
 *                                  Wrap, CVE-2026-46300, CVE-2025-39682, CVE-2023-0461). Refused: TCP_ULP of
 *                                  any name and every SOL_TLS option, for processes that are not real root
 *                                  in the initial user namespace. Web servers configured for kernel TLS are
 *                                  exempted by cgroup by the daemon.
 *  SH_SETUID_ENV setuid            glibc and the dynamic loader read environment variables in setuid
 *                environment       programs, and each such variable has had its own bug (OUTPUT_CHARSET
 *                                  CVE-2026-136270, GLIBC_TUNABLES CVE-2023-4911, GCONV_PATH CVE-2021-4034,
 *                                  LD_AUDIT CVE-2010-3856). A secure-exec program started with any variable
 *                                  named in shield_env (FNV-1a of the name) is killed before it runs. The
 *                                  environment is read from the new process image, after the kernel copied
 *                                  it, so it cannot be changed between the check and the use.
 *  SH_ADDRFORM   socket            converting a live socket to another address family (IPV6_ADDRFORM,
 *                conversion        CVE-2026-143466) leaves state of one family in a socket of the other.
 *                                  Refused for everyone: the option has been obsolete since 1999 and the
 *                                  fixed kernels removed it.
 *  SH_ROLE       socket roles      a TCP socket that changes role (listener <-> connection) keeps stale state
 *                                  (CVE-2026-143204). The fixed kernels refuse both changes. Here: connect()
 *                                  on a socket that has listened is refused; listen() on a socket that has
 *                                  connected cannot be refused from these hooks, so the caller is killed and
 *                                  the listener receives no packets. See the programs at the end of this file.
 *
 * Modes (map shield_modes[id]): 0 off, 1 count (report only), 2 block. Processes whose real uid is in
 * shield_uids or whose cgroup (v2) id is in shield_cgroups are exempt.
 */
#define SH_SOCKPROG 1
#define SH_ULP 2
/* 3 was the kernel-TLS receive shield, now part of SH_ULP */
#define SH_SETUID_ENV 4
#define SH_ADDRFORM 5
#define SH_ROLE 6
#define SH_MAX 8

struct user_namespace___sh { int level; } __attribute__((preserve_access_index));
struct cred___sh { struct user_namespace___sh *user_ns; } __attribute__((preserve_access_index));
struct mm_struct___sh { unsigned long env_start; unsigned long env_end; } __attribute__((preserve_access_index));
struct task_struct___sh {
	int tgid;
	const struct cred___sh *cred;
	struct mm_struct___sh *mm;
	char comm[16];
} __attribute__((preserve_access_index));
struct linux_binprm___sh { unsigned int secureexec:1; } __attribute__((preserve_access_index));
enum bpf_prog_type___sh { BPF_PROG_TYPE_UNSPEC___sh = 0 };
struct bpf_prog___sh { enum bpf_prog_type___sh type; } __attribute__((preserve_access_index));
struct sock_reuseport___sh { struct bpf_prog___sh *prog; } __attribute__((preserve_access_index));
struct sock___sh { struct sock_reuseport___sh *sk_reuseport_cb; } __attribute__((preserve_access_index));

/* UAPI context of cgroup/setsockopt programs (fixed layout, not relocated) */
struct bpf_sock;
struct bpf_sockopt {
	union { struct bpf_sock *sk; __u64 :64; } __attribute__((aligned(8)));
	union { void *optval; __u64 :64; } __attribute__((aligned(8)));
	union { void *optval_end; __u64 :64; } __attribute__((aligned(8)));
	__s32 level;
	__s32 optname;
	__s32 optlen;
	__s32 retval;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, SH_MAX);
	__type(key, __u32);
	__type(value, __u32);
} shield_modes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u8);
} shield_uids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, __u8);
} shield_cgroups SEC(".maps");

/* FNV-1a (32-bit) of environment variable names that kill a setuid program (SH_SETUID_ENV) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u8);
} shield_env SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} shield_spill SEC(".maps");

/* 0 when the shield is off or the caller is exempt, else 1 (count) or 2 (block) */
static __always_inline __u32 shield_mode(__u32 id)
{
	__u32 uid = bpf_get_current_uid_gid() & 0xffffffff;
	__u64 cg = bpf_get_current_cgroup_id();
	__u32 *m = bpf_map_lookup_elem(&shield_modes, &id);
	if (!m || !*m)
		return 0;
	if (bpf_map_lookup_elem(&shield_uids, &uid) || bpf_map_lookup_elem(&shield_cgroups, &cg))
		return 0;
	return *m;
}

/* Uses only helpers every program type here may call (no bpf_get_current_comm in cgroup programs
 * on older kernels). */
static __always_inline void shield_event(__u32 id, __u32 outcome, __u32 level)
{
	__u32 zero = 0;
	struct task_struct___sh *t = (void *)bpf_get_current_task();
	struct event *e = bpf_map_lookup_elem(&scratch, &zero);
	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
	e->type = EV_SHIELD;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = bpf_get_current_uid_gid() & 0xffffffff;
	e->flags = id;
	e->prot = outcome;
	e->target = level;
	BPF_CORE_READ_STR_INTO(&e->comm, t, comm);
	emit(e);
}

SEC("cgroup/setsockopt")
int pa_shield_sockopt(struct bpf_sockopt *ctx)
{
	__u32 id = 0, mode = 0, level = 0;

	if ((ctx->level == 6 /* SOL_TCP */ && ctx->optname == 31 /* TCP_ULP */) || ctx->level == 282 /* SOL_TLS */) {
		struct task_struct___sh *t = (void *)bpf_get_current_task();
		level = BPF_CORE_READ(t, cred, user_ns, level);
		if (level > 0 || (bpf_get_current_uid_gid() & 0xffffffff) != 0)
			id = SH_ULP;
	} else if (ctx->level == 41 /* SOL_IPV6 */ && ctx->optname == 1 /* IPV6_ADDRFORM */) {
		id = SH_ADDRFORM;
	} else if (ctx->level == 1 /* SOL_SOCKET */ &&
		   (ctx->optname == 51 /* SO_ATTACH_REUSEPORT_CBPF */ || ctx->optname == 52 /* SO_ATTACH_REUSEPORT_EBPF */ ||
		    ctx->optname == 68 /* SO_DETACH_REUSEPORT_BPF */)) {
		__u64 *slot = bpf_map_lookup_elem(&shield_spill, &level);
		if (slot) {
			struct sock___sh *sk;
			struct bpf_prog___sh *prog;
			__u64 raw = 0;
			*slot = (__u64)ctx->sk; /* through a map, so the verifier treats the address as a plain number */
			bpf_probe_read_kernel(&raw, sizeof(raw), slot);
			sk = (void *)raw;
			prog = BPF_CORE_READ(sk, sk_reuseport_cb, prog);
			if (prog && BPF_CORE_READ(prog, type) == 0 /* a classic program is attached now */)
				id = SH_SOCKPROG;
		}
	}
	if (id)
		mode = shield_mode(id);
	if (mode)
		shield_event(id, mode == 2, level);
	if (ctx->optlen > 4096)
		ctx->optlen = 0; /* large option we did not inspect: the kernel uses the caller's buffer as is */
	return mode == 2 ? 0 /* EPERM */ : 1;
}

#define ENV_NAME_MAX 40

struct env_scan {
	__u64 pos;
	__u64 end;
	__u32 at_start;
	__u32 found;
	__u32 err;
};

static long scan_env(__u64 i, struct env_scan *s)
{
	char buf[128];
	long n;

	if (s->pos >= s->end)
		return 1;
	n = bpf_probe_read_user_str(buf, sizeof(buf), (void *)s->pos);
	if (n <= 0) {
		s->err = 1;
		return 1;
	}
	if (s->at_start) {
		__u32 h = 2166136261u;
		for (int k = 0; k < ENV_NAME_MAX && k < n; k++) {
			char c = buf[k & (sizeof(buf) - 1)];
			if (c == '=') {
				if (k > 0 && bpf_map_lookup_elem(&shield_env, &h)) {
					s->found = 1;
					return 1;
				}
				break;
			}
			if (c == 0)
				break;
			h = (h ^ (__u8)c) * 16777619u;
		}
	}
	if (n == sizeof(buf)) { /* longer than the buffer: continue inside the same string */
		s->pos += sizeof(buf) - 1;
		s->at_start = 0;
	} else {
		s->pos += n;
		s->at_start = 1;
	}
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(pa_shield_exec, struct task_struct___sh *p, int old_pid, struct linux_binprm___sh *bprm)
{
	struct env_scan s = {};
	__u32 mode;

	if (!BPF_CORE_READ_BITFIELD_PROBED(bprm, secureexec))
		return 0; /* not setuid/setgid/file-capability: glibc is not in secure mode */
	mode = shield_mode(SH_SETUID_ENV);
	if (!mode)
		return 0;
	s.pos = BPF_CORE_READ(p, mm, env_start);
	s.end = BPF_CORE_READ(p, mm, env_end);
	s.at_start = 1;
	bpf_loop(1 << 16, scan_env, &s, 0);
	if (s.found) {
		shield_event(SH_SETUID_ENV, mode == 2, 0);
		if (mode == 2)
			bpf_send_signal(9 /* SIGKILL: delivered before the program runs */);
	} else if (s.err || s.pos < s.end) {
		shield_event(SH_SETUID_ENV, 2, 0); /* environment could not be read completely: reported, not blocked */
	}
	return 0;
}


/* ----------------------------------------------------------------- SH_ROLE (CVE-2026-143204)
 * Mirrors the upstream fix (8cc3aef0cb19 "tcp: Do not allow buggy transitions between ehash and lhash2"),
 * which remembers the state a socket was last unhashed in and refuses listen() after a connection attempt
 * and connect() after listening. The role is kept in socket-local storage, so it disappears with the socket
 * and cannot be evicted or go stale.
 *
 *   pa_shield_role_state    tp_btf/inet_sock_set_state: records LISTENED / CONNECTED. listen() on a
 *                           CONNECTED socket: reported; in block mode the socket is marked DEAF and the
 *                           caller gets SIGKILL (the listen itself cannot be refused from a tracepoint).
 *   pa_shield_role_connect4/6  cgroup/connect: connect() on a LISTENED socket is refused (EPERM).
 *   pa_shield_role_listen   lsm/socket_listen (only where the BPF LSM is active): refuses that listen()
 *                           with EPERM instead, so the kill path is never reached.
 *   pa_shield_role_ingress  cgroup_skb/ingress: packets for a DEAF listener are dropped, so a second process
 *                           that still holds the socket gets no connections on it.
 *
 * Not covered: sockets that changed role before the agent started.
 */
#define ROLE_LISTENED 1
#define ROLE_CONNECTED 2
#define ROLE_DEAF 4
#define BPF_F_NO_PREALLOC 1
#define BPF_SK_STORAGE_GET_F_CREATE 1

/* UAPI contexts (fixed layout, not relocated) */
struct bpf_sock {
	__u32 bound_dev_if, family, type, protocol, mark, priority, src_ip4, src_ip6[4], src_port;
	__u16 dst_port;
	__u16 :16;
	__u32 dst_ip4, dst_ip6[4], state;
};
struct bpf_sock_addr {
	__u32 user_family, user_ip4, user_ip6[4], user_port, family, type, protocol, msg_src_ip4, msg_src_ip6[4];
	union { struct bpf_sock *sk; __u64 :64; } __attribute__((aligned(8)));
};
struct __sk_buff {
	__u32 pad[42];
	union { struct bpf_sock *sk; __u64 :64; } __attribute__((aligned(8)));
};
struct sock___role { __u16 sk_protocol; } __attribute__((preserve_access_index));

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u32);
} shield_role SEC(".maps");

static __always_inline __u32 role_enabled(void)
{
	__u32 id = SH_ROLE;
	__u32 *m = bpf_map_lookup_elem(&shield_modes, &id);
	return m ? *m : 0;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(pa_shield_role_state, struct sock___role *sk, int oldstate, int newstate)
{
	__u32 *role, mode;

	if (newstate != 10 /* TCP_LISTEN */ && newstate != 2 /* TCP_SYN_SENT */)
		return 0;
	if (!sk || !role_enabled() || BPF_CORE_READ(sk, sk_protocol) != 6 /* IPPROTO_TCP */)
		return 0;
	role = bpf_sk_storage_get(&shield_role, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!role)
		return 0;
	if (newstate == 2) {
		*role |= ROLE_CONNECTED;
		return 0;
	}
	if (*role & ROLE_CONNECTED) {
		mode = shield_mode(SH_ROLE);
		if (mode)
			shield_event(SH_ROLE, mode == 2, 1 /* listen after connect */);
		if (mode == 2) {
			*role |= ROLE_DEAF;
			bpf_send_signal(9 /* SIGKILL */);
		}
	}
	*role |= ROLE_LISTENED;
	return 0;
}

/* Where the BPF LSM is active, listen() on a CONNECTED socket is refused here, before anything happens:
 * the caller gets EPERM, as it gets EINVAL on a fixed kernel, and nobody is killed. Count mode is left to
 * the tracepoint above. (Same pattern as the kernel's own local_storage selftest.) */
struct socket___role { struct sock___role *sk; } __attribute__((preserve_access_index));

SEC("lsm/socket_listen")
int BPF_PROG(pa_shield_role_listen, struct socket___role *sock, int backlog, int ret)
{
	struct sock___role *sk;
	__u32 *role;

	if (ret)
		return ret;
	if (!role_enabled())
		return 0;
	sk = sock->sk;
	if (!sk)
		return 0;
	role = bpf_sk_storage_get(&shield_role, sk, 0, 0);
	if (!role || !(*role & ROLE_CONNECTED))
		return 0;
	if (shield_mode(SH_ROLE) != 2)
		return 0;
	shield_event(SH_ROLE, 1, 2 /* listen after connect, refused */);
	return -1; /* EPERM */
}

static __always_inline int role_connect(struct bpf_sock_addr *ctx)
{
	__u32 *role, mode;

	if (ctx->type != 1 /* SOCK_STREAM */ || ctx->protocol != 6 /* IPPROTO_TCP */ || !ctx->sk)
		return 1;
	role = bpf_sk_storage_get(&shield_role, ctx->sk, 0, 0);
	if (!role || !(*role & ROLE_LISTENED))
		return 1;
	mode = shield_mode(SH_ROLE);
	if (mode)
		shield_event(SH_ROLE, mode == 2, 0 /* connect after listen */);
	return mode == 2 ? 0 /* EPERM */ : 1;
}

SEC("cgroup/connect4")
int pa_shield_role_connect4(struct bpf_sock_addr *ctx)
{
	return role_connect(ctx);
}

SEC("cgroup/connect6")
int pa_shield_role_connect6(struct bpf_sock_addr *ctx)
{
	return role_connect(ctx);
}

SEC("cgroup_skb/ingress")
int pa_shield_role_ingress(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;
	__u32 *role;

	if (!sk || sk->state != 10 /* TCP_LISTEN: everything else returns here */)
		return 1;
	sk = bpf_sk_fullsock(sk);
	if (!sk)
		return 1;
	role = bpf_sk_storage_get(&shield_role, sk, 0, 0);
	if (!role || !(*role & ROLE_DEAF))
		return 1;
	return role_enabled() == 2 ? 0 /* drop */ : 1;
}
