# pa-ebpf: the port.authority kernel agent

Real-time detection (and, optionally, blocking) of in-memory attacks with eBPF. The port.authority
daemon runs it as a child process when `[ebpf] enabled = true`; you normally never start it by hand.

| What | Kernel hook | Notes |
|---|---|---|
| code in anonymous memory asking for executable memory (shellcode, reflective loaders) | `security_file_mprotect`, `security_mmap_file` | the caller's return address and instruction pointer are looked up in `/proc/<pid>/maps` |
| executable memory from `memfd` / new anonymous executable memory | same | learned per program; JIT runtimes exempt |
| another process reading/writing a service's memory (ptrace, `process_vm_readv/writev`, `/proc/<pid>/mem`) | `security_ptrace_access_check` (attach mode) | covers credential dumping too |
| a non-root task made root by `commit_creds` | `commit_creds` | kernel exploits call it directly; setuid programs are filtered out |
| a service opening sensitive files / writing persistence locations | `security_file_open` | path prefixes are configurable (`ebpf.sensitive_paths`) |
| a service connecting somewhere new | `security_socket_connect` | learned per program |
| a site's process opening another site's files | `security_file_open` | site users and folders come from the daemon (`sites` command); longest-prefix match in an LPM trie |
| **blocking** (opt-in): deny executable anonymous/memfd memory to services that never needed it, deny memory access to services from non-debuggers, deny a site's processes another site's files | BPF LSM: `file_mprotect`, `mmap_file`, `ptrace_access_check`, `file_open` | needs `lsm=...,bpf` on the kernel command line |

Each detection hook is attached with **fentry** when possible and falls back to a **kprobe** per hook.
Fork/exec/exit are followed with BTF tracepoints, so watched services' children are watched too,
and blocking flags are dropped on `exec`. When the daemon stops, the agent's stdin closes, it exits,
and the kernel detaches every program, so blocking can never outlive port.authority.

## Requirements

Kernel 5.15+ with BTF (`/sys/kernel/btf/vmlinux`): Ubuntu 22.04+, Debian 12+, RHEL/Rocky/Alma 9,
Fedora, Arch, Alpine 3.17+. `bpf_loop` (5.17+) is needed for the kprobe version of the file hook.
Capabilities: `CAP_BPF`, `CAP_PERFMON` (+`CAP_SYS_RESOURCE` before 5.11, `CAP_SYS_PTRACE` for caller
lookup); see `packaging/systemd/port-authority.service.d/ebpf.conf`.

```console
$ sudo /usr/lib/port-authority/pa-ebpf --check     # what this kernel supports
$ port-authority ebpf                                # status from the running daemon
```

## Building

```sh
sudo apt-get install clang libbpf-dev golang-go     # or your distribution's equivalents
cd agent
go generate ./...                                   # compiles bpf/pa.bpf.c for amd64 + arm64 (CO-RE)
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o pa-ebpf .
go test ./...
sudo python3 test/live_test.py ./pa-ebpf            # real attack techniques against the real agent
sudo python3 test/shields_live_test.py ./pa-ebpf    # CVE shields: refused operations, count mode, exemptions
```

The generated `pa_*_bpfel.go/.o` files are committed, so `go build` works without clang.
Kernel types come from `bpf/pa_types.h` (minimal CO-RE definitions) instead of a generated
`vmlinux.h`; the running kernel's BTF resolves the field offsets at load time.

License: the kernel programs are GPL-2.0 (required for the BPF helpers they use); the Go loader is
Apache-2.0 like the rest of port.authority.

## CVE shields

Besides detection, the agent carries six narrow blocks for specific vulnerabilities (`docs/shields.md`):
a `cgroup/setsockopt` program (CVE-2026-52910, CVE-2026-46300, CVE-2025-39682, CVE-2026-143466), a second
`sched_process_exec` program (CVE-2026-136270), and for CVE-2026-143204 a group of four (an
`inet_sock_set_state` tracepoint, `cgroup/connect4` and `connect6`, and `cgroup_skb/ingress`) that share a
socket-storage map. That group is skipped when the kernel already carries the fix
(`PA_SHIELD_ROLE_FORCE=1` attaches it anyway, for the test), and on kernels without socket-local storage. They need no BPF LSM, do nothing until the daemon sends
`{"op": "shields", "modes": {...}, "uids": [...], "cgroups": [...]}`, and are the only programs attached
with `--shields-only`. Mode per shield: 0 off, 1 count, 2 block. They disappear when the agent exits.

