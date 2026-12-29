// pa-ebpf: the port.authority eBPF agent.
//
// It loads the kernel programs in bpf/pa.bpf.c, streams their events to stdout as JSON lines,
// and takes control commands as JSON lines on stdin. The port.authority daemon starts it as a
// child process; when stdin closes (the daemon stopped or crashed) the agent exits, and the
// kernel detaches every program with it, so blocking can never outlive the daemon.
//
// Control commands (stdin):
//
//	{"op":"watch","pid":1234,"flags":3}   F_WATCH=1 F_PROTECT=2 F_BLOCK_EXECMEM=4 F_BLOCK_INJECT=8
//	{"op":"unwatch","pid":1234}
//	{"op":"prefixes","list":["/etc/shadow","/root/"]}
//	{"op":"debuggers","list":["gdb","strace"]}
//	{"op":"sites","site_uids":{"1001":1},"roots":[{"path":"/var/www/vhosts/a.com/","site":1}],"pairs":[[1,2]],"mode":1}
//	                                      site boundaries: mode 0 off, 1 report, 2 block (needs pa_lsm_file_open)
//	{"op":"stats"}
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

var version = "0.3.0"

var eventNames = map[uint32]string{
	1: "execmem", 2: "memaccess", 3: "creds", 4: "file", 5: "connect", 6: "blocked_execmem", 7: "blocked_inject",
	8: "shield", 9: "site", 10: "blocked_site",
}

// shieldIDs maps shield names (as used by the daemon) to the ids in bpf/pa.bpf.c.
var shieldIDs = map[string]uint32{"socket_programs": 1, "kernel_ulp": 2, "setuid_env": 4, "socket_conversion": 5, "socket_roles": 6}

func shieldName(id uint32) string {
	for n, i := range shieldIDs {
		if i == id {
			return n
		}
	}
	return fmt.Sprintf("shield-%d", id)
}

// cgroup2Mount returns where the unified cgroup hierarchy is mounted ("" if it is not).
func cgroup2Mount() string {
	data, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[2] == "cgroup2" {
			return f[1]
		}
	}
	return ""
}

type agent struct {
	coll    *ebpf.Collection
	links   []link.Link
	out     *json.Encoder
	outMu   sync.Mutex
	events  atomic.Uint64
	dropped atomic.Uint64
	// siteBlocking: pa_lsm_file_open is attached, so site mode 2 can refuse opens
	siteBlocking bool
}

func (a *agent) send(v map[string]any) {
	a.outMu.Lock()
	defer a.outMu.Unlock()
	_ = a.out.Encode(v)
}

func cstr(b []int8) string {
	n := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		n = append(n, byte(c))
	}
	return string(n)
}

func bpfLSMActive() bool {
	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false
	}
	for _, m := range strings.Split(strings.TrimSpace(string(data)), ",") {
		if m == "bpf" {
			return true
		}
	}
	return false
}

func main() {
	block := flag.Bool("block", false, "load the blocking (BPF LSM) programs")
	showVersion := flag.Bool("version", false, "print the version")
	check := flag.Bool("check", false, "load each program separately, report what this kernel supports, and exit")
	shieldsOnly := flag.Bool("shields-only", false, "attach only the CVE shield programs (no detection hooks)")
	flag.Parse()
	if *showVersion {
		fmt.Println("pa-ebpf", version)
		return
	}
	a := &agent{out: json.NewEncoder(os.Stdout)}
	if *check {
		a.check()
		return
	}
	if err := a.run(*block, *shieldsOnly); err != nil {
		a.send(map[string]any{"type": "fatal", "error": err.Error()})
		os.Exit(1)
	}
}

// hooks lists each detection hook with its fentry program, kprobe fallback and kernel symbol.
var hooks = []struct{ name, fentry, kprobe, symbol string }{
	{"execmem_mprotect", "pa_mprotect", "pa_kp_mprotect", "security_file_mprotect"},
	{"execmem_mmap", "pa_mmap", "pa_kp_mmap", "security_mmap_file"},
	{"memaccess", "pa_ptrace_check", "pa_kp_ptrace_check", "security_ptrace_access_check"},
	{"creds", "pa_commit_creds", "pa_kp_commit_creds", "commit_creds"},
	{"file_open", "pa_file_open", "pa_kp_file_open", "security_file_open"},
	{"connect", "pa_connect", "pa_kp_connect", "security_socket_connect"},
}

var tracepoints = []string{"pa_fork", "pa_exec", "pa_exit"}
var lsmPrograms = []string{"pa_lsm_mprotect", "pa_lsm_mmap", "pa_lsm_ptrace"}

type loader struct {
	spec *ebpf.CollectionSpec
	maps *ebpf.Collection
	// why the socket-role shield cannot run on this kernel ("" if it can)
	roleErr string
}

// rolePrograms need socket-local storage (kernel 5.2; 5.11 for the tracepoint part).
var rolePrograms = []string{"pa_shield_role_listen", "pa_shield_role_state", "pa_shield_role_connect4", "pa_shield_role_connect6", "pa_shield_role_ingress"}

func newLoader() (*loader, error) {
	// Kernels since 5.11 account BPF memory to the cgroup and need no rlimit change; a failure here (no
	// CAP_SYS_RESOURCE, as in the Kubernetes DaemonSet) only matters if creating the maps then fails too.
	memlockErr := rlimit.RemoveMemlock()
	spec, err := loadPa()
	if err != nil {
		return nil, fmt.Errorf("load spec: %w", err)
	}
	onlyMaps := spec.Copy()
	onlyMaps.Programs = map[string]*ebpf.ProgramSpec{}
	maps, err := ebpf.NewCollection(onlyMaps)
	roleErr := ""
	if err != nil {
		// An older kernel without socket-local storage must not lose everything else: drop that one map
		// and the programs that use it, and try again.
		roleErr = "no socket-local storage on this kernel: " + err.Error()
		delete(spec.Maps, "shield_role")
		for _, name := range rolePrograms {
			delete(spec.Programs, name)
		}
		onlyMaps = spec.Copy()
		onlyMaps.Programs = map[string]*ebpf.ProgramSpec{}
		maps, err = ebpf.NewCollection(onlyMaps)
	}
	if err != nil {
		if memlockErr != nil {
			return nil, fmt.Errorf("create maps: %w (the memlock limit could not be raised either: %v)", err, memlockErr)
		}
		return nil, fmt.Errorf("create maps: %w", err)
	}
	return &loader{spec: spec, maps: maps, roleErr: roleErr}, nil
}

// program loads one program bound to the shared maps.
func (l *loader) program(name string) (*ebpf.Program, error) {
	one := l.spec.Copy()
	ps, ok := one.Programs[name]
	if !ok {
		return nil, fmt.Errorf("no program %s", name)
	}
	one.Programs = map[string]*ebpf.ProgramSpec{name: ps}
	coll, err := ebpf.NewCollectionWithOptions(one, ebpf.CollectionOptions{MapReplacements: l.maps.Maps})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) && len(ve.Log) > 0 {
			tail := ve.Log
			if len(tail) > 4 {
				tail = tail[len(tail)-4:]
			}
			err = fmt.Errorf("%v: %s", err, strings.Join(tail, " | "))
		}
		return nil, err
	}
	defer coll.Close()
	return coll.DetachProgram(name), nil
}

// attach tries fentry first and falls back to the kprobe version of each hook.
func (l *loader) attach(block, shieldsOnly bool) (links []link.Link, status map[string]string, blocking bool) {
	status = map[string]string{}
	defer func() { links = append(links, l.attachShields(status)...) }()
	if shieldsOnly {
		return links, status, false
	}
	add := func(name string, f func(*ebpf.Program) (link.Link, error)) error {
		prog, err := l.program(name)
		if err != nil {
			return err
		}
		lk, err := f(prog)
		prog.Close() // the link keeps the program alive
		if err != nil {
			return err
		}
		links = append(links, lk)
		return nil
	}
	tracing := func(p *ebpf.Program) (link.Link, error) { return link.AttachTracing(link.TracingOptions{Program: p}) }
	for _, tp := range tracepoints {
		if err := add(tp, tracing); err != nil {
			status[tp] = "unavailable: " + err.Error()
		} else {
			status[tp] = "tp_btf"
		}
	}
	for _, h := range hooks {
		ferr := add(h.fentry, tracing)
		if ferr == nil {
			status[h.name] = "fentry"
			continue
		}
		sym := h.symbol
		kerr := add(h.kprobe, func(p *ebpf.Program) (link.Link, error) { return link.Kprobe(sym, p, nil) })
		if kerr == nil {
			status[h.name] = "kprobe"
		} else {
			status[h.name] = "unavailable: fentry: " + ferr.Error() + "; kprobe: " + kerr.Error()
		}
	}
	if block {
		// Attached on its own: a kernel that refuses it must not lose the other blocks.
		lsmAttach := func(p *ebpf.Program) (link.Link, error) { return link.AttachLSM(link.LSMOptions{Program: p}) }
		// pa_lsm_file_open walks the path with bpf_loop (5.17+); pa_lsm_file_open_bounded does the same walk
		// with plain bounded loops for older kernels (5.15 refuses bpf_loop as "invalid func unknown#181").
		// PA_EBPF_BOUNDED_WALK=1 picks the bounded one directly (tests).
		err := errors.New("skipped (PA_EBPF_BOUNDED_WALK=1)")
		if os.Getenv("PA_EBPF_BOUNDED_WALK") != "1" {
			err = add("pa_lsm_file_open", lsmAttach)
		}
		if err == nil {
			status["pa_lsm_file_open"] = "lsm"
		} else if berr := add("pa_lsm_file_open_bounded", lsmAttach); berr == nil {
			status["pa_lsm_file_open"] = "lsm"
			status["pa_lsm_file_open_walk"] = walkReason(err)
		} else {
			status["pa_lsm_file_open"] = "unavailable: " + err.Error() + "; bounded: " + berr.Error()
		}
		blocking = true
		for _, name := range lsmPrograms {
			lsmAttach := func(p *ebpf.Program) (link.Link, error) { return link.AttachLSM(link.LSMOptions{Program: p}) }
			if err := add(name, lsmAttach); err != nil {
				status[name] = "unavailable: " + err.Error()
				blocking = false
			} else {
				status[name] = "lsm"
			}
		}
	}
	return links, status, blocking
}

// walkReason says in one line why the bounded walk is used. The bpf_loop program's verifier log can run to
// hundreds of lines; the status shows the cause, not the log.
func walkReason(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "unknown#181"), strings.Contains(msg, "bpf_loop#181"):
		return "bounded loop (no bpf_loop on this kernel)"
	case strings.Contains(msg, "PA_EBPF_BOUNDED_WALK"):
		return "bounded loop (" + msg + ")"
	}
	if i := strings.IndexAny(msg, "\n|"); i > 0 {
		msg = strings.TrimSpace(msg[:i])
	}
	if len(msg) > 160 {
		msg = msg[:160] + "..."
	}
	return "bounded loop (bpf_loop refused: " + msg + ")"
}

// kernelRefusesRoleChange reports whether the running kernel carries the fix for CVE-2026-143204
// (8cc3aef0cb19), which added inet_connection_sock.unhashed_state. Read from the kernel's own type
// information, so it also recognises distribution kernels that backported the fix.
func kernelRefusesRoleChange() bool {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return false
	}
	var st *btf.Struct
	if err := spec.TypeByName("inet_connection_sock", &st); err != nil {
		return false
	}
	for _, m := range st.Members {
		if m.Name == "unhashed_state" {
			return true
		}
	}
	return false
}

// attachShields attaches the CVE shield programs; they only act once the daemon sets a mode.
func (l *loader) attachShields(status map[string]string) (links []link.Link) {
	try := func(key, name, how string, f func(*ebpf.Program) (link.Link, error)) {
		prog, err := l.program(name)
		if err == nil {
			var lk link.Link
			lk, err = f(prog)
			prog.Close()
			if err == nil {
				links = append(links, lk)
				status[key] = how
				return
			}
		}
		status[key] = "unavailable: " + err.Error()
	}
	if cg := cgroup2Mount(); cg == "" {
		status["shield_sockopt"] = "unavailable: no cgroup2 hierarchy mounted"
	} else {
		try("shield_sockopt", "pa_shield_sockopt", "cgroup:"+cg, func(p *ebpf.Program) (link.Link, error) {
			return link.AttachCgroup(link.CgroupOptions{Path: cg, Attach: ebpf.AttachCGroupSetsockopt, Program: p})
		})
	}
	try("shield_exec", "pa_shield_exec", "tp_btf", func(p *ebpf.Program) (link.Link, error) {
		return link.AttachTracing(link.TracingOptions{Program: p})
	})
	// Socket-role shield (CVE-2026-143204). All-or-nothing for the two parts that decide (state tracking
	// and the connect hooks); the ingress part is optional and reported separately.
	if l.roleErr != "" {
		status["shield_role"] = "unavailable: " + l.roleErr
		return links
	}
	if kernelRefusesRoleChange() && os.Getenv("PA_SHIELD_ROLE_FORCE") == "" {
		status["shield_role"] = "not needed: this kernel refuses socket role changes itself (it has the upstream fix)"
		return links
	}
	cg := cgroup2Mount()
	if cg == "" {
		status["shield_role"] = "unavailable: no cgroup2 hierarchy mounted"
		return links
	}
	before := len(links)
	part := map[string]string{}
	saved := status
	status = part
	try("state", "pa_shield_role_state", "tp_btf", func(p *ebpf.Program) (link.Link, error) {
		return link.AttachTracing(link.TracingOptions{Program: p})
	})
	for name, at := range map[string]ebpf.AttachType{"pa_shield_role_connect4": ebpf.AttachCGroupInet4Connect,
		"pa_shield_role_connect6": ebpf.AttachCGroupInet6Connect} {
		at := at
		try(name, name, "cgroup", func(p *ebpf.Program) (link.Link, error) {
			return link.AttachCgroup(link.CgroupOptions{Path: cg, Attach: at, Program: p})
		})
	}
	status = saved
	for _, k := range []string{"state", "pa_shield_role_connect4", "pa_shield_role_connect6"} {
		if strings.HasPrefix(part[k], "unavailable") {
			for _, lk := range links[before:] {
				lk.Close()
			}
			links = links[:before]
			status["shield_role"] = part[k]
			return links
		}
	}
	status["shield_role"] = "tp_btf+cgroup:" + cg
	if bpfLSMActive() {
		// refuse listen() cleanly instead of killing the caller
		try("shield_role_listen", "pa_shield_role_listen", "lsm", func(p *ebpf.Program) (link.Link, error) {
			return link.AttachLSM(link.LSMOptions{Program: p})
		})
	} else {
		status["shield_role_listen"] = "unavailable: BPF LSM is not active (add bpf to the lsm= boot parameter)"
	}
	try("shield_role_ingress", "pa_shield_role_ingress", "cgroup:"+cg, func(p *ebpf.Program) (link.Link, error) {
		return link.AttachCgroup(link.CgroupOptions{Path: cg, Attach: ebpf.AttachCGroupInetIngress, Program: p})
	})
	return links
}

func (a *agent) run(block, shieldsOnly bool) error {
	l, err := newLoader()
	if err != nil {
		return err
	}
	defer l.maps.Close()
	a.coll = l.maps
	lsm := bpfLSMActive()
	links, status, blocking := l.attach(block && lsm, shieldsOnly)
	a.siteBlocking = status["pa_lsm_file_open"] == "lsm"
	defer func() {
		for _, lk := range links {
			lk.Close()
		}
	}()
	if len(links) == 0 {
		return fmt.Errorf("no program could be attached: %v", status)
	}
	rd, err := ringbuf.NewReader(l.maps.Maps["events"])
	if err != nil {
		return fmt.Errorf("ring buffer: %w", err)
	}
	defer rd.Close()
	a.send(map[string]any{"type": "ready", "version": version, "blocking": blocking, "bpf_lsm": lsm,
		"block_requested": block, "shields_only": shieldsOnly, "hooks": status})
	go a.readEvents(rd)
	a.control(os.Stdin) // returns when stdin closes
	return nil
}

// check attaches everything once, reports what this kernel supports, and exits.
func (a *agent) check() {
	l, err := newLoader()
	if err != nil {
		a.send(map[string]any{"type": "check", "error": err.Error()})
		return
	}
	defer l.maps.Close()
	lsm := bpfLSMActive()
	links, status, blocking := l.attach(lsm, false)
	for _, lk := range links {
		lk.Close()
	}
	a.send(map[string]any{"type": "check", "bpf_lsm": lsm, "blocking_possible": blocking, "hooks": status})
}

func (a *agent) readEvents(rd *ringbuf.Reader) {
	var ev paEvent
	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			continue
		}
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
			a.dropped.Add(1)
			continue
		}
		a.events.Add(1)
		a.send(a.describe(&ev))
	}
}

func hex(v uint64) string { return fmt.Sprintf("0x%x", v) }

func (a *agent) describe(ev *paEvent) map[string]any {
	m := map[string]any{"type": eventNames[ev.Type], "pid": ev.Pid, "uid": ev.Uid, "comm": cstr(ev.Comm[:]),
		"exe": exeOf(ev.Pid)}
	switch ev.Type {
	case 1, 6: // execmem, blocked_execmem
		kind := "anon"
		if ev.Flags == 2 {
			kind = "memfd"
		}
		m["kind"], m["prot"], m["addr"], m["len"] = kind, ev.Prot, hex(ev.Addr), ev.Len
		m["ip"], m["ret"] = hex(ev.Ip), hex(ev.Ret)
		if ev.Flags == 2 {
			m["memfd"] = cstr(ev.Path[:])
		}
		maps := readMaps(ev.Pid)
		for _, c := range []struct {
			key  string
			addr uint64
		}{{"caller", ev.Ret}, {"ip_region", ev.Ip}} {
			if r := maps.find(c.addr); r != nil {
				m[c.key] = r.describe()
				if r.anonymousCode() {
					m["caller_anon"] = true
				}
			}
		}
	case 2, 7: // memaccess, blocked_inject
		m["target"], m["target_comm"], m["target_exe"], m["mode"] = ev.Target, cstr(ev.TargetComm[:]), exeOf(ev.Target), ev.Flags
	case 3:
		m["old_uid"], m["new_uid"], m["new_euid"], m["setuid_exe"] = ev.OldUid, ev.NewUid, ev.NewEuid, ev.Flags&1 == 1
	case 4:
		m["path"], m["write"] = cstr(ev.Path[:]), ev.Flags&1 == 1
	case 9, 10:
		m["path"], m["site"], m["other_site"], m["write"] = cstr(ev.Path[:]), ev.Target, ev.Flags, ev.Len == 1
	case 8:
		m["shield"], m["blocked"], m["unchecked"], m["userns_level"] = shieldName(ev.Flags), ev.Prot == 1, ev.Prot == 2, ev.Target
	case 5:
		if ev.Family == 1 { // AF_UNIX: the socket's path
			m["unix"] = cstr(ev.Path[:])
			break
		}
		var ip net.IP
		if ev.Family == 2 {
			ip = net.IP(ev.Daddr[:4])
		} else {
			ip = net.IP(ev.Daddr[:16])
		}
		m["addr"], m["port"] = ip.String(), ev.Port
	}
	return m
}

type command struct {
	Op      string            `json:"op"`
	Pid     uint32            `json:"pid"`
	Flags   uint32            `json:"flags"`
	List    []string          `json:"list"`
	Modes   map[string]uint32 `json:"modes"`   // shields: name -> 0 off, 1 count, 2 block
	Uids    []uint32          `json:"uids"`    // shields: exempt real user ids
	Cgroups []uint64          `json:"cgroups"` // shields: exempt cgroup (v2) ids
	Env     []uint32          `json:"env"`     // shields: FNV-1a of variable names that kill a setuid program
	// sites: real uid -> site id, folder prefixes -> owning site (0 = shared), allowed (own, other) pairs
	SiteUids map[string]uint32 `json:"site_uids"`
	Roots    []siteRoot        `json:"roots"`
	Pairs    [][2]uint32       `json:"pairs"`
	Mode     uint32            `json:"mode"`
}

type siteRoot struct {
	Path string `json:"path"`
	Site uint32 `json:"site"`
}

func (a *agent) control(r *os.File) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	watched := a.coll.Maps["watched"]
	for sc.Scan() {
		var c command
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			a.send(map[string]any{"type": "error", "error": "bad command: " + err.Error()})
			continue
		}
		var err error
		switch c.Op {
		case "watch":
			err = watched.Put(c.Pid, c.Flags)
		case "unwatch":
			err = watched.Delete(c.Pid)
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				err = nil
			}
		case "prefixes":
			err = a.setPrefixes(c.List)
		case "debuggers":
			err = a.setDebuggers(c.List)
		case "shields":
			err = a.setShields(c)
		case "sites":
			err = a.setSites(c)
		case "stats":
			n := 0
			var k, v uint32
			it := watched.Iterate()
			for it.Next(&k, &v) {
				n++
			}
			a.send(map[string]any{"type": "stats", "events": a.events.Load(), "dropped": a.dropped.Load(), "watched": n})
		default:
			err = fmt.Errorf("unknown op %q", c.Op)
		}
		if err != nil {
			a.send(map[string]any{"type": "error", "op": c.Op, "error": err.Error()})
		}
	}
}

// clearMap deletes every entry of a map.
func clearMap[K any, V any](m *ebpf.Map) {
	var k K
	var v V
	var keys []K
	it := m.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	for _, key := range keys {
		_ = m.Delete(key)
	}
}

// replaceKeys makes a hash map contain exactly the given keys (value 1).
func replaceKeys[K comparable](m *ebpf.Map, want []K) error {
	var k K
	var v uint8
	var have []K
	it := m.Iterate()
	for it.Next(&k, &v) {
		have = append(have, k)
	}
	keep := map[K]bool{}
	for _, w := range want {
		keep[w] = true
		if err := m.Put(w, uint8(1)); err != nil {
			return err
		}
	}
	for _, h := range have {
		if !keep[h] {
			_ = m.Delete(h)
		}
	}
	return nil
}

func (a *agent) setShields(c command) error {
	for name, mode := range c.Modes {
		id, ok := shieldIDs[name]
		if !ok || mode > 2 {
			return fmt.Errorf("unknown shield or mode: %s=%d", name, mode)
		}
		if err := a.coll.Maps["shield_modes"].Put(id, mode); err != nil {
			return err
		}
	}
	if err := replaceKeys(a.coll.Maps["shield_uids"], c.Uids); err != nil {
		return err
	}
	if c.Env != nil {
		if len(c.Env) > 64 {
			return fmt.Errorf("at most 64 setuid environment names, got %d", len(c.Env))
		}
		if err := replaceKeys(a.coll.Maps["shield_env"], c.Env); err != nil {
			return err
		}
	}
	return replaceKeys(a.coll.Maps["shield_cgroups"], c.Cgroups)
}

// siteKeyLen matches SITE_KEY_LEN in bpf/pa.bpf.c.
const siteKeyLen = 128

type siteKey struct {
	Prefixlen uint32
	Data      [siteKeyLen]byte
}

func newSiteKey(path string) (siteKey, error) {
	var k siteKey
	if len(path) == 0 || path[0] != '/' || path[len(path)-1] != '/' {
		return k, fmt.Errorf("site folder must be absolute and end in /: %q", path)
	}
	if len(path) > siteKeyLen {
		return k, fmt.Errorf("site folder too long (max %d bytes): %s", siteKeyLen, path)
	}
	k.Prefixlen = uint32(len(path) * 8)
	copy(k.Data[:], path)
	return k, nil
}

// setSites replaces the site maps. The mode is switched off first and set last, so the kernel never judges
// against a half-written table.
func (a *agent) setSites(c command) error {
	if c.Mode > 2 {
		return fmt.Errorf("site mode must be 0, 1 or 2, got %d", c.Mode)
	}
	if c.Mode == 2 && !a.siteBlocking {
		return fmt.Errorf("site blocking needs pa_lsm_file_open (start with --block where the BPF LSM is active)")
	}
	modeMap, uids, roots, pairs := a.coll.Maps["site_mode"], a.coll.Maps["site_uids"], a.coll.Maps["site_roots"], a.coll.Maps["site_pairs"]
	if err := modeMap.Put(uint32(0), uint32(0)); err != nil {
		return err
	}
	clearMap[uint32, uint32](uids)
	clearMap[siteKey, uint32](roots)
	clearMap[uint64, uint8](pairs)
	for uidStr, site := range c.SiteUids {
		var uid uint32
		if _, err := fmt.Sscanf(uidStr, "%d", &uid); err != nil || site == 0 {
			return fmt.Errorf("bad site uid entry %q -> %d", uidStr, site)
		}
		if err := uids.Put(uid, site); err != nil {
			return err
		}
	}
	for _, r := range c.Roots {
		k, err := newSiteKey(r.Path)
		if err != nil {
			return err
		}
		if err := roots.Put(k, r.Site); err != nil {
			return fmt.Errorf("site folder %s: %w", r.Path, err)
		}
	}
	for _, p := range c.Pairs {
		if err := pairs.Put(uint64(p[0])<<32|uint64(p[1]), uint8(1)); err != nil {
			return err
		}
	}
	if len(c.SiteUids) == 0 {
		return nil // nothing to judge: stay off
	}
	return modeMap.Put(uint32(0), c.Mode)
}

func (a *agent) setPrefixes(list []string) error {
	m := a.coll.Maps["prefixes"]
	for i := uint32(0); i < m.MaxEntries(); i++ {
		var p paPrefix
		if int(i) < len(list) {
			s := list[i]
			if len(s) > len(p.S) {
				return fmt.Errorf("prefix too long (max %d): %s", len(p.S), s)
			}
			p.Len = uint32(len(s))
			for j := 0; j < len(s); j++ {
				p.S[j] = int8(s[j])
			}
		}
		if err := m.Put(i, p); err != nil {
			return err
		}
	}
	if len(list) > int(m.MaxEntries()) {
		return fmt.Errorf("only the first %d prefixes are used", m.MaxEntries())
	}
	return nil
}

func (a *agent) setDebuggers(list []string) error {
	m := a.coll.Maps["debuggers"]
	var k [16]byte
	var v uint8
	var keys [][16]byte
	it := m.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, k)
	}
	for _, key := range keys {
		_ = m.Delete(key)
	}
	for _, name := range list {
		var key [16]byte
		copy(key[:15], name)
		if err := m.Put(key, uint8(1)); err != nil {
			return err
		}
	}
	return nil
}
