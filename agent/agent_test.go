package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestRegionsFindAndAnonymousCode(t *testing.T) {
	rs := regions{
		{0x1000, 0x2000, "r-xp", "/usr/lib/libc.so.6"},
		{0x3000, 0x4000, "rwxp", ""},
		{0x5000, 0x6000, "r-xp", "/memfd:payload (deleted)"},
		{0x7000, 0x8000, "r-xp", "/tmp/x.so (deleted)"},
	}
	cases := map[uint64]bool{0x1500: false, 0x3500: true, 0x5000: true, 0x7fff: true}
	for addr, anon := range cases {
		r := rs.find(addr)
		if r == nil || r.anonymousCode() != anon {
			t.Fatalf("addr %#x: region %+v, want anonymous=%v", addr, r, anon)
		}
	}
	if rs.find(0) != nil || rs.find(0x9000) != nil {
		t.Fatal("addresses outside every mapping must not match")
	}
}

func TestReadMapsOfSelf(t *testing.T) {
	maps := readMaps(uint32(os.Getpid()))
	if len(maps) == 0 {
		t.Skip("/proc not available")
	}
	found := false
	for _, r := range maps {
		if strings.Contains(r.path, "[stack]") {
			found = true
		}
	}
	if !found {
		t.Fatal("expected a [stack] mapping")
	}
}

func TestDescribeExecmemShellcode(t *testing.T) {
	a := &agent{}
	var ev paEvent
	ev.Type, ev.Pid, ev.Flags, ev.Prot = 1, uint32(os.Getpid()), 1, 7
	// an address inside our own stack mapping: "anonymous" code
	for _, r := range readMaps(uint32(os.Getpid())) {
		if r.path == "[stack]" {
			ev.Ret = r.start + 8
		}
	}
	m := a.describe(&ev)
	if m["type"] != "execmem" || m["kind"] != "anon" {
		t.Fatalf("unexpected %v", m)
	}
	if ev.Ret != 0 && m["caller_anon"] != true {
		t.Fatalf("return address in [stack] must count as anonymous code: %v", m)
	}
}

func TestDescribeConnectAndCstr(t *testing.T) {
	a := &agent{}
	var ev paEvent
	ev.Type, ev.Family, ev.Port = 5, 2, 4444
	copy(ev.Daddr[:], []byte{203, 0, 113, 9})
	for i, c := range "nginx" {
		ev.Comm[i] = int8(c)
	}
	m := a.describe(&ev)
	if m["addr"] != "203.0.113.9" || m["port"] != uint16(4444) || m["comm"] != "nginx" {
		t.Fatalf("unexpected %v", m)
	}
}

func TestEventsAreJSONLines(t *testing.T) {
	var buf bytes.Buffer
	a := &agent{out: json.NewEncoder(&buf)}
	a.send(map[string]any{"type": "ready"})
	a.send(map[string]any{"type": "stats"})
	if lines := strings.Split(strings.TrimSpace(buf.String()), "\n"); len(lines) != 2 {
		t.Fatalf("want 2 lines, got %q", buf.String())
	}
}

func TestSiteKey(t *testing.T) {
	k, err := newSiteKey("/var/www/vhosts/a.com/")
	if err != nil || k.Prefixlen != uint32(len("/var/www/vhosts/a.com/")*8) || string(k.Data[:5]) != "/var/" {
		t.Fatalf("key %+v err %v", k, err)
	}
	for _, bad := range []string{"", "relative/", "/no/slash", "/" + strings.Repeat("x", siteKeyLen) + "/"} {
		if _, err := newSiteKey(bad); err == nil {
			t.Fatalf("%q must be refused", bad)
		}
	}
	spec, err := loadPa()
	if err != nil {
		t.Fatal(err)
	}
	if ks := spec.Maps["site_roots"].KeySize; ks != uint32(4+siteKeyLen) {
		t.Fatalf("site_roots key size %d, Go key %d: SITE_KEY_LEN and siteKeyLen differ", ks, 4+siteKeyLen)
	}
}

func TestDescribeSiteEvent(t *testing.T) {
	a := &agent{}
	ev := paEvent{Type: 10, Pid: 1, Target: 3, Flags: 7, Len: 1}
	copy(ev.Comm[:], []int8{'p', 'h', 'p'})
	p := "/var/www/vhosts/b.com/httpdocs/wp-config.php"
	for i := 0; i < len(p); i++ {
		ev.Path[i] = int8(p[i])
	}
	m := a.describe(&ev)
	if m["type"] != "blocked_site" || m["path"] != p || m["site"] != uint32(3) || m["other_site"] != uint32(7) || m["write"] != true {
		t.Fatalf("%v", m)
	}
}

func TestWalkReasonIsOneShortLine(t *testing.T) {
	long := errors.New("program pa_lsm_file_open: load program: invalid argument: invalid func unknown#181 " +
		"(351 line(s) omitted): 150: (b7) r4 = 0 | 151: (85) call unknown#181 | invalid func unknown#181")
	if got := walkReason(long); got != "bounded loop (no bpf_loop on this kernel)" {
		t.Fatalf("5.15 refusal: %q", got)
	}
	if got := walkReason(errors.New("skipped (PA_EBPF_BOUNDED_WALK=1)")); got != "bounded loop (skipped (PA_EBPF_BOUNDED_WALK=1))" {
		t.Fatalf("forced: %q", got)
	}
	other := errors.New("load program: permission denied: R1 invalid mem access | 12: (85) call x | " + strings.Repeat("y", 500))
	got := walkReason(other)
	if !strings.HasPrefix(got, "bounded loop (bpf_loop refused: load program: permission denied") || len(got) > 200 ||
		strings.Contains(got, "|") {
		t.Fatalf("other refusal: %q", got)
	}
}
