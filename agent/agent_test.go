package main

import (
	"bytes"
	"encoding/json"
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
