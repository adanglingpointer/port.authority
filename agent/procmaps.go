package main

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

type region struct {
	start, end uint64
	perms      string
	path       string
}

type regions []region

// readMaps parses /proc/<pid>/maps (needs CAP_SYS_PTRACE for other users' processes).
func readMaps(pid uint32) regions {
	f, err := os.Open("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/maps")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out regions
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 1024*1024)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		rng := strings.SplitN(fields[0], "-", 2)
		if len(rng) != 2 {
			continue
		}
		start, err1 := strconv.ParseUint(rng[0], 16, 64)
		end, err2 := strconv.ParseUint(rng[1], 16, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		path := ""
		if len(fields) > 5 {
			path = strings.Join(fields[5:], " ")
		}
		out = append(out, region{start, end, fields[1], path})
	}
	return out
}

func (rs regions) find(addr uint64) *region {
	if addr == 0 {
		return nil
	}
	for i := range rs {
		if addr >= rs[i].start && addr < rs[i].end {
			return &rs[i]
		}
	}
	return nil
}

// anonymousCode reports whether executable code at this region does not come from a file on disk:
// anonymous memory, the heap/stack, an in-memory file (memfd) or a deleted file.
func (r *region) anonymousCode() bool {
	p := r.path
	switch {
	case p == "", p == "[heap]", p == "[stack]", strings.HasPrefix(p, "[anon"):
		return true
	case strings.HasPrefix(p, "/memfd:"), strings.HasSuffix(p, " (deleted)"), strings.HasPrefix(p, "/dev/zero"):
		return true
	}
	return false
}

func (r *region) describe() string {
	p := r.path
	if p == "" {
		p = "[anonymous]"
	}
	return p + " (" + r.perms + ")"
}

func exeOf(pid uint32) string {
	exe, err := os.Readlink("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/exe")
	if err != nil {
		return ""
	}
	return exe
}
