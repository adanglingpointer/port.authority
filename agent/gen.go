package main

// Regenerate the embedded eBPF objects (needs clang and the libbpf headers):
//   go generate ./...
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64,arm64 -type event -type prefix -cc clang pa bpf/pa.bpf.c -- -I/usr/include/bpf -I/usr/include -O2 -g -Wall -Werror
