# Build the XDP object: make -C packaging/xdp
# Needs: clang, libbpf headers (Debian/Ubuntu: clang libbpf-dev; Fedora: clang libbpf-devel)
CLANG ?= clang
ARCH_INC ?= /usr/include/$(shell uname -m)-linux-gnu

pa_xdp.o: pa_xdp.c
	$(CLANG) -O2 -g -Wall -Werror -target bpf -I$(ARCH_INC) -c $< -o $@

clean:
	rm -f pa_xdp.o

.PHONY: clean
