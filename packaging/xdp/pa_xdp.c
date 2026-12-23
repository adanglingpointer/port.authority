// SPDX-License-Identifier: Apache-2.0
/*
 * port.authority XDP fast path (EXPERIMENTAL).
 *
 * Drops packets from blocked sources in the network driver, before the kernel allocates
 * any memory for them. Lookups use longest-prefix-match tries, so one map holds single
 * addresses (bans) and whole networks (deny list, threat intel, geo blocks) alike.
 *
 *   pa_allow_v4 / pa_allow_v6   allow list: always passes (checked first)
 *   pa_block_v4 / pa_block_v6   value = reason (1 deny, 2 ban, 3 intel, 4 geo)
 *   pa_stats                    per-CPU drop counters indexed by reason
 *
 * The daemon loads this with bpftool, pins the maps under /sys/fs/bpf/port_authority and
 * keeps them in sync. Build: make -C packaging/xdp
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct lpm_v4 {
	__u32 prefixlen;
	__u8 addr[4];
};

struct lpm_v6 {
	__u32 prefixlen;
	__u8 addr[16];
};

struct vlan_hdr {
	__be16 tci;
	__be16 proto;
};

#define LPM_MAP(name, keytype, max)                         \
	struct {                                            \
		__uint(type, BPF_MAP_TYPE_LPM_TRIE);        \
		__type(key, keytype);                       \
		__type(value, __u32);                       \
		__uint(max_entries, max);                   \
		__uint(map_flags, BPF_F_NO_PREALLOC);       \
	} name SEC(".maps")

LPM_MAP(pa_allow_v4, struct lpm_v4, 65536);
LPM_MAP(pa_allow_v6, struct lpm_v6, 65536);
LPM_MAP(pa_block_v4, struct lpm_v4, 2000000);
LPM_MAP(pa_block_v6, struct lpm_v6, 500000);

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 8);
} pa_stats SEC(".maps");

static __always_inline int drop(__u32 *reason)
{
	__u32 key = *reason < 8 ? *reason : 0;
	__u64 *count = bpf_map_lookup_elem(&pa_stats, &key);

	if (count)
		*count += 1; /* per-CPU map: no atomics needed */
	return XDP_DROP;
}

SEC("xdp")
int pa_xdp(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	void *l3;
	__u16 proto;
	__u32 *reason;

	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;
	proto = eth->h_proto;
	l3 = eth + 1;

	if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
		struct vlan_hdr *vlan = l3;

		if ((void *)(vlan + 1) > data_end)
			return XDP_PASS;
		proto = vlan->proto;
		l3 = vlan + 1;
	}

	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = l3;
		struct lpm_v4 key = { .prefixlen = 32 };

		if ((void *)(ip + 1) > data_end)
			return XDP_PASS;
		__builtin_memcpy(key.addr, &ip->saddr, 4);
		if (bpf_map_lookup_elem(&pa_allow_v4, &key))
			return XDP_PASS;
		reason = bpf_map_lookup_elem(&pa_block_v4, &key);
		if (reason)
			return drop(reason);
	} else if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = l3;
		struct lpm_v6 key = { .prefixlen = 128 };

		if ((void *)(ip6 + 1) > data_end)
			return XDP_PASS;
		__builtin_memcpy(key.addr, &ip6->saddr, 16);
		if (bpf_map_lookup_elem(&pa_allow_v6, &key))
			return XDP_PASS;
		reason = bpf_map_lookup_elem(&pa_block_v6, &key);
		if (reason)
			return drop(reason);
	}
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "Apache-2.0";
