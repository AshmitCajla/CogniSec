// SPDX-License-Identifier: GPL-2.0
// CogniSecure XDP fast-path: drop packets from blocklisted source IPs at the earliest point in
// the kernel network stack (the driver's RX path), before any socket buffer is allocated. This is
// the line-rate enforcement path: the ML/deterministic control plane decides *which* IPs to block
// and writes them into the `blocklist` map; this program enforces that decision per packet in a
// few nanoseconds, with zero userspace involvement on the hot path.
//
// This is a working scaffold (IPv4, source-IP drop with a hit counter). Production extensions:
// IPv6, 5-tuple keys, per-rule TTL via a timestamp value + an eviction task, and XDP_TX redirect
// for a bump-in-the-wire gateway. Compiled and loaded by ngfw/dataplane/xdp_loader.py (bcc), or
// standalone with clang/libbpf.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>

struct rule_stat {
    __u64 packets;
    __u64 bytes;
};

// Source IPv4 (network byte order) -> hit stats. LRU so a flood of distinct spoofed sources can
// never exhaust kernel memory; genuinely-blocked talkers stay resident because they keep hitting.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1048576);
    __type(key, __u32);
    __type(value, struct rule_stat);
} blocklist SEC(".maps");

// Global counters: [0] = total packets seen, [1] = packets dropped.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} counters SEC(".maps");

static __always_inline void bump(__u32 idx)
{
    __u64 *c = bpf_map_lookup_elem(&counters, &idx);
    if (c)
        __sync_fetch_and_add(c, 1);
}

SEC("xdp")
int cognisecure_drop(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    bump(0); // total

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;
    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS; // IPv6/ARP/etc. pass through (scaffold is IPv4-only)

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    __u32 saddr = ip->saddr; // network byte order; loader writes keys the same way
    struct rule_stat *st = bpf_map_lookup_elem(&blocklist, &saddr);
    if (st) {
        __sync_fetch_and_add(&st->packets, 1);
        __sync_fetch_and_add(&st->bytes, (__u64)(data_end - data));
        bump(1); // dropped
        return XDP_DROP;
    }
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
