# Guarded IPv6 reader reachability test

This QEMU-only harness checks candidate reader reachability with
`CONFIG_IPV6=m` and the IPv6 module left unloaded. It builds an isolated copy
of the 4.18 source and adds compile-time guards immediately before the
candidate callbacks. A guard logs the target state and returns before the
callback or lookup, so the test does not perform the potentially unsafe
operation.

Run inside the `netdep` container:

```sh
bash /Cozart/research/netdep/reader_reachability/run.sh
```

The script requires the existing `/work/kernel-source`,
`/work/kernel-builds/netfeatures-ipv6-m`, and `/work/vxlan_root` from the
earlier kernel build. It refuses to overwrite
`/work/kernel-reader-probe-source` or `/work/kernel-builds/reader-probe`.
Results and the serial log remain under `/work/kernel-builds/reader-probe`.

With `IPV6=m`, `bridge.ko` has hard references to IPv6 module symbols such as
`ipv6_chk_addr`, and `tipc.ko` references `udp_sock_create6` and
`udp_tunnel6_xmit_skb` from the IPv6 module. The harness attempts to load both
modules and confirms they are rejected while IPv6 is absent; consequently,
neither reader can be reached in this configuration through normal module
loading. The BPF workload attaches an IPv4 cgroup-connect program that calls
`bpf_bind()` with an IPv6 sockaddr; the test-kernel guard returns
`-EOPNOTSUPP`. The workload checks that `ipv6` remains absent from
`/proc/modules`.

This demonstrates guarded BPF control-flow reachability and module-load
constraints only. It is not a test of the unguarded behavior and does not
establish that the reachable BPF candidate is a bug.
