#!/usr/bin/env python3
"""Freeze source evidence for the six-symbol November candidate audit."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

FILES = '''
include/net/addrconf.h
include/net/ip_tunnels.h
include/net/net_namespace.h
include/net/udp_tunnel.h
include/linux/nodemask.h
include/linux/mmzone.h
include/linux/ipv6.h
include/linux/bpf-cgroup.h
net/bridge/br_arp_nd_proxy.c
net/bridge/Kconfig
net/core/filter.c
net/ipv4/ip_tunnel.c
net/ipv4/ip_tunnel_core.c
net/ipv4/udp_tunnel.c
net/ipv4/Kconfig
net/ipv6/addrconf_core.c
net/ipv6/af_inet6.c
net/ipv6/addrconf.c
net/ipv6/ip6_fib.c
net/ipv6/sit.c
net/ipv6/Kconfig
net/ipv6/Makefile
net/ipv6/ipv6_sockglue.c
net/ipv6/datagram.c
net/ipv6/udp.c
net/ipv6/ip6_udp_tunnel.c
net/mpls/af_mpls.c
net/mpls/Kconfig
net/netlabel/netlabel_calipso.c
net/netlabel/netlabel_cipso_v4.c
net/netlabel/netlabel_kapi.c
net/netlabel/netlabel_mgmt.c
net/netlabel/netlabel_unlabeled.c
net/netlabel/Makefile
net/tipc/udp_media.c
net/tipc/Kconfig
net/openvswitch/flow.c
net/openvswitch/flow_table.c
net/ipv4/tcp_ipv4.c
net/ipv4/udp.c
net/xfrm/xfrm_policy.c
kernel/bpf/verifier.c
net/core/pktgen.c
mm/page_alloc.c
mm/memory_hotplug.c
drivers/net/vxlan.c
drivers/net/Kconfig
'''.split()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', default='/work/cz')
    ap.add_argument('--out', required=True)
    args = ap.parse_args()
    root, out = Path(args.root), Path(args.out)
    for name in FILES:
        if not (root / name).is_file():
            ap.error('missing source: ' + str(root / name))
    out.mkdir(parents=True, exist_ok=False)
    hashes = {}
    for name in FILES:
        target = out / 'source' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(str(root / name), str(target))
        hashes[name] = hashlib.sha256(target.read_bytes()).hexdigest()
    commit = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD']).decode().strip()
    symbols = ['ipv6_stub', 'ipv6_bpf_stub', '__fib6_flush_trees',
               'node_states', 'netlabel_mgmt_protocount', 'iptun_encaps']
    cmd = ['git', '-C', str(root), 'grep', '-n']
    for sym in symbols:
        cmd.extend(['-e', sym])
    cmd.extend(['--', 'net', 'include', 'mm', 'drivers/net/vxlan.c'])
    (out / 'references.txt').write_bytes(subprocess.check_output(cmd))
    (out / 'source_manifest.json').write_text(json.dumps({
        'kernel_commit': commit, 'root': str(root), 'source_sha256': hashes,
        'collector_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'reference_command': cmd}, indent=2) + '\n')
    print('Saved {} source files from {}'.format(len(hashes), commit))


if __name__ == '__main__':
    main()
