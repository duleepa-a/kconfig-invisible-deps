#!/bin/bash
set -euo pipefail

source=/work/kernel-reader-probe-source
output=/work/kernel-builds/reader-probe
baseline=/work/kernel-builds/netfeatures-ipv6-m
assets=/Cozart/research/netdep/reader_reachability
root="$output/root"
release=4.18.20-reader-probe

if [[ -e "$source" || -e "$output" ]]; then
	echo "Refusing to overwrite an existing reader-probe source or output tree." >&2
	exit 2
fi

git clone --shared /work/kernel-source "$source"
cp /work/kernel-source/debian/scripts/retpoline-extract-one \
	"$source/scripts/ubuntu-retpoline-extract-one"
git -C "$source" apply --unidiff-zero "$assets/reader-probe.patch"
mkdir -p "$output"
cp "$baseline/.config" "$output/.config"
make -s -C "$source" O="$output" olddefconfig

for setting in \
	CONFIG_BRIDGE=m CONFIG_CGROUP_BPF=y CONFIG_BPF_SYSCALL=y \
	CONFIG_INET=y CONFIG_TIPC=m CONFIG_TIPC_MEDIA_UDP=y CONFIG_IPV6=m; do
	grep -qx "$setting" "$output/.config" || {
		echo "Required config missing after olddefconfig: $setting" >&2
		exit 1
	}
done

make -C "$source" O="$output" -j4 \
	KCFLAGS=-DCOZART_READER_PROBE LOCALVERSION=-reader-probe \
	bzImage > "$output/kernel.log" 2>&1 || {
	tail -n 80 "$output/kernel.log" >&2
	exit 1
}

make -C "$source" O="$output" -j1 \
	KBUILD_MODPOST_WARN=1 \
	KCFLAGS=-DCOZART_READER_PROBE LOCALVERSION=-reader-probe \
	net/bridge/bridge.ko net/tipc/tipc.ko \
	net/ipv4/udp_tunnel.ko \
	net/llc/llc.ko net/802/stp.ko \
	> "$output/build.log" 2>&1 || {
	tail -n 80 "$output/build.log" >&2
	exit 1
}

mkdir -p "$root/bin" "$root/dev" "$root/proc" "$root/sys" \
	"$root/sbin" \
	"$root/lib/modules/$release/net/bridge" \
	"$root/lib/modules/$release/net/ipv4" \
	"$root/lib/modules/$release/net/tipc" \
	"$root/lib/modules/$release/net/llc" \
	"$root/lib/modules/$release/net/802"
cp /work/vxlan_root/bin/busybox "$root/bin/busybox"
for applet in sh mount mkdir cat dmesg ifconfig insmod poweroff grep; do
	ln -s busybox "$root/bin/$applet"
done
cp "$output/net/bridge/bridge.ko" \
	"$root/lib/modules/$release/net/bridge/bridge.ko"
cp "$output/net/ipv4/udp_tunnel.ko" \
	"$root/lib/modules/$release/net/ipv4/udp_tunnel.ko"
cp "$output/net/tipc/tipc.ko" \
	"$root/lib/modules/$release/net/tipc/tipc.ko"
cp "$output/net/llc/llc.ko" "$root/lib/modules/$release/net/llc/llc.ko"
cp "$output/net/802/stp.ko" "$root/lib/modules/$release/net/802/stp.ko"

gcc -O2 -Wall -Wextra -static -I"$source/include/uapi" \
	-I"$source/include" "$assets/bpf_bind_probe.c" \
	-o "$root/sbin/bpf_bind_probe"
cp "$assets/init" "$root/init"
chmod 0755 "$root/init" "$root/sbin/bpf_bind_probe"
mknod -m 600 "$root/dev/console" c 5 1
mknod -m 666 "$root/dev/null" c 1 3
mknod -m 666 "$root/dev/tty" c 5 0

(cd "$root" && find . -print0 | cpio --null -o -H newc 2>/dev/null \
	| gzip -1 > "$output/initramfs.cpio.gz")

set +e
timeout --signal=TERM --kill-after=5 90 \
	qemu-system-x86_64 -accel tcg -m 768M -smp 2 \
	-kernel "$output/arch/x86/boot/bzImage" \
	-initrd "$output/initramfs.cpio.gz" \
	-append "console=ttyS0 rdinit=/init panic=1" \
	-nographic -no-reboot -monitor none \
	-serial "file:$output/serial.log" -vga none \
	> "$output/qemu.log" 2>&1
qemu_status=$?
set -e

cat "$output/serial.log"
if [[ $qemu_status -ne 0 ]]; then
	echo "QEMU exited with status $qemu_status; see $output/qemu.log" >&2
	exit 1
fi

for marker in \
	"BRIDGE_BLOCKED_NO_IPV6_MODULE" \
	"TIPC_BLOCKED_NO_IPV6_MODULE" \
	"COZART_READER_PROBE: bpf_bind AF_INET6 branch reached; ipv6_bpf_stub=missing" \
	"BPF_GUARDED_PROBE_REACHED"; do
	grep -Fq "$marker" "$output/serial.log" || {
		echo "Missing expected guest marker: $marker" >&2
		exit 1
	}
done

echo "PASS: BPF reader was reached; Bridge and TIPC were blocked by unloaded IPv6 module dependencies."
