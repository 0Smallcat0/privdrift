#!/bin/bash
# Boot an mkqnximage-built QNX 8.0 x86_64 image under QEMU on a Linux/WSL host,
# headless, with user-mode networking so the host can ssh in on a local port.
#
# usage: run-qemu.sh <image-dir> <ssh-port> [start|stop|status]
#   <image-dir>  directory where `mkqnximage --type=qemu` was run (contains output/)
#   <ssh-port>   host TCP port forwarded to the guest's port 22
#
# mkqnximage's own --run expects a Linux bridge (br0/virbr0); user-mode
# networking avoids any host network configuration.
set -euo pipefail

dir=$(cd "$1" && pwd)
port=$2
action=${3:-start}
out="$dir/output"
pidfile="$out/qemu.pid"

case "$action" in
stop)
    if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
        kill "$(cat "$pidfile")"
        echo "stopped $(cat "$pidfile")"
    fi
    rm -f "$pidfile"
    exit 0
    ;;
status)
    if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
        echo running; exit 0
    fi
    echo stopped; exit 1
    ;;
esac

mac=$(sed -n "s/^OPT_MACADDR='\(.*\)'/\1/p" "$dir/local/options")
ram=$(sed -n "s/^OPT_RAM='\(.*\)'/\1/p" "$dir/local/options")
cpus=$(sed -n "s/^OPT_CPU='\(.*\)'/\1/p" "$dir/local/options")

if [ -w /dev/kvm ]; then
    accel=(-enable-kvm -cpu host)
else
    accel=(-cpu max)
fi

rm -f "$out/qemu.out"
qemu-system-x86_64 \
    -smp "${cpus:-2}" "${accel[@]}" -m "${ram:-1G}" \
    -drive file="$out/disk-qemu.vmdk",if=ide,id=drv0 \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$port"-:22 \
    -device virtio-net-pci,netdev=net0,mac="${mac:-52:54:00:12:34:56}" \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
    -kernel "$out/ifs.bin" \
    -display none -serial file:"$out/qemu.out" \
    -pidfile "$pidfile" -daemonize
echo "started pid $(cat "$pidfile"); console log: $out/qemu.out; ssh -p $port root@127.0.0.1"
