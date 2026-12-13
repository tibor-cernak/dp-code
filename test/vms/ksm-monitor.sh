#!/usr/bin/env bash
watch -n5 '
free -h
echo "--- KSM ---"
for f in pages_shared pages_sharing pages_unshared pages_volatile; do
    printf "%-16s " "$f"
    cat /sys/kernel/mm/ksm/$f
done
echo "--- running windows clones ---"
virsh --connect qemu:///system list --name 2>/dev/null | grep win10-clone || true
'
