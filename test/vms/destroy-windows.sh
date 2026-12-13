#!/usr/bin/env bash
set -euo pipefail

export LIBVIRT_DEFAULT_URI="qemu:///system"

WINDOWS_DIR="/var/lib/libvirt/images/dp-test-vms/windows"

VM_NAMES=(win10-vm-1 win10-vm-2 win11-vm-1)

for name in "${VM_NAMES[@]}"; do
    if virsh dominfo "$name" &>/dev/null; then
        echo "==> destroying $name"
        virsh destroy "$name" &>/dev/null || true
        virsh undefine "$name" --nvram &>/dev/null || true
        rm -f "$WINDOWS_DIR/$name.qcow2"
    else
        echo "==> $name not found, skipping"
    fi
done
