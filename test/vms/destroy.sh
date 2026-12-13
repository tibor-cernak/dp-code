#!/usr/bin/env bash
set -euo pipefail

export LIBVIRT_DEFAULT_URI="qemu:///system"

VM_NAMES=(fedora-vm debian-vm arch-vm)

for name in "${VM_NAMES[@]}"; do
    if virsh dominfo "$name" &>/dev/null; then
        echo "==> destroying $name"
        virsh destroy "$name" &>/dev/null || true
        virsh undefine "$name" --remove-all-storage &>/dev/null || true
    else
        echo "==> $name not found, skipping"
    fi
done
