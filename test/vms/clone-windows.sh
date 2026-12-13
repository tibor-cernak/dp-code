#!/usr/bin/env bash
set -euo pipefail

export LIBVIRT_DEFAULT_URI="qemu:///system"

BASE_VM="win10-vm-1"
BASE_DISK="/var/lib/libvirt/images/dp-test-vms/windows/win10-vm-1.qcow2"
CLONES_DIR="/var/lib/libvirt/images/dp-test-vms/windows/clones"
COUNT="${1:-5}"

if [ "$(virsh domstate "$BASE_VM" 2>/dev/null)" != "shut off" ]; then
    echo "ERROR: $BASE_VM must be shut off before cloning - it's the backing file," >&2
    echo "and must not be running (and writing to its own disk) while clones read from it." >&2
    exit 1
fi

sudo mkdir -p "$CLONES_DIR"

for i in $(seq 1 "$COUNT"); do
    name="win10-clone-$i"
    overlay="$CLONES_DIR/$name.qcow2"

    if virsh dominfo "$name" &>/dev/null; then
        echo "==> $name already exists, skipping"
        continue
    fi

    echo "==> creating overlay for $name"
    sudo qemu-img create -f qcow2 -F qcow2 -b "$BASE_DISK" "$overlay"
    sudo chown qemu:qemu "$overlay"

    virt-install \
        --name "$name" \
        --memory 2048 \
        --vcpus 1 \
        --disk "$overlay",bus=sata \
        --os-variant win10 \
        --network network=default,model=e1000e \
        --boot uefi \
        --import \
        --noautoconsole

    echo "==> $name created"
done

echo "done. find IPs via: virsh net-dhcp-leases default"
