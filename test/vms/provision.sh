#!/usr/bin/env bash
set -euo pipefail

export LIBVIRT_DEFAULT_URI="qemu:///system"

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VM_STATE_DIR="/var/lib/libvirt/images/dp-test-vms"
IMAGES_DIR="$VM_STATE_DIR/images"
OVERLAYS_DIR="$VM_STATE_DIR/overlays"
BUILD_DIR="$VM_STATE_DIR/build"
SSH_DIR="$BASE_DIR/ssh"
KEY_FILE="$SSH_DIR/vms_ed25519"

mkdir -p "$IMAGES_DIR" "$OVERLAYS_DIR" "$BUILD_DIR" "$SSH_DIR"

if [ ! -f "$KEY_FILE" ]; then
    ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -C "dp-test-vms"
fi
SSH_PUBKEY="$(cat "$KEY_FILE.pub")"

# name|image_url|image_file|os_variant
VMS=(
    "fedora-vm|https://download.fedoraproject.org/pub/fedora/linux/releases/42/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-42-1.1.x86_64.qcow2|fedora42-cloud.qcow2|generic"
    "debian-vm|https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-generic-amd64.qcow2|debian12-cloud.qcow2|generic"
    "arch-vm|https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2|archlinux-cloud.qcow2|generic"
)

for entry in "${VMS[@]}"; do
    IFS='|' read -r name url image_file os_variant <<< "$entry"

    image_path="$IMAGES_DIR/$image_file"
    if [ ! -f "$image_path" ]; then
        echo "==> downloading $image_file"
        curl -L -o "$image_path.tmp" "$url"
        mv "$image_path.tmp" "$image_path"
    fi

    echo "==> resetting VM $name"
    if virsh dominfo "$name" &>/dev/null; then
        virsh destroy "$name" &>/dev/null || true
        virsh undefine "$name" --remove-all-storage &>/dev/null || true
    fi

    vm_build_dir="$BUILD_DIR/$name"
    mkdir -p "$vm_build_dir"
    sed -e "s/\${HOSTNAME}/$name/g" -e "s#\${SSH_PUBKEY}#$SSH_PUBKEY#g" \
        "$BASE_DIR/cloud-init/user-data.tmpl" > "$vm_build_dir/user-data"
    sed -e "s/\${HOSTNAME}/$name/g" \
        "$BASE_DIR/cloud-init/meta-data.tmpl" > "$vm_build_dir/meta-data"

    cloud-localds "$vm_build_dir/seed.iso" "$vm_build_dir/user-data" "$vm_build_dir/meta-data"

    overlay_path="$OVERLAYS_DIR/$name.qcow2"
    qemu-img create -f qcow2 -F qcow2 -b "$image_path" "$overlay_path" 8G

    virt-install \
        --name "$name" \
        --memory 1024 \
        --vcpus 1 \
        --disk "$overlay_path",bus=virtio \
        --disk "$vm_build_dir/seed.iso",device=cdrom \
        --os-variant "$os_variant" \
        --network network=default,model=virtio \
        --graphics none \
        --console pty,target_type=serial \
        --import \
        --noautoconsole

    echo "==> $name created"
done

echo "done. SSH in with: ssh -i $KEY_FILE testuser@<ip>"
echo "find IPs via: virsh net-dhcp-leases default"
