#!/usr/bin/env bash
set -euo pipefail

export LIBVIRT_DEFAULT_URI="qemu:///system"

VM_STATE_DIR="/var/lib/libvirt/images/dp-test-vms"
IMAGES_DIR="$VM_STATE_DIR/images"
WINDOWS_DIR="$VM_STATE_DIR/windows"

mkdir -p "$WINDOWS_DIR"

# name|iso_file|unattend_iso_file|os_variant|tpm(yes/no)
VMS=(
    "win10-vm-1|win10-noprompt.iso|win10-unattend.iso|win10|no"
    "win10-vm-2|win10-noprompt.iso|win10-unattend.iso|win10|no"
    "win11-vm-1|win11-noprompt.iso|win11-unattend.iso|win11|yes"
)

for entry in "${VMS[@]}"; do
    IFS='|' read -r name iso_file unattend_file os_variant tpm <<< "$entry"

    iso_path="$IMAGES_DIR/$iso_file"
    unattend_path="$IMAGES_DIR/$unattend_file"

    if [ ! -f "$iso_path" ]; then
        echo "==> skipping $name: $iso_file not found in $IMAGES_DIR (download manually from Microsoft)"
        continue
    fi
    if [ ! -f "$unattend_path" ]; then
        echo "==> skipping $name: $unattend_file not found in $IMAGES_DIR (generate via https://schneegans.de/windows/unattend-generator/)"
        continue
    fi

    # unlike the Linux fleet's provision.sh, this does NOT always
    # destroy+recreate: a Windows install takes 15-30+ min, so re-running
    # this script should only create what's missing, not blow away VMs
    # that already exist and are working. Use destroy-windows.sh first if
    # you actually want to reset a specific one.
    if virsh dominfo "$name" &>/dev/null; then
        echo "==> $name already exists, skipping"
        continue
    fi

    echo "==> creating VM $name"

    # own OS disk only; never touch anything under $IMAGES_DIR
    disk_path="$WINDOWS_DIR/$name.qcow2"
    rm -f "$disk_path"

    # boot.order: DISK FIRST, then the install ISO. The disk starts empty,
    # so UEFI finds no bootable OS there on the first boot and automatically
    # falls through to the CD - that's what gets Setup started unattended.
    # But once Windows writes a boot loader to disk, every later reboot
    # during install succeeds from disk first and never touches the CD
    # again. Getting this backwards (CD before disk) causes an infinite
    # reinstall loop with the no-prompt ISOs below: efisys_noprompt.bin
    # boots the CD unconditionally with no fall-through-on-timeout, so if
    # the CD outranks the disk, every mid-install reboot restarts Setup
    # from scratch instead of continuing on disk.
    extra_args=()
    if [ "$tpm" = "yes" ]; then
        # real TPM 2.0 + Secure Boot (with Microsoft's keys actually
        # enrolled, not just the check turned on) rather than bypassing
        # Windows 11's requirements check - see README "Windows VMs"
        extra_args+=(
            --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb
            --boot uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=yes,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=yes
        )
    else
        extra_args+=(--boot uefi)
    fi

    virt-install \
        --name "$name" \
        --memory 4096 \
        --vcpus 2 \
        --disk path="$disk_path",size=64,bus=sata,boot.order=1 \
        --disk "$iso_path",device=cdrom,boot.order=2 \
        --disk "$unattend_path",device=cdrom \
        --os-variant "$os_variant" \
        --network network=default,model=e1000e \
        --noautoconsole \
        "${extra_args[@]}"

    echo "==> $name created"
done

echo "done."
