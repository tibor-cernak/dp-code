#!/usr/bin/env bash
set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEY_FILE="$BASE_DIR/ssh/vms_ed25519"
BUILD_DIR="/var/lib/libvirt/images/dp-test-vms/build"
PROBE_BIN="$BUILD_DIR/probe"

if [ "$#" -eq 0 ]; then
    echo "usage: $0 <vm-ip> [<vm-ip> ...]" >&2
    echo "find IPs via: virsh net-dhcp-leases default" >&2
    exit 1
fi

mkdir -p "$BUILD_DIR"

echo "==> building static probe binary"
(cd "$BASE_DIR/../.." && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$PROBE_BIN" ./cmd/probe)

for ip in "$@"; do
    echo "==> deploying probe to $ip"
    scp -i "$KEY_FILE" "$PROBE_BIN" "testuser@$ip:/tmp/probe"
    ssh -i "$KEY_FILE" "testuser@$ip" '
        sudo mv /tmp/probe /usr/local/bin/probe &&
        sudo chown root:root /usr/local/bin/probe &&
        { command -v restorecon &>/dev/null && sudo restorecon -v /usr/local/bin/probe || true; } &&
        sudo /usr/local/bin/probe install &&
        sudo /usr/local/bin/probe start
    '
done

echo "done."
