#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "uninstall-helper.sh must run as root: sudo bash scripts/uninstall-helper.sh" >&2
    exit 1
fi

LABEL="com.netproof.helper"
PLIST="/Library/LaunchDaemons/$LABEL.plist"

launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
rm -f "$PLIST" /usr/local/libexec/netproofd
if [[ "${1:-}" == "--remove-cli" ]]; then
    rm -f /usr/local/bin/netproof
fi
# Remove installation directories only if they are empty and not pre-existing installations.
rmdir /usr/local/libexec 2>/dev/null || true
if [[ "${1:-}" == "--remove-cli" ]]; then
    rmdir /usr/local/bin 2>/dev/null || true
fi

echo "Removed launch daemon $LABEL and helper binary."
if [[ "${1:-}" != "--remove-cli" ]]; then
    echo "Left /usr/local/bin/netproof in place. Use --remove-cli to remove it as well."
fi
