#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "install-helper.sh must run as root: sudo bash scripts/install-helper.sh" >&2
    exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="$ROOT/.build/release/netproof"
HELPER="$ROOT/.build/release/netproofd"
LABEL="com.netproof.helper"
PLIST="/Library/LaunchDaemons/$LABEL.plist"

if [[ ! -x "$CLI" || ! -x "$HELPER" ]]; then
    echo "Release binaries not found. Run bash scripts/build.sh first (as your normal user)." >&2
    exit 1
fi

install -d -m 0755 -o root -g wheel /usr/local/libexec /usr/local/bin
install -m 0755 -o root -g wheel "$HELPER" /usr/local/libexec/netproofd
install -m 0755 -o root -g wheel "$CLI" /usr/local/bin/netproof

TMP_PLIST="$(mktemp)"
trap 'rm -f "$TMP_PLIST"' EXIT
cat > "$TMP_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$LABEL</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/libexec/netproofd</string>
    </array>
    <key>MachServices</key>
    <dict>
        <key>$LABEL</key>
        <true/>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
PLIST
/usr/bin/plutil -lint "$TMP_PLIST" >/dev/null
install -m 0644 -o root -g wheel "$TMP_PLIST" "$PLIST"

launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
# launchd can report EIO if bootstrap races the asynchronous bootout, so wait until the old job is gone.
for _ in 1 2 3 4 5 6 7 8 9 10; do
    if ! launchctl print "system/$LABEL" >/dev/null 2>&1; then break; fi
    sleep 0.3
done
launchctl bootstrap system "$PLIST"
launchctl enable "system/$LABEL" >/dev/null 2>&1 || true

echo "Installed /usr/local/bin/netproof"
echo "Installed /usr/local/libexec/netproofd"
echo "Installed $PLIST"
if launchctl print "system/$LABEL" >/dev/null 2>&1; then
    echo "Root helper is running: system/$LABEL"
else
    echo "Root helper was loaded but is not reporting as running. Check: launchctl print system/$LABEL" >&2
    exit 1
fi
