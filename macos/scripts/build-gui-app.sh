#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

swift build -c release --product NetProofGUI

APP="$ROOT/dist/NetProof.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$ROOT/.build/release/NetProofGUI" "$APP/Contents/MacOS/NetProofGUI"
chmod 0755 "$APP/Contents/MacOS/NetProofGUI"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>NetProof</string>
    <key>CFBundleExecutable</key>
    <string>NetProofGUI</string>
    <key>CFBundleIdentifier</key>
    <string>org.netproof.gui</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>NetProof</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.4.0</string>
    <key>CFBundleVersion</key>
    <string>4</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
PLIST

/usr/bin/plutil -lint "$APP/Contents/Info.plist" >/dev/null

if command -v codesign >/dev/null 2>&1; then
    codesign --force --deep --sign - "$APP"
    echo "Ad-hoc signed: $APP"
    echo "For distribution, replace the ad-hoc signature with a Developer ID signature and notarize the app."
else
    echo "codesign not found; app left unsigned: $APP"
fi

echo "GUI app bundle: $APP"
echo "The GUI requires the root helper: sudo bash $ROOT/scripts/install-helper.sh"
