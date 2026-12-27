#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

swift build -c release

echo "Release build complete."
echo "Release binaries:"
echo "  $ROOT/.build/release/netproof"
echo "  $ROOT/.build/release/netproofd"
echo "  $ROOT/.build/release/NetProofGUI"
echo
echo "Next steps:"
echo "  CLI:            sudo $ROOT/.build/release/netproof list"
echo "  GUI app bundle: bash $ROOT/scripts/build-gui-app.sh"
echo "  Root helper:    sudo bash $ROOT/scripts/install-helper.sh"
