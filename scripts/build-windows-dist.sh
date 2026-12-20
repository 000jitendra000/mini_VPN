#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Building Windows release binaries (x86_64-pc-windows-gnu)..."
cargo build --offline --release --target x86_64-pc-windows-gnu --bin tiny-vpn
cargo build --offline --release --features gui --target x86_64-pc-windows-gnu --bin tiny-vpn-gui

DIST_WIN="$ROOT_DIR/dist/windows"
DIST_ISO="$ROOT_DIR/dist/iso"
rm -rf "$DIST_WIN" "$DIST_ISO"
mkdir -p "$DIST_WIN" "$DIST_ISO"

cp "target/x86_64-pc-windows-gnu/release/tiny-vpn-gui.exe" "$DIST_WIN/"
cp "target/x86_64-pc-windows-gnu/release/tiny-vpn.exe" "$DIST_WIN/"

cat > "$DIST_WIN/README.txt" <<'EOF'
TinyVPN for Windows — Quick Start Guide
=======================================

1. Install & Launch
   Double-click TinyVPN-Setup.exe (or run TinyVPN from your Desktop / Start Menu).
   Approve the Windows Administrator (UAC) prompt so TinyVPN can create the
   virtual Wintun network adapter and configure VPN routing.

2. Share Your Network (Host)
   - Open TinyVPN -> click "Start Hosting".
   - Click "Copy Offer" and send the tvpn2o:... code to your peer.
   - When your peer sends back their tvpn2a:... reply code, paste it into
     Step 2 and click "Connect Peer".

3. Connect to a Host (Join)
   - Open TinyVPN -> switch to "Join (Connect)".
   - Paste your host's tvpn2o:... offer code and click "Connect".
   - Click "Copy Reply Code" and send the tvpn2a:... code back to the host.
EOF

echo "==> Building NSIS installer (dist/TinyVPN-Setup.exe)..."
makensis "$ROOT_DIR/packaging/windows/tinyvpn.nsi"

echo "==> Creating mountable Windows ISO (dist/TinyVPN-Windows.iso)..."
cp "$ROOT_DIR/dist/TinyVPN-Setup.exe" "$DIST_ISO/"
cp "$DIST_WIN/README.txt" "$DIST_ISO/"
cp "$ROOT_DIR/assets/tiny-vpn.ico" "$DIST_ISO/"

cat > "$DIST_ISO/autorun.inf" <<'EOF'
[autorun]
ICON=tiny-vpn.ico
LABEL=TinyVPN Installer
EOF

xorriso -as mkisofs -R -J -V "TINYVPN" -o "$ROOT_DIR/dist/TinyVPN-Windows.iso" "$DIST_ISO"

echo "==> Artifacts generated:"
ls -lh "$DIST_WIN/tiny-vpn-gui.exe" "$DIST_WIN/tiny-vpn.exe" "$ROOT_DIR/dist/TinyVPN-Setup.exe" "$ROOT_DIR/dist/TinyVPN-Windows.iso"
