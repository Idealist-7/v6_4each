#!/bin/bash
# Build a native macOS .app. The window is system WebKit (WKWebView), and the
# page is the same local console the process serves on 127.0.0.1.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:-"$root/dist/v6_4Each.app"}"
mkdir -p "$out/Contents/MacOS" "$out/Contents/Resources"
cp "$root/packaging/macos/Info.plist" "$out/Contents/Info.plist"
cp "$root/packaging/macos/AppIcon.icns" "$out/Contents/Resources/AppIcon.icns"

cd "$root"
CGO_ENABLED=1 go build -o "$out/Contents/MacOS/v6lan" ./cmd/v6lan
CGO_ENABLED=1 go build -o "$root/v6lan" ./cmd/v6lan
chmod +x "$out/Contents/MacOS/v6lan" "$root/v6lan"

if command -v codesign >/dev/null 2>&1; then
	codesign --force --sign - "$out" >/dev/null
fi

# The bundle directory keeps its old date when files are replaced in place.
# Launch Services then keeps serving the icon it cached for that bundle.
touch "$out" "$out/Contents" "$out/Contents/Info.plist"
lsregister="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
if [ -x "$lsregister" ]; then
	"$lsregister" -f "$out" >/dev/null 2>&1 || true
fi

echo "built $out"
echo "built $root/v6lan"
