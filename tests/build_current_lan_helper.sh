#!/bin/sh
# Build an explicit owned-host test bundle. Never installs, launches or signs a host App.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${1:?pass a fresh output directory}
test ! -e "$OUT" || { echo 'output collision' >&2; exit 2; }
B="$OUT/IDHOwnedLAN20261129.bundle"
mkdir -p "$B"
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
xcrun --sdk iphoneos clang -bundle -arch arm64 -arch arm64e -isysroot "$SDK" -miphoneos-version-min=15.0 \
  -fobjc-arc -fblocks -O1 -Wno-deprecated-declarations -Wl,-no_fixup_chains \
  -DIDH_CLOSEOUT_HELPER=1 -DIDHCloseoutFixture=IDHCurrentOwnedKeychain20261129 \
  -framework UIKit -framework Foundation -framework Security -framework CoreGraphics \
  "$ROOT/tests/closeout_fixture.m" "$ROOT/tests/current_lan_acceptance.m" "$ROOT/tests/network_owned_fixture.m" \
  -o "$B/IDHOwnedLAN20261129"
cat > "$B/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.decrypthub.ownedlan.20261129</string>
<key>CFBundleExecutable</key><string>IDHOwnedLAN20261129</string>
<key>CFBundlePackageType</key><string>BNDL</string>
</dict></plist>
PLIST
ldid -S "$B/IDHOwnedLAN20261129"
xcrun lipo -archs "$B/IDHOwnedLAN20261129"
ldid -e "$B/IDHOwnedLAN20261129"
shasum -a 256 "$B/IDHOwnedLAN20261129" "$B/Info.plist"
