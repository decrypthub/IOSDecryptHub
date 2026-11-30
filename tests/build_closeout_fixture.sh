#!/bin/sh
# Only builds a new owned fixture; never installs or changes a phone.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${1:?pass a new output directory}
MODE=${2:-app}
case "$MODE" in app|helper) ;; *) echo 'mode must be app or helper' >&2; exit 2 ;; esac
test ! -e "$OUT" || { echo 'output collision' >&2; exit 2; }
mkdir -p "$OUT"
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
if [ "$MODE" = helper ]; then
  BUNDLE="$OUT/IDHCloseoutHelper.bundle"
  mkdir "$BUNDLE"
  xcrun --sdk iphoneos clang -bundle -arch arm64 -arch arm64e -isysroot "$SDK" -miphoneos-version-min=15.0 \
    -fobjc-arc -fblocks -O1 -Wno-deprecated-declarations \
    -DIDH_CLOSEOUT_HELPER=1 -DIDHCloseoutFixture=IDHAuthorizedKeychainCloseout20261128 \
    -framework UIKit -framework Foundation -framework Security -framework CoreGraphics \
    "$ROOT/tests/closeout_fixture.m" -o "$BUNDLE/IDHCloseoutHelper"
  cp "$ROOT/tests/closeout_helper_info.plist" "$BUNDLE/Info.plist"
  # No additional entitlement. The existing authorized host's security context stays unchanged.
  ldid -S "$BUNDLE/IDHCloseoutHelper"
  xcrun lipo -archs "$BUNDLE/IDHCloseoutHelper"
  xcrun nm -u "$BUNDLE/IDHCloseoutHelper" | grep -E 'SecItem|SHA224|SHA384|SHA1_|CCHmac'
  ldid -e "$BUNDLE/IDHCloseoutHelper"
  shasum -a 256 "$BUNDLE/IDHCloseoutHelper" "$BUNDLE/Info.plist"
  exit 0
fi
mkdir "$OUT/IDHCloseoutFixture.app"
xcrun --sdk iphoneos clang -arch arm64 -arch arm64e -isysroot "$SDK" -miphoneos-version-min=15.0 \
  -fobjc-arc -fblocks -O1 -Wno-deprecated-declarations -Wl,-no_fixup_chains \
  -framework UIKit -framework Foundation -framework Security -framework CoreGraphics \
  "$ROOT/tests/closeout_fixture.m" -o "$OUT/IDHCloseoutFixture.app/IDHCloseoutFixture"
cp "$ROOT/tests/closeout_fixture_info.plist" "$OUT/IDHCloseoutFixture.app/Info.plist"
codesign --force --sign - --identifier org.decrypthub.idhcloseout.20261128 --entitlements "$ROOT/tests/closeout_fixture_entitlements.plist" --generate-entitlement-der "$OUT/IDHCloseoutFixture.app"
xcrun lipo -archs "$OUT/IDHCloseoutFixture.app/IDHCloseoutFixture"
ldid -e "$OUT/IDHCloseoutFixture.app/IDHCloseoutFixture"
shasum -a 256 "$OUT/IDHCloseoutFixture.app/IDHCloseoutFixture" "$OUT/IDHCloseoutFixture.app/Info.plist"
