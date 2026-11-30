#!/bin/bash
# Build only, no SSH/install/uicache/ldid/codesign/permissions/scope mutation.
# Pass the read-only *actual baseline Host* Info.plist, not app/entitlements.plist.
set -euo pipefail
if [[ "${1:-}" == "--help" ]]; then
  printf '%s\n' 'Usage: build_host.sh ACTUAL_BASELINE_INFO_PLIST FRESH_EXTERNAL_OUTPUT_DIR' 'Output is a staging binary, not a signed/registered deployable App. Parent must decide placement/signing separately after preserving original bundle and data.'
  exit 0
fi
[[ $# == 2 || $# == 3 ]] || { echo 'Expected baseline Info.plist and fresh output directory' >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
INFO="$1"; OUT="$2"; MODE="${3:-diagnostic}"
[[ "$MODE" == diagnostic || "$MODE" == normal ]] || { echo "Mode must be diagnostic or normal" >&2; exit 2; }
DIAG=1; [[ "$MODE" == diagnostic ]] || DIAG=0
ARCH="${IDH_HOST_ARCH:-arm64}"
[[ "$ARCH" == arm64 || "$ARCH" == arm64e ]] || { echo "Invalid host architecture" >&2; exit 2; }
[[ -f "$INFO" && ! -e "$OUT" ]] || { echo 'Info missing or output already exists; nothing overwritten' >&2; exit 2; }
command -v xcrun >/dev/null || { echo 'SKIP: iPhoneOS SDK/xcrun unavailable; native build NOT RUN' >&2; exit 77; }
command -v python3 >/dev/null || { echo 'python3 required' >&2; exit 2; }
python3 - "$INFO" <<'PY'
import plistlib,sys
p=plistlib.load(open(sys.argv[1],'rb'))
assert p['CFBundleIdentifier']=='com.taisuii.cryptotesthost', 'wrong target bundle'
assert p['CFBundleExecutable']=='CryptoTestHost', 'wrong target executable'
assert p.get('CFBundleSupportedPlatforms')==['iPhoneOS'], 'actual device Info.plist required; will not silently rewrite it'
assert any('dhtest' in s.get('CFBundleURLSchemes',[]) for s in p.get('CFBundleURLTypes',[])), 'dhtest entry absent in actual baseline Info'
PY
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"; CC="$(xcrun --find clang)"
mkdir "$OUT"
cp "$INFO" "$OUT/Info.plist"
set -x
"$CC" -arch "$ARCH" -isysroot "$SDK" -miphoneos-version-min=15.0 -fobjc-arc -fblocks -ObjC -O1 -DIDH_AB_DIAGNOSTICS="$DIAG" \
  -framework UIKit -framework Foundation -framework Security -framework AdSupport -framework WebKit -framework Network \
  "$HERE/../../sim_uitest/main.m" "$HERE/IDHLanABProbe.m" -o "$OUT/CryptoTestHost"
set +x
python3 - "$OUT" <<'PY'
from pathlib import Path
import hashlib,json,sys
p=Path(sys.argv[1])
r={'status':'STAGED_NOT_SIGNED_NOT_INSTALLED','entitlementsChanged':False,'files':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in p.iterdir() if f.is_file()}}
(p/'BUILD_RESULT.json').write_text(json.dumps(r,indent=2)+'\n')
print(json.dumps(r,indent=2))
PY
