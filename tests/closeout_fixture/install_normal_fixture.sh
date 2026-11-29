#!/bin/sh
# Run on the bound rootless phone after the caller stopped ONLY this fixture.
# Does not stop/launch processes, re-sign, chmod/chown, touch Keychain or services.
set -eu
APP=/var/jb/Applications/IDHCloseoutFixture20261128v2.app
BUNDLE=org.decrypthub.idhcloseout.20261128
SUFFIX=/IDHCloseoutFixture20261128v2.app/IDHCloseoutFixture
if [ "$#" -ne 1 ]; then echo "usage: sh install_normal_fixture.sh PACKAGE_DIR" >&2; exit 64; fi
PACKAGE=$(cd "$1" && pwd -P)
[ "$(id -u)" = 0 ] || { echo "existing rootless application install requires root" >&2; exit 77; }
[ "$(cat "$PACKAGE/bundle-id")" = "$BUNDLE" ] || { echo "wrong fixture bundle" >&2; exit 65; }
[ -d "$APP" ] && [ ! -L "$APP" ] || { echo "expected existing owned fixture directory" >&2; exit 65; }
if ps -A -o args | grep -F "$SUFFIX" | grep -v grep >/dev/null; then
    echo "fixture is running; stop ONLY the owned bundle through the authorized launcher first" >&2
    exit 75
fi
EXPECTED='IDHCloseoutFixture
Info.plist
_CodeSignature/
_CodeSignature/CodeResources'
[ "$(tar -tf "$PACKAGE/payload.tar")" = "$EXPECTED" ] || { echo "unexpected archive members" >&2; exit 65; }
[ "$(sed -n 's/^[0-9a-f]*  //p' "$PACKAGE/files.sha256")" = 'IDHCloseoutFixture
Info.plist
_CodeSignature/CodeResources' ] || { echo "unexpected hash manifest paths" >&2; exit 65; }
[ "$(sed -n 's/^[0-9a-f]*  //p' "$PACKAGE/payload.sha256")" = payload.tar ] || exit 65
(cd "$PACKAGE" && sha256sum -c payload.sha256)
WORK=$(mktemp -d /tmp/idh-closeout-normal-install.XXXXXX)
printf '%s\n' "$WORK" > "$PACKAGE/last-install-workdir"
mkdir "$WORK/stage"
tar -xpf "$PACKAGE/payload.tar" -C "$WORK/stage"
(cd "$WORK/stage" && sha256sum -c "$PACKAGE/files.sha256")
# Preserve the observed boundary: directories/executable 0755, resources 0644,
# all code files owned 0:0. Reject rather than repair an unexpected permission.
mode_of() { stat -c '%u:%g:%a' "$1" 2>/dev/null || stat -f '%u:%g:%Lp' "$1"; }
for ROOT in "$APP" "$WORK/stage"; do
    [ "$(mode_of "$ROOT/_CodeSignature")" = 0:0:755 ] || exit 65
    [ "$(mode_of "$ROOT/IDHCloseoutFixture")" = 0:0:755 ] || exit 65
    [ "$(mode_of "$ROOT/Info.plist")" = 0:0:644 ] || exit 65
    [ "$(mode_of "$ROOT/_CodeSignature/CodeResources")" = 0:0:644 ] || exit 65
    for FILE in IDHCloseoutFixture Info.plist _CodeSignature _CodeSignature/CodeResources; do
        [ ! -L "$ROOT/$FILE" ] || exit 65
    done
done
[ "$(mode_of "$APP")" = 0:0:755 ] || exit 65
# No global cache or unknown resource deletion. Only known stale AppleDouble is
# quarantined, never removed; all other extra signed resources abort preflight.
find "$APP" -mindepth 1 | while IFS= read -r FILE; do
    [ ! -L "$FILE" ] || { echo "unexpected fixture symlink: $FILE" >&2; exit 65; }
    case "$FILE" in
        "$APP/IDHCloseoutFixture"|"$APP/Info.plist"|"$APP/_CodeSignature"|"$APP/_CodeSignature/CodeResources"|"$APP/._IDHCloseoutFixture") ;;
        *) echo "unexpected fixture resource: $FILE" >&2; exit 65 ;;
    esac
done
tar -cf "$WORK/before.tar" -C "$APP" .
(cd "$APP" && sha256sum IDHCloseoutFixture Info.plist _CodeSignature/CodeResources) > "$WORK/before.sha256"
if [ -f "$APP/._IDHCloseoutFixture" ]; then
    mv "$APP/._IDHCloseoutFixture" "$WORK/stale-AppleDouble"
fi
tar -xpf "$PACKAGE/payload.tar" -C "$APP"
(cd "$APP" && sha256sum -c "$PACKAGE/files.sha256")
uicache -p "$APP"
printf 'INSTALLED bundle=%s backup=%s\n' "$BUNDLE" "$WORK"
printf 'Caller must launch only %s and verify frontmost; this script does not claim launch success.\n' "$BUNDLE"
