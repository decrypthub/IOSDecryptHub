#!/usr/bin/env python3
"""Package only the signed files of the owned closeout fixture, without metadata."""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import stat
import subprocess
import tarfile

BUNDLE = "org.decrypthub.idhcloseout.20261128"
FILES = ("IDHCloseoutFixture", "Info.plist", "_CodeSignature/CodeResources")
MEMBERS = ("IDHCloseoutFixture", "Info.plist", "_CodeSignature", "_CodeSignature/CodeResources")
MODES = {"IDHCloseoutFixture": 0o755, "Info.plist": 0o644,
         "_CodeSignature": 0o755, "_CodeSignature/CodeResources": 0o644}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    app = args.app.resolve(strict=True)
    output = args.output.resolve()
    if output.exists():
        parser.error("output must be a fresh directory")
    actual = {str(p.relative_to(app)) for p in app.rglob("*")}
    if actual != set(MEMBERS) or any(p.is_symlink() for p in app.rglob("*")):
        parser.error("expected exactly three signed files and _CodeSignature; reject AppleDouble, extras and symlinks")
    info = plistlib.loads((app / "Info.plist").read_bytes())
    if info.get("CFBundleIdentifier") != BUNDLE or info.get("CFBundleExecutable") != FILES[0]:
        parser.error("this tool is restricted to the owned closeout fixture")
    if info.get("MinimumOSVersion") != "15.0":
        parser.error("expected the current fixture minimum iOS 15.0")
    for name, mode in MODES.items():
        if stat.S_IMODE((app / name).stat().st_mode) != mode:
            parser.error("unexpected source mode for " + name)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", "--verbose=4", str(app)], check=True)
    result = subprocess.run(["codesign", "--display", "--entitlements", ":-", str(app)],
                            check=True, capture_output=True)
    raw = result.stdout
    start = raw.find(b"<?xml")
    if start < 0:
        parser.error("cannot verify normal-sandbox signing entitlements")
    entitlements = plistlib.loads(raw[start:])
    forbidden = {"platform-application", "com.apple.private.security.no-sandbox",
                 "com.apple.private.security.no-container", "com.apple.private.security.container-required"}
    if forbidden.intersection(entitlements):
        parser.error("privileged or sandbox-override entitlement rejected")
    expected = {"application-identifier": BUNDLE, "keychain-access-groups": [BUNDLE]}
    if entitlements != expected:
        parser.error("expected the unchanged owned-fixture signing entitlement set")
    output.mkdir(parents=True)
    archive = output / "payload.tar"
    with tarfile.open(archive, "w", format=tarfile.USTAR_FORMAT) as tar:
        for name in MEMBERS:
            source = app / name
            member = tarfile.TarInfo(name)
            member.mode = MODES[name]
            member.uid = member.gid = 0
            member.uname = member.gname = ""
            member.mtime = 0
            if source.is_dir():
                member.type = tarfile.DIRTYPE
                tar.addfile(member)
            else:
                member.size = source.stat().st_size
                with source.open("rb") as stream:
                    tar.addfile(member, stream)
    files = {name: digest(app / name) for name in FILES}
    (output / "files.sha256").write_text("".join(f"{files[name]}  {name}\n" for name in FILES), encoding="ascii")
    (output / "payload.sha256").write_text(digest(archive) + "  payload.tar\n", encoding="ascii")
    (output / "bundle-id").write_text(BUNDLE + "\n", encoding="ascii")
    manifest = {"bundle": BUNDLE, "source": str(app), "minimumOS": "15.0", "files": files,
                "archiveSHA256": digest(archive), "entitlementsUnchanged": entitlements,
                "metadata": "USTAR, no xattrs/AppleDouble; code bytes and signing metadata unchanged"}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
