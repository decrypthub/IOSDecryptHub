"""Real IDHSessionModeEnabled source against a controlled lstat(2) seam.

Default must be enabled: only a root-owned, non-group/world-writable regular
opt-out marker disables the device recording channel. No phone or daemon is
started and the production state paths are never touched.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    print("SKIP: session mode default fixture requires macOS Foundation")
    raise SystemExit(0)

root = Path(__file__).resolve().parent.parent


def function(text, needle):
    start = text.index(needle)
    brace = text.index("{", start)
    depth = 0
    quote = False
    escape = False
    for i in range(brace, len(text)):
        c = text[i]
        if quote:
            if escape:
                escape = False
            elif c == "\\":
                escape = True
            elif c == '"':
                quote = False
            continue
        if c == '"':
            quote = True
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if not depth:
                return text[start:i + 1]
    raise AssertionError(needle)


ipc = (root / "src/session/idh_session_ipc.m").read_text(encoding="utf-8")
mode_impl = function(ipc, "BOOL IDHSessionModeEnabled(void)")

fixture = r'''#import <Foundation/Foundation.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
NSString *const IDHSessionModeDisabledPath = @"/private/var/db/idhjd-v1/disabled";
static BOOL probeExists;
static uid_t probeUid;
static mode_t probeMode;
static const char *probePath;
static int fixture_lstat(const char *path, struct stat *info) {
    probePath = path;
    if (!probeExists) { errno = ENOENT; return -1; }
    memset(info, 0, sizeof(*info));
    info->st_uid = probeUid;
    info->st_mode = probeMode;
    return 0;
}
#define lstat fixture_lstat
MODE_IMPL
#undef lstat
#define CHECK(v) do{if(!(v)){fprintf(stderr,"FAIL line%d: %s\n",__LINE__,#v);return 1;}}while(0)
int main(void){@autoreleasepool{
    probeExists=0;
    CHECK(IDHSessionModeEnabled());
    CHECK(probePath && strcmp(probePath, IDHSessionModeDisabledPath.UTF8String)==0);
    probeExists=1;probeUid=0;probeMode=S_IFREG|0600;
    CHECK(!IDHSessionModeEnabled());
    probeMode=S_IFREG|0644;CHECK(!IDHSessionModeEnabled());
    probeMode=S_IFREG|0666;CHECK(IDHSessionModeEnabled());
    probeMode=S_IFREG|0620;CHECK(IDHSessionModeEnabled());
    probeUid=501;probeMode=S_IFREG|0600;CHECK(IDHSessionModeEnabled());
    probeUid=0;probeMode=S_IFDIR|0755;CHECK(IDHSessionModeEnabled());
    probeUid=0;probeMode=S_IFLNK|0777;CHECK(IDHSessionModeEnabled());
    puts("PASS session mode: enabled by default; only a root-owned non-writable regular opt-out marker disables");
}return 0;
}
'''
fixture = fixture.replace("MODE_IMPL", mode_impl)

with tempfile.TemporaryDirectory(prefix="idh-session-mode-default-") as work:
    work = Path(work)
    source = work / "fixture.m"
    source.write_text(fixture, encoding="utf-8")
    binary = work / "test"
    command = ["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra", "-Werror",
               "-framework", "Foundation", str(source), "-o", str(binary)]
    subprocess.run(command, check=True)
    raise SystemExit(subprocess.run([str(binary)], timeout=20).returncode)
