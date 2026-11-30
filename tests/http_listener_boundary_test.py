"""Fail-closed source gate for the two listener owners; not a network/device test.

The architecture gate also runs --self-test: each mutation lives in a temporary
copy and must fail this same checker. Production sources are never changed.
"""
import argparse
from pathlib import Path
import re
import tempfile


AGENT = "src/server/http_server.m"
DAEMON = "daemon/idhjd.m"
LISTENER = "daemon/idh_http_listener.inc.m"
SERVICE = "daemon/idh_session_service.m"
FILES = (AGENT, DAEMON, LISTENER, SERVICE)


def code(text):
    # Strip comments, not quoted strings (which can themselves contain //).
    tokens = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*.*?\*/'
    return re.sub(tokens, lambda m: " " if m[0].startswith(("//", "/*")) else m[0],
                  text, flags=re.S)


def compact(text):
    return re.sub(r"\s+", "", text)


def body(text, signature):
    """Extract one named implementation, so a dead literal cannot satisfy it."""
    matches = list(re.finditer(signature + r"\s*\{", text))
    if len(matches) != 1:
        return ""
    start = matches[0].end()
    depth = 1
    # Braces inside strings must not affect implementation nesting.
    for token in re.finditer(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]', text[start:]):
        if token[0] == "{":
            depth += 1
        elif token[0] == "}":
            depth -= 1
            if depth == 0:
                return text[start:start + token.start()]
    return ""


def failures(root):
    sources = {p: code((root / p).read_text(encoding="utf-8")) for p in FILES}
    agent, daemon, listener, service = (sources[p] for p in FILES)
    bind = compact(body(agent, r"static\s+int\s+try_bind\(uint16_t\s+port\)"))
    mode = compact(body(agent, r"static\s+BOOL\s+dh_listen_remote_enabled\(void\)"))
    opening = compact(body(listener, r"-\s*\(int\)openListenerRemote:\(BOOL\)remote"))
    change = compact(body(listener, r"-\s*\(NSDictionary\s*\*\)changeRemote:\(BOOL\)remote"))
    checks = {
        "Agent try_bind assigns only loopback to the actual bound address":
            re.findall(r"addr\.sin_addr\.s_addr=([^;]+);", bind) == ["htonl(INADDR_LOOPBACK)"]
            and "bind(fd,(structsockaddr*)&addr,sizeof(addr))" in bind,
        "Agent cannot open an ANY listener or consult the daemon LAN marker":
            "INADDR_ANY" not in agent and "IDHSessionRemotePath" not in agent,
        "Agent listen reporting is permanently local": mode == "returnNO;",
        "daemon bootstrap reads the explicit saved LAN intent":
            "[httpsetRemote:access(IDHSessionRemotePath.fileSystemRepresentation,F_OK)==0]" in compact(daemon),
        "daemon forwards both switch values unchanged to the listener":
            "service.remoteListenChange=^NSDictionary*(BOOLenabled){return[httpsetRemote:enabled];};" in compact(daemon),
        "daemon binds ANY only on remote=true and loopback on false":
            re.findall(r"\.sin_addr\.s_addr=([^;}]+)", opening) == ["htonl(remote?INADDR_ANY:INADDR_LOOPBACK)"]
            and "bind(fd,(void*)&address,sizeof(address))" in opening,
        "daemon OFF disconnects remote clients and rebinds using the requested value":
            "[selfcloseListenerDisconnectRemote:!remote]" in change
            and "[selfopenListenerRemote:remote]" in change,
        "failed daemon ON resets desired state and falls back only to loopback":
            "_desired=NO;" in change and "if(!_cancelled&&remote)[selfopenListenerRemote:NO];" in change,
        "explicit set_remote_listen validates and forwards enabled, storage failure closes LAN":
            'if([actionisEqualToString:@"set_remote_listen"]){NSNumber*enabled=integerValue(message[@"enabled"],1);'
            'if(!enabled)returnfailure(@"invalid_mode");' in compact(service)
            and "self.remoteListenChange(enabled.boolValue)" in service
            and "self.remoteListenChange(NO)" in service,
    }
    return [label for label, passed in checks.items() if not passed]


def self_test(root):
    # The loopback literal left in a comment is a deliberate old-gate false green.
    mutations = (
        ("agent_any_with_decoy", AGENT, "addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);",
         "addr.sin_addr.s_addr = htonl(INADDR_ANY); // htonl(INADDR_LOOPBACK)"),
        ("agent_conditional_LAN", AGENT, "htonl(INADDR_LOOPBACK)",
         "htonl(dh_listen_remote_enabled() ? INADDR_ANY : INADDR_LOOPBACK)"),
        ("agent_marker", AGENT, "return NO; }", "return access(IDHSessionRemotePath.fileSystemRepresentation, F_OK) == 0; }"),
        ("daemon_always_any", LISTENER, "remote ? INADDR_ANY : INADDR_LOOPBACK", "INADDR_ANY"),
        ("daemon_never_LAN", LISTENER, "remote ? INADDR_ANY : INADDR_LOOPBACK", "INADDR_LOOPBACK"),
        ("daemon_boot_always_on", DAEMON, "[http setRemote:access(IDHSessionRemotePath.fileSystemRepresentation, F_OK) == 0]", "[http setRemote:YES]"),
        ("daemon_ignores_OFF", DAEMON, "return [http setRemote:enabled];", "return [http setRemote:YES];"),
        ("daemon_failed_ON_reopens_LAN", LISTENER, "_desired = NO;", "_desired = YES;"),
        ("daemon_does_not_disconnect_OFF", LISTENER, "closeListenerDisconnectRemote:!remote", "closeListenerDisconnectRemote:NO"),
    )
    for name, path, old, new in mutations:
        with tempfile.TemporaryDirectory(prefix="idh-listener-boundary-") as work:
            copy = Path(work)
            for relative in FILES:
                target = copy / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((root / relative).read_bytes())
            target = copy / path
            original = target.read_text(encoding="utf-8")
            if original.count(old) != 1:
                raise ValueError("mutation anchor is not unique: " + name)
            target.write_text(original.replace(old, new, 1), encoding="utf-8")
            rejected = failures(copy)
            if not rejected:
                raise AssertionError("unsafe source accepted: " + name)
            print("PASS isolated counterexample rejected: " + name + " -> " + "; ".join(rejected))
    print("listener boundary isolated counterexamples: 9/9 rejected")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    try:
        rejected = failures(args.root)
        for label in rejected:
            print("FAIL listener boundary: " + label)
        if rejected:
            return 1
        print("PASS listener boundary: Agent permanent loopback; daemon explicit LAN ON/OFF (9 source checks)")
        if args.self_test:
            self_test(args.root)
        return 0
    except (OSError, ValueError, AssertionError) as error:
        print("FAIL listener boundary: " + str(error))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
