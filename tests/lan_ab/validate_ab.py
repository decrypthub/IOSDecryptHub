#!/usr/bin/env python3
"""Validate recorded new-Host A/B evidence, not iOS policy causality or ledger truth.
No device access, network, shell launch, signing, installation, or permission API.
"""
import argparse
import hashlib
import ipaddress
import json
import re
import sys
import uuid
from pathlib import Path
from urllib.parse import urlsplit, quote

SHA = re.compile(r"^[0-9a-f]{64}$")
TOKEN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ROLES = ("loader", "agent")
STAGES = ("beforePassive", "afterPassive", "afterRequest")
IDENTITY_KEYS = ("bundleID", "executablePath", "home", "uid", "euid", "pid", "processStart")
INSTALL_KEYS = ("deviceIdentitySHA256", "appBundlePath", "executablePath", "realExecutablePath", "binarySHA256", "mainLCUUID", "codeDirectoryIdentifier", "applicationIdentifier", "teamIdentifier", "entitlementsSHA256", "infoPlistSHA256", "launchServicesRegistrationSHA256", "dataContainerPath", "networkEnvironmentID", "networkSettingsSHA256")
EXCLUSIONS = {"static_loader_daemon_scope_verified"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical_uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)).upper() == value
    except (ValueError, AttributeError):
        return False


def valid_lan_url(value):
    if not isinstance(value, str) or len(value) > 512:
        return False
    try:
        u = urlsplit(value)
        ip = ipaddress.IPv4Address(u.hostname)
        blocks = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
        return (u.scheme in ("http", "https") and u.username is None and u.password is None and '#' not in value
                and (u.port is None or 1 <= u.port <= 65535) and any(ip in b for b in blocks))
    except (ValueError, TypeError):
        return False


def config_errors(config):
    e = []
    if not isinstance(config, dict):
        return ["config: expected object"]
    if type(config.get("schema")) is not int or config["schema"] != 1:
        e.append("config.schema must be integer 1")
    if config.get("phase") not in ("A", "B"):
        e.append("config.phase must be A or B")
    if not isinstance(config.get("token"), str) or not TOKEN.fullmatch(config["token"]):
        e.append("config.token invalid")
    if type(config.get("durationSeconds")) is not int or config["durationSeconds"] != 15:
        e.append("config.durationSeconds must be integer 15")
    if not isinstance(config.get("manifestSHA256"), str) or not SHA.fullmatch(config["manifestSHA256"]):
        e.append("config.manifestSHA256 invalid")
    m = config.get("componentUUIDs", {})
    if not isinstance(m, dict):
        return e + ["config.componentUUIDs must be object"]
    for role in ROLES:
        ids = m.get(role)
        if (not isinstance(ids, list) or not 1 <= len(ids) <= 16 or not all(canonical_uuid(v) for v in ids)
                or len(set(ids)) != len(ids)):
            e.append("config.componentUUIDs." + role + " must contain 1..16 unique canonical uppercase UUIDs")
    if "lanURL" in config and not valid_lan_url(config["lanURL"]):
        e.append("config.lanURL must be credential-free literal RFC1918 IPv4 HTTP(S)")
    return e


def components(snapshot, manifest):
    found = {role: [] for role in ROLES}
    for item in snapshot.get("items", []):
        if not isinstance(item, dict):
            continue
        name = str(item.get("path", "")).rsplit("/", 1)[-1].lower()
        for role, basename in (("loader", "iosdecrypthubloader.dylib"), ("agent", "decrypt_helper.dylib")):
            if item.get("uuid") in manifest.get(role, []) or name == basename:
                found[role].append(item)
    return found


def manifest_errors(manifest, raw_sha):
    e = []
    if manifest.get("schema") != 1 or manifest.get("allInstalledIDHComponentsEnumerated") is not True:
        e.append("component manifest: complete installed-component enumeration attestation missing")
    if not SHA.fullmatch(str(manifest.get("inventoryReceiptSHA256", ""))):
        e.append("component manifest: inventory receipt SHA required")
    ids = manifest.get("componentUUIDs", {})
    e += config_errors({"schema": 1, "phase": "A", "token": "manifest", "durationSeconds": 15,
                        "manifestSHA256": raw_sha, "componentUUIDs": ids})
    listed = {r: set() for r in ROLES}
    for item in manifest.get("components", []):
        if (not isinstance(item, dict) or item.get("role") not in ROLES or not canonical_uuid(item.get("uuid"))
                or not SHA.fullmatch(str(item.get("sha256", ""))) or not str(item.get("path", "")).startswith("/")
                or item.get("state") not in ("installed", "baseline-retired")):
            e.append("component manifest: malformed component entry")
            continue
        listed[item["role"]].add(item["uuid"])
    for role in ROLES:
        if listed[role] != set(ids.get(role, [])):
            e.append("component manifest: role UUID coverage mismatch: " + role)
    return e


def run_errors(run, phase, manifest, manifest_sha, install):
    e = []
    label = phase + ": "
    c = run.get("config", {})
    e += [label + v for v in config_errors(c)]
    if c.get("phase") != phase or c.get("manifestSHA256") != manifest_sha or c.get("componentUUIDs") != manifest.get("componentUUIDs"):
        e.append(label + "phase/manifest mismatch")
    if run.get("schema") != 1 or run.get("kind") != "IDH_LAN_AB_HOST" or run.get("controlModel") != "STATIC_LOADER_DAEMON_SCOPE":
        e.append(label + "wrong receipt kind")
    if run.get("qualified") is not True or run.get("exportOK") is not True:
        e.append(label + "native receipt unqualified/export incomplete")
    a, b = run.get("identity", {}), run.get("identityAfter", {})
    if any(a.get(k) != b.get(k) for k in IDENTITY_KEYS):
        e.append(label + "identity changed during observation")
    if (a.get("bundleID") != "com.taisuii.cryptotesthost" or a.get("uid") != 501 or a.get("euid") != 501
            or a.get("diagnosticBuild") is not True or a.get("processStart") in (None, "", "UNAVAILABLE")
            or a.get("executablePath") != install.get("executablePath") or a.get("home") != install.get("dataContainerPath")):
        e.append(label + "wrong/unknown target App identity")
    if run.get("foregroundBefore") is not True or run.get("foregroundAfter") is not True or run.get("foregroundEvents") != []:
        e.append(label + "App not continuously observed foreground")
    start, end = run.get("startMonoNs", 0), run.get("endMonoNs", 0)
    if not isinstance(start, int) or not isinstance(end, int) or not 15_000_000_000 <= end - start <= 20_000_000_000:
        e.append(label + "incomplete or stalled 15s passive window")
    if run.get("cancellationTimeout") is not False:
        e.append(label + "monitor cancellation not confirmed")
    for key in ("general", "wifi"):
        m = run.get("monitors", {}).get(key, {})
        records = m.get("callbacks", [])
        if (not records or m.get("dropped") != 0 or m.get("cancelled") is not True
                or not isinstance(m.get("startMonoNs"), int) or m["startMonoNs"] > start):
            e.append(label + key + " missing callbacks/start/cancellation or overflow")
        previous = start
        for item in records:
            now = item.get("monoNs", -1)
            if not isinstance(now, int) or not previous <= now <= end:
                e.append(label + key + " callback timing invalid")
            previous = now
            if item.get("status") not in ("satisfied", "unsatisfied", "requiresConnection") or item.get("reason") in (None, "API_UNAVAILABLE", "unknown"):
                e.append(label + key + " invalid/unknown path status/reason")
    snapshots = run.get("snapshots", [])
    checks = run.get("componentChecks", [])
    if [v.get("stage") for v in snapshots] != list(STAGES) or [v.get("stage") for v in checks] != list(STAGES):
        e.append(label + "before/after-passive/after-request snapshots mandatory")
    for entry, check in zip(snapshots, checks):
        s = entry.get("snapshot", {})
        if s.get("complete") is not True or not s.get("items"):
            e.append(label + "incomplete raw dyld inventory")
        items = s.get("items", [])
        if any(not canonical_uuid(v.get("uuid")) or not str(v.get("path", "")).startswith("/") for v in items):
            e.append(label + "incomplete image identities")
        if not any(v.get("uuid") == install.get("mainLCUUID") and v.get("path") == install.get("realExecutablePath") for v in items):
            e.append(label + "main executable UUID/path absent from raw inventory")
        observed = components(s, manifest.get("componentUUIDs", {}))
        reported = check.get("components", {})
        if (reported.get("complete") != s.get("complete") or reported.get("loaderHits") != observed["loader"]
                or reported.get("agentHits") != observed["agent"]):
            e.append(label + "native component check disagrees with raw images")
        if phase == "A" and (not observed["loader"] or observed["agent"]):
            e.append(label + "OFF REJECTED: phase A requires known Loader present and no Agent")
        if any(v["uuid"] not in manifest["componentUUIDs"]["loader"] for v in observed["loader"]):
            e.append(label + "OFF REJECTED: unknown Loader UUID")
        if any(v["uuid"] not in manifest["componentUUIDs"]["agent"] for v in observed["agent"]):
            e.append(label + "ON REJECTED: unknown Agent UUID")
        if phase == "B" and (not observed["loader"] or not observed["agent"]):
            e.append(label + "ON REJECTED: no known Agent UUID present")
    request = run.get("request", {})
    if (not valid_lan_url(c.get("lanURL")) or request.get("state") != "COMPLETED" or request.get("method") != "GET"
            or request.get("url") != c.get("lanURL") or request.get("redirectRejected") is not False
            or request.get("bodyLimitExceeded") is not False or run.get("explicitURLTasksStarted") != 1
            or run.get("explicitSocketCallsStarted") != 0):
        e.append(label + "one independent in-App LAN GET required; redirects/proxy/capture-only are not success")
    if (not isinstance(request.get("startMonoNs"), int) or request.get("startMonoNs", 0) < end
            or not isinstance(request.get("endMonoNs"), int) or request.get("endMonoNs", 0) < request.get("startMonoNs", 0)):
        e.append(label + "request did not follow passive window or missing completion timing")
    if not isinstance(request.get("errorCode"), int) or not isinstance(request.get("errorDomain"), str):
        e.append(label + "literal request error domain/code missing (errors are measured, not hidden)")
    return e


def _qualify_pair(a, b, ledger, manifest, manifest_sha, receipt_hashes):
    e = manifest_errors(manifest, manifest_sha)
    if ledger.get("schema") != 1 or ledger.get("scope") != "NEW_HOST_INSTALLATION_ONLY":
        e.append("ledger: new-installation scope required; cannot reconstruct old-installation A")
    installs = ledger.get("installations", {})
    base = installs.get("beforeA", {})
    for key in INSTALL_KEYS:
        v = base.get(key)
        if not isinstance(v, str) or not v or v.startswith(("REPLACE", "UNKNOWN", "UNAVAILABLE")):
            e.append("ledger: concrete installation field required: " + key)
        if key.endswith("SHA256") and not SHA.fullmatch(str(v)):
            e.append("ledger: invalid installation SHA: " + key)
    if not canonical_uuid(base.get("mainLCUUID")):
        e.append("ledger: mainLCUUID required")
    for stage in ("beforeB", "afterB"):
        if any(installs.get(stage, {}).get(k) != base.get(k) for k in INSTALL_KEYS):
            e.append("ledger: installation/signature/LS/network identity changed at " + stage)
    if ledger.get("noInstallResignReRegisterOrPermissionChangeBetweenAB") is not True:
        e.append("ledger: unchanged installation/registration/permission attestation required")
    if ledger.get("otherAppsAndScopesUnchanged") is not True:
        e.append("ledger: other Apps/scopes must remain unchanged")
    for phase, run in (("A", a), ("B", b)):
        phase_evidence = ledger.get("phases", {}).get(phase, {})
        launch = phase_evidence.get("launch", {})
        if (launch.get("backend") != "SPRINGBOARD_ICON" or launch.get("coldStartObserved") is not True
                or launch.get("previousPIDExited") is not True or launch.get("pid") != run.get("identity", {}).get("pid")
                or launch.get("processStart") != run.get("identity", {}).get("processStart")
                or not SHA.fullmatch(str(launch.get("receiptSHA256", "")))):
            e.append(phase + ": normal same-route true cold launch proof missing (uiopen/execve fallback not accepted)")
        if phase_evidence.get("receiptSHA256") != receipt_hashes.get(phase):
            e.append(phase + ": native receipt file SHA does not match ledger")
        control = phase_evidence.get("control", {})
        if (control.get("mechanism") not in EXCLUSIONS or control.get("supportedAndVerified") is not True
                or control.get("noGlobalInjectionChange") is not True or control.get("hostSelfLoadDisabled") is not True
                or not SHA.fullmatch(str(control.get("receiptSHA256", "")))):
            e.append(phase + ": verified daemon scope Loader-only/Agent-ON control proof required, not pause/unhook/objc_call")
        if phase == "A" and control.get("loaderOnlyNoAgentFromColdStart") is not True:
            e.append("A: Loader-only/no-Agent from cold start not externally established")
        if phase == "B" and control.get("agentPresentFromColdStart") is not True:
            e.append("B: late attach is not a cold-start ON control")
        e += run_errors(run, phase, manifest, manifest_sha, base)
    if a.get("identity", {}).get("pid") == b.get("identity", {}).get("pid") or a.get("identity", {}).get("processStart") == b.get("identity", {}).get("processStart"):
        e.append("A/B are not separate cold processes")
    ca, cb = a.get("config", {}), b.get("config", {})
    if ca.get("lanURL") != cb.get("lanURL") or ca.get("token") != cb.get("token"):
        e.append("A/B must use identical token/input URL/window; phase alone changes")
    backup = ledger.get("originalBackup", {})
    rollback = ledger.get("rollback", {})
    for key in ("appArchiveSHA256", "signedBinarySHA256", "dataManifestSHA256"):
        if not SHA.fullmatch(str(backup.get(key, ""))):
            e.append("backup: missing original " + key)
    if backup.get("restoreOnDisposableCopyVerified") is not True:
        e.append("backup: original archive restore must be tested on a disposable copy before deployment")
    if (rollback.get("verified") is not True or rollback.get("restoredSignedBinarySHA256") != backup.get("signedBinarySHA256")
            or rollback.get("originalDataPreserved") is not True or not SHA.fullmatch(str(rollback.get("receiptSHA256", "")))):
        e.append("rollback: original signed binary/data restoration evidence missing")
    classification = "UNDETERMINED"
    if not e:
        denied = []
        for run in (a, b):
            denied.append(all(all(v.get("status") == "unsatisfied" and v.get("reason") == "wifiDenied"
                                  for v in run["monitors"][k]["callbacks"]) for k in ("general", "wifi")))
        classification = ("BOTH_PERSISTENT_WIFI_DENIED" if denied == [True, True] else
                          "ONLY_B_PERSISTENT_WIFI_DENIED_CORRELATION" if denied == [False, True] else
                          "OTHER_OBSERVED_PATH_PATTERN")
    return {"status": "REJECTED" if e else "ACCEPTED_CONDITIONAL_ON_EXTERNAL_LEDGER",
            "errors": e, "scope": "NEW_HOST_INSTALLATION_ONLY", "pathPattern": classification,
            "policyRootCause": "UNDETERMINED", "independentReplications": 1,
            "warning": "Schema/receipt consistency checks do not establish truth of operator facts or identify a specific system policy. Two monitors in one App are not independent groups."}


def qualify_pair(a, b, ledger, manifest, manifest_sha, receipt_hashes):
    try:
        if not all(isinstance(v, dict) for v in (a, b, ledger, manifest, receipt_hashes)):
            raise ValueError('top-level receipt/ledger/manifest must be JSON objects')
        return _qualify_pair(a, b, ledger, manifest, manifest_sha, receipt_hashes)
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError) as exc:
        return {'status':'REJECTED', 'errors':['malformed evidence: ' + str(exc)],
                'scope':'NEW_HOST_INSTALLATION_ONLY', 'pathPattern':'UNDETERMINED',
                'policyRootCause':'UNDETERMINED', 'independentReplications':1}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config-url", type=Path, help="validate config and emit dhtest://idhab?config=... only")
    for key in ("a", "b", "ledger", "manifest"):
        p.add_argument("--" + key, type=Path)
    args = p.parse_args(argv)
    if args.config_url:
        c = json.loads(args.config_url.read_text(encoding="utf-8"))
        e = config_errors(c)
        if e:
            print(json.dumps({"errors": e}, ensure_ascii=False)); return 2
        print("dhtest://idhab?config=" + quote(json.dumps(c, separators=(",", ":")), safe="")); return 0
    if not all((args.a, args.b, args.ledger, args.manifest)):
        p.error("--a --b --ledger --manifest required (or --config-url)")
    raw = {k: getattr(args, k).read_bytes() for k in ("a", "b", "ledger", "manifest")}
    data = {k: json.loads(v) for k, v in raw.items()}
    out = qualify_pair(data["a"], data["b"], data["ledger"], data["manifest"], sha(raw["manifest"]), {"A": sha(raw["a"]), "B": sha(raw["b"])})
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 2 if out["errors"] else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({"status": "REJECTED", "inputError": str(exc)})); raise SystemExit(2)
