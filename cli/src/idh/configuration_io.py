"""Cross-process configuration locks and recoverable two-file transactions."""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time


class ConfigurationRecoveryError(ValueError):
    pass


@dataclass
class _Lock:
    guard: threading.RLock = field(default_factory=threading.RLock)
    depth: int = 0
    fd: int | None = None


_locks: dict[str, _Lock] = {}
_locks_guard = threading.Lock()


def _canonical(path: Path) -> str:
    return os.path.normcase(os.path.abspath(path))


@contextmanager
def _file_lock(path: Path):
    key = _canonical(path)
    with _locks_guard:
        state = _locks.setdefault(key, _Lock())
    if not state.guard.acquire(timeout=10):
        raise TimeoutError("configuration lock timeout")
    try:
        if state.depth == 0:
            lockfile = Path(key).with_name(Path(key).name + ".idh-lock")
            lockfile.parent.mkdir(parents=True, exist_ok=True)
            if lockfile.is_symlink() or (lockfile.exists() and getattr(lockfile.lstat(), "st_file_attributes", 0) & 0x400):
                raise ConfigurationRecoveryError("linked configuration lock")
            fd = os.open(lockfile, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                deadline = time.monotonic() + 10
                while True:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        if os.name == "nt":
                            import msvcrt
                            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError("configuration lock timeout")
                        time.sleep(0.025)
                state.fd = fd
            except BaseException:
                os.close(fd)
                raise
        state.depth += 1
        try:
            yield
        finally:
            state.depth -= 1
            if state.depth == 0 and state.fd is not None:
                fd, state.fd = state.fd, None
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    if os.name == "nt":
                        import msvcrt
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
    finally:
        state.guard.release()


@contextmanager
def locked_paths(paths):
    ordered = sorted({_canonical(Path(path)) for path in paths})
    with ExitStack() as stack:
        for path in ordered:
            stack.enter_context(_file_lock(Path(path)))
        yield


def _atomic_bytes(path: Path, raw: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw); handle.flush(); os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        if os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY)
            try: os.fsync(directory)
            finally: os.close(directory)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)


def _digest(raw: bytes | None):
    return hashlib.sha256(raw).hexdigest() if raw is not None else None


def journal_path(config: Path) -> Path:
    return config.with_name("." + config.name + ".workspace-transaction.json")


def prepare_transaction(config: Path, settings: Path, before, after, recovery: Path):
    journal = {"format": "idh.host-transaction/1", "paths": [_canonical(config), _canonical(settings)],
               "before": [_digest(part) for part in before], "after": [_digest(part) for part in after],
               "recoveryFile": recovery.name, "recoverySha256": _digest(recovery.read_bytes())}
    _atomic_bytes(journal_path(config), json.dumps(journal, sort_keys=True).encode("utf-8"))


def recover_pending(config: Path, settings: Path, *, prefer_previous=False) -> str | None:
    journal_file = journal_path(config)
    if not journal_file.exists():
        return None
    with locked_paths((config, settings)):
        if not journal_file.exists(): return None
        try:
            if journal_file.is_symlink() or journal_file.stat().st_size > 16384:
                raise ValueError()
            journal = json.loads(journal_file.read_text(encoding="utf-8"))
            if (set(journal) != {"format", "paths", "before", "after", "recoveryFile", "recoverySha256"}
                    or journal["format"] != "idh.host-transaction/1"
                    or journal["paths"] != [_canonical(config), _canonical(settings)]
                    or not re.fullmatch(r"host-recovery-[a-f0-9]{32}\.json", journal["recoveryFile"])):
                raise ValueError()
            for key in ("before", "after"):
                if not isinstance(journal[key], list) or len(journal[key]) != 2 or any(v is not None and (not isinstance(v, str) or not re.fullmatch(r"[a-f0-9]{64}", v)) for v in journal[key]):
                    raise ValueError()
            recovery = config.parent / journal["recoveryFile"]
            if recovery.is_symlink() or recovery.stat().st_size > 2 * 1024 * 1024:
                raise ValueError()
            raw = recovery.read_bytes()
            if _digest(raw) != journal["recoverySha256"]: raise ValueError()
            original = json.loads(raw.decode("utf-8"))
            if original.get("format") != "idh.host-recovery/1": raise ValueError()
            values = [original["connectionsUtf8"], original["settingsUtf8"]]
            before = [value.encode("utf-8") if isinstance(value, str) else None for value in values]
            if any(value is not None and not isinstance(value, str) for value in values): raise ValueError()
            if [_digest(value) for value in before] != journal["before"]: raise ValueError()
            paths = config, settings
            current = []
            for path in paths:
                if path.is_symlink() or (path.exists() and getattr(path.lstat(), "st_file_attributes", 0) & 0x400): raise ValueError()
                if path.exists() and path.stat().st_size > 256 * 1024: raise ValueError()
                current.append(_digest(path.read_bytes()) if path.exists() else None)
            if any(value not in {old, new} for value, old, new in zip(current, journal["before"], journal["after"])):
                raise ConfigurationRecoveryError("configuration recovery conflict; original recovery file preserved")
            if current == journal["after"] and not prefer_previous:
                outcome = "complete_new_configuration"
            else:
                for path, value in zip(paths, before):
                    if value is None:
                        if path.exists(): path.unlink()
                    else: _atomic_bytes(path, value)
                outcome = "original_configuration_restored"
            journal_file.unlink()
            return outcome
        except (KeyError, TypeError, ValueError, UnicodeError) as error:
            if isinstance(error, ConfigurationRecoveryError): raise
            raise ConfigurationRecoveryError("invalid interrupted configuration transaction; recovery file preserved") from error


def finish_transaction(config: Path, settings: Path):
    outcome = recover_pending(config, settings)
    if outcome != "complete_new_configuration":
        raise ConfigurationRecoveryError("configuration commit was not confirmed")
