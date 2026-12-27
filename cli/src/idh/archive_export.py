"""Bounded, atomic local exports using the shared archive reader."""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
from pathlib import Path
import tempfile
from datetime import datetime
from typing import Any

from .archive_policy import ARCHIVE_BUDGET
from .device_api import DeviceError


def publish_temp_file(temporary: Path, destination: Path, *, force: bool) -> None:
    """Atomically publish temporary -> destination without overwriting unless force=True."""
    if force:
        os.replace(temporary, destination)
        return
    try:
        os.link(temporary, destination)
    except FileExistsError:
        raise
    except OSError as exc:
        winerr = getattr(exc, "winerror", None)
        hardlink_unsupported = (
            exc.errno in {errno.EPERM, errno.EACCES, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.EINVAL}
            or winerr in {1, 5, 50}
        )
        if not hardlink_unsupported:
            raise
        if os.name == "nt":
            # MoveFileW via os.rename is atomic and raises FileExistsError if destination exists.
            os.rename(temporary, destination)
            return
        if destination.exists():
            raise FileExistsError(f"Output exists: {destination}") from exc
        os.replace(temporary, destination)
        return
    try:
        temporary.unlink()
    except OSError:
        pass


def export_archive_file(application: Any, bundle_id: str, *, output: str | None = None,
                        categories: list[int] | None = None, force: bool = False,
                        query: str = "", after_seq: int = 0, until_seq: int | None = None,
                        since_ts_ms: int | None = None, until_ts_ms: int | None = None,
                        seq_field: str = "archive") -> dict[str, Any]:
    if not isinstance(bundle_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}", bundle_id):
        raise DeviceError("invalid_bundle_id", status=400)
    if (type(force) is not bool or not isinstance(query, str) or len(query.encode("utf-8")) > 4096
            or seq_field not in {"archive", "agent"}
            or type(after_seq) is not int or after_seq < 0
            or any(v is not None and (type(v) is not int or v < 0)
                   for v in [until_seq, since_ts_ms, until_ts_ms])
            or (until_seq is not None and after_seq > until_seq)
            or (since_ts_ms is not None and until_ts_ms is not None and since_ts_ms > until_ts_ms)):
        raise DeviceError("invalid_export_arguments", status=400)
    if output is not None and (not isinstance(output, str) or not output):
        raise DeviceError("invalid_export_path", status=400)
    if output is None:
        stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
        output = f"idh-archive-{bundle_id}-{stamp}.json"
    destination = Path(output).expanduser().resolve()
    if destination.exists() and not force:
        raise DeviceError("export_output_exists", "Output exists; explicit force is required", status=409)
    source = {"connectionId": application.client.endpoint.connection_id,
              "address": application.client.endpoint.base_url, "bundleId": bundle_id}
    filters = {"categories": categories, "query": query, "afterSeq": after_seq, "untilSeq": until_seq,
               "seqField": seq_field, "sinceTsMs": since_ts_ms, "untilTsMs": until_ts_ms}
    count, first, temporary = 0, True, None
    agent_seq_matches = 0
    written = 0
    expected_digest = hashlib.sha256()
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="wb", dir=destination.parent, prefix="." + destination.name + ".",
                                         suffix=".tmp", delete=False) as handle:
            temporary = Path(handle.name)

            def write(value: str):
                nonlocal written
                raw = value.encode("utf-8")
                written += len(raw)
                if written > ARCHIVE_BUDGET["maxBytes"]:
                    raise DeviceError("export_budget_exceeded", "No complete file was produced", status=413)
                handle.write(raw)
                expected_digest.update(raw)

            header = {"format": "idh.archive.export", "schemaVersion": 1, "source": source,
                      "filters": filters, "payload": {"representation": "original stored event fields",
                        "mayBeTruncated": True, "note": "Retention-limited, non-atomic available archive"}}
            write(json.dumps(header, ensure_ascii=False)[:-1] + ',"events":[')

            def page_received(page):
                nonlocal count, first, agent_seq_matches
                for event in sorted(page["events"], key=lambda item: item["seq"], reverse=True):
                    if seq_field == "agent":
                        sequence = event.get("agentSeq")
                        if not isinstance(sequence, int):
                            sequence = event["seq"]
                    else:
                        sequence = event["seq"]
                        agent_seq = event.get("agentSeq")
                        if (isinstance(agent_seq, int)
                                and (after_seq > 0 or until_seq is not None)
                                and agent_seq > after_seq
                                and (until_seq is None or agent_seq <= until_seq)):
                            agent_seq_matches += 1
                    timestamp = event.get("timeMs")
                    if sequence <= after_seq or (until_seq is not None and sequence > until_seq):
                        continue
                    if ((since_ts_ms is not None and (not isinstance(timestamp, (int, float)) or timestamp < since_ts_ms))
                            or (until_ts_ms is not None and (not isinstance(timestamp, (int, float)) or timestamp > until_ts_ms))):
                        continue
                    encoded = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
                    if query and query.casefold() not in encoded.casefold():
                        continue
                    write(("" if first else ",") + encoded)
                    first = False
                    count += 1

            result = application.read_archive(bundle_id, categories=categories, on_page=page_received, collect=False)
            write('],"count":' + str(count) + ',"coverage":' + json.dumps(result["coverage"]) + "}\n")
            handle.flush()
            os.fsync(handle.fileno())
        publish_temp_file(temporary, destination, force=force)
        temporary = None
        digest = hashlib.sha256()
        observed_bytes = 0
        with destination.open("rb") as saved:
            while chunk := saved.read(1024 * 1024):
                digest.update(chunk)
                observed_bytes += len(chunk)
        if observed_bytes != written or digest.digest() != expected_digest.digest():
            raise DeviceError("export_file_changed", "Published file changed before verification; it was not deleted")
        summary: dict[str, Any] = {
            "ok": True, "path": str(destination), "bytes": written, "sha256": digest.hexdigest(),
            "count": count, "source": source, "filters": filters, "coverage": result["coverage"],
        }
        if count == 0 and seq_field == "archive" and agent_seq_matches > 0:
            summary["hint"] = (
                f"0 archive rows matched archive seq range, but {agent_seq_matches} row(s) matched by agentSeq; "
                "retry with seqField='agent' when filtering with live query_events seq numbers."
            )
        return summary
    except FileExistsError as error:
        raise DeviceError("export_output_exists", "Output appeared during export; it was not overwritten", status=409) from error
    except OSError as error:
        raise DeviceError("export_file_failed", str(error)) from error
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
