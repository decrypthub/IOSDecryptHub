#!/usr/bin/env python3
"""Structural regression only; this is NOT an iOS/runtime acceptance signal."""
import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1] / "src/hooks/behavior/hook_network.m")
    args = parser.parse_args()
    source = args.source.read_text(encoding="utf-8")
    for helper in ("dh_network_stream_observer.inc", "dh_network_stream_state.h"):
        path = args.source.parent / helper
        if path.is_file() and (helper in source or helper == "dh_network_stream_state.h"):
            source += "\n" + path.read_text(encoding="utf-8")
    checks = {
        "stream_observes_real_read_return": "dh_net_stream_observed_read" in source and "CFReadStreamRead" in source,
        "stream_no_uncaptured_placeholder": "HTTPBodyStream — not captured" not in source,
        "streamed_task_constructor": "swz_streamedReq" in source,
        "stream_retry_delegate": "URLSession:task:needNewBodyStream:" in source,
        "stream_does_not_replace_original": "setHTTPBodyStream:replacement" not in source and "dh_net_track_body_stream" in source,
        "stream_cancel_and_complete": "dh_net_stream_finish" in source and "cancelRequested" in source,
        "body_setter_clears_stale_snapshot": "body, OBJC_ASSOCIATION_COPY_NONATOMIC" in source and "if (body) objc_setAssociatedObject(self, kDHSetHTTPBody" not in source,
        "websocket_real_completion": "dh_ws_complete" in source and "dh_ws_log_message(message, @\"send\", @\"ws\")" not in source,
        "websocket_preserves_type_empty_error": "NSURLSessionWebSocketMessageTypeData" in source and "errorDomain" in source and "messagePresent" in source,
        "websocket_actual_task_class": "dh_net_install_ws_for_task(task)" in source,
        "websocket_capture_epoch": "DH_OP_NETWORK_WEBSOCKET" in source and "snap.epoch" in source,
    }
    print(json.dumps({"kind": "STRUCTURAL_ONLY", "checks": checks}, sort_keys=True))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
