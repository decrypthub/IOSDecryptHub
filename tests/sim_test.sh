#!/bin/bash
# Caller-prepared simulator/device fixture assertions via the current device API.
# No installation, discovery, launch, injection, restart or default bundle.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
source tests/device_fixture_helpers.sh
idh_fixture_require
[[ "${IDH_FIXTURE_READY:-0}" == 1 ]] || { echo "SKIP: IDH_FIXTURE_READY=1 with pre-generated fixture evidence required"; exit 0; }
command -v jq >/dev/null || { echo "SKIP: fixture assertions require jq"; exit 0; }
BUNDLE_ID="$IDH_BUNDLE"
RESULT_DIR="${DH_TEST_RESULTS_DIR:-$ROOT/build/test-results/prepared-fixture-$(date +%Y%m%d-%H%M%S)-$$}"
mkdir -p "$RESULT_DIR"
source tests/test_helpers.sh
PASS=0; FAIL=0; SKIP=0
ok(){ echo "PASS: $1"; PASS=$((PASS+1)); }
ng(){ echo "FAIL: $1"; FAIL=$((FAIL+1)); }
skip(){ echo "SKIP: $1"; SKIP=$((SKIP+1)); }
eq(){ if [[ "$1" == "$2" ]]; then ok "$3"; else ng "$3 (expected=$2 actual=$1)"; fi; }
ge(){ if [[ "${1:-x}" -ge "$2" ]] 2>/dev/null; then ok "$3"; else ng "$3 (expected>=$2 actual=$1)"; fi; }
finalize(){ local status=$?; trap - EXIT; [[ "$status" == 0 || "$FAIL" != 0 ]] || ng "runner failed (exit=$status)"; dh_write_results prepared-current-fixture "$PASS" "$FAIL" explicit-owned-fixture "$SKIP"; }
trap finalize EXIT
ready=0
for ((i = 0; i < 100; i++)); do
    idh_fixture_call get_stats '{}' \
        > "$RESULT_DIR/stats.json" || true
    digest=$(jq -r '.data.byCategory.digest // 0' "$RESULT_DIR/stats.json" 2>/dev/null || echo 0)
    sym=$(jq -r '.data.byCategory.sym // 0' "$RESULT_DIR/stats.json" 2>/dev/null || echo 0)
    file=$(jq -r '.data.byCategory.file // 0' "$RESULT_DIR/stats.json" 2>/dev/null || echo 0)
    if [[ "$digest" -ge 2 && "$sym" -ge 1 && "$file" -ge 5 ]]; then ready=1; break; fi
    sleep 0.2
done

eq "$ready" "1" "自动场景在超时前完成"
eq "$(jq -r '.data.process.bundleId' "$RESULT_DIR/stats.json")" "$BUNDLE_ID" "连接到正确测试 App"
ge "$(jq -r '.data.byCategory.digest // 0' "$RESULT_DIR/stats.json")" 2 "摘要事件 >= 2"
ge "$(jq -r '.data.byCategory.hmac // 0' "$RESULT_DIR/stats.json")" 1 "HMAC 事件 >= 1"
ge "$(jq -r '.data.byCategory.sym // 0' "$RESULT_DIR/stats.json")" 1 "对称加密事件 >= 1"
ge "$(jq -r '.data.byCategory.file // 0' "$RESULT_DIR/stats.json")" 5 "文件事件 >= 5"
ge "$(jq -r '.data.byCategory.net // 0' "$RESULT_DIR/stats.json")" 1 "回环网络事件 >= 1"

idh_fixture_call query_events '{"category":"net","query":"X-Validator","limit":20}' \
    > "$RESULT_DIR/network-events.json"
ge "$(jq -r '.data.matched // 0' "$RESULT_DIR/network-events.json")" 1 "存在网络事件明细"
eq "$(jq -r '[.data.events[] | select(.algorithm=="HTTP")] | length > 0' "$RESULT_DIR/network-events.json")" \
    "true" "存在本机 NSURLSession 网络事件"
NET_SEQ=$(jq -r '[.data.events[] | select(.algorithm=="HTTP")][0].seq // 0' "$RESULT_DIR/network-events.json")
idh_fixture_call get_event "{\"seq\":$NET_SEQ}" \
    > "$RESULT_DIR/network-event-detail.json"
eq "$(jq -r '(.data.detail // "")|contains("127.0.0.1")' "$RESULT_DIR/network-event-detail.json")" \
    "true" "网络测试只访问本机回环地址"

echo "[webkit] 轮询 WKWebView 宿主侧事件"
webkit_ready=0
for ((i = 0; i < 80; i++)); do
    idh_fixture_call query_events '{"category":"net","query":"WEBKIT","limit":100}' \
        > "$RESULT_DIR/webkit-events.json" || true
    if jq -e '[.data.events[] | select(.algorithm=="WEBKIT") | .operation] as $ops |
        ["navigate","evaluateJavaScript","jsBridge","message","cookie.set","cookie.get",
         "scheme.register","scheme.start"] |
        all(. as $op | $ops | index($op) != null)' "$RESULT_DIR/webkit-events.json" >/dev/null 2>&1; then
        webkit_ready=1
        break
    fi
    sleep 0.2
done
eq "$webkit_ready" "1" "WebKit 宿主侧事件已产生"
for op in navigate evaluateJavaScript jsBridge message cookie.set cookie.get scheme.register scheme.start; do
    eq "$(jq -r --arg op "$op" '[.data.events[] | select(.algorithm=="WEBKIT" and .operation==$op)] | length > 0' "$RESULT_DIR/webkit-events.json")" \
        "true" "WebKit 事件包含 $op"
done

echo "[webkit-probe] 轮询 JS 网络探针事件"
probe_ready=0
for ((i = 0; i < 100; i++)); do
    idh_fixture_call query_events '{"category":"net","query":"WEBKIT-PROBE","limit":100}' \
        > "$RESULT_DIR/webkit-probe-events.json" || true
    if jq -e '[.data.events[] | select(.algorithm=="WEBKIT-PROBE") | .operation] as $ops |
        ["fetch.request","fetch.response","xhr.request","xhr.response","websocket.open",
         "websocket.send","websocket.recv","beacon","eventsource.open","eventsource.message",
         "console","localStorage.set","crypto.digest"] |
        all(. as $op | $ops | index($op) != null)' "$RESULT_DIR/webkit-probe-events.json" >/dev/null 2>&1; then
        probe_ready=1
        break
    fi
    sleep 0.2
done
eq "$probe_ready" "1" "WebKit JS 网络探针事件已产生"
for op in fetch.request fetch.response xhr.request xhr.response websocket.open websocket.send websocket.recv beacon \
          eventsource.open eventsource.message console localStorage.set crypto.digest; do
    eq "$(jq -r --arg op "$op" '[.data.events[] | select(.algorithm=="WEBKIT-PROBE" and .operation==$op)] | length > 0' "$RESULT_DIR/webkit-probe-events.json")" \
        "true" "WebKit JS 探针包含 $op"
done
eq "$(jq -r '[.data.events[] | select(.algorithm=="WEBKIT-PROBE" and ((.preview // "") | contains("DH_WK_XHR_BODY_001")))] | length > 0' "$RESULT_DIR/webkit-probe-events.json")" \
    "true" "XHR 请求体进入探针事件"
eq "$(jq -r '[.data.events[] | select(.algorithm=="WEBKIT-PROBE" and ((.preview // "") | contains("DH_WK_WS_001")))] | length > 0' "$RESULT_DIR/webkit-probe-events.json")" \
    "true" "WebSocket 帧进入探针事件"

idh_fixture_call get_diag '{}' \
    > "$RESULT_DIR/diagnostics.json"
eq "$(jq -r '(.ok|not)' "$RESULT_DIR/diagnostics.json")" "false" "诊断信息可导出"

# Explicit prepared fixture call, never restart or relaunch a simulator application.
if [[ "${IDH_RUN_OWNED_MUTATIONS:-0}" == 1 && -n "${IDH_FILE_LIFECYCLE_TRIGGER_JSON:-}" ]]; then
  idh_fixture_call clear_events '{"category":"file"}' >/dev/null
  idh_fixture_call objc_call "$IDH_FILE_LIFECYCLE_TRIGGER_JSON" > "$RESULT_DIR/file-lifecycle-trigger.json"
file_lifecycle_ready=0
for ((i = 0; i < 50; i++)); do
    idh_fixture_call query_events '{"category":"file","limit":100}' \
        > "$RESULT_DIR/file-lifecycle.json" || true
    if jq -e '[.data.events[].algorithm] as $algorithms |
        ["open","write","read","rename","unlink"] |
        all(. as $name | $algorithms | index($name) != null)' \
        "$RESULT_DIR/file-lifecycle.json" >/dev/null 2>&1; then
        file_lifecycle_ready=1
        break
    fi
    sleep 0.2
done
eq "$file_lifecycle_ready" "1" "复合文件场景包含 open/write/read/rename/unlink"

else
  skip "file lifecycle requires explicit owned mutation permission and IDH_FILE_LIFECYCLE_TRIGGER_JSON"
fi
printf '当前已准备夹具结果: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
