#!/bin/bash
# Current domain integration against explicitly prepared owned fixtures.
# No build, injection, SSH, launch, restart, kill, target discovery or default app.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
for name in IDH_DEVICE_URL IDH_BUNDLE IDH_PID IDH_GENERATION IDH_FIXTURE_READY; do
  if [[ -z "${!name:-}" ]]; then echo "SKIP: explicit owned fixture requires $name"; exit 0; fi
done
[[ "$IDH_FIXTURE_READY" == 1 ]] || { echo "SKIP: IDH_FIXTURE_READY=1 is required"; exit 0; }
IDH_PYTHON="${IDH_PYTHON:-python3}"
if ! "$IDH_PYTHON" -c 'import sys; assert sys.version_info >= (3,8)' >/dev/null 2>&1; then IDH_PYTHON=python; fi
command -v jq >/dev/null || { echo "SKIP: integration assertions require jq"; exit 0; }
"$IDH_PYTHON" -B tests/device_test_client.py --operation get_process_identity --arguments '{}' >/dev/null || exit $?
U="${IDH_DEVICE_URL%/}"
RESULT_DIR="${DH_TEST_RESULTS_DIR:-$ROOT/build/test-results/device-api-$(date +%Y%m%d-%H%M%S)-$$}"
mkdir -p "$RESULT_DIR"
source tests/test_helpers.sh
exec 2> >(tee "$RESULT_DIR/stderr.log" >&2)
PASS=0; FAIL=0; SKIP=0
ok(){ printf 'PASS: %s\n' "$1"; printf 'PASS\t%s\n' "$1" >> "$RESULT_DIR/assertions.tsv"; PASS=$((PASS+1)); }
ng(){ printf 'FAIL: %s\n' "$1"; printf 'FAIL\t%s\n' "$1" >> "$RESULT_DIR/assertions.tsv"; FAIL=$((FAIL+1)); }
skip(){ printf 'SKIP: %s\n' "$1"; printf 'SKIP\t%s\n' "$1" >> "$RESULT_DIR/assertions.tsv"; SKIP=$((SKIP+1)); }
eq(){ if [[ "$1" == "$2" ]]; then ok "$3"; else ng "$3 (expected=$2 actual=$1)"; fi; }
ge(){ if [[ "${1:-x}" -ge "$2" ]] 2>/dev/null; then ok "$3"; else ng "$3 (expected>=$2 actual=${1:-empty})"; fi; }
device(){
  local operation="$1" arguments="${2:-}"
  [[ -n "$arguments" ]] || arguments='{}'
  case "$operation" in
    hook_import|hook_method|unhook|set_webkit_probe|objc_call)
      arguments=$(printf '%s' "$arguments" | jq -c --arg generation "$IDH_GENERATION" '. + {process_generation:$generation}') || return 1 ;;
  esac
  "$IDH_PYTHON" -B tests/device_test_client.py --operation "$operation" --arguments "$arguments"
}
fixture_device(){
  local prefix="$1"; shift
  local u="${prefix}_DEVICE_URL" b="${prefix}_BUNDLE" p="${prefix}_PID" g="${prefix}_GENERATION"
  env IDH_DEVICE_URL="${!u}" IDH_BUNDLE="${!b}" IDH_PID="${!p}" IDH_GENERATION="${!g}" \
    "$IDH_PYTHON" -B tests/device_test_client.py --operation "$1" --arguments "${2:-}"
}
stripped_device(){ fixture_device IDH_STRIPPED "$@"; }
classic_device(){ fixture_device IDH_CLASSIC "$@"; }
explicit_fixture_ready(){
  local prefix="$1" suffix name
  for suffix in DEVICE_URL BUNDLE PID GENERATION BINARY; do name="${prefix}_$suffix"; [[ -n "${!name:-}" ]] || return 77; done
  name="${prefix}_BINARY"; [[ -f "${!name}" ]] || return 1
  command -v otool >/dev/null || return 77
  fixture_device "$prefix" get_process_identity '{}' >/dev/null || return 1
  local binary="${!name}" actual_uuid local_uuid
  local_uuid=$(otool -l "$binary" | awk '/uuid / { print tolower($2) }')
  actual_uuid=$(fixture_device "$prefix" list_loaded_images '{"include_system":false}' | jq -r '.data.images[]|select(.main)|.uuid|ascii_downcase') || return 1
  [[ -n "$local_uuid" && -n "$actual_uuid" ]] && grep -qxF "$actual_uuid" <<< "$local_uuid"
}
finalize(){
  local status="$?"; trap - EXIT
  if [[ "$status" != 0 && "$FAIL" == 0 ]]; then ng "integration runner failed (exit=$status)"; fi
  dh_write_results device-api-e2e "$PASS" "$FAIL" explicit-owned-fixture "$SKIP"
  printf 'RESULT: PASS=%d FAIL=%d SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
}
trap finalize EXIT
: > "$RESULT_DIR/assertions.tsv"

echo "== 当前设备领域入口 =="
eq "$(device get_stats '{}' | jq -r '.ok')" "true" "显式身份的设备 API 调用成功"
eq "$(device get_stats '{}' | jq -r '.data.pipeline.rss>0')" "true" "get_stats 暴露 pipeline.rss"
eq "$(curl -s --connect-timeout 2 --max-time 5 --max-redirs 0 -o /dev/null -w '%{http_code}' "$U/")" "404" "设备不再托管完整手机 HTML"
eq "$(curl -s --connect-timeout 2 --max-time 5 --max-redirs 0 -o /dev/null -w '%{http_code}' "$U/api/mcp")" "404" "手机 MCP 端点已移除"

echo ""; echo "== 设备能力目录 + 反汇编 (analysis) =="
device capabilities.list '{}' > "$RESULT_DIR/tools.json"
eq "$(jq -r '[.data.operations[].name] as $names |
    ["get_capabilities","disassemble","objc_resolve_imp","find_objc_methods","list_loaded_images","find_xrefs","find_string_refs",
     "find_selector_refs","find_function_refs","list_functions","get_stats","query_events",
     "correlate_request","get_event","export_events","get_diag","get_capture_coverage",
     "get_webkit_probe","set_webkit_probe","hook_import","hook_method","unhook"] |
    all(. as $name | $names | index($name) != null)' "$RESULT_DIR/tools.json")" \
    "true" "capabilities.list 包含当前完整操作集合"
device get_capabilities '{}' > "$RESULT_DIR/capabilities.json"
eq "$(jq -r '(.data.guidance.whenNoCryptoEvents | type) == "array" and (.data.guidance.whenNoCryptoEvents | length) >= 4' "$RESULT_DIR/capabilities.json")" \
    "true" "get_capabilities 返回标准加密 hook 全空时的引导"
device disassemble '{"bytes":"fd7bbfa9","arch":"arm64"}' > "$RESULT_DIR/dh_disasm_stp.json"
eq "$(jq -r '.data.instructions[0].mnemonic' "$RESULT_DIR/dh_disasm_stp.json")" "stp" "disassemble fd7bbfa9 → stp"
eq "$(jq -r '.data.instructions[0].operands[0].type' "$RESULT_DIR/dh_disasm_stp.json")" "register" "结构化 operand 标记寄存器"
eq "$(jq -r '.data.instructions[0].operands[2].type' "$RESULT_DIR/dh_disasm_stp.json")" "memory" "结构化 operand 标记内存引用"
eq "$(jq -r '.data.instructions[0].operands[2].base' "$RESULT_DIR/dh_disasm_stp.json")" "sp" "内存 operand 返回基址寄存器"

device disassemble '{"bytes":"c0 03 5f d6","arch":"arm64"}' > "$RESULT_DIR/dh_disasm_ret.json"
eq "$(jq -r '.data.instructions[0].mnemonic' "$RESULT_DIR/dh_disasm_ret.json")" "ret" "disassemble 带空格 hex → ret (DHDataFromHex 容错)"
eq "$(jq -r '.data.instructions[0].groups|index("return")!=null' "$RESULT_DIR/dh_disasm_ret.json")" "true" "结构化分组识别 return"

# movz x0,#0x1234; movk x0,#0x5678,lsl#16 → 0x56781234。仅在线性流内拼接，不跨分支。
device disassemble '{"bytes":"804682d200cf aaf2","arch":"arm64"}' > "$RESULT_DIR/dh_disasm_const.json"
eq "$(jq -r '.data.instructions[1].constant_build.value' "$RESULT_DIR/dh_disasm_const.json")" "0x0000000056781234" "MOVZ/MOVK 拼接 64 位常量"
eq "$(jq -r '.data.instructions[1].constant_build.complete' "$RESULT_DIR/dh_disasm_const.json")" "true" "MOVZ 起始的常量链标记完整"
eq "$(jq -r '.data.instructions[1].constant_build.instruction_count' "$RESULT_DIR/dh_disasm_const.json")" "2" "常量结果保留指令链长度"

# resolve_symbol 参数统一 + 中间地址自动归一到函数入口。
MAIN_INFO=$(device resolve_symbol '{"symbol":"main"}')
MAIN_ADDR=$(jq -r '.data.address' <<<"$MAIN_INFO")
eq "$(jq -r '.data.symbol' <<<"$MAIN_INFO")" "main" "resolve_symbol 首选 symbol 参数"
MAIN_INTERIOR=$(printf '0x%x' "$((MAIN_ADDR + 4))")
device disassemble_function "{\"address\":\"$MAIN_INTERIOR\",\"max_bytes\":256}" > "$RESULT_DIR/dh_disasm_func.json"
eq "$(jq -r '.data.resolved_start' "$RESULT_DIR/dh_disasm_func.json")" "$MAIN_ADDR" "函数中间地址自动归一到 main 入口"
eq "$(jq -r '.data.requested_offset' "$RESULT_DIR/dh_disasm_func.json")" "4" "返回调用点相对函数入口偏移"
eq "$(jq -r '.data.boundary_source' "$RESULT_DIR/dh_disasm_func.json")" "lc_function_starts" "函数边界来自 LC_FUNCTION_STARTS"
eq "$(jq -r '.data.instructions[0].address' "$RESULT_DIR/dh_disasm_func.json")" "$MAIN_ADDR" "反汇编从真实函数入口开始"

echo ""; echo "== 完整 dyld 镜像地图 =="
device list_loaded_images '{"query":"decrypt_helper","include_system":false}' > "$RESULT_DIR/dh_images.json"
ge "$(jq '.data.total' "$RESULT_DIR/dh_images.json")" 1 "完整镜像地图可找到注入 dylib"
eq "$(jq -r '.data.images[0].scope!="system"' "$RESULT_DIR/dh_images.json")" "true" "注入 dylib 不误标为 system"
eq "$(jq -r '.data.images[0].load_address|test("^0x")' "$RESULT_DIR/dh_images.json")" "true" "镜像带 load_address"
eq "$(jq -r '.data.images[0].text_size>0' "$RESULT_DIR/dh_images.json")" "true" "镜像带可执行范围"
eq "$(device list_loaded_images '{"offset":-1}' | jq -r '(.ok|not)')" "true" "镜像分页拒绝负 offset"

echo ""; echo "== 取证查询 =="
device get_stats '{}' > "$RESULT_DIR/dh_stats.json"
eq "$(jq -r '.data.byCategory | has("net")' "$RESULT_DIR/dh_stats.json")" "true" "get_stats.byCategory 含 net (分类表)"
eq "$(jq -r '.data.byCategory | has("keychain")' "$RESULT_DIR/dh_stats.json")" "true" "get_stats.byCategory 含 keychain"
eq "$(jq -r '.data.pipeline.pending|type' "$RESULT_DIR/dh_stats.json")" "number" "get_stats.pipeline 暴露 pending"
eq "$(jq -r '.data.pipeline.dropped|type' "$RESULT_DIR/dh_stats.json")" "number" "get_stats.pipeline 暴露 dropped"
eq "$(jq -r '.data.pipeline.rss>0' "$RESULT_DIR/dh_stats.json")" "true" "get_stats.pipeline 暴露 rss"
device query_events '{"category":"digest","query":"SHA256","limit":1}' > "$RESULT_DIR/dh_dig.json"
ge "$(jq '.data.matched' "$RESULT_DIR/dh_dig.json")" 1 "query_events digest SHA256 ≥1"
DSEQ=$(jq -r '.data.events[0].seq // empty' "$RESULT_DIR/dh_dig.json")
device get_event "{\"seq\":${DSEQ:-0}}" > "$RESULT_DIR/dh_ev.json"
OH=$(jq -r '.data.outputHex // empty' "$RESULT_DIR/dh_ev.json")
eq "$([ -n "$OH" ] && echo yes)" "yes" "get_event 返回 outputHex"

device export_events '{"category":"digest","limit":1,"max_blob_bytes":8}' > "$RESULT_DIR/dh_export.json"
eq "$(jq -r '.data.format' "$RESULT_DIR/dh_export.json")" "iosdecrypthub.events.v1" "export_events 返回稳定格式标识"
eq "$(jq -r '.data.order' "$RESULT_DIR/dh_export.json")" "seq_ascending" "事件导出按 seq 升序"
eq "$(jq -r '.data.events|length' "$RESULT_DIR/dh_export.json")" "1" "事件导出遵守分页 limit"
eq "$(jq -r '.data.events[0] | (.inputHex|length)<=16 and (has("inputDump")|not)' "$RESULT_DIR/dh_export.json")" "true" "批量导出限制 blob 且默认不重复 hexdump"
eq "$(jq -r '.data.events[0] | if .input>8 then .inputTruncated==true else (has("inputTruncated")|not) end' "$RESULT_DIR/dh_export.json")" "true" "blob 截断标记与原始长度一致"
eq "$(jq -r '.data.events[0].callStackFrames|length>0' "$RESULT_DIR/dh_export.json")" "true" "批量导出包含结构化调用栈(>=1 帧)"

device export_events '{"limit":1,"max_blob_bytes":0}' > "$RESULT_DIR/dh_export_page1.json"
EXPORT_NEXT=$(jq -r '.data.cursor.next_after_seq // empty' "$RESULT_DIR/dh_export_page1.json")
EXPORT_UNTIL=$(jq -r '.data.cursor.snapshot_until_seq' "$RESULT_DIR/dh_export_page1.json")
eq "$(jq -r '.data.cursor.has_more' "$RESULT_DIR/dh_export_page1.json")" "true" "多事件导出返回下一页游标"
device export_events "{\"after_seq\":${EXPORT_NEXT:-0},\"until_seq\":${EXPORT_UNTIL:-0},\"limit\":1,\"max_blob_bytes\":0}" > "$RESULT_DIR/dh_export_page2.json"
eq "$(jq --argjson prev "${EXPORT_NEXT:-0}" '.data.events[0].seq>$prev' "$RESULT_DIR/dh_export_page2.json")" "true" "下一页从 after_seq 之后继续"
eq "$(jq -r '.data.cursor.snapshot_until_seq' "$RESULT_DIR/dh_export_page2.json")" "$EXPORT_UNTIL" "分页复用同一快照上界"
# output_hex 反查应命中自身
device query_events "{\"output_hex\":\"$OH\"}" > "$RESULT_DIR/dh_rev.json"
ge "$(jq '.data.matched' "$RESULT_DIR/dh_rev.json")" 1 "output_hex 反查命中"
eq "$(jq --arg s "$DSEQ" 'any(.data.events[]; (.seq|tostring)==$s)' "$RESULT_DIR/dh_rev.json")" "true" "反查结果含原 seq"

echo ""; echo "== correlate_request 闭环 (X-Validator=base64(SHA256)) =="
device query_events '{"category":"net","query":"X-Validator","limit":1}' > "$RESULT_DIR/dh_net.json"
NSEQ=$(jq -r '.data.events[0].seq // empty' "$RESULT_DIR/dh_net.json")
if [ -n "$NSEQ" ]; then
  device correlate_request "{\"net_seq\":$NSEQ,\"window_ms\":3000}" > "$RESULT_DIR/dh_cor.json"
  eq "$(jq -r '.data.match.validatorOutputFound' "$RESULT_DIR/dh_cor.json")" "true" "correlate match=true"
  eq "$(jq -r '.data.match.matchedAlgorithm' "$RESULT_DIR/dh_cor.json")" "SHA256" "命中算法=SHA256"
  eq "$(jq -r '.data.match.matchedHeader' "$RESULT_DIR/dh_cor.json")" "X-Validator" "命中头=X-Validator"
else
  ng "无 net 事件, correlate 无法测 (网络探针可能未落库)"
fi

echo ""; echo "== 通用 BSD socket 明文抓取 =="
device query_events '{"category":"net","query":"/api/stats","limit":50}' > "$RESULT_DIR/dh_socket.json"
eq "$(jq -r '[.data.events[] | select(.algorithm=="SOCKET" and ((.preview // "") | contains("GET /api/stats")))] | length > 0' "$RESULT_DIR/dh_socket.json")" "true" "raw socket send 被通用层记录"
eq "$(jq -r '[.data.events[] | select(.algorithm=="SOCKET" and .operation=="send" and ((.preview // "") | contains("GET /api/stats")))] | length > 0' "$RESULT_DIR/dh_socket.json")" "true" "raw socket 请求行进入 input 预览"

echo ""; echo "== WebSocket 帧抓取 =="
device query_events '{"category":"net","query":"DH_WS_FIXTURE_001","limit":20}' > "$RESULT_DIR/dh_ws.json"
eq "$(jq -r '[.data.events[] | select(.algorithm=="WS" and .operation=="send")] | length > 0' "$RESULT_DIR/dh_ws.json")" "true" "WebSocket send 帧被记录"
eq "$(jq -r '[.data.events[] | select(.algorithm=="WS" and .operation=="recv")] | length > 0' "$RESULT_DIR/dh_ws.json")" "true" "WebSocket recv 帧被记录"

echo ""; echo "== Network.framework 明文抓取 =="
device query_events '{"category":"net","query":"/echo","limit":50}' > "$RESULT_DIR/dh_nw.json"
eq "$(jq -r '[.data.events[] | select(.algorithm=="NW" and .operation=="send")] | length > 0' "$RESULT_DIR/dh_nw.json")" "true" "nw_connection_send 明文被记录"
eq "$(jq -r '[.data.events[] | select(.algorithm=="NW" and .operation=="recv" and ((.preview // "") | contains("HTTP/")))] | length > 0' "$RESULT_DIR/dh_nw.json")" "true" "nw_connection_receive 明文被记录"

echo ""; echo "== find_xrefs (tier-1 直接 BL 调用引用) =="
# import stub 正例: runner 直接调 printf 多次, 应经 __stubs → GOT → dladdr 还原成 printf
device find_xrefs '{"symbol":"printf","max_results":50}' > "$RESULT_DIR/dh_xref.json"
ge "$(jq '.data.count' "$RESULT_DIR/dh_xref.json")" 1 "find_xrefs printf ≥1 调用点"
eq "$(jq -r '.data.results[0].kind' "$RESULT_DIR/dh_xref.json")" "call_import_stub" "printf 归类 call_import_stub"
eq "$(jq -r '.data.results[0].resolved_name' "$RESULT_DIR/dh_xref.json")" "printf" "stub 还原出 printf"
eq "$(jq -r '.data.scan.scan_offset' "$RESULT_DIR/dh_xref.json")" "0" "xref 返回扫描 offset"
eq "$(jq -r '.data.scan.bytes_read>0' "$RESULT_DIR/dh_xref.json")" "true" "xref 返回实际读取字节数"
eq "$(jq -r '.data.scan.unreadable_pages' "$RESULT_DIR/dh_xref.json")" "0" "测试镜像无不可读页"
# tier-1.5 归属: 有符号 → main+off, 并带 from_func_start / vmaddr
eq "$(jq -r '.data.results[0].from_func|test("^main\\+0x")' "$RESULT_DIR/dh_xref.json")" "true" "printf 调用点归属到 main+off"
eq "$(jq -r '.data.results[0].from_func_start|test("^0x")' "$RESULT_DIR/dh_xref.json")" "true" "带 from_func_start"
eq "$(jq -r '.data.results[0].from_func_vmaddr|test("^0x")' "$RESULT_DIR/dh_xref.json")" "true" "带 from_func_vmaddr(稳定 ID)"
# objc_stub 路径: objc_msgSend$sel 降级 stub, 前缀匹配 objc_msgSend
device find_xrefs '{"symbol":"objc_msgSend","max_results":50}' > "$RESULT_DIR/dh_xref2.json"
ge "$(jq '.data.count' "$RESULT_DIR/dh_xref2.json")" 1 "find_xrefs objc_msgSend ≥1 调用点"
eq "$(jq -r 'any(.data.results[]; .kind=="call_objc_stub")' "$RESULT_DIR/dh_xref2.json")" "true" "含 call_objc_stub"
# 缺参防御
eq "$(device find_xrefs '{}' | jq -r '(.ok|not)')" "true" "无 symbol/address → domain error"
# 显式小窗口验证分页诊断；命中数不作为断言，避免依赖 printf 在 __text 的具体位置。
device find_xrefs '{"symbol":"printf","scan_size":64}' > "$RESULT_DIR/dh_xref_page.json"
eq "$(jq -r '.data.scan.scan_size' "$RESULT_DIR/dh_xref_page.json")" "64" "scan_size 控制单页字节数"
eq "$(jq -r '.data.scan.has_more' "$RESULT_DIR/dh_xref_page.json")" "true" "小窗口提示 has_more"
eq "$(jq -r '.data.scan.next_scan_offset' "$RESULT_DIR/dh_xref_page.json")" "64" "返回下一页 scan_offset"
eq "$(jq -r '.data.truncated' "$RESULT_DIR/dh_xref_page.json")" "true" "未覆盖完整 __text 时 truncated=true"
eq "$(device find_xrefs '{"symbol":"printf","scan_offset":999999999}' | jq -r '(.ok|not)')" "true" "越界 scan_offset → domain error"

echo ""; echo "== objc_resolve_imp (selector -> 当前运行时 IMP) =="
# 类名路径: 实例方法 -> IMP + dladdr 符号
device objc_resolve_imp '{"class":"NSObject","selector":"description"}' > "$RESULT_DIR/dh_imp.json"
eq "$(jq -r '.data.found' "$RESULT_DIR/dh_imp.json")" "true" "resolve NSObject -description found"
eq "$(jq -r '.data.imp|test("^0x")' "$RESULT_DIR/dh_imp.json")" "true" "返回 imp 地址"
eq "$(jq -r '.data.current_imp==.data.imp' "$RESULT_DIR/dh_imp.json")" "true" "兼容 imp 与 current_imp 一致"
eq "$(jq -r '.data.imp_semantics' "$RESULT_DIR/dh_imp.json")" "current_runtime_implementation" "IMP 语义明确为当前实现"
eq "$(jq -r '.data.original_imp_known' "$RESULT_DIR/dh_imp.json")" "false" "不宣称恢复第三方 swizzle 前 IMP"
eq "$(jq -r '.data.symbol|test("description")' "$RESULT_DIR/dh_imp.json")" "true" "dladdr 符号含 description"
# 交叉验证: imp 喂 symbolicate 应还原同名符号
RIMP=$(jq -r '.data.imp' "$RESULT_DIR/dh_imp.json")
device symbolicate "{\"address\":\"$RIMP\"}" > "$RESULT_DIR/dh_symbolicate.json"
eq "$(jq -r '(.data.symbol // "")|test("description")' "$RESULT_DIR/dh_symbolicate.json")" "true" "imp→symbolicate 交叉一致"
# 类方法路径: 元类解析
eq "$(device objc_resolve_imp '{"class":"NSString","selector":"string","method_type":"class"}' | jq -r '.data.method_type')" "class" "类方法 method_type=class"
# 继承: 子类查方法, 声明类回溯到父类
eq "$(device objc_resolve_imp '{"class":"NSMutableString","selector":"length"}' | jq -r '.data.resolving_class')" "NSString" "继承方法归属父类 NSString"
# 不存在 selector -> found:false
eq "$(device objc_resolve_imp '{"class":"NSObject","selector":"dhNoSuchSelXYZ:"}' | jq -r '.data.found')" "false" "未知 selector → found:false"
# object 路径安全: 坏指针不崩宿主, 干净报错
eq "$(device objc_resolve_imp '{"object":"0x1","selector":"length"}' | jq -r '(.ok|not)')" "true" "坏 object 地址 → domain error(不崩)"
# 缺参防御
eq "$(device objc_resolve_imp '{"class":"NSObject"}' | jq -r '(.ok|not)')" "true" "无 selector → domain error"
eq "$(device objc_resolve_imp '{"selector":"length"}' | jq -r '(.ok|not)')" "true" "无 class/object → domain error"

echo ""; echo "== find_objc_methods (运行时 ObjC 实体查询) =="
device find_objc_methods '{"class":"NSObject","selector":"description","match":"exact","method_type":"instance"}' > "$RESULT_DIR/dh_methods.json"
ge "$(jq '.data.total' "$RESULT_DIR/dh_methods.json")" 1 "NSObject 声明 description"
eq "$(jq -r '.data.methods[0].selector' "$RESULT_DIR/dh_methods.json")" "description" "方法实体返回 selector"
eq "$(jq -r '.data.methods[0].current_imp|test("^0x")' "$RESULT_DIR/dh_methods.json")" "true" "方法实体返回 current_imp"
eq "$(jq -r '.data.methods[0].declared' "$RESULT_DIR/dh_methods.json")" "true" "明确只列自身声明方法"
eq "$(jq -r '.data.methods[0]|has("class_image") and has("imp_image")' "$RESULT_DIR/dh_methods.json")" "true" "同时返回 class/IMP 镜像"
eq "$(device find_objc_methods '{"class":"NSObject","offset":1,"limit":1}' | jq '.data.shown')" "1" "ObjC 方法查询支持分页"
eq "$(device find_objc_methods '{}' | jq -r '(.ok|not)')" "true" "ObjC 方法查询拒绝无过滤全扫"
eq "$(device find_objc_methods '{"class":"DHCapabilityDispatcher","selector":"execute:arguments:","match":"exact","method_type":"class"}' | jq -r '.data.methods[0].imp_image|test("decrypt_helper\\.dylib")')" "true" "隐藏策略下仍恢复 DecryptHub IMP 真实镜像名"

echo ""; echo "== find_xrefs tier-1.5: strip 目标归属到 sub_xxx =="
# strip 掉本地符号后 dladdr 失效, 应经 LC_FUNCTION_STARTS 归属到 sub_<runtime>+off。
if explicit_fixture_ready IDH_STRIPPED; then
  eq "$(otool -l "$IDH_STRIPPED_BINARY" 2>/dev/null | grep -c FUNCTION_STARTS)" "1" "strip 后 LC_FUNCTION_STARTS 保留"
stripped_device find_xrefs '{"symbol":"printf","max_results":5}' > "$RESULT_DIR/dh_xref3.json"
ge "$(jq '.data.count' "$RESULT_DIR/dh_xref3.json")" 1 "strip 目标 printf ≥1 调用点"
eq "$(jq -r '.data.results[0].from_func|test("^sub_[0-9a-f]+\\+0x")' "$RESULT_DIR/dh_xref3.json")" "true" "strip 后归属到 sub_xxx+off"
eq "$(jq -r '.data.results[0].resolved_name' "$RESULT_DIR/dh_xref3.json")" "printf" "strip 后 import 仍还原 printf"
# tier-3A 在 strip 下: 调 printf 的函数(strip 后 = sub_xxx)的内部 callees 应归属到 sub_xxx 且带稳定 vmaddr
FSTART=$(jq -r '.data.results[0].from_func_start' "$RESULT_DIR/dh_xref3.json")
stripped_device find_function_refs "{\"target\":\"$FSTART\",\"direction\":\"callees\",\"max_results\":40}" > "$RESULT_DIR/dh_fref_s.json"
ge "$(jq '.data.count' "$RESULT_DIR/dh_fref_s.json")" 1 "strip: 内部 callees ≥1"
eq "$(jq -r '[.data.results[].to_func]|all(test("^sub_"))' "$RESULT_DIR/dh_fref_s.json")" "true" "strip 下 callees 归属到 sub_xxx"
eq "$(jq -r '.data.results[0].to_func_vmaddr|test("^0x")' "$RESULT_DIR/dh_fref_s.json")" "true" "strip 下带 to_func_vmaddr(稳定 ID)"
# tier-3B: strip 下 list_functions 仍列出函数(LC_FUNCTION_STARTS), 但名字退化成 sub_xxx
stripped_device list_functions '{"limit":100}' > "$RESULT_DIR/dh_lf_s.json"
ge "$(jq '.data.total' "$RESULT_DIR/dh_lf_s.json")" 5 "strip: list_functions total ≥5"
eq "$(jq -r '[.data.functions[]|select(.has_symbol==false)]|length>0' "$RESULT_DIR/dh_lf_s.json")" "true" "strip 下含 sub_xxx(has_symbol=false)"
# strip 地址即使 dladdr 能找到远处导出符号，也必须以 FUNCTION_STARTS 的 synthetic 函数为准。
stripped_device symbolicate "{\"address\":\"$FSTART\"}" > "$RESULT_DIR/dh_sym_s.json"
eq "$(jq -r '.data.symbol_source' "$RESULT_DIR/dh_sym_s.json")" "lc_function_starts" "strip 地址拒绝最近导出伪符号"
eq "$(jq -r '.data.confidence' "$RESULT_DIR/dh_sym_s.json")" "high" "FUNCTION_STARTS 归属为高置信"
eq "$(jq -r '.data.symbol|test("^sub_[0-9a-f]+$")' "$RESULT_DIR/dh_sym_s.json")" "true" "strip symbolicate 返回 synthetic sub_xxx"
eq "$(jq -r '.data.function_start' "$RESULT_DIR/dh_sym_s.json")" "$FSTART" "symbolicate 返回真实函数入口"
else
  fixture_status=$?
  if [[ "$fixture_status" == 77 ]]; then skip "strip fixture needs explicit IDH_STRIPPED_* identity/binary and otool"; else ng "strip actual fixture identity/source not ready"; fi
fi

echo ""; echo "== find_string_refs (tier-2A: direct + 归属 + 无误报) =="
# direct: ADRP+ADD → __cstring; runner 用 printf 打了带 "AES" 的格式串
device find_string_refs '{"string":"AES","max_results":20}' > "$RESULT_DIR/dh_sref.json"
ge "$(jq '.data.count' "$RESULT_DIR/dh_sref.json")" 1 "find_string_refs AES ≥1 引用"
eq "$(jq -r '.data.results[0].indirect' "$RESULT_DIR/dh_sref.json")" "false" "direct ref indirect=false"
eq "$(jq -r '.data.results[0].section|test("__cstring")' "$RESULT_DIR/dh_sref.json")" "true" "命中 __TEXT,__cstring"
eq "$(jq -r '.data.results[0].instruction|test("^add ")' "$RESULT_DIR/dh_sref.json")" "true" "指令是 ADRP+ADD 的 add"
eq "$(jq -r '.data.results[0].from_func!=null' "$RESULT_DIR/dh_sref.json")" "true" "ref_site 有函数归属"
# address 模式: 用命中的 string_addr 反查, 应对上
SADDR=$(jq -r '.data.results[0].string_addr' "$RESULT_DIR/dh_sref.json")
device find_string_refs "{\"address\":\"$SADDR\"}" > "$RESULT_DIR/dh_sref_a.json"
ge "$(jq '.data.count' "$RESULT_DIR/dh_sref_a.json")" 1 "address 模式反查命中 ($SADDR)"
# 无误报: 不存在的子串
eq "$(device find_string_refs '{"string":"ZZZ_NOPE_QWERTY_XYZZY"}' | jq '.data.count')" "0" "不存在子串 → 0(不误把立即数当串)"
# 缺参防御
eq "$(device find_string_refs '{}' | jq -r '(.ok|not)')" "true" "无 string/address → domain error"

echo ""; echo "== find_selector_refs (tier-2B path B: __objc_stubs) =="
# 默认 runner 走 __objc_stubs; dataWithBytes:length: 应作为 objc_stub 调用点命中
device find_selector_refs '{"selector":"dataWithBytes:length:"}' > "$RESULT_DIR/dh_selr.json"
ge "$(jq '.data.count' "$RESULT_DIR/dh_selr.json")" 1 "find_selector_refs dataWithBytes:length: ≥1"
eq "$(jq -r '.data.results[0].target_kind' "$RESULT_DIR/dh_selr.json")" "objc_stub" "path B kind=objc_stub"
eq "$(jq -r '.data.results[0].selector_source' "$RESULT_DIR/dh_selr.json")" "__objc_stubs" "selector_source=__objc_stubs"
eq "$(jq -r '.data.results[0].from_func!=null' "$RESULT_DIR/dh_selr.json")" "true" "call_site 有函数归属"
# 无误报: "bytes" 既是 cstring 又是 selector; selector_ref 只应报真正的 objc 调用点(不含 cstring)
device find_selector_refs '{"selector":"bytes"}' > "$RESULT_DIR/dh_selb.json"
eq "$(jq -r '[.data.results[]|.target_kind]|unique|.[]' "$RESULT_DIR/dh_selb.json")" "objc_stub" "bytes 只命中 objc 调用(cstring 不误报)"
# 不存在 selector → 0
eq "$(device find_selector_refs '{"selector":"nonexistentSelectorXYZ:"}' | jq '.data.count')" "0" "不存在 selector → 0"
# 缺参防御
eq "$(device find_selector_refs '{}' | jq -r '(.ok|not)')" "true" "无 selector → domain error"

echo ""; echo "== find_function_refs (tier-3A: 内部调用图) =="
MAINA=$(device resolve_symbol '{"name":"main"}' | jq -r '.data.address')
device find_function_refs "{\"target\":\"$MAINA\",\"direction\":\"callees\",\"max_results\":40}" > "$RESULT_DIR/dh_fref.json"
ge "$(jq '.data.count' "$RESULT_DIR/dh_fref.json")" 1 "callees of main ≥1 内部调用"
eq "$(jq -r '[.data.results[].to_func]|any(test("^test_"))' "$RESULT_DIR/dh_fref.json")" "true" "callees 含内部 test_* 函数"
eq "$(jq -r '[.data.results[].to_func]|any(test("printf"))' "$RESULT_DIR/dh_fref.json")" "false" "callees 不含 import stub printf(排除 stub)"
eq "$(jq -r '.data.results[0].relation' "$RESULT_DIR/dh_fref.json")" "callee" "relation=callee"
# callers 方向: 取 test_network 入口, 查谁调用它
NETS=$(jq -r '.data.results[]|select(.to_func|startswith("test_network"))|.to_func_start' "$RESULT_DIR/dh_fref.json" | head -1)
device find_function_refs "{\"target\":\"$NETS\",\"direction\":\"callers\"}" > "$RESULT_DIR/dh_fref2.json"
ge "$(jq '.data.count' "$RESULT_DIR/dh_fref2.json")" 1 "callers of test_network ≥1"
eq "$(jq -r '.data.results[0].from_func|test("^main")' "$RESULT_DIR/dh_fref2.json")" "true" "test_network 的调用者是 main"
eq "$(jq -r '.data.results[0].relation' "$RESULT_DIR/dh_fref2.json")" "caller" "relation=caller"
# test_network 只做 objc/import 调用 → 内部 callees 为空(排除 objc_stub/stub)
device find_function_refs "{\"target\":\"$NETS\",\"direction\":\"callees\"}" > "$RESULT_DIR/dh_fref3.json"
eq "$(jq '.data.count' "$RESULT_DIR/dh_fref3.json")" "0" "test_network 内部 callees=0(objc_stub/import 不算内部)"
# 缺参 / 无法归属
eq "$(device find_function_refs '{}' | jq -r '(.ok|not)')" "true" "无 target → domain error"
eq "$(device find_function_refs '{"target":"0x1"}' | jq -r '(.ok|not)')" "true" "无法归属地址 → domain error"

echo ""; echo "== list_functions (tier-3B: 函数清单) =="
device list_functions '{"limit":100}' > "$RESULT_DIR/dh_lf.json"
ge "$(jq '.data.total' "$RESULT_DIR/dh_lf.json")" 5 "list_functions total ≥5"
eq "$(jq -r '[.data.functions[]|select(.name=="main")]|length>0' "$RESULT_DIR/dh_lf.json")" "true" "含 main 函数"
eq "$(jq -r '[.data.functions[]|select(.name=="main")][0].has_symbol' "$RESULT_DIR/dh_lf.json")" "true" "main has_symbol=true"
eq "$(jq -r '[.data.functions[]|select(.name=="main")][0]|(.vmaddr|test("^0x")) and (.size>0)' "$RESULT_DIR/dh_lf.json")" "true" "main 带 vmaddr 与 size>0"
# query 过滤
eq "$(jq -r '[.data.functions[]|.name]|all(test("test_"))' <(device list_functions '{"query":"test_"}'))" "true" "query=test_ 全部含 test_"
# 分页: offset 生效
eq "$(device list_functions '{"query":"test_","offset":2,"limit":2}' | jq '.data.shown')" "2" "分页 shown=2"

echo ""; echo "== find_string_refs indirect (经典 selref → SEL) =="
# 用 -fno-objc-msgsend-selector-stubs 强制经典 adrp+ldr selref 模式, 触发间接引用
if explicit_fixture_ready IDH_CLASSIC; then
  eq "$(otool -l "$IDH_CLASSIC_BINARY" 2>/dev/null | grep -c 'sectname __objc_stubs')" "0" "classic 变体无 __objc_stubs"
  classic_device find_string_refs '{"string":"dataWithBytes","max_results":5}' > "$RESULT_DIR/dh_sref2.json"
  ge "$(jq '.data.count' "$RESULT_DIR/dh_sref2.json")" 1 "indirect: selector dataWithBytes ≥1 引用"
  eq "$(jq -r 'any(.data.results[]; .indirect==true)' "$RESULT_DIR/dh_sref2.json")" "true" "含 indirect=true(经 selref)"
  eq "$(jq -r '[.data.results[]|select(.indirect==true)][0].string|test("dataWithBytes")' "$RESULT_DIR/dh_sref2.json")" "true" "间接读出 selector 名"
  # 同一 classic 宿主验 find_selector_refs path A (selref + blr objc_msgSend)
  classic_device find_selector_refs '{"selector":"dataWithBytes:length:"}' > "$RESULT_DIR/dh_selr3.json"
  ge "$(jq '.data.count' "$RESULT_DIR/dh_selr3.json")" 1 "path A: classic selref ≥1 调用点"
  eq "$(jq -r '.data.results[0].target_kind' "$RESULT_DIR/dh_selr3.json")" "objc_msgsend" "path A kind=objc_msgsend"
  eq "$(jq -r '.data.results[0].selector_source' "$RESULT_DIR/dh_selr3.json")" "__objc_selrefs" "selector_source=__objc_selrefs"
  eq "$(jq -r '.data.results[0].selector_load_site!=null' "$RESULT_DIR/dh_selr3.json")" "true" "带 selector_load_site"
  eq "$(jq -r '.data.results[0].selector_slot!=null' "$RESULT_DIR/dh_selr3.json")" "true" "带 selector_slot(__objc_selrefs)"
else
  fixture_status=$?
  if [[ "$fixture_status" == 77 ]]; then skip "classic fixture needs explicit IDH_CLASSIC_* identity/binary and otool"; else ng "classic actual fixture identity/source not ready"; fi
fi

echo ""; echo "== 诊断 =="
device get_diag '{"board":"general"}' > "$RESULT_DIR/diagnostics.json"
eq "$(jq -r '.data.diag|test("hook")' "$RESULT_DIR/diagnostics.json")" "true" "get_diag 含 hook 时间线"
device get_capture_coverage '{}' > "$RESULT_DIR/coverage.json"
eq "$(jq -r '.data.layers|type' "$RESULT_DIR/coverage.json")" "array" "覆盖自检返回 layers 数组"
eq "$(jq -r '.data.blind_spots|type' "$RESULT_DIR/coverage.json")" "array" "覆盖自检返回 blind_spots 数组"
eq "$(jq -r '[.data.layers[].layer]|index("NSURLSession (ObjC)")!=null' "$RESULT_DIR/coverage.json")" "true" "覆盖自检包含 NSURLSession 层"
if [[ "${IDH_RUN_OWNED_MUTATIONS:-0}" == 1 ]]; then
WEBKIT_BASE=$(device get_webkit_probe '{}' | jq -c ' .data|{enabled,redact,allow,deny}')
device get_webkit_probe '{}' > "$RESULT_DIR/webkit_probe_get.json"
eq "$(jq -r '.data.enabled' "$RESULT_DIR/webkit_probe_get.json")" "false" "WebKit JS 探针默认关闭"
device set_webkit_probe '{"enabled":true,"redact":true,"allow":["example.com"],"deny":[]}' > "$RESULT_DIR/webkit_probe_set.json"
eq "$(jq -r '.data.enabled' "$RESULT_DIR/webkit_probe_set.json")" "true" "WebKit JS 探针可开启"
eq "$(jq -r '.data.allow[0]' "$RESULT_DIR/webkit_probe_set.json")" "example.com" "WebKit JS 探针 allowlist 生效"
device set_webkit_probe '{"enabled":true,"redact":false,"allow":["example.com"],"deny":["127.0.0.1"]}' > "$RESULT_DIR/webkit_probe_filter.json"
eq "$(jq -r '.data.redact' "$RESULT_DIR/webkit_probe_filter.json")" "false" "WebKit JS 探针 redact 可关闭"
eq "$(jq -r '.data.deny[0]' "$RESULT_DIR/webkit_probe_filter.json")" "127.0.0.1" "WebKit JS 探针 denylist 生效"
device set_webkit_probe "$WEBKIT_BASE" >/dev/null
else
  skip "WebKit write cases require IDH_RUN_OWNED_MUTATIONS=1 on the explicit owned fixture"
fi
device get_diag '{"board":"sys"}' > "$RESULT_DIR/diag_sys.json"
eq "$(jq -r '.data.diag|test("heavy tool")' "$RESULT_DIR/diag_sys.json")" "true" "get_diag(sys) 含重活审计(崩溃可归因)"

echo ""; echo "== 动态 hook + 参数反引用 =="
# import 侧: 只验证能装 + describe_args 生效(是否命中取决于宿主是否真的调这个符号)
if [[ "${IDH_RUN_OWNED_MUTATIONS:-0}" == 1 && -n "${IDH_CAPTURE_TRIGGER_JSON:-}" ]]; then
device hook_import '{"symbol":"getenv","label":"t-cstr","describe_args":true}' > "$RESULT_DIR/hook_import.json"
eq "$(jq -r '.data.slot>=0 and .data.describe_args' "$RESULT_DIR/hook_import.json")" "true" "hook_import(describe_args) 安装并启用"
# 参数内存快照: 挂 send 抓 x1 缓冲区(x2 是长度), 由 HTTP 响应本身确定性触发。
# 关键点: 内容必须在命中瞬间拷贝 —— 事后回读时缓冲区可能已被释放/复用(CryptoSwift key 场景)。
device hook_import '{"symbol":"send","label":"t-capture","capture_memory":{"ptr_arg":1,"len_arg":2,"max_bytes":64}}' > "$RESULT_DIR/hook_capture.json"
eq "$(jq -r '.data.slot>=0 and .data.capture.ptr_arg==1 and .data.capture.max_bytes==64' "$RESULT_DIR/hook_capture.json")" "true" "hook_import(capture_memory) 安装并回显配置"
device objc_call "$IDH_CAPTURE_TRIGGER_JSON" > /dev/null
sleep 1
device query_events '{"category":"other","limit":80}' > "$RESULT_DIR/hook_capture_events.json"
eq "$(jq -r '[.data.events[] | select((.detail // "") | contains("captured arg1")) | select(.inLen > 0)] | length > 0' "$RESULT_DIR/hook_capture_events.json")" "true" "capture_memory 命中瞬间记录了参数内存(inLen>0)"
# method 侧: 挂 NSFileManager 的目录列举, 再用 list_files 主动触发 —— 确定性验证「参数内容被记录」
device hook_method '{"class":"NSFileManager","selector":"contentsOfDirectoryAtPath:error:","describe_args":true,"capture_memory":{"ptr_arg":2,"len_arg":-1,"max_bytes":32}}' > "$RESULT_DIR/hook_method.json"
eq "$(jq -r '.data.slot>=0 and .data.describe_args and .data.capture.ptr_arg==2' "$RESULT_DIR/hook_method.json")" "true" "hook_method(describe_args + capture_memory) 安装并启用"
device objc_call "$IDH_CAPTURE_TRIGGER_JSON" > /dev/null
sleep 1
device query_events '{"category":"other","limit":50}' > "$RESULT_DIR/hook_events.json"
eq "$(jq -r '[.data.events[].detail // ""] | any(contains("arg0 ="))' "$RESULT_DIR/hook_events.json")" "true" "method hook 记录了参数内容(反引用生效)"
eq "$(jq -r '[.data.events[] | select((.detail // "") | contains("captured arg2")) | select(.inLen > 0)] | length > 0' "$RESULT_DIR/hook_events.json")" "true" "method hook capture_memory 命中瞬间记录了内存(inLen>0)"

for hook_result in hook_import hook_capture hook_method; do
  slot=$(jq -r '.data.slot // empty' "$RESULT_DIR/$hook_result.json")
  [[ -z "$slot" ]] || device unhook "{\"slot\":$slot,\"hard\":false}" >> "$RESULT_DIR/hook-soft-stop.jsonl"
done
else
  skip "hook capture needs explicit owned mutation permission and IDH_CAPTURE_TRIGGER_JSON"
fi
if grep -Eq '^(jq:|curl:|Traceback|DeviceHTTPError|DeviceProtocolError)' "$RESULT_DIR/stderr.log"; then
  ng "测试过程中没有 jq/curl 执行错误"
else
  ok "测试过程中没有 jq/curl 执行错误"
fi

[[ "$FAIL" -eq 0 ]]
