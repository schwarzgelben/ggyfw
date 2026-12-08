#!/bin/sh
set -eu

ROOT=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
TEST_TMP=$(mktemp -d "${TMPDIR:-/tmp}/po0fw-test.XXXXXX")
trap 'rm -rf "$TEST_TMP"' EXIT HUP INT TERM

mkdir -p "$TEST_TMP/bin"
CALL_LOG="$TEST_TMP/curl.calls"
STATE_FILE="$TEST_TMP/retry.state"

cat > "$TEST_TMP/bin/curl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "${MOCK_CALL_LOG:-/dev/null}"
case "$*" in
  *traffic/query*)
    printf '%s\n200\n' '{"status":200,"msg":"请求成功","data":{"version":2,"quota_type":"display","unit":"KB","unlimited":false,"used_transfer":2800662,"remaining_transfer":836060138,"total_transfer":838860800,"used_gb":2.670919,"remaining_gb":797.329081,"total_gb":800,"queried_at":"2026-11-11T19:00:05+08:00","cached":false}}'
    ;;
  *)
    case "${MOCK_MODE:-ok}" in
      retry_once)
        n=0
        [ -f "${MOCK_STATE:-}" ] && n=$(cat "$MOCK_STATE")
        n=$((n + 1))
        printf '%s' "$n" > "$MOCK_STATE"
        if [ "$n" -eq 1 ]; then
          printf 'Bad Gateway\n502\n'
          exit 0
        fi
        printf '%s\n200\n' '{"status":200,"msg":"添加白名单成功","data":{"cidr":"203.0.113.43\/32","action":"added","changed":1,"removed_cidr":"198.51.100.1\/32"}}'
        ;;
      api_err)
        printf '%s\n200\n' '{"status":401,"msg":"无效 token"}'
        exit 0
        ;;
      *)
        printf '%s\n200\n' '{"status":200,"msg":"添加白名单成功","data":{"cidr":"203.0.113.42\/32","action":"exists","changed":0}}'
        ;;
    esac
    ;;
esac
EOF
chmod +x "$TEST_TMP/bin/curl"

run_po0fw() {
  PATH="$TEST_TMP/bin:$PATH" \
    PO0FW_CONF="${PO0FW_CONF:-$TEST_TMP/missing.conf}" \
    PO0FW_RETRY_DELAY=0 \
    /bin/sh "$ROOT/po0fw.sh" "$@"
}

# 1. 基础加白 + 流量输出 + CIDR 反转义
add_output=$(MOCK_CALL_LOG="$CALL_LOG" run_po0fw 'dummy_ggy_token')
printf '%s\n' "$add_output"
printf '%s\n' "$add_output" | grep -F '✅ 加白成功: 添加白名单成功' >/dev/null
printf '%s\n' "$add_output" | grep -F 'IP=203.0.113.42/32' >/dev/null
printf '%s\n' "$add_output" | grep -F '📊 流量: 2.67 GB / 800 GB' >/dev/null

# 2. 仅流量 token
traffic_only_output=$(run_po0fw 'ctecstr_dummy_traffic')
printf '%s\n' "$traffic_only_output"
printf '%s\n' "$traffic_only_output" | grep -F '📊 流量: 2.67 GB / 800 GB' >/dev/null

# 3. 混合 token 自动配对
: > "$CALL_LOG"
mixed_output=$(MOCK_CALL_LOG="$CALL_LOG" run_po0fw 'dummy_ggy_token,ctecstr_dummy_traffic')
printf '%s\n' "$mixed_output"
printf '%s\n' "$mixed_output" | grep -F '✅ 加白成功: 添加白名单成功' >/dev/null
printf '%s\n' "$mixed_output" | grep -F '📊 流量: 2.67 GB / 800 GB' >/dev/null
grep -F 'traffic/query?token=ctecstr_dummy_traffic' "$CALL_LOG" >/dev/null

# 4. --help 输出
help_out=$(/bin/sh "$ROOT/po0fw.sh" --help)
printf '%s\n' "$help_out" | grep -F 'po0fw uninstall' >/dev/null

# 5. 安全解析配置文件（不执行命令替换）且生效 PO0FW_TRAFFIC_TOKENS / PO0FW_UA / PO0FW_SLOT
PWN_MARKER="$TEST_TMP/pwned"
SAFE_CONF="$TEST_TMP/po0fw.conf"
cat > "$SAFE_CONF" <<EOF
# comment line
PO0FW_TOKENS="conf_tok_1"
https://www.guguyun.com/cany_tencentecs/firewall/whitelist?token=conf_url_tok@1
PO0FW_TRAFFIC_TOKENS="ctecstr_from_conf"
PO0FW_SLOT="2"
PO0FW_UA="pc"
\$(touch "$PWN_MARKER")
EOF
: > "$CALL_LOG"
conf_out=$(MOCK_CALL_LOG="$CALL_LOG" PO0FW_CONF="$SAFE_CONF" PO0FW_TOKENS="" run_po0fw)
[ ! -e "$PWN_MARKER" ]
printf '%s\n' "$conf_out" | grep -F '@2' >/dev/null
printf '%s\n' "$conf_out" | grep -F '@1' >/dev/null
grep -F 'whitelist?token=conf_tok_1@2' "$CALL_LOG" >/dev/null
grep -F 'whitelist?token=conf_url_tok@1' "$CALL_LOG" >/dev/null
grep -F 'traffic/query?token=ctecstr_from_conf' "$CALL_LOG" >/dev/null
grep -F 'Windows NT 10.0' "$CALL_LOG" >/dev/null

# 6. 502 瞬时失败自动重试并输出 removed_cidr
: > "$CALL_LOG"
rm -f "$STATE_FILE"
retry_out=$(MOCK_CALL_LOG="$CALL_LOG" MOCK_STATE="$STATE_FILE" MOCK_MODE=retry_once run_po0fw 'retry_tok')
printf '%s\n' "$retry_out" | grep -F 'IP=203.0.113.43/32' >/dev/null
printf '%s\n' "$retry_out" | grep -F '顶替 198.51.100.1/32' >/dev/null

# 7. API error returns non-zero without mutating parent shell MOCK_MODE
if ( MOCK_MODE=api_err run_po0fw 'bad_tok' >/dev/null 2>&1 ); then
  echo "Expected non-zero exit on API error" >&2
  exit 1
fi

# 8. 中文逗号 / 竖线分隔符兼容
: > "$CALL_LOG"
cn_out=$(MOCK_CALL_LOG="$CALL_LOG" run_po0fw 'tok_a@0，tok_b@1|ctecstr_a;ctecstr_b')
printf '%s\n' "$cn_out" | grep -F '@0' >/dev/null
printf '%s\n' "$cn_out" | grep -F '@1' >/dev/null
grep -F 'traffic/query?token=ctecstr_a' "$CALL_LOG" >/dev/null
grep -F 'traffic/query?token=ctecstr_b' "$CALL_LOG" >/dev/null

# 9. uninstall 在隔离目录中清理配置与程序
UNINSTALL_HOME="$TEST_TMP/home"
mkdir -p "$UNINSTALL_HOME/.config/po0fw" "$UNINSTALL_HOME/.local/bin" "$TEST_TMP/mockcron"
printf '#!/bin/sh\nexit 0\n' > "$TEST_TMP/mockcron/crontab"
chmod +x "$TEST_TMP/mockcron/crontab"
printf 'PO0FW_TOKENS="tmp_tok"\n' > "$UNINSTALL_HOME/.config/po0fw/po0fw.conf"
printf '#!/bin/sh\n' > "$UNINSTALL_HOME/.local/bin/po0fw"
HOME="$UNINSTALL_HOME" XDG_CONFIG_HOME="$UNINSTALL_HOME/.config" XDG_BIN_HOME="$UNINSTALL_HOME/.local/bin" \
  PO0FW_CONF="$UNINSTALL_HOME/.config/po0fw/po0fw.conf" PATH="$TEST_TMP/mockcron:/usr/bin:/bin" \
  /bin/sh "$ROOT/po0fw.sh" uninstall >/dev/null
[ ! -e "$UNINSTALL_HOME/.config/po0fw/po0fw.conf" ]
[ ! -e "$UNINSTALL_HOME/.local/bin/po0fw" ]

# 10. Shell 脚本语法检查
/bin/sh -n "$ROOT/po0fw.sh"
/bin/sh -n "$ROOT/install-linux.sh"

echo 'po0fw shell tests passed'
