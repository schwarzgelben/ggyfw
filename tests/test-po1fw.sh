#!/bin/sh
set -eu

ROOT=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
TEST_TMP=$(mktemp -d "${TMPDIR:-/tmp}/po1fw-test.XXXXXX")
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

run_po1fw() {
  PATH="$TEST_TMP/bin:$PATH" \
    PO1FW_CONF="${PO1FW_CONF:-$TEST_TMP/missing.conf}" \
    PO1FW_RETRY_DELAY=0 \
    /bin/sh "$ROOT/po1fw.sh" "$@"
}

# 1. 基础加白 + 流量输出 + CIDR 反转义 + --noproxy '*' + 时间戳日志
: > "$CALL_LOG"
add_output=$(MOCK_CALL_LOG="$CALL_LOG" run_po1fw 'dummy_ggy_token')
printf '%s\n' "$add_output"
printf '%s\n' "$add_output" | grep -E '^\[po1fw [0-9]{4}-[0-9]{2}-[0-9]{2} ' >/dev/null
printf '%s\n' "$add_output" | grep -F '✅ 加白成功: 添加白名单成功' >/dev/null
printf '%s\n' "$add_output" | grep -F 'IP=203.0.113.42/32' >/dev/null
printf '%s\n' "$add_output" | grep -F '📊 流量: 2.67 GB / 800 GB' >/dev/null
grep -F -- '--noproxy *' "$CALL_LOG" >/dev/null

# 2. 仅流量 token
traffic_only_output=$(run_po1fw 'ctecstr_dummy_traffic')
printf '%s\n' "$traffic_only_output"
printf '%s\n' "$traffic_only_output" | grep -F '📊 流量: 2.67 GB / 800 GB' >/dev/null

# 3. 混合 token 自动配对
: > "$CALL_LOG"
mixed_output=$(MOCK_CALL_LOG="$CALL_LOG" run_po1fw 'dummy_ggy_token,ctecstr_dummy_traffic')
printf '%s\n' "$mixed_output"
printf '%s\n' "$mixed_output" | grep -F '✅ 加白成功: 添加白名单成功' >/dev/null
printf '%s\n' "$mixed_output" | grep -F '📊 流量: 2.67 GB / 800 GB' >/dev/null
grep -F 'traffic/query?token=ctecstr_dummy_traffic' "$CALL_LOG" >/dev/null

# 4. --help 输出
help_out=$(/bin/sh "$ROOT/po1fw.sh" --help)
printf '%s\n' "$help_out" | grep -F 'po1fw uninstall' >/dev/null

# 5. 安全解析配置文件（不执行命令替换）且生效 PO1FW_TRAFFIC_TOKENS / PO1FW_UA / PO1FW_SLOT
PWN_MARKER="$TEST_TMP/pwned"
SAFE_CONF="$TEST_TMP/po1fw.conf"
cat > "$SAFE_CONF" <<EOF
# comment line
PO1FW_TOKENS="conf_tok_1"
https://www.guguyun.com/cany_tencentecs/firewall/whitelist?token=conf_url_tok@1
PO1FW_TRAFFIC_TOKENS="ctecstr_from_conf"
PO1FW_SLOT="2"
PO1FW_UA="pc"
\$(touch "$PWN_MARKER")
EOF
: > "$CALL_LOG"
conf_out=$(MOCK_CALL_LOG="$CALL_LOG" PO1FW_CONF="$SAFE_CONF" PO1FW_TOKENS="" run_po1fw)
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
retry_out=$(MOCK_CALL_LOG="$CALL_LOG" MOCK_STATE="$STATE_FILE" MOCK_MODE=retry_once run_po1fw 'retry_tok')
printf '%s\n' "$retry_out" | grep -F 'IP=203.0.113.43/32' >/dev/null
printf '%s\n' "$retry_out" | grep -F '顶替 198.51.100.1/32' >/dev/null

# 7. API error returns non-zero without mutating parent shell MOCK_MODE
if ( MOCK_MODE=api_err run_po1fw 'bad_tok' >/dev/null 2>&1 ); then
  echo "Expected non-zero exit on API error" >&2
  exit 1
fi

# 8. 中文逗号 / 竖线分隔符兼容
: > "$CALL_LOG"
cn_out=$(MOCK_CALL_LOG="$CALL_LOG" run_po1fw 'tok_a@0，tok_b@1|ctecstr_a;ctecstr_b')
printf '%s\n' "$cn_out" | grep -F '@0' >/dev/null
printf '%s\n' "$cn_out" | grep -F '@1' >/dev/null
grep -F 'traffic/query?token=ctecstr_a' "$CALL_LOG" >/dev/null
grep -F 'traffic/query?token=ctecstr_b' "$CALL_LOG" >/dev/null

# 9. uninstall 在隔离目录中清理配置与程序
UNINSTALL_HOME="$TEST_TMP/home"
mkdir -p "$UNINSTALL_HOME/.config/po1fw" "$UNINSTALL_HOME/.local/bin" "$TEST_TMP/mockcron"
printf '#!/bin/sh\nexit 0\n' > "$TEST_TMP/mockcron/crontab"
chmod +x "$TEST_TMP/mockcron/crontab"
printf 'PO1FW_TOKENS="tmp_tok"\n' > "$UNINSTALL_HOME/.config/po1fw/po1fw.conf"
printf '#!/bin/sh\n' > "$UNINSTALL_HOME/.local/bin/po1fw"
HOME="$UNINSTALL_HOME" XDG_CONFIG_HOME="$UNINSTALL_HOME/.config" XDG_BIN_HOME="$UNINSTALL_HOME/.local/bin" \
  PO1FW_CONF="$UNINSTALL_HOME/.config/po1fw/po1fw.conf" PATH="$TEST_TMP/mockcron:/usr/bin:/bin" \
  /bin/sh "$ROOT/po1fw.sh" uninstall >/dev/null
[ ! -e "$UNINSTALL_HOME/.config/po1fw/po1fw.conf" ]
[ ! -e "$UNINSTALL_HOME/.local/bin/po1fw" ]

# 10. PO1FW_SKIP_TRAFFIC=1 仅加白不查流量，但 status 模式仍查流量
: > "$CALL_LOG"
skip_tf_out=$(MOCK_CALL_LOG="$CALL_LOG" PO1FW_SKIP_TRAFFIC=1 run_po1fw 'router_tok')
printf '%s\n' "$skip_tf_out" | grep -F '✅ 加白成功' >/dev/null
if grep -F 'traffic/query' "$CALL_LOG" >/dev/null; then
  echo "Expected traffic/query to be skipped when PO1FW_SKIP_TRAFFIC=1" >&2
  exit 1
fi
: > "$CALL_LOG"
status_tf_out=$(MOCK_CALL_LOG="$CALL_LOG" PO1FW_SKIP_TRAFFIC=1 run_po1fw status 'router_tok')
printf '%s\n' "$status_tf_out" | grep -F '📊 流量:' >/dev/null
grep -F 'traffic/query' "$CALL_LOG" >/dev/null

# 11. ImmortalWrt / OpenWrt 安装脚本隔离测试（cron + hotplug + sysupgrade.conf 幂等与卸载清理）
OWRT_TMP="$TEST_TMP/openwrt"
mkdir -p "$OWRT_TMP/bin" "$OWRT_TMP/etc/crontabs" "$OWRT_TMP/etc/hotplug.d/iface"
printf '/usr/bin/router-backup.sh\n' > "$OWRT_TMP/etc/sysupgrade.conf"
for _run in 1 2; do
  PATH="$TEST_TMP/bin:$PATH" \
    PO1FW_TOKENS="router_auto_tok" \
    PO1FW_BIN="$OWRT_TMP/bin/po1fw" \
    PO1FW_CONF="$OWRT_TMP/etc/po1fw.conf" \
    PO1FW_CRON_FILE="$OWRT_TMP/etc/crontabs/root" \
    PO1FW_HOTPLUG_DIR="$OWRT_TMP/etc/hotplug.d/iface" \
    PO1FW_SYSUPGRADE_FILE="$OWRT_TMP/etc/sysupgrade.conf" \
    PO1FW_CRON_MIN="15" \
    PO1FW_SKIP_INITIAL_RUN=1 \
    /bin/sh "$ROOT/openwrt/install-openwrt.sh" >/dev/null
done
[ -x "$OWRT_TMP/bin/po1fw" ]
grep -F 'PO1FW_TOKENS="router_auto_tok"' "$OWRT_TMP/etc/po1fw.conf" >/dev/null
grep -F '*/15 * * * *' "$OWRT_TMP/etc/crontabs/root" >/dev/null
grep -F 'PO1FW_SKIP_TRAFFIC=1' "$OWRT_TMP/etc/crontabs/root" >/dev/null
[ -x "$OWRT_TMP/etc/hotplug.d/iface/99-po1fw" ]
grep -F 'IFUPDATE_ADDRESSES' "$OWRT_TMP/etc/hotplug.d/iface/99-po1fw" >/dev/null
grep -F '*6|*6_*' "$OWRT_TMP/etc/hotplug.d/iface/99-po1fw" >/dev/null
grep -F 'wan*|wwan*|pppoe*|modem*' "$OWRT_TMP/etc/hotplug.d/iface/99-po1fw" >/dev/null
/bin/sh -n "$OWRT_TMP/etc/hotplug.d/iface/99-po1fw"
[ "$(grep -cxF "$OWRT_TMP/bin/po1fw" "$OWRT_TMP/etc/sysupgrade.conf")" -eq 1 ]
[ "$(grep -cxF "$OWRT_TMP/etc/po1fw.conf" "$OWRT_TMP/etc/sysupgrade.conf")" -eq 1 ]
[ "$(grep -cxF "$OWRT_TMP/etc/hotplug.d/iface/99-po1fw" "$OWRT_TMP/etc/sysupgrade.conf")" -eq 1 ]
[ "$(grep -cxF "$OWRT_TMP/etc/crontabs/root" "$OWRT_TMP/etc/sysupgrade.conf")" -eq 1 ]
HOME="$UNINSTALL_HOME" XDG_CONFIG_HOME="$UNINSTALL_HOME/.config" XDG_BIN_HOME="$UNINSTALL_HOME/.local/bin" \
  PO1FW_CONF="$OWRT_TMP/etc/po1fw.conf" PO1FW_SYSUPGRADE_FILE="$OWRT_TMP/etc/sysupgrade.conf" \
  PATH="$TEST_TMP/mockcron:/usr/bin:/bin" /bin/sh "$ROOT/po1fw.sh" uninstall >/dev/null
! grep -qE '(^|/)(po1fw|po1fw\.conf|99-po1fw)$' "$OWRT_TMP/etc/sysupgrade.conf"
grep -qxF '/usr/bin/router-backup.sh' "$OWRT_TMP/etc/sysupgrade.conf"
grep -qxF "$OWRT_TMP/etc/crontabs/root" "$OWRT_TMP/etc/sysupgrade.conf"

# 12. Shell 脚本语法检查
/bin/sh -n "$ROOT/po1fw.sh"
/bin/sh -n "$ROOT/install-linux.sh"
/bin/sh -n "$ROOT/openwrt/install-openwrt.sh"

echo 'po1fw shell tests passed'
