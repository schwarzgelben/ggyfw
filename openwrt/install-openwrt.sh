#!/bin/sh
# po1fw (GGY) ImmortalWrt / OpenWrt / iStoreOS 一键安装
# 用法:
#   PO1FW_TOKENS="你的自动轮换token或链接" sh install-openwrt.sh
#   PO1FW_TOKENS="token1,token2" PO1FW_CRON_MIN="10" sh install-openwrt.sh
#   sh install-openwrt.sh token1,token2
#
# 说明:
#   1. 路由器端推荐使用【自动轮换链接】（不加 @0~@4），避免占用手机端 0~4 固定槽位。
#   2. 已自动配置两重触发：
#      - /etc/hotplug.d/iface/99-po1fw：WAN / PPPoE 重拨或续租获取新 IP 时立即触发（延迟 5 秒等路由稳定）
#      - /etc/crontabs/root：定时兜底（默认每 10 分钟，仅加白跳过流量查询以减轻负担）
#   3. 若路由器运行了 OpenClash / HomeProxy / PassWall / Mihomo 等透明代理，
#      请务必将 www.guguyun.com 配置为直连 (DIRECT)，避免把代理节点 IP 加进白名单！
set -eu

TOKENS="${1:-${PO1FW_TOKENS:-}}"
if [ -z "$TOKENS" ]; then
  printf '用法: PO1FW_TOKENS="你的token或分享链接" sh %s\n' "$0" >&2
  exit 1
fi

normalize_list() {
  printf '%s' "$1" \
    | sed 's/，/,/g; s/、/,/g' \
    | tr '|;\r\n\t ' ',,,,,,' \
    | sed 's/,,*/,/g; s/^,//; s/,$//'
}

NORM_TOKENS=$(normalize_list "$TOKENS")
if [ -z "$NORM_TOKENS" ]; then
  printf 'po1fw 安装中止: token 不能为空\n' >&2
  exit 1
fi

RAW_BASE="${PO1FW_RAW:-https://raw.githubusercontent.com/schwarzgelben/ggyfw/main}"
BIN="${PO1FW_BIN:-/usr/bin/po1fw}"
CONF="${PO1FW_CONF:-/etc/po1fw.conf}"
CRON_FILE="${PO1FW_CRON_FILE:-/etc/crontabs/root}"
HOTPLUG_DIR="${PO1FW_HOTPLUG_DIR:-/etc/hotplug.d/iface}"
HOTPLUG_FILE="$HOTPLUG_DIR/99-po1fw"
SYSUPGRADE_FILE="${PO1FW_SYSUPGRADE_FILE:-/etc/sysupgrade.conf}"
LOG_FILE="${PO1FW_LOG:-/tmp/po1fw.log}"
CRON_MIN="${PO1FW_CRON_MIN:-10}"
IFACE_PATTERN="${PO1FW_IFACE_PATTERN:-wan*|wwan*|pppoe*|modem*}"

case "$CRON_MIN" in
  ''|*[!0-9]*) CRON_MIN=10 ;;
  *)
    if [ "$CRON_MIN" -lt 1 ] || [ "$CRON_MIN" -gt 59 ]; then
      CRON_MIN=10
    fi
    ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  printf '[0/4] 未检测到 curl，尝试自动安装 curl 与 ca-bundle...\n'
  if command -v opkg >/dev/null 2>&1; then
    opkg update && opkg install curl ca-bundle
  elif command -v apk >/dev/null 2>&1; then
    apk update && apk add curl ca-bundle
  fi
  if ! command -v curl >/dev/null 2>&1; then
    printf 'po1fw 安装失败: 请先安装 curl（ImmortalWrt 24.10 及以下执行 opkg update && opkg install curl ca-bundle；新版执行 apk add curl ca-bundle）\n' >&2
    exit 1
  fi
fi

mkdir -p "$(dirname "$BIN")" "$(dirname "$CONF")" "$(dirname "$CRON_FILE")" "$HOTPLUG_DIR" "$(dirname "$SYSUPGRADE_FILE")"

printf '[1/5] 安装主脚本 -> %s\n' "$BIN"
TMP_BIN="${BIN}.tmp.$$"
trap 'rm -f "$TMP_BIN"' EXIT HUP INT TERM

LOCAL_MAIN=""
if [ -f "$0" ]; then
  SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" 2>/dev/null && pwd || true)
  if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/../po1fw.sh" ]; then
    LOCAL_MAIN="$SCRIPT_DIR/../po1fw.sh"
  elif [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/po1fw.sh" ]; then
    LOCAL_MAIN="$SCRIPT_DIR/po1fw.sh"
  fi
fi

if [ -n "$LOCAL_MAIN" ]; then
  cp "$LOCAL_MAIN" "$TMP_BIN"
else
  curl -fsSL -m 30 "$RAW_BASE/po1fw.sh" -o "$TMP_BIN"
fi

if [ ! -s "$TMP_BIN" ] || ! head -n 1 "$TMP_BIN" | grep -q '^#!/bin/sh'; then
  printf 'po1fw 安装失败: 下载的主脚本内容无效\n' >&2
  exit 1
fi
chmod 755 "$TMP_BIN"
mv -f "$TMP_BIN" "$BIN"

printf '[2/5] 写入配置 -> %s\n' "$CONF"
(
  umask 077
  printf 'PO1FW_TOKENS="%s"\n' "$NORM_TOKENS" > "$CONF"
  if [ -n "${PO1FW_TRAFFIC_TOKENS:-}" ]; then
    printf 'PO1FW_TRAFFIC_TOKENS="%s"\n' "$(normalize_list "$PO1FW_TRAFFIC_TOKENS")" >> "$CONF"
  fi
  if [ -n "${PO1FW_SLOT:-}" ]; then
    printf 'PO1FW_SLOT="%s"\n' "$PO1FW_SLOT" >> "$CONF"
  fi
  if [ -n "${PO1FW_UA:-}" ]; then
    printf 'PO1FW_UA="%s"\n' "$PO1FW_UA" >> "$CONF"
  fi
)
chmod 600 "$CONF"

printf '[3/5] 配置定时兜底（每 %s 分钟）-> %s\n' "$CRON_MIN" "$CRON_FILE"
touch "$CRON_FILE"
TMP_CRON="${CRON_FILE}.tmp.$$"
CRON_LINE="*/${CRON_MIN} * * * * PO1FW_CONF=\"$CONF\" PO1FW_SKIP_TRAFFIC=1 \"$BIN\" >\"$LOG_FILE\" 2>&1"
( grep -v 'po1fw' "$CRON_FILE" 2>/dev/null || true; printf '%s\n' "$CRON_LINE" ) > "$TMP_CRON"
mv -f "$TMP_CRON" "$CRON_FILE"
if [ -x /etc/init.d/cron ]; then
  /etc/init.d/cron enable >/dev/null 2>&1 || true
  /etc/init.d/cron restart >/dev/null 2>&1 || /etc/init.d/cron start >/dev/null 2>&1 || true
fi

printf '[4/5] 配置 WAN/PPPoE 断线重拨即时触发 -> %s\n' "$HOTPLUG_FILE"
cat > "$HOTPLUG_FILE" <<EOF
#!/bin/sh
# po1fw ImmortalWrt/OpenWrt hotplug trigger on WAN/PPPoE IPv4 change
case "\$ACTION" in
  ifup) ;;
  ifupdate) [ -n "\${IFUPDATE_ADDRESSES:-}" ] || exit 0 ;;
  *) exit 0 ;;
esac
# 忽略纯 IPv6 接口（如 wan6），避免重拨时与 IPv4 wan 重复并发触发
case "\$INTERFACE" in
  *6|*6_*) exit 0 ;;
  ${IFACE_PATTERN})
    LOCK_DIR="/tmp/po1fw.hotplug.lock"
    if ! mkdir "\$LOCK_DIR" 2>/dev/null; then
      lock_pid=""
      [ -f "\$LOCK_DIR/pid" ] && IFS= read -r lock_pid < "\$LOCK_DIR/pid"
      case "\$lock_pid" in ''|*[!0-9]*) lock_pid="" ;; esac
      if [ -n "\$lock_pid" ] && kill -0 "\$lock_pid" 2>/dev/null; then
        exit 0
      fi
      rm -rf "\$LOCK_DIR" 2>/dev/null || true
      mkdir "\$LOCK_DIR" 2>/dev/null || exit 0
    fi
    (
      trap 'rm -rf "\$LOCK_DIR" 2>/dev/null || true' EXIT
      sleep 5
      PO1FW_CONF="$CONF" PO1FW_SKIP_TRAFFIC=1 "$BIN" >"$LOG_FILE" 2>&1
    ) >/dev/null 2>&1 &
    printf '%s\n' "\$!" > "\$LOCK_DIR/pid"
    ;;
esac
EOF
chmod 755 "$HOTPLUG_FILE"

printf '[5/5] 写入固件升级保留列表 -> %s\n' "$SYSUPGRADE_FILE"
touch "$SYSUPGRADE_FILE"
for keep_path in "$BIN" "$CONF" "$HOTPLUG_FILE" "$CRON_FILE"; do
  grep -qxF "$keep_path" "$SYSUPGRADE_FILE" 2>/dev/null || printf '%s\n' "$keep_path" >> "$SYSUPGRADE_FILE"
done

printf '\n提示:\n'
printf '  - 如使用 OpenClash / HomeProxy / PassWall / Mihomo，请将 www.guguyun.com 设为直连 (DIRECT)\n'
printf '  - 配合 Surge 模块使用时，在模块参数 skip_wifi 填入本路由器 Wi-Fi 名称（或 ROUTER:路由器LAN网关IP）即可跳过定时刷新\n'
printf '  - 查看定时日志: cat %s · 手动查询流量: po1fw traffic · 卸载: po1fw uninstall\n\n' "$LOG_FILE"

if [ "${PO1FW_SKIP_INITIAL_RUN:-0}" != "1" ]; then
  printf '安装完成，立即执行一次验证:\n'
  PO1FW_CONF="$CONF" "$BIN"
else
  printf '安装完成（已跳过首次执行）。\n'
fi
