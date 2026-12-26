#!/bin/sh
# po1fw (GGY) Linux / macOS / Termux 一键安装
# 用法: PO1FW_TOKENS="你的token或链接" sh install-linux.sh
#   或: sh install-linux.sh token1,token2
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
IS_ROOT=0
[ "$(id -u 2>/dev/null || printf 1)" = "0" ] && IS_ROOT=1

# Termux 没有 /usr/bin 写权限，用 $PREFIX；OpenWrt/ImmortalWrt 用 /usr/bin；普通 Linux/macOS root 用 /usr/local/bin
IS_OPENWRT=0
if [ -f /etc/openwrt_release ] || ([ -d /etc/hotplug.d/iface ] && [ -f /etc/init.d/cron ]); then
  IS_OPENWRT=1
fi

if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux" ]; then
  BIN="${PREFIX:-/data/data/com.termux/files/usr}/bin/po1fw"
  CONF="${PREFIX:-/data/data/com.termux/files/usr}/etc/po1fw.conf"
  TERMUX=1
elif [ "$IS_OPENWRT" = "1" ] && [ "$IS_ROOT" = "1" ]; then
  BIN="/usr/bin/po1fw"
  CONF="/etc/po1fw.conf"
  TERMUX=0
elif [ "$IS_ROOT" = "1" ]; then
  BIN="/usr/local/bin/po1fw"
  CONF="/etc/po1fw.conf"
  TERMUX=0
else
  BIN="${XDG_BIN_HOME:-$HOME/.local/bin}/po1fw"
  CONF="${XDG_CONFIG_HOME:-$HOME/.config}/po1fw/po1fw.conf"
  TERMUX=0
fi

BIN_DIR=$(dirname "$BIN")
CONF_DIR=$(dirname "$CONF")
mkdir -p "$BIN_DIR" "$CONF_DIR"

printf '[1/3] 安装主脚本 -> %s\n' "$BIN"
TMP_BIN="${BIN}.tmp.$$"
trap 'rm -f "$TMP_BIN"' EXIT HUP INT TERM

LOCAL_MAIN=""
if [ -f "$0" ]; then
  case "$(basename "$0")" in
    install-linux.sh)
      SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" 2>/dev/null && pwd || true)
      if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/po1fw.sh" ]; then
        LOCAL_MAIN="$SCRIPT_DIR/po1fw.sh"
      fi
      ;;
  esac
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

printf '[2/3] 写配置 -> %s\n' "$CONF"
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

printf '[3/3] 配置定时任务（每 10 分钟）\n'
CRON_LINE="*/10 * * * * PO1FW_CONF=\"$CONF\" \"$BIN\" >/dev/null 2>&1"
if [ "$TERMUX" = "1" ]; then
  command -v crontab >/dev/null 2>&1 || pkg install -y cronie >/dev/null
  ( crontab -l 2>/dev/null | grep -Fv "$BIN" | grep -v 'po1fw' || true; printf '%s\n' "$CRON_LINE" ) | crontab -
  printf '提示: Termux 需运行 sv-enable crond 或保持 termux 后台运行\n'
elif [ "$IS_OPENWRT" = "1" ] && [ "$IS_ROOT" = "1" ]; then
  mkdir -p /etc/crontabs /etc/hotplug.d/iface
  touch /etc/crontabs/root
  TMP_CRON="/etc/crontabs/root.tmp.$$"
  OWRT_CRON_LINE="*/10 * * * * PO1FW_CONF=\"$CONF\" PO1FW_SKIP_TRAFFIC=1 \"$BIN\" >/tmp/po1fw.log 2>&1"
  ( grep -v 'po1fw' /etc/crontabs/root 2>/dev/null || true; printf '%s\n' "$OWRT_CRON_LINE" ) > "$TMP_CRON"
  mv -f "$TMP_CRON" /etc/crontabs/root
  [ -x /etc/init.d/cron ] && { /etc/init.d/cron enable >/dev/null 2>&1 || true; /etc/init.d/cron restart >/dev/null 2>&1 || /etc/init.d/cron start >/dev/null 2>&1 || true; }
  cat > /etc/hotplug.d/iface/99-po1fw <<EOF
#!/bin/sh
case "\$ACTION" in
  ifup) ;;
  ifupdate) [ -n "\${IFUPDATE_ADDRESSES:-}" ] || exit 0 ;;
  *) exit 0 ;;
esac
case "\$INTERFACE" in
  *6|*6_*) exit 0 ;;
  wan*|wwan*|pppoe*|modem*)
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
      PO1FW_CONF="$CONF" PO1FW_SKIP_TRAFFIC=1 "$BIN" >/tmp/po1fw.log 2>&1
    ) >/dev/null 2>&1 &
    printf '%s\n' "\$!" > "\$LOCK_DIR/pid"
    ;;
esac
EOF
  chmod 755 /etc/hotplug.d/iface/99-po1fw
  touch /etc/sysupgrade.conf
  for keep_path in "$BIN" "$CONF" /etc/hotplug.d/iface/99-po1fw /etc/crontabs/root; do
    grep -qxF "$keep_path" /etc/sysupgrade.conf 2>/dev/null || printf '%s\n' "$keep_path" >> /etc/sysupgrade.conf
  done
  printf '已检测到 OpenWrt/ImmortalWrt，额外配置了 /etc/hotplug.d/iface/99-po1fw 断线重拨即时触发与 /etc/sysupgrade.conf 升级保留\n'
elif command -v systemctl >/dev/null 2>&1 && [ "$IS_ROOT" = "1" ] && [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/po1fw.service <<EOF
[Unit]
Description=po1fw firewall whitelist updater
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
Environment="PO1FW_CONF=$CONF"
ExecStart=$BIN
EOF
  cat > /etc/systemd/system/po1fw.timer <<'EOF'
[Unit]
Description=po1fw every 10 min
[Timer]
OnBootSec=1min
OnUnitActiveSec=10min
AccuracySec=30s
[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now po1fw.timer
else
  # macOS / 非 root / 容器无 systemd: crontab
  ( crontab -l 2>/dev/null | grep -Fv "$BIN" | grep -v 'po1fw' || true; printf '%s\n' "$CRON_LINE" ) | crontab -
fi

case ":${PATH:-}:" in
  *":$BIN_DIR:"*) ;;
  *)
    printf '提示: %s 当前不在 PATH 中，可直接运行 "%s" 或将该目录加入 PATH\n' "$BIN_DIR" "$BIN"
    ;;
esac

printf '安装完成，立即执行一次:\n'
PO1FW_CONF="$CONF" "$BIN"
