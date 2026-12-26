#!/bin/sh
# po1fw - GGY (咕咕云) 防火墙自动加白与流量查询（PC / 软路由 / Termux 通用版）
# https://github.com/schwarzgelben/ggyfw
#
# 用法:
#   PO1FW_TOKENS="你的token或完整链接" ./po1fw.sh          # 环境变量方式
#   ./po1fw.sh token1,token2                             # 参数方式（多 token 逗号/| 分割）
#   ./po1fw.sh status                                    # 检查/加白状态
#   ./po1fw.sh traffic                                   # 单独查询流量
#   ./po1fw.sh uninstall                                 # 卸载定时任务、配置文件与已安装脚本
#   ./po1fw.sh --help                                    # 查看帮助
#
# 槽位支持:
#   在 token 末尾追加 @0~@4（固定槽位）或 @rotate（轮流写入 0~4 槽）
#   或设置环境变量 PO1FW_SLOT="0" 或 PO1FW_SLOT="rotate"
#
# 配置文件（可选，优先级低于环境变量/参数）:
#   /etc/po1fw.conf 或 ~/.config/po1fw/po1fw.conf 内容示例:
#   PO1FW_TOKENS="你的token"
#   PO1FW_TRAFFIC_TOKENS="ctecstr_xxx"
#   PO1FW_SLOT="0"
#   PO1FW_UA="mobile"
#
# API 说明: 使用咕咕云智简魔方插件白名单分享链接与流量查询接口。
#   加白: GET https://www.guguyun.com/cany_tencentecs/firewall/whitelist?token=<token>
#   流量: GET https://www.guguyun.com/cany_tencentecs/traffic/query?token=<token>
#
# 注意事项:
#   如果本机运行了代理/软路由，请确保 www.guguyun.com 配置为直连 (DIRECT)，
#   避免将代理节点的落地 IP 加入安全组白名单。

set -u

PATH="${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/opt/homebrew/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

API_BASE="${PO1FW_API:-https://www.guguyun.com/cany_tencentecs/firewall/whitelist}"
TRAFFIC_API_BASE="${PO1FW_TRAFFIC_API:-https://www.guguyun.com/cany_tencentecs/traffic/query}"
EXPLICIT_CONF="${PO1FW_CONF:-}"
CURL_BIN="${PO1FW_CURL:-curl}"
HTTP_RETRY="${PO1FW_RETRY:-3}"
RETRY_DELAY="${PO1FW_RETRY_DELAY:-2}"

SLOT_ARG="${PO1FW_SLOT:-}"
TRAFFIC_TOKENS="${PO1FW_TRAFFIC_TOKENS:-}"
UA_MODE="${PO1FW_UA:-}"
SKIP_TRAFFIC="${PO1FW_SKIP_TRAFFIC:-0}"

usage() {
  cat <<'EOF'
用法:
  po1fw                             读取配置并执行加白与流量查询
  po1fw <tokens>                    使用指定 token 加白（多个用 , 或 | 分隔，可选 @0~@4 / @rotate）
  po1fw status [tokens]             执行加白并输出当前状态与流量
  po1fw traffic [tokens]            仅查询流量（不触发加白）
  po1fw uninstall                   卸载定时任务、配置文件与已安装的 po1fw
  po1fw -h | --help                 显示此帮助信息

环境变量:
  PO1FW_TOKENS                      token 列表（或完整分享链接）
  PO1FW_TRAFFIC_TOKENS              独立流量查询 token 列表
  PO1FW_SLOT                        全局默认槽位（0~4 或 rotate）
  PO1FW_UA                          UA 模式：mobile（默认）或 pc
  PO1FW_SKIP_TRAFFIC                设为 1 时仅执行加白，跳过流量查询（适合路由器定时任务）
  PO1FW_CONF                        指定配置文件路径
EOF
}

log() {
  ts=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || true)
  if [ -n "$ts" ]; then
    printf '[po1fw %s] %s\n' "$ts" "$*"
  else
    printf '[po1fw] %s\n' "$*"
  fi
}

run_uninstall() {
  is_root=0
  [ "$(id -u 2>/dev/null || printf 1)" = "0" ] && is_root=1

  if [ "$is_root" = "1" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    if [ -f /etc/systemd/system/po1fw.timer ] || [ -f /etc/systemd/system/po1fw.service ]; then
      systemctl disable --now po1fw.timer >/dev/null 2>&1 || true
      rm -f /etc/systemd/system/po1fw.timer /etc/systemd/system/po1fw.service
      systemctl daemon-reload >/dev/null 2>&1 || true
      log "已移除 systemd 定时任务 (po1fw.timer)"
    fi
  fi

  if [ "$is_root" = "1" ] && [ -f /etc/crontabs/root ]; then
    if grep -q 'po1fw' /etc/crontabs/root 2>/dev/null; then
      tmp_cron="/etc/crontabs/root.tmp.$$"
      ( grep -v 'po1fw' /etc/crontabs/root > "$tmp_cron" || true ) && mv -f "$tmp_cron" /etc/crontabs/root
      /etc/init.d/cron restart >/dev/null 2>&1 || true
      log "已清理 /etc/crontabs/root 条目"
    fi
  fi

  if [ "$is_root" = "1" ] && [ -f /etc/hotplug.d/iface/99-po1fw ]; then
    rm -f /etc/hotplug.d/iface/99-po1fw
    rm -rf /tmp/po1fw.hotplug.lock /tmp/po1fw.log 2>/dev/null || true
    log "已移除 OpenWrt/ImmortalWrt hotplug 触发器 (/etc/hotplug.d/iface/99-po1fw)"
  fi

  sysupgrade_file="${PO1FW_SYSUPGRADE_FILE:-/etc/sysupgrade.conf}"
  if [ -f "$sysupgrade_file" ] && { [ "$is_root" = "1" ] || [ -n "${PO1FW_SYSUPGRADE_FILE:-}" ]; }; then
    if grep -qE '(^|/)(po1fw|po1fw\.conf|99-po1fw)$' "$sysupgrade_file" 2>/dev/null; then
      tmp_sysup="${sysupgrade_file}.tmp.$$"
      ( grep -vE '(^|/)(po1fw|po1fw\.conf|99-po1fw)$' "$sysupgrade_file" > "$tmp_sysup" || true ) && mv -f "$tmp_sysup" "$sysupgrade_file"
      log "已清理 $sysupgrade_file 中的 po1fw 保留条目"
    fi
  fi

  if command -v crontab >/dev/null 2>&1; then
    if crontab -l 2>/dev/null | grep -q 'po1fw'; then
      ( crontab -l 2>/dev/null | grep -v 'po1fw' || true ) | crontab -
      log "已清理当前用户 crontab 条目"
    fi
  fi

  user_conf="${XDG_CONFIG_HOME:-${HOME:-}/.config}/po1fw/po1fw.conf"
  termux_conf="${PREFIX:-/data/data/com.termux/files/usr}/etc/po1fw.conf"
  for cf in "$EXPLICIT_CONF" "$user_conf" "$termux_conf"; do
    if [ -n "$cf" ] && [ -f "$cf" ]; then
      rm -f "$cf"
      rmdir "$(dirname "$cf")" 2>/dev/null || true
      log "已删除配置文件 $cf"
    fi
  done
  if [ "$is_root" = "1" ] && [ -f /etc/po1fw.conf ]; then
    rm -f /etc/po1fw.conf
    log "已删除配置文件 /etc/po1fw.conf"
  fi

  for bp in \
    "${XDG_BIN_HOME:-${HOME:-}/.local/bin}/po1fw" \
    "${PREFIX:-/data/data/com.termux/files/usr}/bin/po1fw"; do
    if [ -n "$bp" ] && [ -f "$bp" ]; then
      rm -f "$bp"
      log "已删除主程序 $bp"
    fi
  done
  if [ "$is_root" = "1" ]; then
    for sbp in /usr/local/bin/po1fw /usr/bin/po1fw; do
      if [ -f "$sbp" ]; then
        rm -f "$sbp"
        log "已删除主程序 $sbp"
      fi
    done
  fi

  log "✅ po1fw 已完成卸载"
  exit 0
}

strip_quotes() {
  printf '%s' "$1" | sed 's/^["'\'']//; s/["'\'']$//'
}

# 安全解析配置文件（纯文本解析，不执行任意 shell 命令）
load_conf_file() {
  cf="$1"
  [ -f "$cf" ] || return 1
  conf_tokens=""
  while IFS= read -r line || [ -n "$line" ]; do
    line=$(printf '%s' "$line" | tr -d '\r' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    case "$line" in
      ""|\#*) continue ;;
      PO1FW_TOKENS=*)
        val=$(strip_quotes "${line#PO1FW_TOKENS=}")
        [ -n "$val" ] && conf_tokens="${conf_tokens:+${conf_tokens},}${val}"
        ;;
      PO1FW_TRAFFIC_TOKENS=*)
        val=$(strip_quotes "${line#PO1FW_TRAFFIC_TOKENS=}")
        [ -z "$TRAFFIC_TOKENS" ] && [ -n "$val" ] && TRAFFIC_TOKENS="$val"
        ;;
      PO1FW_SLOT=*)
        val=$(strip_quotes "${line#PO1FW_SLOT=}")
        [ -z "$SLOT_ARG" ] && [ -n "$val" ] && SLOT_ARG="$val"
        ;;
      PO1FW_UA=*)
        val=$(strip_quotes "${line#PO1FW_UA=}")
        [ -z "$UA_MODE" ] && [ -n "$val" ] && UA_MODE="$val"
        ;;
      PO1FW_SKIP_TRAFFIC=*)
        val=$(strip_quotes "${line#PO1FW_SKIP_TRAFFIC=}")
        [ "${PO1FW_SKIP_TRAFFIC:-}" = "" ] && [ -n "$val" ] && SKIP_TRAFFIC="$val"
        ;;
      http://*|https://*)
        case "$line" in
          *\$\(*|*\`*) continue ;;
        esac
        conf_tokens="${conf_tokens:+${conf_tokens},}${line}"
        ;;
      *=*)
        # 忽略其他变量赋值或潜在命令片段
        continue
        ;;
      *\$\(*|*\`*)
        # 拒绝疑似命令替换片段
        continue
        ;;
      *)
        conf_tokens="${conf_tokens:+${conf_tokens},}${line}"
        ;;
    esac
  done < "$cf"
  if [ -z "$TOKENS" ] && [ -n "$conf_tokens" ]; then
    TOKENS="$conf_tokens"
  fi
  return 0
}

normalize_list() {
  printf '%s' "$1" \
    | sed 's/，/,/g; s/、/,/g' \
    | tr '|;\r\n\t ' ',,,,,,' \
    | sed 's/,,*/,/g; s/^,//; s/,$//'
}

extract_token() {
  case "$1" in
    *token=*)
      printf '%s' "$1" | sed -n 's/.*token=\([^&#]*\).*/\1/p'
      ;;
    *)
      case "$1" in
        http://*|https://*) printf '' ;;
        *) printf '%s' "$1" ;;
      esac
      ;;
  esac
}

extract_json_str() {
  printf '%s' "$1" \
    | sed -n "s/.*\"${2}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" \
    | head -n 1 \
    | sed 's/\\\//\//g'
}

extract_json_num() {
  printf '%s' "$1" \
    | sed -n "s/.*\"${2}\"[[:space:]]*:[[:space:]]*\([0-9][0-9.]*\).*/\1/p" \
    | head -n 1
}

extract_json_bool() {
  printf '%s' "$1" \
    | sed -n "s/.*\"${2}\"[[:space:]]*:[[:space:]]*\(true\|false\).*/\1/p" \
    | head -n 1
}

is_retryable() {
  rc="$1"
  http_code="$2"
  body="$3"
  [ "$rc" -ne 0 ] && return 0
  case "$http_code" in
    429|5??|000|"") return 0 ;;
    200)
      printf '%s' "$body" | grep -q '"status"' && return 1
      return 0
      ;;
    *) return 1 ;;
  esac
}

curl_get_with_retry() {
  url="$1"
  ua="$2"
  accept="$3"
  timeout="$4"
  retries="${5:-$HTTP_RETRY}"

  attempt=1
  while [ "$attempt" -le "$retries" ]; do
    raw=$("$CURL_BIN" -4sS --noproxy '*' --connect-timeout 10 -m "$timeout" -H "Accept: $accept" -A "$ua" -w '\n%{http_code}' -X GET "$url" 2>&1)
    rc=$?

    last_line=$(printf '%s\n' "$raw" | tail -n 1)
    case "$last_line" in
      [0-9][0-9][0-9])
        http_code="$last_line"
        body=$(printf '%s\n' "$raw" | sed '$d')
        ;;
      *)
        # 兼容未模拟 -w %{http_code} 的简单 mock curl
        http_code=""
        body="$raw"
        if [ "$rc" -eq 0 ] && printf '%s' "$body" | grep -q '"status"'; then
          http_code="200"
        fi
        ;;
    esac

    if [ "$rc" -eq 0 ] && [ "$http_code" = "200" ] && printf '%s' "$body" | grep -q '"status"'; then
      printf '%s' "$body"
      return 0
    fi

    if [ "$attempt" -lt "$retries" ] && is_retryable "$rc" "$http_code" "$body"; then
      [ "$RETRY_DELAY" -gt 0 ] 2>/dev/null && sleep "$RETRY_DELAY"
      attempt=$((attempt + 1))
      continue
    fi

    printf '%s' "$body"
    return 1
  done
  return 1
}

MODE="add"
ARG_TOKENS=""
case "${1:-}" in
  -h|--help|help)
    usage
    exit 0
    ;;
  uninstall|remove)
    run_uninstall
    ;;
  status)
    MODE="status"
    ARG_TOKENS="${2:-}"
    ;;
  traffic)
    MODE="traffic"
    ARG_TOKENS="${2:-}"
    ;;
  -*)
    printf 'po1fw: 未知选项: %s\n' "$1" >&2
    usage >&2
    exit 2
    ;;
  "") ;;
  *) ARG_TOKENS="$1" ;;
esac

if ! command -v "$CURL_BIN" >/dev/null 2>&1; then
  log "❌ 未找到 curl，请先安装 curl"
  exit 1
fi

# token 来源优先级: 命令行参数 > 环境变量 > 配置文件
TOKENS="${ARG_TOKENS:-${PO1FW_TOKENS:-}}"
user_conf="${XDG_CONFIG_HOME:-${HOME:-}/.config}/po1fw/po1fw.conf"
termux_conf="${PREFIX:-/data/data/com.termux/files/usr}/etc/po1fw.conf"

if [ -n "$EXPLICIT_CONF" ]; then
  if [ -f "$EXPLICIT_CONF" ]; then
    load_conf_file "$EXPLICIT_CONF" || true
  fi
else
  for cf in /etc/po1fw.conf "$user_conf" "$termux_conf"; do
    if [ -f "$cf" ]; then
      load_conf_file "$cf" || true
      [ -n "$TOKENS" ] && break
    fi
  done
fi

TOKENS=$(normalize_list "$TOKENS")
TRAFFIC_TOKENS=$(normalize_list "$TRAFFIC_TOKENS")

if [ -z "$TOKENS" ]; then
  echo "po1fw: 未配置 token。请设置 PO1FW_TOKENS 或写入配置文件 (/etc/po1fw.conf)" >&2
  exit 1
fi

# 在配置文件加载后再确定 UA（确保 CONF 中的 PO1FW_UA 生效）
PO1FW_UA="${UA_MODE:-mobile}"
if [ "$PO1FW_UA" = "pc" ]; then
  USER_AGENT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
else
  USER_AGENT="Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
fi
TRAFFIC_USER_AGENT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

# 智能识别与区分白名单 Token 和独立流量 Token
WL_TOKENS=""
TF_TOKENS=""
OLDIFS=$IFS; IFS=','
for entry in $TOKENS; do
  IFS=$OLDIFS
  [ -z "$entry" ] && { IFS=','; continue; }
  t=$(extract_token "$entry")
  [ -z "$t" ] && { IFS=','; continue; }
  case "$t" in
    ctecstr_*)
      TF_TOKENS="${TF_TOKENS:+$TF_TOKENS,}$t"
      ;;
    *)
      WL_TOKENS="${WL_TOKENS:+$WL_TOKENS,}$t"
      ;;
  esac
  IFS=','
done
IFS=$OLDIFS

if [ -n "$WL_TOKENS" ] && [ -n "$TF_TOKENS" ]; then
  TOKENS="$WL_TOKENS"
  [ -z "$TRAFFIC_TOKENS" ] && TRAFFIC_TOKENS="$TF_TOKENS"
elif [ -z "$WL_TOKENS" ] && [ -n "$TF_TOKENS" ]; then
  TOKENS="$TF_TOKENS"
  MODE="traffic"
fi

FAIL=0
IDX=0
OLDIFS=$IFS; IFS=','
for entry in $TOKENS; do
  IFS=$OLDIFS
  [ -z "$entry" ] && { IFS=','; continue; }
  IDX=$((IDX+1))

  tok=$(extract_token "$entry")
  [ -z "$tok" ] && { IFS=','; continue; }

  # 槽位处理：若自身无 @ 且配置了 SLOT_ARG
  case "$tok" in
    *@*) ;;
    *)
      if [ -n "$SLOT_ARG" ]; then
        tok="${tok}@${SLOT_ARG}"
      fi
      ;;
  esac

  # 提取基础 token（用于查询流量）
  base_tok=$(printf '%s' "$tok" | sed 's/@[^@]*$//')
  short=$(printf '%s' "$base_tok" | cut -c1-12)
  slot_hint=""
  case "$tok" in
    *@*) slot_hint=" @${tok##*@}" ;;
  esac

  if [ "$MODE" != "traffic" ]; then
    url="${API_BASE}?token=${tok}"
    res=$(curl_get_with_retry "$url" "$USER_AGENT" "application/json" 20 "$HTTP_RETRY") || true

    status=$(extract_json_num "$res" "status")
    msg=$(extract_json_str "$res" "msg")
    cidr=$(extract_json_str "$res" "cidr")
    removed=$(extract_json_str "$res" "removed_cidr")

    if [ "$status" = "200" ]; then
      ip_note=""
      [ -n "$cidr" ] && ip_note=" IP=${cidr}"
      [ -n "$removed" ] && ip_note="${ip_note} (顶替 ${removed})"
      log "#$IDX [${short}…${slot_hint}] ✅ 加白成功: ${msg:-OK}${ip_note}"
    else
      log "#$IDX [${short}…] ❌ 加白失败 (status=${status:-error}): ${msg:-$res}"
      FAIL=1
    fi
  fi

  # 查询流量信息（status/traffic 模式强制查询；其他模式下若 PO1FW_SKIP_TRAFFIC=1 则跳过以减轻路由器负担）
  should_query_traffic=1
  if [ "$MODE" = "add" ]; then
    case "$SKIP_TRAFFIC" in
      1|true|TRUE|yes|YES) should_query_traffic=0 ;;
    esac
  fi

  if [ "$should_query_traffic" = "1" ]; then
    target_traffic_tok="$base_tok"
    if [ -n "$TRAFFIC_TOKENS" ]; then
      t_item=$(printf '%s' "$TRAFFIC_TOKENS" | awk -F',' -v i="$IDX" '{if (NF >= i && $i != "") print $i; else if (NF == 1) print $1}')
      if [ -n "$t_item" ]; then
        target_traffic_tok=$(extract_token "$t_item" | sed 's/[@%].*//')
      fi
    fi
    turl="${TRAFFIC_API_BASE}?token=${target_traffic_tok}"
    tres=$(curl_get_with_retry "$turl" "$TRAFFIC_USER_AGENT" "application/json, text/plain, */*" 15 2 2>/dev/null || true)
    tstatus=$(extract_json_num "$tres" "status")
    if [ "$tstatus" = "200" ]; then
      tused_gb=$(extract_json_num "$tres" "used_gb")
      ttotal_gb=$(extract_json_num "$tres" "total_gb")
      trem_gb=$(extract_json_num "$tres" "remaining_gb")
      tunlimited=$(extract_json_bool "$tres" "unlimited")
      treset=$(extract_json_str "$tres" "reset_time")
      [ -z "$treset" ] && treset=$(extract_json_str "$tres" "reset_date")

      if [ -n "$tused_gb" ] && [ -n "$ttotal_gb" ]; then
        u_disp=$(printf "%.2f" "$tused_gb" 2>/dev/null || echo "$tused_gb")
        tot_disp=$(printf "%.0f" "$ttotal_gb" 2>/dev/null || echo "$ttotal_gb")
        rem_disp=""
        [ -n "$trem_gb" ] && rem_disp=" · 余 $(printf "%.1f" "$trem_gb" 2>/dev/null || echo "$trem_gb") GB"
        tot_str="${tot_disp} GB"
        if [ "$tunlimited" = "true" ]; then
          tot_str="无限"
          rem_disp=""
        fi
        log "#$IDX [${short}…] 📊 流量: ${u_disp} GB / ${tot_str}${rem_disp}${treset:+ · 重置: $treset}"
      else
        tused=$(extract_json_str "$tres" "used")
        ttotal=$(extract_json_str "$tres" "total")
        if [ -n "$tused" ] && [ -n "$ttotal" ]; then
          log "#$IDX [${short}…] 📊 流量: ${tused} / ${ttotal}${treset:+ · 重置: $treset}"
        fi
      fi
    fi
  fi

  IFS=','
done
IFS=$OLDIFS

exit $FAIL
