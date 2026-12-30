#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# CathaysiaLink Server & Dual-VPS Relay Installer
# Supports both:
#   Role 1 (main)  : Large-traffic Downlink Main VPS (CYL-Proto v2 + Panel + Xray + Hysteria2)
#   Role 2 (relay) : Premium Optimized-Route Uplink Relay VPS (loca-relay + Downlink-Leak Guard)
#
# Interactive usage:
#   bash <(curl -Ls https://raw.githubusercontent.com/lutingliang09-cpu/cathaysialink/main/deploy/install.sh)
#
# Non-interactive flags:
#   --role main|relay           Deployment role (auto-set to `relay` if --relay-map/--relay-upstream given)
#   --domain fqdn               [main] Domain resolved to this VPS (issues real ACME TLS cert)
#   --email addr                [main] ACME registration email (optional; defaults to acme@<domain>)
#   --panel-port 20530          [main] Panel Web UI port
#   --admin-user admin          [main] Panel admin username
#   --admin-pass secret         [main] Panel admin password
#   --udp-obfs true|false       [main] Enable/disable stateless BLAKE3 UDP obfuscation (default true)
#   --skip-sidecars             [main] Skip installing xray & hysteria binaries
#   --uninstall-3xui            [main] Stop & remove existing 3x-ui before installing
#   --relay-map L=U[@GUARD]     [relay] Forwarding rule (repeatable; e.g. 0.0.0.0:8443=dl.example.com:8443@xhttp-uplink)
#   --relay-upstream HOST       [relay] Shortcut: auto-map :443@cyl-ctrl and :8443@xhttp-uplink to HOST
#   --relay-max-s2c-kb KIB      [relay] Override @xhttp-uplink leak-kill threshold in KiB (default 256)
#   --relay-status-addr ADDR    [relay] Local JSON status bind addr (default 127.0.0.1:19100; `none` disables)
#   --update-only               Lossless in-place binary + loca-ctl upgrade (preserves DB/certs/relay config)
#   --binary /path/bin          Install from pre-uploaded local loca-server binary
#   --url https://...           Install loca-server from direct URL
#   --repo owner/repo           Override GitHub repository (default: lutingliang09-cpu/cathaysialink)
#   --non-interactive           Do not prompt for interactive input
# ==============================================================================

REPO="${LOCA_REPO:-lutingliang09-cpu/cathaysialink}"
INSTALL_BIN="/usr/local/bin/loca-server"
CTL_BIN="/usr/local/bin/loca-ctl"
DATA_DIR="/etc/locaproxy"
CERT_DIR="${DATA_DIR}/certs"
DB_FILE="${DATA_DIR}/panel_db.json"
SERVICE_FILE="/etc/systemd/system/loca-server.service"
RELAY_SERVICE_FILE="/etc/systemd/system/loca-relay.service"

ROLE=""
BINARY_PATH=""
BINARY_URL=""
DOMAIN=""
ACME_EMAIL=""
PANEL_PORT=""
ADMIN_USER=""
ADMIN_PASS=""
UDP_OBFS="true"
SKIP_SIDECARS=0
UNINSTALL_3XUI=0
NON_INTERACTIVE=0
UPDATE_ONLY=0
RELAY_MAPS=()
RELAY_UPSTREAM=""
RELAY_MAX_S2C_KB=""
RELAY_STATUS_ADDR="127.0.0.1:19100"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_info() { echo -e "${GREEN}[CathaysiaLink]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_err()  { echo -e "${RED}[ERROR]${NC} $*" >&2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --role)
      [[ $# -ge 2 ]] || { log_err "--role 缺少参数 (main 或 relay)"; exit 1; }
      ROLE="$2"; shift 2 ;;
    --repo)              REPO="$2"; shift 2 ;;
    --binary)            BINARY_PATH="$2"; shift 2 ;;
    --url)               BINARY_URL="$2"; shift 2 ;;
    --domain)            DOMAIN="$2"; shift 2 ;;
    --email)             ACME_EMAIL="$2"; shift 2 ;;
    --panel-port)        PANEL_PORT="$2"; shift 2 ;;
    --admin-user)        ADMIN_USER="$2"; shift 2 ;;
    --admin-pass)        ADMIN_PASS="$2"; shift 2 ;;
    --udp-obfs)          UDP_OBFS="$2"; shift 2 ;;
    --skip-sidecars)     SKIP_SIDECARS=1; shift ;;
    --uninstall-3xui)    UNINSTALL_3XUI=1; shift ;;
    --update-only)       UPDATE_ONLY=1; shift ;;
    --relay-upstream)
      [[ $# -ge 2 ]] || { log_err "--relay-upstream 缺少主落地 VPS 地址"; exit 1; }
      RELAY_UPSTREAM="$2"; ROLE="relay"; shift 2 ;;
    --relay-map)
      [[ $# -ge 2 ]] || { log_err "--relay-map 缺少参数 (示例: 0.0.0.0:8443=dl.example.com:8443@xhttp-uplink)"; exit 1; }
      RELAY_MAPS+=("$2"); ROLE="relay"; shift 2 ;;
    --relay-max-s2c-kb)
      [[ $# -ge 2 ]] || { log_err "--relay-max-s2c-kb 缺少数值 (KiB)"; exit 1; }
      RELAY_MAX_S2C_KB="$2"; shift 2 ;;
    --relay-status-addr)
      [[ $# -ge 2 ]] || { log_err "--relay-status-addr 缺少地址 (如 127.0.0.1:19100 或 none)"; exit 1; }
      RELAY_STATUS_ADDR="$2"; shift 2 ;;
    --non-interactive)   NON_INTERACTIVE=1; shift ;;
    *) log_err "未知参数: $1"; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  log_err "请使用 root 权限运行本脚本 (sudo bash install.sh)"
  exit 1
fi

ARCH=$(uname -m)
case "${ARCH}" in
  x86_64|amd64)   LOCA_ARCH="x86_64"; XRAY_ARCH="64"; HY_ARCH="amd64" ;;
  aarch64|arm64)  LOCA_ARCH="aarch64"; XRAY_ARCH="arm64-v8a"; HY_ARCH="arm64" ;;
  *) log_err "不支持的架构: ${ARCH}"; exit 1 ;;
esac

VIRT=$(systemd-detect-virt 2>/dev/null || echo "unknown")
KVER=$(uname -r)
log_info "系统检测: Arch=${ARCH} | 虚拟化=${VIRT} | Kernel=${KVER}"

fmt_host_port() {
  local h="${1#\[}"
  h="${h%\]}"
  local p="$2"
  if [[ "${h}" == *:* ]]; then
    if [[ ! "${h}" =~ ^[0-9A-Fa-f:]+$ ]]; then
      log_err "非法的上游主机名 '${1}'（请仅填纯域名或 IP，不要带 :端口）"
      exit 1
    fi
    echo "[${h}]:${p}"
  else
    echo "${h}:${p}"
  fi
}

validate_host_port() {
  local ep="$1"
  local label="$2"
  local re='^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]+):([1-9][0-9]{0,4})$'
  if [[ ! "${ep}" =~ ${re} ]]; then
    log_err "非法的 ${label} 地址: '${ep}'（格式须为 HOST:PORT 或 [IPv6]:PORT，端口 1..65535 且不含前导 0）"
    exit 1
  fi
  local port="${BASH_REMATCH[2]}"
  if (( 10#${port} < 1 || 10#${port} > 65535 )); then
    log_err "非法的 ${label} 端口 (${port}) in '${ep}'（有效范围 1..65535）"
    exit 1
  fi
}

validate_relay_map() {
  local m="$1"
  if [[ "${m}" != *=* ]]; then
    log_err "非法的 --relay-map 参数: '${m}'（格式须为 HOST:PORT=UPSTREAM:PORT[@xhttp-uplink|@cyl-ctrl|@none]）"
    exit 1
  fi
  local lhs="${m%%=*}"
  local rest="${m#*=}"
  local rhs="${rest}"
  local guard=""
  if [[ "${rest}" == *@* ]]; then
    rhs="${rest%@*}"
    guard="${rest##*@}"
    local guard_lc="${guard,,}"
    local guard_re='^(xhttp-uplink|xhttp|uplink|guard|cyl-ctrl|ctrl|control|none|off|raw)$'
    if [[ ! "${guard_lc}" =~ ${guard_re} ]]; then
      log_err "非法的守卫标签 '@${guard}' in '${m}'（支持 @xhttp-uplink / @cyl-ctrl / @none）"
      exit 1
    fi
  fi
  validate_host_port "${lhs}" "--relay-map listen"
  validate_host_port "${rhs}" "--relay-map upstream"
}

ensure_deps() {
  local mode="${1:-main}"
  local need=()
  command -v curl >/dev/null 2>&1 || need+=(curl)
  if [[ "${mode}" == "main" ]]; then
    command -v unzip >/dev/null 2>&1 || need+=(unzip)
    command -v socat >/dev/null 2>&1 || need+=(socat)
    local has_cron=0
    (command -v cron >/dev/null 2>&1 || command -v crond >/dev/null 2>&1) && has_cron=1
    if [[ ${#need[@]} -gt 0 || "${has_cron}" -eq 0 ]]; then
      if command -v apt-get >/dev/null 2>&1; then
        [[ "${has_cron}" -eq 0 ]] && need+=(cron)
        apt-get update -qq && apt-get install -y -qq "${need[@]}" ca-certificates
      elif command -v dnf >/dev/null 2>&1; then
        [[ "${has_cron}" -eq 0 ]] && need+=(cronie)
        dnf install -y -q "${need[@]}" ca-certificates
      elif command -v yum >/dev/null 2>&1; then
        [[ "${has_cron}" -eq 0 ]] && need+=(cronie)
        yum install -y -q "${need[@]}" ca-certificates
      elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache "${need[@]}" ca-certificates bash
      fi
    fi
  else
    if [[ ${#need[@]} -gt 0 ]]; then
      if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq && apt-get install -y -qq "${need[@]}" ca-certificates
      elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q "${need[@]}" ca-certificates
      elif command -v yum >/dev/null 2>&1; then
        yum install -y -q "${need[@]}" ca-certificates
      elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache "${need[@]}" ca-certificates bash
      fi
    fi
  fi
}

cleanup_3xui() {
  if [[ "${UNINSTALL_3XUI}" -eq 1 ]]; then
    log_info "清理原有 3x-ui / x-ui 服务以释放端口..."
    systemctl stop x-ui 2>/dev/null || true
    systemctl disable x-ui 2>/dev/null || true
    pkill -f "/usr/local/x-ui" 2>/dev/null || true
    rm -f /etc/systemd/system/x-ui.service /usr/bin/x-ui /usr/local/bin/x-ui
    rm -rf /usr/local/x-ui /etc/x-ui
    systemctl daemon-reload || true
  fi
}

install_loca_server() {
  if [[ -n "${BINARY_PATH}" && -f "${BINARY_PATH}" ]]; then
    log_info "安装本地预编译 loca-server: ${BINARY_PATH}"
    install -m 755 "${BINARY_PATH}" "${INSTALL_BIN}.tmp"
    if ! "${INSTALL_BIN}.tmp" --version >/dev/null 2>&1; then
      rm -f "${INSTALL_BIN}.tmp"
      log_err "本地 loca-server (${BINARY_PATH}) 无法通过 --version 自检，已中止替换以保护现有服务！"
      exit 1
    fi
    mv -f "${INSTALL_BIN}.tmp" "${INSTALL_BIN}"
    return
  fi
  local dl_url="${BINARY_URL}"
  if [[ -z "${dl_url}" ]]; then
    dl_url="https://github.com/${REPO}/releases/latest/download/loca-server-linux-${LOCA_ARCH}"
  fi
  log_info "下载静态 loca-server: ${dl_url}"
  curl -fSL --retry 3 "${dl_url}" -o "${INSTALL_BIN}.tmp"
  chmod 755 "${INSTALL_BIN}.tmp"
  if ! "${INSTALL_BIN}.tmp" --version >/dev/null 2>&1; then
    rm -f "${INSTALL_BIN}.tmp"
    log_err "下载的 loca-server 无法通过 --version 自检，已中止替换以保护现有服务！"
    exit 1
  fi
  mv -f "${INSTALL_BIN}.tmp" "${INSTALL_BIN}"
}

install_xray() {
  local force="${1:-0}"
  if [[ "${force}" -eq 0 && -x "/usr/local/bin/xray" ]]; then
    log_info "已检测到 Xray: $(/usr/local/bin/xray version | head -n 1)"
    return
  fi
  log_info "安装/更新 Xray-core..."
  local tmpd
  tmpd=$(mktemp -d)
  local url="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${XRAY_ARCH}.zip"
  if curl -fSL --retry 3 "${url}" -o "${tmpd}/xray.zip"; then
    unzip -qo "${tmpd}/xray.zip" -d "${tmpd}"
    install -m 755 "${tmpd}/xray" /usr/local/bin/xray
    mkdir -p /usr/local/share/xray
    [[ -f "${tmpd}/geoip.dat" ]] && cp "${tmpd}/geoip.dat" /usr/local/share/xray/
    [[ -f "${tmpd}/geosite.dat" ]] && cp "${tmpd}/geosite.dat" /usr/local/share/xray/
  else
    log_warn "Xray 下载失败，主协议仍可正常运行"
  fi
  rm -rf "${tmpd}"
}

install_hysteria() {
  local force="${1:-0}"
  if [[ "${force}" -eq 0 && -x "/usr/local/bin/hysteria" ]]; then
    log_info "已检测到 Hysteria2: $(/usr/local/bin/hysteria version | head -n 1)"
    return
  fi
  log_info "安装/更新 Hysteria2..."
  local url="https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-${HY_ARCH}"
  if curl -fSL --retry 3 "${url}" -o /usr/local/bin/hysteria.tmp; then
    install -m 755 /usr/local/bin/hysteria.tmp /usr/local/bin/hysteria
    rm -f /usr/local/bin/hysteria.tmp
  else
    rm -f /usr/local/bin/hysteria.tmp
    log_warn "Hysteria2 下载失败，主协议仍可正常运行"
  fi
}

install_loca_ctl() {
  local script_dir=""
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  fi
  if [[ -n "${script_dir}" && -f "${script_dir}/loca-ctl.sh" ]]; then
    install -m 755 "${script_dir}/loca-ctl.sh" "${CTL_BIN}"
  else
    local ctl_url="https://raw.githubusercontent.com/${REPO}/main/deploy/loca-ctl.sh"
    if curl -fsSL --retry 3 "${ctl_url}" -o "${CTL_BIN}.tmp"; then
      install -m 755 "${CTL_BIN}.tmp" "${CTL_BIN}"
      rm -f "${CTL_BIN}.tmp"
    else
      rm -f "${CTL_BIN}.tmp"
      log_warn "loca-ctl 菜单脚本下载失败（不影响核心服务运行）"
    fi
  fi
}

apply_sysctl_tuning() {
  log_info "写入内核 BDP / FQ+BBR 网络参数 (/etc/sysctl.d/99-locaproxy.conf)..."
  cat >/etc/sysctl.d/99-locaproxy.conf <<'EOF'
# CathaysiaLink High-BDP & Anti-Bufferbloat Sysctl Tuning
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_rmem = 4096 131072 16777216
net.ipv4.tcp_wmem = 4096 131072 16777216
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
net.ipv4.tcp_notsent_lowat = 262144
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_fastopen = 3
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
  sysctl --system >/dev/null 2>&1 || log_warn "部分 sysctl 参数受虚拟化 (${VIRT}) 限制已跳过"
}

open_ufw_port_if_active() {
  local port="$1"
  local proto="${2:-tcp}"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${port}/${proto}" >/dev/null 2>&1 || true
  fi
}

probe_tcp_endpoint() {
  local host="$1"
  local port="$2"
  local clean="${host#\[}"
  clean="${clean%\]}"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$clean" "$port" <<'PY' 2>/dev/null || echo "FAIL"
import socket, sys, time
h, p = sys.argv[1], int(sys.argv[2])
t0 = time.monotonic()
try:
    s = socket.create_connection((h, p), timeout=4.0)
    ms = (time.monotonic() - t0) * 1000.0
    s.close()
    print(f"OK ({ms:.2f} ms)")
except Exception as e:
    print(f"FAIL ({e})")
PY
  elif timeout 3 bash -c "exec 3<>/dev/tcp/${clean}/${port}" 2>/dev/null; then
    echo "OK"
  else
    echo "FAIL"
  fi
}

detect_public_ip() {
  curl -fsS --max-time 4 https://api.ipify.org 2>/dev/null \
    || curl -fsS --max-time 4 https://ifconfig.me 2>/dev/null \
    || hostname -I 2>/dev/null | awk '{print $1}'
}

# Lossless in-place binary upgrade mode (preserves DB, certs, and existing active role only)
if [[ "${UPDATE_ONLY}" -eq 1 ]]; then
  ensure_deps "relay"
  install_loca_server
  install_loca_ctl
  if [[ -f "${SERVICE_FILE}" ]] && (systemctl is-enabled --quiet loca-server 2>/dev/null || systemctl is-active --quiet loca-server 2>/dev/null); then
    if [[ "${SKIP_SIDECARS}" -eq 0 ]]; then
      ensure_deps "main"
      install_xray 1
      install_hysteria 1
    fi
    systemctl restart loca-server
    log_info "主落地服务 (loca-server) 与配套内核已无损升级至: $(${INSTALL_BIN} --version)"
  fi
  if [[ -f "${RELAY_SERVICE_FILE}" ]] && (systemctl is-enabled --quiet loca-relay 2>/dev/null || systemctl is-active --quiet loca-relay 2>/dev/null); then
    systemctl restart loca-relay
    log_info "优化线上行中转服务 (loca-relay) 已无损升级至: $(${INSTALL_BIN} --version)"
  fi
  exit 0
fi

# Interactive role selection when neither --role nor --non-interactive was passed
if [[ -z "${ROLE}" && "${NON_INTERACTIVE}" -eq 0 && -t 0 ]]; then
  echo ""
  echo -e "${CYAN}================================================================${NC}"
  echo -e "${CYAN}  CathaysiaLink 一键部署向导 (双机上下行分离 / 单机全栈)${NC}"
  echo -e "${CYAN}================================================================${NC}"
  echo "  1. 主落地 / 大流量下行服务器（完整安装：CYL-Proto v2 + 面板 + Xray + Hysteria2）"
  echo "  2. 精品优化线「上行中转机」（轻量无面板：loca-relay + 防回落熔断守卫 + loca-ctl）"
  echo ""
  read -r -p "请选择本机部署角色 [1-2，默认 1]: " role_choice
  case "${role_choice:-1}" in
    2) ROLE="relay" ;;
    *) ROLE="main" ;;
  esac
fi
ROLE="${ROLE:-main}"

if [[ "${ROLE}" != "main" && "${ROLE}" != "relay" ]]; then
  log_err "非法的 --role 值: '${ROLE}'（仅支持 main 或 relay）"
  exit 1
fi

# ==============================================================================
# ROLE 2: Lightweight Dual-VPS Premium Uplink/Control Relay (`loca-relay`)
# ==============================================================================
if [[ "${ROLE}" == "relay" ]]; then
  if [[ -n "${RELAY_UPSTREAM}" && ${#RELAY_MAPS[@]} -eq 0 ]]; then
    RELAY_MAPS+=(
      "0.0.0.0:443=$(fmt_host_port "${RELAY_UPSTREAM}" 443)@cyl-ctrl"
      "0.0.0.0:8443=$(fmt_host_port "${RELAY_UPSTREAM}" 8443)@xhttp-uplink"
    )
  fi

  if [[ ${#RELAY_MAPS[@]} -eq 0 ]]; then
    if [[ "${NON_INTERACTIVE}" -eq 1 || ! -t 0 ]]; then
      log_err "中转机非交互模式必须提供至少一个 --relay-map 或 --relay-upstream 参数"
      exit 1
    fi
    echo ""
    echo -e "${CYAN}=== 精品优化线「上行中转机」配置向导 ===${NC}"
    echo "本机仅负责低延迟信令与上行转发（占总流量 0.1%~5%），并自动拦截忽略下行分离的旧版客户端。"
    echo ""
    read -r -p "1. 请输入主落地大流量 VPS 地址（域名或 IP，如 datalixde.cathaysiacloud.pro）: " up_host
    up_host="${up_host// /}"
    [[ -n "${up_host}" ]] || { log_err "主落地 VPS 地址不能为空"; exit 1; }

    read -r -p "2. CYL-Proto v2 控制上行转发端口 [本机端口，默认 443，填 0 跳过]: " cyl_lport
    cyl_lport="${cyl_lport:-443}"
    if [[ "${cyl_lport}" != "0" ]]; then
      read -r -p "   对应主 VPS 的 CYL 端口 [默认 443]: " cyl_rport
      cyl_rport="${cyl_rport:-443}"
      RELAY_MAPS+=("0.0.0.0:${cyl_lport}=$(fmt_host_port "${up_host}" "${cyl_rport}")@cyl-ctrl")
    fi

    read -r -p "3. VLESS XHTTP 上行转发端口 [本机端口，默认 8443，填 0 跳过]: " vless_lport
    vless_lport="${vless_lport:-8443}"
    if [[ "${vless_lport}" != "0" ]]; then
      read -r -p "   对应主 VPS 的 VLESS 端口 [默认 8443]: " vless_rport
      vless_rport="${vless_rport:-8443}"
      RELAY_MAPS+=("0.0.0.0:${vless_lport}=$(fmt_host_port "${up_host}" "${vless_rport}")@xhttp-uplink")
    fi

    read -r -p "4. XHTTP 防回落优化线熔断阈值（KiB，回车默认 256）: " s2c_in
    s2c_in="${s2c_in// /}"
    if [[ -n "${s2c_in}" ]]; then
      RELAY_MAX_S2C_KB="${s2c_in}"
    fi
  fi

  [[ ${#RELAY_MAPS[@]} -gt 0 ]] || { log_err "至少需要配置一条转发映射"; exit 1; }
  for m in "${RELAY_MAPS[@]}"; do
    validate_relay_map "${m}"
  done
  if [[ -n "${RELAY_MAX_S2C_KB}" ]]; then
    if [[ ! "${RELAY_MAX_S2C_KB}" =~ ^[1-9][0-9]*$ ]] || (( 10#${RELAY_MAX_S2C_KB} < 64 || 10#${RELAY_MAX_S2C_KB} > 65536 )); then
      log_err "非法的 --relay-max-s2c-kb 参数: '${RELAY_MAX_S2C_KB}'（必须为 64..65536 之间的整数）"
      exit 1
    fi
  fi
  if [[ "${RELAY_STATUS_ADDR}" != "none" ]]; then
    validate_host_port "${RELAY_STATUS_ADDR}" "--relay-status-addr"
  fi

  ensure_deps "relay"
  cleanup_3xui
  install_loca_server
  install_loca_ctl
  apply_sysctl_tuning

  # Stop, disable, and archive conflicting main server unit so --update-only never resurrects it
  if [[ -f "${SERVICE_FILE}" ]]; then
    log_warn "检测到本机存在 loca-server 服务，已停用并移出 systemd 以释放转发端口..."
    systemctl stop loca-server 2>/dev/null || true
    systemctl disable loca-server 2>/dev/null || true
    mkdir -p "${DATA_DIR}"
    mv -f "${SERVICE_FILE}" "${DATA_DIR}/loca-server.service.disabled"
  fi

  mkdir -p "${DATA_DIR}/logs"
  EXEC_ARGS="--data-dir ${DATA_DIR}"
  for m in "${RELAY_MAPS[@]}"; do
    EXEC_ARGS+=" --relay-map ${m}"
    lp="${m%%=*}"
    lp="${lp##*:}"
    open_ufw_port_if_active "${lp}" "tcp"
  done
  if [[ -n "${RELAY_MAX_S2C_KB}" ]]; then
    EXEC_ARGS+=" --relay-max-s2c-kb ${RELAY_MAX_S2C_KB}"
  fi
  if [[ "${RELAY_STATUS_ADDR}" != "none" ]]; then
    EXEC_ARGS+=" --relay-status-addr ${RELAY_STATUS_ADDR}"
  fi

  cat >"${RELAY_SERVICE_FILE}" <<EOF
[Unit]
Description=CathaysiaLink Dual-VPS Uplink/Control Relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_BIN} ${EXEC_ARGS}
Restart=always
RestartSec=2
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable loca-relay
  systemctl restart loca-relay
  sleep 2

  RELAY_IP=$(detect_public_ip)
  echo ""
  echo -e "${CYAN}================================================================${NC}"
  echo -e "${GREEN}  CathaysiaLink 双机上行中转服务 (loca-relay) 已启动！${NC}"
  echo -e "${CYAN}================================================================${NC}"
  echo -e "  内核版本   : $(${INSTALL_BIN} --version)"
  echo -e "  本机公网IP : ${YELLOW}${RELAY_IP}${NC}"
  echo -e "  状态接口   : ${RELAY_STATUS_ADDR}"
  echo -e "  转发映射与上游连通性探测 :"
  FIRST_CYL_PORT=""
  FIRST_VLESS_PORT=""
  for m in "${RELAY_MAPS[@]}"; do
    lhs="${m%%=*}"
    rhs="${m#*=}"
    guard="none"
    if [[ "${rhs}" == *@* ]]; then
      guard="${rhs##*@}"
      guard="${guard,,}"
      rhs="${rhs%@*}"
    fi
    lp="${lhs##*:}"
    rp="${rhs##*:}"
    rh="${rhs%:*}"
    probe_res=$(probe_tcp_endpoint "${rh}" "${rp}")
    echo -e "    - ${lhs} -> ${rhs} [@${guard}] | 上游探测: ${probe_res}"
    if [[ "${guard}" == "cyl-ctrl" || "${guard}" == "ctrl" || "${guard}" == "control" ]]; then
      [[ -z "${FIRST_CYL_PORT}" ]] && FIRST_CYL_PORT="${lp}"
    elif [[ "${guard}" == "xhttp-uplink" || "${guard}" == "xhttp" || "${guard}" == "uplink" || "${guard}" == "guard" ]]; then
      [[ -z "${FIRST_VLESS_PORT}" ]] && FIRST_VLESS_PORT="${lp}"
    fi
  done
  echo ""
  echo -e "  ${CYAN}下一步（完成双机闭环）：回到「主落地 VPS」二选一配置：${NC}"
  echo -e "    方式 A（Web 面板）：进入「全局设置 -> 双机上下行分离」，填入："
  [[ -n "${FIRST_CYL_PORT}" ]] && echo -e "      • CYL v2 控制上行端点 : ${YELLOW}${RELAY_IP}:${FIRST_CYL_PORT}${NC}"
  [[ -n "${FIRST_VLESS_PORT}" ]] && echo -e "      • VLESS XHTTP 上行主机: ${YELLOW}${RELAY_IP}${NC}  端口: ${YELLOW}${FIRST_VLESS_PORT}${NC}"
  if [[ -n "${FIRST_VLESS_PORT}" ]]; then
    echo -e "    方式 B（主 VPS 终端一键命令）："
    echo -e "      ${YELLOW}systemctl stop loca-server && loca-server --data-dir /etc/locaproxy --set-split-uplink '${RELAY_IP}' --set-split-vless-port ${FIRST_VLESS_PORT} --set-split-cyl-port ${FIRST_CYL_PORT:-0} && systemctl start loca-server${NC}"
  elif [[ -n "${FIRST_CYL_PORT}" ]]; then
    echo -e "    方式 B（仅开启 CYL 控制上行分流）：请在主 VPS 面板「全局设置 -> CYL v2 控制上行端点」填入 ${YELLOW}${RELAY_IP}:${FIRST_CYL_PORT}${NC}"
  fi
  echo ""
  echo -e "  本机运维菜单 : ${YELLOW}loca-ctl${NC}  |  实时分流统计: ${YELLOW}loca-ctl relay-stats${NC}  |  回落拦截记录: ${YELLOW}loca-ctl leaks${NC}"
  echo -e "${CYAN}================================================================${NC}"
  exit 0
fi

# ==============================================================================
# ROLE 1: Main Large-Traffic Downlink Server (`loca-server`)
# ==============================================================================
interactive_wizard() {
  if [[ "${NON_INTERACTIVE}" -eq 1 || ! -t 0 ]]; then
    return
  fi
  echo ""
  echo -e "${CYAN}=== CathaysiaLink 主落地服务器初始化向导 ===${NC}"
  echo "建议提前将域名 A 记录解析到本机公网 IP，以签发真实 TLS 证书（避免自签 IP 证书特征）。"
  echo ""
  if [[ -z "${DOMAIN}" ]]; then
    read -r -p "1. 请输入已解析到本机的域名（直接回车则回退为纯 IP 模式）: " DOMAIN
    DOMAIN="${DOMAIN// /}"
  fi
  if [[ -n "${DOMAIN}" && -z "${ACME_EMAIL}" ]]; then
    read -r -p "2. 请输入证书通知邮箱（回车默认 acme@${DOMAIN}）: " ACME_EMAIL
  fi
  if [[ -z "${PANEL_PORT}" ]]; then
    read -r -p "3. 面板监听端口（回车默认 20530）: " PANEL_PORT
  fi
  if [[ -z "${ADMIN_USER}" ]]; then
    read -r -p "4. 面板管理员用户名（回车默认 admin 或保持现有配置）: " ADMIN_USER
  fi
  if [[ -z "${ADMIN_PASS}" ]]; then
    read -r -s -p "5. 面板管理员密码（回车自动生成或保持现有密码）: " ADMIN_PASS
    echo ""
  fi
}

issue_acme_cert() {
  local dom="$1"
  local email="${ACME_EMAIL:-acme@${dom}}"
  mkdir -p "${CERT_DIR}"
  local cert_out="${CERT_DIR}/${dom}.crt"
  local key_out="${CERT_DIR}/${dom}.key"

  if [[ ! -x "/root/.acme.sh/acme.sh" ]]; then
    log_info "安装 acme.sh 自动证书工具..."
    curl -fsSL https://get.acme.sh | sh -s "email=${email}"
  fi

  local acme="/root/.acme.sh/acme.sh"
  if [[ -s "${cert_out}" && -s "${key_out}" ]]; then
    log_info "检测到现有证书 ${cert_out}，执行按需续期检查（不重复消耗签发配额）..."
    "${acme}" --renew -d "${dom}" --ecc >/dev/null 2>&1 || true
  else
    log_info "为域名 ${dom} 申请 Let's Encrypt ECDSA 证书（需要 80 端口空闲）..."
    "${acme}" --set-default-ca --server letsencrypt >/dev/null 2>&1 || true
    if ! "${acme}" --issue -d "${dom}" --standalone --keylength ec-256; then
      log_warn "Let's Encrypt 签发失败，尝试回退 ZeroSSL..."
      "${acme}" --set-default-ca --server zerossl >/dev/null 2>&1 || true
      "${acme}" --register-account -m "${email}" >/dev/null 2>&1 || true
      "${acme}" --issue -d "${dom}" --standalone --keylength ec-256
    fi
  fi

  "${acme}" --install-cert -d "${dom}" --ecc \
    --fullchain-file "${cert_out}" \
    --key-file "${key_out}" \
    --reloadcmd "systemctl restart loca-server"

  chmod 600 "${key_out}"
  chmod 644 "${cert_out}"
  log_info "TLS 证书已安装至 ${cert_out}（已配置自动续期与服务重载）"
  CERT_FILE="${cert_out}"
  KEY_FILE="${key_out}"
}

ensure_deps "main"
cleanup_3xui
interactive_wizard

PANEL_PORT="${PANEL_PORT:-20530}"
CERT_FILE=""
KEY_FILE=""

install_loca_server
if [[ "${SKIP_SIDECARS}" -eq 0 ]]; then
  install_xray 0
  install_hysteria 0
fi
install_loca_ctl
apply_sysctl_tuning

mkdir -p "${DATA_DIR}"
PUB_IP=$(detect_public_ip)

if [[ -n "${DOMAIN}" ]]; then
  issue_acme_cert "${DOMAIN}"
else
  log_warn "未提供域名，将使用纯 IP 回退模式（建议后续通过 --domain 补配真实证书）"
fi

systemctl stop loca-test 2>/dev/null || true

INIT_ARGS=(--data-dir "${DATA_DIR}" --public-host "${PUB_IP}" --panel-port "${PANEL_PORT}" --udp-obfs "${UDP_OBFS}" --init)
if [[ -n "${DOMAIN}" && -n "${CERT_FILE}" && -n "${KEY_FILE}" ]]; then
  INIT_ARGS+=(--domain "${DOMAIN}" --cert "${CERT_FILE}" --key "${KEY_FILE}")
fi
if [[ -n "${ADMIN_USER}" ]]; then
  INIT_ARGS+=(--admin-user "${ADMIN_USER}")
fi
if [[ -n "${ADMIN_PASS}" ]]; then
  INIT_ARGS+=(--admin-pass "${ADMIN_PASS}")
fi

INIT_OUT=$("${INSTALL_BIN}" "${INIT_ARGS[@]}")

open_ufw_port_if_active 443 tcp
open_ufw_port_if_active 443 udp
open_ufw_port_if_active 8443 tcp
open_ufw_port_if_active 8443 udp
open_ufw_port_if_active "${PANEL_PORT}" tcp

cat >"${SERVICE_FILE}" <<EOF
[Unit]
Description=CathaysiaLink Server (CYL-Proto v2 + Panel + Xray/Hysteria2)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_BIN} --data-dir ${DATA_DIR}
Restart=always
RestartSec=2
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
EOF

# Stop and archive conflicting relay service if previously installed on the same machine
if [[ -f "${RELAY_SERVICE_FILE}" ]]; then
  log_warn "检测到本机存在 loca-relay 服务，已停用并移出 systemd 以释放端口..."
  systemctl stop loca-relay 2>/dev/null || true
  systemctl disable loca-relay 2>/dev/null || true
  mv -f "${RELAY_SERVICE_FILE}" "${DATA_DIR}/loca-relay.service.disabled"
fi

systemctl daemon-reload
systemctl enable loca-server
systemctl restart loca-server
sleep 2

TLS_SUMMARY=$( [[ -n "${DOMAIN}" ]] && echo "OwnCert (${DOMAIN})" || echo "BorrowDecoy (纯 IP)" )
echo ""
echo -e "${CYAN}${INIT_OUT}${NC}"
echo -e "  管理命令     : ${YELLOW}loca-ctl${NC}"
echo -e "  TLS 模式     : ${TLS_SUMMARY}"
echo -e "  UDP 混淆     : ${UDP_OBFS}"
echo -e "  监听端口     : CYL TCP/UDP :443 (跳 30000-39999) | VLESS TCP :8443 | Hy2 UDP :8443 (跳 40000-49999)"
echo -e "  双机分流闭环 : 在终端运行 ${YELLOW}loca-ctl${NC} 选 [3] 或在面板「全局设置」即可一键生成优化线中转机部署命令"
echo ""
