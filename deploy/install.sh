#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# CathaysiaLink v2.1 (CathaysiaPanel + CYL-Proto v1.3 + Xray + Hysteria2)
# One-Click Transit VPS Installer (like 3x-ui, built for MCN multi-country teams)
#
# Usage (from GitHub):
#   bash <(curl -Ls https://raw.githubusercontent.com/lutingliang09-cpu/cathaysialink/main/deploy/install.sh)
#
# Optional flags:
#   --repo owner/repo     Override GitHub repository (default: lutingliang09-cpu/cathaysialink)
#   --binary /path/bin    Install from pre-uploaded local loca-server binary
#   --url https://...     Install loca-server from direct URL
#   --panel-port 20530    Override LocaPanel Web UI port
#   --skip-sidecars       Skip installing official xray & hysteria binaries
#   --uninstall-3xui      Cleanly stop & remove existing 3x-ui before installing
# ==============================================================================

REPO="${LOCA_REPO:-lutingliang09-cpu/cathaysialink}"
INSTALL_BIN="/usr/local/bin/loca-server"
CTL_BIN="/usr/local/bin/loca-ctl"
DATA_DIR="/etc/locaproxy"
DB_FILE="${DATA_DIR}/panel_db.json"
SERVICE_FILE="/etc/systemd/system/loca-server.service"

BINARY_PATH=""
BINARY_URL=""
PANEL_PORT="20530"
SKIP_SIDECARS=0
UNINSTALL_3XUI=0

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_info() { echo -e "${GREEN}[CathaysiaPanel]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_err()  { echo -e "${RED}[ERROR]${NC} $*" >&2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)           REPO="$2"; shift 2 ;;
    --binary)         BINARY_PATH="$2"; shift 2 ;;
    --url)            BINARY_URL="$2"; shift 2 ;;
    --panel-port)     PANEL_PORT="$2"; shift 2 ;;
    --skip-sidecars)  SKIP_SIDECARS=1; shift ;;
    --uninstall-3xui) UNINSTALL_3XUI=1; shift ;;
    *) log_err "Unknown arg: $1"; exit 1 ;;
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

# Ensure curl, unzip, ca-certificates exist
ensure_deps() {
  local need=()
  command -v curl >/dev/null 2>&1 || need+=(curl)
  command -v unzip >/dev/null 2>&1 || need+=(unzip)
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
}

cleanup_3xui() {
  if [[ "${UNINSTALL_3XUI}" -eq 1 ]]; then
    log_info "正在清理原有 3x-ui / x-ui 服务以释放 443/8443 端口..."
    systemctl stop x-ui 2>/dev/null || true
    systemctl disable x-ui 2>/dev/null || true
    pkill -f "/usr/local/x-ui" 2>/dev/null || true
    rm -f /etc/systemd/system/x-ui.service /usr/bin/x-ui /usr/local/bin/x-ui
    rm -rf /usr/local/x-ui /etc/x-ui
    systemctl daemon-reload || true
    log_info "3x-ui 清理完成"
  fi
}

install_loca_server() {
  if [[ -n "${BINARY_PATH}" && -f "${BINARY_PATH}" ]]; then
    log_info "安装本地预编译 loca-server: ${BINARY_PATH}"
    install -m 755 "${BINARY_PATH}" "${INSTALL_BIN}"
    return
  fi
  local dl_url="${BINARY_URL}"
  if [[ -z "${dl_url}" ]]; then
    dl_url="https://github.com/${REPO}/releases/latest/download/loca-server-linux-${LOCA_ARCH}"
  fi
  log_info "从 GitHub Releases 下载静态 loca-server: ${dl_url}"
  curl -fSL --retry 3 "${dl_url}" -o "${INSTALL_BIN}.tmp"
  install -m 755 "${INSTALL_BIN}.tmp" "${INSTALL_BIN}"
  rm -f "${INSTALL_BIN}.tmp"
}

install_xray() {
  if [[ -x "/usr/local/bin/xray" ]]; then
    log_info "已检测到 Xray: $(/usr/local/bin/xray version | head -n 1)"
    return
  fi
  log_info "安装官方最新 Xray-core (VLESS + XHTTP + REALITY)..."
  local tmpd
  tmpd=$(mktemp -d)
  local url="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${XRAY_ARCH}.zip"
  if curl -fSL --retry 3 "${url}" -o "${tmpd}/xray.zip"; then
    unzip -qo "${tmpd}/xray.zip" -d "${tmpd}"
    install -m 755 "${tmpd}/xray" /usr/local/bin/xray
    mkdir -p /usr/local/share/xray
    [[ -f "${tmpd}/geoip.dat" ]] && cp "${tmpd}/geoip.dat" /usr/local/share/xray/
    [[ -f "${tmpd}/geosite.dat" ]] && cp "${tmpd}/geosite.dat" /usr/local/share/xray/
    log_info "Xray 安装成功: $(/usr/local/bin/xray version | head -n 1)"
  else
    log_warn "Xray 下载失败，LocaProto 主通道仍可正常工作，稍后可用 loca-ctl 补装 Xray"
  fi
  rm -rf "${tmpd}"
}

install_hysteria() {
  if [[ -x "/usr/local/bin/hysteria" ]]; then
    log_info "已检测到 Hysteria2: $(/usr/local/bin/hysteria version | head -n 1)"
    return
  fi
  log_info "安装官方最新 Hysteria2 (UDP + 端口跳跃 + expr ACL)..."
  local url="https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-${HY_ARCH}"
  if curl -fSL --retry 3 "${url}" -o /usr/local/bin/hysteria.tmp; then
    install -m 755 /usr/local/bin/hysteria.tmp /usr/local/bin/hysteria
    rm -f /usr/local/bin/hysteria.tmp
    log_info "Hysteria2 安装成功: $(/usr/local/bin/hysteria version | head -n 1)"
  else
    rm -f /usr/local/bin/hysteria.tmp
    log_warn "Hysteria2 下载失败，稍后可用 loca-ctl 补装"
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
    curl -fsSL "${ctl_url}" -o "${CTL_BIN}.tmp" && install -m 755 "${CTL_BIN}.tmp" "${CTL_BIN}" && rm -f "${CTL_BIN}.tmp" || true
  fi
}

apply_sysctl_tuning() {
  log_info "写入晚高峰高 BDP / 1~4 核均衡抗丢包 sysctl (/etc/sysctl.d/99-locaproxy.conf)..."
  cat >/etc/sysctl.d/99-locaproxy.conf <<'EOF'
# LocaProxy v2.0 Evening-Peak High-BDP & Anti-Bufferbloat Tuning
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

ensure_deps
cleanup_3xui
install_loca_server
if [[ "${SKIP_SIDECARS}" -eq 0 ]]; then
  install_xray
  install_hysteria
fi
install_loca_ctl
apply_sysctl_tuning

mkdir -p "${DATA_DIR}"
PUB_IP=$(curl -fsS --max-time 4 https://api.ipify.org 2>/dev/null || curl -fsS --max-time 4 https://ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')

# Stop temporary unit if present
systemctl stop loca-test 2>/dev/null || true

# Initialize panel_db.json (preserves existing DB on upgrade!)
INIT_OUT=$("${INSTALL_BIN}" --data-dir "${DATA_DIR}" --public-host "${PUB_IP}" --panel-port "${PANEL_PORT}" --init)

cat >"${SERVICE_FILE}" <<EOF
[Unit]
Description=LocaProxy v2.0 Enterprise Server (LocaProto v1.3 + LocaPanel + Xray/Hysteria2)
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

systemctl daemon-reload
systemctl enable loca-server
systemctl restart loca-server
sleep 1.5

echo ""
echo -e "${CYAN}${INIT_OUT}${NC}"
echo -e "  终端快捷菜单 : ${YELLOW}loca-ctl${NC}"
echo -e "  三协议端口   : CYL-Proto TCP/UDP :443 (跳 30000-39999) | VLESS TCP :8443 | Hy2 UDP :8443 (跳 40000-49999)"
echo ""
