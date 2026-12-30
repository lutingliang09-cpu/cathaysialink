#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# CathaysiaLink Server Installer (CYL-Proto v2 + Panel + Xray + Hysteria2)
# Interactive 3x-ui-style setup with first-class ACME TLS certificate issuance
#
# Usage:
#   bash <(curl -Ls https://raw.githubusercontent.com/lutingliang09-cpu/cathaysialink/main/deploy/install.sh)
#
# Non-interactive flags:
#   --domain fqdn         Domain already resolved to this VPS (issues real ACME TLS cert)
#   --email addr          ACME registration email (optional; defaults to acme@<domain>)
#   --panel-port 20530    Panel Web UI port
#   --admin-user admin    Panel admin username
#   --admin-pass secret   Panel admin password
#   --udp-obfs true|false Enable/disable stateless BLAKE3 UDP obfuscation (default true)
#   --binary /path/bin    Install from pre-uploaded local loca-server binary
#   --url https://...     Install loca-server from direct URL
#   --repo owner/repo     Override GitHub repository (default: lutingliang09-cpu/cathaysialink)
#   --skip-sidecars       Skip installing xray & hysteria binaries
#   --uninstall-3xui      Stop & remove existing 3x-ui before installing
#   --relay-map L=U       Deploy lightweight Dual-VPS CN2/9929 uplink relay service (repeatable)
#   --non-interactive     Do not prompt for interactive input
# ==============================================================================

REPO="${LOCA_REPO:-lutingliang09-cpu/cathaysialink}"
INSTALL_BIN="/usr/local/bin/loca-server"
CTL_BIN="/usr/local/bin/loca-ctl"
DATA_DIR="/etc/locaproxy"
CERT_DIR="${DATA_DIR}/certs"
DB_FILE="${DATA_DIR}/panel_db.json"
SERVICE_FILE="/etc/systemd/system/loca-server.service"
RELAY_SERVICE_FILE="/etc/systemd/system/loca-relay.service"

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
RELAY_MAPS=()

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
    --repo)            REPO="$2"; shift 2 ;;
    --binary)          BINARY_PATH="$2"; shift 2 ;;
    --url)             BINARY_URL="$2"; shift 2 ;;
    --domain)          DOMAIN="$2"; shift 2 ;;
    --email)           ACME_EMAIL="$2"; shift 2 ;;
    --panel-port)      PANEL_PORT="$2"; shift 2 ;;
    --admin-user)      ADMIN_USER="$2"; shift 2 ;;
    --admin-pass)      ADMIN_PASS="$2"; shift 2 ;;
    --udp-obfs)        UDP_OBFS="$2"; shift 2 ;;
    --skip-sidecars)   SKIP_SIDECARS=1; shift ;;
    --uninstall-3xui)  UNINSTALL_3XUI=1; shift ;;
    --relay-map)
      [[ $# -ge 2 ]] || { log_err "--relay-map 缺少参数 (示例: 0.0.0.0:443=dl.example.com:443)"; exit 1; }
      RELAY_MAPS+=("$2"); shift 2 ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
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

ensure_deps() {
  local need=()
  command -v curl >/dev/null 2>&1 || need+=(curl)
  command -v unzip >/dev/null 2>&1 || need+=(unzip)
  command -v socat >/dev/null 2>&1 || need+=(socat)
  local has_cron=0
  command -v cron >/dev/null 2>&1 || command -v crond >/dev/null 2>&1 && has_cron=1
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

interactive_wizard() {
  if [[ "${NON_INTERACTIVE}" -eq 1 || ! -t 0 ]]; then
    return
  fi
  echo ""
  echo -e "${CYAN}=== CathaysiaLink 服务端初始化向导 ===${NC}"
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
  log_info "下载静态 loca-server: ${dl_url}"
  curl -fSL --retry 3 "${dl_url}" -o "${INSTALL_BIN}.tmp"
  install -m 755 "${INSTALL_BIN}.tmp" "${INSTALL_BIN}"
  rm -f "${INSTALL_BIN}.tmp"
}

install_xray() {
  if [[ -x "/usr/local/bin/xray" ]]; then
    log_info "已检测到 Xray: $(/usr/local/bin/xray version | head -n 1)"
    return
  fi
  log_info "安装 Xray-core..."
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
  if [[ -x "/usr/local/bin/hysteria" ]]; then
    log_info "已检测到 Hysteria2: $(/usr/local/bin/hysteria version | head -n 1)"
    return
  fi
  log_info "安装 Hysteria2..."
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
    curl -fsSL "${ctl_url}" -o "${CTL_BIN}.tmp" && install -m 755 "${CTL_BIN}.tmp" "${CTL_BIN}" && rm -f "${CTL_BIN}.tmp" || true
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

ensure_deps
cleanup_3xui

# Lightweight Dual-VPS Uplink/Control Relay installation path (no panel / no DB / no sidecars)
if [[ ${#RELAY_MAPS[@]} -gt 0 ]]; then
  for m in "${RELAY_MAPS[@]}"; do
    if [[ ! "${m}" =~ ^[A-Za-z0-9._\[\]:-]+:[0-9]{1,5}=[A-Za-z0-9._\[\]:-]+:[0-9]{1,5}(@(xhttp-uplink|xhttp|uplink|guard|cyl-ctrl|ctrl|control|none|off|raw))?$ ]]; then
      log_err "非法的 --relay-map 参数: '${m}'（格式须为 HOST:PORT=UPSTREAM:PORT[@xhttp-uplink|@cyl-ctrl|@none]，禁止空格、换行或特殊符号）"
      exit 1
    fi
  done
  install_loca_server
  apply_sysctl_tuning
  mkdir -p "${DATA_DIR}/logs"
  EXEC_ARGS="--data-dir ${DATA_DIR}"
  for m in "${RELAY_MAPS[@]}"; do
    EXEC_ARGS+=" --relay-map ${m}"
  done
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
  sleep 1
  echo ""
  log_info "双机上行中转服务 (loca-relay) 已启动！"
  for m in "${RELAY_MAPS[@]}"; do
    echo "  转发映射: ${m}"
  done
  echo "  查看状态: systemctl status loca-relay --no-pager"
  exit 0
fi

interactive_wizard

PANEL_PORT="${PANEL_PORT:-20530}"
CERT_FILE=""
KEY_FILE=""

install_loca_server
if [[ "${SKIP_SIDECARS}" -eq 0 ]]; then
  install_xray
  install_hysteria
fi
install_loca_ctl
apply_sysctl_tuning

mkdir -p "${DATA_DIR}"
PUB_IP=$(curl -fsS --max-time 4 https://api.ipify.org 2>/dev/null || curl -fsS --max-time 4 https://ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')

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

systemctl daemon-reload
systemctl enable loca-server
systemctl restart loca-server
sleep 1.5

TLS_SUMMARY=$( [[ -n "${DOMAIN}" ]] && echo "OwnCert (${DOMAIN})" || echo "BorrowDecoy (纯 IP)" )
echo ""
echo -e "${CYAN}${INIT_OUT}${NC}"
echo -e "  管理命令     : ${YELLOW}loca-ctl${NC}"
echo -e "  TLS 模式     : ${TLS_SUMMARY}"
echo -e "  UDP 混淆     : ${UDP_OBFS}"
echo -e "  监听端口     : CYL TCP/UDP :443 (跳 30000-39999) | VLESS TCP :8443 | Hy2 UDP :8443 (跳 40000-49999)"
echo ""
