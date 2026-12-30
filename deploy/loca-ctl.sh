#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# loca-ctl — CathaysiaLink 主落地服务器 & 双机优化线中转机 统一运维菜单
# Supports interactive menu AND direct subcommands:
#   loca-ctl [status | relay-stats | leaks | probe | split-cmd]
# ==============================================================================

BIN="/usr/local/bin/loca-server"
DATA_DIR="/etc/locaproxy"
REPO="${LOCA_REPO:-lutingliang09-cpu/cathaysialink}"
MAIN_SVC="/etc/systemd/system/loca-server.service"
RELAY_SVC="/etc/systemd/system/loca-relay.service"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}请使用 root 运行 loca-ctl${NC}"
  exit 1
fi

get_version() {
  if [[ -x "${BIN}" ]]; then
    "${BIN}" --version 2>/dev/null || echo "loca-server"
  else
    echo "未安装"
  fi
}

detect_role() {
  local has_main=0 has_relay=0
  [[ -f "${MAIN_SVC}" ]] && has_main=1
  [[ -f "${RELAY_SVC}" ]] && has_relay=1
  if [[ "${has_relay}" -eq 1 && "${has_main}" -eq 0 ]]; then
    echo "relay"
  elif [[ "${has_main}" -eq 1 && "${has_relay}" -eq 0 ]]; then
    echo "main"
  elif [[ "${has_relay}" -eq 1 && "${has_main}" -eq 1 ]]; then
    if systemctl is-active --quiet loca-relay 2>/dev/null || systemctl is-enabled --quiet loca-relay 2>/dev/null; then
      echo "relay"
    else
      echo "main"
    fi
  else
    echo "none"
  fi
}

validate_host_port_ctl() {
  local ep="$1"
  local re='^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]+):([1-9][0-9]{0,4})$'
  [[ "${ep}" =~ ${re} ]] || return 1
  local port="${BASH_REMATCH[2]}"
  (( 10#${port} >= 1 && 10#${port} <= 65535 ))
}

validate_port_num() {
  local p="$1"
  local allow_zero="${2:-0}"
  if [[ "${allow_zero}" -eq 1 && "${p}" == "0" ]]; then
    return 0
  fi
  [[ "${p}" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#${p} >= 1 && 10#${p} <= 65535 ))
}

extract_relay_status_addr() {
  if [[ -f "${RELAY_SVC}" ]]; then
    local line
    line=$(grep -E '^ExecStart=' "${RELAY_SVC}" | head -n 1 || true)
    if [[ "${line}" =~ --relay-status-addr[[:space:]]+([^[:space:]]+) ]]; then
      echo "${BASH_REMATCH[1]}"
      return
    fi
    echo "none"
    return
  fi
  echo "127.0.0.1:19100"
}

show_relay_stats() {
  local addr
  addr=$(extract_relay_status_addr)
  if [[ "${addr}" == "none" ]]; then
    echo -e "${YELLOW}当前 loca-relay 未启用 --relay-status-addr 本地状态接口。${NC}"
    systemctl status loca-relay --no-pager -l 2>/dev/null | head -n 15 || true
    return 0
  fi
  echo -e "${CYAN}--- 优化线上行中转实时分流与防泄漏统计 (http://${addr}/status) ---${NC}"
  local raw
  if ! raw=$(curl -g -fsS --max-time 3 "http://${addr}/status" 2>/dev/null); then
    echo -e "${YELLOW}无法连接状态接口 http://${addr}/status（请确认 loca-relay 正在运行）${NC}"
    systemctl status loca-relay --no-pager -l 2>/dev/null | head -n 15 || true
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import json, sys
def fmt(b):
    for u in ("B", "KiB", "MiB", "GiB"):
        if b < 1024 or u == "GiB":
            return f"{b:.2f} {u}" if u != "B" else f"{b} B"
        b /= 1024.0
try:
    d = json.load(sys.stdin)
except Exception as e:
    print(f"  (状态 JSON 解析失败: {e})")
    sys.exit(0)
maps = d.get("mappings", [])
if not maps:
    print("  (暂无转发映射)")
    sys.exit(0)
for m in maps:
    c2s = m.get("c2s_bytes", 0)
    s2c = m.get("s2c_bytes", 0)
    tot = max(1, c2s + s2c)
    s2c_pct = 100.0 * s2c / tot
    listen = m.get("listen", "?")
    upstream = m.get("upstream", "?")
    guard = m.get("guard", "?")
    active_conns = m.get("active_conns", 0)
    total_conns = m.get("total_conns", 0)
    leak_blocks = m.get("leak_blocks", 0)
    print(f"  [{listen} -> {upstream}]  守卫: @{guard}")
    print(f"    连接数: 活跃 {active_conns} / 累计 {total_conns}")
    print(f"    流量  : 上行(c2s) {fmt(c2s)} | 回传(s2c) {fmt(s2c)} (回传占比 {s2c_pct:.1f}%)")
    print(f"    防回落拦截: {leak_blocks} 次")
' <<< "${raw}"
  else
    echo "${raw}"
  fi
}

show_relay_leaks() {
  local addr
  addr=$(extract_relay_status_addr)
  echo -e "${CYAN}--- 近期回落优化线强断记录 (实时内存缓存) ---${NC}"
  local raw
  if [[ "${addr}" == "none" ]]; then
    echo "  (未启用 --relay-status-addr，跳过内存缓存查询)"
  elif ! raw=$(curl -g -fsS --max-time 3 "http://${addr}/status" 2>/dev/null); then
    echo -e "${YELLOW}  (无法连接 http://${addr}/status，已回退查看 systemd 日志)${NC}"
  elif ! command -v python3 >/dev/null 2>&1; then
    echo -e "${YELLOW}  (未安装 python3，跳过 JSON 格式化；完整状态可手动 curl -g http://${addr}/status)${NC}"
  else
    python3 -c '
import datetime, json, sys
try:
    d = json.load(sys.stdin)
except Exception as e:
    print(f"  (状态 JSON 解析失败: {e})")
    sys.exit(0)
found = False
for m in d.get("mappings", []):
    listen = m.get("listen", "?")
    for b in m.get("recent_blocks", []):
        found = True
        ts = datetime.datetime.fromtimestamp(b.get("ts_unix", 0)).strftime("%Y-%m-%d %H:%M:%S")
        lim = b.get("limit_bytes", 0)
        mode = f"收紧{lim // 1024}K" if b.get("tightened") else "标准"
        peer = b.get("peer_ip", "?")
        c2s = b.get("c2s_bytes", 0)
        s2c = b.get("s2c_bytes", 0)
        debt = b.get("debt_bytes", 0)
        print(f"  [{ts}] {listen} peer={peer} c2s={c2s}B s2c={s2c}B debt={debt}B/{lim}B ({mode})")
if not found:
    print("  (当前进程生命周期内无回落优化线拦截记录)")
' <<< "${raw}"
  fi
  echo -e "\n${CYAN}--- systemd 历史熔断告警日志 (最近 30 条) ---${NC}"
  journalctl -u loca-relay --no-pager -n 500 2>/dev/null | grep -E "DOWNLINK_LEAK_BLOCKED|DOWNLINK_LEAK_TIGHTENED" | tail -n 30 || echo "  (无历史拦截日志)"
}

probe_endpoints() {
  local role
  role=$(detect_role)
  if [[ "${role}" == "relay" ]]; then
    echo -e "${CYAN}--- 探测本中转机到主落地 VPS 的 TCP 延迟与丢包 ---${NC}"
    local exec_line
    exec_line=$(grep -E '^ExecStart=' "${RELAY_SVC}" | head -n 1 || true)
    local targets
    targets=$(echo "${exec_line}" | grep -oE -- '--relay-map[[:space:]]+[^[:space:]]+' | awk '{print $2}' || true)
    if [[ -z "${targets}" ]]; then
      echo "  (未解析到转发映射)"
      return
    fi
    while IFS= read -r m; do
      [[ -z "${m}" ]] && continue
      local rhs="${m#*=}"
      rhs="${rhs%@*}"
      local rp="${rhs##*:}"
      local rh="${rhs%:*}"
      local clean="${rh#\[}"; clean="${clean%\]}"
      echo -n "  上游 ${rh}:${rp} -> "
      if command -v python3 >/dev/null 2>&1; then
        python3 - "${clean}" "${rp}" <<'PY'
import socket, sys, time
h, p = sys.argv[1], int(sys.argv[2])
rtts = []
err = None
for _ in range(3):
    t0 = time.monotonic()
    try:
        s = socket.create_connection((h, p), timeout=4.0)
        rtts.append((time.monotonic() - t0) * 1000.0)
        s.close()
    except Exception as e:
        err = str(e)
if rtts:
    print(f"OK (3/3 TCP RTT min={min(rtts):.2f}ms avg={sum(rtts)/len(rtts):.2f}ms max={max(rtts):.2f}ms)")
else:
    print(f"FAIL ({err})")
PY
      else
        timeout 3 bash -c "exec 3<>/dev/tcp/${clean}/${rp}" 2>/dev/null && echo "OK" || echo "FAIL"
      fi
    done <<< "${targets}"
  else
    echo -e "${CYAN}--- 探测主落地 VPS 到已配置优化线上行机的连通性 ---${NC}"
    if [[ ! -f "${DATA_DIR}/panel_db.json" ]]; then
      echo "  (未找到 ${DATA_DIR}/panel_db.json)"
      return
    fi
    if command -v python3 >/dev/null 2>&1; then
      python3 - "${DATA_DIR}/panel_db.json" <<'PY'
import json, socket, sys, time
d = json.load(open(sys.argv[1]))
s = d.get("server", {})
eps = []
ctrl = (s.get("asymmetric_control_endpoint") or "").strip()
if ctrl:
    default_cp = int(s.get("loca_tcp_port", 443))
    if ctrl.startswith("[") and "]:" in ctrl:
        h, ps = ctrl[1:].split("]:", 1)
        p = int(ps) if ps.isdigit() else default_cp
        eps.append(("CYL 控制上行", h, p))
    elif ctrl.startswith("[") and ctrl.endswith("]"):
        eps.append(("CYL 控制上行", ctrl[1:-1], default_cp))
    elif ":" in ctrl and ctrl.count(":") == 1:
        h, ps = ctrl.rsplit(":", 1)
        p = int(ps) if ps.isdigit() else default_cp
        eps.append(("CYL 控制上行", h, p))
    else:
        eps.append(("CYL 控制上行", ctrl.strip("[]"), default_cp))
up = (s.get("vless_uplink_host") or "").strip().strip("[]")
if up:
    vp = int(s.get("vless_uplink_port") or s.get("vless_port", 8443))
    eps.append(("VLESS XHTTP 上行", up, vp))
if not eps:
    print("  当前为单机模式（未配置优化线上行中转机）")
    sys.exit(0)
for label, h, p in eps:
    rtts = []
    err = None
    for _ in range(3):
        t0 = time.monotonic()
        try:
            sk = socket.create_connection((h, p), timeout=4.0)
            rtts.append((time.monotonic() - t0) * 1000.0)
            sk.close()
        except Exception as e:
            err = str(e)
    if rtts:
        print(f"  {label} ({h}:{p}) -> OK (TCP RTT min={min(rtts):.2f}ms avg={sum(rtts)/len(rtts):.2f}ms)")
    else:
        print(f"  {label} ({h}:{p}) -> FAIL ({err})")
PY
    else
      "${BIN}" --data-dir "${DATA_DIR}" --print-split-cmd || true
    fi
  fi
}

show_status() {
  local role ver
  role=$(detect_role)
  ver=$(get_version)
  echo -e "${CYAN}=== CathaysiaLink 节点状态 (${ver} | 角色: ${role}) ===${NC}"
  if [[ "${role}" == "relay" ]]; then
    systemctl status loca-relay --no-pager -l 2>/dev/null | head -n 18 || true
    echo -e "\n${CYAN}--- 监听端口 ---${NC}"
    ss -tulnp | grep -E "loca-server" || true
    echo ""
    show_relay_stats
  elif [[ "${role}" == "main" ]]; then
    systemctl status loca-server --no-pager -l 2>/dev/null | head -n 18 || true
    echo -e "\n${CYAN}--- 监听端口 ---${NC}"
    ss -tulnp | grep -E "loca-server|xray|hysteria" || true
    echo -e "\n${CYAN}--- UDP 端口跳跃规则 ---${NC}"
    nft list table inet locaproxy_hop 2>/dev/null || iptables -t nat -L PREROUTING -n 2>/dev/null | grep udp || true
    echo -e "\n${CYAN}--- 双机上下行分离状态 ---${NC}"
    "${BIN}" --data-dir "${DATA_DIR}" --print-split-cmd 2>/dev/null || true
  else
    echo -e "${YELLOW}未检测到已安装的 loca-server 或 loca-relay 服务${NC}"
  fi
}

edit_relay_config_wizard() {
  echo -e "\n${CYAN}=== 修改优化线转发映射与防回落阈值 ===${NC}"
  read -r -p "主落地大流量 VPS 地址（纯域名或 IP，不含端口）: " up_host
  up_host="${up_host// /}"
  [[ -n "${up_host}" ]] || { echo -e "${RED}主落地 VPS 地址不能为空${NC}"; return; }

  local h_fmt="${up_host#\[}"
  h_fmt="${h_fmt%\]}"
  if [[ "${h_fmt}" == *:* ]]; then
    if [[ ! "${h_fmt}" =~ ^[0-9A-Fa-f:]+$ ]]; then
      echo -e "${RED}非法的 IPv6 或主机格式（请不要附带 :端口）: ${up_host}${NC}"
      return
    fi
    h_fmt="[${h_fmt}]"
  elif [[ ! "${h_fmt}" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo -e "${RED}非法的主机名: ${up_host}${NC}"
    return
  fi

  local maps=()
  local open_ports=()
  read -r -p "CYL-Proto v2 控制上行端口 [本机端口，默认 443，填 0 跳过]: " cyl_l
  cyl_l="${cyl_l:-443}"
  if ! validate_port_num "${cyl_l}" 1; then
    echo -e "${RED}非法端口: ${cyl_l}（有效范围 0 或 1..65535）${NC}"; return
  fi
  if [[ "${cyl_l}" != "0" ]]; then
    read -r -p "主 VPS 的 CYL 端口 [默认 443]: " cyl_r
    cyl_r="${cyl_r:-443}"
    if ! validate_port_num "${cyl_r}" 0; then
      echo -e "${RED}非法端口: ${cyl_r}${NC}"; return
    fi
    maps+=("0.0.0.0:${cyl_l}=${h_fmt}:${cyl_r}@cyl-ctrl")
    open_ports+=("${cyl_l}")
  fi

  read -r -p "VLESS XHTTP 上行端口 [本机端口，默认 8443，填 0 跳过]: " vl_l
  vl_l="${vl_l:-8443}"
  if ! validate_port_num "${vl_l}" 1; then
    echo -e "${RED}非法端口: ${vl_l}（有效范围 0 或 1..65535）${NC}"; return
  fi
  if [[ "${vl_l}" != "0" ]]; then
    read -r -p "主 VPS 的 VLESS 端口 [默认 8443]: " vl_r
    vl_r="${vl_r:-8443}"
    if ! validate_port_num "${vl_r}" 0; then
      echo -e "${RED}非法端口: ${vl_r}${NC}"; return
    fi
    maps+=("0.0.0.0:${vl_l}=${h_fmt}:${vl_r}@xhttp-uplink")
    open_ports+=("${vl_l}")
  fi

  if [[ ${#maps[@]} -eq 0 ]]; then
    echo -e "${RED}至少需要保留一条转发映射${NC}"
    return
  fi

  local exec_args="--data-dir ${DATA_DIR}"
  for m in "${maps[@]}"; do
    exec_args+=" --relay-map ${m}"
  done

  read -r -p "防回落熔断阈值 KiB [默认 256]: " s2c_kb
  s2c_kb="${s2c_kb// /}"
  if [[ -n "${s2c_kb}" ]]; then
    if [[ ! "${s2c_kb}" =~ ^[1-9][0-9]*$ ]] || (( 10#${s2c_kb} < 64 || 10#${s2c_kb} > 65536 )); then
      echo -e "${RED}阈值必须为 64..65536 之间的整数（不含前导 0）${NC}"
      return
    fi
    exec_args+=" --relay-max-s2c-kb ${s2c_kb}"
  fi

  local status_addr
  status_addr=$(extract_relay_status_addr)
  if [[ "${status_addr}" != "none" ]]; then
    if validate_host_port_ctl "${status_addr}"; then
      exec_args+=" --relay-status-addr ${status_addr}"
    else
      echo -e "${YELLOW}检测到原状态接口地址异常 (${status_addr})，已跳过${NC}"
    fi
  fi

  local bak="${RELAY_SVC}.bak"
  [[ -f "${RELAY_SVC}" ]] && cp -f "${RELAY_SVC}" "${bak}"

  cat >"${RELAY_SVC}" <<EOF
[Unit]
Description=CathaysiaLink Dual-VPS Uplink/Control Relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN} ${exec_args}
Restart=always
RestartSec=2
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    for p in "${open_ports[@]}"; do
      ufw allow "${p}/tcp" >/dev/null 2>&1 || true
    done
  fi
  systemctl daemon-reload
  if systemctl restart loca-relay && sleep 1 && systemctl is-active --quiet loca-relay; then
    rm -f "${bak}"
    echo -e "${GREEN}loca-relay 配置已更新并重启！${NC}"
    probe_endpoints
  else
    echo -e "${RED}loca-relay 重启失败，正在自动回滚旧配置！${NC}"
    if [[ -f "${bak}" ]]; then
      mv -f "${bak}" "${RELAY_SVC}"
      systemctl daemon-reload
      systemctl restart loca-relay || true
    fi
  fi
}

# Safely mutate panel_db.json with guaranteed loca-server restart even on CLI failure
run_main_db_mutation() {
  local was_active=0
  systemctl is-active --quiet loca-server 2>/dev/null && was_active=1
  if [[ "${was_active}" -eq 1 ]]; then
    systemctl stop loca-server 2>/dev/null || true
  fi
  local rc=0
  "${BIN}" --data-dir "${DATA_DIR}" "$@" || rc=$?
  if [[ "${was_active}" -eq 1 ]]; then
    systemctl start loca-server || echo -e "${RED}警告: loca-server 重启失败，请检查 journalctl -u loca-server${NC}"
  fi
  return "${rc}"
}

main_split_submenu() {
  while true; do
    echo -e "\n${CYAN}--- 双机上下行分离闭环管理 ---${NC}"
    "${BIN}" --data-dir "${DATA_DIR}" --print-split-cmd || true
    echo "  1. 配置 / 更新优化线上行中转机（自动同步所有订阅链接）"
    echo "  2. 切换 VLESS XHTTP 上行模式 (packet-up / stream-up / auto)"
    echo "  3. 探测本机到优化线上行机的连通性与延迟"
    echo "  4. 关闭双机分流（切回单机直连模式）"
    echo "  0. 返回上级菜单"
    read -rp "请选择 [0-4]: " sub
    case "${sub}" in
      1)
        read -rp "输入优化线中转 VPS 的纯 IP 或域名（不含端口，如 191.40.26.104）: " up_h
        up_h="${up_h// /}"
        [[ -n "${up_h}" ]] || { echo -e "${RED}地址不能为空${NC}"; continue; }
        read -rp "优化线 VLESS XHTTP 端口 [默认 8443]: " up_vp
        up_vp="${up_vp:-8443}"
        if ! validate_port_num "${up_vp}" 0; then
          echo -e "${RED}非法的 VLESS 端口: ${up_vp}${NC}"; continue
        fi
        read -rp "优化线 CYL-Proto v2 控制端口 [默认 443，填 0 仅分流 VLESS]: " up_cp
        up_cp="${up_cp:-443}"
        if ! validate_port_num "${up_cp}" 1; then
          echo -e "${RED}非法的 CYL 端口: ${up_cp}${NC}"; continue
        fi
        read -rp "VLESS XHTTP 上行模式 (packet-up / stream-up / auto) [默认 packet-up]: " up_m
        up_m="${up_m:-packet-up}"
        if [[ "${up_m}" != "packet-up" && "${up_m}" != "stream-up" && "${up_m}" != "auto" ]]; then
          echo -e "${RED}非法模式: ${up_m}（仅支持 packet-up / stream-up / auto）${NC}"; continue
        fi
        if run_main_db_mutation --set-split-uplink "${up_h}" --set-split-vless-port "${up_vp}" --set-split-cyl-port "${up_cp}" --set-split-xhttp-mode "${up_m}"; then
          echo -e "${GREEN}双机上下行分流已生效，服务已热重载！${NC}"
        else
          echo -e "${RED}更新双机分流配置失败（原服务已自动恢复运行）${NC}"
        fi
        ;;
      2)
        read -rp "选择模式 (packet-up / stream-up / auto): " up_m
        if [[ "${up_m}" != "packet-up" && "${up_m}" != "stream-up" && "${up_m}" != "auto" ]]; then
          echo -e "${RED}非法模式: ${up_m}（仅支持 packet-up / stream-up / auto）${NC}"; continue
        fi
        if run_main_db_mutation --set-split-xhttp-mode "${up_m}"; then
          echo -e "${GREEN}已切换至 ${up_m} 并重载服务${NC}"
        else
          echo -e "${RED}切换失败（原服务已自动恢复运行）${NC}"
        fi
        ;;
      3)
        probe_endpoints
        ;;
      4)
        if run_main_db_mutation --clear-split; then
          echo -e "${YELLOW}已关闭双机分流并恢复单机模式${NC}"
        else
          echo -e "${RED}操作失败（原服务已自动恢复运行）${NC}"
        fi
        ;;
      0) break ;;
      *) echo -e "${RED}无效选项${NC}" ;;
    esac
  done
}

# Handle non-interactive CLI subcommands cleanly
if [[ $# -ge 1 ]]; then
  case "$1" in
    status)      show_status; exit 0 ;;
    relay-stats) show_relay_stats; exit 0 ;;
    leaks)       show_relay_leaks; exit 0 ;;
    probe)       probe_endpoints; exit 0 ;;
    split-cmd)   "${BIN}" --data-dir "${DATA_DIR}" --print-split-cmd; exit 0 ;;
    -h|--help)
      echo "用法: loca-ctl [status | relay-stats | leaks | probe | split-cmd]"
      echo "无参数运行将自动识别节点角色（主落地 VPS / 优化线中转机）并进入交互菜单。"
      exit 0 ;;
    *)
      echo -e "${RED}未知子命令: $1（支持: status | relay-stats | leaks | probe | split-cmd）${NC}"
      exit 1 ;;
  esac
fi

ROLE=$(detect_role)
VER=$(get_version)

if [[ "${ROLE}" == "relay" ]]; then
  while true; do
    echo -e "\n${CYAN}====== CathaysiaLink 优化线上行中转机运维菜单 (${VER}) ======${NC}"
    echo "  1. 实时分流流量与防回落拦截看板 (c2s / s2c 占比 / 熔断计数)"
    echo "  2. 查看旧版 Shadowrocket 回落优化线拦截记录"
    echo "  3. 测试到主落地 VPS 的链路连通性与 TCP 延迟"
    echo "  4. 修改转发映射 / 调整防回落熔断阈值并重载"
    echo "  5. 启动 / 重启 / 停止 loca-relay"
    echo "  6. 查看实时运行日志 (Ctrl+C 返回)"
    echo "  7. 无损更新 loca-server 中转内核与 loca-ctl 到最新版"
    echo "  8. 一键应用 BBR+FQ 高吞吐网络内核调优"
    echo "  9. 彻底卸载 loca-relay 中转服务"
    echo "  0. 退出"
    echo -e "${CYAN}==============================================================${NC}"
    read -rp "请输入选项 [0-9]: " opt
    case "${opt}" in
      1) show_relay_stats ;;
      2) show_relay_leaks ;;
      3) probe_endpoints ;;
      4) edit_relay_config_wizard ;;
      5)
        read -rp "操作 (start / restart / stop): " act
        systemctl "${act}" loca-relay && echo -e "${GREEN}执行成功${NC}"
        ;;
      6) journalctl -u loca-relay -f -n 60 ;;
      7) bash <(curl -fsSL "https://raw.githubusercontent.com/${REPO}/main/deploy/install.sh") --update-only --non-interactive ;;
      8) bash <(curl -fsSL https://raw.githubusercontent.com/lutingliang09-cpu/vps-net-tune/main/vps-net-tune.sh) ;;
      9)
        read -rp "确认彻底卸载 loca-relay 中转服务？[y/N]: " yn
        if [[ "${yn}" =~ ^[Yy]$ ]]; then
          systemctl stop loca-relay 2>/dev/null || true
          systemctl disable loca-relay 2>/dev/null || true
          rm -f "${RELAY_SVC}" "${BIN}" /usr/local/bin/loca-ctl
          systemctl daemon-reload
          echo -e "${YELLOW}loca-relay 已卸载完成${NC}"
          exit 0
        fi
        ;;
      0) exit 0 ;;
      *) echo -e "${RED}无效选项${NC}" ;;
    esac
  done
else
  while true; do
    echo -e "\n${CYAN}====== CathaysiaPanel 主落地服务器运维菜单 (${VER}) ======${NC}"
    echo "  1. 查看 CathaysiaPanel 面板登录地址、双机分流状态与国家线路"
    echo "  2. 查看三协议运行状态 (CYL-Proto / Xray / Hysteria2 / 端口跳跃)"
    echo "  3. 双机上下行分离闭环管理（配置优化线 / 生成部署命令 / 连通性探测）"
    echo "  4. 启动 / 重启 / 停止 loca-server"
    echo "  5. 重置 CathaysiaPanel 管理员登录密码"
    echo "  6. 无损更新 loca-server / Xray / Hysteria2 / loca-ctl 到最新版"
    echo "  7. 一键运行 vps-net-tune.sh 深度网络内核优化"
    echo "  8. 查看实时运行日志 (Ctrl+C 返回)"
    echo "  9. 彻底卸载 CathaysiaLink 服务端"
    echo "  0. 退出"
    echo -e "${CYAN}===========================================================${NC}"
    read -rp "请输入选项 [0-9]: " opt
    case "${opt}" in
      1) "${BIN}" --data-dir "${DATA_DIR}" --panel-info || true ;;
      2) show_status ;;
      3) main_split_submenu ;;
      4)
        read -rp "操作 (start / restart / stop): " act
        systemctl "${act}" loca-server && echo -e "${GREEN}执行成功${NC}"
        ;;
      5)
        read -rp "输入新的管理员密码 (至少 6 位): " newpw
        if [[ ${#newpw} -lt 6 ]]; then
          echo -e "${RED}密码长度至少 6 位${NC}"
        elif run_main_db_mutation --reset-admin "${newpw}"; then
          echo -e "${GREEN}管理员密码已更新并重启服务${NC}"
        else
          echo -e "${RED}密码修改失败（原服务已自动恢复运行）${NC}"
        fi
        ;;
      6) bash <(curl -fsSL "https://raw.githubusercontent.com/${REPO}/main/deploy/install.sh") --update-only --non-interactive ;;
      7) bash <(curl -fsSL https://raw.githubusercontent.com/lutingliang09-cpu/vps-net-tune/main/vps-net-tune.sh) ;;
      8) journalctl -u loca-server -f -n 60 ;;
      9)
        read -rp "确认彻底卸载 CathaysiaLink 服务端？[y/N]: " yn
        if [[ "${yn}" =~ ^[Yy]$ ]]; then
          systemctl stop loca-server loca-relay 2>/dev/null || true
          systemctl disable loca-server loca-relay 2>/dev/null || true
          nft delete table inet locaproxy_hop 2>/dev/null || true
          rm -f "${MAIN_SVC}" "${RELAY_SVC}" "${BIN}" /usr/local/bin/loca-ctl
          systemctl daemon-reload
          echo -e "${YELLOW}服务已卸载（数据库备份保留在 ${DATA_DIR}，如需彻底清空请手动删除）${NC}"
          exit 0
        fi
        ;;
      0) exit 0 ;;
      *) echo -e "${RED}无效选项${NC}" ;;
    esac
  done
fi
