#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# loca-ctl — CathaysiaLink / CathaysiaPanel 终端运维菜单
# ==============================================================================

BIN="/usr/local/bin/loca-server"
DATA_DIR="/etc/locaproxy"
REPO="${LOCA_REPO:-lutingliang09-cpu/cathaysialink}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}请使用 root 运行 loca-ctl${NC}"
  exit 1
fi

while true; do
  echo -e "\n${CYAN}============= CathaysiaPanel v2.1 运维管理菜单 (loca-ctl) =============${NC}"
  echo "  1. 查看 CathaysiaPanel 面板登录地址、端口与国家线路列表"
  echo "  2. 查看服务运行状态 (CYL-Proto / Xray / Hysteria2 / 端口跳跃)"
  echo "  3. 启动 / 重启 / 停止 loca-server"
  echo "  4. 重置 CathaysiaPanel 管理员登录密码"
  echo "  5. 一键运行 vps-net-tune.sh 深度网络内核优化"
  echo "  6. 更新 loca-server / Xray / Hysteria2 到最新版"
  echo "  7. 查看实时运行日志 (Ctrl+C 返回)"
  echo "  8. 卸载 LocaProxy 服务端"
  echo "  0. 退出"
  echo -e "${CYAN}==================================================================${NC}"
  read -rp "请输入选项 [0-8]: " opt
  case "${opt}" in
    1)
      "${BIN}" --data-dir "${DATA_DIR}" --panel-info || true
      ;;
    2)
      systemctl status loca-server --no-pager -l | head -n 20 || true
      echo -e "\n${CYAN}--- 监听端口 ---${NC}"
      ss -tulnp | grep -E "loca-server|xray|hysteria" || true
      echo -e "\n${CYAN}--- UDP 端口跳跃规则 (nftables) ---${NC}"
      nft list table inet locaproxy_hop 2>/dev/null || iptables -t nat -L PREROUTING -n 2>/dev/null | grep udp || true
      ;;
    3)
      read -rp "操作 (start / restart / stop): " act
      systemctl "${act}" loca-server && echo -e "${GREEN}执行成功${NC}"
      ;;
    4)
      read -rp "输入新的管理员密码 (至少 6 位): " newpw
      "${BIN}" --data-dir "${DATA_DIR}" --reset-admin "${newpw}"
      systemctl restart loca-server
      ;;
    5)
      bash <(curl -Ls https://raw.githubusercontent.com/lutingliang09-cpu/vps-net-tune/main/vps-net-tune.sh)
      ;;
    6)
      bash <(curl -Ls "https://raw.githubusercontent.com/${REPO}/main/deploy/install.sh")
      ;;
    7)
      journalctl -u loca-server -f -n 60
      ;;
    8)
      read -rp "确认彻底卸载 LocaProxy？[y/N]: " yn
      if [[ "${yn}" =~ ^[Yy]$ ]]; then
        systemctl stop loca-server || true
        systemctl disable loca-server || true
        nft delete table inet locaproxy_hop 2>/dev/null || true
        rm -f /etc/systemd/system/loca-server.service /usr/local/bin/loca-server /usr/local/bin/loca-ctl
        systemctl daemon-reload
        echo -e "${YELLOW}服务已卸载（数据库备份保留在 ${DATA_DIR}，如需彻底清空请手动删除）${NC}"
        exit 0
      fi
      ;;
    0) exit 0 ;;
    *) echo -e "${RED}无效选项${NC}" ;;
  esac
done
