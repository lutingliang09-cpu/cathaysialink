# LocaProxy v2.0 & LocaProto v1.3（MCN 企业多国家跨境专线版）

专为 **国内三大运营商晚高峰普通线路（丢包、高抖动、ECMP 慢路径、UDP QoS、单会话限速）** 与 **MCN 企业多国家 TikTok Live 7×24 采集 + 办公室/回家手机刷直播间** 场景打造的端到端跨境加速与多团队管理系统——**一套极简闭环，彻底取代 `3x-ui + v2rayN`**。

---

## 一键下载与部署

### 1. 桌面端客户端下载（Windows / macOS，直接发给团队电脑安装）
前往 [**GitHub Releases 最新版本**](https://github.com/lutingliang09-cpu/locaproxy/releases/latest) 下载：

* **Windows 安装版（推荐）**：`LocaProxy_2.0.2_x64-setup.exe`（标准向导安装，自动创建桌面快捷方式与卸载入口，免管理员权限）
* **Windows 绿色免安装版**：`LocaProxy-windows-x64-portable.exe`（单文件直接双击运行）
* **macOS Apple Silicon (M1–M4)**：`LocaProxy-macos-arm64.dmg`
* **macOS Intel**：`LocaProxy-macos-x64.dmg`

> **可选热备内核**：主协议 `LocaProto v1.3` 开箱即用无需额外文件；如需同时启用「断连自动热切 VLESS / Hysteria2」或直接导入旧 3x-ui 节点，将官方 `xray.exe` / `hysteria.exe` 放在程序同目录或 `%APPDATA%\LocaProxy\bin\` 即可自动识别。

### 2. 海外中转 VPS 一行部署（自动安装 `loca-server` + `LocaPanel` + `Xray` + `Hysteria2`）
支持任意 Ubuntu / Debian / Rocky / Alma / Alpine `x86_64` 与 `arm64` VPS：

```bash
bash <(curl -Ls https://raw.githubusercontent.com/lutingliang09-cpu/locaproxy/main/deploy/install.sh)
```

> 若测试机上原先装有 `3x-ui` 且希望自动清理以腾出标准 `443` / `8443` 端口，追加 `--uninstall-3xui`：
> ```bash
> bash <(curl -Ls https://raw.githubusercontent.com/lutingliang09-cpu/locaproxy/main/deploy/install.sh) --uninstall-3xui
> ```
> 安装完成后终端直接输出 **LocaPanel 管理后台隐藏地址与初始账号密码**，后续随时运行 `sudo loca-ctl` 查看信息、改密码、更新版本或运行网络内核优化。

---

## 核心架构与特性

### 1. 自研微内核双引擎协议 (`LocaProto v1.3`)
* **单端口多国家 Token 复用**：无限个国家专线（沙特/迪拜/摩洛哥/卡塔尔/美国…）共享同一组伪装端口（`TCP :443` + `UDP :443` + 端口跳跃 `30000-39999`），32B 密文握手零明文指纹，**在后台热改某国住宅代理 IP 时，该国 10~60 台采集电脑零重启、零改配置即刻切流**。
* **专为“晚高峰刷直播间极快”优化**：
  * **Engine 1 (`TurboUdpCarrier`)**：基于 `quinn` QUIC 不可靠数据报 + 延迟有界混合 Brutal-BBR 控速 + $GF(2^8)$ Cauchy 滑窗 FEC + **130 区间增量压缩 SACK** + **独立 `ctrl` 控制车道**（绝不被 ARQ 重传饿死），第 1 秒即拉满首帧突发吞吐。
  * **Engine 2 (`StealthTcpPool`)**：硬件加速 `AES-128-GCM` + 14.4 KB TLS 1.3 记录合包 + 4~6 路并发条带 + BLEST/ECF 慢 ECMP 路径自动剔除与重哈希；支持**免域名借壳（BorrowDecoy）**与**自有域名 Cloudflare/ACME 真证书**双模。
  * **UDP 18% 高丢包 P2 快溢 + 0 断连热切 + P0/P1/P2 三级抢占**：满载采集下弹幕/API 依然在 P0 通道插队直达；住宅 SOCKS5/HTTP 出站握手前置 `TCP_NODELAY`，晚高峰实测榨出住宅落地 `99%+` 物理带宽上限。

### 2. VPS 端「一步到位 `LocaPanel`」（彻底取代 `3x-ui`）
* **内置于单文件静态 `loca-server` 中**（零外部数据库/Node 依赖，仅 ~6.6 MB），随机隐藏入口 `/p/<随机路径>/` + 防扫描伪装 Nginx 404。
* **按「国家线路卡片」统一管理**：
  * 每国独立**到期日期**（如沙特 2 号到期、迪拜 10 号到期、摩洛哥 30 号到期）、独立**月度流量配额**、独立**静态住宅 SOCKS5/HTTP 出站**（100% 物理隔离不串号，支持一键测活查看真实出口 IP）。
  * 自动同步编排三套黄金协议并共享同一流量池与到期熔断（已兼容 `Xray v26+` 扁平 SOCKS5/HTTP 出站配置）：
    1. **`LocaProto v1.3`**（`TCP/UDP :443` + 跳 `30000-39999`）→ 公司 10~60 台电脑与办公室局域网手机主力高速通道；
    2. **`VLESS + XHTTP + REALITY`**（受管官方 `xray`，`TCP :8443`）→ 回家 iPhone Shadowrocket 与桌面自动热备；
    3. **`Hysteria2 端口跳跃`**（受管官方 `hysteria`，`UDP :8443` + 跳 `40000-49999`）→ 回家 iPhone Shadowrocket 与桌面自动热备。
  * 每个国家一键导出 **电脑端防泄露掩码团队订阅** + **回家 iPhone Shadowrocket 订阅二维码**（自带 `Subscription-Userinfo` 原生显示剩余流量与到期日）。

### 3. 混合一体桌面客户端 (`LocaProxy v2.0`，Windows + macOS，彻底取代 `v2rayN`)
* **单国傻瓜模式（10~60 台员工电脑）**：粘贴 1 条国家团队订阅即可一键开关（自动隐藏底层 VPS IP 与住宅密码防泄露），显示国旗、到期倒计时、流量进度条；支持类 V2rayN 最小化/关闭到托盘、7,456 条真实中国大陆 GeoIP 绕过大陆热切换、局域网 Shadowrocket 扫码共享。
* **多国多端口并发采集模式（高配采集机）**：单台电脑同时开启多个独立端口（如 `:20001` 沙特、`:20002` 迪拜、`:20003` 摩洛哥），爬虫按端口直连对应国家住宅 IP。
* **混合容灾内核**：主用 `LocaProto v1.3`，遇极端封锁自动无感切至同线路 `VLESS` / `Hysteria2` 受管侧车，并支持直接导入现有 3x-ui 的 `vless://` / `hysteria2://` 节点。

---

## 本地研发与构建

```powershell
# 运行全量单元测试与弱网协议仿真
cargo test --workspace
cargo run --release -p loca-bench

# 打包 Windows 桌面端 NSIS 安装包
cd apps\desktop
pnpm install
pnpm tauri build --bundles nsis

# WSL2 交叉编译静态 Linux musl 服务端
wsl bash -c "bash /mnt/e/locaproxy/deploy/build-linux-wsl.sh"
```
