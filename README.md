# CathaysiaLink (`CYL`) v2.1 & CathaysiaPanel（MCN 企业多国家跨境专线版）

专为 **国内三大运营商晚高峰普通线路（丢包、高抖动、ECMP 慢路径、单向 UDP 黑洞、单会话限速）** 与 **MCN 企业多国家 TikTok Live 7×24 采集 + 办公室/回家手机刷直播间** 场景打造的端到端跨境高速专线与多团队管理系统——**一套极简闭环，彻底取代 `3x-ui + v2rayN`**。

---

## 一键下载与部署

### 1. 桌面端客户端下载（Windows / macOS，内置后台静默自动更新与强制更新）
前往 [**GitHub Releases 最新版本**](https://github.com/lutingliang09-cpu/cathaysialink/releases/latest) 下载：

* **Windows 标准安装版（推荐）**：`CathaysiaLink_2.1.0_x64-setup.exe`（标准向导安装，自动迁移旧版 `LocaProxy` 全部订阅与规则，后续新版后台静默下载、点击即 0 秒无感覆盖更新）
* **Windows 绿色免安装版**：`CathaysiaLink-windows-x64-portable.exe`（单文件直接双击运行，支持绿色版自动热替换升级）
* **macOS Apple Silicon / Intel**：`CathaysiaLink-macos-arm64.dmg` / `CathaysiaLink-macos-x64.dmg`

> **可选热备内核**：主协议 `CYL-Proto v1.3` 开箱即用无需额外文件；如需同时启用「断连自动热切 VLESS / Hysteria2」或直接导入旧 3x-ui 节点，将官方 `xray.exe` / `hysteria.exe` 放在程序同目录或 `%APPDATA%\CathaysiaLink\bin\` 即可自动识别。

### 2. 海外中转 VPS 一行部署（自动安装 `loca-server` + `CathaysiaPanel` + `Xray` + `Hysteria2`）
支持任意 Ubuntu / Debian / Rocky / Alma / Alpine `x86_64` 与 `arm64` VPS：

```bash
bash <(curl -Ls https://raw.githubusercontent.com/lutingliang09-cpu/cathaysialink/main/deploy/install.sh)
```

> 若测试机上原先装有 `3x-ui` 且希望自动清理以腾出标准 `443` / `8443` 端口，追加 `--uninstall-3xui`：
> ```bash
> bash <(curl -Ls https://raw.githubusercontent.com/lutingliang09-cpu/cathaysialink/main/deploy/install.sh) --uninstall-3xui
> ```
> 安装完成后终端直接输出 **CathaysiaPanel 管理后台隐藏地址与初始账号密码**，后续随时运行 `sudo loca-ctl` 运维。

---

## 核心架构与特性

### 1. 自研微内核双引擎协议 (`CYL-Proto v1.3`)
* **单端口多国家 Token 复用**：无限个国家专线（沙特/迪拜/摩洛哥/卡塔尔/美国…）共享同一组伪装端口（`TCP :443` + `UDP :443` + 端口跳跃 `30000-39999`），32B 密文握手零明文指纹，**在后台热改某国住宅代理 IP 时，该国 10~60 台采集电脑零重启即刻切流**。
* **专为“晚高峰刷直播间与短视频零黑屏”设计**：
  * **专属洁净 `StealthTCP` P0 快车道 + 抗单向 UDP 黑洞**：新开直播间/短视频握手直走 0 丢包专属伪装 TCP，UDP 丢包 1 RTT 内跨引擎瞬切 TCP 救回，单向下行 UDP 黑洞 2 秒熔断（结构性超越纯 UDP 的 Hysteria2）。
  * **双引擎高速合流 + 短视频秒开 (`384 KB` Fast-Start `P1`)**：`TurboUdpCarrier`（QUIC 延迟有界混控 + $GF(2^8)$ 滑窗 FEC + 130 区间增量 SACK + 独立 `ctrl` 控制车道）联合 4 路 `StealthTcpPool` 硬件 `AES-128-GCM` 14.4KB 合包条带；单流非阻塞 24MB 隔离缓冲彻底杜绝后台预加载短视频锁死通道。
  * **住宅代理零泄露优化**：SOCKS5/HTTP 握手前置 `TCP_NODELAY`（晚高峰实测榨出住宅落地 `99%+` 物理上限带宽）；住宅线路 `UDP :53` 自动转 RFC 1035 DNS-over-TCP 经由住宅代理查询，零中转机房 IP 泄露。

### 2. VPS 端「一步到位 `CathaysiaPanel`」（彻底取代 `3x-ui`）
* **内置于单文件静态 `loca-server` 中**（零外部数据库/Node 依赖，仅 ~6.6 MB），随机隐藏入口 `/p/<随机路径>/` + 防扫描伪装 Nginx 404。
* **按「国家线路卡片」统一管理**：独立到期日、三核统一流量池、物理隔离静态住宅出站（支持一键测活），自动编排 `CYL-Proto v1.3` + `Xray (VLESS+XHTTP+REALITY, 兼容 v26+)` + `Hysteria2 (端口跳跃)`，并可在面板全局设置中一键指定**桌面端最低要求版本**。

### 3. 混合一体桌面端 (`CathaysiaLink`，Windows + macOS，彻底取代 `v2rayN`)
* **类 v2rayN 后台静默自动更新 & 强制更新**：基于 GitHub Releases `latest.json`（+ 可选面板最低版本联动），无论可选还是强制更新，连上代理后均在后台经加密通道静默下载安装包并校验 SHA-256；用户点击更新（或强制更新 15 秒倒计时结束）0 秒等待自动静默覆盖升级并重启新版。
* **极致流畅托盘常驻与 `<50 ms` 秒退**：原生 Win32 注册表 + WinINet 瞬时接管/还原系统代理（零 `reg.exe` 闪窗与退出卡顿）、7,456 段真实中国大陆 GeoIP 热切分流、办公室 iPhone Shadowrocket 单端口 HTTP/SOCKS5 一键扫码共享与防火墙一键放行、多国多端口并发采集（`:20001` / `:20002`…）。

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
