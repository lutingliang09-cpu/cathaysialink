# LocaProto v1 协议规范与部署手册

## 1. 协议分层架构

`LocaProto v1` 采用 **微内核双层解耦架构**，彻底分离「逻辑代理流」与「底层物理传输通道」：

### Layer 1：统一微帧会话内核 (`loca-proto` / `LocaSession`)
- **微帧头（28 字节大端序）**：
  - `version (2b) | priority (2b) | flags (4b)`
  - `frame_type (u8)`: `OpenStream (0x01)`, `StreamData (0x02)`, `Datagram (0x03)`, `CloseStream (0x04)`, `Ack (0x05)`, `Ping (0x06)`, `Pong (0x07)`, `FecRepair (0x08)`, `MigrateHint (0x09)`
  - `session_id (u64)`：绑定同一逻辑会话下所有异构物理通道（TCP 条带 + UDP 跳跃端口共享同一会话，热切不断连、出口 IP 零漂移）
  - `stream_id (u32)`、`frame_seq (u64)`（会话级 SACK/FEC 序号）、`stream_seq (u32)`（流内乱序重组序号）、`payload_len (u16)`（单帧负载上限 `1160 B` 防 MTU 分片）
- **三级优先调度队列（TikTok Live 采集与多机刷播专项）**：
  - `P0`：DNS、新流握手、TLS ClientHello、短小 API（`<1.5KB`）及 `webcast`/`frontier` 接口帧，绝对抢占插队
  - `P1`：WebSocket 弹幕/心跳与 UDP 数据报（4:1 权重优先于 P2）
  - `P2`：多路实时直播视频大流（FLV/HLS）与大文件下载
- **高 BDP 精确范围 SACK + 0-RTT $GF(2^8)$ 自适应滑窗 FEC**：
  - 采用 QUIC RFC 9000 风格 `cumulative_acked_seq + 60 组选择性确认区间`，完整覆盖跨国高 BDP（180ms RTT × 100Mbps+）
  - 滑窗 Cauchy 矩阵 $GF(2^8)$ 纠错码：干净链路 `0%` 冗余，弱网动态提升并**硬锁上限 20%**（杜绝 Kcptun/UDPspeeder 流量放大雪崩）
- **多路条带防拖尾**：最早到达时间加权调度（Min-ETA）+ 有界尾包对冲重发（`<5%` 预算）。

### Layer 2：双引擎可插拔通道池 (`loca-transport`)
1. **`TurboUdpCarrier`**：基于 `quinn` QUIC 不可靠数据报（零流级队头阻塞）+ 自定义 `DelayBoundedBrutalFactory` 拥塞控制器（随机丢包不折半，监测 `srtt - min_rtt` 排队延迟自动温和退让防 Bufferbloat/PCDN 误杀）+ 丢包触发式克制端口跳跃。
2. **`StealthTcpPool`**：默认 4~6 条并发平滑轮换 TLS 1.3 连接，将**单条逻辑流拆包并行条带分发**突破 TSG/SAPP 单会话令牌桶限速；内置 **AnyTLS 前 10 包动态填充**打散 TLS-in-TLS 指纹，支持双模抗主动探测：
   - **免域名借壳模式（默认）**：将 32 字节防重放 BLAKE3 掩码令牌嵌入标准 Chrome TLS 1.3 `ClientHello.legacy_session_id`；未认证探测透明转发给真实目标大厂站（如 `www.microsoft.com:443`）；
   - **自有域名真证书模式**：直接加载 Cloudflare / `acme.sh` 90 天 PEM 证书，TCP 与 QUIC 共用同一份合法证书，未认证请求静默回落至伪装 Web 站点。

---

## 2. Linux VPS 快速部署与运维

```bash
# 1. 将本机交叉编译出的 deploy/dist/loca-server 与 deploy/install.sh、deploy/loca-ctl.sh 上传至 VPS
chmod +x install.sh loca-ctl.sh
sudo bash install.sh --binary ./loca-server

# 2. 启动类 3x-ui 交互管理面板（导出 loca:// 链接、切换 Cloudflare 证书、配端口跳跃、配上游静态住宅 SOCKS5 落地）
sudo loca-ctl
```

## 3. 桌面端 + 企业手机 Shadowrocket 联用指南
1. 在 Windows 运行 `LocaProxy`，复制 VPS 输出的 `loca://...` 链接点击「剪贴板导入」；
2. 预设选择 **「TikTok Live 采集优先」**，打开「局域网代理共享」开关并连接节点；
3. 点击总控台 **「Shadowrocket 手机扫码」**，办公室所有 iPhone 使用 Shadowrocket 扫描二维码即可零丢包接入 PC 代理，自动享受晚高峰自研协议加速与固定出口 IP。
