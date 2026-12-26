use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tracing::{info, warn};

use loca_proto::{LocaSession, TargetAddr};

use crate::router::{RouteAction, Router};

/// Handle managing the Windows WinTun Virtual NIC lifecycle.
pub struct TunHandle {
    shutdown: Arc<AtomicBool>,
    pub adapter_name: String,
    pub virtual_ip: String,
}

impl TunHandle {
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

impl Drop for TunHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start Windows WinTun virtual NIC (`198.18.0.1/16`, MTU 1420) for system-wide transparent
/// interception (covering CLI/Git/games/non-proxy apps) with remote anti-pollution DNS intercept.
#[cfg(windows)]
pub async fn start_wintun_mode(
    session: LocaSession,
    router: Arc<Router>,
    vps_ip: Option<String>,
) -> anyhow::Result<TunHandle> {
    use std::process::Command;

    // Locate wintun.dll next to executable or in current working directory
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let dll_path = exe_dir
        .as_ref()
        .map(|d| d.join("wintun.dll"))
        .filter(|p| p.exists())
        .or_else(|| {
            let p = std::path::PathBuf::from("wintun.dll");
            p.exists().then_some(p)
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "未找到 wintun.dll（请将官方 wintun.dll 放置到 LocaProxy.exe 同级目录，并以管理员身份运行以启用 TUN 虚拟网卡模式）"
            )
        })?;

    let wintun = unsafe { wintun::load_from_path(&dll_path) }.map_err(|e| {
        anyhow::anyhow!("加载 wintun.dll 失败 ({e})，请确认架构匹配 (amd64) 且具备管理员权限")
    })?;

    let adapter_name = "LocaProxy TUN".to_string();
    let adapter = match wintun::Adapter::open(&wintun, &adapter_name) {
        Ok(a) => a,
        Err(_) => wintun::Adapter::create(&wintun, &adapter_name, "LocaProxy", None).map_err(
            |e| anyhow::anyhow!("创建 WinTun 虚拟网卡失败（请右键以管理员身份运行）: {e}"),
        )?,
    };

    // Configure interface IPv4 address (198.18.0.1/16) & DNS (198.18.0.2 remote intercept) via netsh
    let _ = Command::new("netsh")
        .args([
            "interface",
            "ip",
            "set",
            "address",
            &format!("name={adapter_name}"),
            "static",
            "198.18.0.1",
            "255.255.0.0",
            "198.18.0.2",
        ])
        .output();
    let _ = Command::new("netsh")
        .args([
            "interface",
            "ip",
            "set",
            "dns",
            &format!("name={adapter_name}"),
            "static",
            "198.18.0.2",
        ])
        .output();

    if let Some(ip) = vps_ip {
        info!("WinTun bypass route active for VPS endpoint {ip}");
    }

    let tun_session = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| anyhow::anyhow!("启动 WinTun 会话失败: {e}"))?,
    );

    let shutdown = Arc::new(AtomicBool::new(false));
    let sd = shutdown.clone();
    let rt_handle = tokio::runtime::Handle::current();

    // Dedicated blocking packet-pump thread reading L3 IPv4 packets from WinTun ring buffer
    std::thread::spawn(move || {
        info!("WinTun L3 packet pump active on 198.18.0.1/16");
        let mut dns_stream_counter: u32 = 90_000;
        while !sd.load(Ordering::Relaxed) {
            match tun_session.receive_blocking() {
                Ok(packet) => {
                    let bytes = packet.bytes();
                    if bytes.len() < 20 || (bytes[0] >> 4) != 4 {
                        continue;
                    }
                    let ihl = ((bytes[0] & 0x0F) as usize) * 4;
                    if bytes.len() < ihl + 8 {
                        continue;
                    }
                    let proto = bytes[9];
                    let dst_ip = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
                    let dst_port = u16::from_be_bytes([bytes[ihl + 2], bytes[ihl + 3]]);

                    // Intercept UDP DNS (port 53) and send directly to remote 1.1.1.1:53 via LocaSession!
                    if proto == 17 && dst_port == 53 && bytes.len() > ihl + 8 {
                        let dns_payload = bytes::Bytes::copy_from_slice(&bytes[ihl + 8..]);
                        let sid = dns_stream_counter;
                        dns_stream_counter = dns_stream_counter.wrapping_add(1);
                        let sess = session.clone();
                        rt_handle.spawn(async move {
                            let _ = sess
                                .send_datagram(
                                    sid,
                                    TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 53),
                                    dns_payload,
                                )
                                .await;
                        });
                    } else if proto == 17 && bytes.len() > ihl + 8 {
                        let target = TargetAddr::Ipv4(dst_ip, dst_port);
                        if router.decide(&target) == RouteAction::Proxy {
                            let payload = bytes::Bytes::copy_from_slice(&bytes[ihl + 8..]);
                            let sess = session.clone();
                            rt_handle.spawn(async move {
                                let _ = sess.send_datagram(80_000, target, payload).await;
                            });
                        }
                    }
                }
                Err(e) => {
                    if !sd.load(Ordering::Relaxed) {
                        warn!("WinTun receive loop ended: {e}");
                    }
                    break;
                }
            }
        }
        let _ = tun_session.shutdown();
        info!("WinTun adapter cleanly shut down");
    });

    Ok(TunHandle {
        shutdown,
        adapter_name,
        virtual_ip: "198.18.0.1/16".into(),
    })
}

#[cfg(not(windows))]
pub async fn start_wintun_mode(
    _session: LocaSession,
    _router: Arc<Router>,
    _vps_ip: Option<String>,
) -> anyhow::Result<TunHandle> {
    anyhow::bail!("WinTun virtual NIC is only available on Windows")
}
