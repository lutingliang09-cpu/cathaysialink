use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

use loca_proto::logging::tail_lines;
use loca_proto::EngineMode;

use crate::engine::LocaClientEngine;
use crate::router::RoutingPreset;

#[derive(Deserialize)]
struct ConnectReq {
    node_id: Option<String>,
}

#[derive(Deserialize)]
struct ModeReq {
    mode: EngineMode,
}

#[derive(Deserialize)]
struct RoutingReq {
    preset: RoutingPreset,
}

#[derive(Deserialize)]
struct ImportReq {
    input: String,
}

/// Start a lightweight localhost HTTP/1.1 diagnostic & optional lab-control server.
/// Lab control endpoints (`POST /debug/*`) are enabled ONLY when BOTH `allow_lab_control == true`
/// AND `bind_addr.ip().is_loopback()`.
pub fn start_client_debug_server(
    engine: Arc<LocaClientEngine>,
    bind_addr: SocketAddr,
    allow_lab_control: bool,
) -> tokio::task::JoinHandle<()> {
    let effective_lab_control = allow_lab_control && bind_addr.ip().is_loopback();
    if allow_lab_control && !bind_addr.ip().is_loopback() {
        warn!(
            bind = %bind_addr,
            "Refusing to enable CYL_LAB_CONTROL on non-loopback bind address"
        );
    }

    tokio::spawn(async move {
        let listener = match TcpListener::bind(bind_addr).await {
            Ok(l) => l,
            Err(e) => {
                warn!("Client debug API failed to bind {bind_addr}: {e}");
                return;
            }
        };
        info!(
            bind = %bind_addr,
            lab_control = effective_lab_control,
            "Client debug API listening"
        );
        loop {
            let Ok((sock, _peer)) = listener.accept().await else {
                break;
            };
            let eng = engine.clone();
            tokio::spawn(async move {
                let _ = handle_conn(sock, eng, effective_lab_control).await;
            });
        }
    })
}

async fn handle_conn(
    mut sock: TcpStream,
    engine: Arc<LocaClientEngine>,
    lab_control: bool,
) -> anyhow::Result<()> {
    let _ = sock.set_nodelay(true);
    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];

    let head_end = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = sock.read(&mut buf).await?;
            if n == 0 {
                anyhow::bail!("EOF");
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<usize, anyhow::Error>(pos);
            }
            if raw.len() > 32 * 1024 {
                anyhow::bail!("HTTP header too large");
            }
        }
    })
    .await??;

    let head = String::from_utf8_lossy(&raw[..head_end]);
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };

    let mut content_len: usize = 0;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0).min(1024 * 1024);
            }
        }
    }

    let mut body = raw[head_end + 4..].to_vec();
    if body.len() < content_len {
        let mut remaining = content_len - body.len();
        tokio::time::timeout(Duration::from_secs(5), async {
            while remaining > 0 {
                let to_read = remaining.min(buf.len());
                let n = sock.read(&mut buf[..to_read]).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
                remaining -= n;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await??;
    }
    if body.len() > content_len {
        body.truncate(content_len);
    }

    let (status, ctype, resp_body) = route(method, path, query, &body, &engine, lab_control).await;
    let status_text = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {status_text}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        resp_body.len()
    );
    sock.write_all(hdr.as_bytes()).await?;
    sock.write_all(&resp_body).await?;
    sock.flush().await?;
    Ok(())
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then_some(v)
    })
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn route(
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    engine: &Arc<LocaClientEngine>,
    lab_control: bool,
) -> (u16, &'static str, Vec<u8>) {
    let json_ok = |val: serde_json::Value| {
        (
            200u16,
            "application/json; charset=utf-8",
            serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec()),
        )
    };
    let json_err = |code: u16, msg: String| {
        (
            code,
            "application/json; charset=utf-8",
            serde_json::to_vec(&serde_json::json!({ "ok": false, "error": msg }))
                .unwrap_or_else(|_| b"{}".to_vec()),
        )
    };

    match (method, path) {
        ("GET", "/debug/health") => json_ok(serde_json::json!({
            "ok": true,
            "version": engine.app_version(),
            "log_dir": engine.log_dir().to_string_lossy(),
            "lab_control": lab_control,
        })),
        ("GET", "/debug/state") => {
            let dashboard = engine.snapshot().await;
            let session_diag = engine.session_diagnostics().await;
            let multi_port_diags = engine.multi_port_diagnostics().await;
            json_ok(serde_json::json!({
                "ts_ms": unix_now_ms(),
                "dashboard": dashboard,
                "session_diag": session_diag,
                "multi_port_diags": multi_port_diags,
            }))
        }
        ("GET", "/debug/logs") => {
            let lines = query_param(query, "lines")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(200)
                .clamp(1, 2000);
            let log_path = engine.log_dir().join("cathaysialink.log");
            match tail_lines(&log_path, lines) {
                Ok(text) => (200, "text/plain; charset=utf-8", text.into_bytes()),
                Err(e) => json_err(500, e.to_string()),
            }
        }
        ("POST", "/debug/connect")
        | ("POST", "/debug/disconnect")
        | ("POST", "/debug/mode")
        | ("POST", "/debug/routing")
        | ("POST", "/debug/import")
        | ("POST", "/debug/refresh_subs")
        | ("POST", "/debug/export_diag") => {
            if !lab_control {
                return json_err(403, "lab control disabled (set CYL_LAB_CONTROL=1 on loopback)".into());
            }
            match path {
                "/debug/connect" => {
                    let node_id = if body.is_empty() {
                        None
                    } else {
                        serde_json::from_slice::<ConnectReq>(body)
                            .ok()
                            .and_then(|r| r.node_id)
                    };
                    match engine.start(node_id).await {
                        Ok(()) => json_ok(serde_json::json!({ "ok": true })),
                        Err(e) => json_err(500, e.to_string()),
                    }
                }
                "/debug/disconnect" => {
                    engine.stop().await;
                    json_ok(serde_json::json!({ "ok": true }))
                }
                "/debug/mode" => {
                    let req: ModeReq = match serde_json::from_slice(body) {
                        Ok(r) => r,
                        Err(e) => return json_err(400, format!("invalid JSON: {e}")),
                    };
                    match engine.switch_engine_mode(req.mode).await {
                        Ok(()) => json_ok(serde_json::json!({ "ok": true })),
                        Err(e) => json_err(500, e.to_string()),
                    }
                }
                "/debug/routing" => {
                    let req: RoutingReq = match serde_json::from_slice(body) {
                        Ok(r) => r,
                        Err(e) => return json_err(400, format!("invalid JSON: {e}")),
                    };
                    match engine.set_routing_preset(req.preset).await {
                        Ok(()) => json_ok(serde_json::json!({ "ok": true })),
                        Err(e) => json_err(500, e.to_string()),
                    }
                }
                "/debug/import" => {
                    let req: ImportReq = match serde_json::from_slice(body) {
                        Ok(r) => r,
                        Err(e) => return json_err(400, format!("invalid JSON: {e}")),
                    };
                    match engine.import_smart(&req.input).await {
                        Ok(res) => json_ok(serde_json::json!({ "ok": true, "result": res })),
                        Err(e) => json_err(500, e.to_string()),
                    }
                }
                "/debug/refresh_subs" => match engine.refresh_subscriptions().await {
                    Ok(subs) => json_ok(serde_json::json!({ "ok": true, "count": subs.len() })),
                    Err(e) => json_err(500, e.to_string()),
                },
                "/debug/export_diag" => match engine.export_diagnostic_bundle().await {
                    Ok(path) => json_ok(serde_json::json!({
                        "ok": true,
                        "path": path.to_string_lossy(),
                    })),
                    Err(e) => json_err(500, e.to_string()),
                },
                _ => json_err(404, "not found".into()),
            }
        }
        _ => json_err(404, format!("unknown endpoint: {method} {path}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn send_raw(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn debug_api_serves_health_and_state_and_guards_control() {
        let tmp = std::env::temp_dir().join(format!(
            "cyl_dbg_api_test_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let engine = Arc::new(LocaClientEngine::load_or_create(tmp.join("config.json")));

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let task = start_client_debug_server(engine, addr, false);
        tokio::time::sleep(Duration::from_millis(80)).await;

        let health = send_raw(
            addr,
            "GET /debug/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(health.starts_with("HTTP/1.1 200 OK"), "got: {health}");
        assert!(health.contains("\"lab_control\":false"));

        let state = send_raw(
            addr,
            "GET /debug/state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(state.starts_with("HTTP/1.1 200 OK"), "got: {state}");
        assert!(state.contains("\"dashboard\""));

        let denied = send_raw(
            addr,
            "POST /debug/connect HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await;
        assert!(denied.starts_with("HTTP/1.1 403 Forbidden"), "got: {denied}");

        task.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
