use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use parking_lot::RwLock;
use qrcode::render::svg;
use qrcode::QrCode;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::Notify;
use tracing::{info, warn};

use loca_proto::UpstreamProxyConfig;

use crate::orchestrator::{
    read_system_metrics, test_line_outbound, EngineRuntimeStatus, Orchestrator, SystemMetrics,
};
use crate::store::{
    hash_password, unix_now_secs, verify_password, CountryLine, PanelDb,
};

type HmacSha256 = Hmac<Sha256>;

const PANEL_HTML: &str = include_str!("panel_ui.html");
const COOKIE_NAME: &str = "locapanel_sess";

#[derive(Debug, Clone, Default, Serialize)]
pub struct LineLiveStats {
    pub sessions: usize,
    pub active_ips: usize,
    pub ip_list: Vec<String>,
}

pub struct PanelSharedState {
    pub db: RwLock<PanelDb>,
    pub db_path: PathBuf,
    pub orchestrator: Arc<Orchestrator>,
    /// Callback/signal triggered when line membership, status, or global settings change.
    pub reload_notify: Arc<Notify>,
    /// Live active LocaProto session & distinct-IP stats per line_id (populated by server runtime).
    pub live_sessions_fn: Arc<dyn Fn() -> HashMap<String, LineLiveStats> + Send + Sync>,
    /// Kick all active LocaProto sessions for a given `line_id` (on disable/expiry/delete).
    pub kick_line_fn: Arc<dyn Fn(&str) + Send + Sync>,
}

impl PanelSharedState {
    #[allow(dead_code)]
    pub fn save_db(&self) -> anyhow::Result<()> {
        let g = self.db.read();
        g.save_atomic(&self.db_path)
    }
}

fn sign_session_cookie(secret: &str, username: &str, expires_at: u64) -> String {
    let payload = format!("{username}:{expires_at}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(payload.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{}.{}", URL_SAFE_NO_PAD.encode(payload.as_bytes()), sig)
}

fn verify_session_cookie(secret: &str, cookie_val: &str) -> Option<String> {
    let (p_b64, sig_b64) = cookie_val.split_once('.')?;
    let payload_bytes = URL_SAFE_NO_PAD.decode(p_b64).ok()?;
    let payload = String::from_utf8(payload_bytes).ok()?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(payload.as_bytes());
    let expected = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    if expected.len() != sig_b64.len() {
        return None;
    }
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(sig_b64.bytes()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return None;
    }
    let (user, exp_str) = payload.split_once(':')?;
    let exp: u64 = exp_str.parse().ok()?;
    if unix_now_secs() >= exp {
        return None;
    }
    Some(user.to_string())
}

fn extract_authed_user(headers: &HeaderMap, secret: &str) -> Option<String> {
    let cookie_hdr = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie_hdr.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{COOKIE_NAME}=")) {
            if let Some(user) = verify_session_cookie(secret, val) {
                return Some(user);
            }
        }
    }
    None
}

fn sanitize_domain_rules(raw: Vec<String>) -> Vec<String> {
    raw.into_iter()
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty() && !s.contains(char::is_whitespace))
        .collect()
}

fn require_auth(headers: &HeaderMap, state: &PanelSharedState) -> Result<String, StatusCode> {
    let secret = state.db.read().admin.session_secret.clone();
    extract_authed_user(headers, &secret).ok_or(StatusCode::UNAUTHORIZED)
}

pub fn build_panel_router(state: Arc<PanelSharedState>) -> Router {
    let base_path = state.db.read().admin.base_path.clone();
    let clean_base = format!("/{}", base_path.trim_matches('/'));

    let api_router = Router::new()
        .route("/login", post(api_login))
        .route("/logout", post(api_logout))
        .route("/me", get(api_me))
        .route("/overview", get(api_overview))
        .route("/lines", get(api_list_lines).post(api_create_line))
        .route(
            "/lines/:id",
            put(api_update_line).delete(api_delete_line),
        )
        .route("/lines/:id/reset-traffic", post(api_reset_traffic))
        .route("/lines/:id/test-outbound", post(api_test_line_outbound))
        .route("/lines/:id/share", get(api_line_share))
        .route("/test-outbound-draft", post(api_test_draft_outbound))
        .route("/settings", get(api_get_settings).put(api_update_settings))
        .route("/admin-password", post(api_update_admin_password))
        .route("/qr", get(api_qr_svg));

    Router::new()
        .route("/sub/:token", get(public_subscription))
        .route(&clean_base, get(serve_panel_index))
        .route(&format!("{clean_base}/"), get(serve_panel_index))
        .nest(&format!("{clean_base}/api"), api_router)
        .fallback(fake_nginx_404)
        .with_state(state)
}

async fn fake_nginx_404() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::SERVER, "nginx/1.26.2")],
        Html("<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.26.2</center></body></html>"),
    )
        .into_response()
}

async fn serve_panel_index(State(state): State<Arc<PanelSharedState>>) -> Html<String> {
    let base = state.db.read().admin.base_path.clone();
    Html(PANEL_HTML.replace("__PANEL_BASE__", &base))
}

#[derive(Deserialize)]
struct SubQuery {
    client: Option<String>,
}

/// Public subscription endpoint:
/// - `?client=locaproxy` -> Masked JSON payload for LocaProxy v2.0 Desktop (LocaProto + VLESS/Hy2 failover)
/// - `?client=shadowrocket` (or default) -> Base64 VLESS+Hy2 subscription + `Subscription-Userinfo` header!
async fn public_subscription(
    State(state): State<Arc<PanelSharedState>>,
    AxumPath(token): AxumPath<String>,
    Query(q): Query<SubQuery>,
) -> Response {
    let db = state.db.read();
    let Some(line) = db.find_line_by_token(&token) else {
        return (StatusCode::NOT_FOUND, "subscription not found").into_response();
    };

    let client = q.client.as_deref().unwrap_or("shadowrocket");
    if client.eq_ignore_ascii_case("cathaysialink")
        || client.eq_ignore_ascii_case("cyl")
        || client.eq_ignore_ascii_case("locaproxy")
    {
        match db.build_desktop_sub_payload(line) {
            Ok(payload) => Json(payload).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        }
    } else {
        let b64 = db.build_shadowrocket_sub_b64(line);
        let mut resp = (StatusCode::OK, b64).into_response();
        let headers = resp.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        // Standard Shadowrocket / Clash Subscription-Userinfo header!
        let exp = line.expires_at.unwrap_or(0);
        let userinfo = format!(
            "upload={}; download={}; total={}; expire={}",
            line.used_up_bytes, line.used_down_bytes, line.quota_bytes, exp
        );
        if let Ok(v) = HeaderValue::from_str(&userinfo) {
            headers.insert("Subscription-Userinfo", v);
        }
        headers.insert("Profile-Update-Interval", HeaderValue::from_static("6"));
        resp
    }
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn api_login(
    State(state): State<Arc<PanelSharedState>>,
    Json(req): Json<LoginReq>,
) -> Response {
    let (ok, secret, user) = {
        let db = state.db.read();
        let ok = req.username == db.admin.username
            && verify_password(
                &req.password,
                &db.admin.password_salt,
                &db.admin.password_hash,
            );
        (ok, db.admin.session_secret.clone(), db.admin.username.clone())
    };
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "用户名或密码错误" })),
        )
            .into_response();
    }
    let exp = unix_now_secs() + 86400 * 7;
    let tok = sign_session_cookie(&secret, &user, exp);
    let cookie = format!("{COOKIE_NAME}={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800");
    let mut resp = Json(serde_json::json!({ "ok": true, "username": user })).into_response();
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

async fn api_logout() -> Response {
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("locapanel_sess=; Path=/; HttpOnly; Max-Age=0"),
    );
    resp
}

async fn api_me(headers: HeaderMap, State(state): State<Arc<PanelSharedState>>) -> Response {
    match require_auth(&headers, &state) {
        Ok(user) => Json(serde_json::json!({ "authenticated": true, "username": user })).into_response(),
        Err(_) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "authenticated": false })),
        )
            .into_response(),
    }
}

#[derive(Serialize)]
struct OverviewResp {
    system: SystemMetrics,
    engines: EngineRuntimeStatus,
    locaproto_running: bool,
    loca_tcp_port: u16,
    loca_udp_port: u16,
    vless_port: u16,
    hy2_port: u16,
    vless_xhttp_split_active: bool,
    vless_uplink_display: Option<String>,
    public_host: String,
    total_lines: usize,
    active_lines: usize,
    expiring_soon_lines: usize,
    expired_or_over_quota: usize,
    total_used_bytes: u64,
    active_loca_sessions: usize,
}

async fn api_overview(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
) -> Result<Json<OverviewResp>, StatusCode> {
    require_auth(&headers, &state)?;
    let now = unix_now_secs();
    let live_map = (state.live_sessions_fn)();
    let active_loca_sessions: usize = live_map.values().map(|s| s.sessions).sum();
    let db = state.db.read();
    let total_lines = db.lines.len();
    let mut active_lines = 0;
    let mut expiring_soon_lines = 0;
    let mut expired_or_over_quota = 0;
    let mut total_used_bytes = 0u64;
    for l in &db.lines {
        total_used_bytes = total_used_bytes.saturating_add(l.used_total_bytes());
        match l.status_label(now) {
            "active" => {
                active_lines += 1;
                if let Some(d) = l.remaining_days(now) {
                    if d <= 3 {
                        expiring_soon_lines += 1;
                    }
                }
            }
            "expired" | "quota_exceeded" => expired_or_over_quota += 1,
            _ => {}
        }
    }
    let vless_uplink_display = db
        .server
        .vless_uplink_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|h| {
            let mode = match db.server.vless_xhttp_mode.trim() {
                "stream-up" => "stream-up",
                "auto" => "auto",
                _ => "packet-up",
            };
            format!(
                "{h}:{} ({mode})",
                db.server.vless_uplink_port.unwrap_or(db.server.vless_port)
            )
        });
    Ok(Json(OverviewResp {
        system: read_system_metrics(),
        engines: state.orchestrator.status(),
        locaproto_running: true,
        loca_tcp_port: db.server.loca_tcp_port,
        loca_udp_port: db.server.loca_udp_port,
        vless_port: db.server.vless_port,
        hy2_port: db.server.hy2_port,
        vless_xhttp_split_active: vless_uplink_display.is_some(),
        vless_uplink_display,
        public_host: db.effective_host(),
        total_lines,
        active_lines,
        expiring_soon_lines,
        expired_or_over_quota,
        total_used_bytes,
        active_loca_sessions,
    }))
}

#[derive(Serialize)]
struct LineView {
    #[serde(flatten)]
    line: CountryLine,
    status: String,
    remaining_days: Option<i64>,
    live_sessions: usize,
    active_ips: usize,
    active_ip_list: Vec<String>,
    desktop_sub_url: String,
    shadowrocket_sub_url: String,
}

async fn api_list_lines(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
) -> Result<Json<Vec<LineView>>, StatusCode> {
    require_auth(&headers, &state)?;
    let now = unix_now_secs();
    let live_map = (state.live_sessions_fn)();
    let db = state.db.read();
    let list = db
        .lines
        .iter()
        .map(|l| {
            let live = live_map.get(&l.id).cloned().unwrap_or_default();
            LineView {
                line: l.clone(),
                status: l.status_label(now).into(),
                remaining_days: l.remaining_days(now),
                live_sessions: live.sessions,
                active_ips: live.active_ips,
                active_ip_list: live.ip_list,
                desktop_sub_url: db.build_desktop_sub_url(l),
                shadowrocket_sub_url: db.build_shadowrocket_sub_url(l),
            }
        })
        .collect();
    Ok(Json(list))
}

#[derive(Deserialize)]
struct UpsertLineReq {
    name: String,
    flag: String,
    country_code: String,
    enabled: Option<bool>,
    expires_at: Option<u64>,
    quota_bytes: Option<u64>,
    outbound: UpstreamProxyConfig,
    group_name: Option<String>,
    max_devices: Option<u32>,
    blocked_domains: Option<Vec<String>>,
    direct_domains: Option<Vec<String>>,
    note: Option<String>,
}

async fn api_create_line(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
    Json(req): Json<UpsertLineReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_auth(&headers, &state).map_err(|s| (s, "unauthorized".into()))?;
    let mut line = CountryLine::new(
        req.name.trim().to_string(),
        if req.flag.trim().is_empty() { "🌐".into() } else { req.flag.trim().to_string() },
        req.country_code.trim().to_string(),
        req.expires_at,
        req.quota_bytes.unwrap_or(0),
        req.outbound,
        req.note.unwrap_or_default(),
    );
    if let Some(en) = req.enabled {
        line.enabled = en;
    }
    if let Some(g) = req.group_name {
        line.group_name = g.trim().to_string();
    }
    if let Some(md) = req.max_devices {
        line.max_devices = md;
    }
    if let Some(bd) = req.blocked_domains {
        line.blocked_domains = sanitize_domain_rules(bd);
    }
    if let Some(dd) = req.direct_domains {
        line.direct_domains = sanitize_domain_rules(dd);
    }
    let id = line.id.clone();
    {
        let mut db = state.db.write();
        db.lines.push(line);
        db.save_atomic(&state.db_path)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    let snapshot = state.db.read().clone();
    state.orchestrator.sync(&snapshot).await;
    state.reload_notify.notify_waiters();
    info!("Created CountryLine {id}");
    Ok(Json(serde_json::json!({ "ok": true, "id": id })))
}

async fn api_update_line(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<UpsertLineReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_auth(&headers, &state).map_err(|s| (s, "unauthorized".into()))?;
    let should_kick;
    {
        let mut db = state.db.write();
        let Some(line) = db.find_line_mut(&id) else {
            return Err((StatusCode::NOT_FOUND, "line not found".into()));
        };
        line.name = req.name.trim().to_string();
        if !req.flag.trim().is_empty() {
            line.flag = req.flag.trim().to_string();
        }
        if !req.country_code.trim().is_empty() {
            line.country_code = req.country_code.trim().to_ascii_uppercase();
        }
        if let Some(en) = req.enabled {
            line.enabled = en;
        }
        line.expires_at = req.expires_at;
        if let Some(q) = req.quota_bytes {
            line.quota_bytes = q;
        }
        line.outbound = req.outbound;
        if let Some(g) = req.group_name {
            line.group_name = g.trim().to_string();
        }
        if let Some(md) = req.max_devices {
            line.max_devices = md;
        }
        if let Some(bd) = req.blocked_domains {
            line.blocked_domains = sanitize_domain_rules(bd);
        }
        if let Some(dd) = req.direct_domains {
            line.direct_domains = sanitize_domain_rules(dd);
        }
        if let Some(n) = req.note {
            line.note = n;
        }
        let now = unix_now_secs();
        should_kick = line.status_label(now) != "active";
        db.save_atomic(&state.db_path)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    if should_kick {
        (state.kick_line_fn)(&id);
    }
    let snapshot = state.db.read().clone();
    state.orchestrator.sync(&snapshot).await;
    state.reload_notify.notify_waiters();
    info!("Updated CountryLine {id} (hot-applied to all connected PCs)");
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn api_delete_line(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_auth(&headers, &state).map_err(|s| (s, "unauthorized".into()))?;
    {
        let mut db = state.db.write();
        let before = db.lines.len();
        db.lines.retain(|l| l.id != id);
        if db.lines.len() == before {
            return Err((StatusCode::NOT_FOUND, "line not found".into()));
        }
        db.save_atomic(&state.db_path)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    (state.kick_line_fn)(&id);
    let snapshot = state.db.read().clone();
    state.orchestrator.sync(&snapshot).await;
    state.reload_notify.notify_waiters();
    info!("Deleted CountryLine {id}");
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn api_reset_traffic(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_auth(&headers, &state).map_err(|s| (s, "unauthorized".into()))?;
    {
        let mut db = state.db.write();
        let Some(line) = db.find_line_mut(&id) else {
            return Err((StatusCode::NOT_FOUND, "line not found".into()));
        };
        line.used_up_bytes = 0;
        line.used_down_bytes = 0;
        db.save_atomic(&state.db_path)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    let snapshot = state.db.read().clone();
    state.orchestrator.sync(&snapshot).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn api_test_line_outbound(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_auth(&headers, &state).map_err(|s| (s, "unauthorized".into()))?;
    let upstream = {
        let db = state.db.read();
        db.find_line(&id)
            .map(|l| l.outbound.clone())
            .ok_or_else(|| (StatusCode::NOT_FOUND, "line not found".into()))?
    };
    let res = test_line_outbound(&upstream).await;
    Ok(Json(serde_json::to_value(res).unwrap()))
}

async fn api_test_draft_outbound(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
    Json(upstream): Json<UpstreamProxyConfig>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    require_auth(&headers, &state)?;
    let res = test_line_outbound(&upstream).await;
    Ok(Json(serde_json::to_value(res).unwrap()))
}

async fn api_line_share(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_auth(&headers, &state).map_err(|s| (s, "unauthorized".into()))?;
    let db = state.db.read();
    let Some(line) = db.find_line(&id) else {
        return Err((StatusCode::NOT_FOUND, "line not found".into()));
    };
    let loca_uri = db
        .build_loca_uri(line)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let vless_uri = db.build_vless_uri(line);
    let hy2_uri = db.build_hy2_uri(line);
    Ok(Json(serde_json::json!({
        "line_id": line.id,
        "name": line.name,
        "flag": line.flag,
        "desktop_sub_url": db.build_desktop_sub_url(line),
        "shadowrocket_sub_url": db.build_shadowrocket_sub_url(line),
        "loca_uri": loca_uri,
        "vless_uri": vless_uri,
        "hy2_uri": hy2_uri
    })))
}

async fn api_get_settings(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    require_auth(&headers, &state)?;
    let db = state.db.read();
    Ok(Json(serde_json::json!({
        "public_host": db.admin.public_host,
        "sub_base_url": db.admin.sub_base_url,
        "base_path": db.admin.base_path,
        "panel_listen": db.admin.listen_addr,
        "server": db.server
    })))
}

#[derive(Deserialize)]
struct UpdateSettingsReq {
    public_host: Option<String>,
    sub_base_url: Option<String>,
    node_name: Option<String>,
    camo_mode: Option<String>,
    decoy_host: Option<String>,
    domain: Option<String>,
    cert_path: Option<String>,
    key_path: Option<String>,
    target_bandwidth_mbps: Option<u64>,
    loca_udp_hop_range: Option<Option<(u16, u16)>>,
    udp_obfs_enabled: Option<bool>,
    vless_enabled: Option<bool>,
    vless_port: Option<u16>,
    vless_sni: Option<String>,
    vless_dest: Option<String>,
    hy2_enabled: Option<bool>,
    hy2_port: Option<u16>,
    hy2_hop_range: Option<Option<(u16, u16)>>,
    hy2_sni: Option<String>,
    min_client_version: Option<String>,
    asymmetric_control_endpoint: Option<String>,
    vless_uplink_host: Option<String>,
    /// `Some(0)` explicitly clears the custom uplink port back to default (`None`).
    vless_uplink_port: Option<u16>,
    vless_xhttp_mode: Option<String>,
}

async fn api_update_settings(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
    Json(req): Json<UpdateSettingsReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_auth(&headers, &state).map_err(|s| (s, "unauthorized".into()))?;
    {
        let mut db = state.db.write();
        if let Some(h) = req.public_host.filter(|s| !s.trim().is_empty()) {
            db.admin.public_host = h.trim().to_string();
        }
        if let Some(sbu) = req.sub_base_url {
            db.admin.sub_base_url = if sbu.trim().is_empty() { None } else { Some(sbu.trim().to_string()) };
        }
        if let Some(n) = req.node_name.filter(|s| !s.trim().is_empty()) {
            db.server.node_name = n.trim().to_string();
        }
        if let Some(cm) = req.camo_mode {
            db.server.camo_mode = cm;
        }
        if let Some(dh) = req.decoy_host.filter(|s| !s.trim().is_empty()) {
            db.server.decoy_host = dh;
        }
        if req.domain.is_some() {
            db.server.domain = req.domain.filter(|s| !s.trim().is_empty());
        }
        if req.cert_path.is_some() {
            db.server.cert_path = req.cert_path.filter(|s| !s.trim().is_empty());
        }
        if req.key_path.is_some() {
            db.server.key_path = req.key_path.filter(|s| !s.trim().is_empty());
        }
        if let Some(bw) = req.target_bandwidth_mbps {
            db.server.target_bandwidth_mbps = bw.clamp(10, 5000);
        }
        if let Some(r) = req.loca_udp_hop_range {
            db.server.loca_udp_hop_range = r;
        }
        if let Some(obfs) = req.udp_obfs_enabled {
            db.server.udp_obfs_enabled = obfs;
            if obfs && db.server.udp_obfs_key.is_empty() {
                db.server.udp_obfs_key = crate::store::random_urlsafe(24);
            }
        }
        if let Some(v) = req.vless_enabled {
            db.server.vless_enabled = v;
        }
        if let Some(p) = req.vless_port {
            db.server.vless_port = p;
        }
        if let Some(s) = req.vless_sni.filter(|s| !s.trim().is_empty()) {
            db.server.vless_sni = s;
        }
        if let Some(d) = req.vless_dest.filter(|s| !s.trim().is_empty()) {
            db.server.vless_dest = d;
        }
        if let Some(v) = req.hy2_enabled {
            db.server.hy2_enabled = v;
        }
        if let Some(p) = req.hy2_port {
            db.server.hy2_port = p;
        }
        if let Some(r) = req.hy2_hop_range {
            db.server.hy2_hop_range = r;
        }
        if let Some(s) = req.hy2_sni.filter(|s| !s.trim().is_empty()) {
            db.server.hy2_sni = s;
        }
        if let Some(min_v) = req.min_client_version {
            let trimmed = min_v.trim().trim_start_matches(['v', 'V']);
            db.server.min_client_version = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if let Some(ctrl_ep) = req.asymmetric_control_endpoint {
            let trimmed = ctrl_ep.trim();
            db.server.asymmetric_control_endpoint = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if let Some(up_host) = req.vless_uplink_host {
            let trimmed = up_host.trim();
            db.server.vless_uplink_host = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if let Some(up_port) = req.vless_uplink_port {
            db.server.vless_uplink_port = (up_port > 0).then_some(up_port);
        }
        if let Some(mode) = req.vless_xhttp_mode {
            db.server.vless_xhttp_mode = match mode.trim() {
                "stream-up" => "stream-up".into(),
                "auto" => "auto".into(),
                _ => "packet-up".into(),
            };
        }
        state.orchestrator.ensure_crypto_materials(&mut db);
        db.save_atomic(&state.db_path)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    let snapshot = state.db.read().clone();
    state.orchestrator.sync(&snapshot).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
struct UpdateAdminPwReq {
    new_username: Option<String>,
    new_password: String,
}

async fn api_update_admin_password(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
    Json(req): Json<UpdateAdminPwReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_auth(&headers, &state).map_err(|s| (s, "unauthorized".into()))?;
    if req.new_password.len() < 6 {
        return Err((StatusCode::BAD_REQUEST, "新密码长度至少 6 位".into()));
    }
    let mut db = state.db.write();
    if let Some(u) = req.new_username.filter(|s| !s.trim().is_empty()) {
        db.admin.username = u.trim().to_string();
    }
    let salt = crate::store::random_urlsafe(16);
    db.admin.password_hash = hash_password(&req.new_password, &salt);
    db.admin.password_salt = salt;
    db.save_atomic(&state.db_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    warn!("Panel admin password updated");
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
struct QrQuery {
    text: String,
}

async fn api_qr_svg(
    headers: HeaderMap,
    State(state): State<Arc<PanelSharedState>>,
    Query(q): Query<QrQuery>,
) -> Response {
    if require_auth(&headers, &state).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match QrCode::new(q.text.as_bytes()) {
        Ok(code) => {
            let image = code
                .render::<svg::Color>()
                .min_dimensions(220, 220)
                .dark_color(svg::Color("#0f172a"))
                .light_color(svg::Color("#ffffff"))
                .build();
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")],
                image,
            )
                .into_response()
        }
        Err(_) => (StatusCode::BAD_REQUEST, "qr generation failed").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn panel_router_builds_without_route_overlap() {
        let tmp = std::env::temp_dir().join("locapanel_router_test");
        let _ = std::fs::create_dir_all(&tmp);
        let (db, _) = PanelDb::init_default("127.0.0.1".into());
        let st = Arc::new(PanelSharedState {
            db: RwLock::new(db),
            db_path: PathBuf::from(tmp.join("db.json")),
            orchestrator: Arc::new(Orchestrator::new(&tmp)),
            reload_notify: Arc::new(Notify::new()),
            live_sessions_fn: Arc::new(HashMap::new),
            kick_line_fn: Arc::new(|_| {}),
        });
        let _router = build_panel_router(st);
    }
}
