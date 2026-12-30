use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use loca_proto::{
    encode_loca_uri, CamouflageMode, NodeConfig, ProtocolTuning, UpstreamProxyConfig,
};
use loca_transport::{TenantKey, TenantStatus};

pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn random_urlsafe(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn random_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Password hashing using salted iterated BLAKE3 (65,536 rounds, zero external C deps).
pub fn hash_password(password: &str, salt: &str) -> String {
    let mut state = blake3::derive_key("locapanel-pw-v1", format!("{salt}:{password}").as_bytes());
    for _ in 0..65_536 {
        state = blake3::derive_key("locapanel-pw-round", &state);
    }
    URL_SAFE_NO_PAD.encode(state)
}

pub fn verify_password(password: &str, salt: &str, expected_hash: &str) -> bool {
    let actual = hash_password(password, salt);
    if actual.len() != expected_hash.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in actual.bytes().zip(expected_hash.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelAdminConfig {
    pub listen_addr: String,
    /// Secret random path prefix, e.g. "/p/a8f3k9m2" (always starts with '/', no trailing '/').
    pub base_path: String,
    pub username: String,
    pub password_salt: String,
    pub password_hash: String,
    pub session_secret: String,
    pub public_host: String,
    /// Optional external base URL for subscription links (defaults to http://<public_host>:<panel_port>)
    pub sub_base_url: Option<String>,
}

impl PanelAdminConfig {
    pub fn generate_default(public_host: String) -> (Self, String) {
        let initial_password = format!("Loca{}", random_hex(6));
        let salt = random_urlsafe(16);
        let hash = hash_password(&initial_password, &salt);
        let base_path = format!("/p/{}", random_hex(4));
        let cfg = Self {
            listen_addr: "0.0.0.0:20530".into(),
            base_path,
            username: "admin".into(),
            password_salt: salt,
            password_hash: hash,
            session_secret: random_urlsafe(32),
            public_host,
            sub_base_url: None,
        };
        (cfg, initial_password)
    }

    pub fn panel_port(&self) -> u16 {
        self.listen_addr
            .rsplit(':')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(20530)
    }

    pub fn effective_sub_origin(&self) -> String {
        if let Some(u) = self.sub_base_url.as_deref().filter(|s| !s.trim().is_empty()) {
            return u.trim_end_matches('/').to_string();
        }
        format!("http://{}:{}", self.public_host, self.panel_port())
    }

    pub fn login_url(&self) -> String {
        format!(
            "http://{}:{}{}/",
            self.public_host,
            self.panel_port(),
            self.base_path
        )
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalServerSettings {
    pub node_name: String,
    pub loca_tcp_port: u16,
    pub loca_udp_port: u16,
    pub loca_udp_hop_range: Option<(u16, u16)>,
    /// "own_cert" (ACME / CA real TLS cert, recommended) or "borrow_decoy" (IP-only fallback)
    pub camo_mode: String,
    pub decoy_host: String,
    pub domain: Option<String>,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub fallback_web_addr: Option<String>,
    pub target_bandwidth_mbps: u64,
    pub anytls_padding: bool,
    pub udp_cert_pin_sha256: Option<String>,
    /// Stateless BLAKE3 UDP packet obfuscation wrapping Quinn QUIC (defeats QUIC DPI & ISP QoS).
    #[serde(default = "default_true")]
    pub udp_obfs_enabled: bool,
    #[serde(default)]
    pub udp_obfs_key: String,

    // Managed Xray (VLESS + XHTTP + REALITY)
    pub vless_enabled: bool,
    pub vless_port: u16,
    pub vless_dest: String,
    pub vless_sni: String,
    pub vless_xhttp_path: String,
    pub vless_private_key: String,
    pub vless_public_key: String,
    pub vless_short_id: String,
    pub xray_api_port: u16,

    // Managed Hysteria2 (UDP + Port Hopping)
    pub hy2_enabled: bool,
    pub hy2_port: u16,
    pub hy2_hop_range: Option<(u16, u16)>,
    pub hy2_sni: String,
    pub hy2_stats_port: u16,
    pub hy2_stats_secret: String,
    pub hy2_obfs_password: Option<String>,
    pub hy2_cert_pin_sha256: Option<String>,

    /// Optional minimum CathaysiaLink desktop client version enforced by this VPS (e.g. "2.1.0").
    /// Leave empty/None to follow GitHub Releases `latest.json` automatically.
    #[serde(default)]
    pub min_client_version: Option<String>,

    /// Optional Phase 2 Dual-VPS asymmetric control/uplink endpoint (`host:port`) for CYL-Proto v2
    /// (e.g., premium CN2/9929/CMIN2 relay forwarding P0/ACK/WindowUpdate to this large-traffic VPS).
    #[serde(default)]
    pub asymmetric_control_endpoint: Option<String>,

    /// Optional Phase 2 Dual-VPS VLESS+XHTTP+REALITY uplink relay host for Shadowrocket/Happ
    /// (generates XHTTP `downloadSettings` pulling 95-98% downlink directly from this VPS).
    #[serde(default)]
    pub vless_uplink_host: Option<String>,

    /// Optional port on `vless_uplink_host` (defaults to `vless_port` when `None`).
    #[serde(default)]
    pub vless_uplink_port: Option<u16>,

    /// XHTTP uplink mode used when Dual-VPS asymmetric split (`vless_uplink_host`) is enabled:
    /// `"packet-up"` (default, universal Shadowrocket/Happ/CDN), `"stream-up"` (lowest latency
    /// over direct L4 TCP relay), or `"auto"`.
    #[serde(default = "default_vless_xhttp_mode")]
    pub vless_xhttp_mode: String,
}

fn default_vless_xhttp_mode() -> String {
    "packet-up".into()
}

impl Default for GlobalServerSettings {
    fn default() -> Self {
        Self {
            node_name: "CathaysiaVPS-Transit".into(),
            loca_tcp_port: 443,
            loca_udp_port: 443,
            loca_udp_hop_range: Some((30000, 39999)),
            camo_mode: "borrow_decoy".into(),
            decoy_host: "www.microsoft.com:443".into(),
            domain: None,
            cert_path: None,
            key_path: None,
            fallback_web_addr: None,
            target_bandwidth_mbps: 200,
            anytls_padding: true,
            udp_cert_pin_sha256: None,
            udp_obfs_enabled: true,
            udp_obfs_key: random_urlsafe(24),

            vless_enabled: true,
            vless_port: 8443,
            vless_dest: "www.microsoft.com:443".into(),
            vless_sni: "www.microsoft.com".into(),
            vless_xhttp_path: format!("/{}", random_hex(6)),
            vless_private_key: String::new(),
            vless_public_key: String::new(),
            vless_short_id: random_hex(4),
            xray_api_port: 10085,

            hy2_enabled: true,
            hy2_port: 8443,
            hy2_hop_range: Some((40000, 49999)),
            hy2_sni: "www.bing.com".into(),
            hy2_stats_port: 19999,
            hy2_stats_secret: random_urlsafe(20),
            hy2_obfs_password: None,
            hy2_cert_pin_sha256: None,
            min_client_version: None,
            asymmetric_control_endpoint: None,
            vless_uplink_host: None,
            vless_uplink_port: None,
            vless_xhttp_mode: default_vless_xhttp_mode(),
        }
    }
}

impl GlobalServerSettings {
    pub fn effective_udp_obfs_key(&self) -> Option<[u8; 32]> {
        if !self.udp_obfs_enabled || self.udp_obfs_key.is_empty() {
            return None;
        }
        Some(blake3::derive_key(
            "cyl-udp-obfs-v2",
            self.udp_obfs_key.as_bytes(),
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CountryLine {
    pub id: String,
    pub name: String,
    pub flag: String,
    pub country_code: String,
    pub enabled: bool,
    /// Unix epoch seconds; `None` or `Some(0)` means never expires.
    pub expires_at: Option<u64>,
    /// Total traffic quota in bytes; `0` means unlimited.
    pub quota_bytes: u64,
    pub used_up_bytes: u64,
    pub used_down_bytes: u64,
    pub loca_psk: String,
    pub vless_uuid: String,
    pub hy2_password: String,
    pub sub_token: String,
    /// Dedicated per-country residential proxy (or direct VPS egress if `enabled == false`).
    pub outbound: UpstreamProxyConfig,
    /// Enterprise / team grouping label for tenant filtering.
    #[serde(default)]
    pub group_name: String,
    /// Max concurrent distinct client IP addresses allowed on this line (`0` = unlimited).
    #[serde(default)]
    pub max_devices: u32,
    /// Per-line blocked domain rules (`example.com`, `full:a.b`, `keyword:ad`) enforced across CYL/Xray/Hy2.
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    /// Per-line direct-egress domain rules (bypass residential proxy onto VPS direct egress).
    #[serde(default)]
    pub direct_domains: Vec<String>,
    pub note: String,
    pub created_at: u64,
}

impl CountryLine {
    pub fn new(
        name: String,
        flag: String,
        country_code: String,
        expires_at: Option<u64>,
        quota_bytes: u64,
        outbound: UpstreamProxyConfig,
        note: String,
    ) -> Self {
        let slug = country_code
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        let prefix = if slug.is_empty() { "line".into() } else { slug };
        let id = format!("{}_{}", prefix, random_hex(3));
        Self {
            id,
            name,
            flag,
            country_code: country_code.to_ascii_uppercase(),
            enabled: true,
            expires_at,
            quota_bytes,
            used_up_bytes: 0,
            used_down_bytes: 0,
            loca_psk: random_urlsafe(24),
            vless_uuid: Uuid::new_v4().to_string(),
            hy2_password: random_urlsafe(16),
            sub_token: random_urlsafe(24),
            outbound,
            group_name: String::new(),
            max_devices: 0,
            blocked_domains: Vec::new(),
            direct_domains: Vec::new(),
            note,
            created_at: unix_now_secs(),
        }
    }

    pub fn master_key(&self) -> [u8; 32] {
        blake3::derive_key("locaproto-v1-master-key", self.loca_psk.as_bytes())
    }

    pub fn used_total_bytes(&self) -> u64 {
        self.used_up_bytes.saturating_add(self.used_down_bytes)
    }

    pub fn evaluate_status(&self, now_secs: u64) -> TenantStatus {
        if !self.enabled {
            return TenantStatus::Disabled;
        }
        if let Some(exp) = self.expires_at.filter(|&e| e > 0) {
            if now_secs >= exp {
                return TenantStatus::Expired;
            }
        }
        if self.quota_bytes > 0 && self.used_total_bytes() >= self.quota_bytes {
            return TenantStatus::QuotaExceeded;
        }
        TenantStatus::Active
    }

    pub fn status_label(&self, now_secs: u64) -> &'static str {
        match self.evaluate_status(now_secs) {
            TenantStatus::Active => "active",
            TenantStatus::Expired => "expired",
            TenantStatus::QuotaExceeded => "quota_exceeded",
            TenantStatus::Disabled => "disabled",
            TenantStatus::DeviceLimitExceeded => "device_limit_exceeded",
        }
    }

    pub fn remaining_days(&self, now_secs: u64) -> Option<i64> {
        let exp = self.expires_at.filter(|&e| e > 0)?;
        let diff = exp as i64 - now_secs as i64;
        Some((diff as f64 / 86400.0).ceil() as i64)
    }
}

/// Masked desktop subscription payload returned by `GET /sub/<token>?client=locaproxy`.
/// Displays country name, flag, expiry, and traffic bar while hiding raw VPS/residential details in staff UI!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopSubscriptionPayload {
    pub version: u32,
    pub line_id: String,
    pub name: String,
    pub flag: String,
    pub country_code: String,
    pub status: String,
    pub status_message: String,
    pub expires_at: Option<u64>,
    pub remaining_days: Option<i64>,
    pub quota_bytes: u64,
    pub used_up_bytes: u64,
    pub used_down_bytes: u64,
    pub masked_endpoint: String,
    pub outbound_mode: String,
    pub loca_uri: String,
    pub vless_uri: Option<String>,
    pub hy2_uri: Option<String>,
    #[serde(default)]
    pub min_client_version: Option<String>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelDb {
    pub version: u32,
    pub admin: PanelAdminConfig,
    pub server: GlobalServerSettings,
    pub lines: Vec<CountryLine>,
}

impl PanelDb {
    pub fn init_default(public_host: String) -> (Self, String) {
        let (admin, initial_pw) = PanelAdminConfig::generate_default(public_host);
        let server = GlobalServerSettings::default();
        // Start with 1 ready-to-use default line so single-user CLI / quick test works out of the box
        let default_line = CountryLine::new(
            "默认直出线路".into(),
            "🌍".into(),
            "GL".into(),
            None,
            0,
            UpstreamProxyConfig::default(),
            "初始默认线路，可在面板修改为具体国家住宅落地".into(),
        );
        let db = Self {
            version: 2,
            admin,
            server,
            lines: vec![default_line],
        };
        (db, initial_pw)
    }

    pub fn load_or_create(path: &Path, public_host_hint: Option<String>) -> anyhow::Result<(Self, Option<String>)> {
        if path.exists() {
            let raw = std::fs::read_to_string(path)?;
            let db: Self = serde_json::from_str(&raw)?;
            return Ok((db, None));
        }
        let host = public_host_hint.unwrap_or_else(|| "127.0.0.1".into());
        let (db, initial_pw) = Self::init_default(host);
        db.save_atomic(path)?;
        Ok((db, Some(initial_pw)))
    }

    /// Crash-safe atomic write (`tmp -> sync_all -> rename`) with `.bak` copy.
    pub fn save_atomic(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)?;
        let tmp_path = PathBuf::from(format!("{}.tmp", path.display()));
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp_path)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
        }
        if path.exists() {
            let bak_path = PathBuf::from(format!("{}.bak", path.display()));
            let _ = std::fs::copy(path, &bak_path);
        }
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    }

    pub fn tenant_keys(&self) -> Vec<TenantKey> {
        let now = unix_now_secs();
        self.lines
            .iter()
            .map(|l| TenantKey {
                line_id: l.id.clone(),
                master_key: l.master_key(),
                status: l.evaluate_status(now),
            })
            .collect()
    }

    pub fn find_line(&self, line_id: &str) -> Option<&CountryLine> {
        self.lines.iter().find(|l| l.id == line_id)
    }

    pub fn find_line_mut(&mut self, line_id: &str) -> Option<&mut CountryLine> {
        self.lines.iter_mut().find(|l| l.id == line_id)
    }

    pub fn find_line_by_token(&self, token: &str) -> Option<&CountryLine> {
        self.lines.iter().find(|l| l.sub_token == token)
    }

    pub fn effective_host(&self) -> String {
        if self.server.camo_mode == "own_cert" {
            if let Some(d) = self.server.domain.as_deref().filter(|s| !s.is_empty()) {
                return d.to_string();
            }
        }
        self.admin.public_host.clone()
    }

    pub fn build_loca_node_config(&self, line: &CountryLine) -> NodeConfig {
        let host = self.effective_host();
        let camouflage = if self.server.camo_mode == "own_cert" {
            CamouflageMode::OwnCert {
                domain: self.server.domain.clone().unwrap_or_else(|| host.clone()),
            }
        } else {
            CamouflageMode::BorrowDecoy {
                decoy_host: self.server.decoy_host.clone(),
                udp_cert_pin_sha256: self.server.udp_cert_pin_sha256.clone(),
            }
        };
        let mut tuning = ProtocolTuning::preset_tiktok_live();
        tuning.udp_hop_range = self.server.loca_udp_hop_range;
        tuning.congestion.target_bps =
            (self.server.target_bandwidth_mbps.max(10) * 1_000_000) / 8;
        tuning.anytls_padding = self.server.anytls_padding;
        tuning.udp_obfs = self.server.udp_obfs_enabled;
        tuning.udp_obfs_key = if self.server.udp_obfs_enabled && !self.server.udp_obfs_key.is_empty()
        {
            Some(self.server.udp_obfs_key.clone())
        } else {
            None
        };
        tuning.asymmetric_control_endpoint = self
            .server
            .asymmetric_control_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        NodeConfig {
            id: line.id.clone(),
            name: format!("{} {}", line.flag, line.name),
            server_host: host,
            tcp_port: self.server.loca_tcp_port,
            udp_port: self.server.loca_udp_port,
            psk: line.loca_psk.clone(),
            camouflage,
            tuning,
            region_tag: Some(line.country_code.clone()),
        }
    }

    pub fn build_loca_uri(&self, line: &CountryLine) -> anyhow::Result<String> {
        Ok(encode_loca_uri(&self.build_loca_node_config(line))?)
    }

    pub fn build_vless_uri(&self, line: &CountryLine) -> Option<String> {
        if !self.server.vless_enabled || self.server.vless_public_key.is_empty() {
            return None;
        }
        let downlink_host = self.effective_host();
        let label = urlencoding_component(&format!("{} {}-VLESS", line.flag, line.name));
        let path = urlencoding_component(&self.server.vless_xhttp_path);
        let sni = urlencoding_component(&self.server.vless_sni);

        let fmt_uri_host = |h: &str| -> String {
            let trimmed = h.trim().trim_start_matches('[').trim_end_matches(']');
            if trimmed.contains(':') {
                format!("[{trimmed}]")
            } else {
                trimmed.to_string()
            }
        };
        if let Some(uplink_host) = self
            .server
            .vless_uplink_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let uplink_port = self.server.vless_uplink_port.unwrap_or(self.server.vless_port);
            let split_mode = match self.server.vless_xhttp_mode.trim() {
                "stream-up" => "stream-up",
                "auto" => "auto",
                _ => "packet-up",
            };
            let dl_addr_clean = downlink_host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            let extra_json = serde_json::json!({
                "downloadSettings": {
                    "address": dl_addr_clean,
                    "port": self.server.vless_port,
                    "network": "xhttp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": self.server.vless_sni,
                        "fingerprint": "chrome",
                        "publicKey": self.server.vless_public_key,
                        "shortId": self.server.vless_short_id,
                        "spiderX": "/",
                    },
                    "xhttpSettings": {
                        "path": self.server.vless_xhttp_path,
                        "mode": "auto",
                    }
                }
            });
            let extra_enc = urlencoding_component(&extra_json.to_string());
            Some(format!(
                "vless://{}@{}:{}?encryption=none&security=reality&sni={}&fp=chrome&pbk={}&sid={}&spx=%2F&type=xhttp&path={}&mode={}&extra={}#{}",
                line.vless_uuid,
                fmt_uri_host(uplink_host),
                uplink_port,
                sni,
                self.server.vless_public_key,
                self.server.vless_short_id,
                path,
                split_mode,
                extra_enc,
                label,
            ))
        } else {
            Some(format!(
                "vless://{}@{}:{}?encryption=none&security=reality&sni={}&fp=chrome&pbk={}&sid={}&spx=%2F&type=xhttp&path={}&mode=auto#{}",
                line.vless_uuid,
                fmt_uri_host(&downlink_host),
                self.server.vless_port,
                sni,
                self.server.vless_public_key,
                self.server.vless_short_id,
                path,
                label,
            ))
        }
    }

    pub fn build_hy2_uri(&self, line: &CountryLine) -> Option<String> {
        if !self.server.hy2_enabled {
            return None;
        }
        let host = self.effective_host();
        let label = urlencoding_component(&format!("{} {}-Hy2", line.flag, line.name));
        let sni = if self.server.camo_mode == "own_cert" {
            self.server.domain.as_deref().unwrap_or(&host)
        } else {
            &self.server.hy2_sni
        };
        let insecure = if self.server.camo_mode == "own_cert" { 0 } else { 1 };
        let mut qs = format!("insecure={insecure}&sni={}", urlencoding_component(sni));
        if let Some((sp, ep)) = self.server.hy2_hop_range {
            qs.push_str(&format!("&mport={sp}-{ep}"));
        }
        if let Some(pin) = self.server.hy2_cert_pin_sha256.as_deref().filter(|_| insecure == 1) {
            qs.push_str(&format!("&pinSHA256={pin}"));
        }
        Some(format!(
            "hysteria2://{}:{}@{}:{}/?{}#{}",
            line.id, line.hy2_password, host, self.server.hy2_port, qs, label
        ))
    }

    pub fn build_desktop_sub_url(&self, line: &CountryLine) -> String {
        format!(
            "{}/sub/{}?client=cathaysialink",
            self.admin.effective_sub_origin(),
            line.sub_token
        )
    }

    pub fn build_shadowrocket_sub_url(&self, line: &CountryLine) -> String {
        format!(
            "{}/sub/{}?client=shadowrocket",
            self.admin.effective_sub_origin(),
            line.sub_token
        )
    }

    pub fn build_desktop_sub_payload(&self, line: &CountryLine) -> anyhow::Result<DesktopSubscriptionPayload> {
        let now = unix_now_secs();
        let st = line.evaluate_status(now);
        let masked_endpoint = format!("{}-***:{}", self.server.node_name, self.server.loca_tcp_port);
        let outbound_mode = if line.outbound.enabled && !line.outbound.host.is_empty() {
            format!("专属住宅代理 ({})", line.outbound.protocol.to_ascii_uppercase())
        } else {
            "VPS 直出".into()
        };
        Ok(DesktopSubscriptionPayload {
            version: 2,
            line_id: line.id.clone(),
            name: line.name.clone(),
            flag: line.flag.clone(),
            country_code: line.country_code.clone(),
            status: line.status_label(now).into(),
            status_message: st.message().into(),
            expires_at: line.expires_at,
            remaining_days: line.remaining_days(now),
            quota_bytes: line.quota_bytes,
            used_up_bytes: line.used_up_bytes,
            used_down_bytes: line.used_down_bytes,
            masked_endpoint,
            outbound_mode,
            loca_uri: self.build_loca_uri(line)?,
            vless_uri: self.build_vless_uri(line),
            hy2_uri: self.build_hy2_uri(line),
            min_client_version: self.server.min_client_version.clone(),
            updated_at: now,
        })
    }

    pub fn build_shadowrocket_sub_b64(&self, line: &CountryLine) -> String {
        let now = unix_now_secs();
        if line.evaluate_status(now) != TenantStatus::Active {
            return String::new();
        }
        let mut uris = Vec::new();
        if let Some(hy2) = self.build_hy2_uri(line) {
            uris.push(hy2);
        }
        if let Some(vless) = self.build_vless_uri(line) {
            uris.push(vless);
        }
        STANDARD.encode(uris.join("\n"))
    }
}

pub fn urlencoding_component(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Match a target hostname against per-line domain rules (`example.com`, `domain:example.com`,
/// `full:exact.host`, `keyword:substr`), case-insensitively with strict label-boundary checks.
pub fn domain_matches_rules(host: &str, rules: &[String]) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || rules.is_empty() {
        return false;
    }
    for raw in rules {
        let r = raw.trim().to_ascii_lowercase();
        if r.is_empty() {
            continue;
        }
        if let Some(exact) = r.strip_prefix("full:") {
            if h == exact.trim_end_matches('.') {
                return true;
            }
        } else if let Some(kw) = r.strip_prefix("keyword:") {
            if !kw.is_empty() && h.contains(kw) {
                return true;
            }
        } else {
            let dom = r
                .strip_prefix("domain:")
                .unwrap_or(&r)
                .trim_start_matches('.')
                .trim_end_matches('.');
            if !dom.is_empty()
                && (h == dom
                    || (h.len() > dom.len()
                        && h.ends_with(dom)
                        && h.as_bytes()[h.len() - dom.len() - 1] == b'.'))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_and_country_line_expiry_quota_work() {
        let salt = "test-salt";
        let h = hash_password("MyStrongPass123", salt);
        assert!(verify_password("MyStrongPass123", salt, &h));
        assert!(!verify_password("WrongPass", salt, &h));

        let now = unix_now_secs();
        let mut sa = CountryLine::new(
            "沙特专线".into(),
            "🇸🇦".into(),
            "SA".into(),
            Some(now + 86400 * 5),
            10 * 1024 * 1024 * 1024,
            UpstreamProxyConfig::default(),
            String::new(),
        );
        assert_eq!(sa.evaluate_status(now), TenantStatus::Active);
        assert_eq!(sa.remaining_days(now), Some(5));

        sa.used_down_bytes = 10 * 1024 * 1024 * 1024;
        assert_eq!(sa.evaluate_status(now), TenantStatus::QuotaExceeded);

        sa.used_down_bytes = 0;
        sa.expires_at = Some(now - 10);
        assert_eq!(sa.evaluate_status(now), TenantStatus::Expired);
    }

    #[test]
    fn dual_vps_vless_download_settings_and_domain_rules_work() {
        let (mut db, _) = PanelDb::init_default("dl.example.com".into());
        db.server.camo_mode = "own_cert".into();
        db.server.domain = Some("dl.example.com".into());
        db.server.vless_enabled = true;
        db.server.vless_port = 8443;
        db.server.vless_public_key = "test-pubkey-123".into();
        db.server.vless_short_id = "abcd1234".into();
        db.server.vless_sni = "www.microsoft.com".into();
        db.server.vless_xhttp_path = "/xhttp-path".into();

        // Single-VPS default: mode=auto, no extra downloadSettings
        let line = db.lines[0].clone();
        let single_uri = db.build_vless_uri(&line).expect("vless uri");
        assert!(single_uri.contains("@dl.example.com:8443?"));
        assert!(single_uri.contains("mode=auto"));
        assert!(!single_uri.contains("downloadSettings"));

        // Dual-VPS asymmetric split: uplink -> cn2.example.com:9443, downlink -> dl.example.com:8443
        db.server.asymmetric_control_endpoint = Some("cn2.example.com:443".into());
        db.server.vless_uplink_host = Some("cn2.example.com".into());
        db.server.vless_uplink_port = Some(9443);

        let split_uri = db.build_vless_uri(&line).expect("split vless uri");
        assert!(split_uri.contains("@cn2.example.com:9443?"));
        assert!(split_uri.contains("mode=packet-up"));
        let parsed = url::Url::parse(&split_uri).expect("valid vless url");
        let extra_raw = parsed
            .query_pairs()
            .find(|(k, _)| k == "extra")
            .map(|(_, v)| v.into_owned())
            .expect("extra query param");
        let extra_json: serde_json::Value = serde_json::from_str(&extra_raw).expect("valid extra JSON");
        assert_eq!(extra_json["downloadSettings"]["address"], "dl.example.com");
        assert_eq!(extra_json["downloadSettings"]["port"], 8443);
        assert_eq!(extra_json["downloadSettings"]["network"], "xhttp");
        assert_eq!(extra_json["downloadSettings"]["security"], "reality");
        assert_eq!(
            extra_json["downloadSettings"]["realitySettings"]["publicKey"],
            "test-pubkey-123"
        );
        assert_eq!(
            extra_json["downloadSettings"]["realitySettings"]["spiderX"],
            "/"
        );
        assert_eq!(
            extra_json["downloadSettings"]["xhttpSettings"]["path"],
            "/xhttp-path"
        );

        // Configurable stream-up mode for direct L4 CN2/9929 relays
        db.server.vless_xhttp_mode = "stream-up".into();
        let stream_up_uri = db.build_vless_uri(&line).expect("stream-up uri");
        assert!(stream_up_uri.contains("mode=stream-up"));
        assert!(stream_up_uri.contains("spx=%2F"));

        // CYL-Proto v2 URI propagates ctrl=cn2.example.com:443 cleanly
        let loca_uri = db.build_loca_uri(&line).expect("loca uri");
        let decoded = loca_proto::decode_loca_uri(&loca_uri).expect("decode loca uri");
        assert_eq!(
            decoded.tuning.asymmetric_control_endpoint.as_deref(),
            Some("cn2.example.com:443")
        );

        // Per-line domain matching rules
        let rules = vec![
            "example.com".to_string(),
            "full:exact.host.net".to_string(),
            "keyword:telemetry".to_string(),
        ];
        assert!(domain_matches_rules("example.com", &rules));
        assert!(domain_matches_rules("sub.Example.COM.", &rules));
        assert!(!domain_matches_rules("badexample.com", &rules));
        assert!(domain_matches_rules("exact.host.net", &rules));
        assert!(!domain_matches_rules("a.exact.host.net", &rules));
        assert!(domain_matches_rules("api-telemetry.foo.org", &rules));
    }
}
