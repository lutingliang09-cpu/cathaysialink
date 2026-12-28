use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use loca_transport::tls_camo::build_client_tls_config_webpki;

pub const DEFAULT_GITHUB_REPO: &str = "lutingliang09-cpu/cathaysialink";
pub const DEFAULT_UPDATE_MANIFEST_URL: &str =
    "https://github.com/lutingliang09-cpu/cathaysialink/releases/latest/download/latest.json";
pub const GITHUB_RELEASES_LATEST_API: &str =
    "https://api.github.com/repos/lutingliang09-cpu/cathaysialink/releases/latest";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallKind {
    NsisInstalled,
    PortableExe,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    Idle,
    Checking,
    UpToDate,
    Downloading,
    ReadyToInstall,
    Installing,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateAsset {
    pub url: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub filename: Option<String>,
}

/// Standard `latest.json` release manifest attached to GitHub Releases.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    #[serde(default)]
    pub min_required_version: Option<String>,
    #[serde(default)]
    pub force_update: bool,
    #[serde(default)]
    pub pub_date: Option<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub platforms: HashMap<String, UpdateAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStatusSnapshot {
    pub current_version: String,
    pub install_kind: InstallKind,
    pub phase: UpdatePhase,
    pub latest_version: Option<String>,
    pub min_required_version: Option<String>,
    pub force_update: bool,
    pub release_notes: String,
    pub pub_date: Option<String>,
    pub download_url: Option<String>,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub staged_file: Option<String>,
    pub dismissed_version: Option<String>,
    pub last_checked_at: Option<u64>,
    pub error: Option<String>,
}

impl UpdateStatusSnapshot {
    pub fn initial(current_version: String, install_kind: InstallKind) -> Self {
        Self {
            current_version,
            install_kind,
            phase: UpdatePhase::Idle,
            latest_version: None,
            min_required_version: None,
            force_update: false,
            release_notes: String::new(),
            pub_date: None,
            download_url: None,
            downloaded_bytes: 0,
            total_bytes: 0,
            staged_file: None,
            dismissed_version: None,
            last_checked_at: None,
            error: None,
        }
    }
}

/// Detect whether the currently running desktop executable is an NSIS installed app or portable `.exe`.
pub fn detect_install_kind() -> InstallKind {
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                if dir.join("uninstall.exe").exists() {
                    return InstallKind::NsisInstalled;
                }
            }
            let lower = exe.to_string_lossy().to_ascii_lowercase();
            if lower.contains("\\appdata\\local\\cathaysialink\\")
                || lower.contains("\\appdata\\local\\locaproxy\\")
                || lower.contains("\\program files\\cathaysialink\\")
                || lower.contains("\\program files\\locaproxy\\")
            {
                return InstallKind::NsisInstalled;
            }
            return InstallKind::PortableExe;
        }
    }
    InstallKind::Other
}

/// Compare two SemVer strings (`2.1.0`, `v2.0.4`, etc.).
pub fn compare_semver(a: &str, b: &str) -> Ordering {
    let parse = |s: &str| -> (u64, u64, u64) {
        let core = s
            .trim()
            .trim_start_matches(['v', 'V'])
            .split(['-', '+'])
            .next()
            .unwrap_or("0.0.0");
        let mut it = core.split('.');
        let maj = it.next().and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
        let min = it.next().and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
        let pat = it.next().and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
        (maj, min, pat)
    };
    parse(a).cmp(&parse(b))
}

pub fn should_force_update(
    current_version: &str,
    manifest: &UpdateManifest,
    panel_min_version: Option<&str>,
) -> bool {
    if compare_semver(&manifest.version, current_version) != Ordering::Greater {
        return false;
    }
    if manifest.force_update {
        return true;
    }
    if let Some(min_v) = manifest
        .min_required_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if compare_semver(current_version, min_v) == Ordering::Less {
            return true;
        }
    }
    if let Some(p_min) = panel_min_version
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if compare_semver(current_version, p_min) == Ordering::Less {
            return true;
        }
    }
    false
}

pub fn pick_platform_asset(
    manifest: &UpdateManifest,
    install_kind: InstallKind,
) -> Option<&UpdateAsset> {
    #[cfg(windows)]
    {
        match install_kind {
            InstallKind::NsisInstalled => manifest
                .platforms
                .get("windows-x86_64-nsis")
                .or_else(|| manifest.platforms.get("windows-x86_64-portable")),
            _ => manifest
                .platforms
                .get("windows-x86_64-portable")
                .or_else(|| manifest.platforms.get("windows-x86_64-nsis")),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = install_kind;
        #[cfg(target_arch = "aarch64")]
        return manifest
            .platforms
            .get("macos-arm64")
            .or_else(|| manifest.platforms.get("macos-x64"));
        #[cfg(not(target_arch = "aarch64"))]
        return manifest
            .platforms
            .get("macos-x64")
            .or_else(|| manifest.platforms.get("macos-arm64"));
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (manifest, install_kind);
        None
    }
}

pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> anyhow::Result<bool> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.is_empty() {
        return Ok(path.metadata().map(|m| m.len() > 256 * 1024).unwrap_or(false));
    }
    let mut f = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut f, &mut hasher)?;
    let actual = hex_lower(&hasher.finalize());
    Ok(actual == expected)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Managed auto-updater state owned by `LocaClientEngine`.
/// Supports silent background check + silent background download (for BOTH optional & forced updates)
/// through the local proxy (`127.0.0.1:<local_port>`) or direct network, SHA-256 verification,
/// and 1-click zero-wait silent installation & relaunch.
pub struct UpdateManager {
    updates_dir: PathBuf,
    status: Arc<Mutex<UpdateStatusSnapshot>>,
    in_flight: Arc<tokio::sync::Mutex<()>>,
}

impl UpdateManager {
    pub fn new(updates_dir: PathBuf, current_version: String) -> Self {
        let kind = detect_install_kind();
        Self {
            updates_dir,
            status: Arc::new(Mutex::new(UpdateStatusSnapshot::initial(
                current_version,
                kind,
            ))),
            in_flight: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn snapshot(&self) -> UpdateStatusSnapshot {
        self.status.lock().clone()
    }

    pub fn dismiss_optional(&self) {
        let mut g = self.status.lock();
        if !g.force_update {
            g.dismissed_version = g.latest_version.clone();
        }
    }

    /// Check GitHub Releases (`latest.json`, falling back to GitHub Releases API) and, if a newer
    /// version exists, immediately download & SHA-256 verify the installer silently in the background!
    pub async fn check_and_stage(
        &self,
        proxy_port: Option<u16>,
        panel_min_version: Option<String>,
        manual: bool,
    ) -> UpdateStatusSnapshot {
        let Ok(_guard) = self.in_flight.try_lock() else {
            return self.snapshot();
        };

        let (current_version, install_kind) = {
            let mut g = self.status.lock();
            if g.phase == UpdatePhase::ReadyToInstall && !manual {
                // Re-evaluate forced status in case panel_min_version tightened
                if let Some(p_min) = panel_min_version
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if compare_semver(&g.current_version, p_min) == Ordering::Less {
                        g.force_update = true;
                        g.min_required_version = Some(p_min.to_string());
                    }
                }
                return g.clone();
            }
            if manual {
                g.phase = UpdatePhase::Checking;
                g.error = None;
                g.dismissed_version = None;
            }
            (g.current_version.clone(), g.install_kind)
        };

        // 1. Fetch manifest (prefer local encrypted proxy when running, fall back to direct)
        let manifest_res = fetch_manifest_with_fallback(proxy_port).await;
        let manifest = match manifest_res {
            Ok(m) => m,
            Err(e) => {
                let mut g = self.status.lock();
                g.last_checked_at = Some(unix_now_secs());
                if manual {
                    g.phase = UpdatePhase::Error;
                    g.error = Some(format!("检测更新失败: {e}"));
                }
                return g.clone();
            }
        };

        let is_newer =
            compare_semver(&manifest.version, &current_version) == Ordering::Greater;
        let effective_min = match (
            manifest.min_required_version.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            panel_min_version.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        ) {
            (Some(a), Some(b)) => {
                if compare_semver(a, b) == Ordering::Greater {
                    Some(a.to_string())
                } else {
                    Some(b.to_string())
                }
            }
            (Some(a), None) => Some(a.to_string()),
            (None, Some(b)) => Some(b.to_string()),
            (None, None) => None,
        };
        let forced = should_force_update(
            &current_version,
            &manifest,
            panel_min_version.as_deref(),
        );

        if !is_newer {
            let mut g = self.status.lock();
            g.phase = UpdatePhase::UpToDate;
            g.latest_version = Some(manifest.version);
            g.min_required_version = effective_min;
            g.force_update = false;
            g.release_notes = manifest.notes;
            g.pub_date = manifest.pub_date;
            g.last_checked_at = Some(unix_now_secs());
            g.error = None;
            return g.clone();
        }

        let Some(asset) = pick_platform_asset(&manifest, install_kind).cloned() else {
            let mut g = self.status.lock();
            g.phase = UpdatePhase::Error;
            g.latest_version = Some(manifest.version);
            g.force_update = forced;
            g.release_notes = manifest.notes;
            g.last_checked_at = Some(unix_now_secs());
            g.error = Some("当前平台未找到对应安装包".into());
            return g.clone();
        };

        let _ = std::fs::create_dir_all(&self.updates_dir);
        let default_name = asset
            .url
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("CathaysiaLink-update.exe");
        let file_name = asset.filename.as_deref().unwrap_or(default_name);
        let target_path = self.updates_dir.join(format!("v{}_{}", manifest.version.trim_start_matches('v'), file_name));

        // Reuse already-downloaded & SHA-256 verified file immediately (0 redundant traffic!)
        if target_path.exists()
            && verify_file_sha256(&target_path, &asset.sha256).unwrap_or(false)
        {
            let size = target_path.metadata().map(|m| m.len()).unwrap_or(0);
            let mut g = self.status.lock();
            g.phase = UpdatePhase::ReadyToInstall;
            g.latest_version = Some(manifest.version);
            g.min_required_version = effective_min;
            g.force_update = forced;
            g.release_notes = manifest.notes;
            g.pub_date = manifest.pub_date;
            g.download_url = Some(asset.url);
            g.downloaded_bytes = size;
            g.total_bytes = size;
            g.staged_file = Some(target_path.to_string_lossy().to_string());
            g.last_checked_at = Some(unix_now_secs());
            g.error = None;
            return g.clone();
        }

        {
            let mut g = self.status.lock();
            g.phase = UpdatePhase::Downloading;
            g.latest_version = Some(manifest.version.clone());
            g.min_required_version = effective_min.clone();
            g.force_update = forced;
            g.release_notes = manifest.notes.clone();
            g.pub_date = manifest.pub_date.clone();
            g.download_url = Some(asset.url.clone());
            g.downloaded_bytes = 0;
            g.total_bytes = 0;
            g.staged_file = None;
            g.last_checked_at = Some(unix_now_secs());
            g.error = None;
        }

        // Silent background download into `.part` + live SHA-256 verification!
        let part_path = PathBuf::from(format!("{}.part", target_path.display()));
        let status_ref = self.status.clone();
        let dl_res = download_file_verified(
            &asset.url,
            &part_path,
            &asset.sha256,
            proxy_port,
            move |done, total| {
                let mut g = status_ref.lock();
                g.downloaded_bytes = done;
                if total > 0 {
                    g.total_bytes = total;
                }
            },
        )
        .await;

        match dl_res {
            Ok(total_bytes) => {
                if target_path.exists() {
                    let _ = std::fs::remove_file(&target_path);
                }
                if let Err(e) = std::fs::rename(&part_path, &target_path) {
                    let _ = std::fs::remove_file(&part_path);
                    let mut g = self.status.lock();
                    g.phase = UpdatePhase::Error;
                    g.error = Some(format!("保存更新包失败: {e}"));
                    return g.clone();
                }
                // Clean older staged updates in `updates_dir`
                if let Ok(entries) = std::fs::read_dir(&self.updates_dir) {
                    for ent in entries.flatten() {
                        let p = ent.path();
                        if p != target_path {
                            let _ = std::fs::remove_file(p);
                        }
                    }
                }
                let mut g = self.status.lock();
                g.phase = UpdatePhase::ReadyToInstall;
                g.downloaded_bytes = total_bytes;
                g.total_bytes = total_bytes;
                g.staged_file = Some(target_path.to_string_lossy().to_string());
                g.error = None;
                g.clone()
            }
            Err(e) => {
                let _ = std::fs::remove_file(&part_path);
                let mut g = self.status.lock();
                if manual || forced {
                    g.phase = UpdatePhase::Error;
                    g.error = Some(format!("后台下载更新失败: {e}"));
                } else {
                    g.phase = UpdatePhase::Idle;
                }
                g.clone()
            }
        }
    }

    /// Spawn the detached silent installer / portable hot-swapper for the already-verified staged file.
    pub fn spawn_staged_installer(&self) -> anyhow::Result<PathBuf> {
        let (staged, install_kind) = {
            let mut g = self.status.lock();
            let Some(path_str) = g.staged_file.clone() else {
                anyhow::bail!("更新包尚未下载就绪");
            };
            let p = PathBuf::from(&path_str);
            if !p.exists() {
                anyhow::bail!("缓存更新包不存在，请重新检查更新");
            }
            g.phase = UpdatePhase::Installing;
            (p, g.install_kind)
        };

        launch_detached_updater(&staged, install_kind)?;
        Ok(staged)
    }
}

#[cfg(windows)]
fn launch_detached_updater(staged: &Path, install_kind: InstallKind) -> anyhow::Result<()> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DETACHED_PROCESS: u32 = 0x0000_0008;

    let pid = std::process::id();
    let cur_exe = std::env::current_exe()?;
    let cur_exe_s = cur_exe.to_string_lossy().replace('\'', "''");
    let staged_s = staged.to_string_lossy().replace('\'', "''");
    let script_path = std::env::temp_dir().join("cathaysialink_apply_update.ps1");

    let script = match install_kind {
        InstallKind::NsisInstalled => format!(
            "$ErrorActionPreference = 'SilentlyContinue'\r\n\
             for ($i = 0; $i -lt 60; $i++) {{\r\n\
               if (-not (Get-Process -Id {pid} -ErrorAction SilentlyContinue)) {{ break }}\r\n\
               Start-Sleep -Milliseconds 250\r\n\
             }}\r\n\
             Start-Process -FilePath '{staged_s}' -ArgumentList '/S' -Wait\r\n\
             Start-Sleep -Milliseconds 500\r\n\
             $candidates = @(\r\n\
               (Join-Path $env:LOCALAPPDATA 'CathaysiaLink\\cathaysialink.exe'),\r\n\
               (Join-Path $env:LOCALAPPDATA 'CathaysiaLink\\CathaysiaLink.exe'),\r\n\
               '{cur_exe_s}',\r\n\
               (Join-Path $env:ProgramFiles 'CathaysiaLink\\cathaysialink.exe')\r\n\
             )\r\n\
             foreach ($c in $candidates) {{\r\n\
               if (Test-Path $c) {{ Start-Process -FilePath $c; break }}\r\n\
             }}\r\n\
             Remove-Item -Force '{staged_s}'\r\n\
             Remove-Item -Force $MyInvocation.MyCommand.Path\r\n"
        ),
        _ => format!(
            "$ErrorActionPreference = 'SilentlyContinue'\r\n\
             for ($i = 0; $i -lt 60; $i++) {{\r\n\
               if (-not (Get-Process -Id {pid} -ErrorAction SilentlyContinue)) {{ break }}\r\n\
               Start-Sleep -Milliseconds 250\r\n\
             }}\r\n\
             for ($j = 0; $j -lt 25; $j++) {{\r\n\
               try {{\r\n\
                 Copy-Item -Force '{staged_s}' '{cur_exe_s}' -ErrorAction Stop\r\n\
                 break\r\n\
               }} catch {{\r\n\
                 Start-Sleep -Milliseconds 250\r\n\
               }}\r\n\
             }}\r\n\
             Start-Process -FilePath '{cur_exe_s}'\r\n\
             Remove-Item -Force '{staged_s}'\r\n\
             Remove-Item -Force $MyInvocation.MyCommand.Path\r\n"
        ),
    };

    std::fs::write(&script_path, script.as_bytes())?;
    Command::new("powershell.exe")
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
            &script_path.to_string_lossy(),
        ])
        .spawn()?;
    Ok(())
}

#[cfg(not(windows))]
fn launch_detached_updater(staged: &Path, _install_kind: InstallKind) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(staged).spawn()?;
        return Ok(());
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = staged;
        anyhow::bail!("请手动安装缓存更新包")
    }
}

async fn fetch_manifest_with_fallback(proxy_port: Option<u16>) -> anyhow::Result<UpdateManifest> {
    // Try primary `latest.json` first (via proxy when available, else direct)
    if let Ok(bytes) = http_get_bytes(DEFAULT_UPDATE_MANIFEST_URL, proxy_port, 12).await {
        if let Ok(m) = serde_json::from_slice::<UpdateManifest>(&bytes) {
            return Ok(m);
        }
    }
    // Fallback to direct `latest.json` if proxy attempt failed
    if proxy_port.is_some() {
        if let Ok(bytes) = http_get_bytes(DEFAULT_UPDATE_MANIFEST_URL, None, 8).await {
            if let Ok(m) = serde_json::from_slice::<UpdateManifest>(&bytes) {
                return Ok(m);
            }
        }
    }
    // Fallback to GitHub Releases Latest API (like v2rayN) if `latest.json` isn't uploaded yet
    let api_bytes = match http_get_bytes(GITHUB_RELEASES_LATEST_API, proxy_port, 12).await {
        Ok(b) => b,
        Err(_) if proxy_port.is_some() => {
            http_get_bytes(GITHUB_RELEASES_LATEST_API, None, 8).await?
        }
        Err(e) => return Err(e),
    };
    parse_github_release_api(&api_bytes)
}

fn parse_github_release_api(raw: &[u8]) -> anyhow::Result<UpdateManifest> {
    let val: serde_json::Value = serde_json::from_slice(raw)?;
    let tag = val
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("GitHub Release 缺少 tag_name"))?;
    let version = tag.trim_start_matches(['v', 'V']).to_string();
    let notes = val
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let pub_date = val
        .get("published_at")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let force_update = notes.contains("[FORCE_UPDATE]") || notes.contains("强制更新");

    let mut platforms = HashMap::new();
    if let Some(arr) = val.get("assets").and_then(|v| v.as_array()) {
        for a in arr {
            let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let url = a
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if url.is_empty() {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if lower.ends_with("-setup.exe") {
                platforms.insert(
                    "windows-x86_64-nsis".into(),
                    UpdateAsset {
                        url: url.into(),
                        sha256: String::new(),
                        filename: Some(name.into()),
                    },
                );
            } else if lower.contains("portable") && lower.ends_with(".exe") {
                platforms.insert(
                    "windows-x86_64-portable".into(),
                    UpdateAsset {
                        url: url.into(),
                        sha256: String::new(),
                        filename: Some(name.into()),
                    },
                );
            } else if lower.contains("arm64") && lower.ends_with(".dmg") {
                platforms.insert(
                    "macos-arm64".into(),
                    UpdateAsset {
                        url: url.into(),
                        sha256: String::new(),
                        filename: Some(name.into()),
                    },
                );
            } else if lower.contains("x64") && lower.ends_with(".dmg") {
                platforms.insert(
                    "macos-x64".into(),
                    UpdateAsset {
                        url: url.into(),
                        sha256: String::new(),
                        filename: Some(name.into()),
                    },
                );
            }
        }
    }

    Ok(UpdateManifest {
        version,
        min_required_version: None,
        force_update,
        pub_date,
        notes,
        platforms,
    })
}

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

async fn open_http_transport(
    url: &Url,
    proxy_port: Option<u16>,
    timeout_secs: u64,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let scheme = url.scheme();
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("URL missing host"))?
        .to_string();
    let port = url
        .port()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });

    let tcp = if let Some(p) = proxy_port {
        let mut s = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            TcpStream::connect(("127.0.0.1", p)),
        )
        .await
        .map_err(|_| anyhow::anyhow!("连接本地代理超时"))??;
        let _ = s.set_nodelay(true);
        let connect_req = format!(
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: CathaysiaLink-Updater/2.1\r\n\r\n"
        );
        s.write_all(connect_req.as_bytes()).await?;
        let mut hdr = Vec::with_capacity(512);
        let mut b = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(timeout_secs), async {
            while hdr.len() < 4096 {
                s.read_exact(&mut b).await?;
                hdr.push(b[0]);
                if hdr.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .map_err(|_| anyhow::anyhow!("代理 CONNECT 握手超时"))??;
        let line = String::from_utf8_lossy(&hdr);
        if !line.lines().next().unwrap_or("").contains(" 200") {
            anyhow::bail!("代理 CONNECT 失败: {}", line.lines().next().unwrap_or(""));
        }
        s
    } else {
        let s = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        .map_err(|_| anyhow::anyhow!("直连 {host}:{port} 超时"))??;
        let _ = s.set_nodelay(true);
        s
    };

    if scheme == "https" {
        let tls_cfg = build_client_tls_config_webpki(vec![b"http/1.1".to_vec()])?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(host.clone())
            .map_err(|e| anyhow::anyhow!("invalid SNI {host}: {e}"))?;
        let tls = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            connector.connect(sni, tcp),
        )
        .await
        .map_err(|_| anyhow::anyhow!("TLS 握手超时 ({host})"))??;
        Ok(Box::new(tls))
    } else {
        Ok(Box::new(tcp))
    }
}

struct ParsedHttpHead {
    status: u16,
    location: Option<String>,
    content_length: Option<u64>,
    chunked: bool,
}

async fn send_get_and_read_head(
    stream: &mut dyn AsyncReadWrite,
    url: &Url,
    timeout_secs: u64,
) -> anyhow::Result<(ParsedHttpHead, Vec<u8>)> {
    let host = url.host_str().unwrap_or("");
    let host_hdr = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let mut pq = url.path().to_string();
    if pq.is_empty() {
        pq.push('/');
    }
    if let Some(q) = url.query() {
        pq.push('?');
        pq.push_str(q);
    }
    let req = format!(
        "GET {pq} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: CathaysiaLink/2.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let head_end = tokio::time::timeout(Duration::from_secs(timeout_secs), async {
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                anyhow::bail!("unexpected EOF reading HTTP headers");
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = find_crlf_crlf(&raw) {
                return Ok::<usize, anyhow::Error>(pos);
            }
            if raw.len() > 32 * 1024 {
                anyhow::bail!("HTTP header too large");
            }
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("读取响应头超时"))??;

    let head_text = String::from_utf8_lossy(&raw[..head_end]);
    let leftover = raw[head_end + 4..].to_vec();
    let status = head_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let mut location = None;
    let mut content_length = None;
    let mut chunked = false;
    for line in head_text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl == "location" {
                location = Some(vt.to_string());
            } else if kl == "content-length" {
                content_length = vt.parse::<u64>().ok();
            } else if kl == "transfer-encoding" && vt.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    Ok((
        ParsedHttpHead {
            status,
            location,
            content_length,
            chunked,
        },
        leftover,
    ))
}

fn find_crlf_crlf(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn http_get_bytes(
    start_url: &str,
    proxy_port: Option<u16>,
    timeout_secs: u64,
) -> anyhow::Result<Vec<u8>> {
    let mut current = Url::parse(start_url)?;
    for _ in 0..8 {
        let mut stream = open_http_transport(&current, proxy_port, timeout_secs).await?;
        let (head, leftover) = send_get_and_read_head(&mut *stream, &current, timeout_secs).await?;
        if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = head.location {
                current = current.join(&loc)?;
                continue;
            }
        }
        if head.status != 200 {
            anyhow::bail!("HTTP {}", head.status);
        }
        let mut body = leftover;
        let mut buf = [0u8; 16 * 1024];
        tokio::time::timeout(Duration::from_secs(timeout_secs), async {
            loop {
                if let Some(cl) = head.content_length {
                    if body.len() as u64 >= cl {
                        break;
                    }
                }
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
                if body.len() > 2 * 1024 * 1024 {
                    anyhow::bail!("manifest response too large");
                }
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .map_err(|_| anyhow::anyhow!("读取清单内容超时"))??;

        if head.chunked {
            return Ok(decode_chunked_bytes(&body));
        }
        if let Some(cl) = head.content_length {
            body.truncate(cl as usize);
        }
        return Ok(body);
    }
    anyhow::bail!("too many redirects")
}

/// Stream-download an installer (following GitHub 302 redirects to CDN) while computing SHA-256 live.
async fn download_file_verified<F>(
    start_url: &str,
    dest_part: &Path,
    expected_sha256: &str,
    proxy_port: Option<u16>,
    mut on_progress: F,
) -> anyhow::Result<u64>
where
    F: FnMut(u64, u64),
{
    let mut current = Url::parse(start_url)?;
    for _ in 0..8 {
        let mut stream = open_http_transport(&current, proxy_port, 15).await?;
        let (head, leftover) = send_get_and_read_head(&mut *stream, &current, 15).await?;
        if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = head.location {
                current = current.join(&loc)?;
                continue;
            }
        }
        if head.status != 200 {
            anyhow::bail!("下载安装包返回 HTTP {}", head.status);
        }

        let total = head.content_length.unwrap_or(0);
        let mut file = tokio::fs::File::create(dest_part).await?;
        let mut hasher = Sha256::new();
        let mut written: u64 = 0;

        if !leftover.is_empty() {
            file.write_all(&leftover).await?;
            hasher.update(&leftover);
            written += leftover.len() as u64;
            on_progress(written, total);
        }

        let mut buf = vec![0u8; 64 * 1024];
        loop {
            if total > 0 && written >= total {
                break;
            }
            let n = tokio::time::timeout(Duration::from_secs(20), stream.read(&mut buf))
                .await
                .map_err(|_| anyhow::anyhow!("下载数据流超时"))??;
            if n == 0 {
                break;
            }
            file.write_all(&buf[..n]).await?;
            hasher.update(&buf[..n]);
            written += n as u64;
            on_progress(written, total);
        }
        file.flush().await?;
        file.sync_all().await?;

        if total > 0 && written < total {
            anyhow::bail!("安装包下载不完整 ({written}/{total} 字节)");
        }
        let exp = expected_sha256.trim().to_ascii_lowercase();
        if !exp.is_empty() {
            let actual = hex_lower(&hasher.finalize());
            if actual != exp {
                anyhow::bail!("安装包 SHA-256 校验失败 (预期 {exp}, 实际 {actual})");
            }
        }
        return Ok(written);
    }
    anyhow::bail!("下载重定向次数过多")
}

fn decode_chunked_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut idx = 0usize;
    while idx < raw.len() {
        let Some(rel) = raw[idx..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = String::from_utf8_lossy(&raw[idx..idx + rel]);
        let hex_only = len_str.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_only, 16) else {
            break;
        };
        idx += rel + 2;
        if chunk_len == 0 || idx + chunk_len > raw.len() {
            break;
        }
        out.extend_from_slice(&raw[idx..idx + chunk_len]);
        idx += chunk_len;
        if idx + 2 <= raw.len() && &raw[idx..idx + 2] == b"\r\n" {
            idx += 2;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_and_forced_update_logic_work() {
        assert_eq!(compare_semver("2.1.0", "2.0.4"), Ordering::Greater);
        assert_eq!(compare_semver("v2.10.0", "2.2.9"), Ordering::Greater);
        assert_eq!(compare_semver("2.1.0", "v2.1.0"), Ordering::Equal);
        assert_eq!(compare_semver("2.0.3", "2.1.0"), Ordering::Less);

        let manifest = UpdateManifest {
            version: "2.2.0".into(),
            min_required_version: Some("2.1.0".into()),
            force_update: false,
            pub_date: None,
            notes: "test".into(),
            platforms: HashMap::new(),
        };
        // Current 2.1.0 >= min 2.1.0 -> Optional update
        assert!(!should_force_update("2.1.0", &manifest, None));
        // Current 2.0.4 < min 2.1.0 -> Forced update
        assert!(should_force_update("2.0.4", &manifest, None));
        // Panel override min 2.2.0 -> Forced update even for 2.1.0
        assert!(should_force_update("2.1.0", &manifest, Some("2.2.0")));
        // Already on 2.2.0 -> Never forced
        assert!(!should_force_update("2.2.0", &manifest, Some("2.2.0")));
    }

    #[test]
    fn sha256_file_verification_works() {
        let p = std::env::temp_dir().join("cyl_updater_sha_test.bin");
        std::fs::write(&p, b"cathaysialink-v2.1.0").unwrap();
        let expected = hex_lower(&Sha256::digest(b"cathaysialink-v2.1.0"));
        assert!(verify_file_sha256(&p, &expected).unwrap());
        assert!(!verify_file_sha256(&p, "00000000").unwrap());
        let _ = std::fs::remove_file(&p);
    }
}
