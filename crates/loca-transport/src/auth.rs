use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rand::RngCore;

use loca_proto::{ProtoError, Result};

/// Allowed clock skew / anti-replay window in seconds (±120s).
const MAX_SKEW_SECS: i64 = 120;
const REPLAY_CACHE_CAP: usize = 4096;

/// 32-byte authenticated, masked token embedded directly inside a standard TLS 1.3
/// `ClientHello.legacy_session_id` (RFC 8446 §4.1.2) or QUIC/OwnCert preface.
///
/// Wire layout (32 bytes, indistinguishable from uniform random bytes):
/// - bytes [0..20]: XOR-masked `(timestamp_secs: u64 | session_id: u64 | nonce: u32)`
/// - bytes [20..32]: 96-bit keyed BLAKE3 MAC over `(timestamp_secs || session_id || nonce)`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthToken {
    pub timestamp_secs: u64,
    pub session_id: u64,
    pub nonce: u32,
}

impl AuthToken {
    pub fn generate(session_id: u64) -> Self {
        let timestamp_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let nonce = rand::thread_rng().next_u32();
        Self {
            timestamp_secs,
            session_id,
            nonce,
        }
    }

    pub fn encode_masked(&self, master_key: &[u8; 32]) -> [u8; 32] {
        let mut plain = [0u8; 20];
        plain[0..8].copy_from_slice(&self.timestamp_secs.to_be_bytes());
        plain[8..16].copy_from_slice(&self.session_id.to_be_bytes());
        plain[16..20].copy_from_slice(&self.nonce.to_be_bytes());

        let mac_full = blake3::keyed_hash(master_key, &plain);
        let mac12 = &mac_full.as_bytes()[0..12];

        let mask = compute_mask(master_key, mac12);
        let mut out = [0u8; 32];
        for i in 0..20 {
            out[i] = plain[i] ^ mask[i];
        }
        out[20..32].copy_from_slice(mac12);
        out
    }

    pub fn decode_and_verify(
        raw: &[u8; 32],
        master_key: &[u8; 32],
        replay_guard: Option<&ReplayGuard>,
    ) -> Result<Self> {
        let mac12 = &raw[20..32];
        let mask = compute_mask(master_key, mac12);
        let mut plain = [0u8; 20];
        for i in 0..20 {
            plain[i] = raw[i] ^ mask[i];
        }

        let expected = blake3::keyed_hash(master_key, &plain);
        // Constant-time comparison of 12-byte MAC
        let mut diff = 0u8;
        for i in 0..12 {
            diff |= mac12[i] ^ expected.as_bytes()[i];
        }
        if diff != 0 {
            return Err(ProtoError::AuthFailed("mac mismatch".into()));
        }

        let timestamp_secs = u64::from_be_bytes(plain[0..8].try_into().unwrap());
        let session_id = u64::from_be_bytes(plain[8..16].try_into().unwrap());
        let nonce = u32::from_be_bytes(plain[16..20].try_into().unwrap());

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if (now - timestamp_secs as i64).abs() > MAX_SKEW_SECS {
            return Err(ProtoError::AuthFailed("timestamp outside anti-replay window".into()));
        }

        if let Some(guard) = replay_guard {
            if !guard.check_and_insert(*raw) {
                return Err(ProtoError::AuthFailed("replayed token detected".into()));
            }
        }

        Ok(Self {
            timestamp_secs,
            session_id,
            nonce,
        })
    }

    /// Derive distinct directional AEAD ChaCha20-Poly1305 keys for this carrier connection.
    pub fn derive_aead_keys(&self, master_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let mut material = [0u8; 52];
        material[0..32].copy_from_slice(master_key);
        material[32..40].copy_from_slice(&self.timestamp_secs.to_be_bytes());
        material[40..48].copy_from_slice(&self.session_id.to_be_bytes());
        material[48..52].copy_from_slice(&self.nonce.to_be_bytes());

        let c2s = blake3::derive_key("locaproto-v1-aead-c2s", &material);
        let s2c = blake3::derive_key("locaproto-v1-aead-s2c", &material);
        (c2s, s2c)
    }
}

fn compute_mask(master_key: &[u8; 32], mac12: &[u8]) -> [u8; 20] {
    let mut input = [0u8; 44];
    input[0..32].copy_from_slice(master_key);
    input[32..44].copy_from_slice(mac12);
    let h = blake3::derive_key("locaproto-v1-session-id-mask", &input);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[0..20]);
    out
}

/// Bounded anti-replay cache preventing active probers from replaying captured ClientHello tokens.
pub struct ReplayGuard {
    seen: Mutex<VecDeque<[u8; 32]>>,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(VecDeque::with_capacity(REPLAY_CACHE_CAP)),
        }
    }

    pub fn check_and_insert(&self, token: [u8; 32]) -> bool {
        let mut g = self.seen.lock();
        if g.iter().any(|x| x == &token) {
            return false;
        }
        if g.len() >= REPLAY_CACHE_CAP {
            g.pop_front();
        }
        g.push_back(token);
        true
    }
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

/// Multi-tenant line status evaluated during handshake verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TenantStatus {
    Active = 1,
    Expired = 2,
    QuotaExceeded = 3,
    Disabled = 4,
    DeviceLimitExceeded = 5,
}

impl TenantStatus {
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Active),
            2 => Some(Self::Expired),
            3 => Some(Self::QuotaExceeded),
            4 => Some(Self::Disabled),
            5 => Some(Self::DeviceLimitExceeded),
            _ => None,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expired => "线路已到期，请联系管理员续费",
            Self::QuotaExceeded => "线路流量已耗尽，请联系管理员扩容",
            Self::Disabled => "线路已被管理员停用",
            Self::DeviceLimitExceeded => "同时在线设备数已达上限，请断开其他设备或联系管理员扩容",
        }
    }
}

/// One tenant / country line key entry checked during single-port multi-tenant authentication.
#[derive(Debug, Clone)]
pub struct TenantKey {
    pub line_id: String,
    pub master_key: [u8; 32],
    pub status: TenantStatus,
}

/// Outcome of verifying a 32-byte wire AuthToken against all active Country Lines.
#[derive(Debug, Clone)]
pub struct VerifiedTenant {
    pub line_id: String,
    pub master_key: [u8; 32],
    pub status: TenantStatus,
    pub token: AuthToken,
}

/// Verify a 32-byte masked AuthToken against a slice of Country Line keys in constant time per key.
/// No cleartext `line_id` ever appears on the wire (100% indistinguishable from random TLS 1.3 bytes!).
pub fn verify_multi_tenant(
    raw: &[u8; 32],
    tenants: &[TenantKey],
    replay_guard: Option<&ReplayGuard>,
) -> Option<VerifiedTenant> {
    for t in tenants {
        if let Ok(token) = AuthToken::decode_and_verify(raw, &t.master_key, replay_guard) {
            return Some(VerifiedTenant {
                line_id: t.line_id.clone(),
                master_key: t.master_key,
                status: t.status,
                token,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_token_verify_and_block_replay() {
        let key = blake3::derive_key("test", b"my-psk");
        let tok = AuthToken::generate(0xABCDEF01);
        let masked = tok.encode_masked(&key);
        let guard = ReplayGuard::new();

        let verified = AuthToken::decode_and_verify(&masked, &key, Some(&guard)).unwrap();
        assert_eq!(verified, tok);

        // Replay must be rejected
        assert!(AuthToken::decode_and_verify(&masked, &key, Some(&guard)).is_err());

        // Wrong key must be rejected
        let wrong_key = blake3::derive_key("test", b"wrong");
        assert!(AuthToken::decode_and_verify(&masked, &wrong_key, None).is_err());
    }

    #[test]
    fn multi_tenant_verifies_distinct_country_lines_and_reports_expired() {
        let sa_key = blake3::derive_key("locaproto-v1-master-key", b"saudi-secret");
        let ae_key = blake3::derive_key("locaproto-v1-master-key", b"dubai-secret");
        let tenants = vec![
            TenantKey {
                line_id: "sa_01".into(),
                master_key: sa_key,
                status: TenantStatus::Expired,
            },
            TenantKey {
                line_id: "ae_01".into(),
                master_key: ae_key,
                status: TenantStatus::Active,
            },
        ];

        let guard = ReplayGuard::new();
        let ae_tok = AuthToken::generate(0x2222).encode_masked(&ae_key);
        let res_ae = verify_multi_tenant(&ae_tok, &tenants, Some(&guard)).unwrap();
        assert_eq!(res_ae.line_id, "ae_01");
        assert_eq!(res_ae.status, TenantStatus::Active);

        let sa_tok = AuthToken::generate(0x1111).encode_masked(&sa_key);
        let res_sa = verify_multi_tenant(&sa_tok, &tenants, Some(&guard)).unwrap();
        assert_eq!(res_sa.line_id, "sa_01");
        assert_eq!(res_sa.status, TenantStatus::Expired);
    }
}
