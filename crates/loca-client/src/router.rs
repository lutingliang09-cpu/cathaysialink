use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use loca_proto::TargetAddr;

/// Authoritative China Mainland IPv4 CIDR table (7,456 ranges, compiled into binary;
/// merged & sorted into disjoint intervals for O(log N) ~30ns binary search with zero external files).
const CN_IPV4_CIDR_RAW: &str = include_str!("../data/cn_ipv4.cidr");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingPreset {
    /// V2rayN 「绕过大陆」: 局域网 + 私有 IP + 中国大陆完整 GeoIP/GeoSite 直连，海外及 TikTok 走代理（默认）
    BypassCn,
    /// V2rayN 「全局」: 除局域网私有 IP 与 VPS 节点 IP 外全部走代理
    Global,
    /// V2rayN 「黑名单/仅代理规则」: 仅 TikTok 及自定义代理规则走代理，其余默认直连
    TikTokOnly,
    /// V2rayN 「直连/绕过全部」: 全部流量直连，保留本地端口与监控不中断
    Direct,
}

impl Default for RoutingPreset {
    fn default() -> Self {
        Self::BypassCn
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteAction {
    Direct,
    Proxy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDecision {
    pub action: RouteAction,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteTestResult {
    pub input: String,
    pub action: RouteAction,
    pub reason: String,
    pub preset: RoutingPreset,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRules {
    pub preset: RoutingPreset,
    pub custom_direct_domains: Vec<String>,
    pub custom_proxy_domains: Vec<String>,
}

impl Default for RoutingRules {
    fn default() -> Self {
        Self {
            preset: RoutingPreset::BypassCn,
            custom_direct_domains: vec![],
            custom_proxy_domains: vec![
                "tiktok.com".into(),
                "tiktokv.com".into(),
                "tiktokcdn.com".into(),
                "byteoversea.com".into(),
            ],
        }
    }
}

/// TikTok & ByteDance overseas domains (always prioritized for Proxy in BypassCn & TikTokOnly modes).
const TIKTOK_SUFFIXES: &[&str] = &[
    "tiktok.com",
    "tiktokv.com",
    "tiktokv.us",
    "tiktokv.eu",
    "tiktokcdn.com",
    "tiktokcdn-us.com",
    "tiktokcdn-eu.com",
    "tiktokrow-cdn.com",
    "tiktok-row.net",
    "tiktokglobalshop.com",
    "tiktokw.us",
    "ttlivecdn.com",
    "ttwstatic.com",
    "byteoversea.com",
    "byteoversea.net",
    "byteintl.com",
    "byteintlapi.com",
    "byteintlstatic.com",
    "bytegecko.com",
    "bytegecko-i18n.com",
    "byteicdn.com",
    "bytescm.com",
    "byteeffecttos-g.com",
    "ibytedtos.com",
    "ibyteimg.com",
    "muscdn.com",
    "musical.ly",
    "sgsnssdk.com",
    "isnssdk.com",
    "sgpstatp.com",
    "ipstatp.com",
    "bytedapm.com",
    "capcut.com",
    "akamaized.net",
];

/// Common overseas / GFW-blocked domains guaranteed to route via Proxy under BypassCn.
const OVERSEAS_PROXY_SUFFIXES: &[&str] = &[
    "google.com",
    "googleapis.com",
    "googleusercontent.com",
    "googlevideo.com",
    "gstatic.com",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "ggpht.com",
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "anthropic.com",
    "claude.ai",
    "telegram.org",
    "t.me",
    "twitter.com",
    "x.com",
    "twimg.com",
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "cdninstagram.com",
    "whatsapp.com",
    "whatsapp.net",
    "discord.com",
    "discordapp.com",
    "reddit.com",
    "wikipedia.org",
    "netflix.com",
    "nflxvideo.net",
    "twitch.tv",
    "spotify.com",
    "amazonaws.com",
    "cloudflare.com",
    "vercel.com",
    "huggingface.co",
    "docker.io",
    "npmjs.org",
    "crates.io",
    "rust-lang.org",
    "ipify.org",
    "ipinfo.io",
    "scamalytics.com",
    "whoer.net",
    "browserleaks.com",
];

/// Comprehensive China Mainland `geosite:cn` domain suffixes (mirrors V2rayN `geosite:cn`).
const CN_DIRECT_SUFFIXES: &[&str] = &[
    "cn",
    "xn--fiqs8s", // .中国
    "xn--fiqz9s", // .中國
    // Tencent / WeChat / QQ
    "qq.com",
    "gtimg.com",
    "qpic.cn",
    "qlogo.cn",
    "weixin.qq.com",
    "wechat.com",
    "wegame.com",
    "myqcloud.com",
    "tencent.com",
    "tencent-cloud.net",
    "tencentcs.com",
    "cdn-go.cn",
    // Alibaba / Taobao / Alipay / Aliyun
    "taobao.com",
    "tmall.com",
    "alicdn.com",
    "alibaba.com",
    "aliyun.com",
    "aliyuncs.com",
    "alipay.com",
    "alipayobjects.com",
    "1688.com",
    "cainiao.com",
    "amap.com",
    "autonavi.com",
    "dingtalk.com",
    "youku.com",
    "ele.me",
    // Baidu
    "baidu.com",
    "bdstatic.com",
    "bdimg.com",
    "bcebos.com",
    "baidubce.com",
    // ByteDance Domestic (NOTE: overseas TikTok is checked BEFORE CN list!)
    "douyin.com",
    "douyinpic.com",
    "douyincdn.com",
    "douyinvod.com",
    "iesdouyin.com",
    "toutiao.com",
    "byteimg.com",
    "bytedance.com",
    "feishu.cn",
    "volces.com",
    "volcengine.com",
    "snssdk.com",
    // JD / PDD / Meituan / Xiaohongshu / Bilibili / Kuaishou
    "jd.com",
    "360buyimg.com",
    "360buy.com",
    "pinduoduo.com",
    "yangkeduo.com",
    "meituan.com",
    "meituan.net",
    "dianping.com",
    "xiaohongshu.com",
    "xhscdn.com",
    "bilibili.com",
    "bilivideo.com",
    "bilivideo.cn",
    "hdslb.com",
    "biliapi.net",
    "kuaishou.com",
    "kwimgs.com",
    "yximgs.com",
    // Media / News / Community / Dev CN
    "zhihu.com",
    "zhimg.com",
    "weibo.com",
    "weibocdn.com",
    "sina.com.cn",
    "sinaimg.cn",
    "163.com",
    "126.com",
    "126.net",
    "netease.com",
    "music.126.net",
    "iqiyi.com",
    "qiyipic.com",
    "mgtv.com",
    "sohu.com",
    "csdn.net",
    "gitee.com",
    "cnblogs.com",
    "juejin.cn",
    "oschina.net",
    "rsproxy.cn",
    "tuna.tsinghua.edu.cn",
    "ustc.edu.cn",
    // Hardware / Telecom / Banks / Travel / Office CN
    "mi.com",
    "xiaomi.com",
    "xiaomi.net",
    "miui.com",
    "huawei.com",
    "huaweicloud.com",
    "hicloud.com",
    "oppo.com",
    "vivo.com",
    "lenovo.com",
    "wps.cn",
    "wps.com",
    "kingsoft.com",
    "ctrip.com",
    "qunar.com",
    "12306.cn",
    "didi.com",
    "didiglobal.com",
    "icbc.com.cn",
    "ccb.com",
    "boc.cn",
    "abchina.com",
    "cmbchina.com",
    "bankcomm.com",
    "unionpay.com",
    "10086.cn",
    "189.cn",
    "10010.com",
    "360.cn",
    "360.com",
    "sogou.com",
    "iflytek.com",
    "deepseek.com",
    "moonshot.cn",
    "zhipuai.cn",
    "baichuan-ai.com",
    "doubao.com",
    "kimi.com",
    // Gaming / CN CDNs
    "mihoyo.com",
    "hoyoverse.com",
    "steamcontent.com",
    "steamserver.net",
    "baidupan.com",
    "quark.cn",
    "lanzoui.com",
    "qiniucdn.com",
    "upyun.com",
    "kunlunsl.com",
    "kunlunar.com",
    "cdngslb.com",
    "wsdvs.com",
    "wsglb0.com",
];

/// Merged, sorted disjoint `(start_u32, end_u32)` China Mainland IPv4 intervals.
static CN_IPV4_RANGES: OnceLock<Vec<(u32, u32)>> = OnceLock::new();

fn cn_ipv4_ranges() -> &'static [(u32, u32)] {
    CN_IPV4_RANGES.get_or_init(|| {
        let mut raw_ranges: Vec<(u32, u32)> = Vec::with_capacity(8000);
        for line in CN_IPV4_CIDR_RAW.lines() {
            if let Some(range) = parse_ipv4_cidr(line.trim()) {
                raw_ranges.push(range);
            }
        }
        raw_ranges.sort_unstable_by_key(|&(s, _)| s);
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(raw_ranges.len());
        for (s, e) in raw_ranges {
            if let Some(last) = merged.last_mut() {
                if s <= last.1.saturating_add(1) {
                    if e > last.1 {
                        last.1 = e;
                    }
                    continue;
                }
            }
            merged.push((s, e));
        }
        merged
    })
}

pub fn cn_cidr_range_count() -> usize {
    cn_ipv4_ranges().len()
}

pub fn parse_ipv4_cidr(s: &str) -> Option<(u32, u32)> {
    let (ip_str, prefix_str) = s.split_once('/')?;
    let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
    let prefix: u32 = prefix_str.trim().parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let ip_u32 = u32::from(ip);
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    let start = ip_u32 & mask;
    let end = start | !mask;
    Some((start, end))
}

/// Fast O(log N) binary search over 7,456 authoritative China Mainland IPv4 CIDR ranges.
pub fn is_cn_ipv4(ip: Ipv4Addr) -> bool {
    let val = u32::from(ip);
    let ranges = cn_ipv4_ranges();
    let idx = ranges.partition_point(|&(start, _)| start <= val);
    if idx == 0 {
        return false;
    }
    val <= ranges[idx - 1].1
}

/// Live hot-reloadable V2rayN-grade split router with atomic direct/proxy hit counters.
pub struct Router {
    rules: RwLock<RoutingRules>,
    vps_hosts: Vec<String>,
    direct_hits: AtomicU64,
    proxy_hits: AtomicU64,
}

fn normalize_bypass_host(raw: &str) -> Option<String> {
    let h = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() {
        return None;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        let canon = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            other => other,
        };
        return Some(canon.to_string());
    }
    Some(h)
}

impl Router {
    pub fn new(rules: RoutingRules, vps_host: String) -> Self {
        Self::new_with_vps_hosts(rules, vec![vps_host])
    }

    /// Create a router that bypasses multiple proxy infrastructure hosts (e.g., both the CN2 uplink
    /// relay host and the main downlink VPS host in Dual-VPS asymmetric split mode) to prevent loops.
    pub fn new_with_vps_hosts(rules: RoutingRules, vps_hosts: Vec<String>) -> Self {
        // Warm up static CN CIDR table on creation so first packet lookup takes ~30ns
        let _ = cn_ipv4_ranges();
        let mut normalized = Vec::new();
        for h in vps_hosts {
            if let Some(clean) = normalize_bypass_host(&h) {
                if !normalized.contains(&clean) {
                    normalized.push(clean);
                }
            }
        }
        Self {
            rules: RwLock::new(rules),
            vps_hosts: normalized,
            direct_hits: AtomicU64::new(0),
            proxy_hits: AtomicU64::new(0),
        }
    }

    fn is_vps_host(&self, host_lower: &str) -> bool {
        self.vps_hosts.iter().any(|h| h == host_lower)
    }

    /// Hot-reload routing rules & preset live without interrupting existing connections!
    pub fn update_rules(&self, new_rules: RoutingRules) {
        *self.rules.write() = new_rules;
    }

    pub fn update_preset(&self, preset: RoutingPreset) {
        self.rules.write().preset = preset;
    }

    pub fn current_preset(&self) -> RoutingPreset {
        self.rules.read().preset
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.direct_hits.load(Ordering::Relaxed),
            self.proxy_hits.load(Ordering::Relaxed),
        )
    }

    pub fn decide(&self, target: &TargetAddr) -> RouteAction {
        self.decide_detailed(target).action
    }

    pub fn decide_and_count(&self, target: &TargetAddr) -> RouteAction {
        self.decide_for_client(target, false)
    }

    /// Route a connection, respecting LAN devices' own client-side routing (e.g. iPhone Shadowrocket).
    /// When a LAN phone sends traffic through LocaProxy (e.g. Shadowrocket Global Proxy mode),
    /// only private LAN / VPS loopback targets stay Direct; all external traffic goes straight through
    /// the Country Line proxy unless the desktop is explicitly in `Direct` mode!
    pub fn decide_for_client(&self, target: &TargetAddr, is_lan_device: bool) -> RouteAction {
        let action = if is_lan_device {
            let preset = self.rules.read().preset;
            if preset == RoutingPreset::Direct {
                RouteAction::Direct
            } else if self.is_private_or_vps(target) {
                RouteAction::Direct
            } else {
                RouteAction::Proxy
            }
        } else {
            self.decide_detailed(target).action
        };
        match action {
            RouteAction::Direct => {
                self.direct_hits.fetch_add(1, Ordering::Relaxed);
            }
            RouteAction::Proxy => {
                self.proxy_hits.fetch_add(1, Ordering::Relaxed);
            }
        }
        action
    }

    fn is_private_or_vps(&self, target: &TargetAddr) -> bool {
        match target {
            TargetAddr::Ipv4(ip, _) => is_private_v4(*ip) || self.is_vps_host(&ip.to_string()),
            TargetAddr::Ipv6(ip, _) => {
                if let Some(v4) = ip.to_ipv4_mapped() {
                    return is_private_v4(v4) || self.is_vps_host(&v4.to_string());
                }
                ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_unique_local()
                    || self.is_vps_host(&ip.to_string())
            }
            TargetAddr::Domain(dom, _) => {
                let host = dom
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if host == "localhost"
                    || self.is_vps_host(&host)
                    || host.ends_with(".local")
                    || host.ends_with(".lan")
                    || host.ends_with(".internal")
                {
                    return true;
                }
                if let Ok(ip) = host.parse::<IpAddr>() {
                    return match ip {
                        IpAddr::V4(v4) => is_private_v4(v4) || self.is_vps_host(&v4.to_string()),
                        IpAddr::V6(v6) => {
                            self.is_private_or_vps(&TargetAddr::Ipv6(v6, target.port()))
                        }
                    };
                }
                false
            }
        }
    }

    /// Test an arbitrary domain or IPv4 string against current rules (powers UI Rule Tester).
    pub fn test_input(&self, input: &str) -> RouteTestResult {
        let cleaned = input
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .trim();
        let host_only = cleaned.split(':').next().unwrap_or(cleaned).trim();
        let target = if let Ok(v4) = host_only.parse::<Ipv4Addr>() {
            TargetAddr::Ipv4(v4, 443)
        } else if let Ok(v6) = host_only.parse::<std::net::Ipv6Addr>() {
            TargetAddr::Ipv6(v6, 443)
        } else {
            TargetAddr::Domain(host_only.to_string(), 443)
        };
        let decision = self.decide_detailed(&target);
        RouteTestResult {
            input: host_only.to_string(),
            action: decision.action,
            reason: decision.reason,
            preset: self.current_preset(),
        }
    }

    pub fn decide_detailed(&self, target: &TargetAddr) -> RouteDecision {
        let rules = self.rules.read();

        if rules.preset == RoutingPreset::Direct {
            return RouteDecision {
                action: RouteAction::Direct,
                reason: "当前为「全部直连」模式".into(),
            };
        }

        match target {
            TargetAddr::Ipv4(ip, _) => {
                if is_private_v4(*ip) {
                    return RouteDecision {
                        action: RouteAction::Direct,
                        reason: "局域网 / 私有地址直连 (geoip:private)".into(),
                    };
                }
                if self.is_vps_host(&ip.to_string()) {
                    return RouteDecision {
                        action: RouteAction::Direct,
                        reason: "VPS 服务器本身直连防回环".into(),
                    };
                }
                if let Some(rule) = match_custom_ip(*ip, &rules.custom_direct_domains) {
                    return RouteDecision {
                        action: RouteAction::Direct,
                        reason: format!("命中自定义直连规则 ({rule})"),
                    };
                }
                if let Some(rule) = match_custom_ip(*ip, &rules.custom_proxy_domains) {
                    return RouteDecision {
                        action: RouteAction::Proxy,
                        reason: format!("命中自定义代理规则 ({rule})"),
                    };
                }
                match rules.preset {
                    RoutingPreset::Global => RouteDecision {
                        action: RouteAction::Proxy,
                        reason: "全局代理模式".into(),
                    },
                    RoutingPreset::TikTokOnly => RouteDecision {
                        action: RouteAction::Direct,
                        reason: "规则代理模式：未命中代理规则，走直连".into(),
                    },
                    RoutingPreset::BypassCn => {
                        if is_cn_ipv4(*ip) {
                            RouteDecision {
                                action: RouteAction::Direct,
                                reason: "命中内置中国大陆 GeoIP (geoip:cn)".into(),
                            }
                        } else {
                            RouteDecision {
                                action: RouteAction::Proxy,
                                reason: "海外 IP 自动走代理".into(),
                            }
                        }
                    }
                    RoutingPreset::Direct => RouteDecision {
                        action: RouteAction::Direct,
                        reason: "全部直连模式".into(),
                    },
                }
            }
            TargetAddr::Ipv6(ip, _) => {
                if let Some(v4) = ip.to_ipv4_mapped() {
                    drop(rules);
                    return self.decide_detailed(&TargetAddr::Ipv4(v4, target.port()));
                }
                if ip.is_loopback() || ip.is_unspecified() || ip.is_unique_local() {
                    return RouteDecision {
                        action: RouteAction::Direct,
                        reason: "IPv6 私有/本地地址直连".into(),
                    };
                }
                if self.is_vps_host(&ip.to_string()) {
                    return RouteDecision {
                        action: RouteAction::Direct,
                        reason: "VPS 服务器本身直连防回环".into(),
                    };
                }
                match rules.preset {
                    RoutingPreset::TikTokOnly => RouteDecision {
                        action: RouteAction::Direct,
                        reason: "规则代理模式：默认直连".into(),
                    },
                    _ => RouteDecision {
                        action: RouteAction::Proxy,
                        reason: "海外 IPv6 走代理".into(),
                    },
                }
            }
            TargetAddr::Domain(dom, _) => {
                let host = dom
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if host == "localhost"
                    || self.is_vps_host(&host)
                    || host.ends_with(".local")
                    || host.ends_with(".lan")
                    || host.ends_with(".internal")
                {
                    return RouteDecision {
                        action: RouteAction::Direct,
                        reason: "本机 / 局域网 / VPS 域名直连".into(),
                    };
                }
                if let Ok(ip) = host.parse::<IpAddr>() {
                    drop(rules);
                    return match ip {
                        IpAddr::V4(v4) => self.decide_detailed(&TargetAddr::Ipv4(v4, target.port())),
                        IpAddr::V6(v6) => self.decide_detailed(&TargetAddr::Ipv6(v6, target.port())),
                    };
                }

                // 1. Custom Direct / Proxy rules always take highest precedence (supports domain:/full:/keyword:)
                if let Some(rule) = match_custom_domain(&host, &rules.custom_direct_domains) {
                    return RouteDecision {
                        action: RouteAction::Direct,
                        reason: format!("命中自定义直连规则 ({rule})"),
                    };
                }
                if let Some(rule) = match_custom_domain(&host, &rules.custom_proxy_domains) {
                    return RouteDecision {
                        action: RouteAction::Proxy,
                        reason: format!("命中自定义代理规则 ({rule})"),
                    };
                }

                match rules.preset {
                    RoutingPreset::Global => RouteDecision {
                        action: RouteAction::Proxy,
                        reason: "全局代理模式".into(),
                    },
                    RoutingPreset::TikTokOnly => {
                        if let Some(s) = match_static_suffix(&host, TIKTOK_SUFFIXES) {
                            RouteDecision {
                                action: RouteAction::Proxy,
                                reason: format!("命中内置代理域名规则 ({s})"),
                            }
                        } else {
                            RouteDecision {
                                action: RouteAction::Direct,
                                reason: "规则代理模式：其余域名走直连".into(),
                            }
                        }
                    }
                    RoutingPreset::BypassCn => {
                        if let Some(s) = match_static_suffix(&host, TIKTOK_SUFFIXES) {
                            return RouteDecision {
                                action: RouteAction::Proxy,
                                reason: format!("命中海外代理域名规则 ({s})"),
                            };
                        }
                        if let Some(s) = match_static_suffix(&host, OVERSEAS_PROXY_SUFFIXES) {
                            return RouteDecision {
                                action: RouteAction::Proxy,
                                reason: format!("命中海外常用代理域名 ({s})"),
                            };
                        }
                        if let Some(s) = match_static_suffix(&host, CN_DIRECT_SUFFIXES) {
                            RouteDecision {
                                action: RouteAction::Direct,
                                reason: format!("命中中国大陆直连域名 (geosite:cn · {s})"),
                            }
                        } else {
                            RouteDecision {
                                action: RouteAction::Proxy,
                                reason: "非大陆域名自动走代理（远程防污染 DNS）".into(),
                            }
                        }
                    }
                    RoutingPreset::Direct => RouteDecision {
                        action: RouteAction::Direct,
                        reason: "全部直连模式".into(),
                    },
                }
            }
        }
    }
}

/// Supports V2rayN rule prefixes: `full:`, `domain:`, `keyword:`, or bare domain suffix.
fn match_custom_domain<'a>(host: &str, list: &'a [String]) -> Option<&'a str> {
    for raw in list {
        let entry = raw.trim();
        if entry.is_empty() || entry.starts_with('#') || entry.starts_with("cidr:") {
            continue;
        }
        let lower = entry.to_ascii_lowercase();
        if let Some(exact) = lower.strip_prefix("full:") {
            if host == exact.trim() {
                return Some(entry);
            }
        } else if let Some(kw) = lower.strip_prefix("keyword:") {
            let k = kw.trim();
            if !k.is_empty() && host.contains(k) {
                return Some(entry);
            }
        } else {
            let pat = lower
                .strip_prefix("domain:")
                .unwrap_or(&lower)
                .trim()
                .trim_start_matches('.');
            if !pat.is_empty() && (host == pat || host.ends_with(&format!(".{pat}"))) {
                return Some(entry);
            }
        }
    }
    None
}

fn match_custom_ip<'a>(ip: Ipv4Addr, list: &'a [String]) -> Option<&'a str> {
    let v = u32::from(ip);
    for raw in list {
        let entry = raw.trim();
        let cidr_str = entry.strip_prefix("cidr:").unwrap_or(entry);
        if cidr_str.contains('/') {
            if let Some((s, e)) = parse_ipv4_cidr(cidr_str) {
                if v >= s && v <= e {
                    return Some(entry);
                }
            }
        } else if let Ok(exact_ip) = cidr_str.parse::<Ipv4Addr>() {
            if exact_ip == ip {
                return Some(entry);
            }
        }
    }
    None
}

fn match_static_suffix(host: &str, list: &[&'static str]) -> Option<&'static str> {
    list.iter()
        .copied()
        .find(|&pat| host == pat || host.ends_with(&format!(".{pat}")))
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xC0) == 64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_thousands_of_real_cn_ipv4_cidrs_and_matches_accurately() {
        assert!(cn_cidr_range_count() > 3000);
        // Real China Mainland IPs (Alibaba DNS, Tencent/Telecom/Baidu)
        assert!(is_cn_ipv4(Ipv4Addr::new(223, 5, 5, 5)));
        assert!(is_cn_ipv4(Ipv4Addr::new(114, 114, 114, 114)));
        assert!(is_cn_ipv4(Ipv4Addr::new(110, 242, 68, 66))); // Baidu
        assert!(is_cn_ipv4(Ipv4Addr::new(183, 2, 172, 185))); // China Telecom Guangdong
        // Overseas IPs (Cloudflare, Google, AWS US)
        assert!(!is_cn_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_cn_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_cn_ipv4(Ipv4Addr::new(104, 16, 132, 229)));
    }

    #[test]
    fn routes_tiktok_proxy_cn_direct_and_supports_v2rayn_rule_prefixes_and_hot_reload() {
        let mut rules = RoutingRules::default();
        rules.custom_direct_domains = vec![
            "keyword:mycorp-intranet".into(),
            "full:exact.direct.test".into(),
            "cidr:198.51.100.0/24".into(),
        ];
        let r = Router::new(rules, "203.0.113.10".into());

        assert_eq!(
            r.decide(&TargetAddr::Domain("webcast.tiktok.com".into(), 443)),
            RouteAction::Proxy
        );
        assert_eq!(
            r.decide(&TargetAddr::Domain("www.baidu.com".into(), 443)),
            RouteAction::Direct
        );
        assert_eq!(
            r.decide(&TargetAddr::Domain("api.mycorp-intranet.org".into(), 443)),
            RouteAction::Direct
        );
        assert_eq!(
            r.decide(&TargetAddr::Domain("exact.direct.test".into(), 443)),
            RouteAction::Direct
        );
        assert_eq!(
            r.decide(&TargetAddr::Ipv4(Ipv4Addr::new(198, 51, 100, 42), 443)),
            RouteAction::Direct
        );
        // Real China Telecom IP bypasses proxy
        assert_eq!(
            r.decide(&TargetAddr::Ipv4(Ipv4Addr::new(183, 2, 172, 185), 443)),
            RouteAction::Direct
        );
        // Overseas IP goes via proxy
        assert_eq!(
            r.decide(&TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443)),
            RouteAction::Proxy
        );

        // Live hot-reload to Global -> now Baidu goes Proxy without restart!
        r.update_preset(RoutingPreset::Global);
        assert_eq!(
            r.decide(&TargetAddr::Domain("www.baidu.com".into(), 443)),
            RouteAction::Proxy
        );

        // Live hot-reload to Direct -> now TikTok goes Direct without restart!
        r.update_preset(RoutingPreset::Direct);
        assert_eq!(
            r.decide(&TargetAddr::Domain("webcast.tiktok.com".into(), 443)),
            RouteAction::Direct
        );
    }

    #[test]
    fn tiktok_only_mode_bypasses_non_tiktok() {
        let mut rules = RoutingRules::default();
        rules.preset = RoutingPreset::TikTokOnly;
        rules.custom_proxy_domains.clear();
        let r = Router::new(rules, "1.2.3.4".into());
        assert_eq!(
            r.decide(&TargetAddr::Domain("pull-flv-f1.tiktokcdn.com".into(), 443)),
            RouteAction::Proxy
        );
        assert_eq!(
            r.decide(&TargetAddr::Domain("www.google.com".into(), 443)),
            RouteAction::Direct
        );
    }

    #[test]
    fn dual_vps_split_bypasses_both_uplink_and_downlink_hosts_in_global_mode() {
        let mut rules = RoutingRules::default();
        rules.preset = RoutingPreset::Global;
        let r = Router::new_with_vps_hosts(
            rules,
            vec![
                "cn2.example.com".into(),
                "45.90.99.38".into(),
                "2001:0db8::0001".into(),
            ],
        );
        assert_eq!(
            r.decide(&TargetAddr::Domain("cn2.example.com".into(), 8443)),
            RouteAction::Direct
        );
        assert_eq!(
            r.decide(&TargetAddr::Ipv4(Ipv4Addr::new(45, 90, 99, 38), 8443)),
            RouteAction::Direct
        );
        assert_eq!(
            r.decide(&TargetAddr::Ipv6("2001:db8::1".parse().unwrap(), 8443)),
            RouteAction::Direct
        );
        assert_eq!(
            r.decide(&TargetAddr::Domain("[2001:db8::1]".into(), 8443)),
            RouteAction::Direct
        );
        assert_eq!(
            r.decide(&TargetAddr::Ipv6("::ffff:45.90.99.38".parse().unwrap(), 8443)),
            RouteAction::Direct
        );
        assert_eq!(
            r.decide(&TargetAddr::Domain("www.youtube.com".into(), 443)),
            RouteAction::Proxy
        );
    }
}
