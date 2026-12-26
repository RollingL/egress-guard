//! 泄露测试：检查域名解析（DNS）和 WebRTC 会不会绕过白名单出口、暴露真实 IP。
//!
//! - DNS（[`dns`]）：解析几个随机子域名，由 addr.tools 的 dnscheck 服务（开源，可自建）的权威服务器
//!   通过 WebSocket 实时告诉我们是哪些递归解析器来查询的，再与出口白名单、可信解析器对比。
//! - WebRTC（[`webrtc`]）：像浏览器收集 ICE 候选地址那样，列出本机各网卡的地址（host 候选），
//!   并从默认路由和每个网卡分别向 STUN 服务器发送绑定请求（srflx 候选），看 UDP 从哪个公网 IP 出去。
//!
//! 用户点「开始测试」、运行 `egress-guard leak-test` 时测试；界面打开了自动测试时也在后台定时测（见 gui/auto.rs，默认关闭）。

pub mod dns;
pub mod ifaces;
pub mod stun;
pub mod webrtc;

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::config::{format_net, normalize, parse_net};

/// 可信 DNS 解析器：单个 IP、网段，或者整个自治系统（如 Cloudflare 的 `AS13335`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trusted {
    Net(IpNet),
    Asn(u32),
}

impl Trusted {
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("as")) {
            return match s[2..].parse::<u32>() {
                Ok(n) => Ok(Trusted::Asn(n)),
                Err(_) => bail!("无法解析为 IP、CIDR 或自治系统号（如 AS13335）: {s:?}"),
            };
        }
        match parse_net(s) {
            Ok(net) => Ok(Trusted::Net(net)),
            Err(_) => bail!("无法解析为 IP、CIDR 或自治系统号（如 AS13335）: {s:?}"),
        }
    }

    fn matches(&self, ip: IpAddr, asn: Option<u32>) -> bool {
        match self {
            Trusted::Net(net) => net.contains(&normalize(ip)),
            Trusted::Asn(a) => asn == Some(*a),
        }
    }
}

impl fmt::Display for Trusted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Trusted::Net(n) => f.write_str(&format_net(n)),
            Trusted::Asn(a) => write!(f, "AS{a}"),
        }
    }
}

/// DNS 测试服务的域名是否合法（只允许字母、数字、连字符组成的多级域名）。
pub fn valid_zone(zone: &str) -> bool {
    zone.len() <= 200
        && zone.contains('.')
        && zone.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// 单个结果的判定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// 在出口 IP 白名单内。
    Whitelisted,
    /// 在可信 DNS 解析器列表内。
    Trusted,
    /// 与当前出口 IP 属于同一个自治系统（运营商 / VPN 服务商），且当前出口在白名单内。
    SameNetwork,
    /// 局域网地址（只在本地网络可见）。
    Local,
    /// 网卡上的公网地址：网页获得摄像头/麦克风权限时可以读到。
    Exposed,
    /// 不在白名单、不可信、与出口不同网络的递归解析器。权威服务器看到的是解析器而不是本机，
    /// 它本身不证明泄露（VPN 也可能使用公共解析器），只说明「不认识它」。
    Unknown,
    /// 客户端网段（ECS）比白名单条目宽、只有一部分重叠：不能确定查询来自白名单出口。
    Inconclusive,
    /// 直接观察到白名单以外的地址（STUN 映射地址、ECS 客户端网段）：泄露。
    Leak,
    /// STUN 无响应（这条路发不出去，也就不会泄露）。
    NoResponse,
}

impl Verdict {
    pub fn is_leak(self) -> bool {
        self == Verdict::Leak
    }

    pub fn ok(self) -> bool {
        matches!(self, Verdict::Whitelisted | Verdict::Trusted | Verdict::SameNetwork)
    }

    /// 界面上的简短说明。
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Whitelisted => "白名单内",
            Verdict::Trusted => "可信",
            Verdict::SameNetwork => "与出口同网络",
            Verdict::Local => "局域网",
            Verdict::Exposed => "公网地址",
            Verdict::Unknown => "未知解析器",
            Verdict::Inconclusive => "证据不足",
            Verdict::Leak => "泄露",
            Verdict::NoResponse => "无响应",
        }
    }
}

/// 测试结论的级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// 未发现泄露。
    Ok,
    /// 证据不足，无法下结论（没有观察到解析器、没有可用的 STUN 服务器、ECS 与白名单只部分重叠）。
    Inconclusive,
    /// 没有直接泄露，但有需要留意的地方（未知解析器、网卡上的公网地址）。
    Warn,
    /// 发现泄露。
    Leak,
}

/// DNS 测试的一句话结论。级别只按直接证据定：
///
/// - 泄露：解析器转发的客户端网段（ECS）与白名单完全不重叠，这是直接观察到的白名单以外的地址；
/// - 需要留意：有未知的递归解析器。权威服务器看到的是解析器不是本机，它只说明「不认识它」
///   （可能是本地网络的解析器绕过了出口，也可能是 VPN 合法使用的公共解析器）；
/// - 证据不足：没有观察到任何解析器，或者 ECS 网段与白名单只部分重叠；
/// - 未发现泄露：其余情况。同一自治系统推断、部分检测源失败写在说明里。
pub fn dns_summary(r: &dns::DnsReport) -> (Level, String) {
    let unknown = r.resolvers.iter().filter(|x| x.verdict == Verdict::Unknown).count();
    let same_net = r.resolvers.iter().filter(|x| x.verdict == Verdict::SameNetwork).count();
    let ecs_leak = r.client_subnets.iter().filter(|x| x.verdict.is_leak()).count();
    let ecs_partial = r.client_subnets.iter().filter(|x| x.verdict == Verdict::Inconclusive).count();
    let failed = r.sources.iter().filter(|x| !x.ok).count();
    let mut notes = Vec::new();
    if failed > 0 && failed == r.sources.len() {
        notes.push("所有检测源都失败".to_owned());
    } else if failed > 0 {
        notes.push(format!("{failed} 个检测源失败"));
    }
    if same_net > 0 {
        notes.push(format!("{same_net} 个按自治系统判为与出口同网络"));
    }
    // 没查到 AS 号时，按 AS 号的可信条目和同网络判断都不生效，「未知」可能只是因为这个
    if unknown > 0 && !r.lookup.ok {
        notes.push("部分 AS 号未查到，按 AS 号信任的解析器可能显示为未知".to_owned());
    }
    if ecs_partial > 0 && (ecs_leak > 0 || unknown > 0) {
        notes.push(format!("另有 {ecs_partial} 个客户端网段与白名单只部分重叠"));
    }
    let coverage = if notes.is_empty() { String::new() } else { format!("（{}）", notes.join("；")) };
    if ecs_leak > 0 {
        (Level::Leak, format!("{ecs_leak} 个客户端网段（ECS）与白名单完全不重叠：域名查询经白名单以外的网络发出{coverage}"))
    } else if unknown > 0 {
        (
            Level::Warn,
            format!("{unknown} 个未知的递归解析器：不在白名单、不可信、与出口不同网络{coverage}"),
        )
    } else if ecs_partial > 0 {
        (
            Level::Inconclusive,
            format!("证据不足：{ecs_partial} 个客户端网段（ECS）比白名单条目宽，只部分重叠{coverage}"),
        )
    } else if r.resolvers.is_empty() {
        (Level::Inconclusive, format!("证据不足：没有观察到解析器{coverage}"))
    } else {
        (Level::Ok, format!("未发现泄露：{} 个解析器都经白名单出口或可信{coverage}", r.resolvers.len()))
    }
}

/// WebRTC 测试的一句话结论。
///
/// 问过的 STUN 服务器都没有响应时算「未发现泄露」：网页从它们那里得不到公网 IP。代理不转发 UDP、
/// 防泄露锁拦住了 UDP 时一直是这样，不是测试出了问题（0.9.23 及以前算「证据不足」）。
/// 一个都没问到（域名都解析不了）等于没有测，仍然是证据不足。STUN 服务器在局域网或 VPN 里面时只看到内网地址，
/// 说明不了公网上的服务器会看到哪个 IP，也是证据不足。超出上限没有测试的网卡地址写进覆盖说明。
pub fn webrtc_summary(r: &webrtc::WebRtcReport) -> (Level, String) {
    let leaked = r.leaked_ips();
    let exposed = r.exposed_hosts();
    let silent = r.paths.iter().filter(|p| p.mapped.is_none()).count();
    let local = r.paths.iter().filter(|p| p.mapped.is_some() && p.verdict == Verdict::Local).count();
    let mut gaps = Vec::new();
    if silent > 0 {
        gaps.push(format!("{silent} 条路径没有响应"));
    }
    if local > 0 {
        gaps.push(format!("{local} 条路径只看到局域网地址"));
    }
    let skipped = (!r.skipped.is_empty()).then(|| format!("{} 个网卡地址超出上限没有测试", r.skipped.len()));
    gaps.extend(skipped.clone());
    if !leaked.is_empty() {
        let ips = leaked.iter().map(|i| i.to_string()).collect::<Vec<_>>().join("、");
        (Level::Leak, format!("WebRTC 会暴露白名单以外的公网 IP：{ips}"))
    } else if exposed > 0 {
        (Level::Warn, format!("网卡上有 {exposed} 个白名单以外的公网地址（网页获得摄像头 / 麦克风权限后可读到）"))
    } else if r.paths.is_empty() {
        (Level::Inconclusive, "证据不足：没有可测试的路径".into())
    } else if !r.any_tried() {
        (Level::Inconclusive, "证据不足：没有可用的 STUN 服务器".into())
    } else if !r.any_response() {
        let note = skipped.map(|s| format!("（{s}）")).unwrap_or_default();
        (Level::Ok, format!("未发现泄露：STUN 服务器都没有响应{note}"))
    } else if silent + local == r.paths.len() {
        (
            Level::Inconclusive,
            "证据不足：STUN 服务器只看到局域网地址（服务器在本地网络或 VPN 内）".into(),
        )
    } else if !gaps.is_empty() {
        (Level::Ok, format!("未发现泄露：有响应的路径看到的公网 IP 都在白名单内（{}）", gaps.join("、")))
    } else {
        (Level::Ok, "未发现泄露：WebRTC 能看到的公网 IP 都在白名单内".into())
    }
}

/// 判定依据：出口 IP 白名单与可信解析器。
#[derive(Debug, Clone, Default)]
pub struct Judge {
    pub whitelist: Vec<IpNet>,
    pub trusted: Vec<Trusted>,
}

impl Judge {
    /// 从（可能正在编辑、尚未校验的）配置文字构造；无法解析的条目忽略。
    pub fn from_strings<'a>(
        whitelist: impl IntoIterator<Item = &'a String>,
        trusted: impl IntoIterator<Item = &'a String>,
    ) -> Self {
        Self {
            whitelist: whitelist.into_iter().filter_map(|s| parse_net(s).ok()).collect(),
            trusted: trusted.into_iter().filter_map(|s| Trusted::parse(s).ok()).collect(),
        }
    }

    pub fn whitelisted(&self, ip: IpAddr) -> bool {
        let ip = normalize(ip);
        self.whitelist.iter().any(|n| n.contains(&ip))
    }

    /// 递归解析器（权威服务器看到的查询来源）。
    ///
    /// `egress` 是测试时的出口 IP 及其自治系统号：解析器与出口同属一个自治系统、而出口又在白名单内，
    /// 说明查询和其他流量走的是同一家（多半是 VPN 服务商自己的解析器）。
    pub fn resolver(&self, ip: IpAddr, asn: Option<u32>, egress: Option<(IpAddr, Option<u32>)>) -> Verdict {
        if self.whitelisted(ip) {
            Verdict::Whitelisted
        } else if self.trusted.iter().any(|t| t.matches(ip, asn)) {
            Verdict::Trusted
        } else if let (Some(a), Some((eip, Some(ea)))) = (asn, egress) {
            if a == ea && self.whitelisted(eip) {
                Verdict::SameNetwork
            } else {
                Verdict::Unknown
            }
        } else if !is_public(ip) {
            Verdict::Local
        } else {
            Verdict::Unknown
        }
    }

    /// 解析器转发给权威服务器的客户端网段（EDNS Client Subnet）。
    /// 这是解析器看到的「你」的网段。先按它与同一地址族白名单的关系分级：
    /// - 整个网段都在白名单内：查询来自白名单出口；
    /// - 与白名单完全不相交：解析器披露了白名单以外的网段，算泄露。测试时的出口（基线）恰好在这个网段里
    ///   也不能消除这个证据（那只说明基线本身就在白名单以外）；
    /// - 部分重叠（例如白名单是 /32、网段是 /24）：测试时的出口在网段里且在白名单内时算来自白名单出口，
    ///   否则证据不足。
    pub fn client_subnet(&self, subnet: IpNet, egress: Option<IpAddr>) -> Verdict {
        let subnet = subnet.trunc();
        let v6 = matches!(subnet, IpNet::V6(_));
        let family: Vec<&IpNet> = self.whitelist.iter().filter(|n| matches!(n, IpNet::V6(_)) == v6).collect();
        if family.iter().any(|n| n.contains(&subnet)) {
            return Verdict::Whitelisted;
        }
        let overlaps = family.iter().any(|n| subnet.contains(&n.network()) || n.contains(&subnet.network()));
        if !overlaps {
            return Verdict::Leak;
        }
        match egress.map(normalize) {
            Some(e) if subnet.contains(&e) && self.whitelisted(e) => Verdict::Whitelisted,
            _ => Verdict::Inconclusive,
        }
    }

    /// STUN 返回的映射地址（WebRTC srflx 候选）。不是公网地址时（STUN 服务器在局域网或 VPN 里面，
    /// 中间没有 NAT）对方看到的只是内网地址，不是暴露了公网 IP。
    pub fn mapped(&self, ip: IpAddr) -> Verdict {
        if self.whitelisted(ip) {
            Verdict::Whitelisted
        } else if !is_public(ip) {
            Verdict::Local
        } else {
            Verdict::Leak
        }
    }

    /// 网卡上的地址（WebRTC host 候选）。
    pub fn host(&self, ip: IpAddr) -> Verdict {
        if !is_public(ip) {
            Verdict::Local
        } else if self.whitelisted(ip) {
            Verdict::Whitelisted
        } else {
            Verdict::Exposed
        }
    }
}

/// 是否为公网地址（不是私有、回环、链路本地、运营商级 NAT、组播等特殊地址）。
pub fn is_public(ip: IpAddr) -> bool {
    match normalize(ip) {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 198 && (o[1] & 0xFE) == 18)
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            // 全球单播 2000::/3
            (s[0] & 0xE000) == 0x2000
        }
    }
}

/// 随机数（不需要密码学强度：只用来生成测试 ID 和 STUN 事务 ID）。
pub fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    h.write_u128(now.as_nanos());
    h.write_u32(std::process::id());
    h.finish()
}

/// 用系统解析器解析 `host`，最多等 `wait`，期间发现取消就不再等。
///
/// getaddrinfo 没有超时，也不能中途取消：系统的解析器出问题时，一次解析就可能卡上十几秒到几十秒，
/// 一个一个解析要等这些超时加起来。这里放在单独的线程里，等不到就不再等（那个线程自己结束，结果丢弃）。
fn resolve_host(
    host: &str,
    port: u16,
    wait: Duration,
    cancel: &(dyn Fn() -> bool + Sync),
) -> Result<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;
    // 解析也会发出 DNS 查询：取消后不再解析
    if cancel() {
        bail!("测试已取消");
    }
    let name = host.to_owned();
    let found = wait_for(wait, cancel, move || (name.as_str(), port).to_socket_addrs().map(|a| a.collect::<Vec<_>>()));
    let addrs = match found {
        Some(r) => r.with_context(|| format!("无法解析 {host}"))?,
        None if cancel() => bail!("测试已取消"),
        None => bail!("解析 {host} 超过 {} 秒没有结果", wait.as_secs()),
    };
    if addrs.is_empty() {
        bail!("无法解析 {host}");
    }
    Ok(addrs)
}

/// 在单独的线程里运行 `f`（没有超时、不能中途取消的系统调用），最多等 `wait`，期间发现取消就不再等。
/// 等到了返回结果，否则返回 None：那个线程自己结束，结果丢弃。
fn wait_for<T: Send + 'static>(
    wait: Duration,
    cancel: &(dyn Fn() -> bool + Sync),
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    use std::sync::mpsc::RecvTimeoutError;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    let deadline = Instant::now() + wait;
    loop {
        // 分段等待，及时发现取消
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left.min(Duration::from_millis(100))) {
            Ok(v) => return Some(v),
            Err(RecvTimeoutError::Timeout) if Instant::now() < deadline && !cancel() => {}
            Err(_) => return None,
        }
    }
}

/// 把地址按地址族交替排列（RFC 8305 第 4 节）：第一个仍是系统首选的，接着是另一个地址族的第一个，依此类推；
/// 同一地址族内保持原来的顺序。
fn interleave(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let Some(first) = addrs.first() else { return Vec::new() };
    let (same, other): (Vec<SocketAddr>, Vec<SocketAddr>) = addrs.iter().partition(|a| a.is_ipv4() == first.is_ipv4());
    let (mut same, mut other) = (same.into_iter(), other.into_iter());
    let mut out = Vec::with_capacity(addrs.len());
    while out.len() < addrs.len() {
        out.extend(same.next());
        out.extend(other.next());
    }
    out
}

/// 泄露测试辅助请求的连接顺序：先 IPv4，再与 IPv6 交替（见 [`Ipv4First`]）。
fn ipv4_first(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v = addrs.to_vec();
    // 稳定排序：各地址族内部保持系统给的顺序
    v.sort_by_key(SocketAddr::is_ipv6);
    interleave(&v)
}

/// 解析出的地址先 IPv4、再与 IPv6 交替排列（见 [`ipv4_first`]）的解析器。
///
/// ureq 按顺序一个一个地连，把连接的时间按几何级数分给各个地址（第一个占一半以上，只有两个地址时占三分之二），
/// 没有 Happy Eyeballs。IPv6 被悄悄丢弃时（VPN 防 IPv6 泄露常这样做），排在前面的 IPv6 地址就把时间用光了：
/// 例如 api.ip.sb 有 3 个 IPv6、3 个 IPv4 地址，6 秒里 IPv6 用掉 5.3 秒，IPv4 只剩 0.4 秒。泄露测试的这些辅助请求
/// 走哪个地址族都一样，所以先试 IPv4：几乎没有 IPv4 被悄悄丢弃、IPv6 却能用的网络；只有 IPv6 的网络里
/// IPv4 地址立即报「网络不可达」，马上轮到 IPv6。
#[derive(Debug, Default)]
struct Ipv4First(ureq::unversioned::resolver::DefaultResolver);

impl ureq::unversioned::resolver::Resolver for Ipv4First {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let mut addrs = self.0.resolve(uri, config, timeout)?;
        let order = ipv4_first(&addrs);
        addrs.copy_from_slice(&order);
        Ok(addrs)
    }
}

/// 泄露测试的 HTTP 请求（归属查询、「一次 HTTP 请求」式的 DNS 检测源）用的客户端：直连，
/// 不用环境变量里的代理（ureq 默认会读）；`timeout` 是每个请求的总时间。连接顺序见 [`Ipv4First`]。
fn direct_agent(timeout: Duration) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .tls_config(crate::egress::tls_config())
        .timeout_global(Some(timeout))
        .proxy(None)
        .user_agent(concat!("egress-guard/", env!("CARGO_PKG_VERSION")))
        .build();
    ureq::Agent::with_parts(config, ureq::unversioned::transport::DefaultConnector::new(), Ipv4First::default())
}

/// IP 的归属信息（见 [`lookup_info`]）。
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
pub struct IpInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
}

impl IpInfo {
    /// 「Google LLC · AS15169 · US」这样的一行说明。
    pub fn describe(&self) -> String {
        let place = [&self.city, &self.region, &self.country]
            .iter()
            .filter_map(|x| x.as_deref())
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        [self.org.clone(), self.asn.map(|a| format!("AS{a}")), (!place.is_empty()).then_some(place)]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ")
    }
}

/// 同时进行的归属查询数上限（解析器可能有几十个，不要一下子开几十个连接）。
const LOOKUP_PARALLEL: usize = 8;

/// 归属查询的主用服务：一次拿到 AS 号、运营商和地区。
/// （以前用的 ip.addr.tools 已经被作者撤掉：2026-12-02 查过，这个域名已经没有地址。）
const PRIMARY: &str = "ip.sb";

/// 向主用服务发请求的节奏。
#[derive(Debug, Clone, Copy)]
struct Pace {
    /// 相邻两个请求至少隔多久。
    gap: Duration,
    /// 主用服务回答「太频繁」（HTTP 429）以后，等多久再试一次。
    retry_after: Duration,
}

/// ip.sb 的免费接口每个 IP 每秒最多 5 次、每分钟 100 次（<https://ip.sb/api/>，2026-12-19 查）。
/// 以前同时发 8 个：一次测试里新出现的解析器超过 5 个时，多出来的收到 429，这一轮剩下的全部改问备用服务
/// （没有地区，偶尔还超时，解析器就成了「未知」）。现在每秒最多发 4 个，留一点余量；仍然被拒时等一会儿再试一次。
const PRIMARY_PACE: Pace = Pace { gap: Duration::from_millis(250), retry_after: Duration::from_millis(1500) };
/// 备用服务：RIPE NCC 的公开数据接口，按全球 BGP 路由表给出宣告这个地址的自治系统（只有 AS 号和名称）。
const FALLBACK: &str = "RIPEstat";

fn primary_url(ip: IpAddr) -> String {
    format!("https://api.ip.sb/geoip/{ip}")
}

fn fallback_url(ip: IpAddr) -> String {
    format!("https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}&sourceapp=egress-guard")
}

/// 一批归属查询的结果。
#[derive(Debug, Clone, Default)]
pub struct Lookup {
    /// 与输入一一对应；没查到、不是公网地址、或者测试取消时为 None。
    /// AS 号没查到、而主用服务给出了运营商和地区时只有这些。
    pub infos: Vec<Option<IpInfo>>,
    /// 查询的公网 IP 数（去重后）。
    pub total: usize,
    /// 其中主用服务没给出 AS 号、由备用服务补上的数目。
    pub fallback: usize,
    /// 没查到 AS 号（不知道有没有）的数目：两个服务都失败，或者主用服务没给出、备用服务失败。
    pub failed: usize,
    /// 没查到的原因（只记第一个）。
    pub error: Option<String>,
    /// 主用服务第一次失败的原因（之后的 IP 直接问备用服务）。
    pub primary_error: Option<String>,
}

impl Lookup {
    /// 显示在「检测源」一行里的状态。查询失败以前不会显示，AS 号就悄悄没了，所以单独列出来。
    pub fn status(&self) -> dns::SourceStatus {
        let detail = if self.failed > 0 {
            format!(
                "{} 个 IP 中有 {} 个没查到 AS 号，按 AS 号信任和同网络判断对它们不生效。{}",
                self.total,
                self.failed,
                self.error.as_deref().unwrap_or_default()
            )
        } else if self.total == 0 {
            "没有需要查询的公网地址".to_owned()
        } else if self.fallback > 0 {
            let why = self.primary_error.as_deref().map(|e| format!("（{PRIMARY}：{e}）")).unwrap_or_default();
            format!("查到 {} 个 IP，其中 {} 个来自备用服务 {FALLBACK}{why}", self.total, self.fallback)
        } else {
            format!("{PRIMARY} 查到 {} 个 IP", self.total)
        };
        dns::SourceStatus { name: "归属查询".into(), ok: self.failed == 0, detail }
    }
}

/// 查询多个 IP 的归属（运营商、AS 号、地区）。并行查询，不是公网地址的不查。
///
/// 先问 [`PRIMARY`]；它失败或者没给出 AS 号时问 [`FALLBACK`]。两家都用 HTTPS、支持 IPv4 和 IPv6、不需要注册。
/// `cancel` 为真时不再发出新的查询（已经发出的照常收尾）。
pub fn lookup_info(ips: &[IpAddr], cancel: &(dyn Fn() -> bool + Sync)) -> Lookup {
    // 与其他测试请求一样直连：归属查询看的是本机直连能到的服务
    let agent = direct_agent(Duration::from_secs(6));
    let fetch = |url: &str| -> Result<String> {
        Ok(agent
            .get(url)
            .header("Accept", "application/json")
            .call()?
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_to_string()?)
    };
    lookup_with(ips, cancel, &fetch, PRIMARY_PACE)
}

/// 主用服务是不是在说「请求太频繁」。
fn is_rate_limited(e: &anyhow::Error) -> bool {
    matches!(e.downcast_ref::<ureq::Error>(), Some(ureq::Error::StatusCode(429)))
}

/// 分段睡到指定时刻，及时发现取消。取消时返回 false。
fn sleep_until(at: Instant, cancel: &(dyn Fn() -> bool + Sync)) -> bool {
    loop {
        if cancel() {
            return false;
        }
        let now = Instant::now();
        if now >= at {
            return true;
        }
        std::thread::sleep((at - now).min(Duration::from_millis(50)));
    }
}

/// 把并行发出的请求排开：每个请求领一个时刻，到点再发，相邻两个时刻至少隔 `gap`。
struct Pacer {
    gap: Duration,
    next: std::sync::Mutex<Instant>,
}

impl Pacer {
    fn new(gap: Duration) -> Self {
        Self { gap, next: std::sync::Mutex::new(Instant::now()) }
    }

    /// 领一个时刻并等到那时。取消时返回 false。
    fn wait(&self, cancel: &(dyn Fn() -> bool + Sync)) -> bool {
        let at = {
            let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
            let at = (*next).max(Instant::now());
            *next = at + self.gap;
            at
        };
        sleep_until(at, cancel)
    }
}

/// [`lookup_info`] 的查询流程；`fetch` 取回一个网址的响应正文（测试里换成假的）。
fn lookup_with(
    ips: &[IpAddr],
    cancel: &(dyn Fn() -> bool + Sync),
    fetch: &(dyn Fn(&str) -> Result<String> + Sync),
    pace: Pace,
) -> Lookup {
    // 同一个 IP 只查一次（例如 ECS 网段与出口相同时）
    let mut uniq: Vec<IpAddr> = ips.iter().copied().filter(|ip| is_public(*ip)).collect();
    uniq.sort();
    uniq.dedup();
    // 主用服务失败一次（多半是整个服务连不上，或者等过一次以后仍然限流）以后，剩下的 IP 直接问备用服务，
    // 不再每个都等超时。记下第一次失败的原因，跳过的 IP 也报这个原因
    let primary_down: std::sync::Mutex<Option<String>> = Default::default();
    let is_down = || primary_down.lock().unwrap_or_else(|e| e.into_inner()).clone();
    // 发往主用服务的请求按它的限速排开（备用服务不受影响，照常并行）
    let pacer = Pacer::new(pace.gap);
    // 问一次主用服务：排到了再发；已经知道它不行（排队之前或者排队期间）就不发，直接报那个原因。取消时为 None
    let ask_primary = |ip: IpAddr| -> Option<Result<IpInfo>> {
        if let Some(why) = is_down() {
            return Some(Err(anyhow!("{why}")));
        }
        if !pacer.wait(cancel) {
            return None;
        }
        Some(match is_down() {
            Some(why) => Err(anyhow!("{why}")),
            None => fetch(&primary_url(ip)).and_then(|b| parse_ipsb(&b)),
        })
    };
    // 每个 IP 的结果：查到的信息（AS 号没查到时可能只有主用服务给的运营商、地区），
    // 以及 AS 号是否由备用服务补上，或者为什么没查到（不知道有没有）。取消时为 None
    let found = parallel_map(&uniq, LOOKUP_PARALLEL, |&ip| -> Option<(Option<IpInfo>, Result<bool>)> {
        if cancel() {
            return None;
        }
        let mut primary = ask_primary(ip)?;
        // 被限速：等一会儿再试一次
        if primary.as_ref().is_err_and(is_rate_limited) {
            if !sleep_until(Instant::now() + pace.retry_after, cancel) {
                return None;
            }
            primary = ask_primary(ip)?;
        }
        if let Err(e) = &primary {
            primary_down.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(|| format!("{e:#}"));
        }
        if let Ok(info) = &primary {
            if info.asn.is_some() {
                return Some((Some(info.clone()), Ok(false)));
            }
        }
        Some(match (primary, fetch(&fallback_url(ip)).and_then(|b| parse_ripestat(&b))) {
            (p, Ok(Some((asn, holder)))) => {
                let mut info = p.unwrap_or_default();
                info.asn = Some(asn);
                if info.org.is_none() {
                    info.org = holder;
                }
                (Some(info), Ok(true))
            }
            // 主用服务查到了、只是没有 AS 号，备用服务也说没有：就是没有（例如没有对外宣告的地址）
            (Ok(info), Ok(None)) => (Some(info), Ok(false)),
            // 主用服务没给 AS 号，备用服务又失败了（超时、限速）：不知道有没有，算没查到，保留主用服务给的运营商、地区
            (Ok(info), Err(e2)) => (Some(info), Err(anyhow!("{PRIMARY}：没有给出 AS 号；{FALLBACK}：{e2:#}"))),
            (Err(e1), Ok(None)) => (None, Err(anyhow!("{PRIMARY}：{e1:#}；{FALLBACK}：这个地址没有自治系统宣告"))),
            (Err(e1), Err(e2)) => (None, Err(anyhow!("{PRIMARY}：{e1:#}；{FALLBACK}：{e2:#}"))),
        })
    });
    let primary_error = primary_down.into_inner().unwrap_or_else(|e| e.into_inner());
    if let Some(e) = &primary_error {
        log::info!("归属查询：{PRIMARY} 失败，改用 {FALLBACK}：{e}");
    }
    let mut out = Lookup { total: uniq.len(), primary_error, ..Default::default() };
    let mut infos: Vec<Option<IpInfo>> = Vec::with_capacity(uniq.len());
    for r in found.into_iter().map(Option::flatten) {
        let Some((info, asn)) = r else {
            infos.push(None);
            continue;
        };
        match asn {
            Ok(fallback) => out.fallback += usize::from(fallback),
            Err(e) => {
                out.failed += 1;
                out.error.get_or_insert_with(|| format!("{e:#}"));
            }
        }
        infos.push(info);
    }
    out.infos = ips.iter().map(|ip| uniq.binary_search(ip).ok().and_then(|i| infos[i].clone())).collect();
    out
}

/// 去掉首尾空白，空字符串当作没有。
fn text_field(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned)
}

/// AS 号：数字，或者「AS15169」这样的文字。0 不是有效的 AS 号。
fn asn_field(v: &serde_json::Value) -> Option<u32> {
    let n = match v {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => {
            let s = s.trim();
            let s = s.get(..2).filter(|p| p.eq_ignore_ascii_case("as")).map_or(s, |_| &s[2..]);
            s.parse().ok()
        }
        _ => None,
    };
    n.and_then(|n| u32::try_from(n).ok()).filter(|&n| n != 0)
}

/// 解析 ip.sb 的 `/geoip/<IP>` 响应。
fn parse_ipsb(body: &str) -> Result<IpInfo> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|_| anyhow!("返回的不是 JSON"))?;
    if let Some(e) = text_field(&v, "error") {
        bail!("{}", text_field(&v, "message").unwrap_or(e));
    }
    Ok(IpInfo {
        asn: v.get("asn").and_then(asn_field),
        // isp 通常比 asn_organization 好读（如「China Telecom Heilongjiang」与「asn for Heilongjiang Provincial Net of CT」）
        org: text_field(&v, "isp").or_else(|| text_field(&v, "asn_organization")).or_else(|| text_field(&v, "organization")),
        country: text_field(&v, "country_code").or_else(|| text_field(&v, "country")),
        region: text_field(&v, "region"),
        city: text_field(&v, "city"),
    })
}

/// 解析 RIPEstat 的 prefix-overview 响应：宣告这个地址的自治系统（可能不止一个，取第一个）及其名称。
/// 地址没有被宣告时为 None。
fn parse_ripestat(body: &str) -> Result<Option<(u32, Option<String>)>> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|_| anyhow!("返回的不是 JSON"))?;
    if v.get("status").and_then(|s| s.as_str()) != Some("ok") {
        let why = v.pointer("/messages/0/1").and_then(|m| m.as_str()).unwrap_or("返回的状态不是 ok");
        bail!("{why}");
    }
    Ok(v.pointer("/data/asns/0").and_then(|a| Some((asn_field(a.get("asn")?)?, text_field(a, "holder")))))
}

/// 用最多 `workers` 个线程对每一项执行 `f`，结果按原顺序返回（线程异常退出时对应项为 None）。
fn parallel_map<T: Sync, R: Send>(items: &[T], workers: usize, f: impl Fn(&T) -> R + Sync) -> Vec<Option<R>> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let done: Vec<(usize, R)> = std::thread::scope(|s| {
        let jobs: Vec<_> = (0..workers.min(items.len()))
            .map(|_| {
                s.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(i) else { break };
                        done.push((i, f(item)));
                    }
                    done
                })
            })
            .collect();
        jobs.into_iter().flat_map(|j| j.join().unwrap_or_default()).collect()
    });
    let mut out: Vec<Option<R>> = items.iter().map(|_| None).collect();
    for (i, r) in done {
        out[i] = Some(r);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn trusted_entries() {
        assert_eq!(Trusted::parse("AS13335").unwrap(), Trusted::Asn(13335));
        assert_eq!(Trusted::parse(" as15169 ").unwrap().to_string(), "AS15169");
        assert_eq!(Trusted::parse("aS64500").unwrap(), Trusted::Asn(64500));
        assert_eq!(Trusted::parse("1.1.1.1").unwrap().to_string(), "1.1.1.1");
        assert_eq!(Trusted::parse("172.70.9.9/16").unwrap().to_string(), "172.70.0.0/16");
        assert!(Trusted::parse("AS").is_err());
        assert!(Trusted::parse("ASdf").is_err());
        assert!(Trusted::parse("cloudflare").is_err());
    }

    #[test]
    fn zones() {
        assert!(valid_zone("dnscheck.tools"));
        assert!(valid_zone("dns-check.example.org"));
        assert!(!valid_zone("tools"));
        assert!(!valid_zone("a..b"));
        assert!(!valid_zone("-a.b"));
        assert!(!valid_zone("a b.c"));
        assert!(!valid_zone("a/b.c"));
    }

    #[test]
    fn public_addresses() {
        assert!(is_public(ip("8.8.8.8")));
        assert!(is_public(ip("203.0.113.5")));
        assert!(!is_public(ip("192.168.1.5")));
        assert!(!is_public(ip("10.8.0.2")));
        assert!(!is_public(ip("100.64.1.1")));
        assert!(!is_public(ip("169.254.3.3")));
        assert!(!is_public(ip("127.0.0.1")));
        assert!(is_public(ip("2001:db8::1")));
        assert!(!is_public(ip("fe80::1")));
        assert!(!is_public(ip("fd00::1")));
        assert!(!is_public(ip("::1")));
        assert!(is_public(ip("::ffff:8.8.4.4")));
    }

    #[test]
    fn judging() {
        let wl = vec!["203.0.113.0/24".to_owned(), "2001:db8:1::/48".to_owned()];
        let tr = vec!["AS13335".to_owned(), "9.9.9.9".to_owned(), "bad".to_owned()];
        let j = Judge::from_strings(&wl, &tr);
        assert_eq!(j.trusted.len(), 2);
        let egress = Some((ip("203.0.113.7"), Some(64500)));
        assert_eq!(j.resolver(ip("203.0.113.53"), None, egress), Verdict::Whitelisted);
        assert_eq!(j.resolver(ip("172.70.1.1"), Some(13335), egress), Verdict::Trusted);
        assert_eq!(j.resolver(ip("9.9.9.9"), None, None), Verdict::Trusted);
        assert_eq!(j.resolver(ip("198.51.100.53"), Some(64500), egress), Verdict::SameNetwork);
        // 出口本身不在白名单：同网络不算数
        assert_eq!(j.resolver(ip("198.51.100.53"), Some(64500), Some((ip("192.0.2.1"), Some(64500)))), Verdict::Unknown);
        assert_eq!(j.resolver(ip("198.51.100.53"), Some(64501), egress), Verdict::Unknown);
        assert_eq!(j.resolver(ip("198.51.100.53"), None, None), Verdict::Unknown);
        assert!(!Verdict::Unknown.is_leak(), "解析器本身不证明泄露");

        let net = |s: &str| s.parse::<IpNet>().unwrap();
        assert_eq!(j.client_subnet(net("203.0.113.0/24"), None), Verdict::Whitelisted);
        assert_eq!(j.client_subnet(net("203.0.113.128/25"), None), Verdict::Whitelisted);
        // 网段比白名单宽：只部分重叠，证据不足
        assert_eq!(j.client_subnet(net("203.0.0.0/16"), None), Verdict::Inconclusive);
        // 部分重叠、包含测试时的白名单出口：来自白名单出口
        assert_eq!(j.client_subnet(net("203.0.0.0/16"), Some(ip("203.0.113.7"))), Verdict::Whitelisted);
        // 完全不相交：即使测试时的出口（基线）就在这个网段里也是泄露
        assert_eq!(j.client_subnet(net("198.51.100.0/24"), Some(ip("198.51.100.9"))), Verdict::Leak);
        assert_eq!(j.client_subnet(net("198.51.100.0/24"), Some(ip("203.0.113.7"))), Verdict::Leak);
        assert_eq!(j.client_subnet(net("198.51.100.0/24"), None), Verdict::Leak);
        // IPv6 网段只和 IPv6 白名单比较
        assert_eq!(j.client_subnet(net("2001:db8:1::/48"), None), Verdict::Whitelisted);
        assert_eq!(j.client_subnet(net("2001:db8::/32"), None), Verdict::Inconclusive);
        assert_eq!(j.client_subnet(net("2001:db8::/32"), Some(ip("2001:db8:1::5"))), Verdict::Whitelisted);
        assert_eq!(j.client_subnet(net("2001:db9::/48"), Some(ip("2001:db9::5"))), Verdict::Leak);
        // 白名单是 /32、ECS 是包含它的 /24
        let j32 = Judge::from_strings(&["192.0.2.10".to_owned()], &[]);
        assert_eq!(j32.client_subnet(net("192.0.2.0/24"), Some(ip("198.51.100.1"))), Verdict::Inconclusive);
        assert_eq!(j32.client_subnet(net("192.0.2.0/24"), Some(ip("192.0.2.10"))), Verdict::Whitelisted);
        assert_eq!(j32.client_subnet(net("192.0.3.0/24"), None), Verdict::Leak);

        assert_eq!(j.mapped(ip("203.0.113.7")), Verdict::Whitelisted);
        assert_eq!(j.mapped(ip("2001:db8:1::5")), Verdict::Whitelisted);
        assert_eq!(j.mapped(ip("2001:db8:2::5")), Verdict::Leak);
        // STUN 服务器在局域网 / VPN 里面（中间没有 NAT）：看到的是内网地址，不是暴露了公网 IP
        assert_eq!(j.mapped(ip("192.168.1.5")), Verdict::Local);
        assert_eq!(j.mapped(ip("100.64.3.4")), Verdict::Local);
        assert_eq!(j.mapped(ip("fd00::5")), Verdict::Local);
        assert_eq!(j.host(ip("192.168.1.5")), Verdict::Local);
        assert_eq!(j.host(ip("2001:db8:1::5")), Verdict::Whitelisted);
        assert_eq!(j.host(ip("2001:db8:2::5")), Verdict::Exposed);
    }

    /// 复审报告的离线样例：白名单 203.0.113.7/32、基线 198.51.100.9、ECS 198.51.100.0/24、解析器可信。
    /// 网段与白名单完全不相交，结论是泄露（--fail-on-leak 据此返回 2）。
    #[test]
    fn disjoint_ecs_is_leak_even_with_trusted_resolver_and_baseline() {
        use super::dns::{ClientSubnet, DnsReport, Resolver, SourceStatus};
        let j = Judge::from_strings(&["203.0.113.7/32".to_owned()], &["192.0.2.53".to_owned()]);
        let mut r = DnsReport {
            resolvers: vec![Resolver {
                ip: ip("192.0.2.53"),
                queries: 3,
                sources: vec![],
                protos: vec![],
                info: None,
                verdict: Verdict::Unknown,
            }],
            client_subnets: vec![ClientSubnet { subnet: "198.51.100.0/24".parse().unwrap(), info: None, verdict: Verdict::Unknown }],
            egress: Some(ip("198.51.100.9")),
            egress_info: None,
            queries: 3,
            sources: vec![SourceStatus { name: "dnscheck".into(), ok: true, detail: String::new() }],
            lookup: SourceStatus { name: "归属查询".into(), ok: true, detail: String::new() },
        };
        r = r.judged(&j);
        assert_eq!(r.resolvers[0].verdict, Verdict::Trusted);
        assert_eq!(r.client_subnets[0].verdict, Verdict::Leak);
        let (level, text) = dns_summary(&r);
        assert_eq!(level, Level::Leak, "{text}");
        assert!(text.contains("1 个"), "{text}");
        // 只有未知解析器：维持「需要留意」
        r.client_subnets.clear();
        r.resolvers[0].ip = ip("192.0.2.99");
        r = r.judged(&j);
        assert_eq!(dns_summary(&r).0, Level::Warn);
        // 没有基线：照样按网段关系判定
        r.egress = None;
        r.client_subnets.push(ClientSubnet { subnet: "198.51.100.0/24".parse().unwrap(), info: None, verdict: Verdict::Unknown });
        assert_eq!(dns_summary(&r.judged(&j)).0, Level::Leak);
    }

    #[test]
    fn summaries() {
        use super::webrtc::{HostAddr, StunPath, WebRtcReport};
        let mut r = WebRtcReport { paths: vec![], hosts: vec![], egress: None, unresolved: vec![], skipped: vec![] };
        assert_eq!(webrtc_summary(&r).0, Level::Inconclusive, "没有路径时不能下结论");
        let silent = |local: &str| StunPath {
            iface: None,
            local: ip(local),
            mapped: None,
            server: None,
            tried: 4,
            error: Some("超时".into()),
            verdict: Verdict::NoResponse,
        };
        // 问过的服务器都没有响应：正常状态
        r.paths = vec![silent("0.0.0.0"), silent("::")];
        assert_eq!(webrtc_summary(&r), (Level::Ok, "未发现泄露：STUN 服务器都没有响应".into()));
        // IPv6 没有可用的服务器，IPv4 问过：一样
        r.paths[1].tried = 0;
        assert_eq!(webrtc_summary(&r).0, Level::Ok);
        // 超出上限没测的网卡地址写进说明
        r.skipped = vec!["USB 172.20.10.2".into()];
        assert_eq!(webrtc_summary(&r).1, "未发现泄露：STUN 服务器都没有响应（1 个网卡地址超出上限没有测试）");
        r.skipped.clear();
        // 一个服务器都没问到（域名都解析不了）：没有测，不能说未发现泄露
        r.paths[0].tried = 0;
        assert_eq!(webrtc_summary(&r), (Level::Inconclusive, "证据不足：没有可用的 STUN 服务器".into()));
        // 网卡上有白名单以外的公网地址：STUN 没有响应也要提醒
        r.paths[0].tried = 4;
        r.hosts.push(HostAddr { iface: "en0".into(), ip: ip("2001:db8::9"), verdict: Verdict::Exposed });
        assert_eq!(webrtc_summary(&r).0, Level::Warn);
        r.hosts.clear();
        // 只有 IPv4 回包：IPv4 在白名单，IPv6 未覆盖
        r.paths[0].mapped = Some("203.0.113.7:4000".parse().unwrap());
        r.paths[0].verdict = Verdict::Whitelisted;
        let (l, t) = webrtc_summary(&r);
        assert_eq!(l, Level::Ok);
        assert!(t.contains("1 条路径没有响应"), "{t}");
        // 超出上限没测的网卡地址写进覆盖说明
        r.paths[1] = r.paths[0].clone();
        r.skipped = vec!["USB 172.20.10.2".into()];
        let (l, t) = webrtc_summary(&r);
        assert_eq!(l, Level::Ok);
        assert!(t.contains("1 个网卡地址超出上限没有测试") && !t.contains("没有响应"), "{t}");
        r.skipped.clear();
        assert_eq!(webrtc_summary(&r).1, "未发现泄露：WebRTC 能看到的公网 IP 都在白名单内");
        // STUN 服务器在局域网里，只看到内网地址：不是泄露，也说明不了公网上看到什么
        let j = Judge::from_strings(&["203.0.113.0/24".to_owned()], &[]);
        r.paths[1].mapped = Some("192.168.1.5:4000".parse().unwrap());
        r.paths[1].verdict = j.mapped(ip("192.168.1.5"));
        let (l, t) = webrtc_summary(&r);
        assert_eq!(l, Level::Ok);
        assert!(t.contains("1 条路径只看到局域网地址") && !t.contains("192.168"), "{t}");
        r.paths.remove(0);
        let (l, t) = webrtc_summary(&r);
        assert_eq!(l, Level::Inconclusive);
        assert!(t.contains("局域网地址"), "{t}");
        r.paths.clear();
        r.hosts.push(HostAddr { iface: "en0".into(), ip: ip("2001:db8::9"), verdict: Verdict::Exposed });
        assert_eq!(webrtc_summary(&r).0, Level::Warn);
        r.paths.push(StunPath {
            iface: None,
            local: ip("0.0.0.0"),
            mapped: Some("198.51.100.9:4000".parse().unwrap()),
            server: None,
            tried: 1,
            error: None,
            verdict: Verdict::Leak,
        });
        let (l, t) = webrtc_summary(&r);
        assert_eq!(l, Level::Leak);
        assert!(t.contains("198.51.100.9"), "{t}");
    }

    #[test]
    fn dns_summaries() {
        use super::dns::{ClientSubnet, DnsReport, Resolver, SourceStatus};
        let resolver = |a: &str, v: Verdict| Resolver {
            ip: ip(a),
            queries: 1,
            sources: vec!["dnscheck".into()],
            protos: vec![],
            info: None,
            verdict: v,
        };
        let mut r = DnsReport {
            resolvers: vec![resolver("203.0.113.53", Verdict::Whitelisted)],
            client_subnets: vec![],
            egress: Some(ip("203.0.113.7")),
            egress_info: None,
            queries: 1,
            sources: vec![SourceStatus { name: "dnscheck".into(), ok: true, detail: String::new() }],
            lookup: SourceStatus { name: "归属查询".into(), ok: true, detail: String::new() },
        };
        assert_eq!(dns_summary(&r).0, Level::Ok);
        // VPN 合法使用公共 DNS（不在白名单、没有加入可信列表、不同网络）：需要留意，不算泄露
        r.resolvers.push(resolver("8.8.8.8", Verdict::Unknown));
        let (l, t) = dns_summary(&r);
        assert_eq!(l, Level::Warn);
        assert!(t.contains("未知的递归解析器"), "{t}");
        // 解析器透露了白名单以外的客户端网段：直接观察到，算泄露
        r.client_subnets.push(ClientSubnet { subnet: "198.51.100.0/24".parse().unwrap(), info: None, verdict: Verdict::Leak });
        assert_eq!(dns_summary(&r).0, Level::Leak);
        // ECS 只与白名单部分重叠：证据不足，不算泄露也不算安全
        r.resolvers.truncate(1);
        r.client_subnets[0].verdict = Verdict::Inconclusive;
        let (l, t) = dns_summary(&r);
        assert_eq!(l, Level::Inconclusive);
        assert!(t.contains("部分重叠"), "{t}");
        // 同一自治系统、部分检测源失败：写进覆盖说明
        r.client_subnets.clear();
        r.resolvers.push(resolver("198.51.100.53", Verdict::SameNetwork));
        r.sources.push(SourceStatus { name: "http".into(), ok: false, detail: "超时".into() });
        let (l, t) = dns_summary(&r);
        assert_eq!(l, Level::Ok);
        assert!(t.contains("自治系统") && t.contains("1 个检测源失败"), "{t}");
        // 什么也没观察到
        r.resolvers.clear();
        r.sources[0].ok = false;
        let (l, t) = dns_summary(&r);
        assert_eq!(l, Level::Inconclusive);
        assert!(t.contains("所有检测源都失败"), "{t}");
    }

    #[test]
    fn parallel_map_keeps_order() {
        let items: Vec<u32> = (0..37).collect();
        let out = parallel_map(&items, 8, |x| x * 2);
        assert_eq!(out, items.iter().map(|x| Some(x * 2)).collect::<Vec<_>>());
        assert!(parallel_map(&Vec::<u32>::new(), 8, |x| *x).is_empty());
    }

    #[test]
    fn info_line() {
        let i = IpInfo { asn: Some(15169), org: Some("Google LLC".into()), country: Some("US".into()), ..Default::default() };
        assert_eq!(i.describe(), "Google LLC · AS15169 · US");
        assert_eq!(IpInfo::default().describe(), "");
    }

    /// ip.sb 的真实响应（2026-12-02 取的样本）。
    const IPSB_GOOGLE: &str = r#"{"region":"California","organization":"Google","isp":"Google","city":"Mountain View","asn_organization":"Google LLC","asn":15169,"latitude":37.751,"ip":"8.8.8.8","continent_code":"NA","offset":-21600,"country":"United States","timezone":"America\/Chicago","country_code":"US","longitude":-97.822}"#;
    const IPSB_V6: &str = r#"{"organization":"Google","isp":"Google","asn_organization":"Google LLC","asn":15169,"latitude":37.751,"ip":"2001:4860:4860::8888","continent_code":"NA","offset":-21600,"country":"United States","timezone":"America\/Chicago","country_code":"US","longitude":-97.822}"#;
    const IPSB_LIMIT: &str = r#"{"error":"rate_limit_exceeded","message":"Too many requests. Please reduce your request frequency and try again later."}"#;
    /// RIPEstat prefix-overview 的真实响应（节选）。
    const RIPE_GOOGLE: &str = r#"{"messages":[["warning","Given resource is not announced but result has been aligned to first-level less-specific (8.8.8.0/24)."]],"status":"ok","status_code":200,"data":{"is_less_specific":true,"announced":true,"asns":[{"asn":15169,"holder":"GOOGLE - Google LLC"}],"resource":"8.8.8.0/24","type":"prefix"}}"#;
    const RIPE_NONE: &str = r#"{"messages":[],"status":"ok","status_code":200,"data":{"announced":false,"asns":[],"resource":"198.51.100.9"}}"#;
    const RIPE_ERR: &str = r#"{"messages":[["error","Rate limit exceeded"]],"status":"error","status_code":429,"data":{}}"#;

    #[test]
    fn parse_services() {
        let i = parse_ipsb(IPSB_GOOGLE).unwrap();
        assert_eq!(i.describe(), "Google · AS15169 · Mountain View, California, US");
        let i = parse_ipsb(IPSB_V6).unwrap();
        assert_eq!((i.asn, i.region, i.city), (Some(15169), None, None));
        assert!(parse_ipsb(IPSB_LIMIT).unwrap_err().to_string().contains("Too many requests"));
        assert!(parse_ipsb("<!DOCTYPE html>").is_err());
        // AS 号写成文字、为 0、为空
        assert_eq!(parse_ipsb(r#"{"asn":"AS13335","isp":" "}"#).unwrap(), IpInfo { asn: Some(13335), ..Default::default() });
        assert_eq!(parse_ipsb(r#"{"asn":0,"asn_organization":"X"}"#).unwrap().asn, None);
        assert_eq!(parse_ipsb(r#"{"ip":"1.2.3.4"}"#).unwrap(), IpInfo::default());

        assert_eq!(parse_ripestat(RIPE_GOOGLE).unwrap(), Some((15169, Some("GOOGLE - Google LLC".into()))));
        assert_eq!(parse_ripestat(RIPE_NONE).unwrap(), None);
        assert!(parse_ripestat(RIPE_ERR).unwrap_err().to_string().contains("Rate limit"));
        assert!(parse_ripestat("").is_err());
    }

    /// 测试里不等：请求之间不留间隔，被限速后立即重试。
    const NO_WAIT: Pace = Pace { gap: Duration::ZERO, retry_after: Duration::ZERO };

    /// 假的网络：按网址返回固定内容，记录请求过的网址。
    struct FakeNet {
        pages: Vec<(String, Result<&'static str, &'static str>)>,
        asked: std::sync::Mutex<Vec<String>>,
    }

    impl FakeNet {
        fn new(pages: &[(String, Result<&'static str, &'static str>)]) -> Self {
            Self { pages: pages.to_vec(), asked: Default::default() }
        }
        fn fetch(&self, url: &str) -> Result<String> {
            self.asked.lock().unwrap().push(url.to_owned());
            match self.pages.iter().find(|(u, _)| u == url) {
                Some((_, Ok(body))) => Ok((*body).to_owned()),
                Some((_, Err(e))) => bail!("{e}"),
                None => bail!("连接失败"),
            }
        }
        fn asked(&self, url: &str) -> bool {
            self.asked.lock().unwrap().iter().any(|u| u == url)
        }
    }

    #[test]
    fn lookup_uses_fallback_and_reports_failures() {
        let google = ip("8.8.8.8");
        let v6 = ip("2001:4860:4860::8888");
        let unknown = ip("198.51.100.9");
        let private = ip("192.168.1.1");

        // 主用服务正常：不问备用；私有地址不查；重复的 IP 只查一次
        let net = FakeNet::new(&[(primary_url(google), Ok(IPSB_GOOGLE)), (primary_url(v6), Ok(IPSB_V6))]);
        let l = lookup_with(&[google, private, v6, google], &|| false, &|u| net.fetch(u), NO_WAIT);
        assert_eq!(l.infos.iter().map(|i| i.as_ref().and_then(|i| i.asn)).collect::<Vec<_>>(), [Some(15169), None, Some(15169), Some(15169)]);
        assert_eq!((l.total, l.fallback, l.failed), (2, 0, 0));
        assert_eq!(net.asked.lock().unwrap().len(), 2);
        let st = l.status();
        assert!(st.ok && st.detail.contains("ip.sb"), "{st:?}");

        // 主用服务没有 AS 号：备用补上，保留主用的地区
        let net = FakeNet::new(&[(primary_url(google), Ok(r#"{"country_code":"US"}"#)), (fallback_url(google), Ok(RIPE_GOOGLE))]);
        let l = lookup_with(&[google], &|| false, &|u| net.fetch(u), NO_WAIT);
        assert_eq!(
            l.infos[0],
            Some(IpInfo { asn: Some(15169), org: Some("GOOGLE - Google LLC".into()), country: Some("US".into()), ..Default::default() })
        );
        assert_eq!((l.fallback, l.failed), (1, 0));
        assert!(l.status().ok && l.status().detail.contains("RIPEstat"));

        // 主用服务整个连不上（以前的 ip.addr.tools 就是这样）：都由备用服务查到；
        // 地址没有被宣告、主用又失败：算没查到，状态变成失败并写出原因
        let net = FakeNet::new(&[(fallback_url(google), Ok(RIPE_GOOGLE)), (fallback_url(v6), Ok(RIPE_GOOGLE)), (fallback_url(unknown), Ok(RIPE_NONE))]);
        let l = lookup_with(&[google, v6, unknown], &|| false, &|u| net.fetch(u), NO_WAIT);
        assert_eq!(l.infos[0].as_ref().and_then(|i| i.asn), Some(15169));
        assert_eq!(l.infos[1].as_ref().and_then(|i| i.asn), Some(15169));
        assert_eq!(l.infos[2], None);
        assert_eq!((l.total, l.fallback, l.failed), (3, 2, 1));
        let st = l.status();
        assert!(!st.ok && st.name == "归属查询", "{st:?}");
        assert!(st.detail.contains("3 个 IP 中有 1 个") && st.detail.contains("连接失败"), "{st:?}");

        // 主用服务失败一次以后，其余的 IP 不再问主用服务（并行时最多再多问几个已经发出的）
        let many: Vec<IpAddr> = (1..=40).map(|i| IpAddr::from([8, 8, 9, i])).collect();
        let pages: Vec<_> = many.iter().map(|&i| (fallback_url(i), Ok(RIPE_GOOGLE))).collect();
        let net = FakeNet::new(&pages);
        let l = lookup_with(&many, &|| false, &|u| net.fetch(u), NO_WAIT);
        assert_eq!((l.total, l.fallback, l.failed), (40, 40, 0));
        assert!(l.status().detail.contains("连接失败"), "{:?}", l.status());
        let primaries = many.iter().filter(|&&i| net.asked(&primary_url(i))).count();
        assert!(primaries <= LOOKUP_PARALLEL, "主用服务被问了 {primaries} 次");

        // 两个都失败
        let net = FakeNet::new(&[(primary_url(google), Ok(IPSB_LIMIT)), (fallback_url(google), Ok(RIPE_ERR))]);
        let l = lookup_with(&[google], &|| false, &|u| net.fetch(u), NO_WAIT);
        assert_eq!(l.infos, vec![None]);
        let st = l.status();
        assert!(!st.ok && st.detail.contains("Too many requests") && st.detail.contains("Rate limit"), "{st:?}");

        // 已取消：不发请求，也不算失败
        let net = FakeNet::new(&[]);
        let l = lookup_with(&[google], &|| true, &|u| net.fetch(u), NO_WAIT);
        assert_eq!((l.infos.clone(), l.failed), (vec![None], 0));
        assert!(net.asked.lock().unwrap().is_empty());
    }

    /// 主用服务没给 AS 号、备用服务又失败了（超时、限速）：不知道有没有，算没查到（状态失败，摘要里会提示），
    /// 保留主用服务给的运营商、地区。备用服务明确说没有宣告时才是真的没有。
    #[test]
    fn lookup_without_asn_and_failed_fallback_is_not_ok() {
        let x = ip("8.8.8.8");
        let partial = r#"{"isp":"Example ISP","country_code":"US"}"#;
        let net = FakeNet::new(&[(primary_url(x), Ok(partial)), (fallback_url(x), Err("timed out"))]);
        let l = lookup_with(&[x], &|| false, &|u| net.fetch(u), NO_WAIT);
        assert_eq!((l.total, l.fallback, l.failed), (1, 0, 1));
        assert_eq!(l.infos[0], Some(IpInfo { org: Some("Example ISP".into()), country: Some("US".into()), ..Default::default() }));
        let st = l.status();
        assert!(!st.ok && st.detail.contains("没有给出 AS 号") && st.detail.contains("timed out"), "{st:?}");

        let net = FakeNet::new(&[(primary_url(x), Ok(partial)), (fallback_url(x), Ok(RIPE_NONE))]);
        let l = lookup_with(&[x], &|| false, &|u| net.fetch(u), NO_WAIT);
        assert_eq!((l.total, l.fallback, l.failed), (1, 0, 0));
        assert!(l.status().ok, "{:?}", l.status());
        assert_eq!(l.infos[0].as_ref().and_then(|i| i.org.as_deref()), Some("Example ISP"));
    }

    #[test]
    fn interleaves_address_families() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let (v6a, v6b, v6c) = (a("[2001:db8::1]:443"), a("[2001:db8::2]:443"), a("[2001:db8::3]:443"));
        let (v4a, v4b, v4c) = (a("192.0.2.1:443"), a("192.0.2.2:443"), a("192.0.2.3:443"));
        // 像 api.ip.sb 这样 3 个 IPv6、3 个 IPv4 地址：第二个就是 IPv4
        assert_eq!(interleave(&[v6a, v6b, v6c, v4a, v4b, v4c]), [v6a, v4a, v6b, v4b, v6c, v4c]);
        // 系统首选 IPv4 时仍从 IPv4 开始；一个地址族多出来的排在后面
        assert_eq!(interleave(&[v4a, v6a, v6b, v6c]), [v4a, v6a, v6b, v6c]);
        assert_eq!(interleave(&[v4a, v4b, v6a]), [v4a, v6a, v4b]);
        assert_eq!(interleave(&[v6a, v6b]), [v6a, v6b]);
        assert!(interleave(&[]).is_empty());
        // 泄露测试的辅助请求先试 IPv4：IPv6 被悄悄丢弃时不用先等它
        assert_eq!(ipv4_first(&[v6a, v6b, v6c, v4a, v4b, v4c]), [v4a, v6a, v4b, v6b, v4c, v6c]);
        assert_eq!(ipv4_first(&[v6a, v4a]), [v4a, v6a]);
        assert_eq!(ipv4_first(&[v6b, v6a]), [v6b, v6a]);
        assert_eq!(ipv4_first(&[v4b, v4a]), [v4b, v4a]);
    }

    /// 系统解析器卡住时按时结束、取消时立即结束，不会一直等下去；能马上得到结果的照常返回。
    #[test]
    fn bounded_wait_for_blocking_calls() {
        let slow = || {
            std::thread::sleep(Duration::from_secs(3));
            1
        };
        let started = Instant::now();
        assert_eq!(wait_for(Duration::from_millis(200), &|| false, slow), None);
        assert_eq!(wait_for(Duration::from_secs(10), &|| true, slow), None);
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        assert_eq!(wait_for(Duration::from_secs(10), &|| false, || 7), Some(7));
        // 已经取消：不解析；IP 地址不用查询
        let e = resolve_host("localhost", 80, Duration::from_secs(5), &|| true).unwrap_err();
        assert!(format!("{e:#}").contains("已取消"), "{e:#}");
        let got = resolve_host("127.0.0.1", 80, Duration::from_secs(5), &|| false).unwrap();
        assert_eq!(got, ["127.0.0.1:80".parse::<SocketAddr>().unwrap()]);
    }

    /// 泄露测试的 HTTP 客户端（换了解析器）照常收发。
    #[test]
    fn direct_agent_fetches() {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Some(mut c) = l.incoming().flatten().next() {
                let mut r = BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        let agent = direct_agent(Duration::from_secs(5));
        let body = agent.get(&format!("http://{addr}/")).call().unwrap().body_mut().read_to_string().unwrap();
        assert_eq!(body, "ok");
    }

    /// 主用服务的假响应：HTTP 429（和 ureq 报的一样）。
    fn too_many() -> anyhow::Error {
        ureq::Error::StatusCode(429).into()
    }

    #[test]
    fn lookup_retries_after_rate_limit() {
        use std::collections::HashMap;
        let ips: Vec<IpAddr> = (1..=6).map(|i| IpAddr::from([8, 8, 7, i])).collect();

        // 每个 IP 第一次问都被限速，第二次成功：全部由主用服务查到，不惊动备用服务
        let asked: std::sync::Mutex<HashMap<String, u32>> = Default::default();
        let fetch = |u: &str| -> Result<String> {
            let n = {
                let mut m = asked.lock().unwrap();
                let n = m.entry(u.to_owned()).or_insert(0);
                *n += 1;
                *n
            };
            match (u.contains("api.ip.sb"), n) {
                (true, 1) => Err(too_many()),
                (true, _) => Ok(IPSB_GOOGLE.to_owned()),
                (false, _) => bail!("不该问备用服务"),
            }
        };
        let l = lookup_with(&ips, &|| false, &fetch, NO_WAIT);
        assert_eq!((l.total, l.fallback, l.failed), (6, 0, 0), "{:?}", l.status());
        assert!(l.primary_error.is_none() && l.status().detail.contains("ip.sb 查到 6 个"), "{:?}", l.status());
        let m = asked.lock().unwrap();
        assert!(ips.iter().all(|&i| m.get(&primary_url(i)) == Some(&2)), "{m:?}");
        assert!(ips.iter().all(|&i| !m.contains_key(&fallback_url(i))));
        drop(m);

        // 重试以后还是被限速：改用备用服务，之后的 IP 不再问主用服务，状态里写出原因
        let asked: std::sync::Mutex<Vec<String>> = Default::default();
        let fetch = |u: &str| -> Result<String> {
            asked.lock().unwrap().push(u.to_owned());
            if u.contains("api.ip.sb") {
                Err(too_many())
            } else {
                Ok(RIPE_GOOGLE.to_owned())
            }
        };
        let many: Vec<IpAddr> = (1..=40).map(|i| IpAddr::from([8, 8, 6, i])).collect();
        let l = lookup_with(&many, &|| false, &fetch, NO_WAIT);
        assert_eq!((l.total, l.fallback, l.failed), (40, 40, 0));
        assert!(l.status().ok && l.status().detail.contains("429"), "{:?}", l.status());
        let primaries = asked.lock().unwrap().iter().filter(|u| u.contains("api.ip.sb")).count();
        assert!(primaries <= 2 * LOOKUP_PARALLEL, "主用服务被问了 {primaries} 次");

        // 不是限速的失败（例如连不上）不重试
        let net = FakeNet::new(&[(fallback_url(ips[0]), Ok(RIPE_GOOGLE))]);
        let l = lookup_with(&ips[..1], &|| false, &|u| net.fetch(u), NO_WAIT);
        assert_eq!((l.fallback, l.failed), (1, 0));
        assert_eq!(net.asked.lock().unwrap().iter().filter(|u| **u == primary_url(ips[0])).count(), 1);
        assert!(!is_rate_limited(&anyhow!("http status: 429")) && is_rate_limited(&too_many()));
        assert!(!is_rate_limited(&ureq::Error::StatusCode(403).into()));
    }

    #[test]
    fn lookup_paces_primary_requests() {
        // 6 个 IP、间隔 30 毫秒：最后一个请求不会早于开始后的 5 个间隔发出（以前是同时发出）
        let gap = Duration::from_millis(30);
        let ips: Vec<IpAddr> = (1..=6).map(|i| IpAddr::from([8, 8, 5, i])).collect();
        let times: std::sync::Mutex<Vec<Instant>> = Default::default();
        let fetch = |u: &str| -> Result<String> {
            if u.contains("api.ip.sb") {
                times.lock().unwrap().push(Instant::now());
            }
            Ok(IPSB_GOOGLE.to_owned())
        };
        let start = Instant::now();
        let l = lookup_with(&ips, &|| false, &fetch, Pace { gap, retry_after: Duration::ZERO });
        assert_eq!((l.total, l.fallback, l.failed), (6, 0, 0));
        let mut t = times.lock().unwrap().clone();
        t.sort();
        assert_eq!(t.len(), 6);
        assert!(t[5] - start >= gap * 5, "最后一个请求在 {:?} 就发出了", t[5] - start);
        // 第 n 个请求不早于第 n 个时刻
        assert!(t.iter().enumerate().all(|(i, x)| *x - start >= gap * i as u32), "{:?}", t.iter().map(|x| *x - start).collect::<Vec<_>>());

        // 排队等候的时候取消：不再发请求，也不算失败
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        let sent = std::sync::atomic::AtomicU32::new(0);
        let fetch = |_: &str| -> Result<String> {
            sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(IPSB_GOOGLE.to_owned())
        };
        let started = Instant::now();
        let l = lookup_with(&ips, &|| cancelled.load(std::sync::atomic::Ordering::SeqCst), &fetch, Pace { gap: Duration::from_secs(30), retry_after: Duration::ZERO });
        assert_eq!((sent.load(std::sync::atomic::Ordering::SeqCst), l.failed), (1, 0));
        assert_eq!(l.infos.iter().flatten().count(), 1);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn lookup_failure_noted_in_summary() {
        use super::dns::{DnsReport, Resolver, SourceStatus};
        let mut r = DnsReport {
            resolvers: vec![Resolver { ip: ip("8.8.8.8"), queries: 1, sources: vec![], protos: vec![], info: None, verdict: Verdict::Unknown }],
            client_subnets: vec![],
            egress: None,
            egress_info: None,
            queries: 1,
            sources: vec![SourceStatus { name: "dnscheck".into(), ok: true, detail: String::new() }],
            lookup: SourceStatus { name: "归属查询".into(), ok: false, detail: "连接失败".into() },
        };
        let (l, t) = dns_summary(&r);
        assert_eq!(l, Level::Warn);
        // 归属查询不是检测源：不算进「检测源失败」
        assert!(t.contains("AS 号") && !t.contains("检测源失败"), "{t}");
        r.lookup.ok = true;
        assert!(!dns_summary(&r).1.contains("AS 号"));
    }
}
