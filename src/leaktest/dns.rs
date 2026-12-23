//! DNS 泄露测试（使用 addr.tools 的 dnscheck 服务，方法与 dnscheck.tools 网页相同）。
//!
//! 1. 生成随机测试 ID，连接 `wss://ws.<zone>/watch/<ID>`：之后权威服务器每收到一个含这个 ID 的查询，
//!    都会把查询来源（递归解析器的 IP、协议、转发的客户端网段 ECS）实时推送过来；
//! 2. 用系统解析器（和普通应用一样，走 getaddrinfo）查询几个含 ID 的随机子域名：
//!    `a.<ID>-nxdomain.test.<zone>` 等不存在的名字（解析器不会缓存，也可能换别的上游重试），
//!    `<ID>.test.<zone>`，以及只有 IPv6 权威服务器的 `<ID>.test-ipv6.<zone>`；
//! 3. 收集一会儿推送，按解析器汇总，再查询各解析器的运营商归属（ip.sb，备用 RIPEstat，见 [`super::lookup_info`]）。
//!
//! 另外还并行使用几个「一次 HTTP 请求」式的检测源（做法参考 MyIP 项目）：访问一个随机子域名，
//! 对方的权威服务器记下是哪个解析器来查的，直接在 HTTP 响应里返回。它们每个只能看到一个解析器，
//! 但不依赖 WebSocket，在 dnscheck 连不上时也能给出结果，结果会与 dnscheck 合并。
//!
//! 出现白名单出口以外的解析器（例如本地运营商的 DNS），说明域名查询没有走白名单出口，
//! 对方可以据此知道你访问了哪些网站、以及你真实所在的网络。

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use super::{lookup_info, IpInfo, Judge, Verdict};

/// 所有查询发出后，再等多久收集迟到的推送。
const GRACE: Duration = Duration::from_secs(3);
/// 整个测试的上限。
const MAX_TOTAL: Duration = Duration::from_secs(25);
/// 解析推送服务器的域名最多等多久。
const RESOLVE_WAIT: Duration = Duration::from_secs(10);
/// 连接推送服务器最多等多久（各个地址一起算）。
const CONNECT_WAIT: Duration = Duration::from_secs(8);
/// 前一个连接还没有结果时，隔多久再同时连下一个地址（RFC 8305 建议 250 毫秒）。
const CONNECT_STAGGER: Duration = Duration::from_millis(250);

/// 推送消息（dnscheck 的 WebSocket 每收到一个查询发一条 JSON）。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchMsg {
    pub remote_ip: String,
    #[serde(default)]
    pub proto: String,
    #[serde(default)]
    pub qname: String,
    #[serde(default)]
    pub client_subnet: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Resolver {
    pub ip: IpAddr,
    /// dnscheck 收到的查询数（只由其他检测源发现时为 0）。
    pub queries: u32,
    /// 发现它的检测源。
    pub sources: Vec<String>,
    /// 用到的协议（UDP、TCP、TLS、QUIC）。
    pub protos: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<IpInfo>,
    pub verdict: Verdict,
}

/// 解析器转发的客户端网段（EDNS Client Subnet）。
#[derive(Debug, Clone, Serialize)]
pub struct ClientSubnet {
    pub subnet: IpNet,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<IpInfo>,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsReport {
    pub resolvers: Vec<Resolver>,
    pub client_subnets: Vec<ClientSubnet>,
    /// 测试时的出口 IP 及其归属。
    pub egress: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_info: Option<IpInfo>,
    /// dnscheck 收到的查询总数。
    pub queries: u32,
    /// 各检测源的结果。
    pub sources: Vec<SourceStatus>,
    /// 归属查询（AS 号、运营商）的结果。它不是检测源，失败时不影响「检测源失败」的统计，
    /// 但按 AS 号信任和同网络判断会对没查到的 IP 失效。
    pub lookup: SourceStatus,
}

/// 一个检测源的运行结果。
#[derive(Debug, Clone, Serialize)]
pub struct SourceStatus {
    pub name: String,
    pub ok: bool,
    /// 成功时为发现的解析器数 / 查询数，失败时为原因。
    pub detail: String,
}

impl DnsReport {
    /// 按当前白名单、可信解析器重新判定。
    pub fn judged(&self, j: &Judge) -> Self {
        let mut r = self.clone();
        let egress = r.egress.map(|e| (e, r.egress_info.as_ref().and_then(|i| i.asn)));
        for x in &mut r.resolvers {
            x.verdict = j.resolver(x.ip, x.info.as_ref().and_then(|i| i.asn), egress);
        }
        for x in &mut r.client_subnets {
            x.verdict = j.client_subnet(x.subnet, r.egress);
        }
        r
    }

    /// 直接观察到的泄露数（未知解析器、证据不足的网段不算）。
    pub fn leaks(&self) -> usize {
        self.resolvers.iter().filter(|x| x.verdict.is_leak()).count()
            + self.client_subnets.iter().filter(|x| x.verdict.is_leak()).count()
    }
}

/// 按解析器汇总推送消息（只保留属于本次测试 ID 的查询）。
pub fn aggregate(msgs: &[WatchMsg], id: &str) -> (Vec<Resolver>, Vec<IpNet>, u32) {
    let id = id.to_ascii_lowercase();
    let mut map: BTreeMap<IpAddr, Resolver> = BTreeMap::new();
    let mut subnets: Vec<IpNet> = Vec::new();
    let mut total = 0;
    for m in msgs {
        // 解析器可能随机改变查询名的大小写（0x20 编码）
        if !m.qname.to_ascii_lowercase().contains(&id) {
            continue;
        }
        let Ok(ip) = m.remote_ip.parse::<IpAddr>() else { continue };
        let ip = crate::config::normalize(ip);
        total += 1;
        let r = map.entry(ip).or_insert_with(|| Resolver {
            ip,
            queries: 0,
            sources: vec![DNSCHECK.to_owned()],
            protos: Vec::new(),
            info: None,
            verdict: Verdict::Unknown,
        });
        r.queries += 1;
        let proto = m.proto.to_ascii_uppercase();
        if !proto.is_empty() && !r.protos.contains(&proto) {
            r.protos.push(proto);
        }
        // 「/0」表示解析器支持 ECS 但没有透露网段
        if let Some(net) = m.client_subnet.as_deref().and_then(|s| s.parse::<IpNet>().ok()) {
            if net.prefix_len() > 0 && !subnets.contains(&net.trunc()) {
                subnets.push(net.trunc());
            }
        }
    }
    (map.into_values().collect(), subnets, total)
}

/// 本次测试要查询的域名。
pub fn query_names(zone: &str, id: &str) -> Vec<String> {
    let mut v: Vec<String> = ["a", "b", "c", "d"].iter().map(|c| format!("{c}.{id}-nxdomain.test.{zone}")).collect();
    v.push(format!("{id}.test.{zone}"));
    v.push(format!("{id}.test-ipv6.{zone}"));
    v
}

enum Note {
    Msg(WatchMsg),
    /// 服务器关闭了连接（4000 = 这个 ID 已经有人在用）。
    Closed(Option<u16>),
    LookupsDone,
}

/// dnscheck（WebSocket 推送）检测源的名称。
pub const DNSCHECK: &str = "dnscheck";

/// 运行测试。`sources` 为要使用的检测源（[`DNSCHECK`] 与 [`HttpSource`] 的名称），
/// `progress` 在 dnscheck 每收到一个查询时调用（参数为已收到的数量）。
/// `cancel` 为真时不再发出新的查询（DNS、HTTP、归属查询），已经发出的照常收尾，结果为「已取消」。
pub fn run(
    zone: &str,
    sources: &[String],
    egress: Option<IpAddr>,
    judge: &Judge,
    progress: &(dyn Fn(u32) + Sync),
    cancel: &(dyn Fn() -> bool + Sync),
) -> Result<DnsReport> {
    let use_dnscheck = sources.iter().any(|s| s == DNSCHECK);
    let http: Vec<HttpSource> = sources.iter().filter_map(|s| HttpSource::from_name(s)).collect();
    if !use_dnscheck && http.is_empty() {
        bail!("没有启用任何 DNS 检测源");
    }

    let (dnscheck, http_results) = std::thread::scope(|s| {
        let d = use_dnscheck.then(|| s.spawn(|| run_dnscheck(zone, progress, cancel)));
        let agent = http_agent();
        let h: Vec<_> = http
            .iter()
            .map(|src| {
                let agent = agent.clone();
                (*src, s.spawn(move || if cancel() { Err(anyhow!("测试已取消")) } else { src.run(&agent, cancel) }))
            })
            .collect();
        let d = d.map(|j| j.join().unwrap_or_else(|_| Err(anyhow!("检测线程异常退出"))));
        let h: Vec<_> =
            h.into_iter().map(|(src, j)| (src, j.join().unwrap_or_else(|_| Err(anyhow!("检测线程异常退出"))))).collect();
        (d, h)
    });

    let mut statuses = Vec::new();
    let (mut resolvers, subnets, total) = match dnscheck {
        Some(Ok((msgs, id))) => {
            let (r, s, t) = aggregate(&msgs, &id);
            statuses.push(SourceStatus {
                name: DNSCHECK.into(),
                ok: t > 0,
                detail: if t > 0 { format!("{} 个解析器，{t} 次查询", r.len()) } else { "没有收到查询".into() },
            });
            (r, s, t)
        }
        Some(Err(e)) => {
            statuses.push(SourceStatus { name: DNSCHECK.into(), ok: false, detail: format!("{e:#}") });
            (Vec::new(), Vec::new(), 0)
        }
        None => (Vec::new(), Vec::new(), 0),
    };
    for (src, r) in http_results {
        match r {
            Ok(ips) => {
                statuses.push(SourceStatus { name: src.name().into(), ok: true, detail: format!("{} 个解析器", ips.len()) });
                for ip in ips {
                    let ip = crate::config::normalize(ip);
                    match resolvers.iter_mut().find(|r| r.ip == ip) {
                        Some(r) => {
                            if !r.sources.iter().any(|x| x == src.name()) {
                                r.sources.push(src.name().into());
                            }
                        }
                        None => resolvers.push(Resolver {
                            ip,
                            queries: 0,
                            sources: vec![src.name().into()],
                            protos: Vec::new(),
                            info: None,
                            verdict: Verdict::Unknown,
                        }),
                    }
                }
            }
            Err(e) => statuses.push(SourceStatus { name: src.name().into(), ok: false, detail: format!("{e:#}") }),
        }
    }
    if cancel() {
        bail!("测试已取消（网络或设置变了）");
    }
    if resolvers.is_empty() {
        let why = statuses.iter().map(|s| format!("{}：{}", s.name, s.detail)).collect::<Vec<_>>().join("；");
        bail!(
            "没有发现任何 DNS 解析器。可能是 DNS 查询被拦截了，或者本机用的是 fake-ip 之类的本地解析\
             （这时应用的域名查询不会直接发往外部解析器）。{why}"
        );
    }

    // 查询归属：各解析器、各网段、出口 IP
    let mut ips: Vec<IpAddr> = resolvers.iter().map(|r| r.ip).collect();
    ips.extend(subnets.iter().map(|n| n.network()));
    ips.extend(egress);
    let lookup = lookup_info(&ips, cancel);
    let lookup_status = lookup.status();
    let mut infos = lookup.infos.into_iter();
    if cancel() {
        bail!("测试已取消（网络或设置变了）");
    }
    for r in &mut resolvers {
        r.info = infos.next().flatten();
    }
    let client_subnets =
        subnets.into_iter().map(|subnet| ClientSubnet { subnet, info: infos.next().flatten(), verdict: Verdict::Leak }).collect();
    let egress_info = infos.next().flatten();
    // 发现次数多的排前面
    resolvers.sort_by(|a, b| (b.queries, b.sources.len()).cmp(&(a.queries, a.sources.len())).then(a.ip.cmp(&b.ip)));
    Ok(DnsReport { resolvers, client_subnets, egress, egress_info, queries: total, sources: statuses, lookup: lookup_status }.judged(judge))
}

/// 「一次 HTTP 请求」式的检测源每个最多试几次。每次都换一个新的子域名（见 [`HttpSource::url`]）。
///
/// 这些检测源本来就不稳：browserleaks 的权威 DNS 对一大半随机名字回答「不存在」，fastly 经常对不上号
/// （回答 not found）；经过 TUN 模式的代理时，同时发出的连接里偶尔有一条被代理掐断
/// （「peer disconnected」「通过错误关闭连接」）。换个名字再试一次多半就好了。
const HTTP_ATTEMPTS: u32 = 3;
/// 从第一次开始过了这么久就不再重试（单次请求的超时是 10 秒；整个测试不为重试多等太久）。
const HTTP_RETRY_WITHIN: Duration = Duration::from_secs(8);

/// 失败时再试，最多 `attempts` 次；取消了、或者从开始已经过了 `within`，就不再试，报最后一次的错误。
fn retrying<T>(attempts: u32, within: Duration, cancel: &(dyn Fn() -> bool + Sync), mut f: impl FnMut() -> Result<T>) -> Result<T> {
    let start = Instant::now();
    let mut n = 1;
    loop {
        match f() {
            Ok(v) => return Ok(v),
            Err(e) if n >= attempts || cancel() || start.elapsed() >= within => return Err(e),
            Err(e) => log::debug!("检测源第 {n} 次失败，换一个子域名再试：{e:#}"),
        }
        n += 1;
    }
}

/// 全部检测源的名称（配置文件默认值）。
pub fn all_source_names() -> Vec<String> {
    std::iter::once(DNSCHECK).chain(HttpSource::ALL.iter().map(|s| s.name())).map(Into::into).collect()
}

fn run_dnscheck(
    zone: &str,
    progress: &(dyn Fn(u32) + Sync),
    cancel: &(dyn Fn() -> bool + Sync),
) -> Result<(Vec<WatchMsg>, String)> {
    for _ in 0..3 {
        if cancel() {
            bail!("测试已取消");
        }
        let id = format!("{:08x}", super::random_u64() as u32);
        if let Some(m) = collect(zone, &id, progress, cancel)? {
            return Ok((m, id));
        }
        // ID 冲突，换一个
    }
    bail!("测试 ID 一直冲突")
}

/// 「一次 HTTP 请求」式的 DNS 检测源：访问一个随机子域名，响应里是权威服务器看到的解析器 IP。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpSource {
    IpApi,
    Every1Dns,
    Fastly,
    Surfshark,
    IpLeak,
    BrowserLeaks,
}

impl HttpSource {
    pub const ALL: [HttpSource; 6] = [
        HttpSource::IpApi,
        HttpSource::Every1Dns,
        HttpSource::Fastly,
        HttpSource::Surfshark,
        HttpSource::IpLeak,
        HttpSource::BrowserLeaks,
    ];

    pub fn name(self) -> &'static str {
        match self {
            HttpSource::IpApi => "ip-api",
            HttpSource::Every1Dns => "every1dns",
            HttpSource::Fastly => "fastly",
            HttpSource::Surfshark => "surfshark",
            HttpSource::IpLeak => "ipleak",
            HttpSource::BrowserLeaks => "browserleaks",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.name() == s)
    }

    /// 第 `n` 次（从 1 开始）请求的网址，每次都是新的子域名。`session` 是 40 个字符的随机会话名，
    /// 只有 ipleak 用：几次重试共用一个会话，只换后面的序号（ipleak.net 的网页也是这样一次次问的）。
    /// 解析器的查询过一会儿才记进会话，刚解析完就去问，回答可能还是空的；下一次就能看到前一次的了。
    fn url(self, session: &str, n: u32) -> String {
        match self {
            // ip-api 的免费接口只有 HTTP；标签需要 32 个字符
            HttpSource::IpApi => format!("http://{}.edns.ip-api.com/json", random_label(32)),
            HttpSource::Every1Dns => format!("https://{}.map.help.every1dns.net/", random_label(32)),
            HttpSource::Fastly => format!("https://{}.u.fastly-analytics.com/debug_resolver", random_label(30)),
            HttpSource::Surfshark => format!("https://{}.ipv4.surfsharkdns.com/", random_label(13)),
            HttpSource::IpLeak => format!("https://{session}-{n}.ipleak.net/dnsdetection/"),
            HttpSource::BrowserLeaks => format!("https://{}.dns4.browserleaks.net/", random_label(12)),
        }
    }

    /// 从响应 JSON 中取出解析器 IP。
    pub fn parse(self, v: &serde_json::Value) -> Vec<IpAddr> {
        let ip = |x: &serde_json::Value| x.as_str().and_then(|s| s.trim().parse::<IpAddr>().ok());
        let mut out: Vec<IpAddr> = match self {
            HttpSource::IpApi => ip(&v["dns"]["ip"]).into_iter().collect(),
            HttpSource::Every1Dns => ip(&v["ip"]).into_iter().collect(),
            HttpSource::Fastly => ip(&v["dns_resolver_info"]["ip"]).into_iter().collect(),
            // { "0": { "IP": "1.2.3.4", ... }, "1": { ... } }
            HttpSource::Surfshark => {
                v.as_object().map(|o| o.values().filter_map(|x| ip(&x["IP"])).collect()).unwrap_or_default()
            }
            // { "ip": { "1.2.3.4": 3, ... } }
            HttpSource::IpLeak => {
                v["ip"].as_object().map(|o| o.keys().filter_map(|k| k.parse().ok()).collect()).unwrap_or_default()
            }
            // { "1.2.3.4": [ ... ], ... }
            HttpSource::BrowserLeaks => v
                .as_object()
                .map(|o| {
                    o.iter()
                        .filter(|(_, x)| x.as_array().is_some_and(|a| !a.is_empty()))
                        .filter_map(|(k, _)| k.parse().ok())
                        .collect()
                })
                .unwrap_or_default(),
        };
        out.sort();
        out.dedup();
        out
    }

    /// 查询，失败时自动再试（见 [`HTTP_ATTEMPTS`]）。
    fn run(self, agent: &ureq::Agent, cancel: &(dyn Fn() -> bool + Sync)) -> Result<Vec<IpAddr>> {
        let session = random_label(40);
        let mut n = 0;
        retrying(HTTP_ATTEMPTS, HTTP_RETRY_WITHIN, cancel, || {
            n += 1;
            self.fetch(agent, &self.url(&session, n))
        })
    }

    fn fetch(self, agent: &ureq::Agent, url: &str) -> Result<Vec<IpAddr>> {
        let body = agent
            .get(url)
            .header("Accept", "application/json")
            .call()
            .map_err(|e| anyhow!("{e}"))?
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_to_string()?;
        let v: serde_json::Value = serde_json::from_str(&body).map_err(|_| anyhow!("响应不是 JSON"))?;
        let ips = self.parse(&v);
        if ips.is_empty() {
            bail!("响应里没有解析器 IP");
        }
        Ok(ips)
    }
}

/// HTTP 检测源用的客户端。不走代理：域名必须由本机的系统解析器解析，测的才是本机的 DNS。
fn http_agent() -> ureq::Agent {
    super::direct_agent(Duration::from_secs(10))
}

/// 随机的小写字母数字标签（以字母开头）。
fn random_label(n: usize) -> String {
    const ABC: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut s = String::with_capacity(n);
    let mut r = super::random_u64();
    for i in 0..n {
        if i % 8 == 0 {
            r = super::random_u64();
        }
        let m = if i == 0 { 26 } else { ABC.len() as u64 };
        s.push(ABC[(r % m) as usize] as char);
        r /= ABC.len() as u64;
    }
    s
}

/// 连接 `addrs` 中的一个（Happy Eyeballs，RFC 8305）：按地址族交替排列，先连第一个；每隔 [`CONNECT_STAGGER`]
/// （前一个失败时立即）再同时连下一个，第一个连上的胜出，一共最多等 `wait`。
///
/// 以前一个一个地连、每个最多等 8 秒：IPv6 被悄悄丢弃时（VPN 防 IPv6 泄露常这样做），要等每个 IPv6 地址都超时才轮到 IPv4。
fn connect_any(host: &str, addrs: &[SocketAddr], wait: Duration, cancel: &(dyn Fn() -> bool + Sync)) -> Result<TcpStream> {
    race(host, &super::interleave(addrs), wait, CONNECT_STAGGER, cancel, TcpStream::connect_timeout)
}

/// [`connect_any`] 的流程：按 `order` 依次发起连接，`connect` 在测试里换成假的。没连上的连接在各自的线程里
/// 到时间自己结束（最晚到 `wait` 用完），胜出以后才连上的直接关掉。
fn race<T: Send + 'static>(
    host: &str,
    order: &[SocketAddr],
    wait: Duration,
    stagger: Duration,
    cancel: &(dyn Fn() -> bool + Sync),
    connect: fn(&SocketAddr, Duration) -> std::io::Result<T>,
) -> Result<T> {
    let deadline = Instant::now() + wait;
    let (tx, rx) = mpsc::channel();
    let mut pending = order.iter();
    let mut running = 0;
    let mut next_at = Instant::now();
    let mut last = None;
    loop {
        // 每次发起新的连接之前都检查取消
        if cancel() {
            bail!("测试已取消");
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        // 到时间了，或者前面的都失败了：再连下一个地址
        if running == 0 || now >= next_at {
            if let Some(&a) = pending.next() {
                let (tx, left) = (tx.clone(), deadline - now);
                std::thread::spawn(move || {
                    let _ = tx.send((a, connect(&a, left)));
                });
                running += 1;
                next_at = now + stagger;
                continue;
            }
            if running == 0 {
                break;
            }
        }
        let until = if pending.as_slice().is_empty() { deadline } else { next_at.min(deadline) };
        // 分段等待，及时发现取消
        match rx.recv_timeout(until.saturating_duration_since(now).min(Duration::from_millis(100))) {
            Ok((_, Ok(s))) => return Ok(s),
            Ok((a, Err(e))) => {
                running -= 1;
                last = Some(anyhow!("无法连接 {host}（{a}）：{e}"));
                // 失败了不用等：马上连下一个
                next_at = Instant::now();
            }
            Err(_) => {}
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("无法连接 {host}：{} 秒内没有连上", wait.as_secs())))
}

/// 连接推送、发出查询、收集结果。ID 已被占用时返回 None。
fn collect(
    zone: &str,
    id: &str,
    progress: &(dyn Fn(u32) + Sync),
    cancel: &(dyn Fn() -> bool + Sync),
) -> Result<Option<Vec<WatchMsg>>> {
    let host = format!("ws.{zone}");
    let url = format!("wss://{host}/watch/{id}");
    // 每一步发出新的网络请求之前都检查取消：取消之后不再解析、连接、握手或发出查询
    let check = || if cancel() { Err(anyhow!("测试已取消")) } else { Ok(()) };
    check()?;
    let addrs = super::resolve_host(&host, 443, RESOLVE_WAIT, cancel)?;
    let stream = connect_any(&host, &addrs, CONNECT_WAIT, cancel)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let control = stream.try_clone()?;
    if let Err(e) = check() {
        let _ = control.shutdown(Shutdown::Both);
        return Err(e);
    }
    let tls = tls_connect(&host, stream).map_err(|e| anyhow!("无法连接 {host}：{e:#}"))?;
    if let Err(e) = check() {
        let _ = control.shutdown(Shutdown::Both);
        return Err(e);
    }
    let (mut ws, _) = tungstenite::client(url.as_str(), tls).map_err(|e| anyhow!("无法连接 {host}：{e}"))?;
    if let Err(e) = check() {
        let _ = control.shutdown(Shutdown::Both);
        return Err(e);
    }
    // 握手完成后读取不再超时，由下面的 shutdown 结束
    control.set_read_timeout(None)?;

    let (tx, rx) = mpsc::channel::<Note>();
    std::thread::scope(|s| -> Result<Option<Vec<WatchMsg>>> {
        let reader_tx = tx.clone();
        s.spawn(move || read_loop(&mut ws, reader_tx));

        // 服务器在握手应答之后才登记这个 ID；稍等一下再发查询（分段等待，及时发现取消）
        for _ in 0..6 {
            if cancel() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // 取消后查询线程不再发出新的查询：同一个标志在开始之前就已经置上
        let stop = Arc::new(AtomicBool::new(cancel()));
        if stop.load(Ordering::SeqCst) {
            let _ = control.shutdown(Shutdown::Both);
            return Err(anyhow!("测试已取消"));
        }
        let names = query_names(zone, id);
        let lookup_tx = tx.clone();
        let stop_lookups = stop.clone();
        // getaddrinfo 没有超时，放在独立线程里，不等它结束
        std::thread::spawn(move || {
            for n in names {
                if stop_lookups.load(Ordering::SeqCst) {
                    break;
                }
                let _ = (n.as_str(), 443).to_socket_addrs();
            }
            let _ = lookup_tx.send(Note::LookupsDone);
        });
        drop(tx);

        let start = Instant::now();
        let mut deadline = start + MAX_TOTAL;
        let mut msgs = Vec::new();
        let mut taken = false;
        let id_lc = id.to_ascii_lowercase();
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if cancel() {
                stop.store(true, Ordering::SeqCst);
                break;
            }
            // 分段等待，及时发现取消
            match rx.recv_timeout((deadline - now).min(Duration::from_millis(250))) {
                Ok(Note::Msg(m)) => {
                    if m.qname.to_ascii_lowercase().contains(&id_lc) {
                        msgs.push(m);
                        progress(msgs.len() as u32);
                    }
                }
                Ok(Note::LookupsDone) => deadline = deadline.min(Instant::now() + GRACE),
                Ok(Note::Closed(code)) => {
                    taken = code == Some(4000);
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        stop.store(true, Ordering::SeqCst);
        let _ = control.shutdown(Shutdown::Both);
        if taken && msgs.is_empty() {
            return Ok(None);
        }
        Ok(Some(msgs))
    })
}

/// TLS 连接：rustls 的会话套在 TCP 连接上。
type TlsStream = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// 与 dnscheck 的推送服务器握手，建立 TLS 连接。
///
/// 这一条连接不用系统自带的 TLS：dnscheck.tools 从 2026-12 起只接受 TLS 1.3，而 macOS 的 Secure Transport
/// 最高只到 1.2（握手报「错误的协议版本」），Windows 10 的 SChannel 也没有 1.3，所以改用 rustls（1.2、1.3 都支持，
/// 自建的 dnscheck 服务器只开 1.2 也能连）。证书仍然交给系统验证（macOS 钥匙串、Windows 证书存储），
/// 和其他请求信任的根证书一致。
fn tls_connect(host: &str, sock: TcpStream) -> Result<TlsStream> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .context("TLS 初始化失败")?
        .with_platform_verifier()
        .context("无法使用系统的证书验证")?
        .with_no_client_auth();
    tls_handshake(Arc::new(config), host, sock)
}

/// rustls 用的加密库：ring。
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // rustls 0.23.48 起把 ring 标成「不推荐」，理由只有一条：没有后量子密钥交换。这条连接只用来接收
    // 「哪个解析器来查过」的推送，用不上；换成 aws-lc-rs 要多编译一个很大的 C 库，程序也会大不少
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// 用给定的 TLS 配置握手（测试里换成只信任测试证书的配置）。
fn tls_handshake(config: Arc<rustls::ClientConfig>, host: &str, mut sock: TcpStream) -> Result<TlsStream> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| anyhow!("{host} 不是合法的主机名"))?;
    let mut conn = rustls::ClientConnection::new(config, name).context("TLS 初始化失败")?;
    // 握手在这里做完：出错时能说清楚是 TLS 的问题（协议版本、证书），而不是之后 WebSocket 握手时的读写错误
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| anyhow!("TLS 握手失败：{e}"))?;
    }
    Ok(rustls::StreamOwned::new(conn, sock))
}

fn read_loop<S: Read + Write>(ws: &mut tungstenite::WebSocket<S>, tx: mpsc::Sender<Note>) {
    use tungstenite::Message;
    loop {
        match ws.read() {
            Ok(Message::Text(t)) => match serde_json::from_str::<WatchMsg>(t.as_str()) {
                Ok(m) => {
                    if tx.send(Note::Msg(m)).is_err() {
                        return;
                    }
                }
                Err(e) => log::debug!("无法解析 dnscheck 推送：{e}：{}", t.as_str()),
            },
            Ok(Message::Close(f)) => {
                let _ = tx.send(Note::Closed(f.map(|f| u16::from(f.code))));
                return;
            }
            Ok(_) => {}
            Err(e) => {
                log::debug!("dnscheck 推送连接结束：{e}");
                let _ = tx.send(Note::Closed(None));
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {

    /// 已经取消的测试不再解析、连接控制服务器（不发出任何新的请求）。
    #[test]
    fn cancelled_collect_sends_nothing() {
        let calls = std::sync::atomic::AtomicU32::new(0);
        let cancel = || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            true
        };
        // 解析会失败的域名：如果真的去解析了，错误会是「无法解析」
        let e = collect("dnscheck.invalid", "abcd1234", &|_| {}, &cancel).unwrap_err();
        assert!(format!("{e:#}").contains("已取消"), "{e:#}");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let e = run_dnscheck("dnscheck.invalid", &|_| {}, &cancel).unwrap_err();
        assert!(format!("{e:#}").contains("已取消"));
    }
    use super::*;

    /// 本机的假 dnscheck 服务器只收 TLS 1.3（dnscheck.tools 从 2026-12 起就是这样）：
    /// 握手成功、协商到 1.3，推送能收到；只会 TLS 1.2 的客户端（macOS 自带的 TLS 就是这种情况）被拒；
    /// 系统不信任的证书被拒（证书验证没有被关掉）。
    #[test]
    fn tls13_only_server() {
        use std::net::TcpListener;

        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert = made.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into());
        let server = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let server = Arc::new(server);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let serving = std::thread::spawn(move || {
            for sock in listener.incoming().take(3) {
                let sock = sock.unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let tls = rustls::StreamOwned::new(rustls::ServerConnection::new(server.clone()).unwrap(), sock);
                // 握手不成的客户端（协议版本太低、不信任证书）在这里出错：换下一个
                let Ok(mut ws) = tungstenite::accept(tls) else { continue };
                let push = r#"{"remoteIp":"203.0.113.5","proto":"UDP","qname":"a.abcd1234-nxdomain.test.example."}"#;
                ws.send(tungstenite::Message::text(push)).unwrap();
                let _ = ws.close(None);
                while ws.read().is_ok() {}
            }
        });
        let connect = || {
            let sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            sock
        };
        let trusting = |versions: &[&'static rustls::SupportedProtocolVersion]| {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.clone()).unwrap();
            let c = rustls::ClientConfig::builder_with_provider(crypto_provider())
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            Arc::new(c)
        };

        // 只会 TLS 1.2：被拒，错误里说得出是 TLS 握手的问题
        let e = tls_handshake(trusting(&[&rustls::version::TLS12]), "localhost", connect()).expect_err("只收 TLS 1.3 的服务器应当拒绝 TLS 1.2");
        assert!(format!("{e:#}").contains("TLS 握手失败"), "{e:#}");

        // 系统的证书验证不认识这张现做的证书：被拒
        let e = tls_connect("localhost", connect()).expect_err("系统不信任的证书应当被拒绝");
        assert!(format!("{e:#}").contains("TLS 握手失败"), "{e:#}");

        // 程序默认的协议版本（1.2 和 1.3 都会）：协商到 1.3，WebSocket 握手成功，收到推送
        let tls = tls_handshake(trusting(rustls::DEFAULT_VERSIONS), "localhost", connect()).unwrap();
        assert_eq!(tls.conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        let (mut ws, _) = tungstenite::client(format!("wss://localhost:{port}/watch/abcd1234"), tls).unwrap();
        let (tx, rx) = mpsc::channel();
        read_loop(&mut ws, tx);
        let notes: Vec<Note> = rx.try_iter().collect();
        assert!(matches!(&notes[0], Note::Msg(m) if m.remote_ip == "203.0.113.5" && m.proto == "UDP"), "没有收到推送");
        assert!(matches!(notes.last(), Some(Note::Closed(_))));
        // 断开连接，服务器那边才会结束
        drop(ws);
        serving.join().unwrap();
    }

    #[test]
    fn retries_failed_sources() {
        let calls = std::cell::Cell::new(0);
        let mut flaky = || {
            calls.set(calls.get() + 1);
            if calls.get() < 3 { Err(anyhow!("peer disconnected")) } else { Ok(calls.get()) }
        };
        let long = Duration::from_secs(60);
        // 前两次失败、第三次成功
        assert_eq!(retrying(3, long, &|| false, &mut flaky).unwrap(), 3);
        // 次数用完：报最后一次的错误
        calls.set(0);
        assert!(retrying(2, long, &|| false, &mut flaky).is_err());
        assert_eq!(calls.get(), 2);
        // 取消了、或者时间用完：不再试
        calls.set(0);
        assert!(retrying(3, long, &|| true, &mut flaky).is_err());
        assert_eq!(calls.get(), 1);
        calls.set(0);
        assert!(retrying(3, Duration::ZERO, &|| false, &mut flaky).is_err());
        assert_eq!(calls.get(), 1);
        // 一次就成功：不多试
        let mut n = 0;
        assert_eq!(retrying(3, long, &|| false, || { n += 1; Ok(n) }).unwrap(), 1);
    }

    /// 推送服务器的地址按 Happy Eyeballs 连接：IPv6 被悄悄丢弃时不用等它超时；失败了马上试下一个；
    /// 到时间、取消了就结束。
    #[test]
    fn connect_races_addresses() {
        use std::io;
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let order = super::super::interleave(&[a("[2001:db8::1]:443"), a("[2001:db8::2]:443"), a("192.0.2.1:443")]);
        fn v6_dropped(a: &SocketAddr, t: Duration) -> io::Result<SocketAddr> {
            if a.is_ipv6() {
                std::thread::sleep(t);
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(*a)
        }
        fn ok(a: &SocketAddr, _: Duration) -> io::Result<SocketAddr> {
            Ok(*a)
        }
        fn refused(_: &SocketAddr, _: Duration) -> io::Result<SocketAddr> {
            Err(io::ErrorKind::ConnectionRefused.into())
        }
        fn hang(_: &SocketAddr, t: Duration) -> io::Result<SocketAddr> {
            std::thread::sleep(t);
            Err(io::ErrorKind::TimedOut.into())
        }
        let wait = Duration::from_secs(8);
        let started = Instant::now();
        assert_eq!(race("ws.example", &order, wait, Duration::from_millis(100), &|| false, v6_dropped).unwrap(), a("192.0.2.1:443"));
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        // 首选的地址连得上：就用它
        assert_eq!(race("ws.example", &order, wait, Duration::from_secs(5), &|| false, ok).unwrap(), order[0]);
        // 都被拒绝：不等间隔，马上一个接一个试完，报最后一个的错误
        let started = Instant::now();
        let e = race("ws.example", &order, wait, Duration::from_secs(5), &|| false, refused).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        assert!(format!("{e:#}").contains("无法连接 ws.example（[2001:db8::2]:443）"), "{e:#}");
        // 都没有结果：到时间就结束
        let started = Instant::now();
        let e = race("ws.example", &order, Duration::from_millis(300), Duration::from_millis(50), &|| false, hang).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        assert!(format!("{e:#}").contains("无法连接 ws.example"), "{e:#}");
        // 取消了：不再发起连接
        let e = race("ws.example", &order, wait, Duration::from_millis(50), &|| true, hang).unwrap_err();
        assert!(format!("{e:#}").contains("已取消"), "{e:#}");
        assert!(race("ws.example", &[], wait, Duration::from_millis(50), &|| false, ok).is_err());
    }

    #[test]
    fn cancelled_run_stops_before_requests() {
        let started = Instant::now();
        let err = run("dnscheck.tools", &all_source_names(), None, &Judge::default(), &|_| {}, &|| true).unwrap_err();
        assert!(format!("{err:#}").contains("已取消"), "{err:#}");
        // 没有发出任何网络请求，立即返回
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    fn msg(ip: &str, proto: &str, qname: &str, ecs: Option<&str>) -> WatchMsg {
        WatchMsg { remote_ip: ip.into(), proto: proto.into(), qname: qname.into(), client_subnet: ecs.map(Into::into) }
    }

    #[test]
    fn parses_push_message() {
        let m: WatchMsg = serde_json::from_str(
            r#"{"time":1763860000,"proto":"UDP","remoteIp":"172.70.9.1","remotePort":53211,
                "qname":"a.1f2e3d4c-NXDOMAIN.test.dnscheck.tools.","qtype":"A","isEdns0":true,"udpSize":1232,
                "clientSubnet":"198.51.100.0/24"}"#,
        )
        .unwrap();
        assert_eq!(m.remote_ip, "172.70.9.1");
        assert_eq!(m.client_subnet.as_deref(), Some("198.51.100.0/24"));
    }

    #[test]
    fn aggregates_by_resolver() {
        let id = "1f2e3d4c";
        let msgs = vec![
            msg("172.70.9.1", "UDP", "a.1F2E3D4C-nxdomain.test.dnscheck.tools.", Some("198.51.100.0/24")),
            msg("172.70.9.1", "TCP", "b.1f2e3d4c-nxdomain.test.dnscheck.tools.", Some("198.51.100.0/24")),
            msg("2001:db8::53", "udp", "1f2e3d4c.test-ipv6.dnscheck.tools.", Some("::/0")),
            msg("::ffff:203.0.113.53", "UDP", "1f2e3d4c.test.dnscheck.tools.", None),
            // 别的测试的查询
            msg("192.0.2.53", "UDP", "a.99999999-nxdomain.test.dnscheck.tools.", None),
            msg("not-an-ip", "UDP", "a.1f2e3d4c-nxdomain.test.dnscheck.tools.", None),
        ];
        let (rs, subnets, total) = aggregate(&msgs, id);
        assert_eq!(total, 4);
        assert_eq!(rs.len(), 3);
        let cf = rs.iter().find(|r| r.ip.to_string() == "172.70.9.1").unwrap();
        assert_eq!(cf.queries, 2);
        assert_eq!(cf.protos, vec!["UDP", "TCP"]);
        // IPv4 映射地址还原
        assert!(rs.iter().any(|r| r.ip.to_string() == "203.0.113.53"));
        assert_eq!(subnets, vec!["198.51.100.0/24".parse::<IpNet>().unwrap()]);
    }

    #[test]
    fn judged_report() {
        let r = DnsReport {
            resolvers: vec![
                Resolver {
                    ip: "203.0.113.53".parse().unwrap(),
                    queries: 3,
                    sources: vec![],
                    protos: vec![],
                    info: None,
                    verdict: Verdict::Leak,
                },
                Resolver {
                    ip: "198.51.100.53".parse().unwrap(),
                    queries: 1,
                    sources: vec![],
                    protos: vec![],
                    info: Some(IpInfo { asn: Some(4134), ..Default::default() }),
                    verdict: Verdict::Leak,
                },
            ],
            client_subnets: vec![ClientSubnet { subnet: "198.51.100.0/24".parse().unwrap(), info: None, verdict: Verdict::Leak }],
            egress: Some("203.0.113.7".parse().unwrap()),
            egress_info: Some(IpInfo { asn: Some(64500), ..Default::default() }),
            queries: 4,
            sources: vec![],
            lookup: SourceStatus { name: "归属查询".into(), ok: true, detail: String::new() },
        };
        let j = Judge::from_strings(&["203.0.113.0/24".to_owned()], &[]);
        let a = r.judged(&j);
        assert_eq!(a.resolvers[0].verdict, Verdict::Whitelisted);
        assert_eq!(a.resolvers[1].verdict, Verdict::Unknown, "未知解析器不算直接证据");
        assert_eq!(a.client_subnets[0].verdict, Verdict::Leak);
        assert_eq!(a.leaks(), 1);
        // 把 AS4134 加入可信
        let j = Judge::from_strings(&["203.0.113.0/24".to_owned()], &["AS4134".to_owned()]);
        let b = r.judged(&j);
        assert_eq!(b.resolvers[1].verdict, Verdict::Trusted);
        assert_eq!(b.leaks(), 1);
    }

    #[test]
    fn http_sources() {
        let j = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(HttpSource::IpApi.parse(&j(r#"{"dns":{"geo":"US - Google","ip":"74.125.0.1"},"edns":{}}"#)), vec![ip("74.125.0.1")]);
        assert_eq!(HttpSource::Every1Dns.parse(&j(r#"{"ip":"1.0.0.9","protocol":"udp"}"#)), vec![ip("1.0.0.9")]);
        assert_eq!(HttpSource::Fastly.parse(&j(r#"{"dns_resolver_info":{"ip":"2001:db8::53"}}"#)), vec![ip("2001:db8::53")]);
        assert_eq!(
            HttpSource::Surfshark.parse(&j(r#"{"0":{"IP":"198.51.100.1"},"1":{"IP":"198.51.100.2"},"x":{}}"#)),
            vec![ip("198.51.100.1"), ip("198.51.100.2")]
        );
        assert_eq!(HttpSource::IpLeak.parse(&j(r#"{"ip":{"203.0.113.9":3,"bogus":1}}"#)), vec![ip("203.0.113.9")]);
        assert_eq!(
            HttpSource::BrowserLeaks.parse(&j(r#"{"192.0.2.53":["US","X"],"192.0.2.54":[]}"#)),
            vec![ip("192.0.2.53")]
        );
        assert!(HttpSource::IpApi.parse(&j("[]")).is_empty());
        for s in HttpSource::ALL {
            assert_eq!(HttpSource::from_name(s.name()), Some(s));
            let (url, next) = (s.url("abc", 1), s.url("abc", 2));
            assert!(url.starts_with("http") && url.is_ascii(), "{url}");
            assert_ne!(url, next, "每次都是新的子域名");
        }
        // 重试时沿用同一个会话
        assert_eq!(HttpSource::IpLeak.url("abc", 2), "https://abc-2.ipleak.net/dnsdetection/");
        let l = random_label(40);
        assert_eq!(l.len(), 40);
        assert!(l.as_bytes()[0].is_ascii_lowercase());
        assert!(l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
    }

    #[test]
    fn names() {
        let n = query_names("dnscheck.tools", "abc");
        assert_eq!(n[0], "a.abc-nxdomain.test.dnscheck.tools");
        assert!(n.contains(&"abc.test-ipv6.dnscheck.tools".to_owned()));
    }
}
