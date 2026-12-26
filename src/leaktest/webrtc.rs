//! WebRTC 泄露测试。
//!
//! 网页里的 WebRTC 会收集两类 ICE 候选地址交给对方：
//! - host：本机网卡上的地址。浏览器默认用 mDNS 名称隐藏，网页获得摄像头/麦克风权限后能读到真实地址；
//! - srflx：向 STUN 服务器发绑定请求得到的公网映射地址。浏览器会从默认路由、获得权限后还会从每个网卡分别发送，
//!   所以 VPN 之外还能直连外网的网卡会暴露真实公网 IP，HTTP 代理也挡不住（STUN 走 UDP，不经过代理）。
//!
//! 这里用同样的方式在本机测一遍：列出网卡地址，从默认路由（IPv4、IPv6）和每个网卡地址分别向 STUN 服务器发送绑定请求。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use serde::Serialize;

use super::{ifaces, is_public, stun, Judge, Verdict};

/// 单个 STUN 服务器的等待时间（含一次重发）。
const PER_SERVER: Duration = Duration::from_millis(1600);
/// 最多从多少个网卡地址分别测试。
const MAX_BOUND: usize = 12;
/// 解析 STUN 服务器的域名最多等多久（各个服务器同时解析）。
const RESOLVE_WAIT: Duration = Duration::from_secs(5);

/// 一条 STUN 测试路径的结果（srflx 候选）。
#[derive(Debug, Clone, Serialize)]
pub struct StunPath {
    /// 网卡名称；None 表示默认路由（不指定本地地址，与浏览器未获权限时一致）。
    pub iface: Option<String>,
    /// 绑定的本地地址；默认路由时为 0.0.0.0 / ::。
    pub local: IpAddr,
    /// STUN 服务器看到的公网地址。
    pub mapped: Option<SocketAddr>,
    /// 给出结果的 STUN 服务器。
    pub server: Option<String>,
    /// 问过几个 STUN 服务器。0 表示没有可用的服务器（域名都解析不了），等于没有测。
    pub tried: usize,
    /// 没有结果时的原因。
    pub error: Option<String>,
    pub verdict: Verdict,
}

/// 网卡上的地址（host 候选）。
#[derive(Debug, Clone, Serialize)]
pub struct HostAddr {
    pub iface: String,
    pub ip: IpAddr,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebRtcReport {
    pub paths: Vec<StunPath>,
    pub hosts: Vec<HostAddr>,
    /// 测试时的出口 IP（由出口检测得到，用于对照）。
    pub egress: Option<IpAddr>,
    /// 无法解析的 STUN 服务器及原因。
    pub unresolved: Vec<String>,
    /// 超出上限（[`MAX_BOUND`]）没有单独测试的网卡地址（「网卡 地址」）。
    pub skipped: Vec<String>,
}

impl WebRtcReport {
    /// 按当前白名单重新判定（界面上修改白名单后立即生效）。
    pub fn judged(&self, j: &Judge) -> Self {
        let mut r = self.clone();
        for p in &mut r.paths {
            p.verdict = p.mapped.map(|m| j.mapped(m.ip())).unwrap_or(Verdict::NoResponse);
        }
        for h in &mut r.hosts {
            h.verdict = j.host(h.ip);
        }
        r
    }

    /// 会被暴露、且不在白名单内的公网 IP（去重）。
    pub fn leaked_ips(&self) -> Vec<IpAddr> {
        let mut v: Vec<IpAddr> = self.paths.iter().filter(|p| p.verdict.is_leak()).filter_map(|p| p.mapped.map(|m| m.ip())).collect();
        v.sort();
        v.dedup();
        v
    }

    /// 网卡上不在白名单的公网地址（网页获得权限时可见）。
    pub fn exposed_hosts(&self) -> usize {
        self.hosts.iter().filter(|h| h.verdict == Verdict::Exposed).count()
    }

    pub fn any_response(&self) -> bool {
        self.paths.iter().any(|p| p.mapped.is_some())
    }

    /// 至少有一条路径问过 STUN 服务器（不管有没有响应）。
    pub fn any_tried(&self) -> bool {
        self.paths.iter().any(|p| p.tried > 0)
    }
}

/// 运行测试。`servers` 为「主机:端口」列表，按顺序尝试。
/// `cancel` 返回 true 时不再发出新的探测（例如自动测试期间网络变了），已经发出的照常收尾。
pub fn run(
    servers: &[String],
    egress: Option<IpAddr>,
    judge: &Judge,
    cancel: &(dyn Fn() -> bool + Sync),
) -> WebRtcReport {
    // 解析 STUN 服务器（每个服务器每种地址族只用第一个地址）。同时解析、最多等 RESOLVE_WAIT：
    // 系统的解析器出问题时，一个一个解析要等各自的超时加起来。取消后不再解析
    let lookups: Vec<anyhow::Result<Vec<SocketAddr>>> = std::thread::scope(|sc| {
        let jobs: Vec<_> = servers.iter().map(|s| sc.spawn(move || stun::resolve(s, RESOLVE_WAIT, cancel))).collect();
        jobs.into_iter().map(|j| j.join().unwrap_or_else(|_| Err(anyhow::anyhow!("解析线程异常退出")))).collect()
    });
    let mut resolved: Vec<(String, Vec<SocketAddr>)> = Vec::new();
    let mut unresolved = Vec::new();
    for (s, found) in servers.iter().zip(lookups) {
        match found {
            Ok(addrs) => {
                let mut pick = Vec::new();
                if let Some(a) = addrs.iter().find(|a| a.is_ipv4()) {
                    pick.push(*a);
                }
                if let Some(a) = addrs.iter().find(|a| a.is_ipv6()) {
                    pick.push(*a);
                }
                resolved.push((s.clone(), pick));
            }
            Err(e) => unresolved.push(format!("{s}：{e:#}")),
        }
    }

    let all = ifaces::list();
    let hosts: Vec<HostAddr> = all
        .iter()
        .filter(|a| candidate(a.ip))
        .map(|a| HostAddr { iface: a.name.clone(), ip: a.ip, verdict: judge.host(a.ip) })
        .collect();

    // 要测的路径：默认路由 IPv4；有公网 IPv6 地址时再测默认路由 IPv6；然后是各网卡地址（见 bound_paths）
    let mut binds: Vec<(Option<String>, IpAddr)> = vec![(None, IpAddr::V4(Ipv4Addr::UNSPECIFIED))];
    if hosts.iter().any(|h| h.ip.is_ipv6() && is_public(h.ip)) {
        binds.push((None, IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    }
    let (bound, skipped) = bound_paths(&hosts, MAX_BOUND);
    binds.extend(bound.iter().map(|h| (Some(h.iface.clone()), h.ip)));
    let skipped: Vec<String> = skipped.iter().map(|h| format!("{} {}", h.iface, h.ip)).collect();
    if !skipped.is_empty() {
        log::info!("WebRTC 测试：网卡地址超过 {MAX_BOUND} 个，没有单独测试：{}", skipped.join("、"));
    }

    let paths = std::thread::scope(|s| {
        let jobs: Vec<_> = binds
            .into_iter()
            .map(|(iface, local)| {
                let resolved = &resolved;
                s.spawn(move || probe(iface, local, resolved, judge, cancel))
            })
            .collect();
        jobs.into_iter().filter_map(|j| j.join().ok()).collect()
    });

    WebRtcReport { paths, hosts, egress, unresolved, skipped }
}

/// 从哪些网卡地址分别测试：先是全部 IPv4 地址，再是每个网卡的第一个全球单播 IPv6 地址，一共最多 `max` 个。
/// 返回要测的和超出上限没有测的。
///
/// IPv6 只测全球单播地址（ULA 本来就上不了外网）；同一网卡上其余的 IPv6 地址多是隐私 / 临时地址，走同一条路，
/// 浏览器也只从其中一个发送（它们都列在网卡地址里，照样判定）。以前按网卡顺序取前 `max` 个，每个 IPv6 地址各占一个名额，
/// 排在后面的网卡（第二块网卡、USB 共享网络）的 IPv4 可能根本没测，结论却是「未发现泄露」。
fn bound_paths(hosts: &[HostAddr], max: usize) -> (Vec<&HostAddr>, Vec<&HostAddr>) {
    let mut v6_ifaces: Vec<&str> = Vec::new();
    let mut all: Vec<&HostAddr> = hosts.iter().filter(|h| h.ip.is_ipv4()).collect();
    for h in hosts.iter().filter(|h| h.ip.is_ipv6() && is_public(h.ip)) {
        if !v6_ifaces.contains(&h.iface.as_str()) {
            v6_ifaces.push(&h.iface);
            all.push(h);
        }
    }
    let skipped = all.split_off(max.min(all.len()));
    (all, skipped)
}

/// 网卡地址里浏览器会当作候选的：去掉回环、未指定、IPv4 链路本地（169.254）、IPv6 链路本地（fe80::）。
fn candidate(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !(v.is_loopback() || v.is_unspecified() || v.is_link_local()),
        IpAddr::V6(v) => !(v.is_loopback() || v.is_unspecified() || (v.segments()[0] & 0xffc0) == 0xfe80),
    }
}

fn probe(
    iface: Option<String>,
    local: IpAddr,
    servers: &[(String, Vec<SocketAddr>)],
    judge: &Judge,
    cancel: &(dyn Fn() -> bool + Sync),
) -> StunPath {
    let mut path = StunPath { iface, local, mapped: None, server: None, tried: 0, error: None, verdict: Verdict::NoResponse };
    let sock = match UdpSocket::bind(SocketAddr::new(local, 0)) {
        Ok(s) => s,
        Err(e) => {
            path.error = Some(format!("无法绑定本地地址：{e}"));
            return path;
        }
    };
    let mut last = None;
    for (name, addrs) in servers {
        for a in addrs.iter().filter(|a| a.is_ipv4() == local.is_ipv4()) {
            if cancel() {
                path.error = Some("测试已取消".into());
                return path;
            }
            path.tried += 1;
            match stun::query(&sock, *a, PER_SERVER, cancel) {
                Ok(m) => {
                    path.mapped = Some(m);
                    path.server = Some(name.clone());
                    path.verdict = judge.mapped(m.ip());
                    return path;
                }
                Err(e) => last = Some(format!("{e:#}")),
            }
        }
    }
    path.error = Some(match last {
        Some(e) if path.tried > 1 => format!("{} 个 STUN 服务器都没有结果（最后一个：{e}）", path.tried),
        Some(e) => e,
        None => if local.is_ipv4() { "没有可用的 IPv4 STUN 服务器" } else { "没有可用的 IPv6 STUN 服务器" }.to_owned(),
    });
    path
}

#[cfg(test)]
mod tests {
    use super::super::{webrtc_summary, Level};
    use super::*;

    #[test]
    fn cancelled_run_sends_nothing() {
        let r = run(&["stun.example.invalid:3478".into()], None, &Judge::default(), &|| true);
        assert!(r.unresolved.iter().all(|u| u.contains("已取消")), "{:?}", r.unresolved);
        assert!(r.paths.iter().all(|p| p.mapped.is_none()));
        assert!(!r.any_tried());
    }

    /// 服务器收到请求但不回答（代理不转发 UDP、UDP 被防泄露锁拦住时也是这样）：算问过，结论是未发现泄露；
    /// 一个可用的服务器都没有：没有问过，仍然是证据不足。
    #[test]
    fn silent_server_counts_as_tried() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut r = run(&[server.local_addr().unwrap().to_string()], None, &Judge::default(), &|| false);
        assert_eq!((r.paths[0].tried, r.paths[0].mapped), (1, None), "{:?}", r.paths[0]);
        assert!(r.paths[0].error.as_deref().is_some_and(|e| e.contains("无响应")), "{:?}", r.paths[0]);
        // 测试机器的网卡上可能有公网地址，那是另一项提醒
        r.hosts.clear();
        assert_eq!(webrtc_summary(&r), (Level::Ok, "未发现泄露：STUN 服务器都没有响应".into()));

        let mut r = run(&[], None, &Judge::default(), &|| false);
        assert!(!r.paths.is_empty() && !r.any_tried(), "{:?}", r.paths);
        r.hosts.clear();
        assert_eq!(webrtc_summary(&r).0, Level::Inconclusive);
    }

    /// 本机回环上的假 STUN 服务器：默认路由的路径拿到映射地址并按白名单判定（服务器写成 IP 时不用解析）。
    #[test]
    fn run_against_loopback_server() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            while let Ok((n, from)) = server.recv_from(&mut buf) {
                if n < 20 {
                    continue;
                }
                // 绑定成功响应，MAPPED-ADDRESS 为 203.0.113.7:4000
                let mut m = vec![0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xa4, 0x42];
                m.extend_from_slice(&buf[8..20]);
                m.extend_from_slice(&[0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x0f, 0xa0, 203, 0, 113, 7]);
                let _ = server.send_to(&m, from);
            }
        });
        let j = Judge::from_strings(&["203.0.113.0/24".to_owned()], &[]);
        let r = run(&[addr.to_string()], None, &j, &|| false);
        assert!(r.unresolved.is_empty(), "{:?}", r.unresolved);
        let p = &r.paths[0];
        assert_eq!((p.iface.as_deref(), p.mapped), (None, Some("203.0.113.7:4000".parse().unwrap())), "{p:?}");
        assert_eq!((p.verdict, p.server.as_deref()), (Verdict::Whitelisted, Some(addr.to_string().as_str())));
    }

    fn path(iface: Option<&str>, mapped: Option<&str>) -> StunPath {
        StunPath {
            iface: iface.map(Into::into),
            local: "0.0.0.0".parse().unwrap(),
            mapped: mapped.map(|m| SocketAddr::new(m.parse().unwrap(), 5000)),
            server: None,
            tried: 1,
            error: None,
            verdict: Verdict::NoResponse,
        }
    }

    #[test]
    fn judging_and_summary() {
        let r = WebRtcReport {
            paths: vec![
                path(None, Some("203.0.113.7")),
                path(Some("WLAN"), Some("198.51.100.9")),
                path(Some("以太网"), Some("198.51.100.9")),
                path(Some("VPN"), None),
            ],
            hosts: vec![
                HostAddr { iface: "WLAN".into(), ip: "192.168.1.5".parse().unwrap(), verdict: Verdict::NoResponse },
                HostAddr { iface: "WLAN".into(), ip: "2001:db8:5::1".parse().unwrap(), verdict: Verdict::NoResponse },
            ],
            egress: None,
            unresolved: vec![],
            skipped: vec![],
        };
        let j = Judge::from_strings(&["203.0.113.0/24".to_owned()], &[]);
        let r = r.judged(&j);
        assert_eq!(r.paths[0].verdict, Verdict::Whitelisted);
        assert_eq!(r.paths[1].verdict, Verdict::Leak);
        assert_eq!(r.paths[3].verdict, Verdict::NoResponse);
        assert_eq!(r.leaked_ips(), vec!["198.51.100.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(r.hosts[0].verdict, Verdict::Local);
        assert_eq!(r.exposed_hosts(), 1);
        assert!(r.any_response());
    }

    /// 网卡地址先测全部 IPv4，再测每个网卡的一个全球单播 IPv6：一块网卡上一堆隐私 IPv6 地址不会把后面网卡的 IPv4 挤掉。
    #[test]
    fn bound_paths_prefer_ipv4() {
        let h = |iface: &str, ip: &str| HostAddr { iface: iface.into(), ip: ip.parse().unwrap(), verdict: Verdict::Local };
        let hosts = vec![
            h("WLAN", "192.168.1.5"),
            h("WLAN", "2001:db8:a::1"),
            h("WLAN", "2001:db8:a::2"),
            h("WLAN", "2001:db8:a::3"),
            h("WLAN", "2001:db8:a::4"),
            h("WLAN", "fd00::5"),
            h("以太网", "2001:db8:b::1"),
            h("以太网", "10.0.0.5"),
            h("以太网", "2001:db8:b::2"),
            h("USB", "172.20.10.2"),
        ];
        let ips = |v: &[&HostAddr]| v.iter().map(|x| x.ip.to_string()).collect::<Vec<_>>();
        let (bound, skipped) = bound_paths(&hosts, 12);
        assert_eq!(ips(&bound), ["192.168.1.5", "10.0.0.5", "172.20.10.2", "2001:db8:a::1", "2001:db8:b::1"]);
        assert!(skipped.is_empty());
        // 名额不够时先保证 IPv4，没测的报出来（以前前 4 个是 WLAN 的 IPv4 和 3 个 IPv6，后两块网卡的 IPv4 都没测）
        let (bound, skipped) = bound_paths(&hosts, 4);
        assert_eq!(ips(&bound), ["192.168.1.5", "10.0.0.5", "172.20.10.2", "2001:db8:a::1"]);
        assert_eq!(ips(&skipped), ["2001:db8:b::1"]);
        let (bound, skipped) = bound_paths(&hosts, 2);
        assert_eq!((bound.len(), skipped.len()), (2, 3));
        assert!(bound_paths(&[], 12).0.is_empty());
    }

    #[test]
    fn candidates() {
        assert!(candidate("192.168.1.5".parse().unwrap()));
        assert!(candidate("2001:db8::1".parse().unwrap()));
        assert!(!candidate("169.254.1.1".parse().unwrap()));
        assert!(!candidate("fe80::1".parse().unwrap()));
        assert!(!candidate("::".parse().unwrap()));
    }
}
