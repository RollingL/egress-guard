//! 网络状态快照：判断一次系统网络变化通知是不是真的改变了流量的去向。
//!
//! Windows 的 IP Helper 通知、macOS 的路由套接字消息里有不少「什么都没变」的：地址和路由的有效期刷新、
//! 跃点数调整、新地址的重复地址检测完成、只带 fe80:: 的系统接口、TUN 网卡建好几秒后补发的参数通知等。
//! 引擎收到通知后取一份快照，和上一份比较，只有下面这些内容变了才当作网络变化（先阻断、重新检测出口）：
//!
//! - 已启用的网卡（按稳定标识）和它们的可用地址（不含链路本地地址；只有链路本地地址的网卡不算）；
//! - 路由表里的网段路由：目的网段、接口、下一跳（不看跃点数和有效期；不含主机路由、组播、链路本地、回环）；
//! - 系统去公网时选用的源地址（IPv4、IPv6 各一个），能看出默认出口换了网卡。
//!
//! IPv6 设为「始终阻断」时，受控应用的 IPv6 流量本来就被拦着，比较时忽略所有 IPv6 的内容。
//! 读不到网卡列表时当作「变了」（宁可多阻断一次，不漏掉真正的变化）。

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::config::{normalize, Ipv6Mode};
use crate::leaktest::ifaces::Adapter;

/// 一条网段路由。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Route {
    pub dst: IpAddr,
    pub prefix: u8,
    /// 出接口的索引（网卡被删掉重建时会变）。
    pub ifindex: u32,
    /// 下一跳；直连（链路上）的路由为 None。
    pub gateway: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Nic {
    name: String,
    addrs: Vec<IpAddr>,
}

/// 某一时刻影响出口的网络状态。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// 网卡标识 → 名称和可用地址（排序去重；没有可用地址的网卡不在这里）。
    nics: BTreeMap<String, Nic>,
    /// 网段路由（排序去重）；None 表示本平台读不到路由表或这次读取失败。
    routes: Option<BTreeSet<Route>>,
    /// 路由里出现的接口的名称（只用来写日志，不参与比较）。
    ifnames: BTreeMap<u32, String>,
    src_v4: Option<IpAddr>,
    src_v6: Option<IpAddr>,
}

/// 地址能不能承载流量（不是链路本地、回环、未指定地址）。
fn usable(ip: &IpAddr) -> bool {
    match normalize(*ip) {
        IpAddr::V4(v) => !v.is_link_local() && !v.is_unspecified() && !v.is_loopback(),
        IpAddr::V6(v) => (v.segments()[0] & 0xffc0) != 0xfe80 && !v.is_unspecified() && !v.is_loopback(),
    }
}

/// 要比较的路由：网段路由，不含主机路由、组播、链路本地、回环、广播。
pub fn keep_route(r: &Route) -> bool {
    let full = if r.dst.is_ipv4() { 32 } else { 128 };
    if r.prefix >= full {
        return false;
    }
    match r.dst {
        IpAddr::V4(v) => !v.is_multicast() && !v.is_link_local() && !v.is_loopback() && !v.is_broadcast(),
        IpAddr::V6(v) => !v.is_multicast() && (v.segments()[0] & 0xffc0) != 0xfe80 && !v.is_loopback(),
    }
}

impl Snapshot {
    /// 按网卡列表（引擎刚列出的）读取当前状态。`adapters` 为 None（列不出网卡）时返回 None。
    pub fn take(adapters: Option<&[Adapter]>) -> Option<Snapshot> {
        let adapters = adapters?;
        let (routes, ifnames) = match platform::routes() {
            Some((routes, names)) => (Some(routes), names),
            None => (None, BTreeMap::new()),
        };
        Some(Snapshot::from_parts(
            nic_list(adapters, cfg!(target_os = "macos")),
            routes,
            ifnames,
            source(false),
            source(true),
        ))
    }

    /// 由各部分组成快照（会过滤掉不比较的地址和路由）。测试也用它构造快照。
    pub fn from_parts(
        nics: Vec<(String, String, Vec<IpAddr>)>,
        routes: Option<Vec<Route>>,
        ifnames: BTreeMap<u32, String>,
        src_v4: Option<IpAddr>,
        src_v6: Option<IpAddr>,
    ) -> Snapshot {
        let mut map = BTreeMap::new();
        for (id, name, addrs) in nics {
            let mut addrs: Vec<IpAddr> = addrs.into_iter().map(normalize).filter(usable).collect();
            addrs.sort();
            addrs.dedup();
            if !addrs.is_empty() {
                map.entry(id).or_insert(Nic { name, addrs: Vec::new() }).addrs.extend(addrs);
            }
        }
        for n in map.values_mut() {
            n.addrs.sort();
            n.addrs.dedup();
        }
        Snapshot {
            nics: map,
            routes: routes.map(|v| v.into_iter().filter(keep_route).collect()),
            ifnames,
            src_v4: src_v4.filter(usable),
            src_v6: src_v6.filter(usable),
        }
    }

    fn ifname(&self, other: &Snapshot, index: u32) -> String {
        self.ifnames
            .get(&index)
            .or_else(|| other.ifnames.get(&index))
            .filter(|n| !n.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("#{index}"))
    }

    /// 和 `newer` 相比，影响出口的内容有没有变；变了时返回给人看的说明，没变返回 None。
    pub fn diff(&self, newer: &Snapshot, ipv6: Ipv6Mode) -> Option<String> {
        let v6 = ipv6 != Ipv6Mode::Block;
        let keep = |ip: &IpAddr| v6 || ip.is_ipv4();
        let addrs = |n: &Nic| n.addrs.iter().copied().filter(|a| keep(a)).collect::<Vec<_>>();
        let list = |v: &[IpAddr]| v.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("、");
        let mut out: Vec<String> = Vec::new();

        let ids: BTreeSet<&String> = self.nics.keys().chain(newer.nics.keys()).collect();
        for id in ids {
            let a = self.nics.get(id).map(|n| (n, addrs(n))).filter(|(_, v)| !v.is_empty());
            let b = newer.nics.get(id).map(|n| (n, addrs(n))).filter(|(_, v)| !v.is_empty());
            match (a, b) {
                (Some((n, _)), None) => out.push(format!("网卡 {} 断开或没有了地址", n.name)),
                (None, Some((n, v))) => out.push(format!("新网卡 {}（{}）", n.name, list(&v))),
                (Some((_, va)), Some((n, vb))) if va != vb => {
                    let added: Vec<IpAddr> = vb.iter().copied().filter(|x| !va.contains(x)).collect();
                    let gone: Vec<IpAddr> = va.iter().copied().filter(|x| !vb.contains(x)).collect();
                    let mut s = format!("网卡 {} 地址变化", n.name);
                    if !added.is_empty() {
                        s += &format!("，新增 {}", list(&added));
                    }
                    if !gone.is_empty() {
                        s += &format!("，去掉 {}", list(&gone));
                    }
                    out.push(s);
                }
                _ => {}
            }
        }

        match (&self.routes, &newer.routes) {
            // 大多数通知前后路由表完全一样：整表相等就不必按地址族筛选、求差集
            (Some(ra), Some(rb)) if ra == rb => {}
            (Some(ra), Some(rb)) => {
                let ra: BTreeSet<&Route> = ra.iter().filter(|r| keep(&r.dst)).collect();
                let rb: BTreeSet<&Route> = rb.iter().filter(|r| keep(&r.dst)).collect();
                let show = |set: Vec<&&Route>| {
                    let mut s = set
                        .iter()
                        .take(2)
                        .map(|r| {
                            let via = r.gateway.map(|g| format!(" 经 {g}")).unwrap_or_default();
                            format!("{}/{} → {}{via}", r.dst, r.prefix, self.ifname(newer, r.ifindex))
                        })
                        .collect::<Vec<_>>()
                        .join("、");
                    if set.len() > 2 {
                        s += " 等";
                    }
                    s
                };
                let added: Vec<&&Route> = rb.difference(&ra).collect();
                let gone: Vec<&&Route> = ra.difference(&rb).collect();
                if !added.is_empty() {
                    out.push(format!("新增 {} 条路由（{}）", added.len(), show(added)));
                }
                if !gone.is_empty() {
                    out.push(format!("删除 {} 条路由（{}）", gone.len(), show(gone)));
                }
            }
            (None, None) => {}
            (Some(_), None) => out.push("这次没能读取路由表".into()),
            (None, Some(_)) => out.push("路由表重新可以读取".into()),
        }

        let src = |name: &str, a: Option<IpAddr>, b: Option<IpAddr>, out: &mut Vec<String>| {
            if a != b {
                let f = |x: Option<IpAddr>| x.map_or_else(|| "无".to_owned(), |x| x.to_string());
                out.push(format!("{name}去公网的源地址 {} → {}", f(a), f(b)));
            }
        };
        src("IPv4 ", self.src_v4, newer.src_v4, &mut out);
        if v6 {
            src("IPv6 ", self.src_v6, newer.src_v6, &mut out);
        }

        if out.is_empty() {
            return None;
        }
        let more = out.len().saturating_sub(4);
        out.truncate(4);
        let mut s = out.join("；");
        if more > 0 {
            s += &format!("；另有 {more} 项");
        }
        Some(s)
    }
}

/// 两份快照之间有没有影响出口的变化。任一份读取失败（None）都算变了。
pub fn changed(old: Option<&Snapshot>, new: Option<&Snapshot>, ipv6: Ipv6Mode) -> Option<String> {
    match (old, new) {
        (Some(a), Some(b)) => a.diff(b, ipv6),
        (_, None) => Some("无法读取当前的网卡列表".into()),
        (None, Some(_)) => Some("之前没有网络状态记录".into()),
    }
}

/// 参与比较的网卡（标识、名称、地址）。`skip_ignored`（macOS）：跳过 AirDrop、低延迟 Wi-Fi 等
/// 不关心的接口（见 [`ignored_interface`]）：它们频繁开关、换地址，与出口无关，路由里同样跳过。
fn nic_list(adapters: &[Adapter], skip_ignored: bool) -> Vec<(String, String, Vec<IpAddr>)> {
    adapters
        .iter()
        .filter(|a| !(skip_ignored && ignored_interface(&a.name)))
        .map(|a| (a.id.clone(), a.name.clone(), a.addrs.clone()))
        .collect()
}

/// 系统去公网时选用的源地址：UDP 套接字 connect 一个固定的公网地址，只查路由表、不发数据包。
fn source(v6: bool) -> Option<IpAddr> {
    let (bind, target) = if v6 { ("[::]:0", "[2001:4860:4860::8888]:443") } else { ("0.0.0.0:0", "8.8.8.8:443") };
    let s = std::net::UdpSocket::bind(bind).ok()?;
    s.connect(target).ok()?;
    Some(s.local_addr().ok()?.ip())
}

/// 不关心的接口（macOS：AirDrop、低延迟 Wi-Fi、个人热点、网桥、IPv6 过渡隧道等），频繁开关，与出口无关。
pub fn ignored_interface(name: &str) -> bool {
    ["awdl", "llw", "anpi", "ap", "bridge", "gif", "stf"].iter().any(|p| name.starts_with(p))
}

/// 解析 macOS `sysctl(NET_RT_DUMP)` 的结果：一串 rt_msghdr，每条后面跟着 rtm_addrs 指明的地址。
/// 只保留启用的网段路由（不含主机路由、ARP/邻居表项、按目的地克隆的路由、组播和广播路由）。
/// 同时返回查过的接口名称：每个接口只查一次（macOS 上每查一次名称都要把全部网卡列一遍）。
#[cfg(any(test, target_os = "macos"))]
pub fn parse_rt_dump(buf: &[u8], if_name: impl Fn(u32) -> String) -> (Vec<Route>, BTreeMap<u32, String>) {
    /// rt_msghdr 的长度（macOS：12 个字段 + 14 个 u32 的 rt_metrics）。
    const HDR: usize = 92;
    const RTF_UP: i32 = 0x1;
    const SKIP: i32 = 0x4 /* HOST */ | 0x400 /* LLINFO */ | 0x20000 /* WASCLONED */ | 0x400000 /* BROADCAST */ | 0x800000 /* MULTICAST */;
    const RTA_DST: i32 = 0x1;
    const RTA_GATEWAY: i32 = 0x2;
    const RTA_NETMASK: i32 = 0x4;

    let u16_at = |b: &[u8], o: usize| u16::from_ne_bytes([b[o], b[o + 1]]);
    let i32_at = |b: &[u8], o: usize| i32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let mut out = Vec::new();
    let mut names: BTreeMap<u32, String> = BTreeMap::new();
    let mut off = 0;
    while off + 4 <= buf.len() {
        let len = u16_at(buf, off) as usize;
        if len < HDR || off + len > buf.len() {
            break;
        }
        let m = &buf[off..off + len];
        off += len;
        let (index, flags, addrs) = (u16_at(m, 4) as u32, i32_at(m, 8), i32_at(m, 12));
        if flags & RTF_UP == 0 || flags & SKIP != 0 {
            continue;
        }
        // 地址依次排列，每个按 4 字节对齐；长度为 0 的占 4 字节
        let (mut dst, mut gw, mut mask): (Option<IpAddr>, Option<IpAddr>, Option<&[u8]>) = (None, None, None);
        let mut p = HDR;
        for bit in 0..8 {
            if addrs & (1 << bit) == 0 {
                continue;
            }
            if p >= m.len() {
                break;
            }
            let sa_len = m[p] as usize;
            let sa = &m[p..(p + sa_len.max(1)).min(m.len())];
            match 1 << bit {
                RTA_DST => dst = sockaddr_ip(sa),
                RTA_GATEWAY => gw = sockaddr_ip(sa),
                RTA_NETMASK => mask = Some(sa),
                _ => {}
            }
            p += if sa_len == 0 { 4 } else { (sa_len + 3) & !3 };
        }
        let Some(dst) = dst else { continue };
        // 子网掩码：地址部分从第 4（IPv4）或第 8（IPv6）字节开始，sa_len 之后的字节都是 0；
        // 没有掩码（RTA_NETMASK 没设）的网段路由按全 0 处理
        let start = if dst.is_ipv4() { 4 } else { 8 };
        let bytes = if dst.is_ipv4() { 4 } else { 16 };
        let mut prefix = 0u8;
        if let Some(mask) = mask {
            for i in 0..bytes {
                let b = mask.get(start + i).copied().unwrap_or(0);
                prefix += b.leading_ones() as u8;
                if b != 0xff {
                    break;
                }
            }
        }
        let name = names.entry(index).or_insert_with(|| if_name(index));
        if ignored_interface(name) {
            continue;
        }
        out.push(Route { dst, prefix, ifindex: index, gateway: gw.filter(|g| !g.is_unspecified()) });
    }
    (out, names)
}

/// sockaddr_in / sockaddr_in6 里的地址；其他类型（AF_LINK 等）为 None。
#[cfg(any(test, target_os = "macos"))]
fn sockaddr_ip(sa: &[u8]) -> Option<IpAddr> {
    const AF_INET: u8 = 2;
    const AF_INET6: u8 = 30;
    match sa.get(1).copied() {
        Some(AF_INET) if sa.len() >= 8 => Some(IpAddr::from([sa[4], sa[5], sa[6], sa[7]])),
        Some(AF_INET6) if sa.len() >= 24 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&sa[8..24]);
            // 链路本地地址在内核里第 2–3 字节嵌着接口索引（KAME 写法），去掉
            if a[0] == 0xfe && (a[1] & 0xc0) == 0x80 {
                a[2] = 0;
                a[3] = 0;
            }
            Some(IpAddr::from(a))
        }
        _ => None,
    }
}

#[cfg(windows)]
mod platform {
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    use windows::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias, FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2,
    };
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

    use super::Route;

    fn ip(sa: &SOCKADDR_INET) -> Option<IpAddr> {
        // SAFETY: 按 si_family 读取联合体中对应的成员
        unsafe {
            if sa.si_family == AF_INET {
                Some(IpAddr::from(u32::from_be(sa.Ipv4.sin_addr.S_un.S_addr).to_be_bytes()))
            } else if sa.si_family == AF_INET6 {
                Some(IpAddr::from(sa.Ipv6.sin6_addr.u.Byte))
            } else {
                None
            }
        }
    }

    /// 路由表（IPv4 + IPv6）和路由里出现的接口的名称；读取失败时为 None。
    pub fn routes() -> Option<(Vec<Route>, BTreeMap<u32, String>)> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        // SAFETY: 系统分配的表在 FreeMibTable 之前一直有效；只读取前 NumEntries 行
        unsafe {
            if GetIpForwardTable2(AF_UNSPEC, &mut table).is_err() || table.is_null() {
                return None;
            }
            let n = (*table).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
            let out: Vec<Route> = rows
                .iter()
                .filter_map(|r| {
                    Some(Route {
                        dst: ip(&r.DestinationPrefix.Prefix)?,
                        prefix: r.DestinationPrefix.PrefixLength,
                        ifindex: r.InterfaceIndex,
                        gateway: ip(&r.NextHop).filter(|g| !g.is_unspecified()),
                    })
                })
                .collect();
            FreeMibTable(table as *const _);
            let mut names = BTreeMap::new();
            for r in &out {
                names.entry(r.ifindex).or_insert_with(|| if_name(r.ifindex));
            }
            Some((out, names))
        }
    }

    /// 接口的友好名称（「以太网」「Meta」等）；查不到时为空。
    pub fn if_name(index: u32) -> String {
        let mut luid = NET_LUID_LH::default();
        let mut buf = [0u16; 257];
        // SAFETY: 输出缓冲区由调用方提供，长度随参数传入
        unsafe {
            if ConvertInterfaceIndexToLuid(index, &mut luid).is_err() || ConvertInterfaceLuidToAlias(&luid, &mut buf).is_err() {
                return String::new();
            }
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::collections::BTreeMap;

    use super::Route;

    /// 路由表（sysctl NET_RT_DUMP）和路由里出现的接口的名称；读取失败时为 None。
    pub fn routes() -> Option<(Vec<Route>, BTreeMap<u32, String>)> {
        let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_DUMP, 0];
        let mut len: libc::size_t = 0;
        // SAFETY: 先问长度，再按长度（留出余量）读取；两次之间路由表变大时重试
        unsafe {
            if libc::sysctl(mib.as_mut_ptr(), 6, std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0) != 0 {
                return None;
            }
            for _ in 0..3 {
                let mut buf = vec![0u8; len + len / 4 + 4096];
                let mut got = buf.len();
                if libc::sysctl(mib.as_mut_ptr(), 6, buf.as_mut_ptr().cast(), &mut got, std::ptr::null_mut(), 0) == 0 {
                    buf.truncate(got);
                    return Some(super::parse_rt_dump(&buf, if_name));
                }
                if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOMEM) {
                    return None;
                }
                len = buf.len() * 2;
            }
        }
        None
    }

    pub fn if_name(index: u32) -> String {
        let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: 缓冲区长度为 IF_NAMESIZE；返回的指针指向 buf
        let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
        if p.is_null() {
            return String::new();
        }
        unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned()
    }
}

/// 其他平台（只用于开发）：没有路由表，只比较网卡地址和源地址。
#[cfg(not(any(windows, target_os = "macos")))]
mod platform {
    use std::collections::BTreeMap;

    use super::Route;

    pub fn routes() -> Option<(Vec<Route>, BTreeMap<u32, String>)> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn route(dst: &str, prefix: u8, ifindex: u32, gw: Option<&str>) -> Route {
        Route { dst: ip(dst), prefix, ifindex, gateway: gw.map(ip) }
    }

    fn nic(id: &str, addrs: &[&str]) -> (String, String, Vec<IpAddr>) {
        (id.into(), id.into(), addrs.iter().map(|a| ip(a)).collect())
    }

    fn base() -> Snapshot {
        Snapshot::from_parts(
            vec![nic("WLAN", &["192.168.1.5", "fe80::1", "2001:db8::5"]), nic("Meta", &["198.18.0.1", "fdfe:dcba:9876::1"])],
            Some(vec![
                route("0.0.0.0", 0, 7, Some("192.168.1.1")),
                route("0.0.0.0", 1, 9, Some("198.18.0.2")),
                route("128.0.0.0", 1, 9, Some("198.18.0.2")),
                route("192.168.1.0", 24, 7, None),
                route("::", 0, 7, Some("fe80::1")),
            ]),
            BTreeMap::from([(7, "WLAN".into()), (9, "Meta".into())]),
            Some(ip("198.18.0.1")),
            Some(ip("2001:db8::5")),
        )
    }

    /// 只在不比较的部分有变化：链路本地地址、主机路由、组播路由、只有 fe80 的接口出现或消失。
    #[test]
    fn noise_is_not_a_change() {
        let a = base();
        let mut parts = vec![
            nic("WLAN", &["2001:db8::5", "192.168.1.5", "192.168.1.5", "fe80::99"]),
            nic("Meta", &["fdfe:dcba:9876::1", "198.18.0.1"]),
            nic("utun3", &["fe80::abcd"]), // 系统自带接口，只有链路本地地址
        ];
        parts.push(nic("Teredo", &[]));
        let b = Snapshot::from_parts(
            parts,
            Some(vec![
                route("0.0.0.0", 0, 7, Some("192.168.1.1")),
                route("0.0.0.0", 1, 9, Some("198.18.0.2")),
                route("128.0.0.0", 1, 9, Some("198.18.0.2")),
                route("192.168.1.0", 24, 7, None),
                route("::", 0, 7, Some("fe80::1")),
                route("192.168.1.5", 32, 7, None),   // 主机路由
                route("224.0.0.0", 4, 7, None),      // 组播
                route("fe80::", 64, 9, None),        // 链路本地网段
                route("ff00::", 8, 9, None),
                route("169.254.0.0", 16, 7, None),
            ]),
            BTreeMap::new(),
            Some(ip("198.18.0.1")),
            Some(ip("2001:db8::5")),
        );
        for mode in [Ipv6Mode::Block, Ipv6Mode::Check, Ipv6Mode::Off] {
            assert_eq!(a.diff(&b, mode), None, "{mode:?}");
            assert_eq!(b.diff(&a, mode), None, "{mode:?}");
        }
    }

    #[test]
    fn real_changes_are_reported() {
        let a = base();
        // TUN 网卡消失：网卡、路由、源地址都变
        let gone = Snapshot::from_parts(
            vec![nic("WLAN", &["192.168.1.5", "2001:db8::5"])],
            Some(vec![route("0.0.0.0", 0, 7, Some("192.168.1.1")), route("192.168.1.0", 24, 7, None), route("::", 0, 7, Some("fe80::1"))]),
            BTreeMap::new(),
            Some(ip("192.168.1.5")),
            Some(ip("2001:db8::5")),
        );
        let d = a.diff(&gone, Ipv6Mode::Block).unwrap();
        assert!(d.contains("网卡 Meta 断开"), "{d}");
        assert!(d.contains("删除 2 条路由") && d.contains("0.0.0.0/1 → Meta 经 198.18.0.2"), "{d}");
        assert!(d.contains("IPv4 去公网的源地址 198.18.0.1 → 192.168.1.5"), "{d}");
        // 只换了下一跳（同一块网卡换了网关）
        let mut parts = a.clone();
        parts.routes = Some(
            a.routes.clone().unwrap().into_iter().map(|mut r| {
                if r.prefix == 0 && r.dst.is_ipv4() {
                    r.gateway = Some(ip("192.168.1.254"));
                }
                r
            }).collect(),
        );
        let d = a.diff(&parts, Ipv6Mode::Block).unwrap();
        assert!(d.contains("新增 1 条路由") && d.contains("删除 1 条路由"), "{d}");
        // 网卡换地址
        let mut b = a.clone();
        b.nics.get_mut("WLAN").unwrap().addrs = vec![ip("192.168.1.6"), ip("2001:db8::5")];
        let d = a.diff(&b, Ipv6Mode::Block).unwrap();
        assert!(d.contains("网卡 WLAN 地址变化，新增 192.168.1.6，去掉 192.168.1.5"), "{d}");
    }

    /// IPv6 设为始终阻断：IPv6 地址、路由、源地址的变化都不算；检测 IPv6 / 不处理 IPv6 时算。
    #[test]
    fn ipv6_changes_only_matter_when_ipv6_is_not_blocked() {
        let a = base();
        let mut b = a.clone();
        b.nics.get_mut("WLAN").unwrap().addrs = vec![ip("192.168.1.5"), ip("2001:db8::77")];
        b.routes.as_mut().unwrap().insert(route("2000::", 3, 9, Some("fdfe:dcba:9876::2")));
        b.src_v6 = Some(ip("2001:db8::77"));
        assert_eq!(a.diff(&b, Ipv6Mode::Block), None);
        let d = a.diff(&b, Ipv6Mode::Check).unwrap();
        assert!(d.contains("2001:db8::77") && d.contains("新增 1 条路由") && d.contains("IPv6 去公网的源地址"), "{d}");
        assert!(a.diff(&b, Ipv6Mode::Off).is_some());
        // 只有 IPv6 地址的网卡出现：始终阻断时不算
        let mut c = a.clone();
        c.nics.insert("v6only".into(), Nic { name: "v6only".into(), addrs: vec![ip("2001:db8:1::1")] });
        assert_eq!(a.diff(&c, Ipv6Mode::Block), None);
        assert!(a.diff(&c, Ipv6Mode::Check).unwrap().contains("新网卡 v6only"));
    }

    #[test]
    fn unreadable_state_counts_as_change() {
        let a = base();
        assert!(changed(Some(&a), None, Ipv6Mode::Block).is_some());
        assert!(changed(None, Some(&a), Ipv6Mode::Block).is_some());
        assert_eq!(changed(Some(&a), Some(&a.clone()), Ipv6Mode::Block), None);
        let mut b = a.clone();
        b.routes = None;
        assert!(a.diff(&b, Ipv6Mode::Block).unwrap().contains("路由表"));
    }

    #[test]
    fn long_descriptions_are_cut() {
        let a = Snapshot::default();
        let b = Snapshot::from_parts(
            (0..6).map(|i| nic(&format!("n{i}"), &[&format!("10.0.{i}.1")])).collect(),
            None,
            BTreeMap::new(),
            None,
            None,
        );
        let d = a.diff(&b, Ipv6Mode::Block).unwrap();
        assert_eq!(d.matches("新网卡").count(), 4, "{d}");
        assert!(d.ends_with("另有 2 项"), "{d}");
    }

    /// 按 macOS 的格式拼出 sysctl(NET_RT_DUMP) 的结果再解析。
    #[test]
    fn parses_macos_route_dump() {
        fn msg(index: u16, flags: i32, addrs: &[(i32, Vec<u8>)]) -> Vec<u8> {
            let mut m = vec![0u8; 92];
            m[2] = 5;
            m[3] = 4; // RTM_GET
            m[4..6].copy_from_slice(&index.to_ne_bytes());
            m[8..12].copy_from_slice(&flags.to_ne_bytes());
            let bits = addrs.iter().fold(0, |b, (bit, _)| b | bit);
            m[12..16].copy_from_slice(&bits.to_ne_bytes());
            for (_, sa) in addrs {
                m.extend_from_slice(sa);
                while !m.len().is_multiple_of(4) {
                    m.push(0);
                }
                if sa.is_empty() {
                    m.extend_from_slice(&[0; 4]);
                }
            }
            let len = m.len() as u16;
            m[0..2].copy_from_slice(&len.to_ne_bytes());
            m
        }
        fn sin(a: [u8; 4]) -> Vec<u8> {
            let mut v = vec![16, 2, 0, 0];
            v.extend_from_slice(&a);
            v.extend_from_slice(&[0; 8]);
            v
        }
        fn sin6(a: &str) -> Vec<u8> {
            let ip: std::net::Ipv6Addr = a.parse().unwrap();
            let mut v = vec![28, 30, 0, 0, 0, 0, 0, 0];
            v.extend_from_slice(&ip.octets());
            v.extend_from_slice(&[0; 4]);
            v
        }
        let link = vec![20, 18, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        const UP: i32 = 0x1;
        const GW: i32 = 0x2;
        const STATIC: i32 = 0x800;
        let mut buf = Vec::new();
        // default → 192.168.64.1 on en0（掩码长度为 0）
        buf.extend(msg(7, UP | GW | STATIC, &[(1, sin([0, 0, 0, 0])), (2, sin([192, 168, 64, 1])), (4, vec![])]));
        // 128.0/1 → utun4（紧凑掩码：sa_len 5，只带第一个字节）
        buf.extend(msg(12, UP | GW | STATIC, &[(1, sin([128, 0, 0, 0])), (2, sin([198, 18, 0, 1])), (4, vec![5, 0, 0, 0, 0x80])]));
        // 192.168.64/24 直连（网关是 AF_LINK）
        buf.extend(msg(7, UP, &[(1, sin([192, 168, 64, 0])), (2, link.clone()), (4, vec![7, 0, 0, 0, 255, 255, 255])]));
        // 主机路由、ARP 表项、克隆路由、组播、没启用：都跳过
        buf.extend(msg(7, UP | 0x4, &[(1, sin([192, 168, 64, 13])), (2, link.clone())]));
        buf.extend(msg(7, UP | 0x4 | 0x400, &[(1, sin([192, 168, 64, 1])), (2, link.clone())]));
        buf.extend(msg(12, UP | 0x4 | 0x20000, &[(1, sin([1, 1, 1, 1])), (2, sin([198, 18, 0, 1]))]));
        buf.extend(msg(7, UP | 0x800000, &[(1, sin([224, 0, 0, 0])), (2, link.clone()), (4, vec![5, 0, 0, 0, 0xf0])]));
        buf.extend(msg(7, 0, &[(1, sin([10, 0, 0, 0])), (2, link.clone()), (4, vec![5, 0, 0, 0, 0xff])]));
        // AirDrop 接口上的路由：跳过
        buf.extend(msg(20, UP, &[(1, sin6("fd00::")), (2, link.clone()), (4, sin6("ffff:ffff:ffff:ffff::"))]));
        // IPv6：fdfe:dcba:9876::/126 → utun4；fe80::%utun4/64（内核嵌入了接口索引）
        buf.extend(msg(12, UP, &[(1, sin6("fdfe:dcba:9876::")), (2, link.clone()), (4, sin6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffc"))]));
        buf.extend(msg(12, UP, &[(1, sin6("fe80:c::")), (2, link.clone()), (4, sin6("ffff:ffff:ffff:ffff::"))]));
        let lookups = std::cell::Cell::new(0);
        let names = |i: u32| {
            lookups.set(lookups.get() + 1);
            match i {
                7 => "en0".to_owned(),
                12 => "utun4".to_owned(),
                20 => "awdl0".to_owned(),
                _ => String::new(),
            }
        };
        let (got, seen) = parse_rt_dump(&buf, names);
        // 每个接口只查一次名称，查到的名称一并返回（写日志用）
        assert_eq!(lookups.get(), 3);
        assert_eq!(seen.get(&12).map(String::as_str), Some("utun4"));
        assert_eq!(
            got,
            vec![
                route("0.0.0.0", 0, 7, Some("192.168.64.1")),
                route("128.0.0.0", 1, 12, Some("198.18.0.1")),
                route("192.168.64.0", 24, 7, None),
                route("fdfe:dcba:9876::", 126, 12, None),
                route("fe80::", 64, 12, None),
            ]
        );
        // 链路本地网段不参与比较
        let kept: Vec<_> = got.into_iter().filter(keep_route).collect();
        assert_eq!(kept.len(), 4);
        // 截断的数据不会越界
        assert!(parse_rt_dump(&buf[..50], names).0.is_empty());
    }

    /// macOS：AirDrop、低延迟 Wi-Fi 等接口不参与比较（它们的路由本来就跳过），其他平台照常列入。
    #[test]
    fn ignored_interfaces_are_not_compared() {
        let a = |name: &str, id: &str, addr: &str| Adapter {
            name: name.into(),
            id: id.into(),
            description: String::new(),
            if_type: 0,
            addrs: vec![addr.parse().unwrap()],
        };
        let list = [a("en0", "4", "192.168.1.5"), a("awdl0", "11", "fd00::1"), a("llw0", "12", "fd00::2"), a("utun4", "20", "10.8.0.2")];
        let ids = |skip| nic_list(&list, skip).into_iter().map(|n| n.0).collect::<Vec<_>>();
        assert_eq!(ids(true), ["4", "20"]);
        assert_eq!(ids(false), ["4", "11", "12", "20"]);
        // AirDrop 接口换了地址：不算变化
        let snap = |extra: &str| {
            let mut l = list.to_vec();
            l[1].addrs = vec![extra.parse().unwrap()];
            Snapshot::from_parts(nic_list(&l, true), None, BTreeMap::new(), None, None)
        };
        assert_eq!(changed(Some(&snap("fd00::1")), Some(&snap("fd00::9")), Ipv6Mode::Check), None);
    }

    /// 在本机上取两次快照：网络没变时两次相同（这台机器的网络在测试期间应当是稳定的）。
    #[test]
    fn snapshot_of_this_machine_is_stable() {
        let adapters = crate::leaktest::ifaces::try_adapters();
        let a = Snapshot::take(adapters.as_deref());
        let b = Snapshot::take(adapters.as_deref());
        assert!(a.is_some());
        assert_eq!(changed(a.as_ref(), b.as_ref(), Ipv6Mode::Check), None);
    }
}
