//! macOS pf 规则文本生成（与运行平台无关，便于在任意平台测试）。
//!
//! 规则装入主规则集已引用的 `com.apple/*` 子锚点，不修改 `/etc/pf.conf`。
//! 全部规则带 `quick`，命中即终止评估：
//!
//! 1. 始终放行：回环（lo0）、DHCP / DHCPv6、IPv6 邻居发现与路由通告；
//! 2. 放行本工具的出口 IP 检测：检测在以 `nobody` 身份运行的子进程中进行，按套接字所属用户放行 TCP；
//! 3. 可选放行：DNS（端口 53）、局域网网段、例外地址。这些例外不建立状态（`no state`，双向各一条），
//!    所以开始阻断前已经存在的例外连接（例如局域网 SSH）不会因为缺少状态而被切断；
//! 4. 其余进出流量全部丢弃。没有状态的已有连接在下一个数据包就会被拦截。
//!
//! 开了防泄露锁时，锁的规则（[`render_lock`]）排在最前面，每条都限定在物理网卡上，并以
//! 「物理网卡上其余进出流量全部拦掉」结尾：物理网卡上的流量在这一段就有了结果，不会再走到后面
//! 全局断网的规则；其他网卡（VPN / TUN）上的流量这一段一条也不匹配，照旧由后面的规则决定。

use std::fmt::Write;

use crate::blockall::{
    lan_nets, BlockAllPolicy, DHCP_V4_CLIENT_PORT, DHCP_V4_SERVER_PORT, DHCP_V6_CLIENT_PORT, DHCP_V6_SERVER_PORT, DNS_PORT,
};
use crate::leaklock::LeakLockPolicy;

/// 规则装入的锚点。主规则集（/etc/pf.conf）里的 `anchor "com.apple/*"` 会评估它。
pub const ANCHOR: &str = "com.apple/egress-guard";

/// 运行出口 IP 检测子进程的用户。
pub const PROBE_USER: &str = "nobody";

/// 生成「始终阻断 IPv6」的规则文本：放行期间只切断 IPv6（例外与全局断网相同），IPv4 不受影响。
///
/// `probe`：这份规则只是从「始终阻断 IPv6」改为「检测 IPv6 出口」后的过渡保留，要放行本工具的出口检测
/// （与全局断网相同，按检测子进程的用户放行 TCP），否则 IPv6 出口永远验证不了。
///
/// 放行期间出去的 IPv6 立即拒绝（`block return`）而不是丢弃：程序马上得到「连不上」，改用 IPv4，
/// 不会每个连接都先等 IPv6 超时（先连 IPv6、不并行尝试的程序会因此慢上好几秒）。
pub fn render_v6(policy: &BlockAllPolicy, probe: bool) -> String {
    let mut s = String::from("# egress-guard：始终阻断 IPv6\n");
    let mut line = |l: &str| {
        s.push_str(l);
        s.push('\n');
    };
    line("pass quick on lo0 all no state");
    line(&format!(
        "pass out quick inet6 proto udp from any port {DHCP_V6_CLIENT_PORT} to any port {DHCP_V6_SERVER_PORT} no state"
    ));
    line(&format!(
        "pass in quick inet6 proto udp from any port {DHCP_V6_SERVER_PORT} to any port {DHCP_V6_CLIENT_PORT} no state"
    ));
    line("pass quick inet6 proto ipv6-icmp all icmp6-type { routersol, routeradv, neighbrsol, neighbradv } no state");
    if probe {
        line(&format!("pass out quick inet6 proto tcp from any to any user {PROBE_USER} flags S/SA keep state"));
    }
    if policy.allow_dns {
        line(&format!("pass out quick inet6 proto {{ tcp, udp }} from any to any port {DNS_PORT} no state"));
        line(&format!("pass in quick inet6 proto {{ tcp, udp }} from any port {DNS_PORT} to any no state"));
    }
    let mut nets: Vec<String> = Vec::new();
    if policy.allow_lan {
        nets.extend(lan_nets().iter().filter(|n| matches!(n, ipnet::IpNet::V6(_))).map(|n| n.to_string()));
    }
    nets.extend(policy.allow_remote.iter().filter(|n| matches!(n, ipnet::IpNet::V6(_))).map(|n| n.trunc().to_string()));
    if !nets.is_empty() {
        let list = nets.join(", ");
        line(&format!("pass out quick inet6 from any to {{ {list} }} no state"));
        line(&format!("pass in quick inet6 from {{ {list} }} to any no state"));
    }
    line("block return out quick inet6 all");
    line("block drop in quick inet6 all");
    s
}

/// 防泄露锁预先锁住的网卡编号范围：en0 … en15。pf 的规则可以写还不存在的网卡，所以之后才插上的网卡
/// （USB 网卡、iPhone USB 共享网络）一出现就已经被锁住，不用等本工具发现它、重新装规则。
pub const LOCK_STATIC: u32 = 16;

/// 防泄露锁的放行地址表（锚点内的表；规则清空后没有规则引用它，内核会自动删掉）。
pub const LOCK_TABLE: &str = "egress_guard_lock";

/// 是不是物理网卡的名字：`en` 加数字。macOS 上 Wi-Fi、有线网、USB / 雷雳网卡、iPhone USB 共享网络、
/// 蓝牙共享网络都是这一类；VPN / TUN（utun、ipsec、ppp）、AirDrop（awdl、llw）、虚拟机网桥（bridge、vmenet）
/// 和回环（lo0）不是。
pub fn is_physical(name: &str) -> bool {
    name.strip_prefix("en").is_some_and(|n| !n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// 防泄露锁要写进规则的网卡名（按编号排序、去重）：en0 … en15，加上系统里现在有的其他物理网卡
/// （编号更大的），去掉 `exclude` 里的（见 `mac::pf`：带 T2 芯片的 Mac 上连着芯片的内部网卡）。
///
/// `present` 是系统里现在有的全部网卡名。这里只收 [`is_physical`] 的名字，所以写进规则文本的
/// 一定是 `en` 加数字，不会带进别的字符。
pub fn lock_interfaces(present: &[String], exclude: &[String]) -> Vec<String> {
    let mut nums: Vec<u32> = (0..LOCK_STATIC)
        .chain(present.iter().filter(|n| is_physical(n)).filter_map(|n| n[2..].parse().ok()))
        .filter(|i| !exclude.iter().any(|x| *x == format!("en{i}")))
        .collect();
    nums.sort_unstable();
    nums.dedup();
    nums.into_iter().map(|i| format!("en{i}")).collect()
}

/// 生成防泄露锁的规则文本。`ifaces` 是要锁的网卡名（见 [`lock_interfaces`]）；为空时返回空文本。
/// `uids` 是放行账户（`allow_users`）查出来的 uid；`users_v6` 为 false 时这些账户只放行 IPv4
/// （设置里「始终阻断 IPv6」时：代理的直连也不该用真实的 IPv6 地址出去）。
///
/// 在这些网卡上：
///
/// 1. 始终放行 DHCP / DHCPv6、IPv6 邻居发现与路由通告（否则网卡拿不到地址），以及进来的
///    「目的地不可达 / 包太大」ICMP 报错（放行的连接靠它们调整包的大小，只进不出）；
/// 2. 放行名单里的远端地址（可选加上局域网），双向各一条，不建立状态：开锁之前就连着的 VPN 连接不会被切断；
/// 3. 放行这些账户的程序往外发起的 TCP / UDP 连接（pf 按套接字属于哪个账户来认，分不清具体的程序）。
///    别人从物理网卡连进来、连到这些账户的程序（例如 root 名下的远程登录）仍然被拦：
///    - TCP 不记连接（`no state`），每个包都按账户认：出去的都放行，进来的只放行带 ACK 或 RST 的
///      （已有连接的回包、对方的重置），不带 ACK 的 SYN（新连进来的连接）进不来。
///      不用 `keep state`，是因为网卡突然断开、换网（拔网线切到 Wi-Fi）、代理内核重启时，连接来不及
///      正常收尾，pf 的状态会以「已建立」留 24 小时（`tcp.established`）。系统分配本地端口是按顺序往上数的，
///      之后连同一台服务器、同一个端口的新连接一旦用到旧状态占着的端口，pf 认为序号对不上，悄悄丢掉握手包，
///      程序等满超时才报错（代理内核：`dial tcp …: i/o timeout`）。代理连自己的服务器正是这种情况；
///    - UDP 只放行往外发起的，回来的包靠状态放行（UDP 的状态不核对序号，留下旧状态也不会丢包）；
/// 4. 其余出去的流量立即拒绝（`block return`：程序马上得到「连不上」，而不是一直等到超时），
///    进来的全部丢弃。由网卡计算校验和（`ifconfig` 里带 TXCSUM）时，IPv4 的 TCP 是例外：pf 看到的包还没填校验和，
///    核对不过就不回 RST，程序要等到超时。拦还是拦住了；改成回 ICMP 也没用，内核不为 TCP 发。
///
/// 本工具的出口 IP 检测（以 `nobody` 运行）在这些网卡上同样不放行：VPN 没连上时检测不到出口，
/// 而不是用真实 IP 去问检测服务。pf 不能按程序区分，`allow_apps` 在这里不生效。
pub fn render_lock(policy: &LeakLockPolicy, ifaces: &[String], uids: &[u32], users_v6: bool) -> String {
    if ifaces.is_empty() {
        return String::new();
    }
    let mut s = String::from("# egress-guard：防泄露锁，这些网卡上只放行名单里的地址\n");
    let mut line = |l: &str| {
        s.push_str(l);
        s.push('\n');
    };
    let nets: Vec<String> = policy.nets().iter().map(|n| n.to_string()).collect();
    if !nets.is_empty() {
        line(&format!("table <{LOCK_TABLE}> {{ {} }}", nets.join(", ")));
    }
    let users = uids.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    let af = if users_v6 { "" } else { "inet " };
    // 每块网卡一段，同一块网卡的规则挨在一起：pf 遇到网卡不符的规则会直接跳到下一段，
    // 别的网卡（VPN / TUN）上的包每段只比一次，不用把全部规则挨条比一遍
    for on in ifaces {
        line(&format!(
            "pass out quick on {on} inet proto udp from any port {DHCP_V4_CLIENT_PORT} to any port {DHCP_V4_SERVER_PORT} no state"
        ));
        line(&format!(
            "pass in quick on {on} inet proto udp from any port {DHCP_V4_SERVER_PORT} to any port {DHCP_V4_CLIENT_PORT} no state"
        ));
        line(&format!(
            "pass out quick on {on} inet6 proto udp from any port {DHCP_V6_CLIENT_PORT} to any port {DHCP_V6_SERVER_PORT} no state"
        ));
        line(&format!(
            "pass in quick on {on} inet6 proto udp from any port {DHCP_V6_SERVER_PORT} to any port {DHCP_V6_CLIENT_PORT} no state"
        ));
        line(&format!(
            "pass quick on {on} inet6 proto ipv6-icmp all icmp6-type {{ routersol, routeradv, neighbrsol, neighbradv }} no state"
        ));
        line(&format!("pass in quick on {on} inet proto icmp all icmp-type unreach no state"));
        line(&format!("pass in quick on {on} inet6 proto ipv6-icmp all icmp6-type {{ unreach, toobig }} no state"));
        if !nets.is_empty() {
            line(&format!("pass out quick on {on} from any to <{LOCK_TABLE}> no state"));
            line(&format!("pass in quick on {on} from <{LOCK_TABLE}> to any no state"));
        }
        if !uids.is_empty() {
            line(&format!("pass out quick on {on} {af}proto tcp from any to any user {{ {users} }} no state"));
            line(&format!("pass in quick on {on} {af}proto tcp from any to any user {{ {users} }} flags A/A no state"));
            line(&format!("pass in quick on {on} {af}proto tcp from any to any user {{ {users} }} flags R/R no state"));
            line(&format!("pass out quick on {on} {af}proto udp from any to any user {{ {users} }} keep state"));
        }
        line(&format!("block return out quick on {on} all"));
        line(&format!("block drop in quick on {on} all"));
    }
    s
}

/// 生成全局断网的规则文本。
pub fn render(policy: &BlockAllPolicy) -> String {
    let mut s = String::from("# egress-guard：出口 IP 不在白名单内，切断全部网络\n");
    let mut line = |l: &str| {
        s.push_str(l);
        s.push('\n');
    };
    line("pass quick on lo0 all no state");
    line(&format!(
        "pass out quick inet proto udp from any port {DHCP_V4_CLIENT_PORT} to any port {DHCP_V4_SERVER_PORT} no state"
    ));
    line(&format!(
        "pass in quick inet proto udp from any port {DHCP_V4_SERVER_PORT} to any port {DHCP_V4_CLIENT_PORT} no state"
    ));
    line(&format!(
        "pass out quick inet6 proto udp from any port {DHCP_V6_CLIENT_PORT} to any port {DHCP_V6_SERVER_PORT} no state"
    ));
    line(&format!(
        "pass in quick inet6 proto udp from any port {DHCP_V6_SERVER_PORT} to any port {DHCP_V6_CLIENT_PORT} no state"
    ));
    line("pass quick inet6 proto ipv6-icmp all icmp6-type { routersol, routeradv, neighbrsol, neighbradv } no state");
    line(&format!("pass out quick proto tcp from any to any user {PROBE_USER} flags S/SA keep state"));
    if policy.allow_dns {
        line(&format!("pass out quick proto {{ tcp, udp }} from any to any port {DNS_PORT} no state"));
        line(&format!("pass in quick proto {{ tcp, udp }} from any port {DNS_PORT} to any no state"));
    }
    let mut nets: Vec<String> = Vec::new();
    if policy.allow_lan {
        nets.extend(lan_nets().iter().map(|n| n.to_string()));
    }
    nets.extend(policy.allow_remote.iter().map(|n| n.trunc().to_string()));
    if !nets.is_empty() {
        let list = nets.join(", ");
        line(&format!("pass out quick from any to {{ {list} }} no state"));
        line(&format!("pass in quick from {{ {list} }} to any no state"));
    }
    line("block drop out quick all");
    line("block drop in quick all");
    s
}

/// 清掉物理网卡上旧连接状态时给 `pfctl` 的参数，每组调用一次。`addrs` 是锁住的网卡上的地址和前缀长度。
///
/// pf 的状态默认不绑网卡（`pfctl -ss` 里网卡一栏是 `all`，内核里记的网卡是 `pfi_all`），
/// `pfctl -i en0 -k …` 按网卡名清一条也匹配不到，只能按地址清。每个网段清两次：
/// 源地址在这个网段的（`-k 网段`：本机往外的连接；同网段的旧地址也算上，例如换到 Wi-Fi 又插回网线），
/// 目的地址在这个网段的（`-k 0.0.0.0/0 -k 网段`：别人连进来的，以及本机连局域网的）。
/// VPN / TUN 虚拟网卡和回环的地址不在这些网段里，那上面的状态不动。
/// 链路本地 IPv6（fe80::/10）跳过：每块网卡都有，分不出是哪块的；
/// 前缀太短（IPv4 短于 /8、IPv6 短于 /32，多半是没读到子网掩码）时只按本机地址清。
pub fn kill_state_args(addrs: &[ipnet::IpNet]) -> Vec<Vec<String>> {
    use ipnet::IpNet;
    let mut nets: Vec<IpNet> = Vec::new();
    for a in addrs {
        let net = match a {
            IpNet::V6(n) if n.addr().segments()[0] & 0xffc0 == 0xfe80 => continue,
            IpNet::V4(n) if n.prefix_len() >= 8 => a.trunc(),
            IpNet::V6(n) if n.prefix_len() >= 32 => a.trunc(),
            _ => IpNet::from(a.addr()),
        };
        if !nets.contains(&net) {
            nets.push(net);
        }
    }
    nets.iter()
        .flat_map(|n| {
            let any = if matches!(n, IpNet::V4(_)) { "0.0.0.0/0" } else { "::/0" };
            let n = n.to_string();
            [vec!["-k".to_owned(), n.clone()], vec!["-k".to_owned(), any.to_owned(), "-k".to_owned(), n]]
        })
        .collect()
}

/// 从 `pfctl -k` 的输出中取出清掉的状态数（"killed 3 states from 1 sources and 0 destinations"）。
pub fn parse_killed(output: &str) -> usize {
    output
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next()? == "killed").then(|| w.next()?.parse::<usize>().ok()).flatten()
        })
        .sum()
}

/// 从 `pfctl -E` 的输出中取出启用令牌（"Token : 1234…"）。
pub fn parse_token(output: &str) -> Option<String> {
    output.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim().eq_ignore_ascii_case("token")).then(|| v.trim().to_owned()).filter(|v| !v.is_empty())
    })
}

/// `pfctl -s info` 的输出里 pf 是不是开着（"Status: Enabled for …" / "Status: Disabled for …"）；看不出来时为 None。
pub fn pf_enabled(info: &str) -> Option<bool> {
    info.lines().find_map(|l| match l.trim_start().strip_prefix("Status:")?.split_whitespace().next()? {
        "Enabled" => Some(true),
        "Disabled" => Some(false),
        _ => None,
    })
}

/// 主规则集（`pfctl -sr` 的输出）是否会评估 `com.apple/*` 子锚点。
pub fn has_apple_anchor(main_rules: &str) -> bool {
    main_rules.lines().any(|l| {
        let l = l.trim_start();
        l.starts_with("anchor \"com.apple/*\"")
    })
}

/// `pfctl -s rules` 的输出里有没有已加载的规则（忽略 ALTQ 提示等非规则行）。
/// 主规则集为空说明还没加载，可以按 /etc/pf.conf 加载；不为空却没有 `com.apple/*` 锚点时不能替换它。
pub fn has_loaded_rules(main_rules: &str) -> bool {
    main_rules.lines().any(is_rule_line)
}

/// `pfctl -s rules` 输出里的一行是不是规则（不是空行、注释，也不是 pfctl 的提示，如「No ALTQ support in kernel」）。
pub fn is_rule_line(line: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "scrub", "scrub-anchor", "nat", "rdr", "binat", "anchor", "nat-anchor", "rdr-anchor", "binat-anchor", "dummynet",
        "dummynet-anchor", "pass", "block", "match", "load", "table",
    ];
    line.split_whitespace().next().is_some_and(|w| KEYWORDS.contains(&w))
}

/// 便于日志显示的规则摘要。
pub fn summary(policy: &BlockAllPolicy) -> String {
    let mut s = String::new();
    let _ = write!(
        s,
        "局域网 {}，DNS {}，例外地址 {} 条",
        if policy.allow_lan { "放行" } else { "阻断" },
        if policy.allow_dns { "放行" } else { "阻断" },
        policy.allow_remote.len()
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_policy() {
        let text = render(&BlockAllPolicy::default());
        assert!(text.contains("pass quick on lo0 all no state"));
        assert!(text.contains("port 68 to any port 67"));
        assert!(text.contains("user nobody"));
        assert!(!text.contains("port 53"));
        assert!(!text.contains("192.168.0.0/16"));
        // 兜底阻断在最后
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[lines.len() - 2], "block drop out quick all");
        assert_eq!(lines[lines.len() - 1], "block drop in quick all");
        // 所有规则都带 quick
        assert!(lines.iter().filter(|l| !l.starts_with('#')).all(|l| l.contains(" quick ")));
    }

    #[test]
    fn exceptions() {
        let p = BlockAllPolicy {
            allow_lan: true,
            allow_dns: true,
            allow_apps: vec![],
            allow_remote: vec!["198.51.100.7/32".parse().unwrap(), "2001:db8::/32".parse().unwrap()],
        };
        let text = render(&p);
        assert!(text.contains("pass out quick proto { tcp, udp } from any to any port 53 no state"));
        assert!(text.contains("pass in quick proto { tcp, udp } from any port 53 to any no state"));
        assert!(text.contains("pass out quick from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16"));
        assert!(text.contains("198.51.100.7/32, 2001:db8::/32 }"));
        assert!(text.contains("pass in quick from { 10.0.0.0/8"));
    }

    #[test]
    fn ipv6_only() {
        let p = BlockAllPolicy {
            allow_lan: true,
            allow_dns: true,
            allow_apps: vec![],
            allow_remote: vec!["198.51.100.7/32".parse().unwrap(), "2001:db8::/32".parse().unwrap()],
        };
        let text = render_v6(&p, false);
        let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
        // 除了回环，每条规则都只针对 IPv6，IPv4 不受影响
        assert!(lines.iter().filter(|l| !l.contains(" on lo0 ")).all(|l| l.contains(" inet6 ")), "{text}");
        assert!(lines.iter().all(|l| l.contains(" quick ")));
        assert!(!text.contains("198.51.100.7") && !text.contains("192.168.0.0/16"));
        assert!(text.contains("{ fe80::/10, fc00::/7, ff00::/8, 2001:db8::/32 }"), "{text}");
        assert!(text.contains("neighbrsol"));
        // 出去的立即拒绝（程序马上改用 IPv4），进来的丢弃
        assert_eq!(lines[lines.len() - 2], "block return out quick inet6 all");
        assert_eq!(lines[lines.len() - 1], "block drop in quick inet6 all");
        let strict = render_v6(&BlockAllPolicy::default(), false);
        assert!(!strict.contains("port 53") && !strict.contains("fe80::/10"));
        // 常驻的「始终阻断 IPv6」不放行检测子进程；改为检测 IPv6 出口的过渡期间放行它的 IPv6 TCP
        assert!(!strict.contains("user nobody"));
        let probe = render_v6(&BlockAllPolicy::default(), true);
        assert!(probe.contains("pass out quick inet6 proto tcp from any to any user nobody flags S/SA keep state"), "{probe}");
        let lines: Vec<&str> = probe.lines().collect();
        assert_eq!(lines[lines.len() - 2], "block return out quick inet6 all");
    }

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn physical_interface_names() {
        for n in ["en0", "en1", "en12", "en999"] {
            assert!(is_physical(n), "{n}");
        }
        for n in [
            "utun3", "lo0", "awdl0", "llw0", "bridge0", "bridge100", "vmenet0", "ipsec0", "ppp0", "en", "enx", "en0a", "anpi0",
            "ap1", "gif0", "stf0", "", "en0 all", "en0}", "en-1",
        ] {
            assert!(!is_physical(n), "{n:?}");
        }
    }

    #[test]
    fn lock_covers_every_physical_interface() {
        // 同时连着 Wi-Fi（en0）和网线（en1）：两块都在规则里；还没插上的网卡（en5 等）也预先锁住
        let list = lock_interfaces(&names(&["lo0", "en0", "en1", "utun0", "utun4", "awdl0", "bridge0"]), &[]);
        assert_eq!(list.len(), LOCK_STATIC as usize);
        assert_eq!(&list[..3], &names(&["en0", "en1", "en2"])[..]);
        assert_eq!(list.last().unwrap(), "en15");
        assert!(list.iter().all(|n| is_physical(n)));
        // 编号超出预设范围的物理网卡，出现后也加进规则（按编号排序，en16 在 en23 前面）
        let list = lock_interfaces(&names(&["en0", "en23", "en16", "utun0"]), &[]);
        assert_eq!(list.len(), LOCK_STATIC as usize + 2);
        assert_eq!(&list[list.len() - 3..], &names(&["en15", "en16", "en23"])[..]);
        // 连着 T2 芯片的内部网卡不锁
        let list = lock_interfaces(&names(&["en0", "en5", "en20"]), &names(&["en5", "en20"]));
        assert!(!list.contains(&"en5".to_owned()) && !list.contains(&"en20".to_owned()));
        assert!(list.contains(&"en4".to_owned()) && list.contains(&"en6".to_owned()));
        // 系统里的网卡名不管是什么样子，写进规则的只有 en 加数字
        let list = lock_interfaces(&names(&["en1 all\npass quick all", "en99}", "\"en7\""]), &[]);
        assert_eq!(list.len(), LOCK_STATIC as usize);
    }

    /// 规则文本里某块网卡那一段的规则（pass / block 开头的行）。
    fn block_of<'a>(text: &'a str, iface: &str) -> Vec<&'a str> {
        let on = format!(" quick on {iface} ");
        text.lines().filter(|l| (l.starts_with("pass") || l.starts_with("block")) && l.contains(&on)).collect()
    }

    #[test]
    fn lock_rules_only_touch_locked_interfaces() {
        let ifaces = names(&["en0", "en1"]);
        let p = LeakLockPolicy {
            allow_remote: vec!["198.51.100.7/32".parse().unwrap(), "2001:db8::1/128".parse().unwrap()],
            ..Default::default()
        };
        let text = render_lock(&p, &ifaces, &[], true);
        let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(lines[0], "table <egress_guard_lock> { 198.51.100.7/32, 2001:db8::1/128 }");
        // 每条规则都带 quick，并且限定在某一块被锁的网卡上：VPN / TUN、回环上的流量一条也不匹配
        let rules = &lines[1..];
        assert!(rules.iter().all(|l| l.contains(" quick on en0 ") || l.contains(" quick on en1 ")), "{text}");
        assert!(!text.contains("lo0") && !text.contains("utun"));
        // 每块网卡一段，段内的规则一样；同一块网卡的规则挨在一起（pf 才能按网卡整段跳过）
        let (en0, en1) = (block_of(&text, "en0"), block_of(&text, "en1"));
        assert_eq!(en0.len() + en1.len(), rules.len());
        assert_eq!(&rules[..en0.len()], &en0[..]);
        assert_eq!(en0.iter().map(|l| l.replace(" on en0 ", " on en1 ")).collect::<Vec<_>>(), en1);
        // 名单里的地址双向放行，不建立状态（开锁前就连着的 VPN 连接不会断）
        assert!(en0.contains(&"pass out quick on en0 from any to <egress_guard_lock> no state"));
        assert!(en0.contains(&"pass in quick on en0 from <egress_guard_lock> to any no state"));
        // DHCP、邻居发现始终放行
        assert!(en0.contains(&"pass out quick on en0 inet proto udp from any port 68 to any port 67 no state"));
        assert!(en0.contains(&"pass in quick on en0 inet6 proto udp from any port 547 to any port 546 no state"));
        assert!(text.contains("neighbrsol"));
        // 其余：出去的立即拒绝，进来的丢弃，排在每一段的最后
        for b in [&en0, &en1] {
            assert!(b[b.len() - 2].starts_with("block return out quick on en") && b[b.len() - 2].ends_with(" all"));
            assert!(b[b.len() - 1].starts_with("block drop in quick on en") && b[b.len() - 1].ends_with(" all"));
            assert_eq!(b.iter().filter(|l| l.starts_with("block")).count(), 2);
        }
        // 本工具的出口检测、DNS 都不放行；没开局域网时不放行私有网段
        assert!(!text.contains("port 53") && !text.contains("192.168.0.0/16"));
        assert!(rules.iter().filter(|l| l.starts_with("pass out")).all(|l| l.contains("port 67") || l.contains("port 547") || l.contains(LOCK_TABLE)));
        // 没有放行账户时，没有按账户放行的规则，也没有带状态的规则
        assert!(!text.contains("user") && !text.contains("keep state"));
    }

    #[test]
    fn lock_passes_listed_accounts_without_tcp_state() {
        let ifaces = names(&["en0", "en1"]);
        // 放行 root（代理内核）：名单可以是空的，代理自己连服务器、按分流规则直连都靠这几条
        let text = render_lock(&LeakLockPolicy::default(), &ifaces, &[0], true);
        for iface in ["en0", "en1"] {
            let rules = block_of(&text, iface);
            let n = rules.len();
            assert_eq!(rules[n - 6], format!("pass out quick on {iface} proto tcp from any to any user {{ 0 }} no state"));
            assert_eq!(rules[n - 5], format!("pass in quick on {iface} proto tcp from any to any user {{ 0 }} flags A/A no state"));
            assert_eq!(rules[n - 4], format!("pass in quick on {iface} proto tcp from any to any user {{ 0 }} flags R/R no state"));
            assert_eq!(rules[n - 3], format!("pass out quick on {iface} proto udp from any to any user {{ 0 }} keep state"));
            assert_eq!(rules[n - 2], format!("block return out quick on {iface} all"));
            assert_eq!(rules[n - 1], format!("block drop in quick on {iface} all"));
            // TCP 不记连接：换网、代理重启后留下的旧状态会让同一端口的新连接握手包被丢掉
            assert!(!rules.iter().any(|l| l.contains("proto tcp") && l.contains("keep state")), "{text}");
            // 进来的只放行带 ACK 或 RST 的（已有连接的回包），不带 ACK 的 SYN 进不来：别人连不进这些账户的程序
            let ins: Vec<&str> = rules.iter().copied().filter(|l| l.starts_with("pass in") && l.contains("user")).collect();
            assert_eq!(ins.len(), 2, "{text}");
            assert!(ins.iter().all(|l| l.contains("proto tcp") && (l.contains("flags A/A") || l.contains("flags R/R"))), "{text}");
            // UDP 只放行往外发起的
            assert!(!rules.iter().any(|l| l.starts_with("pass in") && l.contains("proto udp") && l.contains("user")));
        }
        // 多个账户写在同一条里
        let two = render_lock(&LeakLockPolicy::default(), &ifaces, &[0, 501], true);
        assert!(two.contains("user { 0, 501 } no state"), "{two}");
        assert!(two.contains("user { 0, 501 } flags A/A no state"), "{two}");
        // 「始终阻断 IPv6」时这些账户只放行 IPv4：全部限定 inet，IPv6 落到后面的兜底拦截
        let v4 = render_lock(&LeakLockPolicy::default(), &ifaces, &[0], false);
        let users: Vec<&str> = v4.lines().filter(|l| l.contains("user")).collect();
        assert_eq!(users.len(), 8);
        assert!(users.iter().all(|l| l.contains(" inet proto ")), "{v4}");
        assert!(text.lines().filter(|l| l.contains("user")).all(|l| !l.contains("inet")));
    }

    #[test]
    fn lock_rules_with_lan_and_empty_list() {
        let ifaces = names(&["en0"]);
        // 开了局域网：私有网段进表
        let lan = render_lock(&LeakLockPolicy { allow_lan: true, ..Default::default() }, &ifaces, &[], true);
        assert!(lan.contains("table <egress_guard_lock> { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16"), "{lan}");
        assert!(lan.contains("fe80::/10"));
        // 名单是空的：没有表，也没有按地址放行的规则，只剩 DHCP、邻居发现和兜底阻断
        let empty = render_lock(&LeakLockPolicy::default(), &ifaces, &[], true);
        assert!(!empty.contains("table") && !empty.contains(LOCK_TABLE), "{empty}");
        assert!(empty.ends_with("block return out quick on en0 all\nblock drop in quick on en0 all\n"));
        // 没有可锁的网卡时不生成规则
        assert!(render_lock(&LeakLockPolicy::default(), &[], &[0], true).is_empty());
    }

    #[test]
    fn lock_goes_before_block_all() {
        // 锁在前、全局断网在后：物理网卡上的流量由锁决定，全局断网对检测进程、DNS 的放行轮不到它们
        let lock = render_lock(&LeakLockPolicy::default(), &names(&["en0"]), &[], true);
        let all = render(&BlockAllPolicy { allow_dns: true, ..Default::default() });
        let text = format!("{lock}{all}");
        let pos = |needle: &str| text.find(needle).unwrap_or_else(|| panic!("缺少 {needle}"));
        assert!(pos("block return out quick on en0 all") < pos("pass quick on lo0 all no state"));
        assert!(pos("block drop in quick on en0 all") < pos("user nobody"));
        assert!(pos("block drop in quick on en0 all") < pos("port 53"));
        assert!(text.ends_with("block drop out quick all\nblock drop in quick all\n"));
    }

    #[test]
    fn token_and_anchor() {
        assert_eq!(parse_token("No ALTQ support in kernel\npf enabled\nToken : 13951471871829225487\n").as_deref(), Some("13951471871829225487"));
        assert_eq!(parse_token("pf enabled\n"), None);
        assert_eq!(parse_killed("killed 136 states from 1 sources and 0 destinations\n"), 136);
        assert_eq!(parse_killed("No ALTQ support in kernel\nALTQ related functions disabled\nkilled 0 states from 1 sources and 0 destinations\n"), 0);
        assert_eq!(parse_killed(""), 0);
        let addrs: Vec<ipnet::IpNet> = ["192.168.5.28/24", "192.168.5.29/24", "fe80::1/64", "2001:db8:1:2::5/64", "10.1.2.3/0"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        let args: Vec<String> = kill_state_args(&addrs).iter().map(|a| a.join(" ")).collect();
        assert_eq!(
            args,
            [
                "-k 192.168.5.0/24",
                "-k 0.0.0.0/0 -k 192.168.5.0/24",
                "-k 2001:db8:1:2::/64",
                "-k ::/0 -k 2001:db8:1:2::/64",
                "-k 10.1.2.3/32",
                "-k 0.0.0.0/0 -k 10.1.2.3/32",
            ]
        );
        assert!(kill_state_args(&[]).is_empty());
        let main = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n";
        assert!(has_apple_anchor(main));
        assert!(!has_apple_anchor("scrub-anchor \"com.apple/*\" all fragment reassemble\n"));
    }

    #[test]
    fn pf_status_from_info() {
        let on = "No ALTQ support in kernel\nALTQ related functions disabled\nStatus: Enabled for 0 days 00:12:05           Debug: Urgent\n\nState Table                          Total             Rate\n  current entries                        3\n";
        assert_eq!(pf_enabled(on), Some(true));
        let off = "Status: Disabled for 0 days 00:00:04          Debug: Urgent\n";
        assert_eq!(pf_enabled(off), Some(false));
        // 看不出来（输出格式变了、读失败）：不当作关着
        assert_eq!(pf_enabled("No ALTQ support in kernel\n"), None);
        assert_eq!(pf_enabled(""), None);
    }

    #[test]
    fn detects_loaded_main_ruleset() {
        // pf 从没加载过规则：只有 ALTQ 提示（pfctl 写在 stderr，这里和输出合在一起）
        assert!(!has_loaded_rules("No ALTQ support in kernel\nALTQ related functions disabled\n"));
        assert!(!has_loaded_rules(""));
        // 系统默认规则集
        let default = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n";
        assert!(has_loaded_rules(default) && has_apple_anchor(default));
        // 其他软件加载的自定义规则集，没有 com.apple 锚点
        let custom = "No ALTQ support in kernel\nblock drop in all\npass out all flags S/SA keep state\n";
        assert!(has_loaded_rules(custom) && !has_apple_anchor(custom));
    }
}
