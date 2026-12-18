//! 防泄露锁（物理网卡锁）：不管出口 IP 在不在白名单，物理网卡（Wi-Fi、网线、USB 网卡等）上
//! 始终只放行名单里的远端地址，其余流量全部拦掉。VPN / TUN 的虚拟网卡不受影响。
//!
//! 与全局断网的区别：全局断网要等「出口 IP 不在白名单」才生效，中间有检测的时间差；
//! 锁是常驻的规则，VPN 断开、路由切回物理网卡的那一刻流量就出不去，没有空档。
//!
//! 开了锁以后，物理网卡只归锁管：
//!
//! - 始终放行：DHCP / DHCPv6、IPv6 邻居发现与路由通告（否则网卡拿不到地址）；
//! - 按设置放行：名单里的远端地址（VPN、代理服务器，解析它们域名用的 DNS 服务器），可选加上局域网；
//!   能按程序区分的后端（Windows）还可以放行指定的程序（VPN / 代理客户端）；
//! - 其余一律不放行，包括全局断网的例外（DNS、例外地址、例外程序）和本工具自己的出口 IP 检测：
//!   VPN 没连上时检测不到出口（按「检测失败时」的设置处理），而不是用真实 IP 去问检测服务。
//!
//! 其他网卡（VPN / TUN、回环）上的流量照旧按受控应用、全局断网的规则处理。
//!
//! 这里是两个平台共用的部分（策略、状态）；规则由各平台的后端生成（macOS：pf，Windows：WFP）。

use std::net::IpAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::blockall::lan_nets;

/// 这个平台的拦截后端有没有实现防泄露锁。没有实现时界面不显示这一页，配置里开了也不生效。
/// 每个平台各占一行，各自实现后把自己那一行改成 true。
#[cfg(target_os = "macos")]
pub const SUPPORTED: bool = false;

/// 同上（Windows）。
#[cfg(windows)]
pub const SUPPORTED: bool = false;

/// 其他平台只用来开发时预览界面：显示这一页，规则不会生效。
#[cfg(not(any(windows, target_os = "macos")))]
pub const SUPPORTED: bool = true;

/// 防泄露锁的策略。
#[derive(Debug, Clone, PartialEq, Default)]
pub struct LeakLockPolicy {
    /// 物理网卡上放行局域网（私有网段、链路本地、组播），例如路由器、打印机、共享文件夹。
    pub allow_lan: bool,
    /// 物理网卡上放行的远端地址/网段。
    pub allow_remote: Vec<IpNet>,
    /// 物理网卡上放行的程序（完整路径），如 VPN / 代理客户端。只有能按程序区分的后端（Windows 的 WFP）
    /// 才生效；macOS 的 pf 分不清程序，忽略这一项。
    pub allow_apps: Vec<PathBuf>,
    /// 用户在「要守护的 VPN 网卡」里列出的网卡名（`[vpn] interfaces`）：后端判断哪些网卡不锁时可以参考。
    pub vpn_interfaces: Vec<String>,
}

impl LeakLockPolicy {
    /// 物理网卡上放行的全部远端网段：局域网（开启时）加上名单里的地址，去重。
    pub fn nets(&self) -> Vec<IpNet> {
        let mut v: Vec<IpNet> = if self.allow_lan { lan_nets() } else { Vec::new() };
        for n in self.allow_remote.iter().map(|n| n.trunc()) {
            if !v.contains(&n) {
                v.push(n);
            }
        }
        v
    }

    /// 物理网卡上能不能连这个远端地址（不含 DHCP、邻居发现这些始终放行的）。
    pub fn permits_remote(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        self.nets().iter().any(|n| n.contains(&ip))
    }

    /// 便于日志显示的摘要。
    pub fn summary(&self) -> String {
        let mut s = format!("放行地址 {} 条，局域网{}", self.allow_remote.len(), if self.allow_lan { "放行" } else { "不放行" });
        if !self.allow_apps.is_empty() {
            s.push_str(&format!("，放行程序 {} 个", self.allow_apps.len()));
        }
        s
    }
}

/// 防泄露锁现在的情况（拦截后端报告，界面显示）。设置里没开锁时没有这一项。
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LeakLockStatus {
    /// 被锁住、现在连着的物理网卡。
    pub locked: Vec<String>,
    /// 现在连着、不受锁影响的网卡（VPN / TUN 等）。
    pub exempt: Vec<String>,
    /// 锁没有生效的原因（规则没装上，后台会重试）；生效时为 None。
    pub error: Option<String>,
}

impl LeakLockStatus {
    /// 锁的规则已经装上。
    pub fn active(&self) -> bool {
        self.error.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listed_addresses_and_optional_lan() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let strict = LeakLockPolicy::default();
        assert!(strict.nets().is_empty());
        assert!(!strict.permits_remote(ip("192.168.1.1")));
        assert!(!strict.permits_remote(ip("8.8.8.8")));

        let p = LeakLockPolicy {
            allow_lan: false,
            allow_remote: vec!["198.51.100.7/32".parse().unwrap(), "2001:db8::/32".parse().unwrap(), "198.51.100.7/32".parse().unwrap()],
            ..Default::default()
        };
        assert_eq!(p.nets().len(), 2, "重复的条目只算一次");
        assert!(p.permits_remote(ip("198.51.100.7")));
        assert!(p.permits_remote(ip("::ffff:198.51.100.7")));
        assert!(p.permits_remote(ip("2001:db8::1")));
        assert!(!p.permits_remote(ip("198.51.100.8")));
        assert!(!p.permits_remote(ip("192.168.1.1")), "没开局域网时不放行路由器");

        let lan = LeakLockPolicy { allow_lan: true, ..p };
        assert!(lan.permits_remote(ip("192.168.1.1")) && lan.permits_remote(ip("fe80::1")));
        assert!(!lan.permits_remote(ip("1.1.1.1")));
    }

    #[test]
    fn status_reports_whether_the_lock_is_in_effect() {
        let ok = LeakLockStatus { locked: vec!["en0".into(), "en1".into()], exempt: vec!["utun4".into()], error: None };
        assert!(ok.active());
        let bad = LeakLockStatus { error: Some("pfctl 失败".into()), ..Default::default() };
        assert!(!bad.active());
        // 旧版本的服务发来的状态里没有这些项时按默认值读
        let s: LeakLockStatus = serde_json::from_str("{}").unwrap();
        assert_eq!(s, LeakLockStatus::default());
    }
}
