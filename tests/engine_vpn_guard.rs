//! 新配置（例如白名单加上了当前出口）让阻断变成放行时，现在连着的 VPN 网卡立即开始守护：
//! 不等这次重新检测返回，检测期间 VPN 断开也立即阻断（「网络变化时先阻断」关闭时尤其要靠它）。
//! 网卡列表由测试直接发给引擎；其他平台上引擎自己会定时读真实的网卡，只在 Linux 上跑。
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use egress_guard::config::Config;
use egress_guard::engine::{self, Event, Status};
use egress_guard::leaktest::ifaces::Adapter;

fn wait_status(rx: &mpsc::Receiver<Status>, what: &str, test: impl Fn(&Status) -> bool) -> Status {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(s) if test(&s) => return s,
            Ok(_) => {}
            Err(e) => panic!("等不到{what}: {e}"),
        }
    }
}

#[test]
fn allow_by_new_whitelist_guards_connected_vpn_at_once() {
    // 出口查询服务：前两次立即回复，之后的（保存新配置后的重新检测）拖到测试结束，模拟检测还没返回
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (release, hold) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        for (i, mut s) in l.incoming().flatten().enumerate() {
            let mut buf = [0; 2048];
            let _ = s.read(&mut buf);
            if i >= 2 {
                let _ = hold.recv_timeout(Duration::from_secs(10));
            }
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n203.0.113.8\n");
        }
    });
    let mut cfg = Config::parse(
        "apps=['/opt/foo/bin/foo']\n[behavior]\nblock_on_network_change=false\ndebounce_ms=10\n[ipv6]\nmode='off'",
    )
    .unwrap();
    cfg.detect.services = vec![format!("http://{addr}/")];
    cfg.vpn.interfaces = vec!["test-tun".into()];
    let (tx, rx) = mpsc::channel();
    let eng = engine::spawn(cfg.clone(), true, false, None, Arc::new(move |s: &Status| drop(tx.send(s.clone()))));
    // 出口不在白名单：阻断
    wait_status(&rx, "第一次检测", |s| s.verified_generation == Some(0) && s.blocked);
    // VPN 连上，重新检测后仍然阻断
    eng.send(Event::Adapters(vec![Adapter {
        name: "test-tun".into(),
        id: "test-tun".into(),
        description: String::new(),
        if_type: 0,
        addrs: vec!["10.7.0.1".parse().unwrap()],
    }]));
    wait_status(&rx, "VPN 连上后的检测", |s| s.verified_generation == Some(1) && s.blocked && !s.vpn_connected.is_empty());
    // 把出口加进白名单：立即放行，并开始守护 VPN
    cfg.whitelist = vec!["203.0.113.8/32".parse().unwrap()];
    eng.send(Event::Reconfigure(Box::new(cfg), 1));
    let saved = wait_status(&rx, "新配置", |s| s.config_version == 1);
    assert!(!saved.blocked, "新白名单包含当前出口");
    assert_eq!(saved.vpn_guarded, vec!["test-tun".to_owned()]);
    // 重新检测还没返回时 VPN 断开：立即阻断
    eng.send(Event::Adapters(vec![]));
    let lost = wait_status(&rx, "VPN 断开", |s| s.generation > saved.generation && s.vpn_connected.is_empty());
    let _ = release.send(());
    eng.shutdown().unwrap();
    assert!(lost.blocked, "VPN 断开后应立即阻断: {:?}", lost.block_reason);
    assert!(lost.block_reason.as_deref().unwrap_or_default().contains("VPN 断开"), "{:?}", lost.block_reason);
}
