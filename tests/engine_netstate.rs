//! 系统发来网络变化通知、但网卡地址、路由、出口源地址都没变时（例如 TUN 模式下的参数刷新），
//! 引擎不能先阻断；真的变了才先阻断，再按防抖重新检测。
//! macOS 上检测走降权子进程，测试环境里不一定能运行，只在其他平台跑。
#![cfg(not(target_os = "macos"))]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use egress_guard::config::{Config, RawConfig};
use egress_guard::engine::{self, EngineHandle, Event, StateFn, Status};
use egress_guard::netstate::Snapshot;

type Log = Arc<Mutex<Vec<(Instant, bool, Option<String>)>>>;

fn snapshot(addr: &str) -> Snapshot {
    Snapshot::from_parts(
        vec![("eth0".into(), "以太网".into(), vec![addr.parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap()])],
        None,
        BTreeMap::new(),
        Some(addr.parse().unwrap()),
        None,
    )
}

/// 启动引擎（模拟模式，出口在白名单内），等启动检测放行。返回引擎、阻断状态记录、检测次数。
fn start(state: StateFn) -> (EngineHandle, Log, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut b = [0u8; 2048];
            let _ = s.read(&mut b);
            h.fetch_add(1, Ordering::SeqCst);
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n203.0.113.9\n");
        }
    });
    let mut raw = RawConfig { whitelist: vec!["203.0.113.0/24".into()], ..Default::default() };
    // 受控应用要写成本平台的完整路径
    raw.apps = vec![if cfg!(windows) { r"C:\a\curl.exe" } else { "/usr/bin/curl" }.into()];
    raw.detect.services = vec![format!("http://127.0.0.1:{port}/")];
    raw.behavior.debounce_ms = 300;
    let log: Log = Arc::default();
    let lg = log.clone();
    let reporter = Arc::new(move |s: &Status| {
        let mut v = lg.lock().unwrap();
        if v.last().map(|x| x.1) != Some(s.blocked) {
            v.push((Instant::now(), s.blocked, s.block_reason.clone()));
        }
    });
    let eng = engine::spawn_with_state(Config::from_raw(raw).unwrap(), true, false, None, reporter, state);
    let t = Instant::now();
    while !log.lock().unwrap().last().is_some_and(|x| !x.1) {
        assert!(t.elapsed() < Duration::from_secs(10), "启动后没有放行");
        std::thread::sleep(Duration::from_millis(20));
    }
    (eng, log, hits)
}

fn blocks_since(log: &Log, t0: Instant) -> Vec<Option<String>> {
    log.lock().unwrap().iter().filter(|x| x.0 >= t0 && x.1).map(|x| x.2.clone()).collect()
}

/// 网络状态一直没变：连续的通知既不阻断，也不触发重新检测。
#[test]
fn notifications_without_real_change_are_ignored() {
    let (eng, log, hits) = start(Arc::new(|_| Some(snapshot("192.168.1.5"))));
    let t0 = Instant::now();
    let before = hits.load(Ordering::SeqCst);
    while t0.elapsed() < Duration::from_secs(3) {
        eng.send(Event::NetworkChanged);
        std::thread::sleep(Duration::from_millis(200));
    }
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(blocks_since(&log, t0), Vec::<Option<String>>::new(), "没有实际变化却阻断了");
    assert_eq!(hits.load(Ordering::SeqCst), before, "没有实际变化却重新检测了");
    let _ = eng.shutdown();
}

/// 真的变了（网卡换了地址）：先阻断，防抖后重新检测、放行；之后同样的状态再来通知不再阻断。
#[test]
fn real_change_blocks_until_rechecked() {
    let moved = Arc::new(AtomicBool::new(false));
    let m = moved.clone();
    let state: StateFn =
        Arc::new(move |_| Some(snapshot(if m.load(Ordering::SeqCst) { "10.8.0.2" } else { "192.168.1.5" })));
    let (eng, log, _) = start(state);

    let t0 = Instant::now();
    moved.store(true, Ordering::SeqCst);
    eng.send(Event::NetworkChanged);
    // 等到「阻断 → 放行」都出现
    let t = Instant::now();
    loop {
        let after: Vec<bool> = log.lock().unwrap().iter().filter(|x| x.0 >= t0).map(|x| x.1).collect();
        if after.windows(2).any(|w| w[0] && !w[1]) {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "变化后没有先阻断再放行：{:?}", log.lock().unwrap());
        std::thread::sleep(Duration::from_millis(20));
    }
    let blocks = blocks_since(&log, t0);
    assert_eq!(blocks.len(), 1);
    assert!(blocks[0].as_deref().is_some_and(|r| r.contains("网络发生变化")), "{blocks:?}");

    // 变化之后状态稳定：再来通知不再阻断
    std::thread::sleep(Duration::from_millis(200));
    let t1 = Instant::now();
    for _ in 0..5 {
        eng.send(Event::NetworkChanged);
        std::thread::sleep(Duration::from_millis(200));
    }
    std::thread::sleep(Duration::from_millis(600));
    assert!(blocks_since(&log, t1).is_empty(), "{:?}", log.lock().unwrap());
    let _ = eng.shutdown();
}

/// 读不到网络状态时宁可当作变了：先阻断。
#[test]
fn unreadable_state_counts_as_change() {
    let ok = Arc::new(AtomicBool::new(true));
    let o = ok.clone();
    let state: StateFn = Arc::new(move |_| o.load(Ordering::SeqCst).then(|| snapshot("192.168.1.5")));
    let (eng, log, _) = start(state);
    let t0 = Instant::now();
    ok.store(false, Ordering::SeqCst);
    eng.send(Event::NetworkChanged);
    let t = Instant::now();
    while blocks_since(&log, t0).is_empty() {
        assert!(t.elapsed() < Duration::from_secs(5), "读不到网络状态时没有阻断");
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = eng.shutdown();
}
