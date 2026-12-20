//! 检测还没返回时网络变了：不等这次（已经过期的）检测，按新的网络立即再测一次，
//! 而不是一直停在「网络变化时先阻断」的状态，等旧检测超时才重测。
//! macOS 上检测走降权子进程，测试环境里不一定能运行，只在其他平台跑。
#![cfg(not(target_os = "macos"))]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use egress_guard::config::{Config, RawConfig};
use egress_guard::engine::{self, Event, StateFn, Status};
use egress_guard::netstate::Snapshot;

fn snapshot(addr: &str) -> Snapshot {
    Snapshot::from_parts(
        vec![("eth0".into(), "eth0".into(), vec![addr.parse::<IpAddr>().unwrap()])],
        None,
        BTreeMap::new(),
        Some(addr.parse().unwrap()),
        None,
    )
}

#[test]
fn network_change_does_not_wait_for_stale_check() {
    // 第一个请求（启动时的检测）6 秒后才回复，之后的立即回复；每个连接一个线程
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let n = h.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut b = [0u8; 2048];
                let _ = s.read(&mut b);
                if n == 0 {
                    std::thread::sleep(Duration::from_secs(6));
                }
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n203.0.113.9\n");
            });
        }
    });
    let mut raw = RawConfig { whitelist: vec!["203.0.113.0/24".into()], ..Default::default() };
    raw.apps = vec![if cfg!(windows) { r"C:\a\curl.exe" } else { "/usr/bin/curl" }.into()];
    raw.detect.services = vec![format!("http://127.0.0.1:{port}/")];
    raw.detect.timeout_secs = 15;
    raw.behavior.debounce_ms = 300;
    let moved = Arc::new(AtomicBool::new(false));
    let m = moved.clone();
    let state: StateFn =
        Arc::new(move |_| Some(snapshot(if m.load(Ordering::SeqCst) { "10.8.0.2" } else { "192.168.1.5" })));
    let last: Arc<Mutex<Status>> = Arc::default();
    let lg = last.clone();
    let reporter = Arc::new(move |s: &Status| *lg.lock().unwrap() = s.clone());
    let eng = engine::spawn_with_state(Config::from_raw(raw).unwrap(), true, false, None, reporter, state);

    // 启动时的检测已经发出、还在等回复
    let t = Instant::now();
    while hits.load(Ordering::SeqCst) == 0 {
        assert!(t.elapsed() < Duration::from_secs(5), "启动后没有检测");
        std::thread::sleep(Duration::from_millis(20));
    }
    while !last.lock().unwrap().checking {
        assert!(t.elapsed() < Duration::from_secs(5), "检测进行中，状态却不是「正在检测」");
        std::thread::sleep(Duration::from_millis(10));
    }

    // 网络真的变了：防抖之后立即按新的网络检测，不等启动时那次
    let t0 = Instant::now();
    moved.store(true, Ordering::SeqCst);
    eng.send(Event::NetworkChanged);
    while hits.load(Ordering::SeqCst) < 2 {
        assert!(t0.elapsed() < Duration::from_secs(3), "新的检测在等过期的检测返回");
        std::thread::sleep(Duration::from_millis(20));
    }
    // 新的检测命中白名单：放行（过期的那次还没返回）
    while last.lock().unwrap().blocked || last.lock().unwrap().verified_generation.is_none() {
        assert!(t0.elapsed() < Duration::from_secs(4), "新的检测结果没有生效：{:?}", last.lock().unwrap());
        std::thread::sleep(Duration::from_millis(20));
    }
    let s = last.lock().unwrap().clone();
    assert!(!s.checking && s.verified_generation == Some(s.generation), "{s:?}");

    // 启动时那次检测 6 秒后才返回、被丢弃：这一代已经测过了，不再重测一遍
    // （重测失败的话连续失败次数会多算一次）
    while t.elapsed() < Duration::from_millis(7500) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2, "过期的结果返回后又把这一代重测了一遍");
    let _ = eng.shutdown();
}
