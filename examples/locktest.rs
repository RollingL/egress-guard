//! 防泄露锁的真机验证（Windows，管理员）：真实的 WFP 规则 + 真实的网卡。
//!
//! 会短暂切断本机物理网卡上除名单以外的连接（每个阶段几秒到十几秒），结束时全部解除。
//!
//! ```text
//! locktest [--allow-app <exe>]... [--up <cmd> --down <cmd> --tunnel-ip <ip> --tunnel-name <网卡名>] [--dhcp]
//! ```
//!
//! - `--allow-app`：验证期间一直放行的程序（例如 CI 的运行器，免得它和服务器断开）。
//! - `--up/--down`：连上、断开一个 VPN（例如 WireGuard 隧道服务）的命令；`--tunnel-ip` 是只走隧道的一个地址，
//!   `--tunnel-name` 是隧道网卡的名称。给了这些参数才验证「VPN 网卡不受影响、新建后自动放行」。
//! - `--dhcp`：只验证锁开着时 DHCP 续租（`ipconfig /renew`）照常成功，不做其他验证。

#[cfg(not(windows))]
fn main() {
    eprintln!("locktest 只能在 Windows 上运行");
}

#[cfg(windows)]
fn main() {
    std::process::exit(win::run());
}

#[cfg(windows)]
mod win {
    use std::io::{Read, Write};
    use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use egress_guard::blockall::BlockAllPolicy;
    use egress_guard::config::{Config, RawConfig};
    use egress_guard::controller::{Firewall, Rules};
    use egress_guard::engine::{self, Status};
    use egress_guard::leaklock::LeakLockPolicy;
    use egress_guard::wfpcore::lock_exempt;
    use egress_guard::win::{nics, wfp};

    const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
    const CURL: &str = r"C:\Windows\System32\curl.exe";

    struct Report {
        failed: u32,
    }

    impl Report {
        fn check(&mut self, ok: bool, what: &str, detail: impl std::fmt::Display) {
            if !ok {
                self.failed += 1;
            }
            println!("{}  {what}（{detail}）", if ok { "通过" } else { "失败" });
        }
    }

    #[derive(Debug, PartialEq)]
    enum Outcome {
        Connected,
        /// 被防火墙拒绝（立即返回 10013）。
        Denied,
        TimedOut,
        Other(String),
    }

    /// TCP 连接的结果和耗时。
    fn tcp(addr: SocketAddr, timeout: Duration) -> (Outcome, Duration, Option<TcpStream>) {
        let t = Instant::now();
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => (Outcome::Connected, t.elapsed(), Some(s)),
            Err(e) => {
                let o = match (e.raw_os_error(), e.kind()) {
                    (Some(10013), _) => Outcome::Denied,
                    (_, std::io::ErrorKind::TimedOut) => Outcome::TimedOut,
                    _ => Outcome::Other(format!("{e}")),
                };
                (o, t.elapsed(), None)
            }
        }
    }

    fn show(o: &(Outcome, Duration, Option<TcpStream>)) -> String {
        format!("{:?}，{} 毫秒", o.0, o.1.as_millis())
    }

    /// 在已有的连接上发一个 HTTP 请求，读到回应的第一行。
    fn http_on(stream: &mut TcpStream, host: &str) -> Result<String, String> {
        stream.set_read_timeout(Some(Duration::from_secs(4))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(4))).ok();
        stream
            .write_all(format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n").as_bytes())
            .map_err(|e| format!("发送失败：{e}"))?;
        let mut buf = [0u8; 64];
        match stream.read(&mut buf) {
            Ok(0) => Err("连接被关闭".into()),
            Ok(n) => Ok(String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_owned()),
            Err(e) => Err(format!("读取失败：{e}")),
        }
    }

    /// 向 DNS 服务器发一个 UDP 查询（example.com A），等回应。
    fn udp_dns(server: SocketAddr) -> Result<usize, String> {
        let s = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("绑定失败：{e}"))?;
        s.set_read_timeout(Some(Duration::from_secs(3))).ok();
        let q: &[u8] = &[
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o',
            b'm', 0, 0, 1, 0, 1,
        ];
        s.send_to(q, server).map_err(|e| format!("发送失败：{e}"))?;
        let mut buf = [0u8; 512];
        s.recv_from(&mut buf).map(|(n, _)| n).map_err(|e| format!("没有回应：{e}"))
    }

    /// 本机回环上的一次 TCP 连接。
    fn loopback() -> Outcome {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        tcp(addr, Duration::from_secs(2)).0
    }

    /// 用系统自带的 curl 访问（另一个程序发起的连接）；返回是否成功和输出。
    fn curl(url: &str) -> (bool, String) {
        let out = Command::new(CURL).args(["-m", "5", "-s", "-o", "NUL", "-w", "%{http_code}", url]).output();
        match out {
            Ok(o) => (o.status.success(), format!("{} 退出码 {:?}", String::from_utf8_lossy(&o.stdout), o.status.code())),
            Err(e) => (false, format!("无法运行 curl：{e}")),
        }
    }

    fn resolve(host: &str) -> SocketAddr {
        (host, 80).to_socket_addrs().expect("解析域名").find(|a| a.is_ipv4()).expect("没有 IPv4 地址")
    }

    fn print_nics(title: &str) {
        println!("\n{title}");
        match nics::list() {
            Some(list) => {
                for n in &list {
                    println!(
                        "  {:<28} {:<46} 类型 {:<3} 硬件 {:<5} 已连接 {:<5} {}",
                        n.name,
                        n.description,
                        n.if_type,
                        n.hardware,
                        n.up,
                        if lock_exempt(n, &[]) { "不上锁" } else { "上锁" }
                    );
                }
            }
            None => println!("  列不出网卡"),
        }
    }

    fn run_cmd(cmd: &str) {
        let t = Instant::now();
        let st = Command::new("cmd").args(["/C", cmd]).status();
        println!("  运行 {cmd}：{:?}，{} 毫秒", st.map(|s| s.code()), t.elapsed().as_millis());
    }

    struct Args {
        allow_apps: Vec<PathBuf>,
        up: Option<String>,
        down: Option<String>,
        tunnel_ip: Option<IpAddr>,
        tunnel_name: Option<String>,
        dhcp: bool,
    }

    fn args() -> Args {
        let mut a = Args { allow_apps: Vec::new(), up: None, down: None, tunnel_ip: None, tunnel_name: None, dhcp: false };
        let mut it = std::env::args().skip(1);
        while let Some(k) = it.next() {
            let mut v = || it.next().unwrap_or_else(|| panic!("{k} 缺少参数"));
            match k.as_str() {
                "--allow-app" => a.allow_apps.push(v().into()),
                "--up" => a.up = Some(v()),
                "--down" => a.down = Some(v()),
                "--tunnel-ip" => a.tunnel_ip = Some(v().parse().expect("隧道地址")),
                "--tunnel-name" => a.tunnel_name = Some(v()),
                "--dhcp" => a.dhcp = true,
                other => panic!("未知参数 {other}"),
            }
        }
        a
    }

    /// `ipconfig /renew`：是否成功，以及输出里和续租有关的几行。
    fn dhcp_renew() -> (bool, String) {
        let t = Instant::now();
        match Command::new("ipconfig").arg("/renew").output() {
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
                let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| l.contains("IPv4") || l.contains("DHCP") || l.contains("rror")).collect();
                (o.status.success(), format!("退出码 {:?}，{} 毫秒；{}", o.status.code(), t.elapsed().as_millis(), lines.join(" | ")))
            }
            Err(e) => (false, format!("无法运行 ipconfig：{e}")),
        }
    }

    /// 锁开着时 DHCP 续租照常成功。
    fn run_dhcp(args: &Args) -> i32 {
        let mut r = Report { failed: 0 };
        let (ok, out) = dhcp_renew();
        println!("开锁之前续租：{ok}（{out}）");
        if !ok {
            println!("这台机器不开锁也续租不了，跳过");
            return 0;
        }
        let mut fw = wfp::open().expect("打开 WFP（需要管理员）");
        let policy = LeakLockPolicy { allow_apps: args.allow_apps.clone(), ..Default::default() };
        fw.set_rules(Rules { leak_lock: Some(policy), ..Default::default() }).expect("装上锁");
        let x = tcp(resolve_ip("1.1.1.1:80"), CONNECT_TIMEOUT);
        r.check(x.0 != Outcome::Connected, "锁生效（名单为空，连不上外网）", show(&x));
        let (ok, out) = dhcp_renew();
        r.check(ok, "锁开着时 DHCP 续租成功", out);
        drop(fw);
        println!("\n结果：{}", if r.failed == 0 { "全部通过".to_owned() } else { format!("{} 项失败", r.failed) });
        i32::from(r.failed != 0)
    }

    fn resolve_ip(s: &str) -> SocketAddr {
        s.parse().expect("地址")
    }

    pub fn run() -> i32 {
        let args = args();
        if args.dhcp {
            return run_dhcp(&args);
        }
        let mut r = Report { failed: 0 };
        // A 在名单里，B 不在
        let a = resolve("one.one.one.one");
        let b = resolve("example.com");
        let dns_b: SocketAddr = "8.8.8.8:53".parse().unwrap();
        println!("名单里的地址 A = {}，名单外的地址 B = {}，名单外的 DNS = {}", a.ip(), b.ip(), dns_b);
        println!("一直放行的程序：{:?}", args.allow_apps);
        print_nics("本机网卡：");

        // ---------- 1. 开锁之前 ----------
        println!("\n== 1. 开锁之前 ==");
        let before_a = tcp(a, CONNECT_TIMEOUT);
        let before_b = tcp(b, CONNECT_TIMEOUT);
        r.check(before_a.0 == Outcome::Connected, "连 A", show(&before_a));
        r.check(before_b.0 == Outcome::Connected, "连 B", show(&before_b));
        let d = udp_dns(dns_b);
        r.check(d.is_ok(), "向名单外的 DNS 发 UDP 查询", format!("{d:?}"));
        let (ok, out) = curl(&format!("http://{}/", b.ip()));
        r.check(ok, "curl 访问 B", out);
        // 开锁之前建立、开锁之后继续用的连接
        let mut keep_a = before_a.2.expect("A 的连接");
        let mut keep_b = before_b.2.expect("B 的连接");
        r.check(http_on(&mut keep_b, "example.com").is_ok(), "在 B 的连接上收发", "开锁之前");

        // ---------- 2. 只有锁 ----------
        println!("\n== 2. 开锁（名单：A；放行程序：运行器） ==");
        let mut fw = wfp::open().expect("打开 WFP（需要管理员）");
        let policy = LeakLockPolicy {
            allow_remote: vec![ipnet::IpNet::from(a.ip())],
            allow_apps: args.allow_apps.clone(),
            ..Default::default()
        };
        let t = Instant::now();
        let set = fw.set_rules(Rules { leak_lock: Some(policy.clone()), ..Default::default() });
        r.check(set.is_ok(), "装上锁的规则（含 IPv6 层的邻居发现、DHCPv6）", format!("{set:?}，{} 毫秒", t.elapsed().as_millis()));
        let st = fw.leak_lock();
        println!("  状态：{st:?}；降级说明：{:?}", fw.degraded());
        r.check(st.as_ref().is_some_and(|s| s.active() && !s.locked.is_empty()), "锁生效并列出了锁住的网卡", format!("{st:?}"));

        let x = tcp(a, CONNECT_TIMEOUT);
        r.check(x.0 == Outcome::Connected, "连 A（名单里）仍然能连", show(&x));
        let x = tcp(b, CONNECT_TIMEOUT);
        r.check(x.0 != Outcome::Connected, "连 B（名单外）连不上", show(&x));
        let d = udp_dns(dns_b);
        r.check(d.is_err(), "向名单外的 DNS 发 UDP 查询发不出去或没有回应", format!("{d:?}"));
        r.check(loopback() == Outcome::Connected, "本机回环不受影响", "127.0.0.1");
        let h = http_on(&mut keep_a, "one.one.one.one");
        r.check(h.is_ok(), "开锁前建立的 A 的连接还能用", format!("{h:?}"));
        let h = http_on(&mut keep_b, "example.com");
        r.check(h.is_err(), "开锁前建立的 B 的连接被切断", format!("{h:?}"));
        let (ok, out) = curl(&format!("http://{}/", b.ip()));
        r.check(!ok, "curl（不在放行程序里）访问 B 失败", out);

        // 放行程序：把 curl 加进去
        let mut with_curl = policy.clone();
        with_curl.allow_apps.push(CURL.into());
        let set = fw.set_rules(Rules { leak_lock: Some(with_curl), ..Default::default() });
        r.check(set.is_ok(), "更新锁：把 curl 加为放行程序", format!("{set:?}"));
        let (ok, out) = curl(&format!("http://{}/", b.ip()));
        r.check(ok, "curl（放行程序）访问 B 成功", out);
        let x = tcp(b, CONNECT_TIMEOUT);
        r.check(x.0 != Outcome::Connected, "本程序（不是放行程序）连 B 仍然连不上", show(&x));

        // ---------- 3. 锁 + 全局断网 ----------
        println!("\n== 3. 锁 + 全局断网（阻断中）：两个子层各自裁决 ==");
        let rules = Rules { leak_lock: Some(policy.clone()), block_all: Some(BlockAllPolicy::default()), ..Default::default() };
        let set = fw.set_rules(rules).and_then(|()| fw.block());
        r.check(set.is_ok(), "装上全局断网并阻断", format!("{set:?}"));
        let x = tcp(a, CONNECT_TIMEOUT);
        r.check(x.0 == Outcome::Connected, "本程序连 A：全局断网放行本程序，锁放行 A", show(&x));
        let x = tcp(b, CONNECT_TIMEOUT);
        r.check(x.0 != Outcome::Connected, "本程序连 B：全局断网放行本程序，但穿不过锁", show(&x));
        let (ok, out) = curl(&format!("http://{}/", a.ip()));
        r.check(!ok, "curl 访问 A：锁放行 A，但解除不了全局断网", out);
        let un = fw.unblock();
        r.check(un.is_ok(), "放行（撤掉全局断网）", format!("{un:?}"));
        let x = tcp(b, CONNECT_TIMEOUT);
        r.check(x.0 != Outcome::Connected, "放行之后锁还在：连 B 连不上", show(&x));

        // ---------- 4. 关锁 ----------
        println!("\n== 4. 关锁 ==");
        let set = fw.set_rules(Rules::default());
        r.check(set.is_ok() && fw.leak_lock().is_none(), "关掉锁", format!("{set:?}"));
        let x = tcp(b, CONNECT_TIMEOUT);
        r.check(x.0 == Outcome::Connected, "连 B 恢复", show(&x));
        drop(fw);

        // ---------- 5. 引擎 + VPN 网卡 ----------
        if let (Some(up), Some(down), Some(tip), Some(tname)) = (&args.up, &args.down, args.tunnel_ip, &args.tunnel_name) {
            println!("\n== 5. 引擎运行中：VPN 网卡新建后自动放行 ==");
            let mut raw = RawConfig::default();
            raw.leak_lock.enabled = true;
            raw.leak_lock.allow_remote = vec![a.ip().to_string()];
            raw.leak_lock.allow_apps = args.allow_apps.clone();
            raw.behavior.start_blocked = false;
            raw.detect.interval_secs = 3600;
            let cfg = Config::from_raw(raw).expect("配置");
            let status: Arc<Mutex<Status>> = Arc::default();
            let sink = status.clone();
            let handle = engine::spawn(cfg, false, true, None, Arc::new(move |s: &Status| *sink.lock().unwrap() = s.clone()));
            let wait = |what: &str, pred: &dyn Fn(&Status) -> bool, secs: u64| -> Option<Duration> {
                let t = Instant::now();
                while t.elapsed() < Duration::from_secs(secs) {
                    if pred(&status.lock().unwrap()) {
                        return Some(t.elapsed());
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                println!("  等待「{what}」超时：{:?}", status.lock().unwrap().leak_lock);
                None
            };
            let on = wait("锁生效", &|s| s.leak_lock.as_ref().is_some_and(|l| l.active()), 10);
            r.check(on.is_some(), "引擎装上锁", format!("{:?}", status.lock().unwrap().leak_lock));
            let target = SocketAddr::new(tip, 9);

            // 没有 VPN 时，去隧道地址的流量走默认路由（物理网卡）：被锁拦下
            let x = tcp(target, Duration::from_secs(2));
            r.check(x.0 == Outcome::Denied, "VPN 没连上：去隧道地址的连接走物理网卡，被锁拒绝", show(&x));

            let t = Instant::now();
            run_cmd(up);
            let seen = wait("隧道网卡不受影响", &|s| s.leak_lock.as_ref().is_some_and(|l| l.exempt.iter().any(|n| n == tname)), 20);
            r.check(
                seen.is_some(),
                "VPN 网卡出现后自动列为不受影响",
                format!("从运行连接命令起 {} 毫秒；{:?}", t.elapsed().as_millis(), status.lock().unwrap().leak_lock),
            );
            print_nics("连上 VPN 之后的网卡：");
            // 隧道对端不存在：放行的连接会一直等到超时；被锁拦下的连接立即被拒绝
            std::thread::sleep(Duration::from_millis(500));
            let x = tcp(target, Duration::from_secs(3));
            r.check(
                x.0 == Outcome::TimedOut,
                "走 VPN 网卡的连接没有被锁拦下（对端不存在，所以是超时而不是被拒绝）",
                show(&x),
            );
            let x = tcp(b, CONNECT_TIMEOUT);
            r.check(x.0 != Outcome::Connected, "连着 VPN 时，物理网卡上连 B 仍然连不上", show(&x));
            let x = tcp(a, CONNECT_TIMEOUT);
            r.check(x.0 == Outcome::Connected, "连着 VPN 时，物理网卡上连 A 仍然能连", show(&x));

            // 断开再连上：网卡被删掉重建（LUID 变了），照样自动放行
            run_cmd(down);
            let gone = wait("隧道网卡消失", &|s| s.leak_lock.as_ref().is_some_and(|l| !l.exempt.iter().any(|n| n == tname)), 20);
            r.check(gone.is_some(), "VPN 断开后从名单里消失", format!("{:?}", status.lock().unwrap().leak_lock));
            let x = tcp(target, Duration::from_secs(2));
            r.check(x.0 == Outcome::Denied, "VPN 断开后去隧道地址的连接又被锁拒绝", show(&x));
            let t = Instant::now();
            run_cmd(up);
            let seen = wait("隧道网卡再次不受影响", &|s| s.leak_lock.as_ref().is_some_and(|l| l.exempt.iter().any(|n| n == tname)), 20);
            r.check(seen.is_some(), "VPN 重新连上（网卡重建）后再次自动放行", format!("从运行连接命令起 {} 毫秒", t.elapsed().as_millis()));
            std::thread::sleep(Duration::from_millis(500));
            let x = tcp(target, Duration::from_secs(3));
            r.check(x.0 == Outcome::TimedOut, "重建后的 VPN 网卡上的连接没有被锁拦下", show(&x));
            run_cmd(down);

            let stop = handle.shutdown();
            r.check(stop.is_ok(), "引擎退出", format!("{stop:?}"));
            let x = tcp(b, CONNECT_TIMEOUT);
            r.check(x.0 == Outcome::Connected, "引擎退出后锁解除：连 B 恢复", show(&x));
        } else {
            println!("\n（没有给 --up/--down/--tunnel-ip/--tunnel-name，跳过 VPN 网卡的验证）");
        }

        println!("\n结果：{}", if r.failed == 0 { "全部通过".to_owned() } else { format!("{} 项失败", r.failed) });
        i32::from(r.failed != 0)
    }
}
