//! 防泄露锁的真机验证（Windows，管理员）：真实的 WFP 规则 + 真实的网卡。
//!
//! 会短暂切断本机物理网卡上除名单以外的连接（每个阶段几秒到十几秒），结束时全部解除。
//!
//! ```text
//! locktest [--allow-app <exe>]... [--up <cmd> --down <cmd> --tunnel-ip <ip> --tunnel-name <网卡名>] [--dhcp | --v6]
//! ```
//!
//! - `--allow-app`：验证期间一直放行的程序（例如 CI 的运行器，免得它和服务器断开）。
//! - `--up/--down`：连上、断开一个 VPN（例如 WireGuard 隧道服务）的命令；`--tunnel-ip` 是只走隧道的一个地址，
//!   `--tunnel-name` 是隧道网卡的名称。给了这些参数才验证「VPN 网卡不受影响、新建后自动放行」。
//! - `--dhcp`：只验证锁开着时物理网卡放掉地址后能重新从 DHCP 拿到地址（`ipconfig /release` 再 `/renew`，
//!   期间这台机器会断网几秒），不做其他验证。
//! - `--v6`：只验证 IPv6：给物理网卡临时加一个 IPv6 地址和默认路由（对端不存在），看名单外的 IPv6 连接被锁拒绝、
//!   名单里的不被拒绝，结束时删掉。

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
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use egress_guard::blockall::BlockAllPolicy;
    use egress_guard::config::{Config, RawConfig};
    use egress_guard::controller::{Firewall, Rules};
    use egress_guard::engine::{self, Status};
    use egress_guard::leaklock::LeakLockPolicy;
    use egress_guard::leaktest::ifaces;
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
        v6: bool,
    }

    fn args() -> Args {
        let mut a = Args { allow_apps: Vec::new(), up: None, down: None, tunnel_ip: None, tunnel_name: None, dhcp: false, v6: false };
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
                "--v6" => a.v6 = true,
                other => panic!("未知参数 {other}"),
            }
        }
        a
    }

    /// 运行 ipconfig：是否成功，以及输出里和地址、DHCP 有关的几行。
    fn ipconfig(args: &[&str]) -> (bool, String) {
        let t = Instant::now();
        match Command::new("ipconfig").args(args).output() {
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
                let keep = ["IPv4", "DHCP", "Lease", "rror", "unable", "failed"];
                let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| keep.iter().any(|k| l.contains(k))).collect();
                (o.status.success(), format!("退出码 {:?}，{} 毫秒；{}", o.status.code(), t.elapsed().as_millis(), lines.join(" | ")))
            }
            Err(e) => (false, format!("无法运行 ipconfig：{e}")),
        }
    }

    /// 这块网卡上现在的 IPv4 地址（不算 169.254 的自动地址）。
    fn v4_of(name: &str) -> Vec<Ipv4Addr> {
        ifaces::adapters()
            .into_iter()
            .filter(|a| a.name == name)
            .flat_map(|a| a.addrs)
            .filter_map(|ip| match ip {
                IpAddr::V4(v) if !v.is_link_local() => Some(v),
                _ => None,
            })
            .collect()
    }

    /// 等这块网卡的 IPv4 地址出现（want = true）或消失，最多等 limit；返回是否等到、最后看到的地址和用时。
    fn wait_v4(name: &str, want: bool, limit: Duration) -> (bool, Vec<Ipv4Addr>, Duration) {
        let t = Instant::now();
        loop {
            let v = v4_of(name);
            if v.is_empty() != want {
                return (true, v, t.elapsed());
            }
            if t.elapsed() >= limit {
                return (false, v, t.elapsed());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// 锁开着时，物理网卡放掉地址后能重新从 DHCP 拿到地址（和新插上一块网卡、新连上一个 Wi-Fi 是同一个过程：
    /// 网卡还没有地址，从 0.0.0.0:68 向 255.255.255.255:67 广播）。
    fn run_dhcp(args: &Args) -> i32 {
        let mut r = Report { failed: 0 };
        let Some(nic) = nics::list().unwrap_or_default().into_iter().find(|n| n.hardware && n.up) else {
            println!("没有连着的硬件网卡，跳过");
            return 0;
        };
        let name = nic.name.as_str();
        let before = v4_of(name);
        println!("网卡 {name}（{}）：现在的地址 {before:?}", nic.description);
        println!("  ipconfig /all：{}", ipconfig(&["/all"]).1);
        if before.is_empty() {
            println!("这块网卡没有 IPv4 地址，跳过");
            return 0;
        }

        let mut fw = wfp::open().expect("打开 WFP（需要管理员）");
        let policy = LeakLockPolicy { allow_apps: args.allow_apps.clone(), ..Default::default() };
        fw.set_rules(Rules { leak_lock: Some(policy), ..Default::default() }).expect("装上锁");
        let x = tcp(resolve_ip("1.1.1.1:80"), CONNECT_TIMEOUT);
        r.check(x.0 != Outcome::Connected, "锁生效（名单为空，连不上外网）", show(&x));

        let (_, out) = ipconfig(&["/release", name]);
        println!("  放掉地址：{out}");
        let (gone, left, took) = wait_v4(name, false, Duration::from_secs(10));
        if !gone {
            // 地址不是 DHCP 给的（或系统不让放）：这台机器验证不了，不算失败
            println!("地址没有被放掉（{left:?}），这块网卡多半不是用 DHCP 取的地址，跳过");
            drop(fw);
            return 0;
        }
        println!("  地址已放掉（{} 毫秒）", took.as_millis());

        let t = Instant::now();
        let (_, out) = ipconfig(&["/renew", name]);
        let (back, now, _) = wait_v4(name, true, Duration::from_secs(30));
        r.check(back, "锁开着时，没有地址的物理网卡重新从 DHCP 拿到了地址", format!("{now:?}，{} 毫秒；{out}", t.elapsed().as_millis()));
        let x = tcp(resolve_ip("1.1.1.1:80"), CONNECT_TIMEOUT);
        r.check(x.0 != Outcome::Connected, "拿到地址之后锁仍然生效", show(&x));
        drop(fw);

        if !back {
            // 关了锁再取一次：分清是锁拦住了 DHCP，还是这台机器本来就取不回来
            let (_, out) = ipconfig(&["/renew", name]);
            let (ok, now, _) = wait_v4(name, true, Duration::from_secs(30));
            println!("  关锁之后重新获取：{}（{now:?}；{out}）", if ok { "成功，说明是锁拦住了 DHCP" } else { "仍然失败，和锁无关" });
        }
        println!("  ipconfig /all：{}", ipconfig(&["/all"]).1);
        let x = tcp(resolve_ip("1.1.1.1:80"), CONNECT_TIMEOUT);
        r.check(x.0 == Outcome::Connected, "关锁之后外网恢复", show(&x));
        println!("\n结果：{}", if r.failed == 0 { "全部通过".to_owned() } else { format!("{} 项失败", r.failed) });
        i32::from(r.failed != 0)
    }

    fn netsh(args: &str) -> bool {
        let out = Command::new("netsh").args(args.split(' ')).output();
        let (ok, text) = match &out {
            Ok(o) => (o.status.success(), String::from_utf8_lossy(&o.stdout).trim().replace("\r\n", " ")),
            Err(e) => (false, e.to_string()),
        };
        println!("  netsh {args}：{}{}", if ok { "成功" } else { "失败" }, if text.is_empty() { String::new() } else { format!("（{text}）") });
        ok
    }

    /// 网卡的接口序号（IPv6 链路本地地址要带上它才知道走哪块网卡）。
    fn if_index(name: &str) -> Option<u32> {
        let cmd = format!("(Get-NetAdapter -Name '{name}').ifIndex");
        let out = Command::new("powershell").args(["-NoProfile", "-Command", &cmd]).output().ok()?;
        String::from_utf8_lossy(&out.stdout).trim().parse().ok()
    }

    /// IPv6：名单外的地址在物理网卡上被锁拒绝，名单里的不被拒绝。
    ///
    /// 云端机器没有 IPv6 网络，所以给物理网卡临时加一个全球单播地址和默认路由（下一跳不存在）：
    /// 这样去外网 IPv6 地址的连接会真的交给这块网卡，轮得到防火墙裁决。不开锁时结果是超时或不可达，
    /// 被锁拒绝时是立即返回 10013，两者分得清。
    fn run_v6(args: &Args) -> i32 {
        let mut r = Report { failed: 0 };
        let Some(nic) = nics::list().unwrap_or_default().into_iter().find(|n| n.hardware && n.up) else {
            println!("没有连着的硬件网卡，跳过");
            return 0;
        };
        let Some(idx) = if_index(&nic.name) else {
            println!("查不到网卡 {} 的接口序号，跳过", nic.name);
            return 0;
        };
        println!("物理网卡 {}（接口序号 {idx}）", nic.name);
        let added_addr = netsh(&format!("interface ipv6 add address interface={idx} address=2001:db8:99::2/64 store=active"));
        let added_route = netsh(&format!("interface ipv6 add route prefix=::/0 interface={idx} nexthop=fe80::99 store=active"));
        std::thread::sleep(Duration::from_secs(4));
        println!("  这块网卡上的地址：{:?}", ifaces::adapters().into_iter().filter(|a| a.name == nic.name).flat_map(|a| a.addrs).collect::<Vec<_>>());

        let short = Duration::from_secs(3);
        let a6: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        let b6: SocketAddr = "[2001:4860:4860::8888]:443".parse().unwrap();
        let ll = SocketAddr::V6(SocketAddrV6::new("fe80::99".parse::<Ipv6Addr>().unwrap(), 80, 0, idx));
        let v6_loopback = || {
            let l = TcpListener::bind("[::1]:0").unwrap();
            tcp(l.local_addr().unwrap(), Duration::from_secs(2)).0
        };

        println!("\n== IPv6：开锁之前 ==");
        let base_a = tcp(a6, short);
        let base_b = tcp(b6, short);
        let base_l = tcp(ll, short);
        println!("  连 A6（{a6}）：{}", show(&base_a));
        println!("  连 B6（{b6}）：{}", show(&base_b));
        println!("  连同一网段的链路本地地址（{ll}）：{}", show(&base_l));
        // 没有路由时系统直接报「网络不可达」，轮不到防火墙：这种情况下全球地址验证不了
        let routed = |o: &Outcome| !matches!(o, Outcome::Other(e) if e.contains("10051"));
        let global_ok = routed(&base_a.0) && routed(&base_b.0);
        r.check(base_a.0 != Outcome::Denied && base_b.0 != Outcome::Denied && base_l.0 != Outcome::Denied, "开锁之前没有连接被防火墙拒绝", "见上");
        if !global_ok {
            println!("  没能配上 IPv6 默认路由，下面只验证链路本地地址");
        }

        println!("\n== IPv6：开锁（名单：A6；局域网关） ==");
        let mut fw = wfp::open().expect("打开 WFP（需要管理员）");
        let mut policy = LeakLockPolicy { allow_remote: vec![ipnet::IpNet::from(a6.ip())], allow_apps: args.allow_apps.clone(), ..Default::default() };
        let set = fw.set_rules(Rules { leak_lock: Some(policy.clone()), ..Default::default() });
        r.check(set.is_ok(), "装上锁", format!("{set:?}；{:?}", fw.leak_lock()));
        if global_ok {
            let x = tcp(b6, short);
            r.check(x.0 == Outcome::Denied, "连 B6（名单外的 IPv6 地址）被锁拒绝", show(&x));
            let x = tcp(a6, short);
            r.check(x.0 != Outcome::Denied, "连 A6（名单里的 IPv6 地址）没有被锁拒绝（对端不通，所以是超时或不可达）", show(&x));
        }
        let x = tcp(ll, short);
        r.check(x.0 == Outcome::Denied, "连同一网段的链路本地 IPv6 地址被锁拒绝（局域网没开）", show(&x));
        let x = v6_loopback();
        r.check(x == Outcome::Connected, "IPv6 本机回环不受影响（::1）", format!("{x:?}"));
        let x = tcp(resolve_ip("1.1.1.1:80"), CONNECT_TIMEOUT);
        r.check(x.0 == Outcome::Denied, "同时 IPv4 名单外的地址也被拒绝", show(&x));

        println!("\n== IPv6：开锁（名单：A6；局域网开） ==");
        policy.allow_lan = true;
        let set = fw.set_rules(Rules { leak_lock: Some(policy.clone()), ..Default::default() });
        r.check(set.is_ok(), "更新锁：打开局域网", format!("{set:?}"));
        let x = tcp(ll, short);
        r.check(x.0 != Outcome::Denied, "链路本地 IPv6 地址不再被拒绝", show(&x));
        if global_ok {
            let x = tcp(b6, short);
            r.check(x.0 == Outcome::Denied, "B6（外网 IPv6 地址）仍然被拒绝", show(&x));
        }

        println!("\n== IPv6：关锁 ==");
        drop(fw);
        let x = tcp(if global_ok { b6 } else { ll }, short);
        r.check(x.0 != Outcome::Denied, "关锁之后不再被拒绝", show(&x));

        if added_route {
            netsh(&format!("interface ipv6 delete route prefix=::/0 interface={idx} nexthop=fe80::99 store=active"));
        }
        if added_addr {
            netsh(&format!("interface ipv6 delete address interface={idx} address=2001:db8:99::2 store=active"));
        }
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
        if args.v6 {
            return run_v6(&args);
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
