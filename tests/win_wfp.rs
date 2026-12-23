//! Windows：装上真实的 WFP 规则，核对该断的连接是不是真的断了、该放行的是不是还通
//! （按应用断网、全局断网和它的例外、始终阻断 IPv6、防泄露锁）。
//!
//! 期间会短暂切断这台机器的网络（不到一分钟），还会给物理网卡临时加一个 IPv6 地址，所以只在设了环境变量
//! `EGRESS_GUARD_WFP_TEST` 时进行（CI 的 Windows 作业），需要管理员权限和能上外网的网络：
//!
//! ```powershell
//! $env:EGRESS_GUARD_WFP_TEST = 1; cargo test --test win_wfp -- --nocapture
//! ```
#![cfg(windows)]

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use egress_guard::blockall::BlockAllPolicy;
use egress_guard::controller::{Firewall, Rules};
use egress_guard::leaklock::LeakLockPolicy;
use egress_guard::win::{nics, procs, wfp};
use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

const CURL: &str = r"C:\Windows\System32\curl.exe";
const NSLOOKUP: &str = r"C:\Windows\System32\nslookup.exe";
const NETSH: &str = r"C:\Windows\System32\netsh.exe";
const PKTMON: &str = r"C:\Windows\System32\PktMon.exe";

/// 没有通过的项目。全部做完、规则都撤掉之后再一起报告。
#[derive(Default)]
struct Checks(Vec<String>);

impl Checks {
    fn check(&mut self, ok: bool, what: &str) {
        println!("{}  {what}", if ok { "通过" } else { "失败" });
        if !ok {
            self.0.push(what.to_owned());
        }
    }
}

/// 应该通的连接：外网偶尔超时，最多试 3 次。
fn reachable(f: impl Fn() -> bool) -> bool {
    (0..3).any(|_| f())
}

/// 用系统自带的 curl 访问（本程序以外的程序发起的连接）；有回应就算通，不管状态码。
fn curl(url: &str) -> bool {
    let args = ["-s", "-o", "NUL", "-m", "5", "--noproxy", "*", url];
    Command::new(CURL).args(args).status().expect("运行 curl").success()
}

/// 用 nslookup 直接向这台服务器查询（本程序以外的程序发的 UDP）；查到地址就算通。
fn nslookup(server: IpAddr) -> bool {
    let out = Command::new(NSLOOKUP).args(["-timeout=1", "-retry=1", "example.com.", &server.to_string()]).output();
    let text = String::from_utf8_lossy(&out.expect("运行 nslookup").stdout).into_owned();
    text.split_whitespace().filter_map(|w| w.parse::<IpAddr>().ok()).any(|ip| ip != server)
}

#[derive(Debug, PartialEq)]
enum Tcp {
    Connected,
    /// 被防火墙拒绝（WSAEACCES，立即返回）。
    Denied,
    /// 超时、不可达等。
    Other,
}

/// 本程序直接连接（规则里的「本工具自身」就是本程序）。
fn tcp(addr: SocketAddr) -> Tcp {
    match TcpStream::connect_timeout(&addr, Duration::from_secs(4)) {
        Ok(_) => Tcp::Connected,
        Err(e) if e.raw_os_error() == Some(10013) => Tcp::Denied,
        Err(_) => Tcp::Other,
    }
}

/// 本机回环上的小服务器（对什么请求都回空的 200），返回访问它的网址。
fn serve(addr: &str) -> String {
    let l = TcpListener::bind(addr).unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let _ = s.read(&mut [0; 1024]);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    url
}

/// GitHub 运行器的程序：断网期间放行，免得作业被当成失联。
fn runner() -> Vec<PathBuf> {
    let list = procs::list_processes();
    list.into_iter().filter(|p| p.name.to_lowercase().starts_with("runner.")).map(|p| p.path.into()).collect()
}

fn netsh(args: &str) -> String {
    let out = Command::new(NETSH).args(args.split(' ')).output().expect("运行 netsh");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// 运行 `f` 期间，网卡有没有发出过询问 `who` 的 IPv6 邻居请求。用系统自带的 pktmon 在网卡上抓包：
/// 被防火墙丢弃的到不了网卡，抓不到。
fn solicits(who: &str, f: impl FnOnce()) -> bool {
    let file = |ext: &str| std::env::temp_dir().join(format!("egress-guard-wfp-test.{ext}")).display().to_string();
    let (etl, txt) = (file("etl"), file("txt"));
    let pktmon = |args: &[&str]| {
        let out = Command::new(PKTMON).args(args).output().expect("运行 pktmon");
        assert!(out.status.success(), "pktmon {args:?}：{}", String::from_utf8_lossy(&out.stdout));
    };
    pktmon(&["filter", "remove"]);
    pktmon(&["filter", "add", "ndp", "-t", "ICMPv6"]);
    pktmon(&["start", "--capture", "--comp", "nics", "--file-name", &etl]);
    f();
    pktmon(&["stop"]);
    pktmon(&["filter", "remove"]);
    pktmon(&["etl2txt", &etl, "--out", &txt]);
    // 转出来的文字是 UTF-16
    let raw = std::fs::read(&txt).expect("读 pktmon 的输出");
    let text = String::from_utf16_lossy(&raw.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect::<Vec<_>>());
    let seen: Vec<&str> = text.lines().filter(|l| l.contains("ICMP6")).collect();
    let found = seen.iter().any(|l| l.contains(&format!("who has {who}")));
    if !found {
        println!("没有抓到询问 {who} 的邻居请求，抓到的 ICMPv6：{seen:#?}");
    }
    let _ = (std::fs::remove_file(&etl), std::fs::remove_file(&txt));
    found
}

/// 给物理网卡临时加上的 IPv6 地址和默认路由（下一跳不存在）：云端的机器没有 IPv6 网络，加上以后去外网 IPv6 地址的
/// 连接才会交给这块网卡，轮得到防火墙裁决。被拒绝时立即返回，没被拒绝时等到超时。丢弃时删掉。
struct TempV6(u32);

impl TempV6 {
    fn add() -> Option<Self> {
        let nic = nics::list()?.into_iter().find(|n| n.hardware && n.up)?;
        let mut idx = 0;
        unsafe { ConvertInterfaceLuidToIndex(&NET_LUID_LH { Value: nic.luid }, &mut idx) }.ok().ok()?;
        netsh(&format!("interface ipv6 add address interface={idx} address=2001:db8:99::2/64 store=active"));
        netsh(&format!("interface ipv6 add route prefix=::/0 interface={idx} nexthop=fe80::99 store=active"));
        // 新地址要先查重（约 1 秒）才能用
        std::thread::sleep(Duration::from_secs(3));
        Some(TempV6(idx))
    }
}

impl Drop for TempV6 {
    fn drop(&mut self) {
        netsh(&format!("interface ipv6 delete route prefix=::/0 interface={} nexthop=fe80::99 store=active", self.0));
        netsh(&format!("interface ipv6 delete address interface={} address=2001:db8:99::2 store=active", self.0));
    }
}

#[test]
fn real_rules_cut_and_allow() {
    if std::env::var_os("EGRESS_GUARD_WFP_TEST").is_none() {
        println!("没有设 EGRESS_GUARD_WFP_TEST，跳过");
        return;
    }
    let mut c = Checks::default();
    let v4 = |host: &str| (host, 80).to_socket_addrs().expect("解析域名").find(SocketAddr::is_ipv4).expect("没有 IPv4 地址");
    // A 会列为例外，B 不会
    let (a, b) = (v4("one.one.one.one"), v4("example.com"));
    let (url_a, url_b) = (format!("http://{}/", a.ip()), format!("http://{}/", b.ip()));
    let (local4, local6) = (serve("127.0.0.1:0"), serve("[::1]:0"));
    let dns: IpAddr = "8.8.8.8".parse().unwrap();
    let runner = runner();
    println!("例外地址 A = {}，其他地址 B = {}，一直放行的程序：{runner:?}", a.ip(), b.ip());

    println!("== 装规则之前");
    c.check(reachable(|| curl(&url_a)) && reachable(|| curl(&url_b)), "curl 能访问 A、B");
    c.check(curl(&local4) && curl(&local6), "curl 能访问本机回环");
    c.check(reachable(|| nslookup(dns)), "nslookup 能查询");

    let mut fw = wfp::open().expect("打开 WFP（需要管理员）");

    println!("== 按应用断网（受控应用：curl）");
    fw.set_rules(Rules { apps: vec![CURL.into()], kill_existing_tcp: true, ..Default::default() }).unwrap();
    fw.block().unwrap();
    c.check(!curl(&url_b), "受控应用断网");
    c.check(!curl(&local4), "受控应用的本机回环也断开");
    c.check(reachable(|| tcp(b) == Tcp::Connected), "其他程序照常联网");
    fw.unblock().unwrap();
    c.check(reachable(|| curl(&url_b)), "放行后受控应用恢复");

    println!("== 全局断网");
    let mut policy = BlockAllPolicy {
        allow_lan: true,
        allow_dns: false,
        allow_apps: runner.clone(),
        // 第二条与「放行局域网」的网段重复
        allow_remote: vec![a.ip().into(), "10.0.0.0/8".parse().unwrap()],
    };
    fw.set_rules(Rules { block_all: Some(policy.clone()), kill_existing_tcp: true, ..Default::default() }).unwrap();
    fw.block().unwrap();
    c.check(!curl(&url_b), "其他程序断网");
    c.check(reachable(|| curl(&url_a)), "例外地址放行");
    c.check(curl(&local4) && curl(&local6), "本机回环放行（IPv4、IPv6）");
    c.check(reachable(|| tcp(b) == Tcp::Connected), "本工具自身放行");
    c.check(!nslookup(dns), "没放行 DNS 时查询不了");
    policy.allow_dns = true;
    policy.allow_apps.push(CURL.into());
    fw.set_rules(Rules { block_all: Some(policy.clone()), ..Default::default() }).unwrap();
    c.check(reachable(|| nslookup(dns)), "放行 DNS 后能查询");
    c.check(reachable(|| curl(&url_b)), "例外程序放行");
    fw.set_rules(Rules { apps: vec![CURL.into()], block_all: Some(policy.clone()), ..Default::default() }).unwrap();
    c.check(!curl(&url_a) && !curl(&url_b), "受控应用不享受例外");
    fw.unblock().unwrap();
    c.check(reachable(|| curl(&url_b)), "放行后恢复");

    println!("== 防泄露锁");
    let lock = LeakLockPolicy { allow_remote: vec![a.ip().into()], allow_apps: runner, ..Default::default() };
    fw.set_rules(Rules { leak_lock: Some(lock), ..Default::default() }).unwrap();
    c.check(fw.leak_lock().is_some_and(|s| s.active() && !s.locked.is_empty()), "锁住了物理网卡");
    c.check(!curl(&url_b) && tcp(b) == Tcp::Denied, "名单以外的地址连不上，本工具也一样");
    c.check(reachable(|| curl(&url_a)), "名单里的地址放行");
    c.check(curl(&local4), "本机回环不受影响");
    fw.set_rules(Rules::default()).unwrap();
    c.check(reachable(|| curl(&url_b)), "关锁后恢复");

    println!("== 放行期间始终阻断 IPv6");
    if let Some(_v6) = TempV6::add() {
        let b6: SocketAddr = "[2001:4860:4860::8888]:443".parse().unwrap();
        // 被拒绝时 curl 立即返回，没被拒绝时要等连接超时
        let curl_time = || {
            let t = Instant::now();
            curl("http://[2001:4860:4860::8888]/");
            t.elapsed()
        };
        c.check(tcp(b6) == Tcp::Other && curl_time() > Duration::from_secs(2), "没有规则时 IPv6 连接不被拒绝（对端不通，等到超时）");
        fw.set_rules(Rules { apps: vec![CURL.into()], block_ipv6: true, ..Default::default() }).unwrap();
        c.check(curl_time() < Duration::from_secs(2), "受控应用的 IPv6 立即被拒绝");
        c.check(tcp(b6) == Tcp::Other && reachable(|| curl(&url_b)), "其他程序的 IPv6、受控应用的 IPv4 不受影响");
        // 关掉「放行局域网」：它的网段里有组播，会把邻居请求一起放行，看不出专门放行邻居发现的规则在不在
        policy.allow_lan = false;
        let mut rules = Rules { block_all: Some(policy), block_ipv6: true, ..Default::default() };
        fw.set_rules(rules.clone()).unwrap();
        c.check(tcp(b6) == Tcp::Denied, "开着全局断网时，本机的 IPv6 都被拒绝");
        c.check(reachable(|| tcp(b) == Tcp::Connected), "IPv4 不受影响");
        rules.v6_probe = true;
        fw.set_rules(rules).unwrap();
        c.check(tcp(b6) == Tcp::Other, "过渡期间本工具的 IPv6 检测放行");
        // 连同一网段里不存在的地址，系统要先发邻居请求
        let sent = solicits("2001:db8:99::20", || {
            tcp("[2001:db8:99::20]:80".parse().unwrap());
        });
        c.check(sent, "全局断网时放行 IPv6 邻居发现");
    } else {
        c.check(false, "给物理网卡加上临时的 IPv6 地址");
    }

    drop(fw);
    c.check(reachable(|| curl(&url_b)), "关闭后规则全部移除");
    assert!(c.0.is_empty(), "{} 项没有通过：{}", c.0.len(), c.0.join("；"));
}
