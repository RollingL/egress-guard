use std::time::{Duration, Instant};
use egress_guard::egress::{EgressDetector, Family};
use egress_guard::leaktest::dns::HttpSource;

fn main() {
    let proxy = std::env::var("HTTPS_PROXY").ok();
    println!("== 出口 IP 服务");
    for url in ["https://4.ipw.cn", "https://api.ipify.org", "https://ifconfig.me/ip", "https://checkip.amazonaws.com", "https://api-ipv4.ip.sb/ip", "https://ipv4.icanhazip.com", "https://v4.ident.me", "https://6.ipw.cn", "https://api6.ipify.org", "https://v6.ident.me", "https://api-ipv6.ip.sb/ip", "https://ipv6.icanhazip.com"] {
        let d = EgressDetector::with_proxy(vec![url.into()], Duration::from_secs(10), Family::Any, proxy.as_deref());
        let t = Instant::now();
        let r = d.detect_direct();
        println!("{url}: {:?} ({} ms)", r.map_err(|e| format!("{e:#}")), t.elapsed().as_millis());
    }
    println!("== DNS HTTP 检测源");
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(egress_guard::egress::tls_config())
        .proxy(proxy.as_deref().map(|p| ureq::Proxy::new(p).unwrap()))
        .timeout_global(Some(Duration::from_secs(15)))
        .http_status_as_error(false)
        .user_agent(concat!("egress-guard/", env!("CARGO_PKG_VERSION")))
        .build()
        .into();
    for s in HttpSource::ALL {
        let url = s.url();
        let t = Instant::now();
        let r = agent.get(&url).header("Accept", "application/json").call();
        match r {
            Ok(mut resp) => {
                let st = resp.status().as_u16();
                let body = resp.body_mut().with_config().limit(64 * 1024).read_to_string().unwrap_or_default();
                let ips = serde_json::from_str::<serde_json::Value>(&body).map(|v| s.parse(&v));
                println!("{}: HTTP {st} ips={:?} ({} ms) body={}", s.name(), ips.map_err(|e| e.to_string()), t.elapsed().as_millis(), body.chars().take(160).collect::<String>().replace('\n', " "));
            }
            Err(e) => println!("{}: ERR {e} ({} ms) url={url}", s.name(), t.elapsed().as_millis()),
        }
    }
    println!("== STUN 服务器（逐个）");
    for srv in ["myip.addr.tools:3478", "stun.cloudflare.com:3478", "stun.l.google.com:19302", "stun.miwifi.com:3478"] {
        let t = Instant::now();
        let r = stun_once(srv);
        println!("{srv}: {r} ({} ms)", t.elapsed().as_millis());
    }
    println!("== 更新检查");
    match egress_guard::update::fetch_latest("RollingL/egress-guard", "", Duration::from_secs(15)) {
        Ok(r) => println!("最新版本 {} 下载 {:?}", r.version, r.download),
        Err(e) => println!("更新检查失败：{e:#}"),
    }
}

/// 发一个 STUN 绑定请求，读出映射地址（只看有没有回应）。
fn stun_once(srv: &str) -> String {
    use std::net::{ToSocketAddrs, UdpSocket};
    let addr = match srv.to_socket_addrs().ok().and_then(|mut a| a.find(|x| x.is_ipv4())) { Some(a) => a, None => return "解析失败".into() };
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut req = vec![0u8, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42];
    req.extend_from_slice(&[7u8; 12]);
    if let Err(e) = s.send_to(&req, addr) { return format!("发送失败 {e}"); }
    let mut buf = [0u8; 1500];
    match s.recv_from(&mut buf) { Ok((n, _)) => format!("有回应 {n} 字节"), Err(e) => format!("无回应 {e}") }
}
