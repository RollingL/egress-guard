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
    use ureq::tls::{TlsConfig, TlsProvider};
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(TlsConfig::builder().provider(TlsProvider::NativeTls).build())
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
    println!("== 更新检查");
    match egress_guard::update::fetch_latest("RollingL/egress-guard", "", Duration::from_secs(15)) {
        Ok(r) => println!("最新版本 {} 下载 {:?}", r.version, r.download),
        Err(e) => println!("更新检查失败：{e:#}"),
    }
}
