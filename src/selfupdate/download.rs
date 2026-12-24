//! 把安装包下载到内存：断了接着下，下完核对大小和 SHA-256。

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};

use crate::update::{self, Package};

/// 安装包最多多大（内容放在内存里）。现在的安装包不到 20 MB。
const MAX_SIZE: u64 = 200 * 1024 * 1024;

/// 从哪里下载。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub url: String,
    /// 访问令牌。只随第一个请求发出，跳转到别的服务器时不带。
    pub token: String,
}

/// 安装包的下载地址，轮换着试。
///
/// 公开仓库先用网页上的地址（不占 API 的访问次数，多人共用一个出口 IP 时次数很快用完），连不上 github.com 时换成 API 的；
/// 填了令牌的（私有仓库）只能通过 API 下载。
pub fn sources(repo: &str, token: &str, p: &Package) -> Vec<Source> {
    let api = Source { url: format!("{}/repos/{repo}/releases/assets/{}", update::API, p.id), token: token.to_owned() };
    let web = Source { url: p.url.clone(), token: String::new() };
    if token.is_empty() { vec![web, api] } else { vec![api] }
}

/// 时间限制和重试。
pub struct Limits {
    /// 建立连接最多等多久。
    pub connect: Duration,
    /// 多久收不到数据就当作连接断了，重新连接、接着下。
    pub idle: Duration,
    /// 一共最多下多久。
    pub total: Duration,
    /// 连续几次什么都没收到就放弃。
    pub attempts: u32,
    /// 第一次重试前等多久，之后每次加倍。
    pub backoff: Duration,
    /// 只允许 https（包括跳转之后的地址），按环境变量使用代理。只有测试连本机的假服务器时才关掉。
    pub secure: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(15),
            idle: Duration::from_secs(20),
            total: Duration::from_secs(30 * 60),
            attempts: 5,
            backoff: Duration::from_secs(1),
            secure: true,
        }
    }
}

/// 下载的进度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub done: u64,
    pub total: u64,
    /// 连接断了，正在第几次重试；正常下载时为 0。
    pub retry: u32,
}

/// 下载并核对。`cancel` 变为 true 时尽快停止并返回错误（正在等数据时最多再等 [`Limits::idle`]）。
pub fn download(
    sources: &[Source],
    size: u64,
    sha256: &[u8; 32],
    limits: &Limits,
    cancel: &AtomicBool,
    progress: &dyn Fn(Progress),
) -> Result<Vec<u8>> {
    if size == 0 || size > MAX_SIZE {
        bail!("发布的安装包大小不对（{size} 字节）");
    }
    let mut http = update::http_config().timeout_connect(Some(limits.connect)).timeout_per_read(Some(limits.idle));
    http = if limits.secure { http.https_only(true) } else { http.proxy(None) };
    let agent: ureq::Agent = http.build().into();
    let give_up = Instant::now() + limits.total;
    let mut data = Vec::new();
    // 连续几次什么都没收到；内容不符的次数
    let (mut failures, mut mismatches) = (0, 0);
    progress(Progress { done: 0, total: size, retry: 0 });
    for source in sources.iter().cycle() {
        let before = data.len();
        let error = match fetch(&agent, source, size, &mut data, cancel, progress) {
            Ok(()) if ring::digest::digest(&ring::digest::SHA256, &data).as_ref() == sha256 => return Ok(data),
            // 整个重下一次；再不对就不下了，多半不是网络的问题
            Ok(()) => {
                data.clear();
                mismatches += 1;
                anyhow!("下载的内容与发布的安装包不符（SHA-256 不同）")
            }
            Err(e) => e,
        };
        if cancel.load(Ordering::Relaxed) {
            bail!("已取消");
        }
        log::warn!("下载安装包：{error:#}（已下载 {} / {size} 字节）", data.len());
        // 收到过数据就重新数：网络不稳时一段一段地下，也能下完
        failures = if data.len() > before { 1 } else { failures + 1 };
        if failures >= limits.attempts || mismatches > 1 || Instant::now() >= give_up {
            return Err(error);
        }
        progress(Progress { done: data.len() as u64, total: size, retry: failures });
        pause(limits.backoff * 2u32.pow(failures - 1), cancel);
    }
    bail!("没有下载地址")
}

/// 等一会儿；取消时提前结束。
fn pause(d: Duration, cancel: &AtomicBool) {
    let until = Instant::now() + d;
    while !cancel.load(Ordering::Relaxed) {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
}

/// 请求一次，接在 `data` 已有的内容后面（服务器不支持从中间开始时从头下）。
/// 出错时 `data` 里是到目前为止收到的内容，下一次接着用。
fn fetch(
    agent: &ureq::Agent,
    source: &Source,
    size: u64,
    data: &mut Vec<u8>,
    cancel: &AtomicBool,
    progress: &dyn Fn(Progress),
) -> Result<()> {
    let from = data.len() as u64;
    let mut req = agent.get(&source.url).header("Accept", "application/octet-stream");
    if !source.token.is_empty() {
        req = req.header("Authorization", &format!("Bearer {}", source.token));
    }
    if from > 0 {
        req = req.header("Range", &format!("bytes={from}-"));
    }
    let mut resp = req.call()?;
    match resp.status().as_u16() {
        200 => data.clear(),
        206 if from > 0 && range_start(&resp) == Some(from) => {}
        s => {
            // 206 但不是要的那一段、416（超出范围）：已有的内容不能再用
            if matches!(s, 206 | 416) {
                data.clear();
            }
            bail!("服务器返回 HTTP {s}");
        }
    }
    let mut body = resp.body_mut().as_reader();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if cancel.load(Ordering::Relaxed) {
            bail!("已取消");
        }
        let n = body.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if (data.len() + n) as u64 > size {
            data.clear();
            bail!("下载的内容比发布的安装包大");
        }
        data.extend_from_slice(&buf[..n]);
        progress(Progress { done: data.len() as u64, total: size, retry: 0 });
    }
    if (data.len() as u64) < size {
        bail!("连接中断");
    }
    Ok(())
}

/// `Content-Range: bytes 100-199/200` 的起点。
fn range_start(resp: &ureq::http::Response<ureq::Body>) -> Option<u64> {
    let v = resp.headers().get("content-range")?.to_str().ok()?;
    v.strip_prefix("bytes ")?.split_once('-')?.0.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{mpsc, Arc, Mutex};

    /// 一次请求：（要从哪里开始，收到的 Authorization）。
    type Seen = Arc<Mutex<Vec<(u64, Option<String>)>>>;

    /// 本机的假下载服务器：每个连接交给 `reply`（参数是第几个请求、要从哪里开始），返回的字节原样发出后断开。
    fn serve(reply: impl Fn(usize, u64) -> Vec<u8> + Send + 'static) -> (String, Seen) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/p.zip", l.local_addr().unwrap());
        let seen = Seen::default();
        let log = seen.clone();
        std::thread::spawn(move || {
            for (i, s) in l.incoming().enumerate() {
                let Ok(mut s) = s else { return };
                let (mut from, mut auth) = (0, None);
                for line in BufReader::new(s.try_clone().unwrap()).lines().map_while(Result::ok) {
                    let lower = line.to_ascii_lowercase();
                    if let Some(r) = lower.strip_prefix("range: bytes=") {
                        from = r.trim_end_matches('-').parse().unwrap();
                    }
                    if lower.starts_with("authorization:") {
                        auth = Some(line["authorization:".len()..].trim().to_owned());
                    }
                    if line.is_empty() {
                        break;
                    }
                }
                log.lock().unwrap().push((from, auth));
                let _ = s.write_all(&reply(i, from));
            }
        });
        (url, seen)
    }

    fn ok(body: &[u8]) -> Vec<u8> {
        [format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes(), body].concat()
    }

    fn partial(all: &[u8], from: u64) -> Vec<u8> {
        let body = &all[from as usize..];
        let head = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {from}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            all.len() - 1,
            all.len(),
            body.len()
        );
        [head.as_bytes(), body].concat()
    }

    fn cut(mut reply: Vec<u8>, drop: usize) -> Vec<u8> {
        reply.truncate(reply.len() - drop);
        reply
    }

    fn package() -> Vec<u8> {
        (0..300_000u32).map(|i| (i * 7 / 3) as u8).collect()
    }

    fn sha(data: &[u8]) -> [u8; 32] {
        ring::digest::digest(&ring::digest::SHA256, data).as_ref().try_into().unwrap()
    }

    fn limits() -> Limits {
        Limits {
            connect: Duration::from_secs(5),
            idle: Duration::from_secs(5),
            total: Duration::from_secs(60),
            attempts: 3,
            backoff: Duration::from_millis(1),
            secure: false,
        }
    }

    fn run(urls: &[&str], data: &[u8]) -> Result<Vec<u8>> {
        let s: Vec<Source> = urls.iter().map(|u| Source { url: (*u).to_owned(), token: String::new() }).collect();
        download(&s, data.len() as u64, &sha(data), &limits(), &AtomicBool::new(false), &|_| {})
    }

    fn froms(seen: &Seen) -> Vec<u64> {
        seen.lock().unwrap().iter().map(|s| s.0).collect()
    }

    #[test]
    fn whole_package_with_progress() {
        let data = package();
        let body = data.clone();
        let (url, seen) = serve(move |_, _| ok(&body));
        let last = Mutex::new(None);
        let s = [Source { url, token: String::new() }];
        let got = download(&s, data.len() as u64, &sha(&data), &limits(), &AtomicBool::new(false), &|p| {
            *last.lock().unwrap() = Some(p);
        });
        assert!(got.unwrap() == data);
        assert_eq!(*last.lock().unwrap(), Some(Progress { done: 300_000, total: 300_000, retry: 0 }));
        assert_eq!(froms(&seen), [0]);
    }

    /// 连接断了几次：每次都从断的地方接着下。收到过数据的不算连续失败，断的次数比 `attempts` 多也能下完。
    #[test]
    fn resumes_after_every_cut() {
        let data = package();
        let body = data.clone();
        let (url, seen) = serve(move |i, from| match i {
            0 => cut(ok(&body), 250_000),
            1..=4 => cut(partial(&body, from), body.len() - from as usize - 40_000),
            _ => partial(&body, from),
        });
        assert!(run(&[&url], &data).unwrap() == data);
        assert_eq!(froms(&seen), [0, 50_000, 90_000, 130_000, 170_000, 210_000]);
    }

    /// 服务器不理会 Range、从头发：丢掉已有的，不会拼成两份。
    #[test]
    fn restarts_when_ranges_are_not_supported() {
        let data = package();
        let body = data.clone();
        let (url, _) = serve(move |i, _| if i == 0 { cut(ok(&body), 100) } else { ok(&body) });
        assert!(run(&[&url], &data).unwrap() == data);
    }

    #[test]
    fn wrong_content_is_refused_after_one_more_try() {
        let data = package();
        let mut other = data.clone();
        other[1000] ^= 1;
        let (url, seen) = serve(move |_, _| ok(&other));
        let e = run(&[&url], &data).unwrap_err();
        assert!(format!("{e:#}").contains("SHA-256"), "{e:#}");
        assert_eq!(froms(&seen), [0, 0]);
        // 比发布的大：不会一直收下去
        let more = [data.clone(), vec![0; 10]].concat();
        let (url, _) = serve(move |_, _| ok(&more));
        assert!(format!("{:#}", run(&[&url], &data).unwrap_err()).contains("大"));
    }

    #[test]
    fn gives_up_and_reports_the_reason() {
        let (url, seen) = serve(|_, _| b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
        let e = run(&[&url], &package()).unwrap_err();
        assert!(format!("{e:#}").contains("503"), "{e:#}");
        assert_eq!(froms(&seen).len(), 3);
        // 大小不对的发布信息：不请求
        assert!(run(&[&url], &[]).is_err());
        assert_eq!(froms(&seen).len(), 3);
    }

    /// 第一个地址不通时换另一个，接着已经下载的部分。
    #[test]
    fn falls_back_to_the_other_address() {
        let data = package();
        let (first, second) = (data.clone(), data.clone());
        let (web, _) = serve(move |_, _| cut(ok(&first), 1000));
        let (api, seen) = serve(move |_, from| partial(&second, from));
        assert!(run(&[&web, &api], &data).unwrap() == data);
        assert_eq!(froms(&seen), [299_000]);
    }

    /// 令牌只发给 API，跳转后的存储服务器收不到。
    #[test]
    fn token_is_not_sent_after_a_redirect() {
        let data = package();
        let body = data.clone();
        let (storage, stored) = serve(move |_, _| ok(&body));
        let (api, asked) = serve(move |_, _| {
            format!("HTTP/1.1 302 Found\r\nLocation: {storage}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
        });
        let s = [Source { url: api, token: "secret".into() }];
        download(&s, data.len() as u64, &sha(&data), &limits(), &AtomicBool::new(false), &|_| {}).unwrap();
        assert_eq!(asked.lock().unwrap()[0].1.as_deref(), Some("Bearer secret"));
        assert_eq!(stored.lock().unwrap()[0].1, None);
    }

    #[test]
    fn plain_http_is_refused() {
        let data = package();
        let body = data.clone();
        let (url, seen) = serve(move |_, _| ok(&body));
        let s = [Source { url, token: String::new() }];
        let l = Limits { secure: true, attempts: 1, ..limits() };
        assert!(download(&s, data.len() as u64, &sha(&data), &l, &AtomicBool::new(false), &|_| {}).is_err());
        assert!(froms(&seen).is_empty(), "明文地址不请求");
        assert!(Limits::default().secure);
    }

    #[test]
    fn cancel_stops_the_download() {
        let data = package();
        let body = data.clone();
        let (url, _) = serve(move |_, _| ok(&body));
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let c = cancel.clone();
        let s = [Source { url, token: String::new() }];
        let r = download(&s, data.len() as u64, &sha(&data), &limits(), &cancel, &move |p| {
            if p.done > 0 {
                c.store(true, Ordering::Relaxed);
                let _ = tx.send(p.done);
            }
        });
        assert!(r.is_err());
        assert_eq!(rx.try_iter().count(), 1, "取消后不再接着收");
    }

    #[test]
    fn source_order() {
        let p = Package { url: "https://github.com/o/r/releases/download/v1/p.zip".into(), id: 7, size: 1, sha256: None };
        let api = "https://api.github.com/repos/o/r/releases/assets/7";
        let of = |token: &str| -> Vec<(String, String)> { sources("o/r", token, &p).into_iter().map(|s| (s.url, s.token)).collect() };
        assert_eq!(of(""), [(p.url.clone(), String::new()), (api.to_owned(), String::new())]);
        assert_eq!(of("t"), [(api.to_owned(), "t".to_owned())]);
    }
}
