//! 出口 IP 查询服务的列表：点按钮调整顺序、增加删除，一键检测每个服务能不能用、一次查询要多久。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, CornerRadius, Layout, Margin, RichText, Sense, Stroke, Vec2};

use super::theme::{self, Palette};
use crate::config::DetectConfig;
use crate::egress::{EgressDetector, Family};

/// 一个服务的检测结果。
#[derive(Debug, Clone, PartialEq)]
pub enum Probe {
    Running,
    /// 返回的出口 IP（或失败原因），以及整个请求的耗时（解析域名、建立连接、TLS 握手、取回结果）。
    Done { result: Result<IpAddr, String>, ms: u64 },
}

/// 检测用的设置：取正在编辑、还没保存的设置，保存之前就能试。
#[derive(Debug, Clone, PartialEq)]
pub struct ProbeSettings {
    pub family: Family,
    pub timeout: Duration,
    pub proxy: String,
}

impl ProbeSettings {
    /// 按（还没保存的）检测设置：超时与引擎检测时用的一样（见 [`DetectConfig::timeout`]）。
    pub fn from_config(detect: &DetectConfig, family: Family) -> Self {
        Self { family, timeout: detect.timeout(), proxy: detect.proxy.clone() }
    }
}

/// 耗时在这以内显示为绿色，超过显示为橙色。
const FAST_MS: u64 = 500;

/// 一个服务列表的界面状态。
#[derive(Default)]
pub struct ServiceList {
    new_url: String,
    error: Option<String>,
    probes: Arc<Mutex<Probes>>,
}

/// 检测结果，以及测出它们时用的设置。
#[derive(Default)]
struct Probes {
    /// 测这些结果时用的设置。设置变了（超时、代理、地址族），结果作废：换了设置可能就是另一个结果。
    settings: Option<ProbeSettings>,
    /// 每作废一次加一：作废之前开始、之后才返回的检测，结果丢掉。
    version: u64,
    /// 按网址记录（调整顺序后结果跟着网址走）。
    map: HashMap<String, Probe>,
}

impl Probes {
    /// 改用 `settings`：和测现有结果时的不一样时，现有结果作废。
    fn use_settings(&mut self, settings: &ProbeSettings) {
        if self.settings.as_ref() != Some(settings) {
            self.settings = Some(settings.clone());
            self.version += 1;
            self.map.clear();
        }
    }
}

enum Action {
    Add,
    Remove(usize),
    Move(usize, usize),
    ProbeAll,
    Sort,
    Reset,
}

impl ServiceList {
    /// 按 `settings` 测出的结果（设置变了时之前的结果作废，见 [`Probes::use_settings`]）。
    fn results(&self, settings: &ProbeSettings) -> HashMap<String, Probe> {
        let mut g = self.probes.lock().unwrap_or_else(PoisonError::into_inner);
        g.use_settings(settings);
        g.map.clone()
    }

    /// 在后台检测这些服务（正在检测的跳过），每个服务一个线程，结果出来后刷新界面。
    fn probe(&self, urls: &[String], settings: &ProbeSettings, ctx: &egui::Context) {
        let mut g = self.probes.lock().unwrap_or_else(PoisonError::into_inner);
        g.use_settings(settings);
        let version = g.version;
        for url in urls {
            if g.map.get(url) == Some(&Probe::Running) {
                continue;
            }
            g.map.insert(url.clone(), Probe::Running);
            let (u, settings, probes, ctx) = (url.clone(), settings.clone(), self.probes.clone(), ctx.clone());
            let spawned = std::thread::Builder::new().name("probe-service".into()).spawn(move || {
                // 检测里出现 panic 也要有结果：否则这个服务一直显示「检测中」，再也不能检测
                let (result, ms) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let proxy = Some(settings.proxy.as_str()).filter(|p| !p.trim().is_empty());
                    let detector = EgressDetector::with_proxy(vec![u.clone()], settings.timeout, settings.family, proxy);
                    let started = Instant::now();
                    let result = detector.query_service(&u).map_err(|e| format!("{e:#}"));
                    (result, started.elapsed().as_millis().min(u64::MAX as u128) as u64)
                }))
                .unwrap_or_else(|_| (Err("检测线程异常退出".to_owned()), 0));
                {
                    let mut g = probes.lock().unwrap_or_else(PoisonError::into_inner);
                    // 检测期间设置变了：这是按原来的设置测的，丢掉
                    if g.version != version {
                        return;
                    }
                    g.map.insert(u, Probe::Done { result, ms });
                }
                // 放开锁之后再请求刷新
                ctx.request_repaint();
            });
            if let Err(e) = spawned {
                // 开不出线程（资源耗尽）：如实显示，可以再点一次
                g.map.insert(url.clone(), Probe::Done { result: Err(format!("无法创建检测线程: {e}")), ms: 0 });
            }
        }
    }

    /// 画列表。`ordered` 为假时（IPv6 的服务同时请求，顺序无关）不显示调整顺序的按钮；
    /// `defaults` 是「恢复默认」用的列表。
    #[allow(clippy::too_many_arguments)]
    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        p: &Palette,
        id: &str,
        list: &mut Vec<String>,
        settings: &ProbeSettings,
        ordered: bool,
        defaults: &[String],
    ) {
        let probes = self.results(settings);
        let mut action = None;
        theme::card(ui, p, |ui| {
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                let w = theme::field_width_before(ui, "添加");
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut self.new_url)
                        .id_salt((id, "new"))
                        .hint_text("服务网址，如 https://api.ipify.org")
                        .desired_width(w)
                        .font(egui::TextStyle::Monospace)
                        .margin(Margin::symmetric(8, 5)),
                );
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if theme::accent_button(ui, p, "添加", true).clicked() || enter {
                    action = Some(Action::Add);
                }
            });
            if let Some(e) = &self.error {
                ui.label(RichText::new(e).size(12.0).color(p.text_of(p.red)));
            }
            ui.add_space(theme::INPUT_LIST_GAP);
            if list.is_empty() {
                theme::hairline(ui, p);
                ui.add_space(6.0);
                ui.label(RichText::new("至少需要一个服务才能保存").size(13.0).color(p.text_of(p.red)));
                ui.add_space(6.0);
            }
            let n = list.len();
            for (i, url) in list.iter().enumerate() {
                theme::hairline(ui, p);
                if let Some(a) = service_row(ui, p, i, n, url, probes.get(url), ordered) {
                    action = Some(a);
                }
            }
            theme::hairline(ui, p);
            ui.horizontal(|ui| {
                ui.set_min_height(38.0);
                let running = list.iter().any(|u| probes.get(u) == Some(&Probe::Running));
                let probe = theme::gray_button(ui, p, if running { "检测中…" } else { "全部检测" })
                    .on_hover_text("按当前的超时、代理和 IPv6 设置各查询一次");
                if probe.clicked() && !running && !list.is_empty() {
                    action = Some(Action::ProbeAll);
                }
                let tested = list.iter().any(|u| matches!(probes.get(u), Some(Probe::Done { .. })));
                if ordered && tested && n > 1 {
                    let sort = theme::gray_button(ui, p, "按速度排序").on_hover_text("按耗时从短到长，失败的排最后");
                    if sort.clicked() {
                        action = Some(Action::Sort);
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if list.as_slice() != defaults && theme::text_button(ui, p.accent, "恢复默认").clicked() {
                        action = Some(Action::Reset);
                    }
                });
            });
        });
        let Some(action) = action else { return };
        match action {
            Action::Add => match normalize_url(&self.new_url, list) {
                Ok(url) => {
                    list.push(url.clone());
                    self.new_url.clear();
                    self.error = None;
                    // 新加的服务马上试一次
                    self.probe(&[url], settings, ui.ctx());
                }
                Err(e) => self.error = Some(e),
            },
            Action::Remove(i) => {
                let url = list.remove(i);
                self.probes.lock().unwrap_or_else(PoisonError::into_inner).map.remove(&url);
            }
            Action::Move(from, to) => move_item(list, from, to),
            Action::ProbeAll => {
                self.error = None;
                self.probe(list, settings, ui.ctx());
            }
            Action::Sort => sort_by_latency(list, &probes),
            Action::Reset => *list = defaults.to_vec(),
        }
    }
}

/// 一行：序号、网址、检测结果，右边是耗时标签、上移 / 下移、删除。
fn service_row(ui: &mut egui::Ui, p: &Palette, i: usize, n: usize, url: &str, probe: Option<&Probe>, ordered: bool) -> Option<Action> {
    /// 右侧按钮和标签预留的宽度；网址超出时截断，悬停看全文。
    const RIGHT_W: f32 = 170.0;
    let (sub, sub_color) = match probe {
        None => (String::new(), p.secondary),
        Some(Probe::Running) => ("检测中…".to_owned(), p.secondary),
        Some(Probe::Done { result: Ok(ip), .. }) => (format!("返回 {ip}"), p.secondary),
        Some(Probe::Done { result: Err(e), .. }) => (friendly_error(e), p.text_of(p.orange)),
    };
    let raw_error = match probe {
        Some(Probe::Done { result: Err(e), .. }) => Some(e.as_str()),
        _ => None,
    };
    let h = if sub.is_empty() { 34.0 } else { 44.0 };
    let mut action = None;
    ui.horizontal(|ui| {
        ui.set_min_height(h);
        if ordered {
            // 序号与网址的第一行底边对齐（序号字小 1 号）
            ui.allocate_ui_with_layout(Vec2::new(18.0, h), Layout::top_down(Align::Min), |ui| {
                ui.add_space(if sub.is_empty() { 7.0 } else { 3.0 });
                ui.label(RichText::new(format!("{}", i + 1)).size(12.0).color(p.tertiary));
            });
        }
        let left_w = (ui.available_width() - RIGHT_W).max(120.0);
        ui.allocate_ui_with_layout(Vec2::new(left_w, h), Layout::top_down(Align::Min), |ui| {
            ui.set_width(left_w);
            ui.add_space(if sub.is_empty() { 8.0 } else { 4.0 });
            ui.add(egui::Label::new(RichText::new(url).monospace().color(p.label)).truncate());
            if !sub.is_empty() {
                ui.add_space(-5.0);
                let l = ui.add(egui::Label::new(RichText::new(&sub).size(12.0).color(sub_color)).truncate());
                if let Some(e) = raw_error {
                    l.on_hover_text(e);
                }
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            if theme::minus_button(ui, p).on_hover_text("删除").clicked() {
                action = Some(Action::Remove(i));
            }
            if ordered {
                ui.add_space(4.0);
                if arrow_button(ui, p, false, i + 1 < n).on_hover_text("下移").clicked() {
                    action = Some(Action::Move(i, i + 1));
                }
                if arrow_button(ui, p, true, i > 0).on_hover_text("上移").clicked() {
                    action = Some(Action::Move(i, i - 1));
                }
            }
            ui.add_space(6.0);
            match probe {
                None => {}
                Some(Probe::Running) => {
                    theme::chip(ui, p.gray, "检测中");
                }
                Some(Probe::Done { result: Ok(_), ms }) => {
                    let c = if *ms <= FAST_MS { p.green } else { p.orange };
                    theme::chip(ui, c, &format!("{ms} ms")).on_hover_text("一次完整查询的耗时（解析、连接、TLS 握手、取回结果）");
                }
                Some(Probe::Done { result: Err(e), ms }) => {
                    theme::chip(ui, p.red, "失败").on_hover_text(format!("{e}（{ms} ms）"));
                }
            }
        });
    });
    action
}

/// 上移 / 下移按钮：画一个小箭头（不依赖字体里有没有箭头字符）。不能移动时变灰、不响应点击。
fn arrow_button(ui: &mut egui::Ui, p: &Palette, up: bool, enabled: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(24.0), if enabled { Sense::click() } else { Sense::hover() });
    if ui.is_rect_visible(rect) {
        let h = theme::ease(ui.ctx(), resp.id.with("hover"), enabled && resp.hovered(), 0.12);
        if h > 0.0 {
            ui.painter().rect_filled(rect, CornerRadius::same(6), p.fill.gamma_multiply(h));
        }
        let c = rect.center();
        let dy = if up { -2.5 } else { 2.5 };
        let tip = c + Vec2::new(0.0, dy);
        let color = if enabled { p.secondary } else { p.tertiary.gamma_multiply(0.6) };
        let stroke = Stroke::new(1.8, color);
        ui.painter().line_segment([c + Vec2::new(-5.0, -dy), tip], stroke);
        ui.painter().line_segment([tip, c + Vec2::new(5.0, -dy)], stroke);
    }
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// 把常见的失败原因换成好懂的说法（原文悬停可看）。
pub fn friendly_error(e: &str) -> String {
    let has = |keys: &[&str]| keys.iter().any(|k| e.contains(k));
    let hint = if has(&["failed to lookup address", "No such host is known", "nodename nor servname", "Name or service not known", "No address associated", "os error 11001"]) {
        "域名解析失败（服务停用或被拦截）"
    } else if has(&["CONNECT proxy failed", "proxy server responded"]) {
        "代理没有连上这个服务"
    } else if has(&["timeout", "timed out", "os error 10060"]) {
        "超时没有响应"
    } else if has(&["Connection refused", "os error 10061", "os error 111"]) {
        "连接被拒绝"
    } else if has(&["Network is unreachable", "os error 10051", "os error 101", "No route to host"]) {
        "网络不通（没有这个地址族的路由）"
    } else if has(&["Peer disconnected", "peer disconnected", "Connection reset", "os error 10054", "os error 54", "os error 104", "unexpected end of file"]) {
        "连接中断"
    } else if has(&["certificate", "cert chain", "native-tls", "SSL", "TLS"]) {
        "TLS 连接失败（证书校验没通过）"
    } else if let Some(code) = e.split("http status: ").nth(1) {
        return format!("服务返回 HTTP {}", code.trim());
    } else {
        return e.to_owned();
    };
    hint.to_owned()
}

/// 整理用户输入的网址：去掉首尾空白，没写 `http(s)://` 时补上 `https://`；重复、格式不对时返回原因。
pub fn normalize_url(s: &str, existing: &[String]) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("请先输入服务的网址".into());
    }
    if s.chars().any(char::is_whitespace) {
        return Err("网址里不能有空格".into());
    }
    let url = if s.contains("://") { s.to_owned() } else { format!("https://{s}") };
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err("只支持 http:// 或 https:// 开头的网址".into());
    }
    match url.parse::<ureq::http::Uri>() {
        Ok(u) if u.host().is_some_and(|h| !h.is_empty()) => {}
        _ => return Err("网址格式不对".into()),
    }
    if existing.iter().any(|x| x.eq_ignore_ascii_case(&url)) {
        return Err("这个服务已经在列表里了".into());
    }
    Ok(url)
}

/// 把第 `from` 项移到第 `to` 项的位置（越界时不动）。
pub fn move_item(list: &mut [String], from: usize, to: usize) {
    if from < list.len() && to < list.len() && from != to {
        if from < to {
            list[from..=to].rotate_left(1);
        } else {
            list[to..=from].rotate_right(1);
        }
    }
}

/// 按检测结果排序：能用的按耗时从短到长排在前面，没检测过的保持原来的相对顺序排在中间，失败的排最后。
pub fn sort_by_latency(list: &mut [String], probes: &HashMap<String, Probe>) {
    list.sort_by_key(|u| match probes.get(u) {
        Some(Probe::Done { result: Ok(_), ms }) => (0, *ms),
        Some(Probe::Done { result: Err(_), .. }) => (2, 0),
        _ => (1, 0),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn urls_are_normalized_and_checked() {
        let list = v(&["https://api.ipify.org"]);
        assert_eq!(normalize_url("  ifconfig.me/ip ", &list).unwrap(), "https://ifconfig.me/ip");
        assert_eq!(normalize_url("http://192.0.2.1:8080/ip", &list).unwrap(), "http://192.0.2.1:8080/ip");
        assert_eq!(normalize_url("HTTPS://Example.org", &list).unwrap(), "HTTPS://Example.org");
        assert!(normalize_url("https://API.ipify.org", &list).unwrap_err().contains("已经在列表里"));
        assert!(normalize_url("", &list).is_err());
        assert!(normalize_url("https://a b", &list).unwrap_err().contains("空格"));
        assert!(normalize_url("ftp://example.org", &list).unwrap_err().contains("http"));
        assert!(normalize_url("https://", &list).is_err());
    }

    #[test]
    fn friendly_errors() {
        assert!(friendly_error("io: No such host is known. (os error 11001)").contains("域名解析"));
        assert!(friendly_error("io: failed to lookup address information: Name or service not known").contains("域名解析"));
        assert!(friendly_error("timeout: global").contains("超时"));
        assert!(friendly_error("io: Network is unreachable (os error 101)").contains("网络不通"));
        assert!(friendly_error("native-tls: unable to find any user-specified roots in the final cert chain").contains("TLS"));
        assert_eq!(friendly_error("Peer disconnected"), "连接中断");
        assert_eq!(friendly_error("io: 远程主机强迫关闭了一个现有的连接。 (os error 10054)"), "连接中断");
        assert_eq!(friendly_error("http status: 403"), "服务返回 HTTP 403");
        assert_eq!(friendly_error("响应中没有 IP: \"<html>\""), "响应中没有 IP: \"<html>\"");
        assert_eq!(friendly_error("返回的不是 IPv4 地址（2001:db8::1）"), "返回的不是 IPv4 地址（2001:db8::1）");
    }

    #[test]
    fn moving_items() {
        let mut l = v(&["a", "b", "c", "d"]);
        move_item(&mut l, 0, 1);
        assert_eq!(l, v(&["b", "a", "c", "d"]));
        move_item(&mut l, 3, 2);
        assert_eq!(l, v(&["b", "a", "d", "c"]));
        move_item(&mut l, 0, 3);
        assert_eq!(l, v(&["a", "d", "c", "b"]));
        move_item(&mut l, 3, 0);
        assert_eq!(l, v(&["b", "a", "d", "c"]));
        // 越界、原地：不动
        move_item(&mut l, 0, 4);
        move_item(&mut l, 2, 2);
        assert_eq!(l, v(&["b", "a", "d", "c"]));
    }

    /// 设置页的检测与引擎用同一个超时：输入框允许的范围内原样使用（不再在 60 秒处截断），超出的按上下限。
    #[test]
    fn probe_timeout_matches_engine() {
        for secs in [1, 60, 61, 90, 600] {
            let d = DetectConfig { timeout_secs: secs, ..Default::default() };
            let s = ProbeSettings::from_config(&d, Family::V4);
            assert_eq!(s.timeout, Duration::from_secs(secs));
            assert_eq!(s.timeout, d.timeout(), "引擎检测时用的超时");
        }
        let at = |secs| ProbeSettings::from_config(&DetectConfig { timeout_secs: secs, ..Default::default() }, Family::V6).timeout;
        assert_eq!(at(0), Duration::from_secs(1));
        assert_eq!(at(601), Duration::from_secs(crate::config::MAX_TIMEOUT_SECS));
        let d = DetectConfig { proxy: "socks5://127.0.0.1:7891".into(), ..Default::default() };
        let s = ProbeSettings::from_config(&d, Family::V6);
        assert_eq!((s.family, s.proxy.as_str()), (Family::V6, "socks5://127.0.0.1:7891"));
    }

    /// 检测设置（超时、代理、地址族）变了：之前的结果不再显示，设置变之前开始的检测返回后也丢掉；
    /// 设置没变时结果保留。
    #[test]
    fn results_are_dropped_when_settings_change() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut b = [0u8; 1024];
                    let _ = s.read(&mut b);
                    std::thread::sleep(Duration::from_millis(300));
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n203.0.113.7\n");
                });
            }
        });
        let ctx = egui::Context::default();
        let list = ServiceList::default();
        let a = ProbeSettings { family: Family::V4, timeout: Duration::from_secs(5), proxy: String::new() };
        let b = ProbeSettings { timeout: Duration::from_secs(6), ..a.clone() };
        let urls = vec![url.clone()];
        list.probe(&urls, &a, &ctx);
        assert_eq!(list.results(&a).get(&url), Some(&Probe::Running));
        // 还没返回时改了超时：结果作废，按原来的设置测出的结果回来后也不显示
        assert!(list.results(&b).is_empty());
        std::thread::sleep(Duration::from_millis(1000));
        assert!(list.results(&b).is_empty(), "按原来的设置测出的结果又显示了");
        // 按新的设置测：照常显示，设置不变就一直保留
        list.probe(&urls, &b, &ctx);
        let t = Instant::now();
        loop {
            match list.results(&b).get(&url) {
                Some(Probe::Done { result, .. }) => {
                    assert_eq!(result, &Ok("203.0.113.7".parse().unwrap()));
                    break;
                }
                other => {
                    assert!(t.elapsed() < Duration::from_secs(5), "{other:?}");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
        assert!(list.results(&b).contains_key(&url));
        // 换了代理、地址族：同样作废
        let c = ProbeSettings { proxy: "http://127.0.0.1:9".into(), ..b.clone() };
        assert!(list.results(&b).contains_key(&url));
        assert!(list.results(&c).is_empty());
        list.probe(&urls, &c, &ctx);
        assert!(list.results(&ProbeSettings { family: Family::V6, ..c }).is_empty());
    }

    #[test]
    fn sorting_by_latency() {
        let ok = |ms| Probe::Done { result: Ok("203.0.113.7".parse().unwrap()), ms };
        let fail = Probe::Done { result: Err("超时".into()), ms: 5000 };
        let probes: HashMap<String, Probe> = [
            ("slow".to_owned(), ok(900)),
            ("fast".to_owned(), ok(120)),
            ("dead".to_owned(), fail),
            ("busy".to_owned(), Probe::Running),
        ]
        .into_iter()
        .collect();
        let mut l = v(&["dead", "untested", "slow", "busy", "fast"]);
        sort_by_latency(&mut l, &probes);
        assert_eq!(l, v(&["fast", "slow", "untested", "busy", "dead"]));
    }
}
