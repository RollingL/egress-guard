//! 「pf 规则」页：本工具装进 macOS pf 的规则的概览，以及一份可以发给别人帮忙检查的记录。
//!
//! 后台服务（root）知道自己装了什么规则（[`PfLoaded`]），也能用 pfctl 读到 pf 现在的情况，
//! 打包成 [`PfReport`] 交给界面（见 `ipc::Request::PfReport`、`mac::pf::report`、`pfstate`）。
//! 概览怎么写（[`describe`]）、导出的记录长什么样（[`export_text`]）放在这里：与平台无关，在任何平台上都能测试。

use std::collections::BTreeSet;
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::blockall::{lan_nets, BlockAllPolicy};
use crate::config::{format_net, parse_net, redact_proxy, Ipv6Mode, RawConfig};
use crate::engine::Status;
use crate::leaklock::LeakLockPolicy;

/// 本工具在 pf 里装了哪几部分规则、各自放行什么（由装入规则的后端填写，见 `mac::pf`）。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PfPlan {
    /// 防泄露锁（没开锁时为 None）。
    pub lock: Option<LockPlan>,
    /// 全局断网（只在阻断时装着）。
    pub block_all: Option<ExceptPlan>,
    /// 放行期间只切断 IPv6（「始终阻断 IPv6」并且开着全局断网时）。
    pub v6_only: Option<ExceptPlan>,
}

/// 防泄露锁放行什么。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LockPlan {
    /// 写进规则的网卡（en0 … en15，加上现在有的其他物理网卡）。
    pub ifaces: Vec<String>,
    /// 放行的地址（设置里填的，不含局域网）。
    pub allow_remote: Vec<String>,
    /// 放行局域网。
    pub allow_lan: bool,
    /// 放行的账户。
    pub users: Vec<PfUser>,
    /// 放行的账户只放行 IPv4（「始终阻断 IPv6」时）。
    pub users_v4_only: bool,
    /// 设置里写了、系统里却没有的账户（没有放行）。
    pub unknown_users: Vec<String>,
    /// 设置里的放行程序有几个：pf 分不清程序，它们不生效。
    pub ignored_apps: usize,
}

/// 放行的账户。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PfUser {
    pub name: String,
    pub uid: u32,
}

/// 全局断网（或者放行期间只切断 IPv6）的例外。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExceptPlan {
    pub allow_dns: bool,
    pub allow_lan: bool,
    /// 例外地址（只切断 IPv6 时只列其中的 IPv6 地址：IPv4 本来就不拦）。
    pub allow_remote: Vec<String>,
    /// 放行本工具自己的出口 IP 检测（以 nobody 运行的 TCP 连接）。
    pub probe: bool,
    /// 设置里的例外程序有几个：pf 分不清程序，它们不生效。
    pub ignored_apps: usize,
}

impl ExceptPlan {
    /// 全局断网的例外。`v6_only`：放行期间只切断 IPv6 的规则（例外地址里只有 IPv6 的起作用）。
    pub fn new(policy: &BlockAllPolicy, probe: bool, v6_only: bool) -> Self {
        let remote = policy.allow_remote.iter().filter(|n| !v6_only || matches!(n, IpNet::V6(_)));
        Self {
            allow_dns: policy.allow_dns,
            allow_lan: policy.allow_lan,
            allow_remote: remote.map(|n| format_net(&n.trunc())).collect(),
            probe,
            ignored_apps: policy.allow_apps.len(),
        }
    }
}

impl LockPlan {
    pub fn new(policy: &LeakLockPolicy, ifaces: &[String], users: Vec<PfUser>, users_v4_only: bool, unknown_users: Vec<String>) -> Self {
        Self {
            ifaces: ifaces.to_vec(),
            allow_remote: policy.allow_remote.iter().map(|n| format_net(&n.trunc())).collect(),
            allow_lan: policy.allow_lan,
            users,
            users_v4_only,
            unknown_users,
            ignored_apps: policy.allow_apps.len(),
        }
    }

    /// 规则里有放行表（放行名单不是空的）。
    pub fn has_table(&self) -> bool {
        !self.nets().is_empty()
    }

    /// 放行表里应该有的网段：局域网（开着时）加上放行地址。
    fn nets(&self) -> BTreeSet<IpNet> {
        allow_nets(self.allow_lan, &self.allow_remote)
    }
}

/// 防泄露锁放行表里的网段：局域网（`lan` 时）加上放行地址（写不对的跳过）。
fn allow_nets(lan: bool, remote: &[String]) -> BTreeSet<IpNet> {
    let lan = if lan { lan_nets() } else { Vec::new() };
    lan.into_iter().chain(remote.iter().filter_map(|s| parse_net(s).ok())).map(|n| n.trunc()).collect()
}

/// 最近一次装进 pf 的规则。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PfLoaded {
    /// 装入的时间（本地时间）。
    pub at: String,
    /// 装进锚点的规则文本；锚点被清空时为空。
    pub text: String,
    pub plan: PfPlan,
    /// 刚装好时 pf 显示的规则（`pfctl -a … -s rules`），之后据此看规则有没有被改过；没读到时为 None。
    pub shown: Option<String>,
    /// 装好后没能读回来的原因（`shown` 为 None 时）：规则已经装上，只是还没核对。
    pub verify_error: Option<String>,
}

/// 后台服务交给界面的「pf 规则概览」：本工具装了什么，pf 现在的情况。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PfReport {
    /// 后台服务的版本。
    pub version: String,
    /// 生成的时间（本地时间）。
    pub at: String,
    /// 最近一次装进 pf 的规则（后台服务启动以来还没装过时为 None）。
    pub loaded: Option<PfLoaded>,
    /// 现在要的规则还没装上的原因（后台每 5 秒重试）。
    pub pending_error: Option<String>,
    /// pf 开着没有（读不到时为 None）。
    pub pf_enabled: Option<bool>,
    /// pf 的主规则集会不会评估本工具所在的 `com.apple/*` 锚点（不会时本工具的规则都不起作用）。
    pub anchor_evaluated: Option<bool>,
    /// 本工具的锚点里现在的规则（`pfctl -a … -s rules`）。
    pub rules_now: Option<String>,
    /// 同上，带每条规则的命中次数（`-v`）。
    pub rules_verbose: Option<String>,
    /// 防泄露锁的放行表现在的内容（没有这张表时为 None）。
    pub lock_table: Option<Vec<String>>,
    /// pf 记着的连接（状态）有多少条。
    pub states: Option<u64>,
    /// `pfctl -s info` 的输出。
    pub info: Option<String>,
    /// 读 pf 时出的错。
    pub errors: Vec<String>,
    /// 读的时候正在装入新规则，记录和读到的可能对不上（见 `pfstate`）。
    pub updating: bool,
}

impl PfReport {
    /// 读不到 pf 时的报告：只有记录和原因。
    pub fn unavailable(loaded: Option<PfLoaded>, pending_error: Option<String>, why: &str) -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").into(),
            at: crate::logbuf::now_string(),
            loaded,
            pending_error,
            errors: vec![why.to_owned()],
            ..Default::default()
        }
    }
}

/// pfctl 输出里与结果无关的提示（macOS 的内核没有 ALTQ，每次都会打印）。
pub fn clean_pfctl(s: &str) -> String {
    let lines: Vec<&str> = s
        .lines()
        .filter(|l| {
            let t = l.trim();
            !(t.starts_with("No ALTQ support in kernel") || t.starts_with("ALTQ related functions disabled"))
        })
        .collect();
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// 规则文本里的规则行（去掉空白、注释和 pfctl 的提示），pf 自动建的匿名表的名字统一成一样：
/// 规则里直接写的地址列表，pf 会建成匿名表，每次装入都换名字（`__automatic_<十六进制>_N`）。
pub fn rule_lines(s: &str) -> Vec<String> {
    s.lines().map(str::trim).filter(|l| crate::pfrules::is_rule_line(l)).map(normalize_tables).collect()
}

/// 两份 `pfctl -s rules` 的输出是不是同一份规则（见 [`rule_lines`]）。只比规则行：匿名表里的地址不在比较范围内。
pub fn same_rules(a: &str, b: &str) -> bool {
    rule_lines(a) == rule_lines(b)
}

fn normalize_tables(l: &str) -> String {
    const MARK: &str = "__automatic_";
    let mut out = String::with_capacity(l.len());
    let mut rest = l;
    while let Some(i) = rest.find(MARK) {
        out.push_str(&rest[..i + MARK.len()]);
        rest = &rest[i + MARK.len()..];
        let hex = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        if hex > 0 && rest[hex..].starts_with('_') {
            rest = &rest[hex + 1..];
        }
    }
    out.push_str(rest);
    out
}

/// `pfctl -s info` 里 pf 现在记着的连接数（"current entries"）。
pub fn state_count(info: &str) -> Option<u64> {
    info.lines().find_map(|l| l.trim_start().strip_prefix("current entries")?.split_whitespace().next()?.parse().ok())
}

/// `pfctl -t … -T show` 的输出里的地址和网段（按网段写，单个地址按 /32、/128）。
pub fn table_entries(out: &str) -> Vec<String> {
    out.lines().map(str::trim).filter(|l| parse_net(l).is_ok()).map(str::to_owned).collect()
}

/// 网卡名写成区间：en0、en1 … en15、en17 写成「en0–en15、en17」。
fn iface_ranges(ifaces: &[String]) -> String {
    let mut nums: Vec<u32> = ifaces.iter().filter_map(|n| n.strip_prefix("en")?.parse().ok()).collect();
    nums.sort_unstable();
    nums.dedup();
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < nums.len() {
        let mut j = i;
        while j + 1 < nums.len() && nums[j + 1] == nums[j] + 1 {
            j += 1;
        }
        parts.push(match j - i {
            0 => format!("en{}", nums[i]),
            1 => format!("en{}、en{}", nums[i], nums[j]),
            _ => format!("en{}–en{}", nums[i], nums[j]),
        });
        i = j + 1;
    }
    // 不是 en 加数字的（不应该出现）原样列出
    parts.extend(ifaces.iter().filter(|n| n.strip_prefix("en").and_then(|d| d.parse::<u32>().ok()).is_none()).cloned());
    parts.join("、")
}

const IP_MASK: &str = "（IP 已隐去）";
const URL_MASK: &str = "（网址已隐去）";
const PROXY_MASK: &str = "（检测代理）";

/// 文字里的 IP 地址换成「（IP 已隐去）」：导出的记录里不带出口 IP（日志、阻断原因里都可能有）。
/// 在数字、十六进制字母、`.`、`:` 连成的一段里找能完整解析成 IP 的部分（可以带端口、末尾可以带句子的标点）；
/// 时间（12:05:31）、版本号（0.9.21）、`guard::engine` 这样的名字不受影响。
pub fn mask_ips(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    let mut prev: Option<char> = None;
    while let Some(c) = rest.chars().next() {
        let len = rest.find(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':')).unwrap_or(rest.len());
        if len == 0 {
            out.push(c);
            prev = Some(c);
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let token = &rest[..len];
        mask_token(token, prev.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_'), &mut out);
        prev = token.chars().last();
        rest = &rest[len..];
    }
    out
}

/// 一段由数字、十六进制字母、`.`、`:` 连成的文字里的 IP 地址换掉。`in_word`：这一段紧挨在一个单词后面
/// （例如 `guard::engine` 里的 `d::e`），这时不把整段当地址，只找其中 `:` 后面的地址和 IPv4 地址。
fn mask_token(token: &str, in_word: bool, out: &mut String) {
    let starts = std::iter::once(0).filter(|_| !in_word).chain(token.match_indices(':').map(|(i, _)| i + 1));
    for p in starts {
        if let Some(n) = ip_len(&token[p..]) {
            out.push_str(&token[..p]);
            out.push_str(IP_MASK);
            out.push_str(&token[p + n..]);
            return;
        }
    }
    // 其余的：里面的 IPv4 地址（宁可多遮）
    let mut rest = token;
    while !rest.is_empty() {
        let start = rest.find(|c: char| c.is_ascii_digit()).unwrap_or(rest.len());
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let len = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(rest.len());
        let run = &rest[..len];
        let ip = run.trim_end_matches('.');
        if ip.parse::<Ipv4Addr>().is_ok() {
            out.push_str(IP_MASK);
            out.push_str(&run[ip.len()..]);
        } else {
            out.push_str(run);
        }
        rest = &rest[len..];
    }
}

/// 这一段开头的 IP 地址有多长：整段是地址，或者地址后面只跟着端口（IPv4）、句子的标点时才算。
fn ip_len(token: &str) -> Option<usize> {
    let mut t = token;
    loop {
        match t.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => return Some(t.len()),
            // 「::」这样一个数字都没有的不算
            Ok(IpAddr::V6(_)) if t.bytes().any(|b| b.is_ascii_hexdigit()) => return Some(t.len()),
            _ => {}
        }
        // 「1.1.1.1:443」：IPv4 地址带端口
        if let Some((ip, port)) = t.rsplit_once(':') {
            if ip.parse::<Ipv4Addr>().is_ok() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                return Some(ip.len());
            }
        }
        // 末尾的「.」「:」可能是句子的标点：一次去掉一个再认（「2001:db8::」本身就以「::」结尾，不能一下子全去掉）
        match t.strip_suffix(['.', ':']) {
            Some(s) if !s.is_empty() => t = s,
            _ => return None,
        }
    }
}

/// `open` 和 `close` 之间的文字换成 `mask`（`close` 离得太远时不换）。
fn mask_between(s: &str, open: &str, close: &str, mask: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(open) {
        let after = &rest[i + open.len()..];
        out.push_str(&rest[..i + open.len()]);
        match after.find(close).filter(|&j| j > 0 && j <= 300) {
            Some(j) => {
                out.push_str(mask);
                rest = &after[j..];
            }
            None => rest = after,
        }
    }
    out.push_str(rest);
    out
}

/// 文字里的网址（`协议://…`，到空白、引号、括号为止，末尾的标点不算）换成「（网址已隐去）」：
/// 检测服务的网址可能带着查询参数（例如密钥），代理地址带着主机和端口。
fn mask_urls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("://") {
        let head = &rest[..i];
        // 协议名：「://」前面连着的字母、数字、+ - .，从第一个字母算起
        let run = head
            .char_indices()
            .rev()
            .take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            .last()
            .map_or(head.len(), |(k, _)| k);
        let scheme = run + head[run..].find(|c: char| c.is_ascii_alphabetic()).unwrap_or(head.len() - run);
        let body = &rest[i + 3..];
        if scheme == head.len() {
            out.push_str(&rest[..i + 3]);
            rest = body;
            continue;
        }
        let stop = |c: char| c.is_whitespace() || !c.is_ascii() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '{' | '}' | '|' | '\\' | '^' | '`');
        let mut end = body.find(stop).unwrap_or(body.len());
        while end > 0 && matches!(body.as_bytes()[end - 1], b'.' | b',' | b';' | b':' | b'!' | b'?') {
            end -= 1;
        }
        out.push_str(&head[..scheme]);
        out.push_str(URL_MASK);
        rest = &body[end..];
    }
    out.push_str(rest);
    out
}

/// `/Users/<账户>/…` 里的账户名换成「…」（程序路径、日志里的文件路径）。
fn mask_home(s: &str) -> String {
    const HOME: &str = "/Users/";
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(HOME) {
        let after = &rest[i + HOME.len()..];
        let end = after.find(|c: char| c == '/' || c.is_whitespace() || matches!(c, '"' | '\'' | '）' | ')')).unwrap_or(after.len());
        out.push_str(&rest[..i + HOME.len()]);
        out.push_str(if end == 0 || &after[..end] == "Shared" { &after[..end] } else { "…" });
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// 代理地址里的「主机:端口」（去掉协议、用户名密码和路径）。
fn proxy_host(p: &str) -> &str {
    let p = p.split_once("://").map_or(p, |(_, r)| r);
    let p = p.rsplit_once('@').map_or(p, |(_, r)| r);
    p.split(['/', '?', '#']).next().unwrap_or(p)
}

/// 导出前清理一段文字（阻断原因、检测失败的原因、日志等）：检测代理换成「（检测代理）」，网址换成「（网址已隐去）」，
/// `/Users/` 下的账户名、IP 地址隐去。`proxy`：设置里的检测代理（知道时把它的各种写法都换掉）。
/// 规则原文、放行表不经过这里：里面的放行地址是导出时说明了会带上的。
pub fn scrub_export(s: &str, proxy: Option<&str>) -> String {
    let mut t = s.to_owned();
    if let Some(p) = proxy.map(str::trim).filter(|p| !p.is_empty()) {
        let mut forms = vec![p.to_owned(), redact_proxy(p), proxy_host(p).to_owned()];
        forms.retain(|f| f.len() >= 3);
        forms.sort_by_key(|f| std::cmp::Reverse(f.len()));
        for f in &forms {
            t = t.replace(f.as_str(), PROXY_MASK);
        }
    }
    // 检测器、设置检查写进错误里的代理地址（见 egress::EgressDetector）：不知道设置时也认得出
    t = mask_between(&t, "通过代理 ", " 检测", PROXY_MASK);
    t = mask_between(&t, "代理地址有误（", "）", PROXY_MASK);
    mask_ips(&mask_home(&mask_urls(&t)))
}

/// 概览里一块的情况。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// 正常。
    Ok,
    /// 正在拦（例如全局断网生效中），或者正在更新。
    Active,
    /// 没有装、没开。
    Off,
    /// 有问题。
    Warn,
}

/// 概览里的一行：名称、内容，是不是问题。
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub label: String,
    pub text: String,
    pub warn: bool,
}

/// 概览里的一块（界面上一张卡片，导出的记录里一段）。
#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub title: &'static str,
    /// 一个词的情况，例如「生效中」「未开启」。
    pub state: String,
    pub level: Level,
    pub items: Vec<Item>,
}

fn item(label: &str, text: impl Into<String>) -> Item {
    Item { label: label.to_owned(), text: text.into(), warn: false }
}

fn problem(label: &str, text: impl Into<String>) -> Item {
    Item { label: label.to_owned(), text: text.into(), warn: true }
}

fn yes_no(on: bool) -> &'static str {
    if on {
        "放行"
    } else {
        "不放行"
    }
}

/// 地址列表用英文逗号加空格隔开：界面上一行放不下时在空格处换行，不会把一个地址拆成两行。
fn addr_list(v: &[String]) -> String {
    if v.is_empty() {
        "无".to_owned()
    } else {
        v.join(", ")
    }
}

fn list_or_none(v: &[String]) -> String {
    if v.is_empty() {
        "无".to_owned()
    } else {
        v.join("、")
    }
}

fn net_list<'a>(nets: impl Iterator<Item = &'a IpNet>) -> String {
    nets.map(format_net).collect::<Vec<_>>().join(", ")
}

/// 两组网段的差别：`a` 有、`b` 没有的记作 `more`，反过来记作 `less`。
fn diff_nets(a: &BTreeSet<IpNet>, b: &BTreeSet<IpNet>, more: &str, less: &str) -> String {
    let mut parts = Vec::new();
    let extra = net_list(a.difference(b));
    if !extra.is_empty() {
        parts.push(format!("{more} {extra}"));
    }
    let missing = net_list(b.difference(a));
    if !missing.is_empty() {
        parts.push(format!("{less} {missing}"));
    }
    parts.join("；")
}

fn ignored(n: usize) -> String {
    format!("{n} 个，未生效（pf 不能按程序放行）")
}

/// 本工具的规则现在在不在 pf 里起作用。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    Yes,
    /// 不起作用：原因。
    No(&'static str),
    /// 读不到 pf 的情况，说不准。
    Unknown,
}

fn effect(r: &PfReport) -> Effect {
    match r.pf_enabled {
        Some(false) => return Effect::No("pf 已关闭"),
        None => return Effect::Unknown,
        Some(true) => {}
    }
    match r.anchor_evaluated {
        Some(false) => return Effect::No("主规则集缺少 com.apple/* 锚点"),
        None => return Effect::Unknown,
        Some(true) => {}
    }
    match r.rules_now.as_deref().map(rule_lines) {
        Some(v) if v.is_empty() => Effect::No("规则已丢失"),
        Some(_) => Effect::Yes,
        None => Effect::Unknown,
    }
}

/// 规则不起作用、说不准时，卡片的第一行写原因。
fn effect_item(fx: Effect, items: &mut Vec<Item>) {
    match fx {
        Effect::Yes => {}
        Effect::No(why) => items.push(problem("原因", why)),
        Effect::Unknown => items.push(problem("原因", "读不到 pf 的状态")),
    }
}

/// 装着规则的一块的情况：起作用时是 `active`（有要注意的行时加上「有警告」），不起作用时「未生效」，说不准时「未确认」。
fn state_of(fx: Effect, active: &str, level: Level, items: &[Item]) -> (String, Level) {
    match fx {
        Effect::No(_) => ("未生效".into(), Level::Warn),
        Effect::Unknown => ("未确认".into(), Level::Warn),
        Effect::Yes if items.iter().any(|i| i.warn) => (format!("{active}，有警告"), Level::Warn),
        Effect::Yes => (active.into(), level),
    }
}

/// pf 规则的概览。`cfg` 是现在保存的设置：据此说明某部分没装是因为没开，并核对装着的规则跟上了设置没有。
pub fn describe(r: &PfReport, cfg: Option<&RawConfig>) -> Vec<Section> {
    let plan = r.loaded.as_ref().map(|l| &l.plan);
    let fx = effect(r);
    vec![check_section(r, cfg), lock_section(plan.and_then(|p| p.lock.as_ref()), cfg, fx), block_section(plan, cfg, fx)]
}

/// 设置里的放行账户和装着的规则对不对得上（按账户名或 uid，系统里没有的也算）。
fn same_users(want: &[String], l: &LockPlan) -> bool {
    let known = |w: &String| l.users.iter().any(|u| u.name == *w || u.uid.to_string() == *w) || l.unknown_users.contains(w);
    let wanted = |u: &PfUser| want.iter().any(|w| u.name == *w || u.uid.to_string() == *w);
    want.iter().all(known) && l.users.iter().all(wanted)
}

/// 检查结果：pf 开着没有、主规则集用不用本工具的锚点、规则在不在、有没有被改过、放行表对不对、跟上设置没有、有没有出错。
fn check_section(r: &PfReport, cfg: Option<&RawConfig>) -> Section {
    let mut items = Vec::new();
    let loaded = r.loaded.as_ref();
    let has_rules = loaded.is_some_and(|l| !l.text.trim().is_empty());
    let now = r.rules_now.as_deref().map(rule_lines);
    if r.updating {
        items.push(item("状态", "读取时规则正在更新，内容可能不一致"));
    }
    match r.pf_enabled {
        Some(true) => items.push(item("pf", "已开启")),
        Some(false) if has_rules => items.push(problem("pf", "已关闭，自检会重新开启")),
        Some(false) => items.push(item("pf", "未开启")),
        None => items.push(problem("pf", "状态读取失败")),
    }
    match r.anchor_evaluated {
        Some(true) => items.push(item("主规则集", "含 com.apple/* 锚点")),
        // 没有规则要装时主规则集可能还没加载（是空的）：装规则前会按 /etc/pf.conf 加载
        Some(false) if has_rules => items.push(problem("主规则集", "缺少 com.apple/* 锚点，规则不生效（可能被其他防火墙替换）")),
        Some(false) | None => {}
    }
    match (loaded, &now) {
        (None, Some(n)) if !n.is_empty() => items.push(item("本工具规则", format!("未装入；锚点里现有 {} 条", n.len()))),
        (None, _) => items.push(item("本工具规则", "未装入")),
        // 本工具没装规则（清空了锚点），锚点里却有：不是本工具写的，只报告，不清除
        (Some(_), Some(n)) if !has_rules && !n.is_empty() => items.push(problem("本工具规则", format!("应为空，实有 {} 条（非本工具写入）", n.len()))),
        (Some(_), _) if !has_rules => items.push(item("本工具规则", "无")),
        (Some(_), Some(n)) if n.is_empty() => items.push(problem("本工具规则", "已丢失，自检会重新装入")),
        (Some(l), Some(n)) => items.push(item("本工具规则", format!("{} 条，{} 装入", n.len(), l.at))),
        (Some(l), None) => items.push(item("本工具规则", format!("{} 装入", l.at))),
    }
    if let (Some(l), Some(n)) = (loaded, &now) {
        if has_rules && !n.is_empty() {
            match &l.shown {
                Some(shown) if rule_lines(shown) == *n => items.push(item("规则行", "与装入时一致")),
                Some(_) => items.push(problem("规则行", "与装入时不一致（被改过），自检会重新装入")),
                None => {
                    let why = l.verify_error.as_deref().map(|e| format!("（{e}）")).unwrap_or_default();
                    items.push(problem("规则行", format!("未核对：装入后没能读回{why}，自检会重新装入并核对")));
                }
            }
        }
    }
    let lock = loaded.and_then(|l| l.plan.lock.as_ref());
    // 放行表：和装入时比（规则行一样不代表表里的地址一样）
    if let (Some(lock), Some(table)) = (lock, &r.lock_table) {
        let want = lock.nets();
        let have: BTreeSet<IpNet> = table.iter().filter_map(|s| parse_net(s).ok()).collect();
        if want == have {
            items.push(item("放行表", format!("与装入时一致（{} 项）", want.len())));
        } else {
            items.push(problem("放行表", format!("与装入时不一致：{}；重启后台服务可恢复", diff_nets(&have, &want, "多", "少"))));
        }
    }
    // 装着的放行名单跟上设置没有（刚保存、或者更新规则失败时对不上）
    if let (Some(lock), Some(c)) = (lock, cfg.filter(|c| c.leak_lock.enabled)) {
        let want = allow_nets(c.leak_lock.allow_lan, &c.leak_lock.allow_remote);
        let have = lock.nets();
        if want != have {
            items.push(problem("放行地址设置", format!("未生效：{}", diff_nets(&want, &have, "新增", "去掉"))));
        }
        if !same_users(&c.leak_lock.allow_users, lock) {
            items.push(problem("放行账户设置", format!("未生效：设置为 {}", list_or_none(&c.leak_lock.allow_users))));
        }
    }
    if let Some(e) = &r.pending_error {
        let kept = loaded.filter(|_| has_rules).map(|l| format!("；pf 里仍是 {} 装入的规则", l.at)).unwrap_or_default();
        items.push(problem("最近更新", format!("失败，每 5 秒重试：{e}{kept}")));
    }
    for e in &r.errors {
        items.push(problem("读取错误", e.clone()));
    }
    let (state, level) = if items.iter().any(|i| i.warn) {
        ("有问题", Level::Warn)
    } else if r.updating {
        ("更新中", Level::Active)
    } else {
        ("正常", Level::Ok)
    };
    Section { title: "检查结果", state: state.into(), level, items }
}

fn lock_section(lock: Option<&LockPlan>, cfg: Option<&RawConfig>, fx: Effect) -> Section {
    const TITLE: &str = "防泄露锁";
    let enabled = cfg.map(|c| c.leak_lock.enabled);
    let Some(l) = lock else {
        return if enabled == Some(true) {
            Section { title: TITLE, state: "未装上".into(), level: Level::Warn, items: vec![problem("原因", "设置已开启，规则未装上")] }
        } else {
            Section { title: TITLE, state: "未开启".into(), level: Level::Off, items: Vec::new() }
        };
    };
    let mut items = Vec::new();
    effect_item(fx, &mut items);
    if enabled == Some(false) {
        items.push(problem("设置", "已关闭，规则未撤下"));
    }
    items.push(item("网卡", iface_ranges(&l.ifaces)));
    items.push(item("始终放行", "DHCP、DHCPv6、IPv6 邻居发现、入站 ICMP 不可达 / 包过大"));
    items.push(item("放行地址", addr_list(&l.allow_remote)));
    items.push(item("局域网", yes_no(l.allow_lan)));
    if !l.users.is_empty() {
        let names: Vec<String> = l.users.iter().map(|u| if u.name.is_empty() { u.uid.to_string() } else { u.name.clone() }).collect();
        let scope = if l.users_v4_only { "仅出站、仅 IPv4" } else { "仅出站" };
        items.push(item("放行账户", format!("{}（{scope}）", names.join("、"))));
    }
    if !l.unknown_users.is_empty() {
        items.push(problem("不存在的账户", l.unknown_users.join("、")));
    }
    if l.ignored_apps > 0 {
        items.push(item("放行程序", ignored(l.ignored_apps)));
    }
    if l.allow_remote.is_empty() && !l.allow_lan && l.users.is_empty() {
        items.push(problem("放行名单", "为空，物理网卡无法联网"));
    }
    items.push(item("其余", "出站拒绝，入站丢弃"));
    items.push(item("不受影响", "VPN / TUN 虚拟网卡、回环"));
    let (state, level) = state_of(fx, "生效中", Level::Ok, &items);
    Section { title: TITLE, state, level, items }
}

fn except_items(e: &ExceptPlan, v6: bool, items: &mut Vec<Item>) {
    let mut always = vec!["回环", if v6 { "DHCPv6" } else { "DHCP、DHCPv6" }, "IPv6 邻居发现"];
    if e.probe {
        always.push("出口检测");
    }
    items.push(item(if v6 { "始终放行（IPv6）" } else { "始终放行" }, always.join("、")));
    items.push(item("DNS（53 端口）", yes_no(e.allow_dns)));
    items.push(item("局域网", yes_no(e.allow_lan)));
    items.push(item(if v6 { "例外地址（IPv6）" } else { "例外地址" }, addr_list(&e.allow_remote)));
    if e.ignored_apps > 0 {
        items.push(item("例外程序", ignored(e.ignored_apps)));
    }
}

fn block_section(plan: Option<&PfPlan>, cfg: Option<&RawConfig>, fx: Effect) -> Section {
    const TITLE: &str = "全局断网";
    let lock = plan.is_some_and(|p| p.lock.is_some());
    let enabled = cfg.map(|c| c.block_all.enabled);
    let installed = plan.and_then(|p| p.block_all.as_ref().map(|e| (e, false)).or_else(|| p.v6_only.as_ref().map(|e| (e, true))));
    let Some((e, v6)) = installed else {
        // 只说 pf 里有没有断网的规则：出口在不在白名单、检测成没成功，这里不知道
        let state = match enabled {
            Some(true) => "未断网",
            Some(false) => "未开启",
            None => "无规则",
        };
        return Section { title: TITLE, state: state.into(), level: Level::Off, items: Vec::new() };
    };
    let mut items = Vec::new();
    effect_item(fx, &mut items);
    if enabled == Some(false) {
        items.push(problem("设置", "已关闭，规则未撤下"));
    }
    except_items(e, v6, &mut items);
    if lock {
        items.push(item("物理网卡", "以防泄露锁为准"));
    }
    items.push(if v6 { item("其余 IPv6", "出站拒绝，入站丢弃") } else { item("其余", "进出全部丢弃") });
    let (state, level) = state_of(fx, if v6 { "仅阻断 IPv6" } else { "断网中" }, Level::Active, &items);
    Section { title: TITLE, state, level, items }
}

/// 概览的纯文本（命令行显示、导出的记录里用）。
pub fn overview_text(r: &PfReport, cfg: Option<&RawConfig>) -> String {
    sections_text(&describe(r, cfg))
}

/// 已经算好的概览写成纯文本。
pub fn sections_text(sections: &[Section]) -> String {
    let mut s = String::new();
    for (i, sec) in sections.iter().enumerate() {
        if i > 0 {
            s.push('\n');
        }
        let _ = writeln!(s, "【{}】{}", sec.title, sec.state);
        for it in &sec.items {
            let _ = writeln!(s, "{} {}：{}", if it.warn { "!" } else { "-" }, it.label, it.text);
        }
    }
    s
}

/// 系统版本，例如「macOS 15.2」（导出的记录里用）；读不到时为 None。只查一次。
pub fn os_version() -> Option<String> {
    static V: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    V.get_or_init(read_os_version).clone()
}

#[cfg(target_os = "macos")]
fn read_os_version() -> Option<String> {
    let out = std::process::Command::new("/usr/bin/sw_vers").arg("-productVersion").output().ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (out.status.success() && !v.is_empty()).then(|| format!("macOS {v}"))
}

#[cfg(not(target_os = "macos"))]
fn read_os_version() -> Option<String> {
    None
}

/// 导出记录用到的其他信息（界面上现成的）。
pub struct ExportInput<'a> {
    pub report: &'a PfReport,
    /// 生成记录的程序（界面或命令行）的版本。
    pub app_version: &'a str,
    /// 系统版本（例如「macOS 15.2」）。
    pub os: Option<&'a str>,
    /// 现在保存的设置。
    pub cfg: Option<&'a RawConfig>,
    pub status: Option<&'a Status>,
    /// 后台服务最近的日志。
    pub logs: &'a [String],
    /// 这份报告之后又刷新过、失败了：失败的原因（记录里注明 pf 的数据是旧的）。
    pub refresh_error: Option<&'a str>,
}

/// 日志里和 pf 规则有关的行（最多这么多行）。
const EXPORT_LOG_LINES: usize = 60;

/// 导出给别人帮忙检查的记录（纯文本）。含设置里的放行地址和放行账户（检查规则要看它们）；
/// 不含出口 IP、白名单、检测代理、检测服务的网址和令牌：状态、日志里的这些都经过 [`scrub_export`]。
pub fn export_text(i: &ExportInput) -> String {
    let r = i.report;
    let proxy = i.cfg.map(|c| c.detect.proxy.as_str());
    let scrub = |s: &str| scrub_export(s, proxy);
    let mut s = String::new();
    let _ = writeln!(s, "Egress Guard pf 规则记录");
    let _ = writeln!(s, "导出时间：{}", crate::logbuf::now_string());
    let _ = writeln!(s, "pf 数据读取于：{}{}", r.at, if r.updating { "（读取时规则正在更新，内容可能不一致）" } else { "" });
    if let Some(e) = i.refresh_error {
        let _ = writeln!(s, "注意：之后的一次刷新失败（{}），下面的 pf 数据是上一次读到的", scrub(e));
    }
    let _ = writeln!(s, "Egress Guard 版本：{}；后台服务版本：{}", i.app_version, if r.version.is_empty() { "未知" } else { &r.version });
    if let Some(os) = i.os {
        let _ = writeln!(s, "系统：{os}");
    }
    let _ = writeln!(s, "含放行地址、放行账户；不含出口 IP、白名单、检测代理、检测服务网址和令牌。");

    let _ = writeln!(s, "\n== 概览 ==\n");
    s.push_str(&overview_text(r, i.cfg));

    if let Some(st) = i.status {
        let _ = writeln!(s, "\n== 现在的状态 ==");
        let _ = writeln!(s, "后台引擎：{}{}", if st.running { "运行中" } else { "没有运行" }, if st.simulated { "（模拟模式，规则没有真正生效）" } else { "" });
        let _ = writeln!(
            s,
            "阻断：{}{}",
            if st.blocked { "是" } else { "否" },
            st.block_reason.as_deref().map(|r| format!("（{}）", scrub(r))).unwrap_or_default()
        );
        if let Some(w) = st.whitelisted {
            let _ = writeln!(s, "出口在白名单：{}", if w { "是" } else { "否" });
        }
        let _ = writeln!(s, "按应用断网（网络扩展）：{}", st.filter_ext.as_deref().map(|v| format!("已连接 {v}")).unwrap_or_else(|| "没有连接".into()));
        for (k, v) in [("拦截后端的问题", &st.degraded), ("切换没有生效", &st.apply_error), ("检测失败", &st.detect_error), ("拦截后端不可用", &st.backend_error)] {
            if let Some(v) = v {
                let _ = writeln!(s, "{k}：{}", scrub(v));
            }
        }
        if let Some(l) = &st.leak_lock {
            let _ = writeln!(s, "防泄露锁：锁住 {}；不受影响 {}", list_or_none(&l.locked), list_or_none(&l.exempt));
            if let Some(e) = &l.error {
                let _ = writeln!(s, "防泄露锁的问题：{}", scrub(e));
            }
            for o in &l.tun_owners {
                let program = if o.program.is_empty() { "未知程序".to_owned() } else { scrub(&o.program) };
                let _ = writeln!(s, "虚拟网卡 {}：{program}（账户 {}）", o.iface, o.user);
            }
        }
    }

    if let Some(c) = i.cfg {
        let b = &c.block_all;
        let l = &c.leak_lock;
        let _ = writeln!(s, "\n== 相关设置 ==");
        let _ = writeln!(
            s,
            "全局断网：{}；DNS {}；局域网 {}；例外地址：{}；例外程序 {} 个",
            if b.enabled { "开" } else { "关" },
            yes_no(b.allow_dns),
            yes_no(b.allow_lan),
            addr_list(&b.allow_remote),
            b.allow_apps.len()
        );
        let _ = writeln!(
            s,
            "防泄露锁：{}；局域网 {}；放行地址：{}；放行账户：{}；放行程序 {} 个",
            if l.enabled { "开" } else { "关" },
            yes_no(l.allow_lan),
            addr_list(&l.allow_remote),
            list_or_none(&l.allow_users),
            l.allow_apps.len()
        );
        let mode = match c.ipv6.mode {
            Ipv6Mode::Check => "检测 IPv6 出口",
            Ipv6Mode::Block => "始终阻断",
            Ipv6Mode::Off => "不单独处理",
        };
        let bh = &c.behavior;
        let _ = writeln!(
            s,
            "IPv6：{mode}；启动时先阻断：{}；网络变化时先阻断：{}；断开已有连接：{}；受控应用 {} 个；白名单 {} 条",
            if bh.start_blocked { "是" } else { "否" },
            if bh.block_on_network_change { "是" } else { "否" },
            if bh.kill_existing_tcp { "是" } else { "否" },
            c.apps.len(),
            c.whitelist.len()
        );
    }

    let _ = writeln!(s, "\n== pf 的情况 ==");
    let flag = |v: Option<bool>| match v {
        Some(true) => "是",
        Some(false) => "否",
        None => "读不到",
    };
    let _ = writeln!(
        s,
        "pf 开着：{}；主规则集包含 com.apple 锚点：{}；连接状态：{} 条",
        flag(r.pf_enabled),
        flag(r.anchor_evaluated),
        r.states.map(|n| n.to_string()).unwrap_or_else(|| "读不到".into())
    );
    if let Some(e) = &r.pending_error {
        let _ = writeln!(s, "还没装上的规则：{}", scrub(e));
    }
    if let Some(e) = r.loaded.as_ref().and_then(|l| l.verify_error.as_deref()) {
        let _ = writeln!(s, "装入后没能读回：{}", scrub(e));
    }
    for e in &r.errors {
        let _ = writeln!(s, "读取时出错：{}", scrub(e));
    }
    block(&mut s, "pfctl -s info", r.info.as_deref());

    match &r.loaded {
        Some(l) => block(&mut s, &format!("本工具装入的规则（{} 装入）", l.at), Some(if l.text.trim().is_empty() { "（空：锚点里没有规则）" } else { &l.text })),
        None => block(&mut s, "本工具装入的规则", Some("（后台服务启动以来还没有装过）")),
    }
    block(&mut s, "pf 里现在的规则（带命中次数）", r.rules_verbose.as_deref().or(r.rules_now.as_deref()));
    if let Some(t) = &r.lock_table {
        block(&mut s, "防泄露锁的放行表", Some(&addr_list(t)));
    }

    let related: Vec<&String> = i.logs.iter().filter(|l| ["pf", "防泄露锁", "全局断网", "规则", "网卡"].iter().any(|k| l.contains(k))).collect();
    let tail = &related[related.len().saturating_sub(EXPORT_LOG_LINES)..];
    let logs = tail.iter().map(|l| scrub(l)).collect::<Vec<_>>().join("\n");
    block(&mut s, &format!("后台服务最近的相关日志（最多 {EXPORT_LOG_LINES} 行，IP、网址已隐去）"), Some(if logs.is_empty() { "（没有）" } else { &logs }));
    s
}

fn block(s: &mut String, title: &str, body: Option<&str>) {
    let _ = writeln!(s, "\n== {title} ==");
    let _ = writeln!(s, "{}", body.map(str::trim_end).unwrap_or("（读不到）"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock_plan() -> LockPlan {
        let policy = LeakLockPolicy {
            allow_remote: vec!["192.0.2.44/32".parse().unwrap()],
            allow_users: vec!["root".into(), "nosuchuser".into()],
            ..Default::default()
        };
        let ifaces: Vec<String> = (0..16).map(|i| format!("en{i}")).chain(["en17".to_owned()]).collect();
        LockPlan::new(&policy, &ifaces, vec![PfUser { name: "root".into(), uid: 0 }], true, vec!["nosuchuser".into()])
    }

    /// 和 [`lock_plan`] 对得上的设置。
    fn lock_cfg() -> RawConfig {
        let mut cfg = RawConfig::default();
        cfg.leak_lock.enabled = true;
        cfg.leak_lock.allow_lan = false;
        cfg.leak_lock.allow_remote = vec!["192.0.2.44".into()];
        cfg.leak_lock.allow_users = vec!["root".into(), "nosuchuser".into()];
        cfg
    }

    fn report(plan: PfPlan, text: &str, now: &str) -> PfReport {
        PfReport {
            version: "0.9.21".into(),
            at: "2026-12-20 12:00:00".into(),
            loaded: Some(PfLoaded { at: "2026-12-20 11:59:00".into(), text: text.into(), plan, shown: Some(now.into()), verify_error: None }),
            pf_enabled: Some(true),
            anchor_evaluated: Some(true),
            rules_now: Some(now.into()),
            ..Default::default()
        }
    }

    const RULES: &str = "No ALTQ support in kernel\nALTQ related functions disabled\n\
        pass out quick on en0 from any to <egress_guard_lock> no state\n\
        pass out quick on en0 proto tcp from any to { <__automatic_6a3f2c1d_0> } no state\n\
        block return out quick on en0 all\n";

    fn lines(s: &Section) -> String {
        s.items.iter().map(|i| format!("{}：{}", i.label, i.text)).collect::<Vec<_>>().join("\n")
    }

    fn warnings(s: &Section) -> String {
        s.items.iter().filter(|i| i.warn).map(|i| format!("{}：{}", i.label, i.text)).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn rules_are_compared_without_noise_and_table_names() {
        let reloaded = RULES.replace("6a3f2c1d", "ffee0011");
        assert_eq!(rule_lines(RULES).len(), 3);
        assert!(same_rules(RULES, &reloaded), "匿名表每次装入都换名字");
        assert!(same_rules(RULES, &clean_pfctl(RULES)));
        assert!(!same_rules(RULES, &RULES.replace("block return out", "pass out")));
        assert!(!same_rules(RULES, ""));
        assert_eq!(normalize_tables("<__automatic_xyz_0> <__automatic_0a_1>"), "<__automatic_xyz_0> <__automatic_1>");
        assert_eq!(clean_pfctl(RULES).lines().count(), 3);
    }

    #[test]
    fn pfctl_outputs_are_parsed() {
        let info = "Status: Enabled for 0 days 01:02:03           Debug: Urgent\n\nState Table                          Total             Rate\n  current entries                      235               \n  searches                         1234            5.0/s\n";
        assert_eq!(state_count(info), Some(235));
        assert_eq!(state_count("Status: Disabled"), None);
        let table = "No ALTQ support in kernel\n   1.1.1.1\n   10.0.0.0/8\n   fe80::/10\n";
        assert_eq!(table_entries(table), ["1.1.1.1", "10.0.0.0/8", "fe80::/10"]);
    }

    #[test]
    fn interface_lists_are_compact() {
        let v = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let all: Vec<String> = (0..16).map(|i| format!("en{i}")).collect();
        assert_eq!(iface_ranges(&all), "en0–en15");
        assert_eq!(iface_ranges(&v(&["en3", "en0", "en1", "en7", "en8", "en9", "en20"])), "en0、en1、en3、en7–en9、en20");
        assert_eq!(iface_ranges(&v(&["en5"])), "en5");
        assert_eq!(iface_ranges(&[]), "");
    }

    #[test]
    fn ip_addresses_are_masked() {
        let m = IP_MASK;
        assert_eq!(mask_ips("出口 IP 203.0.113.9 不在白名单"), format!("出口 IP {m} 不在白名单"));
        assert_eq!(mask_ips("出口 2001:db8::1 不在白名单。"), format!("出口 {m} 不在白名单。"));
        assert_eq!(mask_ips("地址 203.0.113.9."), format!("地址 {m}."));
        assert_eq!(mask_ips("1.1.1.1:443"), format!("{m}:443"));
        // 以「::」结尾的合法地址，后面还可能跟着句号、冒号
        assert_eq!(mask_ips("出口 IP 2001:db8:abcd:: 不在白名单"), format!("出口 IP {m} 不在白名单"));
        assert_eq!(mask_ips("出口 2001:db8:abcd::."), format!("出口 {m}."));
        assert_eq!(mask_ips("出口 2001:db8::1: 超时"), format!("出口 {m}: 超时"));
        // 方括号里的 IPv6 带端口、IPv4 映射地址、紧挨着中文
        assert_eq!(mask_ips("[2001:db8::1]:443"), format!("[{m}]:443"));
        assert_eq!(mask_ips("::ffff:198.51.100.7"), m);
        assert_eq!(mask_ips("出口2001:db8::5不在白名单"), format!("出口{m}不在白名单"));
        // 键值写法：「:」后面的地址
        assert_eq!(mask_ips("ip:203.0.113.9 v6:2001:db8::1"), format!("ip:{m} v6:{m}"));
        // 时间、版本号、网卡名、Rust 的路径、单独的「::」不受影响
        assert_eq!(mask_ips("12:05:31 版本 0.9.21 en0 utun4 cafe"), "12:05:31 版本 0.9.21 en0 utun4 cafe");
        assert_eq!(mask_ips("egress_guard::engine a :: b"), "egress_guard::engine a :: b");
    }

    /// 检测失败的原因里有检测代理（主机、端口）和检测服务的网址（可能带密钥）：导出时都要隐去（审查 01）。
    #[test]
    fn export_scrubs_detection_errors() {
        let cases = [
            // 带协议的域名代理
            ("http://localhost:43395", "通过代理 http://localhost:43395 检测：所有出口 IP 服务均失败: http://127.0.0.1:1/check?key=DEMO_ONLY: io: Connection refused (os error 111)"),
            // 不带协议的 IP 代理、带用户名密码的代理
            ("127.0.0.1:7891", "通过代理 127.0.0.1:7891 检测：所有出口 IP 服务均失败: https://api.example.net/ip?token=DEMO_ONLY: timeout"),
            ("socks5://alice:secret@proxy.example.org:1080", "通过代理 socks5://***@proxy.example.org:1080 检测：https://198.51.100.9/?k=DEMO_ONLY: 连接被重置"),
            // 写错的代理地址
            ("proxy.example.org:99999", "代理地址有误（proxy.example.org:99999）：invalid port"),
        ];
        for (proxy, err) in cases {
            for known in [Some(proxy), None] {
                let t = scrub_export(err, known);
                for secret in ["DEMO_ONLY", "localhost", "43395", "7891", "proxy.example.org", "api.example.net", "alice", "secret", "127.0.0.1", "198.51.100.9", "99999"] {
                    assert!(!t.contains(secret), "{secret} 没有隐去（代理 {known:?}）：{t}");
                }
            }
        }
        let t = scrub_export("通过代理 http://localhost:43395 检测：所有出口 IP 服务均失败: http://127.0.0.1:1/check?key=DEMO_ONLY: io: Connection refused", None);
        assert_eq!(t, format!("通过代理 {PROXY_MASK} 检测：所有出口 IP 服务均失败: {URL_MASK}: io: Connection refused"));
        // 程序路径、日志里的账户名
        assert_eq!(scrub_export("/Users/alice/Applications/sing-box", None), "/Users/…/Applications/sing-box");
        assert_eq!(scrub_export("/Users/Shared/x", None), "/Users/Shared/x");
        // 记录里状态和日志都经过同样的清理
        let status = Status {
            running: true,
            blocked: true,
            block_reason: Some("出口 IP 2001:db8:abcd:: 不在白名单".into()),
            detect_error: Some(cases[0].1.into()),
            ..Default::default()
        };
        let logs = vec![format!("12:00:01 [WARN] pf 规则：{}", cases[1].1)];
        let mut cfg = RawConfig::default();
        cfg.detect.proxy = "127.0.0.1:7891".into();
        let text = export_text(&ExportInput {
            report: &PfReport::default(),
            app_version: "0.9.21",
            os: None,
            cfg: Some(&cfg),
            status: Some(&status),
            logs: &logs,
            refresh_error: None,
        });
        for secret in ["2001:db8:abcd", "DEMO_ONLY", "localhost", "43395", "7891", "api.example.net"] {
            assert!(!text.contains(secret), "不该有 {secret}：\n{text}");
        }
        assert!(text.contains("检测失败：通过代理（检测代理）") || text.contains(&format!("检测失败：通过代理 {PROXY_MASK}")), "{text}");
    }

    /// 防泄露锁 + 正在断网：每部分都讲到，没有问题时检查结果是「正常」。
    #[test]
    fn lock_and_block_all_are_described() {
        let policy = BlockAllPolicy {
            allow_dns: true,
            allow_lan: false,
            allow_apps: vec!["/Applications/A.app".into()],
            allow_remote: vec!["1.0.0.1/32".parse().unwrap(), "2001:db8::/32".parse().unwrap()],
        };
        let plan = PfPlan { lock: Some(lock_plan()), block_all: Some(ExceptPlan::new(&policy, true, false)), v6_only: None };
        let mut r = report(plan, "pass out quick on en0 all\n", RULES);
        r.lock_table = Some(vec!["192.0.2.44".into()]);
        let mut cfg = lock_cfg();
        cfg.block_all.enabled = true;
        let secs = describe(&r, Some(&cfg));
        assert_eq!(secs.len(), 3);
        let check = &secs[0];
        assert_eq!((check.title, check.level), ("检查结果", Level::Ok), "{check:?}");
        let t = lines(check);
        for want in ["pf：已开启", "主规则集：含 com.apple/* 锚点", "本工具规则：3 条，2026-12-20 11:59:00 装入", "规则行：与装入时一致", "放行表：与装入时一致（1 项）"] {
            assert!(t.contains(want), "缺少 {want}：\n{t}");
        }
        let lock = &secs[1];
        // 设置里有一个系统里没有的账户：这一块要提醒
        assert_eq!((lock.state.as_str(), lock.level), ("生效中，有警告", Level::Warn));
        let t = lines(lock);
        for want in ["网卡：en0–en15、en17", "放行地址：192.0.2.44", "局域网：不放行", "放行账户：root（仅出站、仅 IPv4）", "不存在的账户：nosuchuser", "其余：出站拒绝，入站丢弃"] {
            assert!(t.contains(want), "缺少 {want}：\n{t}");
        }
        let block = &secs[2];
        assert_eq!((block.state.as_str(), block.level), ("断网中", Level::Active));
        let t = lines(block);
        for want in ["始终放行：回环、DHCP、DHCPv6、IPv6 邻居发现、出口检测", "DNS（53 端口）：放行", "局域网：不放行", "例外地址：1.0.0.1, 2001:db8::/32", "例外程序：1 个，未生效", "物理网卡：以防泄露锁为准"] {
            assert!(t.contains(want), "缺少 {want}：\n{t}");
        }
        // 纯文本和导出用的写法
        let text = overview_text(&r, Some(&cfg));
        assert!(text.contains("【检查结果】正常\n- pf：已开启\n"), "{text}");
        assert!(text.contains("! 不存在的账户：nosuchuser"), "{text}");
    }

    /// 放行期间「始终阻断 IPv6」：只列 IPv6 的例外地址；没开的部分只有一行标题。
    #[test]
    fn v6_only_rules_are_described() {
        let policy = BlockAllPolicy { allow_remote: vec!["1.0.0.1/32".parse().unwrap(), "2001:db8::1/128".parse().unwrap()], ..Default::default() };
        let plan = PfPlan { v6_only: Some(ExceptPlan::new(&policy, false, true)), ..Default::default() };
        let mut cfg = RawConfig::default();
        cfg.block_all.enabled = true;
        let secs = describe(&report(plan, "block return out quick inet6 all\n", RULES), Some(&cfg));
        assert_eq!((secs[1].state.as_str(), secs[1].level, secs[1].items.len()), ("未开启", Level::Off, 0));
        assert_eq!(secs[2].state, "仅阻断 IPv6");
        let t = lines(&secs[2]);
        assert!(t.contains("例外地址（IPv6）：2001:db8::1") && t.contains("其余 IPv6：出站拒绝，入站丢弃"), "{t}");
        assert!(!t.contains("出口检测"), "过渡保留之外不放行检测：{t}");
    }

    /// 各种问题都要在检查结果里说出来。
    #[test]
    fn problems_are_reported() {
        let plan = PfPlan { lock: Some(lock_plan()), ..Default::default() };
        let warn = |r: &PfReport| {
            let c = check_section(r, None);
            assert_eq!((c.level, c.state.as_str()), (Level::Warn, "有问题"), "{c:?}");
            warnings(&c)
        };
        let mut r = report(plan.clone(), "x\n", RULES);
        r.pf_enabled = Some(false);
        assert!(warn(&r).contains("pf：已关闭"));
        let mut r = report(plan.clone(), "x\n", RULES);
        r.anchor_evaluated = Some(false);
        assert!(warn(&r).contains("缺少 com.apple/* 锚点"));
        let mut r = report(plan.clone(), "x\n", RULES);
        r.rules_now = Some("No ALTQ support in kernel\n".into());
        assert!(warn(&r).contains("本工具规则：已丢失"));
        let mut r = report(plan.clone(), "x\n", RULES);
        r.rules_now = Some(RULES.replace("block return", "pass"));
        assert!(warn(&r).contains("规则行：与装入时不一致（被改过）"));
        // 放行表和装入时不一致
        let mut r = report(plan.clone(), "x\n", RULES);
        r.lock_table = Some(vec!["192.0.2.44".into(), "8.8.8.8".into()]);
        let t = warn(&r);
        assert!(t.contains("多 8.8.8.8") && !t.contains("少"), "{t}");
        r.lock_table = Some(vec![]);
        assert!(warn(&r).contains("少 192.0.2.44"));
        // 更新失败、读取出错
        let mut r = report(plan.clone(), "x\n", RULES);
        r.pending_error = Some("pfctl 失败".into());
        r.errors = vec!["pfctl -s info：超时".into()];
        let t = warn(&r);
        assert!(t.contains("每 5 秒重试：pfctl 失败；pf 里仍是 2026-12-20 11:59:00 装入的规则") && t.contains("读取错误：pfctl -s info：超时"), "{t}");
        // 没有规则时 pf 没开是正常的
        let mut r = report(PfPlan::default(), "", "");
        r.pf_enabled = Some(false);
        let c = check_section(&r, None);
        assert_eq!(c.level, Level::Ok, "{c:?}");
        // 设置里开着锁，pf 里却没有锁的规则
        assert_eq!(lock_section(None, Some(&lock_cfg()), Effect::Yes).level, Level::Warn);
        // 锁的放行名单是空的
        let empty = LockPlan::new(&LeakLockPolicy::default(), &["en0".into()], vec![], true, vec![]);
        let s = lock_section(Some(&empty), None, Effect::Yes);
        assert!(s.level == Level::Warn && warnings(&s).contains("为空"), "{s:?}");
    }

    /// pf 被关掉、主规则集不用锚点、规则丢了、读不到：锁和断网不能写成「生效中」「断网中」（审查 04）。
    #[test]
    fn rules_that_do_not_take_effect_are_not_reported_as_active() {
        let plan = PfPlan { lock: Some(lock_plan()), block_all: Some(ExceptPlan::new(&BlockAllPolicy::default(), true, false)), v6_only: None };
        let mut cfg = lock_cfg();
        cfg.block_all.enabled = true;
        type Case = (&'static str, fn(&mut PfReport), &'static str);
        let cases: [Case; 4] = [
            ("pf 已关闭", |r| r.pf_enabled = Some(false), "未生效"),
            ("主规则集缺少", |r| r.anchor_evaluated = Some(false), "未生效"),
            ("规则已丢失", |r| r.rules_now = Some(String::new()), "未生效"),
            ("读不到 pf 的状态", |r| r.pf_enabled = None, "未确认"),
        ];
        for (why, change, state) in cases {
            let mut r = report(plan.clone(), "x\n", RULES);
            change(&mut r);
            let secs = describe(&r, Some(&cfg));
            assert_eq!(secs[0].level, Level::Warn, "{why}");
            for sec in &secs[1..] {
                assert_eq!((sec.state.as_str(), sec.level), (state, Level::Warn), "{why}：{sec:?}");
                assert!(sec.items[0].label == "原因" && sec.items[0].text.contains(why), "{why}：{sec:?}");
            }
            let text = overview_text(&r, Some(&cfg));
            assert!(!text.contains("生效中") && !text.contains("断网中"), "{why}：\n{text}");
        }
    }

    /// 本工具清空了锚点，锚点里却有规则：报告出来（不是本工具写的，不去清除）（审查 04）。
    #[test]
    fn rules_left_in_an_empty_anchor_are_reported() {
        let r = PfReport {
            pf_enabled: Some(true),
            anchor_evaluated: Some(true),
            loaded: Some(PfLoaded { shown: Some(String::new()), ..Default::default() }),
            rules_now: Some("block drop out quick all\n".into()),
            ..Default::default()
        };
        let c = check_section(&r, None);
        assert_eq!(c.level, Level::Warn);
        assert!(warnings(&c).contains("应为空，实有 1 条"), "{c:?}");
    }

    /// 没装断网规则时只说没装，不说出口在不在白名单（检测可能失败、还没做）（审查 04）。
    #[test]
    fn no_whitelist_claims_without_block_rules() {
        let mut cfg = RawConfig::default();
        cfg.block_all.enabled = true;
        cfg.behavior.start_blocked = false;
        cfg.ipv6.mode = Ipv6Mode::Off;
        let r = PfReport { pf_enabled: Some(true), anchor_evaluated: Some(true), loaded: Some(PfLoaded::default()), rules_now: Some(String::new()), ..Default::default() };
        let text = overview_text(&r, Some(&cfg));
        assert!(!text.contains("白名单"), "{text}");
        assert!(text.contains("【全局断网】未断网"), "{text}");
        assert!(text.contains("【检查结果】正常"), "{text}");
    }

    /// 放行表只能说和装入时一样；设置改了、规则还没跟上时要分开说（审查 05）。
    #[test]
    fn allow_list_is_checked_against_loaded_rules_and_settings_separately() {
        let plan = PfPlan { lock: Some(lock_plan()), ..Default::default() };
        let mut r = report(plan, "x\n", RULES);
        r.lock_table = Some(vec!["192.0.2.44".into()]);
        // 设置和装着的一样
        assert_eq!(check_section(&r, Some(&lock_cfg())).level, Level::Ok);
        // 设置改成了另一个地址，更新规则失败：pf 里还是原来的
        let mut cfg = lock_cfg();
        cfg.leak_lock.allow_remote = vec!["192.0.2.46".into()];
        r.pending_error = Some("pfctl 失败".into());
        let c = check_section(&r, Some(&cfg));
        let t = lines(&c);
        assert!(t.contains("放行表：与装入时一致（1 项）"), "{t}");
        assert!(t.contains("放行地址设置：未生效：新增 192.0.2.46；去掉 192.0.2.44"), "{t}");
        assert!(!t.contains("和设置一致"), "{t}");
        // 局域网开关、账户也算
        let mut cfg = lock_cfg();
        cfg.leak_lock.allow_lan = true;
        cfg.leak_lock.allow_users = vec!["0".into(), "nosuchuser".into(), "_mdnsresponder".into()];
        let t = lines(&check_section(&r, Some(&cfg)));
        assert!(t.contains("放行地址设置：未生效：新增 10.0.0.0/8"), "{t}");
        assert!(t.contains("放行账户设置：未生效"), "{t}");
        // 按 uid 写的同一个账户不算变化
        let mut cfg = lock_cfg();
        cfg.leak_lock.allow_users = vec!["0".into(), "nosuchuser".into()];
        assert!(!lines(&check_section(&r, Some(&cfg))).contains("放行账户设置"));
        // 设置里关了锁、pf 里还装着
        let mut cfg = lock_cfg();
        cfg.leak_lock.enabled = false;
        let s = lock_section(r.loaded.as_ref().unwrap().plan.lock.as_ref(), Some(&cfg), Effect::Yes);
        assert!(warnings(&s).contains("设置：已关闭，规则未撤下"), "{s:?}");
    }

    /// 装入后没能读回来：规则行没法核对，要说出来（审查 03）。
    #[test]
    fn unverified_rules_are_reported() {
        let plan = PfPlan { lock: Some(lock_plan()), ..Default::default() };
        let mut r = report(plan, "x\n", RULES);
        let l = r.loaded.as_mut().unwrap();
        l.shown = None;
        l.verify_error = Some("pfctl 超时".into());
        let c = check_section(&r, None);
        assert_eq!(c.level, Level::Warn);
        assert!(warnings(&c).contains("规则行：未核对：装入后没能读回（pfctl 超时）"), "{c:?}");
    }

    /// 读的时候规则正在更新：检查结果标出来，导出的记录也注明（审查 06）。
    #[test]
    fn updating_and_stale_reports_are_marked() {
        let plan = PfPlan { lock: Some(lock_plan()), ..Default::default() };
        let mut r = report(plan, "x\n", RULES);
        r.updating = true;
        let c = check_section(&r, None);
        assert_eq!((c.state.as_str(), c.level), ("更新中", Level::Active));
        let text = export_text(&ExportInput {
            report: &r,
            app_version: "0.9.21",
            os: None,
            cfg: None,
            status: None,
            logs: &[],
            refresh_error: Some("没有连上后台服务 http://127.0.0.1:9"),
        });
        assert!(text.contains("pf 数据读取于：2026-12-20 12:00:00（读取时规则正在更新"), "{text}");
        assert!(text.contains("注意：之后的一次刷新失败（没有连上后台服务 （网址已隐去））"), "{text}");
    }

    /// 导出的记录：有概览、设置、规则原文、相关日志；出口 IP 和白名单、代理、令牌不在里面。
    #[test]
    fn export_has_rules_but_not_private_data() {
        let plan = PfPlan { lock: Some(lock_plan()), ..Default::default() };
        let mut r = report(plan, "table <egress_guard_lock> { 192.0.2.44 }\npass out quick on en0 all\n", RULES);
        r.rules_verbose = Some("pass out quick on en0 all\n  [ Evaluations: 10 Packets: 5 Bytes: 300 States: 0 ]\n".into());
        r.info = Some("Status: Enabled\n".into());
        r.states = Some(12);
        let mut cfg = RawConfig { whitelist: vec!["198.51.100.0/24".into()], ..lock_cfg() };
        cfg.detect.proxy = "socks5://alice:secret@127.0.0.1:7891".into();
        cfg.update.token = "ghp_secret".into();
        let status = Status {
            running: true,
            blocked: true,
            block_reason: Some("出口 IP 203.0.113.9 不在白名单".into()),
            egress_ip: Some("203.0.113.9".parse().unwrap()),
            whitelisted: Some(false),
            ..Default::default()
        };
        let logs = vec![
            "12:00:01 [INFO] pf 规则已生效：防泄露锁（放行 1 个地址）".to_owned(),
            "12:00:02 [INFO] 出口 IP 203.0.113.9 不在白名单，阻断".to_owned(),
            "12:00:03 [INFO] 检测完成，用时 2 秒".to_owned(),
        ];
        let text = export_text(&ExportInput {
            report: &r,
            app_version: "0.9.21",
            os: Some("macOS 15.2"),
            cfg: Some(&cfg),
            status: Some(&status),
            logs: &logs,
            refresh_error: None,
        });
        for want in ["【检查结果】正常", "【防泄露锁】", "192.0.2.44", "放行账户：root", "Evaluations: 10", "pf 规则已生效", "macOS 15.2", "连接状态：12 条"] {
            assert!(text.contains(want), "缺少 {want}：\n{text}");
        }
        for secret in ["203.0.113.9", "198.51.100.0", "alice", "secret", "ghp_", "7891", "检测完成", "注意："] {
            assert!(!text.contains(secret), "不该有 {secret}：\n{text}");
        }
    }
}
