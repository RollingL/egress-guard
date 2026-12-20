//! 「pf 规则概览」：把本工具装进 macOS pf 的规则用大白话讲出来，并生成一份可以发给别人帮忙检查的记录。
//!
//! 后台服务（root）知道自己装了什么规则（[`PfLoaded`]），也能用 pfctl 读到 pf 现在的情况，
//! 打包成 [`PfReport`] 交给界面（见 `ipc::Request::PfReport`、`mac::pf::report`）。
//! 怎么用大白话讲（[`describe`]）、导出的记录长什么样（[`export_text`]）放在这里：与平台无关，在任何平台上都能测试。

use std::collections::BTreeSet;
use std::fmt::Write;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::blockall::{lan_nets, BlockAllPolicy};
use crate::config::{format_net, parse_net, Ipv6Mode, RawConfig};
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
        let lan = if self.allow_lan { lan_nets() } else { Vec::new() };
        lan.into_iter().chain(self.allow_remote.iter().filter_map(|s| parse_net(s).ok())).map(|n| n.trunc()).collect()
    }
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

/// 两份 `pfctl -s rules` 的输出是不是同一份规则（见 [`rule_lines`]）。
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

/// 文字里的 IP 地址换成「（IP 已隐去）」：导出的记录里不带出口 IP（日志、阻断原因里都可能有）。
/// 只换能完整解析成 IP 的一段（数字、十六进制字母、`.`、`:` 连成的），时间（12:05:31）、版本号（0.9.21）不受影响。
pub fn mask_ips(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        if !token.is_empty() {
            // 末尾的「.」「:」是句子里的标点，不属于地址
            let t = token.trim_end_matches(['.', ':']);
            // 「1.1.1.1:443」：IPv4 地址带端口
            let ip_len = if t.parse::<IpAddr>().is_ok() {
                Some(t.len())
            } else {
                t.rsplit_once(':')
                    .filter(|(ip, port)| ip.parse::<std::net::Ipv4Addr>().is_ok() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
                    .map(|(ip, _)| ip.len())
            };
            if let Some(n) = ip_len {
                out.push_str("（IP 已隐去）");
                out.push_str(&token[n..]);
            } else {
                out.push_str(token);
            }
            token.clear();
        }
    };
    for c in s.chars() {
        if c.is_ascii_hexdigit() || c == '.' || c == ':' {
            token.push(c);
        } else {
            flush(&mut token, &mut out);
            out.push(c);
        }
    }
    flush(&mut token, &mut out);
    out
}

/// 概览里一块的情况。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// 正常。
    Ok,
    /// 正在拦（例如全局断网生效中）。
    Active,
    /// 没有装、没开。
    Off,
    /// 有问题。
    Warn,
}

/// 概览里的一条：标题、说明，是不是问题。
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
    /// 一句话的情况，例如「生效中」「没开」。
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
        "没有".to_owned()
    } else {
        v.join(", ")
    }
}

fn list_or_none(v: &[String]) -> String {
    if v.is_empty() {
        "没有".to_owned()
    } else {
        v.join("、")
    }
}

/// 用大白话讲现在 pf 里的规则。`cfg` 是现在生效的设置（有它时能说清楚某部分没装是因为没开、还是因为现在不需要）。
pub fn describe(r: &PfReport, cfg: Option<&RawConfig>) -> Vec<Section> {
    let plan = r.loaded.as_ref().map(|l| &l.plan);
    let mut out = vec![check_section(r)];
    out.push(lock_section(plan.and_then(|p| p.lock.as_ref()), cfg));
    out.push(block_section(plan, cfg));
    out.push(outside_section(cfg));
    out
}

/// 检查结果：pf 开着没有、系统用不用本工具的规则、规则在不在、有没有被改过、放行名单对不对、有没有出错。
fn check_section(r: &PfReport) -> Section {
    let mut items = Vec::new();
    let loaded = r.loaded.as_ref();
    let has_rules = loaded.is_some_and(|l| !l.text.trim().is_empty());
    let now = r.rules_now.as_deref().map(rule_lines);
    match r.pf_enabled {
        Some(true) => items.push(item("pf 防火墙", "已开启")),
        Some(false) if has_rules => items.push(problem(
            "pf 防火墙",
            "被关掉了，本工具装的规则现在都不起作用。后台每 15 秒自检一次，发现后会重新打开",
        )),
        Some(false) => items.push(item("pf 防火墙", "没有开启：现在用不到（本工具只在有规则要装时才打开它）")),
        None => items.push(problem("pf 防火墙", "读不到它的状态")),
    }
    match r.anchor_evaluated {
        Some(true) => items.push(item("系统用不用这些规则", "用：pf 的主规则集包含本工具所在的 com.apple 锚点")),
        // 没有规则要装时主规则集可能还没加载（是空的）：装规则前会按 /etc/pf.conf 加载
        Some(false) if has_rules => items.push(problem(
            "系统用不用这些规则",
            "不用：现在的 pf 主规则集里没有 anchor \"com.apple/*\"（多半是其他防火墙软件换掉了它），本工具装的规则都不起作用。\
             关掉那个软件，或者在它的规则里加上这个锚点",
        )),
        Some(false) | None => {}
    }
    match (loaded, &now) {
        (None, _) => items.push(item("本工具的规则", "后台服务启动以来还没有装过规则")),
        (Some(_), _) if !has_rules => items.push(item("本工具的规则", "没有：现在不需要（没开防泄露锁，也不在断网）")),
        (Some(_), Some(n)) if n.is_empty() => items.push(problem(
            "本工具的规则",
            "不见了（可能被其他软件清掉了）。后台每 15 秒自检一次，发现后会重新装上",
        )),
        (Some(l), Some(n)) => items.push(item("本工具的规则", format!("共 {} 条，{} 装入", n.len(), l.at))),
        (Some(l), None) => items.push(item("本工具的规则", format!("{} 装入（读不到 pf 里现在的规则）", l.at))),
    }
    if let (Some(l), Some(n)) = (loaded, &now) {
        if has_rules && !n.is_empty() {
            match &l.shown {
                Some(shown) if rule_lines(shown) == *n => items.push(item("有没有被改过", "没有：和装入时一样")),
                Some(_) => items.push(problem(
                    "有没有被改过",
                    "被改过：和装入时不一样（可能是其他软件改的）。后台每 15 秒自检一次，发现后会重新装上",
                )),
                None => {}
            }
        }
    }
    if let (Some(lock), Some(table)) = (loaded.and_then(|l| l.plan.lock.as_ref()), &r.lock_table) {
        let want = lock.nets();
        let have: BTreeSet<IpNet> = table.iter().filter_map(|s| parse_net(s).ok()).collect();
        if want == have {
            if !want.is_empty() {
                items.push(item("防泄露锁的放行名单", format!("pf 里的和设置一致（{} 项）", want.len())));
            }
        } else {
            let fmt = |v: Vec<&IpNet>| v.into_iter().map(format_net).collect::<Vec<_>>().join(", ");
            let extra = fmt(have.difference(&want).collect());
            let missing = fmt(want.difference(&have).collect());
            let mut t = String::from("pf 里的和设置不一致：");
            if !extra.is_empty() {
                let _ = write!(t, "多了 {extra}；");
            }
            if !missing.is_empty() {
                let _ = write!(t, "少了 {missing}；");
            }
            t.push_str("重启后台服务可以恢复");
            items.push(problem("防泄露锁的放行名单", t));
        }
    }
    if let Some(e) = &r.pending_error {
        let kept = loaded.map(|l| format!("。pf 里还是 {} 装入的那一份", l.at)).unwrap_or_default();
        items.push(problem("最近一次更新规则", format!("没有成功，后台每 5 秒重试：{e}{kept}")));
    }
    for e in &r.errors {
        items.push(problem("读取 pf 时出错", e.clone()));
    }
    let warn = items.iter().any(|i| i.warn);
    Section {
        title: "检查结果",
        state: if warn { "有问题".into() } else { "正常".into() },
        level: if warn { Level::Warn } else { Level::Ok },
        items,
    }
}

fn lock_section(lock: Option<&LockPlan>, cfg: Option<&RawConfig>) -> Section {
    let Some(l) = lock else {
        let enabled = cfg.is_some_and(|c| c.leak_lock.enabled);
        return Section {
            title: "防泄露锁",
            state: if enabled { "没有装上".into() } else { "没开".into() },
            level: if enabled { Level::Warn } else { Level::Off },
            items: vec![if enabled {
                problem("现在", "设置里开着，但 pf 里没有锁的规则（原因见上面的检查结果）")
            } else {
                item("现在", "设置里没开：物理网卡上的流量不受锁限制")
            }],
        };
    };
    let mut items = vec![
        item("锁住的网卡", format!("{}：Wi-Fi、网线、USB 网卡等物理网卡，还没插上的也预先锁住", iface_ranges(&l.ifaces))),
        item("一直放行", "DHCP、DHCPv6 和 IPv6 邻居发现（网卡拿地址要用）、进来的「目的地不可达 / 包太大」报错"),
        item("放行地址", format!("{}（进出都放行）", addr_list(&l.allow_remote))),
        item("局域网", if l.allow_lan { "放行（路由器、打印机等私有地址，以及链路本地、组播）" } else { "不放行" }),
    ];
    if !l.users.is_empty() {
        let names: Vec<String> = l.users.iter().map(|u| if u.name.is_empty() { u.uid.to_string() } else { u.name.clone() }).collect();
        let v4 = if l.users_v4_only { "，只限 IPv4（IPv6 设为「始终阻断」）" } else { "" };
        items.push(item(
            "放行账户",
            format!("{}：以它运行的程序往外发起的连接（TCP、UDP）可以出去{v4}；别人从外面连进来的不放行", names.join("、")),
        ));
    }
    if !l.unknown_users.is_empty() {
        items.push(problem("没放行的账户", format!("{}：系统里没有这个账户", l.unknown_users.join("、"))));
    }
    if l.ignored_apps > 0 {
        items.push(item("放行程序", format!("设置了 {} 个，但 macOS 的 pf 分不清程序，它们不生效（改用放行账户或地址）", l.ignored_apps)));
    }
    if l.allow_remote.is_empty() && !l.allow_lan && l.users.is_empty() {
        items.push(problem("注意", "放行名单是空的：物理网卡上什么都连不出去，VPN 也连不上它的服务器"));
    }
    items.push(item("其余", "往外的连接立即拒绝（程序马上得到「连不上」），进来的全部丢弃"));
    items.push(item("不受影响", "VPN / TUN 虚拟网卡（utun 等）和本机回环：上面的流量照旧按全局断网的规则处理"));
    let warn = items.iter().any(|i| i.warn);
    let state = if warn { "生效中，有要注意的地方" } else { "生效中" };
    Section { title: "防泄露锁", state: state.into(), level: if warn { Level::Warn } else { Level::Ok }, items }
}

fn except_items(e: &ExceptPlan, v6: bool, items: &mut Vec<Item>) {
    let mut always = vec!["本机内部连接（回环）", if v6 { "DHCPv6" } else { "DHCP 和 DHCPv6" }, "IPv6 邻居发现"];
    if e.probe {
        always.push("本工具自己的出口 IP 检测");
    }
    items.push(item(if v6 { "IPv6 一直放行" } else { "一直放行" }, always.join("、")));
    items.push(item("DNS（端口 53）", yes_no(e.allow_dns)));
    items.push(item("局域网", yes_no(e.allow_lan)));
    items.push(item(if v6 { "例外地址（IPv6 的）" } else { "例外地址" }, addr_list(&e.allow_remote)));
    if e.ignored_apps > 0 {
        items.push(item("例外程序", format!("设置了 {} 个，但 macOS 的 pf 分不清程序，它们不生效（改用例外地址）", e.ignored_apps)));
    }
}

fn block_section(plan: Option<&PfPlan>, cfg: Option<&RawConfig>) -> Section {
    let lock = plan.is_some_and(|p| p.lock.is_some());
    let mut items = Vec::new();
    if let Some(e) = plan.and_then(|p| p.block_all.as_ref()) {
        items.push(item("现在", "正在断网：除了下面的例外，进出的流量全部丢弃"));
        except_items(e, false, &mut items);
        if lock {
            items.push(item("和防泄露锁一起", "物理网卡上的流量先按锁的规则处理，上面这些例外只对 VPN / TUN 虚拟网卡上的流量有效"));
        }
        return Section { title: "全局断网", state: "正在断网".into(), level: Level::Active, items };
    }
    if let Some(e) = plan.and_then(|p| p.v6_only.as_ref()) {
        items.push(item("现在", "出口在白名单，没有断网。「始终阻断 IPv6」：IPv6 一直切断，IPv4 不受影响"));
        except_items(e, true, &mut items);
        items.push(item("其余 IPv6", "往外的立即拒绝（程序马上改用 IPv4），进来的丢弃"));
        return Section { title: "全局断网", state: "只切断 IPv6".into(), level: Level::Active, items };
    }
    let (state, text) = match cfg.map(|c| c.block_all.enabled) {
        Some(true) => ("没在断网", "出口在白名单，pf 里没有断网的规则；出口不在白名单时才装上"),
        Some(false) => ("没开", "设置里没开：出口不在白名单时只断受控应用（由网络扩展负责，不在 pf 里）"),
        None => ("没装", "pf 里现在没有断网的规则"),
    };
    items.push(item("现在", text));
    Section { title: "全局断网", state: state.into(), level: Level::Off, items }
}

/// pf 管不到、由别处负责的部分。
fn outside_section(cfg: Option<&RawConfig>) -> Section {
    let mut items = vec![item("受控应用", "按应用断网由网络扩展负责，不在 pf 规则里")];
    if cfg.is_some_and(|c| c.ipv6.mode == Ipv6Mode::Block && !c.block_all.enabled) {
        items.push(item("受控应用的 IPv6", "「始终阻断 IPv6」没开全局断网时只管受控应用，也由网络扩展负责"));
    }
    Section { title: "不在 pf 里的", state: "由别处负责".into(), level: Level::Off, items }
}

/// 概览的纯文本（命令行显示、导出的记录里用）。
pub fn overview_text(r: &PfReport, cfg: Option<&RawConfig>) -> String {
    let mut s = String::new();
    for (i, sec) in describe(r, cfg).iter().enumerate() {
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
    /// 现在生效的设置。
    pub cfg: Option<&'a RawConfig>,
    pub status: Option<&'a Status>,
    /// 后台服务最近的日志。
    pub logs: &'a [String],
}

/// 日志里和 pf 规则有关的行（最多这么多行）。
const EXPORT_LOG_LINES: usize = 60;

/// 导出给别人帮忙检查的记录（纯文本）。不含出口 IP（日志、阻断原因里的 IP 都隐去）、白名单、代理地址、令牌；
/// 含规则里用到的放行地址（VPN / 代理服务器）和放行账户：检查规则要看它们。
pub fn export_text(i: &ExportInput) -> String {
    let r = i.report;
    let mut s = String::new();
    let _ = writeln!(s, "Egress Guard pf 规则记录");
    let _ = writeln!(s, "生成时间：{}", r.at);
    let _ = writeln!(s, "Egress Guard 版本：{}；后台服务版本：{}", i.app_version, if r.version.is_empty() { "未知" } else { &r.version });
    if let Some(os) = i.os {
        let _ = writeln!(s, "系统：{os}");
    }
    let _ = writeln!(
        s,
        "说明：这份记录包含设置里的放行地址（VPN / 代理服务器）和放行账户，不含出口 IP、白名单、检测代理和令牌。"
    );

    let _ = writeln!(s, "\n== 概览 ==\n");
    s.push_str(&overview_text(r, i.cfg));

    if let Some(st) = i.status {
        let _ = writeln!(s, "\n== 现在的状态 ==");
        let _ = writeln!(s, "后台引擎：{}{}", if st.running { "运行中" } else { "没有运行" }, if st.simulated { "（模拟模式，规则没有真正生效）" } else { "" });
        let _ = writeln!(
            s,
            "阻断：{}{}",
            if st.blocked { "是" } else { "否" },
            st.block_reason.as_deref().map(|r| format!("（{}）", mask_ips(r))).unwrap_or_default()
        );
        if let Some(w) = st.whitelisted {
            let _ = writeln!(s, "出口在白名单：{}", if w { "是" } else { "否" });
        }
        let _ = writeln!(s, "按应用断网（网络扩展）：{}", st.filter_ext.as_deref().map(|v| format!("已连接 {v}")).unwrap_or_else(|| "没有连接".into()));
        for (k, v) in [("拦截后端的问题", &st.degraded), ("切换没有生效", &st.apply_error), ("检测失败", &st.detect_error), ("拦截后端不可用", &st.backend_error)] {
            if let Some(v) = v {
                let _ = writeln!(s, "{k}：{}", mask_ips(v));
            }
        }
        if let Some(l) = &st.leak_lock {
            let _ = writeln!(s, "防泄露锁：锁住 {}；不受影响 {}", list_or_none(&l.locked), list_or_none(&l.exempt));
            if let Some(e) = &l.error {
                let _ = writeln!(s, "防泄露锁的问题：{}", mask_ips(e));
            }
            for o in &l.tun_owners {
                let _ = writeln!(s, "虚拟网卡 {}：{}（账户 {}）", o.iface, if o.program.is_empty() { "未知程序" } else { &o.program }, o.user);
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
        let _ = writeln!(s, "还没装上的规则：{e}");
    }
    for e in &r.errors {
        let _ = writeln!(s, "读取时出错：{e}");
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
    let logs = tail.iter().map(|l| mask_ips(l)).collect::<Vec<_>>().join("\n");
    block(&mut s, &format!("后台服务最近的相关日志（最多 {EXPORT_LOG_LINES} 行，IP 已隐去）"), Some(if logs.is_empty() { "（没有）" } else { &logs }));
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

    fn report(plan: PfPlan, text: &str, now: &str) -> PfReport {
        PfReport {
            version: "0.9.21".into(),
            at: "2026-12-20 12:00:00".into(),
            loaded: Some(PfLoaded { at: "2026-12-20 11:59:00".into(), text: text.into(), plan, shown: Some(now.into()) }),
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
        assert_eq!(mask_ips("出口 IP 203.0.113.9 不在白名单"), "出口 IP （IP 已隐去） 不在白名单");
        assert_eq!(mask_ips("出口 2001:db8::1 不在白名单。"), "出口 （IP 已隐去） 不在白名单。");
        assert_eq!(mask_ips("地址 203.0.113.9."), "地址 （IP 已隐去）.");
        // 时间、版本号、网卡名不受影响
        assert_eq!(mask_ips("12:05:31 版本 0.9.21 en0 utun4 cafe"), "12:05:31 版本 0.9.21 en0 utun4 cafe");
        assert_eq!(mask_ips("1.1.1.1:443"), "（IP 已隐去）:443");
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
        let mut cfg = RawConfig::default();
        cfg.block_all.enabled = true;
        cfg.leak_lock.enabled = true;
        let secs = describe(&r, Some(&cfg));
        let check = &secs[0];
        assert_eq!((check.title, check.level), ("检查结果", Level::Ok), "{check:?}");
        assert!(check.items.iter().any(|i| i.text.contains("共 3 条")), "{check:?}");
        assert!(check.items.iter().any(|i| i.text.contains("和装入时一样")));
        assert!(check.items.iter().any(|i| i.label == "防泄露锁的放行名单" && i.text.contains("一致")));
        let lock = &secs[1];
        // 设置里有一个系统里没有的账户：这一块要提醒
        assert_eq!((lock.state.as_str(), lock.level), ("生效中，有要注意的地方", Level::Warn));
        let text = |s: &Section| s.items.iter().map(|i| format!("{}：{}", i.label, i.text)).collect::<Vec<_>>().join("\n");
        let t = text(lock);
        assert!(t.contains("en0–en15、en17"), "{t}");
        assert!(t.contains("192.0.2.44（进出都放行）") && t.contains("局域网：不放行"), "{t}");
        assert!(t.contains("root：") && t.contains("只限 IPv4"), "{t}");
        assert!(t.contains("nosuchuser：系统里没有这个账户"), "{t}");
        let block = &secs[2];
        assert_eq!((block.state.as_str(), block.level), ("正在断网", Level::Active));
        let t = text(block);
        assert!(t.contains("本工具自己的出口 IP 检测") && t.contains("DNS（端口 53）：放行") && t.contains("局域网：不放行"), "{t}");
        assert!(t.contains("1.0.0.1, 2001:db8::/32"), "{t}");
        assert!(t.contains("例外程序：设置了 1 个"), "{t}");
        assert!(t.contains("和防泄露锁一起"), "{t}");
    }

    /// 放行期间「始终阻断 IPv6」：只列 IPv6 的例外地址；没开锁时说明没开。
    #[test]
    fn v6_only_rules_are_described() {
        let policy = BlockAllPolicy { allow_remote: vec!["1.0.0.1/32".parse().unwrap(), "2001:db8::1/128".parse().unwrap()], ..Default::default() };
        let plan = PfPlan { v6_only: Some(ExceptPlan::new(&policy, false, true)), ..Default::default() };
        let secs = describe(&report(plan, "block return out quick inet6 all\n", RULES), Some(&RawConfig::default()));
        assert_eq!((secs[1].state.as_str(), secs[1].level), ("没开", Level::Off));
        assert_eq!(secs[2].state, "只切断 IPv6");
        let t: Vec<String> = secs[2].items.iter().map(|i| format!("{}：{}", i.label, i.text)).collect();
        assert!(t.contains(&"例外地址（IPv6 的）：2001:db8::1".to_owned()), "{t:?}");
        assert!(!t.iter().any(|l| l.contains("出口 IP 检测")), "过渡保留之外不放行检测：{t:?}");
    }

    /// 各种问题都要在检查结果里说出来。
    #[test]
    fn problems_are_reported() {
        let plan = PfPlan { lock: Some(lock_plan()), ..Default::default() };
        let warn = |r: &PfReport| {
            let c = check_section(r);
            assert_eq!(c.level, Level::Warn, "{c:?}");
            c.items.into_iter().filter(|i| i.warn).map(|i| i.text).collect::<Vec<_>>().join("\n")
        };
        // pf 被关掉了
        let mut r = report(plan.clone(), "x\n", RULES);
        r.pf_enabled = Some(false);
        assert!(warn(&r).contains("被关掉了"));
        // 主规则集不评估锚点
        let mut r = report(plan.clone(), "x\n", RULES);
        r.anchor_evaluated = Some(false);
        assert!(warn(&r).contains("com.apple/*"));
        // 规则不见了
        let mut r = report(plan.clone(), "x\n", RULES);
        r.rules_now = Some("No ALTQ support in kernel\n".into());
        assert!(warn(&r).contains("不见了"));
        // 被改过
        let mut r = report(plan.clone(), "x\n", RULES);
        r.rules_now = Some(RULES.replace("block return", "pass"));
        assert!(warn(&r).contains("被改过"));
        // 放行表和设置不一致
        let mut r = report(plan.clone(), "x\n", RULES);
        r.lock_table = Some(vec!["192.0.2.44".into(), "8.8.8.8".into()]);
        let t = warn(&r);
        assert!(t.contains("多了 8.8.8.8") && !t.contains("少了"), "{t}");
        r.lock_table = Some(vec![]);
        assert!(warn(&r).contains("少了 192.0.2.44"));
        // 更新失败、读取出错
        let mut r = report(plan.clone(), "x\n", RULES);
        r.pending_error = Some("pfctl 失败".into());
        r.errors = vec!["pfctl -s info：超时".into()];
        let t = warn(&r);
        assert!(t.contains("每 5 秒重试：pfctl 失败") && t.contains("11:59:00 装入的那一份") && t.contains("超时"), "{t}");
        // 没有规则时 pf 没开是正常的
        let mut r = report(PfPlan::default(), "", "");
        r.pf_enabled = Some(false);
        let c = check_section(&r);
        assert_eq!(c.level, Level::Ok, "{c:?}");
        // 设置里开着锁，pf 里却没有锁的规则
        let mut cfg = RawConfig::default();
        cfg.leak_lock.enabled = true;
        assert_eq!(lock_section(None, Some(&cfg)).level, Level::Warn);
        // 锁的放行名单是空的
        let empty = LockPlan::new(&LeakLockPolicy::default(), &["en0".into()], vec![], true, vec![]);
        let s = lock_section(Some(&empty), None);
        assert!(s.level == Level::Warn && s.items.iter().any(|i| i.text.contains("什么都连不出去")), "{s:?}");
    }

    /// 导出的记录：有概览、设置、规则原文、相关日志；出口 IP 和白名单、代理、令牌不在里面。
    #[test]
    fn export_has_rules_but_not_private_data() {
        let plan = PfPlan { lock: Some(lock_plan()), ..Default::default() };
        let mut r = report(plan, "table <egress_guard_lock> { 192.0.2.44 }\npass out quick on en0 all\n", RULES);
        r.rules_verbose = Some("pass out quick on en0 all\n  [ Evaluations: 10 Packets: 5 Bytes: 300 States: 0 ]\n".into());
        r.info = Some("Status: Enabled\n".into());
        r.states = Some(12);
        let mut cfg = RawConfig { whitelist: vec!["198.51.100.0/24".into()], ..Default::default() };
        cfg.detect.proxy = "socks5://alice:secret@127.0.0.1:7891".into();
        cfg.update.token = "ghp_secret".into();
        cfg.leak_lock.enabled = true;
        cfg.leak_lock.allow_remote = vec!["192.0.2.44".into()];
        cfg.leak_lock.allow_users = vec!["root".into()];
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
        let text = export_text(&ExportInput { report: &r, app_version: "0.9.21", os: Some("macOS 15.2"), cfg: Some(&cfg), status: Some(&status), logs: &logs });
        for want in ["【检查结果】正常", "【防泄露锁】", "192.0.2.44", "放行账户：root", "Evaluations: 10", "pf 规则已生效", "macOS 15.2", "连接状态：12 条"] {
            assert!(text.contains(want), "缺少 {want}：\n{text}");
        }
        for secret in ["203.0.113.9", "198.51.100.0", "alice", "secret", "ghp_", "7891", "检测完成"] {
            assert!(!text.contains(secret), "不该有 {secret}：\n{text}");
        }
    }
}
