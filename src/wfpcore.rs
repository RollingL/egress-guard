//! WFP 阻断的状态机（与平台无关，便于用模拟的 WFP 事务测试）。
//!
//! 真正的 WFP 调用在 `win::wfp`（实现 [`Api`]）；这里决定什么时候、在哪个事务里加哪些过滤器、删哪些，
//! 以及每个过滤器归谁所有。原则：
//!
//! - 过滤器 ID 只在事务提交之后才换主人（例如放行期间保留的 IPv6 阻断并入新的阻断）。
//!   事务失败、回滚时，原来的记录与 WFP 里实际存在的过滤器保持一致，之后改换目标时仍能找到它们。
//! - 每个过滤器记下所在的层是不是 IPv6。放行时，IPv6 兜底规则（受控应用的、全局断网的）没能加上的，
//!   只保留原阻断里 IPv6 层的那部分，IPv4 照常放行；整机不会因为 IPv6 规则失败而一直断网。
//! - 例外放行（局域网、DNS、例外程序）失败只单独报告，不影响阻断本身。之后定时重试时只在一个小事务里
//!   补加不上的那几个程序的放行，已经生效的规则不动（不重建、不重新断开现有连接）。
//!
//! 同一子层内按权重裁决：受控应用阻断（15）> 例外放行（8）> 兜底阻断（0），
//! 因此受控应用在全局断网时也不享受局域网等例外。
//!
//! 防泄露锁（[`Sub::Lock`]）放在另一个子层里，与阻断/放行状态无关，开着就一直生效：
//! 兜底阻断全部连接，只放行回环、DHCP、IPv6 邻居发现、名单里的地址和程序，以及识别为 VPN/TUN 的网卡
//! （按网卡 LUID 放行）。WFP 里每个子层各自裁决，任何一个子层阻断，连接就被阻断：
//! 主子层的例外（局域网、DNS、本工具自身）穿不过锁，锁的放行也解除不了受控应用的阻断。
//! 没被识别为 VPN 的网卡（包括之后新出现的）默认都在锁里；网卡有变化时只重装锁的这一组过滤器，
//! 新旧两组在同一个事务里替换，中间没有空档。

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Result;
use ipnet::IpNet;

use crate::blockall::{
    allowed_nets, BlockAllPolicy, DHCP_V4_CLIENT_PORT, DHCP_V4_SERVER_PORT, DHCP_V6_CLIENT_PORT, DHCP_V6_SERVER_PORT,
};
use crate::controller::{Firewall, Rules};
use crate::discovery::normalize_path;
use crate::leaklock::{LeakLockPolicy, LeakLockStatus};
use crate::leaktest::ifaces::Adapter;

/// 一个 ALE 层。`index` 对应 Windows 上的层 GUID（见 `win::wfp`）。
#[derive(Debug)]
pub struct Layer {
    pub index: usize,
    pub name: &'static str,
    pub v6: bool,
    /// 出站连接层（另一类是入站接受层）。
    pub connect: bool,
}

/// 阻断的 ALE 层：出站连接 + 入站接受，覆盖 TCP 与 UDP。
pub static LAYERS: [Layer; 4] = [
    Layer { index: 0, name: "connect-v4", v6: false, connect: true },
    Layer { index: 1, name: "connect-v6", v6: true, connect: true },
    Layer { index: 2, name: "accept-v4", v6: false, connect: false },
    Layer { index: 3, name: "accept-v6", v6: true, connect: false },
];

fn all_layers() -> Vec<&'static Layer> {
    LAYERS.iter().collect()
}

fn v6_layers() -> Vec<&'static Layer> {
    LAYERS.iter().filter(|l| l.v6).collect()
}

/// 过滤器权重（FWP_UINT8 权重档位，0–15）。
pub const W_APP_BLOCK: u8 = 15;
pub const W_PERMIT: u8 = 8;
pub const W_CATCH_ALL: u8 = 0;

/// 暂不存在的程序最多多久查一次有没有出现（见 [`Wfp::appeared`]）。
const MISSING_RECHECK: Duration = Duration::from_secs(5);

/// 要添加的一个过滤器（`I`：程序的应用 ID，见 [`Api::AppId`]）。
#[derive(Debug)]
pub enum Filter<'a, I> {
    /// 放行回环。
    Loopback,
    /// 只放行 DHCP 客户端与服务器端口之间的 UDP。
    Dhcp { client: u16, server: u16 },
    /// 放行发往 53 端口的连接。
    Dns,
    /// 放行发往这些网段的连接（只含本层地址族的网段，不为空）。
    Remote(&'a [IpNet]),
    /// 兜底阻断。
    BlockAll,
    /// 按程序阻断或放行（`id`：事务开始之前取好的应用 ID）。
    App { path: &'a Path, id: &'a I, permit: bool },
    /// 放行 IPv6 邻居发现（ICMPv6 类型 133–137：路由器请求/通告、邻居请求/通告、重定向），只用在 IPv6 层。
    Ndp,
    /// 放行本地接口是这些网卡（LUID）的连接（不为空）。
    Interfaces(&'a [u64]),
}

impl<I> Filter<'_, I> {
    pub fn permit(&self) -> bool {
        !matches!(self, Filter::BlockAll | Filter::App { permit: false, .. })
    }

    pub fn weight(&self) -> u8 {
        match self {
            Filter::App { permit: false, .. } => W_APP_BLOCK,
            Filter::BlockAll => W_CATCH_ALL,
            _ => W_PERMIT,
        }
    }

    pub fn describe(&self) -> &'static str {
        match self {
            Filter::Loopback => "allow loopback",
            Filter::Dhcp { .. } => "allow dhcp",
            Filter::Dns => "allow dns",
            Filter::Remote(_) => "allow remote",
            Filter::BlockAll => "block all",
            Filter::App { permit: true, .. } => "allow app",
            Filter::App { permit: false, .. } => "block app",
            Filter::Ndp => "allow ndp",
            Filter::Interfaces(_) => "allow interfaces",
        }
    }
}

/// 过滤器所在的子层。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sub {
    /// 按出口 IP 阻断：受控应用、全局断网和它们的例外。
    Main,
    /// 防泄露锁。
    Lock,
}

/// ICMPv6 邻居发现的消息类型。
pub const NDP_TYPES: [u16; 5] = [133, 134, 135, 136, 137];

/// Windows 接口类型：拨号/PPP（内置 VPN 和 PPPoE 宽带拨号都是这个类型）。
pub const IF_TYPE_PPP: u32 = 23;

/// 本机的一块网卡（防泄露锁用；包括没连上的，不含回环）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Nic {
    /// 接口 LUID（WFP 按它匹配本地接口）。
    pub luid: u64,
    /// 友好名称（「以太网」「WLAN」「Meta」）。
    pub name: String,
    /// 网卡描述（「Intel(R) Ethernet…」「WireGuard Tunnel」）。
    pub description: String,
    /// 接口类型（IF_TYPE_*）。
    pub if_type: u32,
    /// 系统认定的硬件网卡（有线、Wi-Fi、USB/手机共享、移动宽带、蓝牙等）。查不到时也按硬件处理。
    pub hardware: bool,
    /// PPP 类型的网卡是不是系统的 VPN 连接（PPTP、L2TP、SSTP、IKEv2）。不是、或者查不到时为 false：
    /// 按宽带拨号（PPPoE、调制解调器）处理，那是直接上网的线路。
    pub ras_vpn: bool,
    /// 已连接。
    pub up: bool,
}

/// 这块网卡不在防泄露锁里：识别为 VPN/TUN 的虚拟网卡，或者用户在「要守护的 VPN 网卡」里列出的虚拟网卡。
///
/// 硬件网卡永远上锁；其余没认出来的虚拟网卡也上锁（Hyper-V 外部交换机、网桥、网卡组合这类
/// 「虚拟但实际走物理线路」的网卡无法和 VPN 区分，宁可多锁）。
pub fn lock_exempt(n: &Nic, vpn_names: &[String]) -> bool {
    if n.hardware {
        return false;
    }
    let a = Adapter {
        name: n.name.clone(),
        id: String::new(),
        description: n.description.clone(),
        if_type: n.if_type,
        addrs: Vec::new(),
    };
    if crate::vpn::named(&a, vpn_names) {
        return true;
    }
    // 宽带拨号（PPPoE）和系统自带的 VPN 都是 PPP 类型：只有确认是 VPN 连接的才不锁
    if n.if_type == IF_TYPE_PPP && !n.ras_vpn {
        return false;
    }
    crate::vpn::looks_like_vpn(&a)
}

/// 按当前网卡算出的锁的范围。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct NicView {
    /// 不上锁的网卡 LUID（排序去重；包括没连上的，连上的那一刻不用等规则更新）。
    exempt: Vec<u64>,
    /// 已连接、在锁里的网卡名称（界面显示）。
    locked_names: Vec<String>,
    /// 已连接、不在锁里的网卡名称。
    exempt_names: Vec<String>,
}

impl NicView {
    fn of(nics: &[Nic], vpn_names: &[String]) -> Self {
        let mut v = NicView::default();
        for n in nics {
            let exempt = lock_exempt(n, vpn_names);
            if exempt {
                v.exempt.push(n.luid);
            }
            if n.up {
                if exempt { &mut v.exempt_names } else { &mut v.locked_names }.push(n.name.clone());
            }
        }
        v.exempt.sort_unstable();
        v.exempt.dedup();
        v.locked_names.sort();
        v.locked_names.dedup();
        v.exempt_names.sort();
        v.exempt_names.dedup();
        v
    }
}

/// 主动断开现有 IPv4 TCP 连接的范围。
pub enum Kill {
    /// 全局断网刚生效：断开受控程序的、以及不在例外里的全部连接。
    Global { apps: HashSet<String>, allowed: HashSet<String>, policy: BlockAllPolicy },
    /// 只断开新加入阻断的受控程序。
    Apps(Vec<PathBuf>),
}

impl Kill {
    /// 这条连接是否要断开（`path` 为规范化的程序路径）。
    pub fn matches(&self, path: Option<&str>, ip: IpAddr, port: u16) -> bool {
        match self {
            Kill::Global { apps, allowed, policy } => {
                if path.is_some_and(|p| apps.contains(p)) {
                    return true;
                }
                if path.is_some_and(|p| allowed.contains(p)) {
                    return false;
                }
                !policy.permits_remote(ip, port)
            }
            Kill::Apps(list) => {
                let set: HashSet<String> = list.iter().map(|p| normalize_path(p)).collect();
                path.is_some_and(|p| set.contains(p))
            }
        }
    }
}

/// 底层的 WFP 操作。所有修改都在 `begin` 与 `commit` / `abort` 之间进行。
pub trait Api {
    /// 程序的应用 ID（WFP 按它匹配程序），丢弃时释放。
    type AppId;
    fn begin(&mut self) -> Result<()>;
    fn commit(&mut self) -> Result<()>;
    fn abort(&mut self);
    /// 取程序的应用 ID。要访问文件系统：在事务开始之前取好（事务开着时别的程序都改不了 WFP），
    /// 同一次同步里这个程序的各层共用。
    fn app_id(&self, p: &Path) -> Result<Self::AppId>;
    fn add(&mut self, sub: Sub, layer: &Layer, filter: &Filter<'_, Self::AppId>) -> Result<u64>;
    fn delete(&mut self, id: u64) -> Result<()>;
    /// 本机的网卡（防泄露锁用）；列不出来时为 None（「不知道」，不是「没有网卡」）。
    fn nics(&self) -> Option<Vec<Nic>>;
    /// 文件可能存在：只有确认「不存在」才算不存在。权限不足等其他错误照常尝试加规则
    /// （加不上记为失败并重试），而不是当作文件不存在悄悄跳过。
    fn may_exist(&self, p: &Path) -> bool {
        !matches!(p.try_exists(), Ok(false))
    }
    fn kill(&self, k: Kill);
}

/// 一个过滤器的 ID，以及它所在的层是不是 IPv6。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fid {
    pub v6: bool,
    pub id: u64,
}

/// 网卡名称列表，用于日志。
fn show(names: &[String]) -> String {
    if names.is_empty() { "（无）".to_owned() } else { names.join("、") }
}

fn ids(v: &[Fid]) -> impl Iterator<Item = u64> + '_ {
    v.iter().map(|f| f.id)
}

/// 「始终阻断 IPv6」的过滤器：放行期间也在 IPv6 层阻断受控应用（全局断网时为全部 IPv6）。
/// 与阻断状态无关。和主规则一样按程序增量同步：已经生效的阻断在新程序加不上时保持不动，
/// 不会出现「先删掉旧的一整套、新的只加上一半」的情况。阻断期间与主规则重复，不影响结果。
#[derive(Default)]
struct V6Guard {
    /// 规范化路径 → 该程序在 IPv6 层的阻断过滤器。
    apps: HashMap<String, Vec<u64>>,
    /// 因为文件不存在而暂未加上的程序：等它出现再加。
    missing: HashMap<String, PathBuf>,
    /// 添加失败的程序：定时重试。
    failed: HashSet<String>,
    /// 全局断网时的 IPv6 兜底阻断与例外。
    global: Option<V6Global>,
    /// 全局部分（基础规则）没能加上：定时重试。
    global_failed: bool,
}

struct V6Global {
    policy: BlockAllPolicy,
    /// 放行了本工具自身（只在 [`Rules::v6_probe`] 的过渡保留期间）。
    with_self: bool,
    ids: Vec<u64>,
    /// 不存在的例外程序（出现后补上放行）。
    missing: Vec<PathBuf>,
    /// 放行没能加上的例外程序（定时重试，只补它们）。
    failed: Vec<PathBuf>,
}

impl V6Guard {
    fn all_ids(&self) -> Vec<u64> {
        self.apps.values().flatten().chain(self.global.iter().flat_map(|g| g.ids.iter())).copied().collect()
    }
}

/// 已生效的全局断网规则。
struct Global {
    policy: BlockAllPolicy,
    ids: Vec<Fid>,
    /// 放行没能加上的例外程序（不是暂不存在）：定时重试，只补它们的放行，基础规则不动。
    failed: Vec<PathBuf>,
    /// 暂不存在、没有加上放行的例外程序：出现之后补上。
    missing: Vec<PathBuf>,
}

/// 按程序添加放行的结果（全局断网的例外程序、防泄露锁允许的程序）。
#[derive(Default)]
struct Permits {
    ids: Vec<Fid>,
    /// 暂不存在的程序：出现之后补上。
    missing: Vec<PathBuf>,
    /// 放行没能加上的程序（不是暂不存在）：定时重试。
    failed: Vec<PathBuf>,
}

/// 事务开始之前对一个要加规则的程序的准备（见 [`Wfp::prepare`]）。
enum Prep<I> {
    /// 文件不存在：等它出现再加。
    Missing,
    /// 取不到应用 ID：这次加不上，定时重试。
    Failed(anyhow::Error),
    /// 应用 ID 已经取好。
    Ready(I),
}

impl<I> Prep<I> {
    fn ready(&self) -> bool {
        matches!(self, Prep::Ready(_))
    }
}

/// 要补放行的程序：上次没能加上的，以及之前不存在、现在出现了的。
fn permit_retry<A: Api>(api: &A, failed: &[PathBuf], missing: &[PathBuf]) -> Vec<PathBuf> {
    failed.iter().chain(missing.iter().filter(|a| api.may_exist(a))).cloned().collect()
}

/// 补放行之后：仍然没加上的留到下次，返回新加上的过滤器（归入已生效的这一组）。
/// 补上了的记一条日志；都没补上时只记调试日志（第一次没加上时已经警告过）。
fn absorb_permits(
    what: &str,
    failed: &mut Vec<PathBuf>,
    missing: &mut Vec<PathBuf>,
    retried: &[PathBuf],
    p: Permits,
) -> Vec<Fid> {
    let left = p.failed.len() + p.missing.len();
    let done = retried.len().saturating_sub(left);
    if done > 0 {
        log::info!(
            "{what}：补上了 {done} 个程序的放行（{} 个过滤器）{}",
            p.ids.len(),
            if left > 0 { format!("，{left} 个仍未加上") } else { String::new() }
        );
    } else {
        log::debug!("{what}：{left} 个程序的放行仍未加上，稍后重试");
    }
    missing.retain(|a| !retried.contains(a));
    missing.extend(p.missing);
    *failed = p.failed;
    p.ids
}

/// 同步结果。
#[derive(Default)]
struct Synced {
    added_apps: Vec<PathBuf>,
    global_applied: bool,
}

/// 已生效的防泄露锁。
struct Lock {
    policy: LeakLockPolicy,
    view: NicView,
    ids: Vec<u64>,
    /// 暂不存在、没有加上放行的程序：出现之后补上。
    missing: Vec<PathBuf>,
    /// 放行没能加上的程序：定时重试，只补它们。
    failed: Vec<PathBuf>,
    /// 最近一次没能列出网卡：沿用之前的网卡范围（第一次就列不出时没有任何网卡例外），定时重试。
    nics_unknown: bool,
}

pub struct Wfp<A: Api> {
    api: A,
    rules: Rules,
    /// 规范化路径 → 该受控程序的阻断过滤器（阻断期间）。
    filters: HashMap<String, Vec<Fid>>,
    global: Option<Global>,
    blocked: bool,
    /// 本轮添加失败的受控程序（文件存在），定时重试。
    pending: HashSet<String>,
    /// 因为文件不存在而暂未加上规则的受控程序：等它出现再加（不存在的程序运行不了，不必定时重试）。
    missing: HashMap<String, PathBuf>,
    /// 最近一次查暂不存在的程序有没有出现：查的时刻、结果（见 [`Wfp::appeared`]）。规则同步之后作废。
    appeared: Cell<Option<(Instant, bool)>>,
    /// 已经警告过的程序，成功前不再重复警告。
    warned: HashSet<String>,
    /// 本工具自身，全局断网阻断时始终放行（否则无法再检测出口 IP）。放行期间常驻的全局 IPv6 兜底
    /// 只在 [`Rules::v6_probe`] 时放行它：Windows 上泄露测试与引擎在同一个进程里，平时也放行的话，
    /// 测试的 IPv6 请求能出去，把别的程序都用不了的 IPv6 地址报告成泄露。
    self_exe: Option<PathBuf>,
    v6guard: Option<V6Guard>,
    /// 放行后仍保留的受控程序 IPv6 阻断：「始终阻断 IPv6」时这些程序的 IPv6 阻断没能加上，
    /// 于是留着原阻断里 IPv6 层的过滤器（IPv4 照常放行），等 IPv6 阻断补上后再撤。
    retained: HashMap<String, Vec<u64>>,
    /// 同上，全局断网的 IPv6 部分：全局 IPv6 兜底规则没能加上时，留着原全局阻断里 IPv6 层的过滤器。
    retained_global: Option<Vec<u64>>,
    /// 防泄露锁（已生效时）。
    lock: Option<Lock>,
    /// 最近一次装上、更新或解除防泄露锁失败的原因（定时重试）。
    lock_error: Option<String>,
}

impl<A: Api> Wfp<A> {
    pub fn new(api: A, self_exe: Option<PathBuf>) -> Self {
        Self {
            api,
            rules: Rules::default(),
            filters: HashMap::new(),
            global: None,
            blocked: false,
            pending: HashSet::new(),
            missing: HashMap::new(),
            appeared: Cell::new(None),
            warned: HashSet::new(),
            self_exe,
            v6guard: None,
            retained: HashMap::new(),
            retained_global: None,
            lock: None,
            lock_error: None,
        }
    }

    /// 在一个事务里执行 `f`。`f` 出错或提交失败时回滚，WFP 里的过滤器保持原样。
    fn in_transaction<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.api.begin()?;
        match f(self) {
            Ok(v) => match self.api.commit() {
                Ok(()) => Ok(v),
                Err(e) => {
                    self.api.abort();
                    Err(e)
                }
            },
            Err(e) => {
                self.api.abort();
                Err(e)
            }
        }
    }

    /// 有要改的（`work`）时在一个事务里执行 `f`；没有时不开事务直接执行：要加规则的程序都不存在或者
    /// 取不到应用 ID，`f` 不会改动 WFP，只记下它们。
    fn maybe_transaction<T>(&mut self, work: bool, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if work {
            self.in_transaction(f)
        } else {
            f(self)
        }
    }

    fn delete_all(&mut self, list: &[u64]) -> Result<()> {
        for id in list {
            self.api.delete(*id)?;
        }
        Ok(())
    }

    /// 事务开始之前看程序在不在、取好它的应用 ID：要访问文件系统，不在 WFP 事务里做
    /// （事务开着时别的程序都改不了 WFP），各层也只取一次。
    fn prepare(&self, app: &Path) -> Prep<A::AppId> {
        if !self.api.may_exist(app) {
            return Prep::Missing;
        }
        match self.api.app_id(app) {
            Ok(id) => Prep::Ready(id),
            Err(e) => Prep::Failed(e),
        }
    }

    fn prepare_all<'p>(&self, apps: impl IntoIterator<Item = &'p PathBuf>) -> Vec<(PathBuf, Prep<A::AppId>)> {
        apps.into_iter().map(|a| (a.clone(), self.prepare(a))).collect()
    }

    /// 全局断网要放行的程序：例外程序，`with_self` 时还有本工具自身。
    fn prepare_global(&self, policy: &BlockAllPolicy, with_self: bool) -> Vec<(PathBuf, Prep<A::AppId>)> {
        self.prepare_all(self.self_exe.iter().filter(|_| with_self).chain(&policy.allow_apps))
    }

    /// 为单个程序在给定的层上添加过滤器（阻断或放行）。
    /// 任一层失败时删掉已加上的部分，不留半套规则：这时返回 `Ok(Err(..))`，调用方可以跳过这个程序继续；
    /// 清理本身失败时返回外层的 `Err`，调用方必须中止整个事务（否则会提交半套规则）。
    fn add_app_filters(
        &mut self,
        sub: Sub,
        app: &Path,
        id: &A::AppId,
        permit: bool,
        layers: &[&Layer],
    ) -> Result<Result<Vec<Fid>>> {
        let mut added = Vec::with_capacity(layers.len());
        for layer in layers {
            match self.api.add(sub, layer, &Filter::App { path: app, id, permit }) {
                Ok(id) => added.push(Fid { v6: layer.v6, id }),
                Err(e) => {
                    for f in &added {
                        self.api
                            .delete(f.id)
                            .map_err(|d| d.context(format!("清理 {} 的部分过滤器失败", app.display())))?;
                    }
                    return Ok(Err(e));
                }
            }
        }
        Ok(Ok(added))
    }

    /// 按程序添加放行（全局断网的例外程序、防泄露锁允许的程序；已经由 [`Wfp::prepare`] 准备好）。
    /// 单个程序失败只跳过它：不存在的记进 missing（等它出现），加不上的记进 failed（定时重试，只补它们）；
    /// 清理失败时返回错误（整个事务回滚）。
    fn add_permits(
        &mut self,
        sub: Sub,
        apps: Vec<(PathBuf, Prep<A::AppId>)>,
        layers: &[&Layer],
        warnings: &mut Vec<(String, String)>,
        ok_keys: &mut Vec<String>,
    ) -> Result<Permits> {
        let lock = sub == Sub::Lock;
        let mut out = Permits::default();
        for (app, prep) in apps {
            let key = format!("{}{}", if lock { "lock-allow:" } else { "allow:" }, normalize_path(&app));
            let r = match prep {
                Prep::Missing => {
                    let msg = if lock { "防泄露锁允许的程序不存在，暂时跳过" } else { "例外程序不存在，暂时跳过" };
                    warnings.push((key, format!("{msg}: {}", app.display())));
                    out.missing.push(app);
                    continue;
                }
                Prep::Failed(e) => Err(e),
                Prep::Ready(id) => self.add_app_filters(sub, &app, &id, true, layers)?,
            };
            match r {
                Ok(mut v) => {
                    out.ids.append(&mut v);
                    ok_keys.push(key);
                }
                Err(e) => {
                    let msg = if lock { "防泄露锁无法放行程序" } else { "无法放行例外程序" };
                    warnings.push((key, format!("{msg} {}，稍后重试: {e:#}", app.display())));
                    out.failed.push(app);
                }
            }
        }
        Ok(out)
    }

    /// 添加全局断网的兜底阻断与例外放行（`permits`：见 [`Wfp::prepare_global`]）。基础规则失败时返回错误
    /// （整个事务回滚）；单个例外程序失败只跳过它（见 [`Wfp::add_permits`]）。
    fn add_global_filters(
        &mut self,
        policy: &BlockAllPolicy,
        layers: &[&Layer],
        permits: Vec<(PathBuf, Prep<A::AppId>)>,
        warnings: &mut Vec<(String, String)>,
        ok_keys: &mut Vec<String>,
    ) -> Result<Permits> {
        let mut added = Vec::new();
        let remote = allowed_nets(policy.allow_lan, &policy.allow_remote);
        for layer in layers {
            let mut add = |api: &mut A, f: Filter<'_, A::AppId>| -> Result<()> {
                added.push(Fid { v6: layer.v6, id: api.add(Sub::Main, layer, &f)? });
                Ok(())
            };
            add(&mut self.api, Filter::Loopback)?;
            // 只放行 DHCP 客户端与服务器端口之间的 UDP（连接层是发往服务器，接受层是服务器的回复），
            // 而不是本地 68/546 端口发往任意端口的流量
            let (client, server) = if layer.v6 {
                (DHCP_V6_CLIENT_PORT, DHCP_V6_SERVER_PORT)
            } else {
                (DHCP_V4_CLIENT_PORT, DHCP_V4_SERVER_PORT)
            };
            add(&mut self.api, Filter::Dhcp { client, server })?;
            if layer.v6 && std::env::var_os("EG_NO_NDP").is_none() {
                // 没有邻居发现就找不到 IPv6 网关：不开「放行局域网」时，本工具自己的 IPv6 出口检测和
                // 例外里的 IPv6 地址都会连不上（防泄露锁和 macOS 的规则一直是放行的）
                add(&mut self.api, Filter::Ndp)?;
            }
            if policy.allow_dns && layer.connect {
                add(&mut self.api, Filter::Dns)?;
            }
            let nets: Vec<IpNet> = remote.iter().filter(|n| matches!(n, IpNet::V6(_)) == layer.v6).copied().collect();
            if !nets.is_empty() {
                add(&mut self.api, Filter::Remote(&nets))?;
            }
            add(&mut self.api, Filter::BlockAll)?;
        }

        let mut p = self.add_permits(Sub::Main, permits, layers, warnings, ok_keys)?;
        added.append(&mut p.ids);
        p.ids = added;
        Ok(p)
    }

    fn report(&mut self, ok_keys: &[String], warnings: Vec<(String, String)>) {
        for k in ok_keys {
            self.warned.remove(k);
        }
        for (k, msg) in warnings {
            if self.warned.insert(k) {
                log::warn!("{msg}");
            }
        }
    }

    /// 在一个事务里让阻断过滤器与规则一致：为缺少的程序添加、为多余的程序删除，
    /// 全局断网规则有变化时整体替换。整个过程没有"先全部删除再添加"的放行空档。
    ///
    /// 新的整套阻断加上之后，放行期间为同一范围保留的 IPv6 过滤器在同一个事务里删除；
    /// 事务失败时两边都保持原样，记录与 WFP 一致。
    fn sync_filters(&mut self) -> Result<Synced> {
        let wanted: HashMap<String, PathBuf> =
            self.rules.apps.iter().map(|p| (normalize_path(p), p.clone())).collect();
        let to_remove: Vec<String> = self.filters.keys().filter(|k| !wanted.contains_key(*k)).cloned().collect();
        let to_add: Vec<(String, PathBuf)> = wanted
            .iter()
            .filter(|(k, _)| !self.filters.contains_key(*k))
            .map(|(k, p)| (k.clone(), p.clone()))
            .collect();
        let want_global = self.rules.block_all.clone();
        let api = &self.api;
        // 全局部分只在规则变了时整体重建。只是有例外程序没加上（加不上的、之前不存在而现在出现了的）时，
        // 只补它们的放行：基础规则不动，不重新断开现有连接；仍然不存在的例外程序补也补不上，不开事务
        let global_stale = match (&self.global, &want_global) {
            (None, None) => false,
            (Some(g), Some(p)) => g.policy != *p,
            _ => true,
        };
        let retry = match &self.global {
            Some(g) if !global_stale => permit_retry(api, &g.failed, &g.missing),
            _ => Vec::new(),
        };
        // 事务开始之前：程序在不在、应用 ID（见 prepare）
        let to_add: Vec<(String, PathBuf, Prep<A::AppId>)> = to_add
            .into_iter()
            .map(|(k, p)| {
                let prep = self.prepare(&p);
                (k, p, prep)
            })
            .collect();
        let permits = match &want_global {
            Some(p) if global_stale => self.prepare_global(p, true),
            _ => self.prepare_all(&retry),
        };
        // 仍然不存在、取不到应用 ID 的程序加不上：只有它们时不开事务，只记下来（程序出现后再加，取不到的定时重试）
        let work = !to_remove.is_empty()
            || global_stale
            || to_add.iter().any(|(_, _, p)| p.ready())
            || permits.iter().any(|(_, p)| p.ready());

        let mut added: Vec<(String, PathBuf, Vec<Fid>)> = Vec::new();
        let mut pending = HashSet::new();
        let mut missing = HashMap::new();
        let mut warnings = Vec::new();
        let mut ok_keys = Vec::new();
        let mut new_global: Option<Option<Global>> = None;
        let mut retried: Option<Permits> = None;
        let mut released: Vec<String> = Vec::new();
        let mut released_global = false;
        self.maybe_transaction(work, |fw| {
            let remove_ids: Vec<u64> = to_remove.iter().flat_map(|k| ids(&fw.filters[k]).collect::<Vec<_>>()).collect();
            fw.delete_all(&remove_ids)?;
            // 单个程序失败（文件不存在、路径无效等）只跳过它，不影响其他程序的阻断
            for (k, app, prep) in to_add {
                let r = match prep {
                    Prep::Missing => {
                        warnings.push((k.clone(), format!("程序不存在，暂时跳过: {}", app.display())));
                        missing.insert(k, app);
                        continue;
                    }
                    Prep::Failed(e) => Err(e),
                    Prep::Ready(id) => fw.add_app_filters(Sub::Main, &app, &id, false, &all_layers())?,
                };
                match r {
                    Ok(v) => {
                        // 整套阻断已经覆盖 IPv6：放行期间保留的那部分在同一个事务里撤掉
                        if let Some(old) = fw.retained.get(&k).cloned() {
                            fw.delete_all(&old)?;
                            released.push(k.clone());
                        }
                        ok_keys.push(k.clone());
                        added.push((k, app, v));
                    }
                    Err(e) => {
                        warnings.push((k.clone(), format!("无法阻断 {}，稍后重试: {e:#}", app.display())));
                        pending.insert(k);
                    }
                }
            }
            if global_stale {
                let old: Vec<u64> = fw.global.as_ref().map(|g| ids(&g.ids).collect()).unwrap_or_default();
                fw.delete_all(&old)?;
                new_global = Some(match &want_global {
                    Some(p) => {
                        let g = fw.add_global_filters(p, &all_layers(), permits, &mut warnings, &mut ok_keys)?;
                        if let Some(old) = fw.retained_global.clone() {
                            fw.delete_all(&old)?;
                            released_global = true;
                        }
                        Some(Global { policy: p.clone(), ids: g.ids, failed: g.failed, missing: g.missing })
                    }
                    None => None,
                });
            } else if !retry.is_empty() {
                retried = Some(fw.add_permits(Sub::Main, permits, &all_layers(), &mut warnings, &mut ok_keys)?);
            }
            Ok(())
        })?;

        // 事务已提交：现在才转移所有权
        self.report(&ok_keys, warnings);
        self.pending = pending;
        self.missing = missing;
        if let (Some(p), Some(g)) = (retried, self.global.as_mut()) {
            let new = absorb_permits("全局断网", &mut g.failed, &mut g.missing, &retry, p);
            g.ids.extend(new);
        }
        for k in &released {
            self.retained.remove(k);
        }
        if released_global {
            self.retained_global = None;
        }
        let mut global_applied = false;
        if let Some(g) = new_global {
            match &g {
                Some(g) => {
                    global_applied = true;
                    log::info!(
                        "全局断网规则已生效：{} 个过滤器（局域网{}，DNS {}，例外程序 {} 个，例外地址 {} 条）",
                        g.ids.len(),
                        if g.policy.allow_lan { "放行" } else { "阻断" },
                        if g.policy.allow_dns { "放行" } else { "阻断" },
                        g.policy.allow_apps.len(),
                        g.policy.allow_remote.len()
                    );
                }
                None => log::info!("全局断网规则已移除，只阻断受控应用"),
            }
            self.global = g;
        }
        for k in &to_remove {
            self.filters.remove(k);
        }
        let mut added_apps = Vec::new();
        for (k, app, v) in added {
            self.filters.insert(k, v);
            added_apps.push(app);
        }
        if !added_apps.is_empty() || !to_remove.is_empty() {
            let total: usize = self.filters.values().map(Vec::len).sum();
            log::info!(
                "WFP 规则已更新：新增 {} 个程序，移除 {} 个，受控应用共 {} 个过滤器",
                added_apps.len(),
                to_remove.len(),
                total
            );
        }
        Ok(Synced { added_apps, global_applied })
    }

    /// 让「始终阻断 IPv6」的过滤器与规则一致（与阻断状态无关）。
    ///
    /// 在一个事务里：删除不再受控的程序、为新程序添加、全局断网规则变化时整体替换。
    /// 已经生效的程序阻断不会被重建，新程序加不上只记下来（报告具体路径并稍后重试）；
    /// 删除失败或全局部分的基础规则失败时回滚整个事务，原来的保护保持不变。
    fn sync_v6guard(&mut self) -> Result<()> {
        if !self.rules.block_ipv6 {
            if let Some(g) = &self.v6guard {
                let list = g.all_ids();
                self.in_transaction(|fw| fw.delete_all(&list))?;
                log::info!("已移除「始终阻断 IPv6」的 {} 个过滤器", list.len());
            }
            self.v6guard = None;
            return Ok(());
        }
        let first = self.v6guard.is_none();
        let guard = self.v6guard.get_or_insert_with(V6Guard::default);
        let wanted: HashMap<String, PathBuf> =
            self.rules.apps.iter().map(|p| (normalize_path(p), p.clone())).collect();
        let to_remove: Vec<String> = guard.apps.keys().filter(|k| !wanted.contains_key(*k)).cloned().collect();
        let to_add: Vec<(String, PathBuf)> = wanted
            .iter()
            .filter(|(k, _)| !guard.apps.contains_key(*k))
            .map(|(k, p)| (k.clone(), p.clone()))
            .collect();
        let want_global = self.rules.block_all.clone();
        // 放行期间不放行本工具自身的 IPv6（见 self_exe），只在过渡保留期间放行它的 IPv6 出口检测
        let want_self = self.rules.v6_probe;
        let api = &self.api;
        // 全局部分只在规则变了时整体重建；只是有例外程序没加上时只补它们的放行（见 sync_filters）
        let global_stale = match (&guard.global, &want_global) {
            (None, None) => false,
            (Some(g), Some(p)) => g.policy != *p || g.with_self != want_self,
            _ => true,
        };
        let retry = match &guard.global {
            Some(g) if !global_stale => permit_retry(api, &g.failed, &g.missing),
            _ => Vec::new(),
        };
        let old_global_ids: Vec<u64> = guard.global.as_ref().map(|g| g.ids.clone()).unwrap_or_default();
        let remove_ids: Vec<u64> = to_remove.iter().flat_map(|k| guard.apps[k].iter().copied()).collect();
        let keys: Vec<String> = to_add.iter().map(|(k, _)| k.clone()).collect();
        // 事务开始之前：程序在不在、应用 ID（见 prepare）。还没加上的（新程序、之前不存在的、之前添加失败的）都在这里；
        // 仍然不存在、取不到应用 ID 的加不上，只有它们时不开事务
        let to_add: Vec<(String, PathBuf, Prep<A::AppId>)> = to_add
            .into_iter()
            .map(|(k, p)| {
                let prep = self.prepare(&p);
                (k, p, prep)
            })
            .collect();
        let permits = match &want_global {
            Some(p) if global_stale => self.prepare_global(p, want_self),
            _ => self.prepare_all(&retry),
        };
        let work = !to_remove.is_empty()
            || global_stale
            || to_add.iter().any(|(_, _, p)| p.ready())
            || permits.iter().any(|(_, p)| p.ready());

        let mut added: Vec<(String, Vec<u64>)> = Vec::new();
        let mut missing = HashMap::new();
        let mut failed = HashSet::new();
        let mut warnings = Vec::new();
        let mut ok_keys = Vec::new();
        let mut new_global: Option<Option<V6Global>> = None;
        let mut retried: Option<Permits> = None;
        let r = self.maybe_transaction(work, |fw| {
            fw.delete_all(&remove_ids)?;
            let layers = v6_layers();
            for (k, app, prep) in to_add {
                let r = match prep {
                    Prep::Missing => {
                        // 与主阻断共用一条警告：同一个程序不存在只报告一次
                        warnings.push((k.clone(), format!("程序不存在，暂时跳过: {}", app.display())));
                        missing.insert(k, app);
                        continue;
                    }
                    Prep::Failed(e) => Err(e),
                    Prep::Ready(id) => fw.add_app_filters(Sub::Main, &app, &id, false, &layers)?,
                };
                match r {
                    Ok(v) => {
                        ok_keys.push(format!("v6:{k}"));
                        added.push((k, ids(&v).collect()));
                    }
                    Err(e) => {
                        warnings.push((format!("v6:{k}"), format!("无法阻断 {} 的 IPv6，稍后重试: {e:#}", app.display())));
                        failed.insert(k);
                    }
                }
            }
            if global_stale {
                fw.delete_all(&old_global_ids)?;
                new_global = Some(match &want_global {
                    Some(p) => {
                        let g = fw.add_global_filters(p, &layers, permits, &mut warnings, &mut ok_keys)?;
                        Some(V6Global {
                            policy: p.clone(),
                            with_self: want_self,
                            ids: ids(&g.ids).collect(),
                            missing: g.missing,
                            failed: g.failed,
                        })
                    }
                    None => None,
                });
            } else if !retry.is_empty() {
                retried = Some(fw.add_permits(Sub::Main, permits, &layers, &mut warnings, &mut ok_keys)?);
            }
            Ok(())
        });
        if let Err(e) = r {
            // 整个事务回滚：原来的过滤器都还在。全局部分要求加上却失败时记下，定时重试、界面上提示
            let guard = self.v6guard.as_mut().expect("上面已经创建");
            guard.global_failed = global_stale && want_global.is_some();
            for k in keys {
                guard.failed.insert(k);
            }
            return Err(e);
        }

        self.report(&ok_keys, warnings);
        let guard = self.v6guard.as_mut().expect("上面已经创建");
        for k in &to_remove {
            guard.apps.remove(k);
        }
        let added_n = added.len();
        for (k, v) in added {
            guard.apps.insert(k, v);
        }
        guard.missing = missing;
        guard.failed = failed;
        // 全局部分已经与规则一致：之前没加上的，要么现在加上了，要么不再需要（例如全局断网已经关掉）
        guard.global_failed = false;
        if let Some(g) = new_global {
            guard.global = g;
        }
        if let (Some(p), Some(g)) = (retried, guard.global.as_mut()) {
            let new = absorb_permits("始终阻断 IPv6", &mut g.failed, &mut g.missing, &retry, p);
            g.ids.extend(ids(&new));
        }
        if first || added_n > 0 || !to_remove.is_empty() || global_stale {
            let n = guard.all_ids().len();
            log::info!(
                "始终阻断 IPv6：{n} 个过滤器（受控应用 {} 个{}{}）",
                guard.apps.len(),
                if guard.global.is_some() { "，全部 IPv6，例外同全局断网" } else { "" },
                if guard.missing.is_empty() && guard.failed.is_empty() {
                    String::new()
                } else {
                    format!("，{} 个暂未加上", guard.missing.len() + guard.failed.len())
                }
            );
        }
        Ok(())
    }

    fn v6guard_needs_retry(&self) -> bool {
        self.v6guard.as_ref().is_some_and(|g| {
            !g.failed.is_empty() || g.global_failed || g.global.as_ref().is_some_and(|x| !x.failed.is_empty())
        })
    }

    /// 暂不存在的程序（受控程序、例外程序、防泄露锁允许的程序）里有没有已经出现的：出现了才值得重试。
    /// `has_pending` 在引擎循环里每一轮都会调用：最多每 [`MISSING_RECHECK`] 查一次文件，其间沿用上一次的结果；
    /// 规则同步之后（暂不存在的程序可能变了）重新查。
    fn appeared(&self) -> bool {
        let now = Instant::now();
        if let Some((at, v)) = self.appeared.get() {
            if now.saturating_duration_since(at) < MISSING_RECHECK {
                return v;
            }
        }
        let v = self.missing_files().any(|p| self.api.may_exist(p));
        self.appeared.set(Some((now, v)));
        v
    }

    /// 暂不存在、等它出现再加规则的程序：受控程序、例外程序、防泄露锁允许的程序（主规则和 IPv6 兜底的）。
    fn missing_files(&self) -> impl Iterator<Item = &PathBuf> {
        let main = self.missing.values().chain(self.global.iter().flat_map(|g| &g.missing));
        let v6 = self.v6guard.iter().flat_map(|g| g.missing.values().chain(g.global.iter().flat_map(|x| &x.missing)));
        let lock = self.lock.iter().flat_map(|l| &l.missing);
        main.chain(v6).chain(lock)
    }

    /// 「始终阻断 IPv6」时，IPv6 阻断还没加上的受控程序（有主阻断规则的那些）。
    /// 放行时它们主阻断里 IPv6 层的过滤器要保留，否则 IPv6 没有任何覆盖。
    fn uncovered_v6(&self) -> HashSet<String> {
        if !self.rules.block_ipv6 {
            return HashSet::new();
        }
        self.filters
            .keys()
            .filter(|k| self.v6guard.as_ref().is_none_or(|g| !g.apps.contains_key(*k)))
            .cloned()
            .collect()
    }

    /// 全局断网时需要全局的 IPv6 兜底，但它没能加上（之前的版本也没有）。
    fn global_v6_uncovered(&self) -> bool {
        self.rules.block_ipv6
            && self.rules.block_all.is_some()
            && self.v6guard.as_ref().is_none_or(|g| g.global.is_none())
    }

    /// 撤掉不再需要保留的 IPv6 过滤器：IPv6 阻断已经补上、程序不再受控，或者不再需要。
    fn release_retained(&mut self) -> Result<()> {
        let wanted: HashSet<String> = self.rules.apps.iter().map(|p| normalize_path(p)).collect();
        let release: Vec<String> = self
            .retained
            .keys()
            .filter(|k| {
                !self.rules.block_ipv6
                    || !wanted.contains(*k)
                    || self.v6guard.as_ref().is_some_and(|g| g.apps.contains_key(*k))
            })
            .cloned()
            .collect();
        let release_global = self.retained_global.is_some() && !self.global_v6_uncovered();
        if release.is_empty() && !release_global {
            return Ok(());
        }
        let mut list: Vec<u64> = release.iter().flat_map(|k| self.retained[k].iter().copied()).collect();
        if release_global {
            list.extend(self.retained_global.iter().flatten().copied());
        }
        self.in_transaction(|fw| fw.delete_all(&list))?;
        for k in &release {
            self.retained.remove(k);
        }
        if release_global {
            self.retained_global = None;
        }
        log::info!(
            "IPv6 阻断已补上（或不再需要），撤掉放行期间保留的 {} 个过滤器（程序 {} 个{}）",
            list.len(),
            release.len(),
            if release_global { "，全局 IPv6" } else { "" }
        );
        Ok(())
    }

    /// 添加防泄露锁的整组过滤器：每一层放行回环、DHCP、（IPv6 层）邻居发现、名单地址、不上锁的网卡，
    /// 最后兜底阻断；再按程序放行名单里的程序。基础规则失败时返回错误（整个事务回滚）；
    /// 单个程序失败只跳过它（见 [`Wfp::add_permits`]）。
    fn add_lock_filters(
        &mut self,
        policy: &LeakLockPolicy,
        exempt: &[u64],
        permits: Vec<(PathBuf, Prep<A::AppId>)>,
        warnings: &mut Vec<(String, String)>,
        ok_keys: &mut Vec<String>,
    ) -> Result<Permits> {
        let mut added = Vec::new();
        let remote = policy.nets();
        for layer in &LAYERS {
            let mut add = |api: &mut A, f: Filter<'_, A::AppId>| -> Result<()> {
                added.push(Fid { v6: layer.v6, id: api.add(Sub::Lock, layer, &f)? });
                Ok(())
            };
            add(&mut self.api, Filter::Loopback)?;
            let (client, server) = if layer.v6 {
                (DHCP_V6_CLIENT_PORT, DHCP_V6_SERVER_PORT)
            } else {
                (DHCP_V4_CLIENT_PORT, DHCP_V4_SERVER_PORT)
            };
            add(&mut self.api, Filter::Dhcp { client, server })?;
            if layer.v6 {
                // 没有邻居发现，名单里的 IPv6 地址也连不上
                add(&mut self.api, Filter::Ndp)?;
            }
            let nets: Vec<IpNet> = remote.iter().filter(|n| matches!(n, IpNet::V6(_)) == layer.v6).copied().collect();
            if !nets.is_empty() {
                add(&mut self.api, Filter::Remote(&nets))?;
            }
            if !exempt.is_empty() {
                add(&mut self.api, Filter::Interfaces(exempt))?;
            }
            add(&mut self.api, Filter::BlockAll)?;
        }

        let mut p = self.add_permits(Sub::Lock, permits, &all_layers(), warnings, ok_keys)?;
        added.append(&mut p.ids);
        p.ids = added;
        Ok(p)
    }

    /// 让防泄露锁与规则、当前的网卡一致（与阻断状态无关）。
    ///
    /// 规则或不上锁的网卡变了时，在一个事务里删掉旧的一组、加上新的一组：失败就回滚，原来的锁保持不变。
    /// 只是有程序的放行没加上时只补它们。列不出网卡时沿用之前的网卡范围；第一次就列不出时先不给任何网卡例外
    /// （全部锁住），定时重试。
    ///
    /// `rescan`：重新列网卡（网络有变化时）。否则只在锁的设置变了、或者上次没能按网卡装好时才列：
    /// 列一次网卡要好几个系统调用（每块网卡还要单独查），而 set_rules 每次重试都会来。
    fn sync_lock(&mut self, rescan: bool) -> Result<()> {
        let Some(policy) = self.rules.leak_lock.clone() else {
            let Some(old) = self.lock.as_ref().map(|l| l.ids.clone()) else {
                self.lock_error = None;
                return Ok(());
            };
            return match self.in_transaction(|fw| fw.delete_all(&old)) {
                Ok(()) => {
                    log::info!("防泄露锁已解除（移除 {} 个过滤器）", old.len());
                    self.lock = None;
                    self.lock_error = None;
                    Ok(())
                }
                Err(e) => {
                    self.lock_error = Some(format!("防泄露锁没能解除，仍然生效：{e:#}"));
                    Err(e.context("解除防泄露锁失败"))
                }
            };
        };

        let reuse = !rescan
            && self.lock_error.is_none()
            && self.lock.as_ref().is_some_and(|l| l.policy == policy && !l.nics_unknown);
        let (view, nics_unknown) = match &self.lock {
            Some(l) if reuse => (l.view.clone(), false),
            _ => {
                let nics = self.api.nics();
                let view = match (&nics, &self.lock) {
                    (Some(list), _) => NicView::of(list, &policy.vpn_interfaces),
                    (None, Some(l)) => l.view.clone(),
                    (None, None) => NicView::default(),
                };
                (view, nics.is_none())
            }
        };
        let stale = self.lock.as_ref().is_none_or(|l| l.policy != policy || l.view.exempt != view.exempt);
        if !stale {
            // 有程序的放行没加上（加不上的、之前不存在而现在出现了的）：在一个小事务里只补它们，其余规则不动
            let retry = self.lock.as_ref().map(|l| permit_retry(&self.api, &l.failed, &l.missing)).unwrap_or_default();
            if !retry.is_empty() {
                let permits = self.prepare_all(&retry);
                let work = permits.iter().any(|(_, p)| p.ready());
                let mut warnings = Vec::new();
                let mut ok_keys = Vec::new();
                let r = self.maybe_transaction(work, |fw| {
                    fw.add_permits(Sub::Lock, permits, &all_layers(), &mut warnings, &mut ok_keys)
                });
                let added = match r {
                    Ok(a) => a,
                    Err(e) => {
                        self.lock_error = Some(format!("防泄露锁没能补上允许的程序，仍按之前的规则生效：{e:#}"));
                        return Err(e.context("防泄露锁规则同步失败"));
                    }
                };
                self.report(&ok_keys, warnings);
                let l = self.lock.as_mut().expect("上面判断过");
                let new = absorb_permits("防泄露锁", &mut l.failed, &mut l.missing, &retry, added);
                l.ids.extend(ids(&new));
            }
            let l = self.lock.as_mut().expect("上面判断过");
            if l.view != view {
                log::info!("防泄露锁：锁住 {}；不受影响 {}", show(&view.locked_names), show(&view.exempt_names));
                l.view = view;
            }
            if nics_unknown && !l.nics_unknown {
                log::warn!("无法列出网卡，防泄露锁按之前的网卡继续生效");
            }
            l.nics_unknown = nics_unknown;
            self.lock_error = None;
            return Ok(());
        }

        let old: Vec<u64> = self.lock.as_ref().map(|l| l.ids.clone()).unwrap_or_default();
        let permits = self.prepare_all(&policy.allow_apps);
        let mut warnings = Vec::new();
        let mut ok_keys = Vec::new();
        let r = self.in_transaction(|fw| {
            fw.delete_all(&old)?;
            fw.add_lock_filters(&policy, &view.exempt, permits, &mut warnings, &mut ok_keys)
        });
        let added = match r {
            Ok(a) => a,
            Err(e) => {
                self.lock_error = Some(if self.lock.is_some() {
                    format!("防泄露锁没能按新的设置或网卡更新，仍按之前的规则生效：{e:#}")
                } else {
                    format!("防泄露锁没能生效：{e:#}")
                });
                return Err(e.context("防泄露锁规则同步失败"));
            }
        };
        self.report(&ok_keys, warnings);
        if nics_unknown {
            log::warn!("无法列出网卡：防泄露锁暂时锁住全部网卡（包括 VPN 网卡），稍后重试");
        }
        log::info!(
            "防泄露锁已{}：{} 个过滤器；锁住 {}；不受影响 {}（{}）",
            if self.lock.is_some() { "更新" } else { "生效" },
            added.ids.len(),
            show(&view.locked_names),
            show(&view.exempt_names),
            policy.summary()
        );
        self.lock = Some(Lock {
            policy,
            view,
            ids: ids(&added.ids).collect(),
            missing: added.missing,
            failed: added.failed,
            nics_unknown,
        });
        self.lock_error = None;
        Ok(())
    }

    fn lock_needs_retry(&self) -> bool {
        self.lock_error.is_some()
            || self.rules.leak_lock.is_some() != self.lock.is_some()
            || self.lock.as_ref().is_some_and(|l| !l.failed.is_empty() || l.nics_unknown)
    }

    /// 主动断开现有 IPv4 TCP 连接。全局断网刚生效时断开所有非例外连接，
    /// 否则只断开新加入阻断的受控程序。
    fn kill_connections(&self, s: &Synced, entering_block: bool) {
        if !self.rules.kill_existing_tcp {
            return;
        }
        match &self.global {
            Some(g) if entering_block || s.global_applied => {
                let apps: HashSet<String> = self.rules.apps.iter().map(|p| normalize_path(p)).collect();
                let allowed: HashSet<String> =
                    self.self_exe.iter().chain(g.policy.allow_apps.iter()).map(|p| normalize_path(p)).collect();
                self.api.kill(Kill::Global { apps, allowed, policy: g.policy.clone() });
            }
            _ if !s.added_apps.is_empty() => self.api.kill(Kill::Apps(s.added_apps.clone())),
            _ => {}
        }
    }
}

impl<A: Api> Firewall for Wfp<A> {
    fn block(&mut self) -> Result<()> {
        if self.blocked {
            return Ok(());
        }
        self.appeared.set(None);
        // 放行期间保留的 IPv6 过滤器在新阻断的同一个事务里撤掉；失败时保持原样（仍归 retained 所有）
        let s = self.sync_filters()?;
        self.blocked = true;
        self.kill_connections(&s, true);
        Ok(())
    }

    fn unblock(&mut self) -> Result<()> {
        if !self.blocked {
            return Ok(());
        }
        // IPv6 兜底没加上的范围（受控程序、全局断网）：放行后 IPv6 没有覆盖，
        // 只保留原阻断里 IPv6 层的过滤器（IPv4 照常放行），稍后重试
        let keep = self.uncovered_v6();
        let keep_global = self.global_v6_uncovered();
        let mut delete = Vec::new();
        let mut retain: Vec<(String, Vec<u64>)> = Vec::new();
        for (k, v) in &self.filters {
            if keep.contains(k) {
                delete.extend(v.iter().filter(|f| !f.v6).map(|f| f.id));
                retain.push((k.clone(), v.iter().filter(|f| f.v6).map(|f| f.id).collect()));
            } else {
                delete.extend(ids(v));
            }
        }
        let mut retain_global = None;
        if let Some(g) = &self.global {
            if keep_global {
                delete.extend(g.ids.iter().filter(|f| !f.v6).map(|f| f.id));
                retain_global = Some(g.ids.iter().filter(|f| f.v6).map(|f| f.id).collect::<Vec<_>>());
            } else {
                delete.extend(ids(&g.ids));
            }
        }
        self.in_transaction(|fw| fw.delete_all(&delete))?;
        log::info!("WFP 已删除 {} 个过滤器", delete.len());
        self.filters.clear();
        if !retain.is_empty() {
            log::warn!(
                "{} 个受控程序的 IPv6 阻断没能加上，放行期间仍阻断它们的 IPv6（IPv4 已放行），稍后重试: {}",
                retain.len(),
                retain.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join("、")
            );
        }
        for (k, v) in retain {
            self.retained.entry(k).or_default().extend(v);
        }
        if let Some(v) = retain_global {
            log::warn!("全局 IPv6 兜底规则没能加上，放行期间仍阻断全部 IPv6（IPv4 已放行），稍后重试");
            self.retained_global.get_or_insert_with(Vec::new).extend(v);
        }
        self.global = None;
        self.pending.clear();
        self.missing.clear();
        self.appeared.set(None);
        self.blocked = false;
        Ok(())
    }

    fn is_blocked(&self) -> bool {
        self.blocked
    }

    /// 只在重试有用时为 true：有规则加不上、事务失败、规则与设置不一致，或者之前不存在的程序出现了。
    /// 仍然不存在的程序运行不了，不算（否则配置里有个卸载了的程序，阻断期间就一直每 5 秒整套重试）。
    fn has_pending(&self) -> bool {
        (self.blocked && (!self.pending.is_empty() || self.global.as_ref().is_some_and(|g| !g.failed.is_empty())))
            || self.v6guard_needs_retry()
            || !self.retained.is_empty()
            || self.retained_global.is_some()
            || self.lock_needs_retry()
            || self.appeared()
    }

    fn waiting_for_files(&self) -> bool {
        self.missing_files().next().is_some()
    }

    /// 现查一次，结果也记进 `has_pending` 用的缓存（出现了的话，紧接着的重试不会再用 5 秒内的旧结果）。
    fn files_appeared(&self) -> bool {
        let v = self.missing_files().any(|p| self.api.may_exist(p));
        self.appeared.set(Some((Instant::now(), v)));
        v
    }

    fn set_rules(&mut self, rules: Rules) -> Result<()> {
        self.rules = rules;
        self.appeared.set(None);
        // 防泄露锁、「始终阻断 IPv6」失败不影响主规则的同步，错误最后再返回
        let lock = self.sync_lock(false);
        let v6 = self.sync_v6guard();
        if self.blocked {
            let s = self.sync_filters()?;
            self.kill_connections(&s, false);
        }
        // IPv6 阻断补上之后才撤掉保留的过滤器
        self.release_retained()?;
        lock.and(v6)
    }

    fn network_changed(&mut self) -> Result<()> {
        // 只有锁和网卡有关：VPN 网卡新建、被删掉重建时换了 LUID，要重新放行
        if self.rules.leak_lock.is_none() && self.lock.is_none() {
            return Ok(());
        }
        self.appeared.set(None);
        self.sync_lock(true)
    }

    fn leak_lock(&self) -> Option<LeakLockStatus> {
        self.rules.leak_lock.as_ref()?;
        Some(match &self.lock {
            Some(l) => LeakLockStatus {
                locked: l.view.locked_names.clone(),
                exempt: l.view.exempt_names.clone(),
                ..Default::default()
            },
            None => LeakLockStatus {
                error: Some(self.lock_error.clone().unwrap_or_else(|| "防泄露锁还没有生效".to_owned())),
                ..Default::default()
            },
        })
    }

    fn degraded(&self) -> Option<String> {
        let mut parts = Vec::new();
        // 阻断期间有受控应用的阻断规则没能加上（程序文件在，是添加失败；文件不存在的程序运行不了，不算）：
        // 每 5 秒重试。没开全局断网时它们暂时没有被断网；开着时全局断网的兜底阻断照样拦着它们，
        // 但它放行的例外（本机内部连接、DNS、局域网、例外地址）它们也能用了——受控应用本来不享受这些例外
        if self.blocked && !self.pending.is_empty() {
            let n = self.pending.len();
            parts.push(match &self.global {
                None => format!("{n} 个受控应用的阻断规则没能加上，它们暂时没有被断网（每 5 秒自动重试）"),
                Some(g) => {
                    let mut ex = vec!["本机内部连接"];
                    if g.policy.allow_dns {
                        ex.push("DNS");
                    }
                    if g.policy.allow_lan {
                        ex.push("局域网");
                    }
                    if !g.policy.allow_remote.is_empty() {
                        ex.push("例外地址");
                    }
                    format!(
                        "{n} 个受控应用的阻断规则没能加上（每 5 秒自动重试）：全局断网仍在拦截它们，\
                         但全局断网放行的{}它们暂时也能用",
                        ex.join("、")
                    )
                }
            });
        }
        if !self.retained.is_empty() {
            parts.push(format!(
                "{} 个受控应用的「始终阻断 IPv6」规则没能加上，放行期间仍保留原来的 IPv6 阻断（IPv4 已放行）",
                self.retained.len()
            ));
        }
        if self.retained_global.is_some() {
            parts.push("全局断网的 IPv6 兜底规则没能加上，放行期间仍保留原来的全局 IPv6 阻断（IPv4 已放行）".to_owned());
        }
        if let Some(g) = &self.v6guard {
            // 放行后才加入的程序：没有可保留的旧阻断，IPv6 暂时没有覆盖
            let uncovered = g
                .failed
                .iter()
                .filter(|k| !self.retained.contains_key(*k) && !(self.blocked && self.filters.contains_key(*k)))
                .count();
            if uncovered > 0 {
                parts.push(format!("{uncovered} 个受控应用的「始终阻断 IPv6」规则没能加上，它们的 IPv6 暂时没有受到保护"));
            }
            if g.global_failed && g.global.is_none() && self.retained_global.is_none() && !self.blocked {
                parts.push("全局断网的 IPv6 兜底规则没能加上，IPv6 暂时没有受到保护".to_owned());
            }
        }
        // 例外放行失败只影响例外本身（相应的程序暂时也被阻断），不影响保护
        let exceptions = (self.blocked && self.global.as_ref().is_some_and(|g| !g.failed.is_empty()))
            || self.v6guard.as_ref().and_then(|g| g.global.as_ref()).is_some_and(|g| !g.failed.is_empty());
        if exceptions {
            parts.push("有例外程序的放行规则没能加上（阻断照常生效，这些程序暂时也被阻断）".to_owned());
        }
        // 锁完全没生效时由 leak_lock() 报告；这里是已经生效的锁没能更新、没能解除，或者只生效了一部分
        if let Some(l) = &self.lock {
            if let Some(e) = &self.lock_error {
                parts.push(e.clone());
            }
            if l.nics_unknown {
                parts.push(if l.view.exempt.is_empty() {
                    "无法列出网卡，防泄露锁暂时锁住全部网卡（包括 VPN 网卡）".to_owned()
                } else {
                    "无法列出网卡，防泄露锁按之前的网卡继续生效".to_owned()
                });
            }
            if !l.failed.is_empty() {
                parts.push("防泄露锁有允许的程序没能放行（锁照常生效，这些程序暂时也被锁住）".to_owned());
            }
        }
        (!parts.is_empty()).then(|| format!("{}，每 5 秒重试一次", parts.join("；")))
    }
}

#[cfg(test)]
pub mod fake {
    //! 模拟的 WFP：事务、按条件注入失败，记录实际生效的过滤器。
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    /// 生效的一个过滤器：层、描述（例如 "block app C:\\a.exe"）。
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Entry {
        pub layer: &'static str,
        pub v6: bool,
        /// 防泄露锁子层里的过滤器（描述以 "lock " 开头，带上地址、网卡 LUID）。
        pub lock: bool,
        pub what: String,
    }

    pub type FailFn = Box<dyn Fn(&Layer, &Filter<'_, PathBuf>) -> bool>;

    #[derive(Default)]
    pub struct State {
        pub committed: BTreeMap<u64, Entry>,
        staged: Option<(BTreeMap<u64, Entry>, Vec<u64>)>,
        next: u64,
        pub fail_add: Option<FailFn>,
        /// 防泄露锁子层的添加失败条件（`fail_add` 只管主子层）。
        pub fail_lock_add: Option<FailFn>,
        /// 取不到应用 ID 的程序（FwpmGetAppIdFromFileName0 失败，例如路径其实是个文件夹）。
        pub fail_app_id: HashSet<PathBuf>,
        /// 取过几次应用 ID。
        pub app_ids: u32,
        /// 本机的网卡；None 表示列不出来。
        pub nics: Option<Vec<Nic>>,
        pub fail_commit: bool,
        pub missing: HashSet<PathBuf>,
        pub commits: u32,
        pub kills: u32,
        /// 查过几次文件在不在（may_exist）。
        pub stats: u32,
        /// 列过几次网卡。
        pub nic_scans: u32,
    }

    impl State {
        /// 生效的过滤器描述（层:描述），排好序，便于比较。
        pub fn active(&self) -> Vec<String> {
            let mut v: Vec<String> = self.committed.values().map(|e| format!("{}:{}", e.layer, e.what)).collect();
            v.sort();
            v
        }

        pub fn count(&self, pred: impl Fn(&Entry) -> bool) -> usize {
            self.committed.values().filter(|e| pred(e)).count()
        }
    }

    #[derive(Clone, Default)]
    pub struct FakeApi(pub Rc<RefCell<State>>);

    impl Api for FakeApi {
        /// 程序路径本身（添加时核对是不是这个程序的）。
        type AppId = PathBuf;

        fn begin(&mut self) -> Result<()> {
            let mut s = self.0.borrow_mut();
            assert!(s.staged.is_none(), "嵌套事务");
            s.staged = Some((BTreeMap::new(), Vec::new()));
            Ok(())
        }
        fn commit(&mut self) -> Result<()> {
            let mut s = self.0.borrow_mut();
            if s.fail_commit {
                anyhow::bail!("FwpmTransactionCommit0 失败");
            }
            let (adds, dels) = s.staged.take().expect("没有事务");
            for id in dels {
                s.committed.remove(&id);
            }
            s.committed.extend(adds);
            s.commits += 1;
            Ok(())
        }
        fn abort(&mut self) {
            self.0.borrow_mut().staged = None;
        }
        fn app_id(&self, p: &Path) -> Result<PathBuf> {
            let mut s = self.0.borrow_mut();
            assert!(s.staged.is_none(), "在事务里取应用 ID");
            s.app_ids += 1;
            if s.fail_app_id.contains(p) {
                anyhow::bail!("FwpmGetAppIdFromFileName0({}) 失败", p.display());
            }
            Ok(p.to_path_buf())
        }
        fn add(&mut self, sub: Sub, layer: &Layer, f: &Filter<'_, PathBuf>) -> Result<u64> {
            if let Filter::App { path, id, .. } = f {
                assert_eq!(id.as_path(), *path, "应用 ID 不是这个程序的");
            }
            let mut s = self.0.borrow_mut();
            let lock = sub == Sub::Lock;
            let fail = if lock { &s.fail_lock_add } else { &s.fail_add };
            if fail.as_ref().is_some_and(|fail| fail(layer, f)) {
                anyhow::bail!("FwpmFilterAdd0({}, {}) 失败", f.describe(), layer.name);
            }
            s.next += 1;
            let id = s.next;
            let mut what = match f {
                Filter::App { path, .. } => format!("{} {}", f.describe(), path.display()),
                Filter::Remote(nets) if lock => {
                    format!("{} {}", f.describe(), nets.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(","))
                }
                Filter::Interfaces(luids) => format!("{} {luids:?}", f.describe()),
                _ => f.describe().to_owned(),
            };
            if lock {
                what.insert_str(0, "lock ");
            }
            let (adds, _) = s.staged.as_mut().expect("事务外添加");
            adds.insert(id, Entry { layer: layer.name, v6: layer.v6, lock, what });
            Ok(id)
        }
        fn nics(&self) -> Option<Vec<Nic>> {
            let mut s = self.0.borrow_mut();
            s.nic_scans += 1;
            s.nics.clone()
        }
        fn delete(&mut self, id: u64) -> Result<()> {
            let mut s = self.0.borrow_mut();
            let in_committed = s.committed.contains_key(&id);
            let (adds, dels) = s.staged.as_mut().expect("事务外删除");
            if adds.remove(&id).is_some() {
                return Ok(());
            }
            if !in_committed || dels.contains(&id) {
                anyhow::bail!("FwpmFilterDeleteById0({id}) 失败：不存在");
            }
            dels.push(id);
            Ok(())
        }
        fn may_exist(&self, p: &Path) -> bool {
            let mut s = self.0.borrow_mut();
            s.stats += 1;
            !s.missing.contains(p)
        }
        fn kill(&self, _: Kill) {
            self.0.borrow_mut().kills += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;

    fn wfp() -> (FakeApi, Wfp<FakeApi>) {
        let api = FakeApi::default();
        (api.clone(), Wfp::new(api, Some(PathBuf::from("C:\\eg\\egress-guard.exe"))))
    }

    fn rules(apps: &[&str], block_all: bool) -> Rules {
        Rules {
            apps: apps.iter().map(PathBuf::from).collect(),
            block_all: block_all.then(BlockAllPolicy::default),
            kill_existing_tcp: false,
            block_ipv6: true,
            v6_probe: false,
            leak_lock: None,
        }
    }

    fn fail_when(api: &FakeApi, f: impl Fn(&Layer, &Filter<'_, PathBuf>) -> bool + 'static) {
        api.0.borrow_mut().fail_add = Some(Box::new(f));
    }

    fn heal(api: &FakeApi) {
        api.0.borrow_mut().fail_add = None;
        api.0.borrow_mut().fail_commit = false;
    }

    fn is_block_all_v6(l: &Layer, f: &Filter<'_, PathBuf>) -> bool {
        l.v6 && matches!(f, Filter::BlockAll)
    }

    /// 过了 5 秒：has_pending 重新查暂不存在的程序有没有出现。
    fn five_seconds_later(w: &Wfp<FakeApi>) {
        w.appeared.set(None);
    }

    /// 放行期间「始终阻断 IPv6」要覆盖的程序暂不存在：不算待重试（不忙等、不开空事务），但报告在等它出现，
    /// 引擎据此每 5 秒醒来查一次；程序出现后（5 秒内的查询结果过期后）算待重试，补上之后不再等。
    #[test]
    fn missing_app_is_waited_for_without_busy_retry() {
        let (api, mut w) = wfp();
        let path = PathBuf::from("C:\\Apps\\Foo\\a.exe");
        api.0.borrow_mut().missing.insert(path.clone());
        let r = rules(&["C:\\Apps\\Foo\\a.exe"], false);
        w.set_rules(r.clone()).unwrap();
        assert!(!w.is_blocked());
        assert!(w.waiting_for_files() && !w.has_pending());
        let commits = api.0.borrow().commits;
        api.0.borrow_mut().missing.remove(&path);
        five_seconds_later(&w);
        assert!(w.has_pending(), "程序出现了");
        w.set_rules(r).unwrap();
        assert_eq!(api.0.borrow().count(|e| e.v6 && e.what.contains("a.exe")), 2, "{:?}", api.0.borrow().active());
        assert_eq!(api.0.borrow().commits, commits + 1);
        assert!(!w.waiting_for_files() && !w.has_pending());
    }

    /// 阻断时有受控应用的阻断规则加不上：已加上的照常生效，加不上的报告出来（界面不再只显示「已阻断」），
    /// 重试补齐后提示消失；文件不存在的程序不算缺口；全局断网的阻断生效时也不算。
    #[test]
    fn failed_app_block_filters_are_reported() {
        let (api, mut w) = wfp();
        w.set_rules(rules(&["C:\\a.exe", "C:\\b.exe"], false)).unwrap();
        fail_when(&api, |l, f| !l.v6 && matches!(f, Filter::App { permit: false, path, .. } if path.to_string_lossy().ends_with("a.exe")));
        w.block().unwrap();
        assert!(w.has_pending());
        let d = w.degraded().unwrap_or_default();
        assert!(d.contains("1 个受控应用的阻断规则没能加上"), "{d}");
        assert!(api.0.borrow().count(|e| e.what.contains("b.exe")) > 0, "其他程序照常阻断");
        heal(&api);
        w.set_rules(rules(&["C:\\a.exe", "C:\\b.exe"], false)).unwrap();
        assert!(!w.has_pending() && w.degraded().is_none(), "{:?}", w.degraded());
        w.unblock().unwrap();

        // 程序不存在：运行不了，不是缺口
        api.0.borrow_mut().missing.insert(PathBuf::from("C:\\c.exe"));
        w.set_rules(rules(&["C:\\b.exe", "C:\\c.exe"], false)).unwrap();
        w.block().unwrap();
        assert!(w.degraded().is_none(), "{:?}", w.degraded());
        w.unblock().unwrap();

        // 全局断网的阻断生效：兜底阻断照样拦着，但受控应用本来不享受的例外它们也能用了，照样提示
        fail_when(&api, |l, f| !l.v6 && matches!(f, Filter::App { permit: false, .. }));
        w.set_rules(rules(&["C:\\b.exe"], true)).unwrap();
        w.block().unwrap();
        let d = w.degraded().unwrap_or_default();
        assert!(d.contains("1 个受控应用的阻断规则没能加上") && d.contains("全局断网仍在拦截"), "{d}");
        assert!(d.contains("本机内部连接") && !d.contains("DNS"), "没有设 DNS 例外：{d}");
        assert!(api.0.borrow().active().iter().any(|e| e.starts_with("connect-v4:block all")), "兜底阻断已生效");
        w.unblock().unwrap();

        // 开着 DNS、局域网、例外地址：都列出来。两个程序只有一个失败：只算它；重试成功后提示消失
        let mut r = rules(&["C:\\a.exe", "C:\\b.exe"], true);
        r.block_all = Some(BlockAllPolicy {
            allow_dns: true,
            allow_lan: true,
            allow_remote: vec!["198.51.100.0/24".parse().unwrap()],
            ..Default::default()
        });
        fail_when(&api, |l, f| !l.v6 && matches!(f, Filter::App { permit: false, path, .. } if path.to_string_lossy().ends_with("a.exe")));
        w.set_rules(r.clone()).unwrap();
        w.block().unwrap();
        let d = w.degraded().unwrap_or_default();
        assert!(d.contains("1 个受控应用") && d.contains("本机内部连接、DNS、局域网、例外地址"), "{d}");
        assert!(api.0.borrow().active().iter().any(|e| e.starts_with("connect-v4:block app") && e.contains("b.exe")));
        heal(&api);
        w.set_rules(r).unwrap();
        assert!(!w.has_pending() && w.degraded().is_none(), "{:?}", w.degraded());
        assert!(api.0.borrow().active().iter().any(|e| e.starts_with("connect-v4:block app") && e.contains("a.exe")));
    }

    /// 全局断网、受控应用为空：常驻的全局 IPv6 兜底没加上时，放行只撤 IPv4，保留原全局阻断的 IPv6 层。
    #[test]
    fn global_mode_without_apps_keeps_v6_part_of_global_block() {
        let (api, mut w) = wfp();
        // 放行状态下打开全局断网：全局 IPv6 兜底失败（整个事务回滚）
        fail_when(&api, is_block_all_v6);
        assert!(w.set_rules(rules(&[], true)).is_err());
        assert!(api.0.borrow().committed.is_empty());
        assert!(w.has_pending());
        assert!(w.degraded().unwrap().contains("IPv6 暂时没有受到保护"), "{:?}", w.degraded());
        // 阻断：普通全局规则成功（只让 IPv6 兜底失败的条件不影响它：它在全部层上，IPv6 层也会失败，先放开）
        heal(&api);
        w.block().unwrap();
        // 再让 IPv6 兜底失败：controller 的重试会再次 set_rules
        fail_when(&api, is_block_all_v6);
        let _ = w.set_rules(rules(&[], true));
        // 放行：IPv4 放开，IPv6 层的全局阻断保留
        w.unblock().unwrap();
        {
            let s = api.0.borrow();
            assert!(s.count(|e| !e.v6) == 0, "IPv4 应该已经放行: {:?}", s.active());
            assert!(s.count(|e| e.v6 && e.what == "block all") == 2, "{:?}", s.active());
        }
        assert!(w.degraded().unwrap().contains("全局 IPv6 阻断"), "{:?}", w.degraded());
        assert!(w.has_pending());
        // 修好后重试：全局 IPv6 兜底加上，保留的那份撤掉，只剩 IPv6 兜底
        heal(&api);
        w.set_rules(rules(&[], true)).unwrap();
        let s = api.0.borrow();
        assert!(s.count(|e| !e.v6) == 0);
        assert_eq!(s.count(|e| e.what == "block all"), 2, "{:?}", s.active());
        drop(s);
        assert!(w.degraded().is_none() && !w.has_pending());
    }

    /// 全局 IPv6 兜底没加上，WFP 恢复后用户关掉了全局断网（受控应用没变）：不再重试，也不再报告。
    #[test]
    fn v6_global_failure_forgotten_when_block_all_turned_off() {
        for apps in [&[][..], &["C:\\a.exe"][..]] {
            let (api, mut w) = wfp();
            w.set_rules(rules(apps, false)).unwrap();
            fail_when(&api, is_block_all_v6);
            assert!(w.set_rules(rules(apps, true)).is_err());
            assert!(w.has_pending());
            assert!(w.degraded().unwrap().contains("全局断网的 IPv6 兜底规则没能加上"), "{:?}", w.degraded());
            heal(&api);
            let commits = api.0.borrow().commits;
            w.set_rules(rules(apps, false)).unwrap();
            assert_eq!(api.0.borrow().commits, commits, "没有要改的规则");
            assert!(!w.has_pending(), "{apps:?}");
            assert!(w.degraded().is_none(), "{:?}", w.degraded());
        }
    }

    /// 全局断网（阻断时的整套、放行期间常驻的 IPv6 兜底）都放行 IPv6 邻居发现，不管开没开「放行局域网」：
    /// 找不到网关，本工具的 IPv6 检测和例外里的 IPv6 地址就连不上。每一条 IPv6 兜底阻断都配一条，IPv4 层没有。
    #[test]
    fn global_block_permits_neighbour_discovery() {
        for allow_lan in [false, true] {
            let (api, mut w) = wfp();
            let count = |v6: bool, what: &str| api.0.borrow().count(|e| e.v6 == v6 && e.what == what);
            let mut r = rules(&["C:\\a.exe"], true);
            r.block_all = Some(BlockAllPolicy { allow_lan, ..Default::default() });
            w.set_rules(r).unwrap();
            assert_eq!((count(true, "block all"), count(true, "allow ndp")), (2, 2), "放行期间的 IPv6 兜底");
            w.block().unwrap();
            assert_eq!((count(true, "block all"), count(true, "allow ndp")), (4, 4), "阻断期间（和 IPv6 兜底各一套）");
            assert_eq!((count(false, "block all"), count(false, "allow ndp")), (2, 0));
        }
    }

    /// 放行期间常驻的全局 IPv6 兜底不放行本工具自身（Windows 上泄露测试与引擎在同一个进程里，
    /// 否则测试的 IPv6 请求能出去，报告出别的程序都用不了的 IPv6 地址）；只在过渡保留期间（v6_probe）放行，
    /// 让本工具自己的 IPv6 出口检测能通过。阻断时的全局规则照常放行本工具（全部层）。
    #[test]
    fn v6_guard_permits_self_only_while_probing() {
        let (api, mut w) = wfp();
        let me = |v6: bool| api.0.borrow().count(|e| e.v6 == v6 && e.what == "allow app C:\\eg\\egress-guard.exe");
        let mut r = rules(&["C:\\a.exe"], true);
        w.set_rules(r.clone()).unwrap();
        assert_eq!(me(true), 0, "{:?}", api.0.borrow().active());
        assert_eq!(api.0.borrow().count(|e| e.what == "block all"), 2);
        w.block().unwrap();
        assert_eq!((me(false), me(true)), (2, 2), "{:?}", api.0.borrow().active());
        w.unblock().unwrap();
        assert_eq!((me(false), me(true)), (0, 0), "{:?}", api.0.borrow().active());
        // 过渡保留：放行本工具的 IPv6（整组替换，没有残留）
        r.v6_probe = true;
        w.set_rules(r.clone()).unwrap();
        assert_eq!(me(true), 2, "{:?}", api.0.borrow().active());
        assert_eq!(api.0.borrow().count(|e| e.what == "block all"), 2);
        // 阻断再放行：保留期间放行的仍在
        w.block().unwrap();
        w.unblock().unwrap();
        assert_eq!((me(false), me(true)), (0, 2), "{:?}", api.0.borrow().active());
        r.v6_probe = false;
        w.set_rules(r).unwrap();
        assert_eq!(me(true), 0, "{:?}", api.0.borrow().active());
        assert_eq!(api.0.borrow().count(|e| e.what == "block all"), 2);
        assert!(!w.has_pending() && w.degraded().is_none());
    }

    /// 放行后才加入的程序：IPv6 阻断加不上时没有旧规则可保留，要在降级说明里报告并重试。
    #[test]
    fn app_added_while_allowed_reports_missing_v6() {
        let (api, mut w) = wfp();
        w.set_rules(rules(&["C:\\a.exe"], false)).unwrap();
        fail_when(&api, |_, f| matches!(f, Filter::App { path, .. } if path.to_string_lossy().ends_with("b.exe")));
        w.set_rules(rules(&["C:\\a.exe", "C:\\b.exe"], false)).unwrap();
        assert!(w.has_pending());
        assert!(w.degraded().unwrap().contains("1 个受控应用"), "{:?}", w.degraded());
        heal(&api);
        w.set_rules(rules(&["C:\\a.exe", "C:\\b.exe"], false)).unwrap();
        assert!(w.degraded().is_none() && !w.has_pending());
        assert_eq!(api.0.borrow().count(|e| e.what.contains("b.exe")), 2);
    }

    /// 阻断期间受控程序或全局例外程序不存在：不算有规则要补（运行不了的程序不必每 5 秒整套重试），
    /// 同步时不开空事务；程序出现后（最多 5 秒后发现）的那次重试再加上，已经生效的规则不动。
    #[test]
    fn missing_apps_do_not_open_empty_transactions() {
        let (api, mut w) = wfp();
        let a = PathBuf::from("C:\\a.exe");
        let x = PathBuf::from("C:\\x.exe");
        api.0.borrow_mut().missing.extend([a.clone(), x.clone()]);
        let mut r = rules(&["C:\\a.exe"], true);
        r.kill_existing_tcp = true;
        r.block_all.as_mut().unwrap().allow_apps.push(x.clone());
        w.set_rules(r.clone()).unwrap();
        w.block().unwrap();
        assert!(!w.has_pending(), "程序还不存在：没有能重试的");
        let commits = api.0.borrow().commits;
        for _ in 0..12 {
            w.set_rules(r.clone()).unwrap();
        }
        assert_eq!(api.0.borrow().commits, commits, "程序仍不存在时不应再提交事务");
        five_seconds_later(&w);
        assert!(!w.has_pending());
        // 受控程序出现：过一会儿发现，下一次重试加上它（主阻断和 IPv6 兜底各一个事务），全局部分不动
        api.0.borrow_mut().missing.remove(&a);
        five_seconds_later(&w);
        assert!(w.has_pending());
        w.set_rules(r.clone()).unwrap();
        let after_a = api.0.borrow().commits;
        assert!(after_a > commits);
        assert!(api.0.borrow().count(|e| e.what == "block app C:\\a.exe") >= 4);
        assert!(api.0.borrow().count(|e| e.what.contains("x.exe")) == 0);
        assert!(!w.has_pending());
        w.set_rules(r.clone()).unwrap();
        assert_eq!(api.0.borrow().commits, after_a, "例外程序仍不存在：不动全局部分");
        // 全局例外程序出现：只补它的放行，全局部分不重建，也不再断开现有连接
        let (before, kills): (Vec<u64>, u32) =
            (api.0.borrow().committed.keys().copied().collect(), api.0.borrow().kills);
        api.0.borrow_mut().missing.remove(&x);
        five_seconds_later(&w);
        assert!(w.has_pending());
        w.set_rules(r.clone()).unwrap();
        let s = api.0.borrow();
        assert!(s.commits > after_a);
        assert_eq!(s.count(|e| e.what == "allow app C:\\x.exe"), 6, "主子层 4 层 + IPv6 兜底 2 层");
        assert!(before.iter().all(|id| s.committed.contains_key(id)), "已经生效的过滤器不动");
        assert_eq!(s.committed.len(), before.len() + 6);
        assert_eq!(s.kills, kills);
        drop(s);
        assert!(!w.has_pending());
    }

    /// 等程序出现：has_pending 在引擎循环里每一轮都会调用，查文件最多每 5 秒一次（所有暂不存在的程序查一遍）；
    /// 规则同步之后马上重新查。
    #[test]
    fn missing_files_are_checked_at_most_every_5s() {
        let (api, mut w) = wfp();
        set_nics(&api, Some(two_physical_and_tun()));
        let [a, x, y] = ["C:\\a.exe", "C:\\x.exe", "C:\\y.exe"].map(PathBuf::from);
        api.0.borrow_mut().missing.extend([a.clone(), x.clone(), y.clone()]);
        let mut r = rules(&["C:\\a.exe"], true);
        r.block_all.as_mut().unwrap().allow_apps.push(x.clone());
        let mut p = lock_policy(&[]);
        p.allow_apps = vec![y.clone()];
        r.leak_lock = Some(p);
        w.set_rules(r.clone()).unwrap();
        w.block().unwrap();
        let stats = api.0.borrow().stats;
        for _ in 0..100 {
            assert!(!w.has_pending());
        }
        // 受控程序（主阻断、IPv6 兜底）、例外程序（全局、全局 IPv6）、锁允许的程序：各查一次
        assert_eq!(api.0.borrow().stats - stats, 5);
        // 出现了：5 秒之内沿用上次的结果，之后发现
        api.0.borrow_mut().missing.remove(&y);
        assert!(!w.has_pending());
        five_seconds_later(&w);
        assert!(w.has_pending());
        w.set_rules(r.clone()).unwrap();
        assert_eq!(api.0.borrow().count(|e| e.what == "lock allow app C:\\y.exe"), 4);
        assert!(!w.has_pending(), "同步之后重新查");
        api.0.borrow_mut().missing.remove(&a);
        w.unblock().unwrap();
        assert!(w.has_pending(), "放行之后马上重新查：IPv6 兜底还没加上 a");
        w.set_rules(r).unwrap();
        assert!(!w.has_pending());
    }

    /// 引擎到点现查（files_appeared）：不受 has_pending 的 5 秒缓存影响；查到出现了，结果记进缓存，
    /// 紧接着的重试（has_pending）随之进行。
    #[test]
    fn files_appeared_checks_now() {
        let (api, mut w) = wfp();
        let a = PathBuf::from("C:\\a.exe");
        api.0.borrow_mut().missing.insert(a.clone());
        w.set_rules(rules(&["C:\\a.exe"], false)).unwrap();
        w.block().unwrap();
        assert!(w.waiting_for_files() && !w.has_pending());
        assert!(!w.files_appeared());
        api.0.borrow_mut().missing.remove(&a);
        assert!(!w.has_pending(), "5 秒之内沿用缓存");
        assert!(w.files_appeared(), "现查");
        assert!(w.has_pending(), "现查的结果记进缓存");
        w.set_rules(rules(&["C:\\a.exe"], false)).unwrap();
        assert!(!w.waiting_for_files() && !w.has_pending());
        assert!(api.0.borrow().active().iter().any(|f| f.ends_with("block app C:\\a.exe")));
    }

    /// 保留了 IPv6 阻断之后再阻断失败、又改回放行：保留的过滤器仍归 retained，最终能撤掉，不残留。
    #[test]
    fn failed_block_keeps_retained_ownership() {
        let (api, mut w) = wfp();
        fail_when(&api, |l, f| l.v6 && matches!(f, Filter::App { .. }));
        let _ = w.set_rules(rules(&["C:\\a.exe"], false));
        heal(&api);
        w.block().unwrap();
        // 放行：a 的 IPv6 兜底没加上，只保留它主阻断的 IPv6 层
        fail_when(&api, |l, f| l.v6 && matches!(f, Filter::App { .. }));
        w.unblock().unwrap();
        assert_eq!(api.0.borrow().active(), vec!["accept-v6:block app C:\\a.exe", "connect-v6:block app C:\\a.exe"]);
        // 再次阻断失败（提交失败）：什么都没变
        api.0.borrow_mut().fail_commit = true;
        assert!(w.block().is_err());
        assert!(!w.is_blocked());
        assert_eq!(api.0.borrow().committed.len(), 2);
        // 改回放行：已经是放行，直接返回；保留的过滤器仍有主人、仍在重试
        w.unblock().unwrap();
        assert!(w.has_pending());
        assert!(w.degraded().unwrap().contains("保留原来的 IPv6 阻断"));
        // 修好后重试：IPv6 兜底加上，保留的撤掉，没有残留
        heal(&api);
        w.set_rules(rules(&["C:\\a.exe"], false)).unwrap();
        assert_eq!(api.0.borrow().active(), vec!["accept-v6:block app C:\\a.exe", "connect-v6:block app C:\\a.exe"]);
        assert!(!w.has_pending() && w.degraded().is_none());
        // 阻断再放行：全部撤干净，只剩 IPv6 兜底
        w.block().unwrap();
        assert_eq!(api.0.borrow().committed.len(), 6);
        w.unblock().unwrap();
        assert_eq!(api.0.borrow().committed.len(), 2);
    }

    /// 保留期间阻断成功：新的整套阻断与撤掉保留的在同一个事务里，之后放行不会删到别人的过滤器。
    #[test]
    fn block_absorbs_retained_in_same_transaction() {
        let (api, mut w) = wfp();
        let v6_fail =
            |l: &Layer, f: &Filter<'_, PathBuf>| l.v6 && matches!(f, Filter::App { permit: false, .. } | Filter::BlockAll);
        // 应用和全局的 IPv6 兜底都没加上
        fail_when(&api, v6_fail);
        assert!(w.set_rules(rules(&["C:\\a.exe"], true)).is_err());
        heal(&api);
        w.block().unwrap();
        fail_when(&api, v6_fail);
        w.unblock().unwrap();
        assert_eq!(api.0.borrow().count(|e| !e.v6), 0);
        assert!(!w.retained.is_empty() && w.retained_global.is_some());
        assert!(w.degraded().is_some());
        heal(&api);
        let before = api.0.borrow().commits;
        w.block().unwrap();
        assert_eq!(api.0.borrow().commits, before + 1, "阻断和撤掉保留的在一个事务里");
        assert!(w.retained.is_empty() && w.retained_global.is_none());
        assert_eq!(api.0.borrow().count(|e| e.what == "block app C:\\a.exe"), 4, "{:?}", api.0.borrow().active());
        assert_eq!(api.0.borrow().count(|e| e.what == "block all"), 4);
        // IPv6 兜底补上后放行：只剩兜底
        w.set_rules(rules(&["C:\\a.exe"], true)).unwrap();
        w.unblock().unwrap();
        let s = api.0.borrow();
        assert!(s.count(|e| !e.v6) == 0, "{:?}", s.active());
        assert_eq!(s.count(|e| e.what == "block app C:\\a.exe"), 2);
        assert_eq!(s.count(|e| e.what == "block all"), 2);
    }

    /// 只有可选的例外放行失败：阻断照常生效并单独报告；放行时整机不被锁住。
    #[test]
    fn only_optional_exception_fails() {
        let (api, mut w) = wfp();
        let mut r = rules(&["C:\\a.exe"], true);
        r.block_all.as_mut().unwrap().allow_apps = vec![PathBuf::from("C:\\vpn.exe")];
        fail_when(&api, |_, f| matches!(f, Filter::App { path, permit: true, .. } if path.to_string_lossy().ends_with("vpn.exe")));
        w.set_rules(r.clone()).unwrap();
        w.block().unwrap();
        assert!(w.is_blocked());
        assert_eq!(api.0.borrow().count(|e| e.what == "block all"), 6, "全部层的全局阻断 + IPv6 兜底");
        let d = w.degraded().unwrap();
        assert!(d.contains("例外程序") && !d.contains("没有受到保护"), "{d}");
        assert!(w.has_pending());
        w.unblock().unwrap();
        let s = api.0.borrow();
        assert_eq!(s.count(|e| !e.v6), 0, "{:?}", s.active());
        assert!(w.retained.is_empty() && w.retained_global.is_none());
    }

    fn is_vpn_permit(_: &Layer, f: &Filter<'_, PathBuf>) -> bool {
        matches!(f, Filter::App { path, permit: true, .. } if path.to_string_lossy().ends_with("vpn"))
    }

    /// 例外程序、锁允许的程序一直加不上（例如路径其实是个文件夹）：定时重试只补它们的放行，
    /// 已经生效的过滤器一个都不换，不重新断开现有连接；修好后只加上它们的放行。
    #[test]
    fn failing_exception_retries_only_its_permit() {
        let (api, mut w) = wfp();
        set_nics(&api, Some(two_physical_and_tun()));
        let vpn = PathBuf::from("C:\\vpn");
        let mut r = rules(&["C:\\a.exe"], true);
        r.kill_existing_tcp = true;
        r.block_all.as_mut().unwrap().allow_apps = vec![vpn.clone()];
        let mut p = lock_policy(&[]);
        p.allow_apps = vec![vpn.clone()];
        r.leak_lock = Some(p);
        fail_when(&api, is_vpn_permit);
        api.0.borrow_mut().fail_lock_add = Some(Box::new(is_vpn_permit));
        w.set_rules(r.clone()).unwrap();
        w.block().unwrap();
        assert!(w.has_pending());
        let d = w.degraded().unwrap();
        assert!(d.contains("例外程序") && d.contains("允许的程序"), "{d}");
        let before: Vec<u64> = api.0.borrow().committed.keys().copied().collect();
        let (kills, scans) = (api.0.borrow().kills, api.0.borrow().nic_scans);
        assert_eq!(kills, 1);
        for _ in 0..5 {
            w.set_rules(r.clone()).unwrap();
            assert!(w.has_pending());
        }
        {
            let s = api.0.borrow();
            assert_eq!(s.committed.keys().copied().collect::<Vec<_>>(), before, "已经生效的过滤器一个都没换");
            assert_eq!(s.kills, kills, "只补放行时不再断开现有连接");
            assert_eq!(s.nic_scans, scans, "网络没变：不重新列网卡");
        }
        // 修好之后：只加上它的放行（主子层 4 层 + IPv6 兜底 2 层 + 锁 4 层）
        heal(&api);
        api.0.borrow_mut().fail_lock_add = None;
        w.set_rules(r).unwrap();
        let s = api.0.borrow();
        assert!(before.iter().all(|id| s.committed.contains_key(id)));
        assert_eq!(s.committed.len(), before.len() + 10);
        assert_eq!(s.count(|e| e.what == "allow app C:\\vpn"), 6);
        assert_eq!(s.count(|e| e.what == "lock allow app C:\\vpn"), 4);
        assert_eq!(s.kills, kills);
        drop(s);
        assert!(!w.has_pending() && w.degraded().is_none(), "{:?}", w.degraded());
        // 放行再阻断：全局部分整体重建，补上的放行一并删掉、重新加上，没有残留
        w.unblock().unwrap();
        w.block().unwrap();
        assert_eq!(api.0.borrow().count(|e| e.what == "allow app C:\\vpn"), 6, "{:?}", api.0.borrow().active());
    }

    /// 应用 ID 在事务开始之前取（模拟的 WFP 在事务里取会直接报错），每次同步每个程序只取一次、各层共用。
    /// 取不到的程序（例如路径其实是个文件夹）不开事务：定时重试只是再取一次它的应用 ID，不碰 WFP。
    #[test]
    fn app_ids_are_resolved_once_before_transactions() {
        let (api, mut w) = wfp();
        set_nics(&api, Some(two_physical_and_tun()));
        let dir = PathBuf::from("C:\\vpn");
        let mut r = rules(&["C:\\a.exe", "C:\\b.exe"], true);
        r.block_all.as_mut().unwrap().allow_apps = vec![dir.clone()];
        let mut p = lock_policy(&[]);
        p.allow_apps = vec![dir.clone()];
        r.leak_lock = Some(p);
        api.0.borrow_mut().fail_app_id.insert(dir.clone());
        let app_ids = || api.0.borrow().app_ids;
        // 放行：锁（dir）、IPv6 兜底（a、b、dir）
        w.set_rules(r.clone()).unwrap();
        assert_eq!(app_ids(), 4);
        // 阻断：a、b 各加 4 层也只取一次；全局例外（本工具、dir）
        w.block().unwrap();
        assert_eq!(app_ids(), 8);
        assert_eq!(api.0.borrow().count(|e| e.what == "block app C:\\a.exe"), 6, "{:?}", api.0.borrow().active());
        assert_eq!(api.0.borrow().count(|e| e.what.contains("C:\\vpn")), 0);
        assert!(w.has_pending());
        let d = w.degraded().unwrap();
        assert!(d.contains("例外程序") && d.contains("允许的程序"), "{d}");
        let commits = api.0.borrow().commits;
        for _ in 0..5 {
            w.set_rules(r.clone()).unwrap();
            assert!(w.has_pending());
        }
        assert_eq!(api.0.borrow().commits, commits, "取不到应用 ID：不开事务");
        assert_eq!(app_ids(), 8 + 5 * 3, "每次重试：主子层、IPv6 兜底、锁各取一次 dir 的应用 ID");
        // 取得到了：各补一个小事务
        api.0.borrow_mut().fail_app_id.clear();
        w.set_rules(r).unwrap();
        let s = api.0.borrow();
        assert_eq!(s.commits, commits + 3);
        assert_eq!(s.count(|e| e.what == "allow app C:\\vpn"), 6);
        assert_eq!(s.count(|e| e.what == "lock allow app C:\\vpn"), 4);
        drop(s);
        assert!(!w.has_pending() && w.degraded().is_none(), "{:?}", w.degraded());
    }

    /// set_rules（改设置、定时重试）不重新列网卡：网卡只在网络变化、锁的设置变了、上次没能按网卡装好时才列。
    #[test]
    fn lock_lists_nics_only_when_needed() {
        let (api, mut w) = wfp();
        set_nics(&api, Some(two_physical_and_tun()));
        let scans = || api.0.borrow().nic_scans;
        let mut r = rules(&["C:\\a.exe"], false);
        r.leak_lock = Some(lock_policy(&[]));
        w.set_rules(r.clone()).unwrap();
        assert_eq!(scans(), 1);
        for _ in 0..5 {
            w.set_rules(r.clone()).unwrap();
        }
        r.apps.push(PathBuf::from("C:\\b.exe"));
        w.set_rules(r.clone()).unwrap();
        w.block().unwrap();
        assert_eq!(scans(), 1, "锁的设置、网络都没变：沿用上次的网卡");
        // 网络变化：重新列
        w.network_changed().unwrap();
        assert_eq!(scans(), 2);
        // 要守护的 VPN 网卡变了：重新列，虚拟交换机也不上锁了
        r.leak_lock.as_mut().unwrap().vpn_interfaces = vec!["vEthernet (Default Switch)".to_owned()];
        w.set_rules(r.clone()).unwrap();
        assert_eq!(scans(), 3);
        assert_eq!(api.0.borrow().count(|e| e.what == "lock allow interfaces [5, 9]"), 4);
        // 列不出网卡：之后每次同步都再列，列出来以后又沿用
        set_nics(&api, None);
        w.network_changed().unwrap();
        assert!(w.has_pending());
        set_nics(&api, Some(two_physical_and_tun()));
        w.set_rules(r.clone()).unwrap();
        assert_eq!(scans(), 5);
        assert!(!w.has_pending());
        w.set_rules(r.clone()).unwrap();
        assert_eq!(scans(), 5);
        // 上次按新网卡更新失败：重试时重新列（不能拿没装上的旧范围当作已经装好）
        let mut nics = two_physical_and_tun();
        nics.push(nic(12, "wg0", "WireGuard Tunnel", 53, false));
        set_nics(&api, Some(nics));
        api.0.borrow_mut().fail_commit = true;
        assert!(w.network_changed().is_err());
        heal(&api);
        w.set_rules(r).unwrap();
        assert_eq!(scans(), 7);
        assert_eq!(api.0.borrow().count(|e| e.what == "lock allow interfaces [5, 9, 12]"), 4);
        assert!(!w.has_pending());
    }

    /// 放行的事务提交失败：仍然阻断，记录不变。
    #[test]
    fn failed_unblock_commit_keeps_everything() {
        let (api, mut w) = wfp();
        w.set_rules(rules(&["C:\\a.exe"], true)).unwrap();
        w.block().unwrap();
        let before = api.0.borrow().active();
        api.0.borrow_mut().fail_commit = true;
        assert!(w.unblock().is_err());
        assert!(w.is_blocked());
        assert_eq!(api.0.borrow().active(), before);
        heal(&api);
        w.unblock().unwrap();
        assert_eq!(api.0.borrow().count(|e| !e.v6), 0);
    }

    fn nic(luid: u64, name: &str, desc: &str, if_type: u32, hardware: bool) -> Nic {
        Nic { luid, name: name.into(), description: desc.into(), if_type, hardware, ras_vpn: false, up: true }
    }

    /// Wi-Fi 和有线同时连着，再加一块 TUN 网卡和一块虚拟机网卡。
    fn two_physical_and_tun() -> Vec<Nic> {
        vec![
            nic(1, "WLAN", "Intel(R) Wi-Fi 6 AX201", 71, true),
            nic(2, "以太网", "Realtek PCIe GbE Family Controller", 6, true),
            nic(9, "Meta", "Meta Tunnel", 53, false),
            nic(5, "vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter", 6, false),
        ]
    }

    fn lock_policy(remote: &[&str]) -> LeakLockPolicy {
        LeakLockPolicy { allow_remote: remote.iter().map(|s| s.parse().unwrap()).collect(), ..Default::default() }
    }

    fn lock_rules(policy: Option<LeakLockPolicy>) -> Rules {
        Rules { leak_lock: policy, ..Default::default() }
    }

    fn set_nics(api: &FakeApi, nics: Option<Vec<Nic>>) {
        api.0.borrow_mut().nics = nics;
    }

    fn lock_entries(api: &FakeApi) -> Vec<String> {
        let s = api.0.borrow();
        let mut v: Vec<String> = s.committed.values().filter(|e| e.lock).map(|e| format!("{}:{}", e.layer, e.what)).collect();
        v.sort();
        v
    }

    /// 哪些网卡不上锁：只有识别为 VPN/TUN 的虚拟网卡；硬件网卡、宽带拨号、虚拟机网卡都上锁。
    #[test]
    fn lock_exempts_only_recognised_vpn_adapters() {
        let none: [String; 0] = [];
        let named = ["以太网".to_owned(), "vEthernet (WSL)".to_owned(), "宽带连接".to_owned()];
        // 硬件网卡：即使名字像 VPN、即使用户把它列为 VPN 网卡也上锁
        assert!(!lock_exempt(&nic(1, "WLAN", "Intel(R) Wi-Fi 6 AX201", 71, true), &none));
        assert!(!lock_exempt(&nic(2, "以太网", "Realtek PCIe GbE Family Controller", 6, true), &named));
        assert!(!lock_exempt(&nic(3, "VPN 专线", "USB Ethernet (tunnel)", 6, true), &none));
        assert!(!lock_exempt(&nic(4, "手机", "Remote NDIS based Internet Sharing Device", 6, true), &none));
        // TUN / TAP / WireGuard：不上锁
        assert!(lock_exempt(&nic(9, "Meta", "Meta Tunnel", 53, false), &none));
        assert!(lock_exempt(&nic(10, "以太网 2", "TAP-Windows Adapter V9", 6, false), &none));
        assert!(lock_exempt(&nic(11, "wg0", "WireGuard Tunnel", 53, false), &none));
        // 虚拟机网卡、网桥、IPv6 过渡隧道：认不出是 VPN，上锁（外部虚拟交换机其实走物理线路）
        assert!(!lock_exempt(&nic(5, "vEthernet (External)", "Hyper-V Virtual Ethernet Adapter", 6, false), &none));
        assert!(!lock_exempt(&nic(6, "网桥", "MAC Bridge Miniport", 6, false), &none));
        assert!(!lock_exempt(&nic(7, "Teredo Tunneling Pseudo-Interface", "Teredo Tunneling Pseudo-Interface", 131, false), &none));
        // 用户列为 VPN 网卡的虚拟网卡：不上锁
        assert!(lock_exempt(&nic(8, "vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", 6, false), &named));
        // PPP：系统的 VPN 连接不上锁；宽带拨号（PPPoE）是直接上网的线路，上锁（除非用户列出）
        let mut ppp = nic(20, "公司 VPN", "公司 VPN", IF_TYPE_PPP, false);
        assert!(!lock_exempt(&ppp, &none));
        ppp.ras_vpn = true;
        assert!(lock_exempt(&ppp, &none));
        let pppoe = nic(21, "宽带连接", "宽带连接", IF_TYPE_PPP, false);
        assert!(!lock_exempt(&pppoe, &none));
        assert!(lock_exempt(&pppoe, &named));
    }

    /// 两块物理网卡同时连着：锁覆盖它们（以及没认出来的虚拟网卡），只有 TUN 网卡按 LUID 放行；
    /// VPN 网卡新建、被删掉重建（换了 LUID）时跟着更新，没有变化的通知不提交事务。
    #[test]
    fn lock_covers_all_physical_nics_and_follows_changes() {
        let (api, mut w) = wfp();
        set_nics(&api, Some(two_physical_and_tun()));
        let mut policy = lock_policy(&["198.51.100.7/32", "2001:db8::1/128"]);
        w.set_rules(lock_rules(Some(policy.clone()))).unwrap();
        assert_eq!(
            lock_entries(&api),
            vec![
                "accept-v4:lock allow dhcp",
                "accept-v4:lock allow interfaces [9]",
                "accept-v4:lock allow loopback",
                "accept-v4:lock allow remote 198.51.100.7/32",
                "accept-v4:lock block all",
                "accept-v6:lock allow dhcp",
                "accept-v6:lock allow interfaces [9]",
                "accept-v6:lock allow loopback",
                "accept-v6:lock allow ndp",
                "accept-v6:lock allow remote 2001:db8::1/128",
                "accept-v6:lock block all",
                "connect-v4:lock allow dhcp",
                "connect-v4:lock allow interfaces [9]",
                "connect-v4:lock allow loopback",
                "connect-v4:lock allow remote 198.51.100.7/32",
                "connect-v4:lock block all",
                "connect-v6:lock allow dhcp",
                "connect-v6:lock allow interfaces [9]",
                "connect-v6:lock allow loopback",
                "connect-v6:lock allow ndp",
                "connect-v6:lock allow remote 2001:db8::1/128",
                "connect-v6:lock block all",
            ]
        );
        // 锁在自己的子层里，主子层没有任何过滤器（没有阻断）
        assert_eq!(api.0.borrow().count(|e| !e.lock), 0);
        let st = w.leak_lock().unwrap();
        assert_eq!(st.locked, vec!["WLAN", "vEthernet (Default Switch)", "以太网"]);
        assert_eq!(st.exempt, vec!["Meta"]);
        assert!(st.error.is_none() && w.degraded().is_none() && !w.has_pending());

        // 没有实际变化的网络通知：不开事务
        let commits = api.0.borrow().commits;
        w.network_changed().unwrap();
        w.set_rules(lock_rules(Some(policy.clone()))).unwrap();
        assert_eq!(api.0.borrow().commits, commits);

        // 又连上一个 WireGuard：一个事务里换成新的一组，两块 VPN 网卡都放行
        let mut nics = two_physical_and_tun();
        nics.push(nic(12, "wg0", "WireGuard Tunnel", 53, false));
        set_nics(&api, Some(nics.clone()));
        w.network_changed().unwrap();
        assert_eq!(api.0.borrow().commits, commits + 1);
        assert_eq!(api.0.borrow().count(|e| e.what == "lock allow interfaces [9, 12]"), 4);
        assert_eq!(api.0.borrow().count(|e| e.what == "lock block all"), 4);
        assert_eq!(w.leak_lock().unwrap().exempt, vec!["Meta", "wg0"]);

        // TUN 网卡被删掉重建（LUID 变了）：旧的不再放行，新的放行
        nics.retain(|n| n.luid != 9);
        nics.push(nic(30, "Meta", "Meta Tunnel", 53, false));
        set_nics(&api, Some(nics.clone()));
        w.network_changed().unwrap();
        assert_eq!(api.0.borrow().count(|e| e.what == "lock allow interfaces [12, 30]"), 4);
        assert_eq!(api.0.borrow().count(|e| e.what.contains("interfaces")), 4);

        // VPN 全断：没有任何网卡例外，兜底阻断还在
        nics.retain(|n| n.hardware);
        set_nics(&api, Some(nics.clone()));
        w.network_changed().unwrap();
        assert_eq!(api.0.borrow().count(|e| e.what.contains("interfaces")), 0);
        assert_eq!(api.0.borrow().count(|e| e.what == "lock block all"), 4);
        assert_eq!(w.leak_lock().unwrap().locked, vec!["WLAN", "以太网"]);
        assert!(w.leak_lock().unwrap().exempt.is_empty());

        // 新插上一块 USB 网卡：不用改规则就在锁里（默认全锁），只是显示的名单变了
        let commits = api.0.borrow().commits;
        nics.push(nic(40, "以太网 3", "ASIX USB to Gigabit Ethernet", 6, true));
        set_nics(&api, Some(nics));
        w.network_changed().unwrap();
        assert_eq!(api.0.borrow().commits, commits);
        assert_eq!(w.leak_lock().unwrap().locked, vec!["WLAN", "以太网", "以太网 3"]);

        // 改名单：放行局域网、换地址
        policy.allow_lan = true;
        policy.allow_remote = vec!["203.0.113.0/24".parse().unwrap()];
        w.set_rules(lock_rules(Some(policy))).unwrap();
        let s = api.0.borrow();
        assert_eq!(s.count(|e| e.what.contains("198.51.100.7")), 0);
        assert_eq!(s.count(|e| !e.v6 && e.what.starts_with("lock allow remote 10.0.0.0/8,") && e.what.ends_with("203.0.113.0/24")), 2, "{:?}", s.active());
        assert_eq!(s.count(|e| e.v6 && e.what == "lock allow remote fe80::/10,fc00::/7,ff00::/8"), 2, "{:?}", s.active());
    }

    /// 没连上的 VPN 网卡也提前放行（连上的那一刻不用等规则更新），但不显示在名单里。
    #[test]
    fn lock_pre_permits_disconnected_vpn_adapters() {
        let (api, mut w) = wfp();
        let mut tap = nic(10, "以太网 2", "TAP-Windows Adapter V9", 6, false);
        tap.up = false;
        let mut wifi_off = nic(3, "WLAN 2", "USB Wi-Fi", 71, true);
        wifi_off.up = false;
        set_nics(&api, Some(vec![nic(1, "WLAN", "Intel(R) Wi-Fi 6 AX201", 71, true), tap, wifi_off]));
        w.set_rules(lock_rules(Some(lock_policy(&[])))).unwrap();
        assert_eq!(api.0.borrow().count(|e| e.what == "lock allow interfaces [10]"), 4);
        let st = w.leak_lock().unwrap();
        assert_eq!((st.locked, st.exempt), (vec!["WLAN".to_owned()], Vec::<String>::new()));
        // 名单为空：没有地址放行
        assert_eq!(api.0.borrow().count(|e| e.what.contains("remote")), 0);
    }

    /// 锁和阻断/放行互不影响：阻断、放行、换受控应用都不动锁的过滤器；关掉锁只删锁的过滤器。
    #[test]
    fn lock_is_independent_of_blocking() {
        let (api, mut w) = wfp();
        set_nics(&api, Some(two_physical_and_tun()));
        let mut r = rules(&["C:\\a.exe"], true);
        r.leak_lock = Some(lock_policy(&["198.51.100.7/32"]));
        w.set_rules(r.clone()).unwrap();
        let lock = lock_entries(&api);
        assert_eq!(lock.len(), 4 * 5, "{lock:?}");
        w.block().unwrap();
        assert_eq!(lock_entries(&api), lock);
        assert!(api.0.borrow().count(|e| !e.lock && e.what == "block all") > 0);
        // 主子层的例外（本工具自身）不在锁的子层里：穿不过锁
        assert_eq!(api.0.borrow().count(|e| e.lock && e.what.contains("egress-guard.exe")), 0);
        w.unblock().unwrap();
        assert_eq!(lock_entries(&api), lock);
        // 关掉锁：只删锁的过滤器，「始终阻断 IPv6」等主子层的过滤器不动
        let main = api.0.borrow().count(|e| !e.lock);
        assert!(main > 0);
        r.leak_lock = None;
        w.set_rules(r).unwrap();
        assert!(lock_entries(&api).is_empty());
        assert_eq!(api.0.borrow().count(|e| !e.lock), main);
        assert!(w.leak_lock().is_none() && !w.has_pending());
    }

    /// 第一次装锁失败：报告没生效并重试；之后更新失败：原来的锁保持不变，继续重试。
    #[test]
    fn lock_failures_keep_previous_state_and_retry() {
        let (api, mut w) = wfp();
        set_nics(&api, Some(two_physical_and_tun()));
        let r = lock_rules(Some(lock_policy(&["198.51.100.7/32"])));
        api.0.borrow_mut().fail_lock_add = Some(Box::new(|l, f| l.v6 && matches!(f, Filter::BlockAll)));
        assert!(w.set_rules(r.clone()).is_err());
        assert!(lock_entries(&api).is_empty(), "装了一半的锁要整体回滚");
        let st = w.leak_lock().unwrap();
        assert!(st.error.unwrap().contains("没能生效") && st.locked.is_empty());
        assert!(w.has_pending());
        api.0.borrow_mut().fail_lock_add = None;
        w.set_rules(r.clone()).unwrap();
        assert!(w.leak_lock().unwrap().error.is_none() && !w.has_pending() && w.degraded().is_none());
        let before = lock_entries(&api);

        // VPN 网卡变了，但更新失败：旧的一组原样留着（旧 VPN 网卡仍放行，兜底阻断仍在）
        let mut nics = two_physical_and_tun();
        nics.push(nic(12, "wg0", "WireGuard Tunnel", 53, false));
        set_nics(&api, Some(nics));
        api.0.borrow_mut().fail_lock_add = Some(Box::new(|_, f| matches!(f, Filter::Interfaces(_))));
        assert!(w.network_changed().is_err());
        assert_eq!(lock_entries(&api), before);
        assert!(w.has_pending());
        assert!(w.degraded().unwrap().contains("仍按之前的规则生效"), "{:?}", w.degraded());
        assert!(w.leak_lock().unwrap().error.is_none(), "锁本身仍然生效");
        // 提交失败同样回滚
        api.0.borrow_mut().fail_lock_add = None;
        api.0.borrow_mut().fail_commit = true;
        assert!(w.set_rules(r.clone()).is_err());
        assert_eq!(lock_entries(&api), before);
        // 修好后的重试补上
        heal(&api);
        w.set_rules(r.clone()).unwrap();
        assert_eq!(api.0.borrow().count(|e| e.what == "lock allow interfaces [9, 12]"), 4);
        assert!(!w.has_pending() && w.degraded().is_none());

        // 解除失败：锁仍然生效并报告，重试后解除
        api.0.borrow_mut().fail_commit = true;
        assert!(w.set_rules(lock_rules(None)).is_err());
        assert_eq!(lock_entries(&api).len(), before.len());
        assert!(w.has_pending());
        assert!(w.degraded().unwrap().contains("没能解除"), "{:?}", w.degraded());
        heal(&api);
        w.set_rules(lock_rules(None)).unwrap();
        assert!(lock_entries(&api).is_empty() && !w.has_pending() && w.degraded().is_none());
    }

    /// 列不出网卡：第一次先全部锁住（不给任何网卡例外），之后沿用上一次的范围；能列出后补上。
    #[test]
    fn lock_without_nic_list_fails_closed() {
        let (api, mut w) = wfp();
        set_nics(&api, None);
        let r = lock_rules(Some(lock_policy(&[])));
        w.set_rules(r.clone()).unwrap();
        assert_eq!(api.0.borrow().count(|e| e.what == "lock block all"), 4);
        assert_eq!(api.0.borrow().count(|e| e.what.contains("interfaces")), 0);
        assert!(w.has_pending());
        assert!(w.degraded().unwrap().contains("锁住全部网卡"), "{:?}", w.degraded());
        set_nics(&api, Some(two_physical_and_tun()));
        w.set_rules(r.clone()).unwrap();
        assert_eq!(api.0.borrow().count(|e| e.what == "lock allow interfaces [9]"), 4);
        assert!(!w.has_pending() && w.degraded().is_none());
        // 之后又列不出：不动规则，VPN 网卡照样放行
        let commits = api.0.borrow().commits;
        set_nics(&api, None);
        w.network_changed().unwrap();
        assert_eq!(api.0.borrow().commits, commits);
        assert_eq!(api.0.borrow().count(|e| e.what == "lock allow interfaces [9]"), 4);
        assert!(w.has_pending());
        assert!(w.degraded().unwrap().contains("按之前的网卡继续生效"), "{:?}", w.degraded());
        assert_eq!(w.leak_lock().unwrap().exempt, vec!["Meta"]);
    }

    /// 允许的程序：按程序放行（在锁的子层里）；不存在的等它出现，加不上的单独报告，锁照常生效。
    #[test]
    fn lock_allows_listed_programs() {
        let (api, mut w) = wfp();
        set_nics(&api, Some(two_physical_and_tun()));
        let core = PathBuf::from("C:\\proxy\\mihomo.exe");
        let later = PathBuf::from("C:\\proxy\\sing-box.exe");
        api.0.borrow_mut().missing.insert(later.clone());
        let mut p = lock_policy(&[]);
        p.allow_apps = vec![core.clone(), later.clone()];
        let r = lock_rules(Some(p));
        w.set_rules(r.clone()).unwrap();
        assert_eq!(api.0.borrow().count(|e| e.lock && e.what == "lock allow app C:\\proxy\\mihomo.exe"), 4);
        assert_eq!(api.0.borrow().count(|e| e.what.contains("sing-box")), 0);
        // 仍然不存在：不重装
        let commits = api.0.borrow().commits;
        w.set_rules(r.clone()).unwrap();
        assert_eq!(api.0.borrow().commits, commits);
        assert!(!w.has_pending());
        // 出现后（最多 5 秒后发现）：下一次同步只补它的放行
        api.0.borrow_mut().missing.remove(&later);
        five_seconds_later(&w);
        assert!(w.has_pending());
        let before: Vec<u64> = api.0.borrow().committed.keys().copied().collect();
        w.set_rules(r.clone()).unwrap();
        assert_eq!(api.0.borrow().committed.len(), before.len() + 4);
        assert!(before.iter().all(|id| api.0.borrow().committed.contains_key(id)), "锁原来的过滤器不动");
        assert_eq!(api.0.borrow().count(|e| e.lock && e.what.contains("sing-box")), 4);
        assert!(!w.has_pending());

        // 加不上的程序：锁照常生效，单独报告并重试
        let (api, mut w) = wfp();
        set_nics(&api, Some(two_physical_and_tun()));
        api.0.borrow_mut().fail_lock_add = Some(Box::new(|_, f| matches!(f, Filter::App { .. })));
        w.set_rules(r.clone()).unwrap();
        assert_eq!(api.0.borrow().count(|e| e.what == "lock block all"), 4);
        assert_eq!(api.0.borrow().count(|e| e.what.contains("allow app")), 0);
        assert!(w.leak_lock().unwrap().error.is_none());
        assert!(w.has_pending());
        assert!(w.degraded().unwrap().contains("允许的程序没能放行"), "{:?}", w.degraded());
        api.0.borrow_mut().fail_lock_add = None;
        w.set_rules(r).unwrap();
        assert_eq!(api.0.borrow().count(|e| e.what.contains("allow app")), 8);
        assert!(!w.has_pending() && w.degraded().is_none());
    }

    #[test]
    fn kill_plan_matches() {
        let k = Kill::Global {
            apps: ["c:\\a.exe".to_owned()].into(),
            allowed: ["c:\\vpn.exe".to_owned()].into(),
            policy: BlockAllPolicy { allow_dns: true, ..Default::default() },
        };
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(k.matches(Some("c:\\a.exe"), ip, 53));
        assert!(!k.matches(Some("c:\\vpn.exe"), ip, 443));
        assert!(!k.matches(None, ip, 53));
        assert!(k.matches(None, ip, 443));
    }
}
