//! macOS pf 防火墙后端：全局断网、防泄露锁。
//!
//! - 规则装入 `com.apple/egress-guard` 子锚点（主规则集默认就会评估 `com.apple/*`），不改 `/etc/pf.conf`。
//! - 阻断时用 `pfctl -E` 取得启用令牌，放行时用 `pfctl -X` 归还；pf 原本是否开启都不受影响。
//! - pf 规则不随进程退出自动消失：正常退出、收到 SIGTERM 时会清空；异常退出后由 launchd 重启服务，
//!   启动后第一次同步时用目标规则原子替换残留规则。也可以手动执行 `sudo egress-guard unblock`。
//! - 同一时间只有一个进程拥有锚点：打开时取得 [`PF_LOCK`] 的独占锁（进程退出时系统自动释放），
//!   第二个实例（例如后台服务运行时又用 sudo 运行命令行版本）打不开，不会清掉正在工作的保护。
//! - 「始终阻断 IPv6」且开启了全局断网时，放行期间也装着只针对 IPv6 的规则（见 `pfrules::render_v6`）。
//! - 防泄露锁（见 `leaklock`）开着时，不管阻断还是放行，锚点最前面都装着锁的规则（`pfrules::render_lock`），
//!   后面再接上面两种规则之一（或者什么都不接）。锁住的是全部物理网卡（en0、en1 …，见 `pfrules::lock_interfaces`）；
//!   网卡有增减时按现在的网卡核对一次。与其他规则一样，退出时清空，异常退出后规则留在 pf 里（继续锁着），
//!   服务重启后原子替换。装上锁时清掉这些网卡上 pf 记着的旧连接状态（见 `kill_lock_states`）。
//! - pf 只能按地址/端口/用户过滤，**不能按应用**区分：受控应用由网络扩展负责（见 `mac::firewall`），
//!   例外程序在这里不生效。防泄露锁要放行代理程序时按账户放行（`allow_users`，通常是 root）；
//!   为了让用户知道代理内核以哪个账户运行，这里会查出是哪个程序建了现在连着的 utun 虚拟网卡。
//! - 每次装入规则都记下装了什么、pf 显示成什么样（[`BOARD`]）：界面的「pf 规则」页据此写概览
//!   （见 [`report`]、`pfreport`、`pfstate`），自检据此发现锚点里的规则被其他软件改过。

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use super::paths::PF_LOCK;
use crate::controller::{Firewall, Rules, PF_NOT_APPLIED};
use crate::leaklock::{LeakLockStatus, TunOwner};
use crate::pfreport::{self, ExceptPlan, LockPlan, PfLoaded, PfPlan, PfReport, PfUser};
use crate::pfrules::{self, ANCHOR, LOCK_TABLE};
use crate::pfstate::{Board, Collector, Snapshot};

const PFCTL: &str = "/sbin/pfctl";

/// pfctl 最长运行时间：超过就杀掉，当作失败（不让引擎线程一直卡在一次 pfctl 上）。
const PFCTL_TIMEOUT: Duration = Duration::from_secs(20);

/// 读一份「pf 规则」报告最多用多久（远小于界面等回复的 90 秒，见 `ipc::Client::pf_report`）。
const REPORT_BUDGET: Duration = Duration::from_secs(30);

/// 剩下的时间不到这么多时，后面的读取不再做（在报告里注明）。
const MIN_READ: Duration = Duration::from_millis(500);

pub struct PfFirewall {
    blocked: bool,
    rules: Rules,
    /// `pfctl -E` 返回的启用令牌。
    token: Option<String>,
    /// 已经提示过的限制，避免日志刷屏。
    warned_allow_apps: bool,
    /// set_rules 已经调用过（启动时第一次要同步）。
    synced_once: bool,
    /// 上次同步 pf 规则失败：引擎会定时重试（见 has_pending），直到规则真正装上。
    dirty: bool,
    /// 上次同步、自检失败的原因（`dirty` 时界面上显示，见 `degraded`）。
    last_error: Option<String>,
    /// 本进程上次清空锚点之后没有再装过规则：放行时不必再运行一次 `pfctl -F`。
    /// 启动时为 false（上次异常退出可能留下了规则），第一次放行一定清空一次。
    anchor_empty: bool,
    /// 现在装在 pf 里的防泄露锁覆盖的网卡（没有装锁时为空）。
    lock_ifaces: Vec<String>,
    /// 规则里有锁、但没能装上的原因。
    lock_error: Option<String>,
    /// 现在连着的网卡：被锁住的、不受影响的（界面显示用，每次同步规则、网卡变化时更新）。
    lock_nics: (Vec<String>, Vec<String>),
    /// 建了现在连着的 utun 虚拟网卡的程序（界面用来提示代理内核以哪个账户运行），以及是按哪些 utun 查的：
    /// 系统的网络通知很频繁，utun 没有增减时不重新查（要把所有进程打开的套接字看一遍）。
    tun_owners: (Vec<String>, Vec<TunOwner>),
    /// 装入记录发布在这里（进程里只有一个 PfFirewall，即 [`BOARD`]；测试各用各的）。
    board: &'static Board,
    /// 装入后连续几次没能读回规则（没有比较的依据，见 `check_in_place`）。
    verify_fails: u32,
    /// 还要跳过几次自检才重新装入核对（读回一直失败时逐步拉长间隔）。
    verify_skip: u32,
    /// 锚点的所有权锁，随本对象（进程）存在。
    _lock: std::fs::File,
}

/// 本进程装入规则的记录（同一时间只有一个 [`PfFirewall`]：锚点的独占锁）。
static BOARD: Board = Board::new();

/// 「pf 规则」报告的缓存：同一时间只读一份，其他请求共用。
static COLLECTOR: Collector = Collector::new();

/// 「pf 规则」页要的报告：本工具最近装了什么、pf 现在的情况（运行几次 pfctl 读出来）。
/// 界面打开那一页、点刷新、定时刷新都会要：2 秒内、其间记录没变时共用上一份；
/// 同一时间只读一份，其他请求等它读完、用它的结果；正在装入规则时等装完再读（见 `pfstate`）。
pub fn report() -> PfReport {
    COLLECTOR.report(&BOARD, REPORT_BUDGET, &read_report)
}

/// 按记录读一遍 pf。`deadline` 之前读完：每次 pfctl 最多用剩下的时间，时间不够的读取跳过（记在 errors 里）。
/// 先读要紧的（pf 开没开、主规则集、本工具的规则、放行表），最后读带命中次数的规则。
fn read_report(snap: &Snapshot, deadline: Instant) -> PfReport {
    let loaded = snap.loaded.clone();
    let mut errors = Vec::new();
    let mut read = |args: &[&str]| {
        let left = deadline.saturating_duration_since(Instant::now());
        if left < MIN_READ {
            errors.push(format!("时间不够，没有读取：pfctl {}", args.join(" ")));
            return None;
        }
        match pfctl_with(args, None, left.min(PFCTL_TIMEOUT)) {
            Ok(s) => Some(pfreport::clean_pfctl(&s)),
            Err(e) => {
                errors.push(format!("{e:#}"));
                None
            }
        }
    };
    let info = read(&["-s", "info"]);
    let main = read(&["-s", "rules"]);
    // 和装入后记下的（`PfLoaded::shown`）同样的读法，才能逐行比较有没有被改过
    let rules_now = read(&["-a", ANCHOR, "-s", "rules"]);
    let lock_table = match loaded.as_ref().and_then(|l| l.plan.lock.as_ref()) {
        // 放行名单是空的时候规则里没有这张表，pf 里也就没有
        Some(l) if l.has_table() => read(&["-a", ANCHOR, "-t", LOCK_TABLE, "-T", "show"]).map(|s| pfreport::table_entries(&s)),
        _ => None,
    };
    let rules_verbose = read(&["-a", ANCHOR, "-v", "-s", "rules"]);
    PfReport {
        version: env!("CARGO_PKG_VERSION").into(),
        at: crate::logbuf::now_string(),
        pf_enabled: info.as_deref().and_then(pfrules::pf_enabled),
        anchor_evaluated: main.as_deref().map(pfrules::has_apple_anchor),
        states: info.as_deref().and_then(pfreport::state_count),
        loaded,
        pending_error: snap.error.clone(),
        rules_now,
        rules_verbose,
        lock_table,
        info,
        errors,
        updating: false,
    }
}

/// 取得锚点的独占锁；已被其他进程持有时返回 Ok(None)。
pub(crate) fn try_lock() -> Result<Option<std::fs::File>> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        // /var/run 只有 root 能写；仍然不跟随符号链接
        .custom_flags(libc::O_NOFOLLOW)
        .open(PF_LOCK)
        .with_context(|| format!("无法打开 {PF_LOCK}"))?;
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Some(f));
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(None)
    } else {
        Err(anyhow::Error::new(e).context(format!("无法锁定 {PF_LOCK}")))
    }
}

/// 是否有其他进程（通常是后台服务）正在管理本工具的 pf 锚点。
pub fn anchor_in_use() -> bool {
    matches!(try_lock(), Ok(None))
}

/// 子进程的看门狗：到时间还没结束就杀掉它。[`Watchdog::finish`] 在收尸（wait）之前调用，
/// 之后不会再杀：不会误杀重用了这个进程号的其他进程。
struct Watchdog {
    /// None：还在运行；Some(true)：被看门狗杀掉了；Some(false)：已经正常结束。
    state: Arc<(Mutex<Option<bool>>, Condvar)>,
}

impl Watchdog {
    fn start(pid: u32, timeout: Duration) -> Self {
        let state = Arc::new((Mutex::new(None), Condvar::new()));
        let s = state.clone();
        // 线程开不出来时没有看门狗，照常等 pfctl 结束
        let _ = std::thread::Builder::new().name("pfctl-watchdog".into()).spawn(move || {
            let (lock, cv) = &*s;
            let g = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let (mut g, _) = cv.wait_timeout_while(g, timeout, |st| st.is_none()).unwrap_or_else(PoisonError::into_inner);
            if g.is_none() {
                // SAFETY: 只发信号；进程还没被收尸（见 finish），进程号仍属于它
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                *g = Some(true);
            }
        });
        Self { state }
    }

    /// 子进程的输出已经读完、马上要收尸：之后不再杀。返回它是不是被看门狗杀掉的。
    fn finish(&self) -> bool {
        let (lock, cv) = &*self.state;
        let mut g = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let killed = g.unwrap_or(false);
        *g = Some(killed);
        cv.notify_all();
        killed
    }
}

fn pfctl(args: &[&str], stdin: Option<&str>) -> Result<String> {
    pfctl_with(args, stdin, PFCTL_TIMEOUT)
}

/// 运行 pfctl，最多 `timeout`（到时间杀掉，当作失败）。
fn pfctl_with(args: &[&str], stdin: Option<&str>, timeout: Duration) -> Result<String> {
    #[cfg(test)]
    if let Some(r) = tests::fake_pfctl(args, stdin) {
        return r;
    }
    let mut cmd = Command::new(PFCTL);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = cmd.spawn().context("无法运行 pfctl")?;
    let dog = Watchdog::start(child.id(), timeout);
    // stderr 在另一个线程里读：写规则、读 stdout 的同时，pfctl 的报错输出也一直有人读，不会互相等着
    let mut err_pipe = child.stderr.take();
    let err_reader = std::thread::Builder::new().name("pfctl-stderr".into()).spawn(move || {
        let mut v = Vec::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.read_to_end(&mut v);
        }
        v
    });
    // 写入失败（pfctl 提前退出、被看门狗杀掉）时照样往下走：等它结束，报告 pfctl 自己的输出
    let wrote = match (stdin, child.stdin.take()) {
        (Some(text), Some(mut pipe)) => pipe.write_all(text.as_bytes()),
        _ => Ok(()),
    };
    let mut out = Vec::new();
    if let Some(mut p) = child.stdout.take() {
        let _ = p.read_to_end(&mut out);
    }
    let err = err_reader.ok().and_then(|h| h.join().ok()).unwrap_or_default();
    let killed = dog.finish();
    let status = child.wait().context("pfctl")?;
    let mut text = String::from_utf8_lossy(&out).into_owned();
    text.push_str(&String::from_utf8_lossy(&err));
    if killed {
        let secs = timeout.as_secs_f32();
        let secs = if secs.fract() == 0.0 { format!("{secs:.0}") } else { format!("{secs:.1}") };
        bail!("pfctl {} 超过 {secs} 秒没有结束，已终止", args.join(" "));
    }
    if !status.success() {
        bail!("pfctl {} 失败: {}", args.join(" "), text.trim());
    }
    // pfctl 报告成功、规则却没有全部写进去（不应该发生）：当作失败
    wrote.with_context(|| format!("pfctl {} 失败：规则没有完整写入", args.join(" ")))?;
    Ok(text)
}

/// 清空本工具锚点里的规则（用于退出、放行，以及从异常退出中恢复）。
pub fn flush_anchor() -> Result<()> {
    pfctl(&["-a", ANCHOR, "-F", "rules"], None).map(|_| ())
}

/// pf 主规则集不评估 `com.apple/*`：本工具锚点里的规则（包括原来的阻断规则）都不起作用。
#[derive(Debug)]
struct AnchorNotEvaluated(&'static str);

impl std::fmt::Display for AnchorNotEvaluated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for AnchorNotEvaluated {}

/// 确保主规则集会评估 `com.apple/*` 子锚点；主规则集还没加载（为空）时按 /etc/pf.conf 加载。
/// 已经加载了不含这个锚点的自定义规则集时报告原因（[`AnchorNotEvaluated`]），而不是用 /etc/pf.conf 把它整个替换掉。
fn ensure_main_anchor() -> Result<()> {
    let main = pfctl(&["-s", "rules"], None)?;
    if pfrules::has_apple_anchor(&main) {
        return Ok(());
    }
    if pfrules::has_loaded_rules(&main) {
        return Err(AnchorNotEvaluated(
            "当前加载的 pf 主规则集不包含 anchor \"com.apple/*\"（可能是其他防火墙软件或自定义的规则），\
             无法装入本工具的规则。为避免覆盖它，本工具不会重新加载 /etc/pf.conf；请在该规则集中加入这个锚点",
        )
        .into());
    }
    let conf = std::fs::read_to_string("/etc/pf.conf").unwrap_or_default();
    if !pfrules::has_apple_anchor(&conf) {
        return Err(AnchorNotEvaluated("/etc/pf.conf 中没有 anchor \"com.apple/*\"，无法装入规则（请恢复系统默认的 pf.conf）").into());
    }
    log::info!("pf 主规则集未加载，按 /etc/pf.conf 加载");
    pfctl(&["-f", "/etc/pf.conf"], None)?;
    Ok(())
}

impl PfFirewall {
    /// 打开 pf 后端。`start_blocked`：启动时先阻断，第一次同步直接装入阻断规则，
    /// 不会先按「放行」同步一次再阻断。
    pub fn open(start_blocked: bool) -> Result<Self> {
        if unsafe { libc::geteuid() } != 0 {
            bail!("pf 需要 root 权限：请安装后台服务，或用 sudo 运行命令行版本");
        }
        // 先取得锚点的所有权，再做任何 pfctl 操作。更新后台服务时旧进程可能还在清理退出，稍等几秒
        let mut lock = try_lock()?;
        for _ in 0..50 {
            if lock.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
            lock = try_lock()?;
        }
        let Some(lock) = lock else {
            bail!("另一个 egress-guard 实例（通常是后台服务）正在管理 pf 规则；同一时间只能运行一个实例");
        };
        ensure_main_anchor()?;
        // 上次异常退出可能留下规则：不先清空，第一次同步时用目标规则原子替换（失败时保留原规则）
        Ok(Self {
            blocked: start_blocked,
            rules: Rules::default(),
            token: None,
            warned_allow_apps: false,
            synced_once: false,
            dirty: false,
            last_error: None,
            anchor_empty: false,
            lock_ifaces: Vec::new(),
            lock_error: None,
            lock_nics: Default::default(),
            tun_owners: Default::default(),
            board: &BOARD,
            verify_fails: 0,
            verify_skip: 0,
            _lock: lock,
        })
    }

    fn warn_limits(&mut self) {
        let apps = self.rules.block_all.as_ref().is_some_and(|p| !p.allow_apps.is_empty())
            || self.rules.leak_lock.as_ref().is_some_and(|l| !l.allow_apps.is_empty());
        if apps && !self.warned_allow_apps {
            self.warned_allow_apps = true;
            log::warn!("macOS pf 不能按程序放行：例外程序、防泄露锁的放行程序不生效，请改用地址（如 VPN 服务器 IP），防泄露锁还可以按账户放行");
        }
    }

    fn enable(&mut self) -> Result<()> {
        if self.token.is_none() {
            let out = pfctl(&["-E"], None)?;
            self.token = pfrules::parse_token(&out);
            if self.token.is_none() {
                log::warn!("pfctl -E 没有返回令牌，退出时不会关闭 pf: {}", out.trim());
            }
        }
        Ok(())
    }

    fn release(&mut self) {
        if let Some(t) = self.token.take() {
            if let Err(e) = pfctl(&["-X", &t], None) {
                log::warn!("{e:#}");
            }
        }
    }

    /// 让 pf 中的规则与当前状态一致；失败时记下，稍后重试。
    fn sync(&mut self) -> Result<()> {
        // 装入期间（规则可能已经写进 pf、记录还没更新）读报告的等它装完（见 pfstate）
        self.board.begin();
        let r = self.sync_inner();
        self.dirty = r.is_err();
        self.last_error = r.as_ref().err().map(|e| format!("{e:#}"));
        self.board.finish(self.last_error.clone());
        // 锁没装上的原因留给界面；装上了（或者没开锁）就清掉
        self.lock_error = match (&r, self.rules.leak_lock.is_some()) {
            (Err(e), true) => Some(format!("pf 规则没有装上：{e:#}")),
            _ => None,
        };
        // 规则变了（例如刚开锁）：建了虚拟网卡的程序重新查一遍
        self.tun_owners = Default::default();
        self.refresh_nics();
        r
    }

    /// 防泄露锁现在应该覆盖的网卡（没开锁时为空）。
    fn wanted_lock_ifaces(&self) -> Vec<String> {
        if self.rules.leak_lock.is_none() {
            return Vec::new();
        }
        let present = present_interfaces();
        let names: Vec<String> = present.iter().map(|i| i.name.clone()).collect();
        let internal: Vec<String> = present.iter().filter(|i| i.internal).map(|i| i.name.clone()).collect();
        pfrules::lock_interfaces(&names, &internal)
    }

    /// 更新界面上显示的网卡：现在连着（有可用地址）的网卡里，哪些被锁住、哪些不受影响。
    fn refresh_nics(&mut self) {
        let (mut locked, mut exempt) = (Vec::new(), Vec::new());
        if !self.lock_ifaces.is_empty() {
            for a in crate::leaktest::ifaces::adapters() {
                if !a.addrs.iter().any(usable) {
                    continue;
                }
                if self.lock_ifaces.contains(&a.name) {
                    locked.push(a.name);
                } else {
                    exempt.push(a.name);
                }
            }
            locked.sort();
            exempt.sort();
        }
        let utuns: Vec<String> = exempt.iter().filter(|n| n.starts_with("utun")).cloned().collect();
        if utuns != self.tun_owners.0 {
            let owners = if utuns.is_empty() { Vec::new() } else { tun_owners(&utuns) };
            self.tun_owners = (utuns, owners);
        }
        self.lock_nics = (locked, exempt);
    }

    fn sync_inner(&mut self) -> Result<()> {
        // 锁的规则排在最前面：物理网卡上的流量在这一段就有了结果，其他网卡的流量由后面的规则决定
        let ifaces = self.wanted_lock_ifaces();
        let mut text = String::new();
        let mut what: Vec<String> = Vec::new();
        // 装了哪几部分、各自放行什么（「pf 规则」页讲解用）
        let mut plan = PfPlan::default();
        if let Some(l) = &self.rules.leak_lock {
            let (users, unknown) = resolve_users(&l.allow_users);
            let uids: Vec<u32> = users.iter().map(|u| u.uid).collect();
            // 「始终阻断 IPv6」时放行的账户只放行 IPv4
            text = pfrules::render_lock(l, &ifaces, &uids, !self.rules.block_ipv6);
            what.push(format!("防泄露锁（{}）", l.summary()));
            if !text.is_empty() {
                plan.lock = Some(LockPlan::new(l, &ifaces, users, self.rules.block_ipv6, unknown));
            }
        }
        match (self.rules.block_all.as_ref(), self.blocked) {
            (Some(policy), true) => {
                text.push_str(&pfrules::render(policy));
                what.push(format!("全局断网（{}）", pfrules::summary(policy)));
                plan.block_all = Some(ExceptPlan::new(policy, true, false));
            }
            // 放行期间「始终阻断 IPv6」：只装 IPv6 的规则
            (Some(policy), false) if self.rules.block_ipv6 => {
                text.push_str(&pfrules::render_v6(policy, self.rules.v6_probe));
                what.push(format!("始终阻断 IPv6（{}）", pfrules::summary(policy)));
                plan.v6_only = Some(ExceptPlan::new(policy, self.rules.v6_probe, true));
            }
            _ => {}
        }
        if text.is_empty() {
            // 没有全局断网规则、也没开锁时，每次阻断、放行都会走到这里：锚点已经是空的就不再运行 pfctl
            if !self.anchor_empty {
                flush_anchor()?;
                self.anchor_empty = true;
                self.record(String::new(), PfPlan::default(), Ok(String::new()));
            }
            if !self.lock_ifaces.is_empty() {
                log::info!("防泄露锁已解除");
                self.lock_ifaces.clear();
            }
            self.release();
            return Ok(());
        }
        log::debug!("装入 pf 规则:\n{text}");
        // 主规则集不再评估 com.apple/*（其他软件换了规则集）时锚点里的规则不起作用：报告失败、稍后重试，
        // 而不是当作已经生效（主规则集被清空时按 /etc/pf.conf 重新加载）
        ensure_main_anchor()?;
        // 先装规则再启用，避免 pf 已启用但规则还没到位的空档。整份规则一次替换：
        // 失败时原来的规则（包括原来的锁）保持不变
        self.anchor_empty = false;
        pfctl(&["-a", ANCHOR, "-f", "-"], Some(&text))?;
        // 规则换上了：先启用 pf、清掉旧的连接状态，保护马上生效；再读回来记下 pf 显示的样子
        // （「pf 规则」页写概览、自检看有没有被改过）。读回慢、读回失败都不耽误前面两步
        let enabled = self.enable();
        if enabled.is_ok() && self.lock_ifaces != ifaces {
            if ifaces.is_empty() {
                log::info!("防泄露锁已解除");
            } else {
                log::info!("防泄露锁覆盖的网卡：{}", ifaces.join("、"));
                // 刚装上锁（服务启动、刚打开锁）：清掉这些网卡上 pf 记着的旧连接状态（见 kill_lock_states）
                if self.lock_ifaces.is_empty() {
                    kill_lock_states(&ifaces);
                }
            }
            self.lock_ifaces = ifaces;
        }
        let shown = match &enabled {
            Ok(()) => pfctl(&["-a", ANCHOR, "-s", "rules"], None).map(|s| pfreport::clean_pfctl(&s)).map_err(|e| format!("{e:#}")),
            Err(e) => Err(format!("pf 没有启用：{e:#}")),
        };
        self.record(text, plan, shown);
        enabled?;
        log::info!("pf 规则已生效：{}", what.join("；"));
        Ok(())
    }

    /// 记下刚装进锚点的规则。`shown`：装好后 pf 显示的规则，或者没读到的原因。
    /// 没读到时规则已经装上，只是没有比较的依据：自检会重新装入并核对，一直读不到时逐步拉长间隔
    /// （每次自检 15 秒；之后隔 30 秒、1 分钟、2 分钟 … 最长 5 分钟），不反复重装。
    fn record(&mut self, text: String, plan: PfPlan, shown: std::result::Result<String, String>) {
        match &shown {
            Ok(_) => (self.verify_fails, self.verify_skip) = (0, 0),
            Err(e) => {
                self.verify_fails += 1;
                self.verify_skip = verify_skip(self.verify_fails);
                log::warn!("pf 规则已装入，但没能读回核对（{e}）：自检时重新装入并核对");
            }
        }
        let (shown, verify_error) = match shown {
            Ok(s) => (Some(s), None),
            Err(e) => (None, Some(e)),
        };
        self.board.record(PfLoaded { at: crate::logbuf::now_string(), text, plan, shown, verify_error });
    }
}

/// 装入后连续 `fails` 次没能读回规则：再重新装入核对之前要跳过几次自检。
fn verify_skip(fails: u32) -> u32 {
    (1u32 << fails.saturating_sub(1).min(5)).saturating_sub(1).min(19)
}

impl PfFirewall {
    /// 定时自检的检查部分：pf 有没有被关掉（重新启用）、主规则集还评估不评估 `com.apple/*`、
    /// 本工具的锚点里规则还在不在（不在就重新装入）。
    fn check_in_place(&mut self) -> Result<()> {
        let info = pfctl(&["-s", "info"], None)?;
        if pfrules::pf_enabled(&info) == Some(false) {
            log::warn!("pf 被关掉了（其他软件或手动执行了 pfctl -d），重新启用");
            // 关掉 pf 时系统收回了全部启用令牌
            self.token = None;
            self.enable()?;
        }
        ensure_main_anchor()?;
        let ours = pfctl(&["-a", ANCHOR, "-s", "rules"], None)?;
        if !pfrules::has_loaded_rules(&ours) {
            log::warn!("本工具的 pf 规则不见了（可能被其他软件清掉），重新装入");
            return self.sync();
        }
        match self.board.shown() {
            // 规则还在，却和刚装好时 pf 显示的不一样：锚点里的规则被换过（只有本进程往里装，见 PF_LOCK）
            Some(shown) if !pfreport::same_rules(&shown, &ours) => {
                log::warn!("本工具的 pf 规则被改过（和装入时不一样，可能是其他软件改的），重新装入");
                self.sync()
            }
            Some(_) => Ok(()),
            // 装入后没能读回来，没有比较的依据：不能把现在读到的当成正确的，重新装入已知的规则、马上读回来
            None if self.verify_skip > 0 => {
                self.verify_skip -= 1;
                Ok(())
            }
            None => {
                log::warn!("本工具的 pf 规则装入后没有核对过，重新装入并核对");
                self.sync()
            }
        }
    }
}

/// 清掉锁住的网卡上 pf 记着的连接状态（按这些网卡的地址和网段清，VPN / TUN 虚拟网卡、回环上的不动）。
///
/// 0.9.18 及更早的版本放行账户（root）的 TCP 时会记状态。网卡突然断开、换网、代理内核重启时连接来不及收尾，
/// 状态以「已建立」留 24 小时；同一服务器、同一端口的新连接用到它占着的本地端口时握手包会被丢掉
/// （见 `pfrules::render_lock`）。现在的锁规则不再给这些 TCP 记状态，装上锁时把留下的清掉。
/// 清掉之后，放行的连接照样按规则放行，不会断开；名单外的、开锁前就连着的连接本来就该被锁住。
/// pf 的状态不绑网卡，只能按地址清（见 `pfrules::kill_state_args`）。失败只记日志：不影响锁本身。
fn kill_lock_states(ifaces: &[String]) {
    let mut killed = 0;
    for args in pfrules::kill_state_args(&iface_nets(ifaces)) {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match pfctl(&args, None) {
            Ok(out) => killed += pfrules::parse_killed(&out),
            Err(e) => log::warn!("清理物理网卡上的 pf 连接状态失败: {e:#}"),
        }
    }
    if killed > 0 {
        log::info!("防泄露锁：清掉了物理网卡上 {killed} 条旧的连接状态");
    }
}

/// 这些网卡上的 IPv4 / IPv6 地址和前缀长度（读不到子网掩码时前缀为 0，由调用方按单个地址处理）。
fn iface_nets(names: &[String]) -> Vec<ipnet::IpNet> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let mut out = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs 分配的链表在 freeifaddrs 之前一直有效；子网掩码只读到它自己的 sa_len 为止
    // （macOS 上掩码的 sockaddr 常被截短，末尾的 0 字节不存）。
    unsafe {
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut p = ifap;
        while !p.is_null() {
            let i = &*p;
            p = i.ifa_next;
            if i.ifa_name.is_null() || i.ifa_addr.is_null() {
                continue;
            }
            let name = std::ffi::CStr::from_ptr(i.ifa_name).to_string_lossy();
            if !names.iter().any(|n| *n == name) {
                continue;
            }
            // 地址，以及掩码里地址字节的起始位置和长度（sockaddr_in 从第 4 字节起，sockaddr_in6 从第 8 字节起）
            let (ip, off, size) = match (*i.ifa_addr).sa_family as libc::c_int {
                libc::AF_INET => {
                    let sa = &*(i.ifa_addr as *const libc::sockaddr_in);
                    (IpAddr::V4(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr))), 4, 4)
                }
                libc::AF_INET6 => {
                    let sa = &*(i.ifa_addr as *const libc::sockaddr_in6);
                    (IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)), 8, 16)
                }
                _ => continue,
            };
            let mut prefix = 0u8;
            if !i.ifa_netmask.is_null() {
                let len = (*i.ifa_netmask).sa_len as usize;
                let base = i.ifa_netmask as *const u8;
                for k in off..(off + size).min(len) {
                    let b = *base.add(k);
                    prefix += b.leading_ones() as u8;
                    if b != 0xff {
                        break;
                    }
                }
            }
            if let Ok(net) = ipnet::IpNet::new(ip, prefix) {
                out.push(net);
            }
        }
        libc::freeifaddrs(ifap);
    }
    out
}

/// 把放行账户（账户名或 uid）查成 uid（带上账户名），去重；第二项是系统里没有的账户名。
/// 没有的跳过并记到日志里：规则照样装上（其余的照常放行），而不是因为一个写错的名字让整把锁装不上。
fn resolve_users(users: &[String]) -> (Vec<PfUser>, Vec<String>) {
    let mut out: Vec<PfUser> = Vec::new();
    let mut unknown = Vec::new();
    for u in users {
        let uid = match u.parse::<u32>() {
            Ok(n) => Some(n),
            Err(_) => uid_of(u),
        };
        match uid {
            Some(n) if !out.iter().any(|x| x.uid == n) => out.push(PfUser { name: user_name(n), uid: n }),
            Some(_) => {}
            None => {
                log::warn!("防泄露锁：系统里没有账户 {u:?}，没有放行它");
                unknown.push(u.clone());
            }
        }
    }
    (out, unknown)
}

fn uid_of(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: 缓冲区的长度如实传入；只读取返回的 pw_uid。
    let rc = unsafe { libc::getpwnam_r(name.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut found) };
    (rc == 0 && !found.is_null()).then_some(pw.pw_uid)
}

fn user_name(uid: u32) -> String {
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: 同上；pw_name 指向 buf，在 buf 释放前复制出来。
    unsafe {
        if libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found) == 0 && !found.is_null() && !pw.pw_name.is_null() {
            return std::ffi::CStr::from_ptr(pw.pw_name).to_string_lossy().into_owned();
        }
    }
    uid.to_string()
}

/// 建了这些 utun 虚拟网卡的程序和运行它们的账户（按网卡名排序、去重）。
fn tun_owners(utuns: &[String]) -> Vec<TunOwner> {
    let mut out: Vec<TunOwner> = Vec::new();
    for (iface, pid) in super::procs::utun_owners() {
        if !utuns.contains(&iface) {
            continue;
        }
        let Some(uid) = super::procs::process_uid(pid) else { continue };
        let owner = TunOwner {
            iface,
            program: super::procs::process_image_path(pid).unwrap_or_default(),
            user: user_name(uid),
            uid,
        };
        if !out.contains(&owner) {
            out.push(owner);
        }
    }
    out.sort_by(|a, b| (&a.iface, &a.program).cmp(&(&b.iface, &b.program)));
    out
}

/// 地址能不能承载流量（不是链路本地、未指定地址）：只有 fe80:: 的系统网卡不算连着。
fn usable(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => !v.is_link_local() && !v.is_unspecified(),
        std::net::IpAddr::V6(v) => (v.segments()[0] & 0xffc0) != 0xfe80 && !v.is_unspecified(),
    }
}

/// 系统里的一块网卡。
struct Iface {
    name: String,
    /// 带 T2 芯片的 Mac 上连着芯片的内部网卡（见 [`T2_MAC`]）。
    internal: bool,
}

/// 带 T2 芯片的 Mac（2018–2020 年的 Intel 机型）上，主机与 T2 芯片之间有一块内部网卡，名字也是 en 加数字，
/// 主机这一侧的 MAC 地址固定是这个。触控 ID、触控栏等靠它和芯片通信（只用链路本地地址，到不了外网），不能锁。
const T2_MAC: [u8; 6] = [0xac, 0xde, 0x48, 0x00, 0x11, 0x22];

/// 系统里现在有的全部网卡（包括没有地址、没有启用的）。列不出来时返回空列表：
/// 锁照样覆盖预设的 en0 … en15。
fn present_interfaces() -> Vec<Iface> {
    let mut out: Vec<Iface> = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs 分配的链表在 freeifaddrs 之前一直有效；只读取其中的名称和 AF_LINK 地址。
    unsafe {
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut p = ifap;
        while !p.is_null() {
            let i = &*p;
            p = i.ifa_next;
            if i.ifa_name.is_null() {
                continue;
            }
            let name = std::ffi::CStr::from_ptr(i.ifa_name).to_string_lossy().into_owned();
            let mut internal = false;
            if !i.ifa_addr.is_null() && (*i.ifa_addr).sa_family as libc::c_int == libc::AF_LINK {
                // sockaddr_dl：sdl_data 里先是网卡名（sdl_nlen 字节），后面是硬件地址（sdl_alen 字节）
                let dl = &*(i.ifa_addr as *const libc::sockaddr_dl);
                let (nlen, alen) = (dl.sdl_nlen as usize, dl.sdl_alen as usize);
                let data = std::ptr::addr_of!(dl.sdl_data) as *const u8;
                let offset = data as usize - (dl as *const libc::sockaddr_dl as usize);
                if alen == T2_MAC.len() && offset + nlen + alen <= dl.sdl_len as usize {
                    internal = std::slice::from_raw_parts(data.add(nlen), alen) == T2_MAC;
                }
            }
            match out.iter_mut().find(|x| x.name == name) {
                Some(x) => x.internal |= internal,
                None => out.push(Iface { name, internal }),
            }
        }
        libc::freeifaddrs(ifap);
    }
    out
}

impl PfFirewall {
    /// 切换阻断状态。规则装上之后才改 `blocked`：失败时仍报告原来的状态（控制器会重试这次切换），
    /// 不会让界面先显示目标状态。
    fn set_blocked(&mut self, blocked: bool) -> Result<()> {
        // 还没收到规则：只记下状态，第一次 set_rules 按它装入（避免用空规则同步一次）
        if !self.synced_once {
            self.blocked = blocked;
            return Ok(());
        }
        // 已经是这个状态、上次同步也成功了：不用再运行 pfctl（控制器重新提交同一个决定时会走到这里）
        if blocked == self.blocked && !self.dirty {
            return Ok(());
        }
        let before = self.blocked;
        self.blocked = blocked;
        let r = self.sync();
        match r {
            // 放行时主规则集不评估本工具的锚点（其他软件换了规则集）：锚点里原来的阻断规则本来就不起作用，
            // 放行已经是事实（网络扩展也要跟着放行）。锚点里的锁、IPv6 规则没装上：`dirty` 让引擎继续重试，
            // `degraded` 在界面上提示
            Err(e) if !blocked && e.downcast_ref::<AnchorNotEvaluated>().is_some() => {
                log::warn!("pf 规则没有生效，按已放行处理: {e:#}");
                Ok(())
            }
            Err(e) => {
                self.blocked = before;
                Err(e)
            }
            Ok(()) => Ok(()),
        }
    }
}

impl Firewall for PfFirewall {
    fn block(&mut self) -> Result<()> {
        self.set_blocked(true)
    }

    fn unblock(&mut self) -> Result<()> {
        self.set_blocked(false)
    }

    fn is_blocked(&self) -> bool {
        self.blocked
    }

    fn set_rules(&mut self, rules: Rules) -> Result<()> {
        let changed = rules.block_all != self.rules.block_all
            || rules.block_ipv6 != self.rules.block_ipv6
            || rules.v6_probe != self.rules.v6_probe
            || rules.leak_lock != self.rules.leak_lock;
        // 第一次设置规则时（启动）也同步一次：「始终阻断 IPv6」、防泄露锁在放行状态下也要生效
        let first = !self.synced_once;
        self.synced_once = true;
        self.rules = rules;
        self.warn_limits();
        if changed || first || self.dirty {
            self.sync()?;
        }
        Ok(())
    }

    fn has_pending(&self) -> bool {
        self.dirty
    }

    /// 网卡有增减：出现了锁还没覆盖的物理网卡（编号超出预设范围的）时重新装一次规则；
    /// 否则只更新界面上显示的网卡。
    fn network_changed(&mut self) -> Result<()> {
        if self.rules.leak_lock.is_none() || !self.synced_once {
            return Ok(());
        }
        if self.dirty || self.wanted_lock_ifaces() != self.lock_ifaces {
            return self.sync();
        }
        self.refresh_nics();
        Ok(())
    }

    /// 锚点里有规则时（阻断、始终阻断 IPv6、防泄露锁）才查；正在重试同步时不查（重试会重新装入）。
    fn health_check(&mut self) -> Result<()> {
        if self.anchor_empty || !self.synced_once || self.dirty {
            return Ok(());
        }
        let r = self.check_in_place();
        if let Err(e) = &r {
            self.dirty = true;
            self.last_error = Some(format!("{e:#}"));
            self.board.set_error(self.last_error.clone());
            if self.rules.leak_lock.is_some() && self.lock_error.is_none() {
                self.lock_error = Some(format!("pf 规则没有生效：{e:#}"));
            }
        }
        r
    }

    fn leak_lock(&self) -> Option<LeakLockStatus> {
        self.rules.leak_lock.as_ref()?;
        let error = match &self.lock_error {
            Some(e) => Some(e.clone()),
            None if self.lock_ifaces.is_empty() => Some("规则还没有装上".to_owned()),
            None => None,
        };
        let (locked, exempt) = if error.is_none() { self.lock_nics.clone() } else { Default::default() };
        let tun_owners = if error.is_none() { self.tun_owners.1.clone() } else { Vec::new() };
        Some(LeakLockStatus { locked, exempt, error, tun_owners })
    }

    fn per_app(&self) -> bool {
        false
    }

    /// pf 规则没装上、或者自检发现不起作用：引擎每 5 秒重试，其间界面不能只显示「已阻断」「已放行」。
    fn degraded(&self) -> Option<String> {
        let e = self.last_error.as_deref().filter(|_| self.dirty)?;
        Some(format!("{PF_NOT_APPLIED}，每 5 秒自动重试：{e}"))
    }
}

impl Drop for PfFirewall {
    fn drop(&mut self) {
        // 引擎 panic 展开时不清理：阻断规则、防泄露锁留在 pf 里继续生效，服务被 launchd 重启后原子替换
        if std::thread::panicking() {
            log::error!("引擎异常退出，pf 规则保持不变");
            return;
        }
        if let Err(e) = flush_anchor() {
            log::error!("清空 pf 规则失败: {e:#}");
        }
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockall::BlockAllPolicy;
    use crate::leaklock::LeakLockPolicy;
    use std::cell::RefCell;

    /// 模拟的 pfctl：记下运行过什么，锚点里现在是什么规则，读锚点规则时要不要失败。
    #[derive(Default)]
    struct Sim {
        /// 依次运行过的 pfctl（参数用空格连起来）。
        ops: Vec<String>,
        /// 锚点里现在的规则（pf 显示的样子：只有规则行）。
        anchor: String,
        /// 接下来几次读锚点的规则（`-a … -s rules`）失败。
        read_fails: u32,
        /// 写规则之后的第一次读锚点（装入后的读回）一律失败；自检自己读锚点不受影响。
        fail_read_back: bool,
        /// 刚写过规则、还没读过锚点。
        wrote: bool,
    }

    thread_local! {
        static SIM: RefCell<Option<Sim>> = const { RefCell::new(None) };
    }

    /// 测试里代替 pfctl（本线程装了模拟时）；没装模拟的测试照常运行 pfctl。
    pub(super) fn fake_pfctl(args: &[&str], stdin: Option<&str>) -> Option<Result<String>> {
        SIM.with(|s| {
            let mut s = s.borrow_mut();
            let sim = s.as_mut()?;
            sim.ops.push(args.join(" "));
            Some(match args {
                ["-s", "rules"] => Ok("anchor \"com.apple/*\" all\n".into()),
                ["-s", "info"] => Ok("Status: Enabled for 0 days 00:01:00\n".into()),
                ["-E"] => Ok("Token : 42\n".into()),
                ["-X", _] => Ok(String::new()),
                ["-a", _, "-f", "-"] => {
                    sim.anchor = stdin.unwrap_or_default().lines().filter(|l| pfrules::is_rule_line(l.trim())).map(|l| format!("{l}\n")).collect();
                    sim.wrote = true;
                    Ok(String::new())
                }
                ["-a", _, "-s", "rules"] => {
                    let read_back = std::mem::take(&mut sim.wrote);
                    if sim.read_fails > 0 || (read_back && sim.fail_read_back) {
                        sim.read_fails = sim.read_fails.saturating_sub(1);
                        Err(anyhow::anyhow!("读取失败（模拟）"))
                    } else {
                        Ok(sim.anchor.clone())
                    }
                }
                ["-a", _, "-F", "rules"] => {
                    sim.anchor.clear();
                    Ok(String::new())
                }
                a if a.contains(&"-k") => Ok(String::new()),
                other => panic!("模拟里没有这个 pfctl 调用：{other:?}"),
            })
        })
    }

    fn sim<R>(f: impl FnOnce(&mut Sim) -> R) -> R {
        SIM.with(|s| f(s.borrow_mut().as_mut().expect("没有装模拟")))
    }

    /// 装上模拟，测试结束时撤下。要在防火墙之前声明：防火墙先丢弃，退出时清空锚点也走模拟。
    struct Installed;

    impl Drop for Installed {
        fn drop(&mut self) {
            SIM.with(|s| *s.borrow_mut() = None);
        }
    }

    fn install() -> Installed {
        SIM.with(|s| *s.borrow_mut() = Some(Sim::default()));
        Installed
    }

    fn firewall() -> PfFirewall {
        PfFirewall {
            blocked: false,
            rules: Rules::default(),
            token: None,
            warned_allow_apps: false,
            synced_once: false,
            dirty: false,
            last_error: None,
            anchor_empty: false,
            lock_ifaces: Vec::new(),
            lock_error: None,
            lock_nics: Default::default(),
            tun_owners: Default::default(),
            board: Box::leak(Box::new(Board::new())),
            verify_fails: 0,
            verify_skip: 0,
            _lock: std::fs::File::open("/dev/null").unwrap(),
        }
    }

    fn lock_rules() -> Rules {
        Rules {
            leak_lock: Some(LeakLockPolicy { allow_remote: vec!["192.0.2.44/32".parse().unwrap()], ..Default::default() }),
            block_all: Some(BlockAllPolicy::default()),
            ..Default::default()
        }
    }

    fn writes() -> usize {
        sim(|s| s.ops.iter().filter(|o| o.ends_with("-f -")).count())
    }

    /// 写进规则以后先启用 pf、清旧连接状态，最后才读回来记下（读回慢、失败不耽误保护生效）（审查 02）。
    #[test]
    fn rules_are_enabled_before_they_are_read_back() {
        let _sim = install();
        let mut fw = firewall();
        fw.set_rules(lock_rules()).unwrap();
        let ops = sim(|s| s.ops.clone());
        let at = |f: &dyn Fn(&str) -> bool| ops.iter().position(|o| f(o));
        let write = at(&|o| o.ends_with("-f -")).expect("写规则");
        let enable = at(&|o| o == "-E").expect("启用 pf");
        let read = ops.iter().rposition(|o| o.starts_with("-a") && o.ends_with("-s rules")).expect("读回");
        assert!(write < enable && enable < read, "{ops:?}");
        if let Some(kill) = at(&|o| o.starts_with("-k")) {
            assert!(enable < kill && kill < read, "{ops:?}");
        }
        let snap = fw.board.snapshot();
        assert!(!snap.loading && snap.error.is_none());
        assert_eq!(snap.loaded.and_then(|l| l.shown), Some(sim(|s| s.anchor.clone())));
    }

    /// 装入后没能读回：规则照样生效，记录里说没核对；自检重新装入已知的规则并核对，之后能认出规则被改（审查 03）。
    #[test]
    fn rules_that_could_not_be_read_back_are_reloaded_and_verified() {
        let _sim = install();
        let mut fw = firewall();
        sim(|s| s.read_fails = 1);
        fw.set_rules(lock_rules()).unwrap();
        assert!(!fw.has_pending(), "规则已经装上");
        let loaded = fw.board.snapshot().loaded.unwrap();
        assert!(loaded.shown.is_none() && loaded.verify_error.as_deref().is_some_and(|e| e.contains("读取失败")), "{loaded:?}");
        let expected = sim(|s| s.anchor.clone());
        // 只剩一部分规则：没有比较的依据，也不能当成正常
        sim(|s| s.anchor = "block drop in quick all\n".into());
        fw.health_check().unwrap();
        assert_eq!(sim(|s| s.anchor.clone()), expected, "重新装入了已知的规则");
        assert!(fw.board.shown().is_some(), "这次读回来了");
        // 之后再被改，自检认得出来
        sim(|s| s.anchor = "block drop in quick all\n".into());
        fw.health_check().unwrap();
        assert_eq!(sim(|s| s.anchor.clone()), expected);
    }

    /// 读回一直失败：重新装入的间隔逐步拉长，不是每次自检都重装；恢复后照常核对（审查 03）。
    #[test]
    fn repeated_read_back_failures_back_off() {
        let _sim = install();
        let mut fw = firewall();
        sim(|s| s.fail_read_back = true);
        fw.set_rules(lock_rules()).unwrap();
        let mut reloads = Vec::new();
        for _ in 0..16 {
            let before = writes();
            fw.health_check().unwrap();
            reloads.push(writes() - before);
        }
        assert_eq!(reloads, [1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
        assert_eq!((1..=8).map(verify_skip).collect::<Vec<_>>(), [0, 1, 3, 7, 15, 19, 19, 19]);
        // 读得回来了：下一次重装时核对上，之后不再重装
        sim(|s| s.fail_read_back = false);
        let before = writes();
        while writes() == before {
            fw.health_check().unwrap();
        }
        assert!(fw.board.shown().is_some() && fw.verify_fails == 0);
        let before = writes();
        for _ in 0..5 {
            fw.health_check().unwrap();
        }
        assert_eq!(writes(), before);
    }

    /// 装入的过程中发布的记录标着「正在装入」，装完版本号变了：读报告的据此等待、重读（审查 06，见 pfstate 的测试）。
    #[test]
    fn loads_are_published_with_versions() {
        let _sim = install();
        let mut fw = firewall();
        fw.set_rules(lock_rules()).unwrap();
        let first = fw.board.snapshot();
        assert!(!first.loading);
        // 更新失败也换版本（缓存的报告作废）
        let mut rules = lock_rules();
        rules.block_all = None;
        sim(|s| s.read_fails = 0);
        fw.set_rules(rules).unwrap();
        assert!(fw.board.snapshot().version > first.version);
    }
}
