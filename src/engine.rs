//! 后台引擎：在独立线程中运行事件循环（定时检测、网络变化、配置变更、退出）。
//! 命令行和图形界面共用。

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};

use crate::config::Config;
use crate::controller::{Controller, DryRunFirewall, Egress, Firewall};
use crate::discovery::{self, ExtraApp, Found, PendingChild, WatchSettings};
use crate::egress::Detectors;
use crate::leaklock::LeakLockStatus;
use crate::leaktest::ifaces::Adapter;
use crate::netstate::{self, Snapshot};
use crate::{logbuf, vpn};

/// 阻断规则同步失败后的重试间隔。
const RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// 检测失败后第一次重试的间隔：之后每失败一次加倍（5、10、20、40 秒……），不超过检测间隔。
const DETECT_RETRY: Duration = Duration::from_secs(5);

/// 定时自检拦截规则（例如 macOS 上 pf 有没有被其他软件关掉、规则还在不在）的间隔。
const HEALTH_INTERVAL: Duration = Duration::from_secs(15);

/// 规则推送给 macOS 网络扩展之后，过了确认的宽限时间（`filterfeed::ACK_GRACE`）再看一次状态：
/// 扩展一直没确认时界面上才会出现提示（没有别的事件时引擎不会自己刷新状态）。
const ACK_RECHECK: Duration = Duration::from_millis(3200);

/// 「没有实际变化、已忽略」的系统网络通知最多每隔这么久在日志里汇总一次（第一次立即记）。
const IGNORED_LOG_INTERVAL: Duration = Duration::from_secs(600);

/// 读取当前网络状态（网卡地址、路由表、去公网的源地址），用来判断系统通知是不是真的变了。
/// 参数是刚列出的网卡（列不出时为 None）。测试里可以换成假的。
pub type StateFn = Arc<dyn Fn(Option<&[Adapter]>) -> Option<Snapshot> + Send + Sync>;

/// 发给引擎的事件。
pub enum Event {
    /// 网卡/地址/路由发生变化。
    NetworkChanged,
    /// 立即检测一次出口 IP。
    CheckNow,
    /// 应用新配置。
    /// 应用新配置；第二项是保存时分配的配置版本（单调递增），应用后写入 [`Status::config_version`]。
    Reconfigure(Box<Config>, u64),
    /// 退出（移除全部阻断规则）。
    Shutdown,
    /// 内部：检测线程返回结果。
    Detected { generation: u64, result: Result<Egress> },
    /// 内部：网卡发生变化（VPN 守护用）。
    Adapters(Vec<Adapter>),
    /// 内部：自动识别到的关联程序（以及等待确认的浏览器）发生变化。
    ExtraApps(Found),
    /// 清空子进程识别记录。
    ClearLearned,
    /// 用户确认一并阻断这个识别到的浏览器。
    ConfirmChild(PathBuf),
    /// 只刷新状态（例如 macOS 网络扩展连上或断开）。
    Refresh,
    /// 后台服务启动时设定配置版本的起点（见 `daemon::run`）：不改配置，只改 [`Status::config_version`]。
    ConfigVersion(u64),
}

/// 引擎对外报告的状态快照。macOS 上由后台服务通过本地套接字发给界面。
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Status {
    /// 最近一次检测到的出口 IP。
    pub egress_ip: Option<IpAddr>,
    /// 该 IP 是否命中白名单。
    pub whitelisted: Option<bool>,
    /// 与出口 IP 不同的 IPv6 出口（检测 IPv6 出口、且本机能直连 IPv6 时）。
    pub egress_v6: Option<IpAddr>,
    /// IPv6 出口是否命中白名单。
    pub v6_whitelisted: Option<bool>,
    /// 当前是否处于阻断状态。
    pub blocked: bool,
    /// 阻断的原因（阻断时）。
    pub block_reason: Option<String>,
    /// 现在连着的 VPN 网卡。
    pub vpn_connected: Vec<String>,
    /// 放行时记下、正在守护的 VPN 网卡：任何一块断开就立即阻断。
    pub vpn_guarded: Vec<String>,
    /// 阻断范围是全部网络（全局断网已开启）。
    pub block_all: bool,
    /// 是否正在检测。
    pub checking: bool,
    /// 上次检测完成时间（本地 HH:MM:SS）。
    pub last_check: Option<String>,
    /// 最近一次检测失败的原因。
    pub detect_error: Option<String>,
    /// 连续失败次数。
    pub failures: u32,
    /// 拦截后端不可用的原因（此时为模拟模式，规则未真正生效）。
    pub backend_error: Option<String>,
    /// 上一次阻断/放行没能生效的原因（正在每 5 秒重试）。
    pub apply_error: Option<String>,
    /// 拦截后端的其他问题（例如 macOS 网络扩展版本太旧，不支持当前设置）。
    pub degraded: Option<String>,
    /// 保护范围的已知限制（不是故障）：例如 macOS 没有网络扩展时，全局断网的例外对受控应用同样放行。
    pub limitation: Option<String>,
    /// 网络 / 配置代次：网络变化、VPN 网卡增减、应用新配置时加一。界面的后台任务据此丢弃过期的结果。
    pub generation: u64,
    /// 最近一次检测结果所属的代次（这一代上真正测过出口）。与 `generation` 不同时，
    /// 上面的出口 IP 只是上一代的结果，可以显示，但自动诊断等不能据此认为当前网络已经验证。
    /// 旧版本的服务没有这一项（None）。
    pub verified_generation: Option<u64>,
    /// 模拟模式（--dry-run 或拦截后端打开失败）。
    pub simulated: bool,
    /// 拦截后端现在能否按应用阻断（macOS 需要网络扩展已连接；否则只有 pf 全局断网）。
    pub per_app: bool,
    /// 已连接的 macOS 网络扩展的版本。
    pub filter_ext: Option<String>,
    /// 引擎是否在运行。
    pub running: bool,
    /// 自动识别到、一并阻断的关联程序。
    pub extra_apps: Vec<ExtraApp>,
    /// 受控应用启动的、等待用户确认是否一并阻断的浏览器（确认前不阻断）。旧版本的服务没有这一项。
    pub pending_children: Vec<PendingChild>,
    /// 引擎已经处理到的配置版本（界面保存后据此判断规则是否已应用）。
    pub config_version: u64,
    /// 应用这个版本的配置时出错（配置已保存，但规则没有按它更新）。
    pub config_apply_error: Option<String>,
    /// 防泄露锁现在的情况：被锁的网卡、不受影响的网卡、没生效的原因。
    /// 设置里没开锁、拦截后端不支持或没有打开（模拟模式）、以及旧版本的服务都没有这一项。
    pub leak_lock: Option<LeakLockStatus>,
}

pub type Reporter = Arc<dyn Fn(&Status) + Send + Sync>;

/// 网卡变化监听用的通知端：一批连续的系统通知只给引擎发一个 [`Event::NetworkChanged`]。
///
/// 第一个通知立即发出（不推迟阻断）；引擎取到这个事件、开始处理之前清掉标志，
/// 处理期间再来的通知会再发一个，所以不会漏掉最后一次变化。
#[derive(Clone)]
pub struct NetNotifier {
    tx: Sender<Event>,
    pending: Arc<AtomicBool>,
}

impl NetNotifier {
    pub fn new(tx: Sender<Event>) -> Self {
        Self { tx, pending: Arc::new(AtomicBool::new(false)) }
    }

    /// 报告一次网络变化。引擎已经退出时返回 false。
    pub fn notify(&self) -> bool {
        if self.pending.swap(true, Ordering::AcqRel) {
            return true;
        }
        self.tx.send(Event::NetworkChanged).is_ok()
    }

    /// 引擎开始处理网络变化：之后的通知要再发一次。
    pub fn taken(&self) {
        self.pending.store(false, Ordering::Release);
    }
}

pub struct EngineHandle {
    tx: Sender<Event>,
    join: Mutex<Option<JoinHandle<Result<()>>>>,
}

impl EngineHandle {
    pub fn send(&self, e: Event) {
        let _ = self.tx.send(e);
    }

    /// 发送事件；引擎已经停止时返回错误。
    pub fn try_send(&self, e: Event) -> Result<()> {
        self.tx.send(e).map_err(|_| anyhow!("引擎已经停止"))
    }

    pub fn sender(&self) -> Sender<Event> {
        self.tx.clone()
    }

    /// 通知引擎退出并等待其结束，返回引擎的运行结果。
    pub fn shutdown(&self) -> Result<()> {
        let _ = self.tx.send(Event::Shutdown);
        self.join()
    }

    /// 等待引擎线程结束。
    pub fn join(&self) -> Result<()> {
        match self.join.lock().unwrap_or_else(PoisonError::into_inner).take() {
            Some(h) => h.join().map_err(|_| anyhow!("引擎线程异常退出"))?,
            None => Ok(()),
        }
    }
}

/// 启动引擎线程。
///
/// - `dry_run`：只模拟，不修改网络。
/// - `strict`：WFP 打开失败时直接报错退出（命令行用）；否则降级为模拟模式并在状态中报告（界面用）。
/// - `learned_file`：子进程识别记录的保存位置（通常在配置文件旁）。
pub fn spawn(
    cfg: Config,
    dry_run: bool,
    strict: bool,
    learned_file: Option<PathBuf>,
    reporter: Reporter,
) -> EngineHandle {
    spawn_with_state(cfg, dry_run, strict, learned_file, reporter, Arc::new(Snapshot::take))
}

/// 同 [`spawn`]，但用 `state` 读取网络状态（测试用来模拟网络真的变了 / 没变）。
pub fn spawn_with_state(
    cfg: Config,
    dry_run: bool,
    strict: bool,
    learned_file: Option<PathBuf>,
    reporter: Reporter,
    state: StateFn,
) -> EngineHandle {
    let backend = if dry_run { Backend::DryRun } else { Backend::Open };
    spawn_backend(cfg, backend, Box::new(feed_version), strict, learned_file, reporter, state)
}

/// 读推送给 macOS 网络扩展的规则的版本（平时是 [`feed_version`]；测试里换成自己的规则中转）。
type FeedFn = Box<dyn Fn() -> u64 + Send>;

/// 引擎用哪个拦截后端。
enum Backend {
    /// 打开真正的拦截后端（打不开时进入模拟模式，见 `strict`）。
    Open,
    /// 只模拟，不修改网络。
    DryRun,
    /// 测试：在引擎线程里用这个函数建后端（引擎循环的测试不在 macOS 上跑，见测试里的说明）。
    #[cfg(all(test, not(target_os = "macos")))]
    Custom(Box<dyn FnOnce() -> Box<dyn Firewall> + Send>),
}

fn spawn_backend(
    cfg: Config,
    backend: Backend,
    feed: FeedFn,
    strict: bool,
    learned_file: Option<PathBuf>,
    reporter: Reporter,
    state: StateFn,
) -> EngineHandle {
    let (tx, rx) = mpsc::channel();
    let loop_tx = tx.clone();
    let join = std::thread::Builder::new()
        .name("engine".into())
        .spawn(move || {
            let report = reporter.clone();
            // 引擎里出现 panic（程序缺陷）：拦截后端在 panic 展开时不清理，阻断规则、防泄露锁保持原样
            // （见 PfFirewall、FeedFirewall、Windows WinApi 的 Drop）；报告引擎已停止，而不是让界面一直显示最后的状态。
            // 后台服务随之以错误退出，由 launchd 重启
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run(cfg, backend, feed, strict, learned_file, loop_tx, rx, reporter, state)
            }))
            .unwrap_or_else(|p| {
                let msg = panic_message(p.as_ref());
                log::error!("引擎线程异常退出，阻断规则保持不变：{msg}");
                let status = Status {
                    backend_error: Some(format!("引擎线程异常退出，已有的阻断规则保持不变，重新启动程序后恢复：{msg}")),
                    ..Default::default()
                };
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| report(&status)));
                Err(anyhow!("引擎线程异常退出：{msg}"))
            })
        })
        .expect("无法创建引擎线程");
    EngineHandle { tx, join: Mutex::new(Some(join)) }
}

/// panic 携带的说明（panic!、expect 的文字）。
fn panic_message(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "未知原因".to_owned())
}

#[allow(clippy::too_many_arguments)]
fn run(
    cfg: Config,
    backend: Backend,
    feed_version: FeedFn,
    strict: bool,
    learned_file: Option<PathBuf>,
    tx: Sender<Event>,
    rx: Receiver<Event>,
    reporter: Reporter,
    state: StateFn,
) -> Result<()> {
    let mut status = Status { running: true, per_app: true, ..Default::default() };
    let dry_run = matches!(backend, Backend::DryRun);
    // 推送给 macOS 网络扩展的规则的版本：在启动时第一次提交规则（启动先阻断）之前记下，
    // 第一份规则也会安排确认宽限期过后的状态刷新（见 ack_recheck）
    let mut feed_seen = feed_version();

    // 网卡变化监听，需在整个循环期间保持存活；注册失败时稍后重试（见下面的 recover）
    let net = NetNotifier::new(tx.clone());
    let mut watcher = start_netwatch(net.clone());
    // VPN 守护：定时检查网卡（变化通知之外的兜底，也覆盖「网络变化时先阻断」关闭的情况）。
    // 通过 VPN 放行时每 0.25 秒一次，其余时候每 2 秒，没有要保护的对象时暂停；
    // 引擎退出时 vpn_watch 被丢弃，线程随之结束
    let vpn_watch = vpn::spawn_engine_watch(tx.clone());
    vpn_watch.set_paused(nothing_to_protect(&cfg));
    let scanned = vpn::scan();
    let mut adapters: Vec<Adapter> = scanned.clone().unwrap_or_default();
    // 上一次确认的网络状态：系统发来变化通知时与它比较，没有实际变化就不当作网络变化
    let mut net_state: Option<Snapshot> = state(scanned.as_deref());
    // 因为没有实际变化而忽略的通知（汇总写日志）
    let mut ignored: u32 = 0;
    let mut ignored_logged: Option<Instant> = None;
    // 守护中的 VPN 网卡（名称 + 稳定标识）与上一次看到的 VPN 网卡（含地址，用来发现同名换址）
    let mut guarded: Vec<vpn::Link> = Vec::new();
    let mut vpn_links: Vec<vpn::Link> = vpn::links(&adapters, &cfg.vpn);

    let fw: Box<dyn Firewall> = match backend {
        Backend::DryRun => {
            status.simulated = true;
            Box::new(DryRunFirewall::default())
        }
        #[cfg(all(test, not(target_os = "macos")))]
        Backend::Custom(make) => make(),
        Backend::Open => match open_backend(&cfg, tx.clone()) {
            Ok(fw) => fw,
            Err(e) if strict => {
                status.running = false;
                reporter(&status);
                return Err(e);
            }
            Err(e) => {
                log::error!("拦截引擎不可用，暂时进入模拟模式，稍后重试: {e:#}");
                status.simulated = true;
                status.backend_error = Some(format!("{e:#}"));
                // 启动时先阻断的设置照样记下，后端恢复时按它提交
                Box::new(DryRunFirewall::default())
            }
        }
    };

    log::info!(
        "引擎启动：受控应用 {} 个，白名单 {} 条，检测间隔 {}s{}{}{}",
        cfg.apps.len(),
        cfg.whitelist.len(),
        cfg.detect.interval_secs,
        if cfg.block_all.enabled { "，不在白名单时切断全部网络" } else { "" },
        if cfg.leak_lock.enabled { "，防泄露锁" } else { "" },
        if status.simulated { "（模拟模式）" } else { "" }
    );
    if cfg.leak_lock.enabled && !crate::leaklock::SUPPORTED {
        log::warn!("这个平台的拦截后端还不支持防泄露锁，设置里开了也不会生效");
    }

    let mut ctrl = Controller::new(cfg.clone(), fw);
    if let Err(e) = ctrl.apply_rules() {
        log::error!("{e:#}");
    }

    // 先阻断配置的受控应用，再载入关联程序，避免启动扫描期间出现放行空档
    if cfg.behavior.start_blocked {
        if let Err(e) = ctrl.block_for("启动时先阻断，等待首次检测出口 IP") {
            log::error!("{e:#}");
        }
    }

    // 关联程序识别：先同步载入已知的，再启动后台线程持续识别
    let system_dirs = discovery::default_system_dirs();
    let watch = Arc::new(Mutex::new(WatchSettings::from_config(&cfg, 0)));
    let initial =
        discovery::initial_extra(&watch.lock().unwrap_or_else(PoisonError::into_inner), learned_file.clone(), &system_dirs);
    if !initial.extra.is_empty() {
        log::info!("载入 {} 个已识别的关联程序", initial.extra.len());
    }
    if let Err(e) = ctrl.set_extra(initial.extra.iter().map(|x| x.path.clone()).collect()) {
        log::error!("{e:#}");
    }
    status.extra_apps = initial.extra;
    status.pending_children = initial.pending;
    discovery::spawn(watch.clone(), learned_file, snapshot_fn(), system_dirs, tx.clone());

    let mut detector = Arc::new(Detectors::new(&cfg));
    let mut generation: u64 = 0;
    // 正在进行的检测所属的代次。网络或配置变了（代次加一）时不等还没返回的旧检测，立即按新的代次再测：
    // 最多同时两个（一个当前代次的、一个过期的），过期的结果返回后丢弃
    let mut in_flight: Vec<u64> = Vec::new();
    // 最近一次有检测结果的代次：过期的结果返回时，这一代已经有结果就不再重测
    let mut tested: Option<u64> = None;
    // 最新的代次，给检测线程看：自己的代次过期了就不再查剩下的服务（macOS 上结束检测子进程），
    // 早点让出名额给新的检测
    let latest = Arc::new(AtomicU64::new(generation));
    let mut next_check: Option<Instant> = Some(Instant::now());
    let mut debounce_until: Option<Instant> = None;
    // 这一轮网络变化开始的时刻：变化一直不停时，防抖最多推迟到这之后 MAX_SETTLE
    let mut change_started: Option<Instant> = None;
    let mut after_change = false;
    // 规则同步失败或有程序暂未加上规则时，定时重试
    let mut next_retry: Option<Instant> = None;
    // 拦截后端打开失败（不是用户要求的模拟）、网卡变化监听注册失败时，按退避间隔重新尝试
    let mut backend_retry = Backoff::new(!dry_run && status.simulated && cfg!(any(windows, target_os = "macos")));
    let mut watch_retry = Backoff::new(watcher.is_none() && cfg!(any(windows, target_os = "macos")));
    // 定时自检拦截规则；规则推送给网络扩展后等确认的宽限时间过了再看一次状态
    let mut next_health: Option<Instant> = Some(later(HEALTH_INTERVAL));
    let mut ack_recheck: Option<Instant> = None;
    // 有暂不存在的程序在等它出现（Windows）：下一次查它出现了没有的时刻。记在循环外，其他事件不会把它往后推
    let mut next_file_check: Option<Instant> = None;

    let start_check = |in_flight: &mut Vec<u64>, detector: &Arc<Detectors>, generation: u64| {
        // 这一代已经在测；或者已经有两个在跑（一个过期的、一个上一代的）：等它们返回再说
        if in_flight.contains(&generation) || in_flight.len() >= 2 {
            return;
        }
        in_flight.push(generation);
        latest.store(generation, Ordering::Relaxed);
        let det = detector.clone();
        let done = tx.clone();
        let current = latest.clone();
        let spawned = std::thread::Builder::new().name("detect".into()).spawn(move || {
            let stale = || current.load(Ordering::Relaxed) != generation;
            // 检测里出现 panic 也要回报结果，否则一直算作正在检测，这一代再也不会检测
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| det.detect_until(&stale)))
                .unwrap_or_else(|_| Err(anyhow!("检测线程异常退出")));
            let _ = done.send(Event::Detected { generation, result });
        });
        if let Err(e) = spawned {
            // 开不出线程（资源耗尽）：当作一次失败的检测，按失败处理，稍后重试
            let _ = tx.send(Event::Detected { generation, result: Err(anyhow!("无法创建检测线程: {e}")) });
        }
    };

    // VPN 守护中的网卡断开时立即阻断。返回是否因此阻断了
    macro_rules! check_vpn {
        () => {{
            let cfg_vpn = &ctrl.config().vpn;
            vpn_links = vpn::links(&adapters, cfg_vpn);
            status.vpn_connected = vpn::names(&vpn_links);
            let mut blocked_now = false;
            if ctrl.wants_block() || !cfg_vpn.guard {
                guarded.clear();
            } else {
                let lost = vpn::lost(&guarded, &vpn_links);
                if !lost.is_empty() {
                    let reason = format!("VPN 断开（{}）", lost.join("、"));
                    // 阻断失败时控制器记着目标和原因，每 5 秒重试，直到生效或被新的检测结果取代
                    if let Err(e) = ctrl.block_for(reason) {
                        log::error!("{e:#}");
                    }
                    guarded.clear();
                    blocked_now = true;
                }
            }
            blocked_now
        }};
    }

    update_status(&mut status, &ctrl, false);
    status.vpn_connected = vpn::names(&vpn_links);
    reporter(&status);
    // 上一次报告的状态：没有变化时不再报告（每个事件、每次定时器到期都会走一遍循环）
    let mut reported = status.clone();

    loop {
        if ctrl.needs_retry() {
            next_retry.get_or_insert_with(|| later(RETRY_INTERVAL));
        } else {
            next_retry = None;
        }
        if ctrl.waiting_for_files() {
            next_file_check.get_or_insert_with(|| later(RETRY_INTERVAL));
        } else {
            next_file_check = None;
        }
        let deadline =
            [next_check, debounce_until, next_retry, backend_retry.at, watch_retry.at, next_health, ack_recheck, next_file_check]
                .into_iter()
                .flatten()
                .min();
        let event = match deadline {
            Some(d) => rx.recv_timeout(d.saturating_duration_since(Instant::now())),
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };

        match event {
            Ok(Event::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(Event::NetworkChanged) => {
                // 先清标志再读状态：之后的通知会再发一个事件，之前的变化都能在下面读到的状态里看到
                net.taken();
                // 先看是不是守护中的 VPN 断了（原因更明确，也不受「网络变化时先阻断」开关影响）
                // 列不出网卡时沿用上一次的结果（不当作全部断开）
                let scanned = vpn::scan();
                if let Some(a) = &scanned {
                    adapters = a.clone();
                }
                // 不管下面算不算「网络变化」，先让后端按现在的网卡核对规则（防泄露锁要覆盖新出现的网卡）
                backend_network_changed(&mut ctrl);
                let vpn_blocked = check_vpn!();
                // 系统的通知里有很多什么都没变的（有效期刷新、跃点数调整、只带 fe80:: 的接口等）：
                // 和上一次的网络状态比较，网卡地址、路由、去公网的源地址都没变就忽略，不阻断也不重新检测
                let now_state = state(scanned.as_deref());
                let what = netstate::changed(net_state.as_ref(), now_state.as_ref(), ctrl.config().ipv6.mode);
                match (what, vpn_blocked) {
                    (None, false) => {
                        ignored += 1;
                        log::debug!("收到系统网络通知，但网卡地址、路由和出口源地址都没有变化，忽略");
                        if ignored_logged.is_none_or(|t| t.elapsed() >= IGNORED_LOG_INTERVAL) {
                            log::info!("已忽略 {ignored} 次没有实际变化的系统网络通知（网卡地址、路由、出口源地址都没变）");
                            ignored = 0;
                            ignored_logged = Some(Instant::now());
                        }
                    }
                    (what, vpn_blocked) => {
                        log::info!("网络发生变化：{}", what.as_deref().unwrap_or("守护中的 VPN 网卡断开"));
                        // 读不到状态时保留上一次的，之后照样和它比较
                        if now_state.is_some() {
                            net_state = now_state;
                        }
                        // 每次网络变化都作废之前的出口（包括还没生效的放行），并按设置先行阻断；
                        // 防抖只合并之后的检测。防抖期间手动检测或改配置已经放行时，新的变化同样先阻断
                        if !vpn_blocked {
                            if let Err(e) = ctrl.on_network_change() {
                                log::error!("{e:#}");
                            }
                        }
                        // 正在进行的检测结果作废；等网络安静下来再检测
                        generation += 1;
                        let now = Instant::now();
                        let started = *change_started.get_or_insert(now);
                        debounce_until =
                            Some(settle_deadline(now, started, Duration::from_millis(ctrl.config().behavior.debounce_ms)));
                        next_check = None;
                    }
                }
            }
            Ok(Event::CheckNow) => {
                log::info!("手动触发检测");
                next_check = None;
                start_check(&mut in_flight, &detector, generation);
            }
            Ok(Event::Reconfigure(new_cfg, version)) => {
                log::info!(
                    "应用新配置：受控应用 {} 个，白名单 {} 条",
                    new_cfg.apps.len(),
                    new_cfg.whitelist.len()
                );
                detector = Arc::new(Detectors::new(&new_cfg));
                {
                    // 识别用到的设置变了才换版本：版本一变，识别线程会立即把受控应用所在的目录整个重扫一遍
                    // （只改了白名单等其他设置时不必）
                    let mut w = watch.lock().unwrap_or_else(PoisonError::into_inner);
                    let new = WatchSettings::from_config(&new_cfg, w.version + 1);
                    if (&new.apps, new.mode, new.include_app_dir, &new.exclude) != (&w.apps, w.mode, w.include_app_dir, &w.exclude) {
                        // 还没被识别线程取走的请求（清空记录、确认浏览器）保留
                        let clear = w.clear_learned;
                        let confirm = std::mem::take(&mut w.confirm);
                        *w = new;
                        w.clear_learned = clear;
                        w.confirm = confirm;
                    }
                }
                status.config_version = version;
                status.config_apply_error = match ctrl.reconfigure(*new_cfg) {
                    Ok(()) => None,
                    Err(e) => {
                        log::error!("应用新配置失败: {e:#}");
                        Some(format!("{e:#}"))
                    }
                };
                // 守护的网卡按新配置和现在的网卡重新确定：不再算 VPN 的网卡不再守护（而不是当作断开）；
                // 新配置让阻断变成了放行（例如白名单加上了当前出口）、刚打开 VPN 守护或者改了 VPN 网卡时，
                // 现在连着的 VPN 网卡立即开始守护，不等这次重新检测返回：检测期间 VPN 断开也立即阻断
                vpn_links = vpn::links(&adapters, &ctrl.config().vpn);
                status.vpn_connected = vpn::names(&vpn_links);
                guarded = guard_links(&ctrl, &adapters);
                generation += 1;
                next_check = None;
                start_check(&mut in_flight, &detector, generation);
            }
            Ok(Event::ExtraApps(Found { extra, pending })) => {
                if extra != status.extra_apps {
                    log::info!("关联程序更新：共 {} 个", extra.len());
                    if let Err(e) = ctrl.set_extra(extra.iter().map(|x| x.path.clone()).collect()) {
                        log::error!("更新关联程序的阻断规则失败: {e:#}");
                    }
                }
                status.extra_apps = extra;
                status.pending_children = pending;
            }
            Ok(Event::ClearLearned) => {
                watch.lock().unwrap_or_else(PoisonError::into_inner).clear_learned = true;
            }
            Ok(Event::ConfirmChild(path)) => {
                watch.lock().unwrap_or_else(PoisonError::into_inner).confirm.push(path);
            }
            Ok(Event::Adapters(a)) => {
                adapters = a;
                backend_network_changed(&mut ctrl);
                let before = vpn_links.clone();
                // VPN 网卡有增减、被重建或换了地址时（包括阻断期间），正在进行的检测可能是在旧网络上测的，一律作废；
                // 之前的出口也作废（还没生效的放行取消），但不先行阻断：是否先阻断仍由「网络变化时先阻断」和系统的网络变化通知决定
                let vpn_blocked = check_vpn!();
                if vpn_blocked || vpn_links != before {
                    ctrl.invalidate();
                    // 等网络安静下来再重新检测（VPN 可能正在重连）
                    generation += 1;
                    next_check = None;
                    change_started.get_or_insert_with(Instant::now);
                    debounce_until.get_or_insert_with(|| later(Duration::from_millis(ctrl.config().behavior.debounce_ms)));
                }
            }
            Ok(Event::Refresh) => {}
            Ok(Event::ConfigVersion(v)) => status.config_version = v,
            Ok(Event::Detected { generation: g, result }) => {
                if let Some(i) = in_flight.iter().position(|x| *x == g) {
                    in_flight.swap_remove(i);
                }
                if g == generation {
                    tested = Some(generation);
                    let ok = result.is_ok();
                    if let Err(e) = ctrl.on_detection(result) {
                        log::error!("{e:#}");
                    }
                    status.verified_generation = if ok { Some(generation) } else { None };
                    status.last_check = Some(logbuf::now_hms());
                    // 放行时记下正在使用的 VPN 网卡，之后它一断开就立即阻断
                    let vcfg = &ctrl.config().vpn;
                    guarded = guard_links(&ctrl, &adapters);
                    if !guarded.is_empty() && status.vpn_guarded != vpn::names(&guarded) {
                        log::info!("VPN 守护：{}", vpn::names(&guarded).join("、"));
                    }
                    let mut interval = Duration::from_secs(ctrl.config().detect.interval_secs);
                    // 通过 VPN 放行期间检测得更勤：VPN 服务器那一侧换了出口、本机网卡又没有变化时也能尽快发现
                    if !guarded.is_empty() && vcfg.check_interval_secs > 0 {
                        interval = interval.min(Duration::from_secs(vcfg.check_interval_secs));
                    }
                    let wait = next_wait(interval, after_change, if ok { 0 } else { ctrl.failures() });
                    after_change = false;
                    if debounce_until.is_none() {
                        next_check = Some(later(wait));
                    }
                } else {
                    // 检测期间网络或配置变了，结果作废。这一代还没开始测（检测名额满了）时立刻重测；
                    // 已经测完的不重测，下一次定时检测照常（否则失败时连续失败次数会多算）
                    log::debug!("丢弃过期的检测结果");
                    if debounce_until.is_none() && tested != Some(generation) {
                        start_check(&mut in_flight, &detector, generation);
                    }
                }
            }
            // 到期的定时任务在下面统一处理：持续有事件时也照样按时执行
            Err(RecvTimeoutError::Timeout) => {}
        }

        // 到期的定时任务（防抖后的检测、定时检测、后端恢复、监听恢复、规则重试）。每处理一个事件之后都检查一次，
        // 而不只在等待超时时：网卡事件、刷新持续不断时，它们也不会被一直推迟
        {
            let now = Instant::now();
            if debounce_until.is_some_and(|d| d <= now) {
                debounce_until = None;
                change_started = None;
                after_change = true;
                log::info!("网络发生变化，重新检测出口 IP");
                start_check(&mut in_flight, &detector, generation);
            }
            if next_check.is_some_and(|d| d <= now) {
                next_check = None;
                start_check(&mut in_flight, &detector, generation);
            }
            if backend_retry.due(now) {
                match open_backend(ctrl.config(), tx.clone()) {
                    Ok(fw) => {
                        backend_retry.done();
                        log::info!("拦截引擎已恢复，退出模拟模式");
                        status.simulated = false;
                        status.backend_error = None;
                        if let Err(e) = ctrl.replace_firewall(fw) {
                            log::error!("{e:#}");
                        }
                        // 模拟期间的检测不算数：重新检测
                        generation += 1;
                        next_check = None;
                        start_check(&mut in_flight, &detector, generation);
                    }
                    Err(e) => {
                        let wait = backend_retry.failed();
                        log::warn!("拦截引擎仍不可用，{} 秒后再试: {e:#}", wait.as_secs());
                        status.backend_error = Some(format!("{e:#}"));
                    }
                }
            }
            if watch_retry.due(now) {
                watcher = start_netwatch(net.clone());
                if watcher.is_some() {
                    watch_retry.done();
                    log::info!("网卡变化监听已恢复");
                    // 监听中断期间可能错过了变化：和中断前的网络状态比较，变了就按网络变化处理
                    let _ = tx.send(Event::NetworkChanged);
                } else {
                    watch_retry.failed();
                }
            }
            // 到了查等着出现的程序的时候（现查，不用缓存的结果）：出现了就现在补上规则，不等重试间隔。
            // 下一次的时刻在循环开头重新安排（还有程序在等时）
            if next_file_check.is_some_and(|d| d <= now) {
                next_file_check = None;
                if ctrl.files_appeared() {
                    next_retry = Some(now);
                }
            }
            if next_retry.is_some_and(|d| d <= now) {
                next_retry = None;
                let was_blocked = ctrl.is_blocked();
                if let Err(e) = ctrl.retry_pending() {
                    log::warn!("重试同步阻断规则失败，稍后再试: {e:#}");
                }
                // 重试让放行生效了：与检测后直接放行一样，开始守护正在使用的 VPN 网卡、按守护间隔检测
                if was_blocked && !ctrl.is_blocked() {
                    let vcfg = &ctrl.config().vpn;
                    guarded = guard_links(&ctrl, &adapters);
                    if !guarded.is_empty() {
                        log::info!("VPN 守护：{}", vpn::names(&guarded).join("、"));
                        if vcfg.check_interval_secs > 0 && debounce_until.is_none() {
                            let soon = later(Duration::from_secs(vcfg.check_interval_secs));
                            next_check = Some(next_check.map_or(soon, |n| n.min(soon)));
                        }
                    }
                }
            }
            if next_health.is_some_and(|d| d <= now) {
                next_health = Some(later(HEALTH_INTERVAL));
                // 模拟模式下没有真正装上的规则可查
                if !status.simulated {
                    if let Err(e) = ctrl.health_check() {
                        log::error!("拦截规则自检发现问题，稍后重试: {e:#}");
                    }
                }
            }
            if ack_recheck.is_some_and(|d| d <= now) {
                // 只是到时间重新算一遍状态（见下面的 update_status）
                ack_recheck = None;
            }
        }

        // 应用新配置时没完成的部分（规则同步、切换）都已经完成，或者被之后的决定取代：这一版配置现在生效了
        if status.config_apply_error.is_some() && !ctrl.needs_retry() {
            status.config_apply_error = None;
            log::info!("配置（版本 {}）已生效", status.config_version);
        }
        let v = feed_version();
        if v != feed_seen {
            feed_seen = v;
            ack_recheck = Some(later(ACK_RECHECK));
        }

        // 没有要保护的对象时不守护，也不定时检查网卡（网络变化通知照样更新界面上的 VPN 状态）
        let idle = nothing_to_protect(ctrl.config());
        if ctrl.wants_block() || idle {
            guarded.clear();
        }
        status.vpn_guarded = vpn::names(&guarded);
        status.generation = generation;
        latest.store(generation, Ordering::Relaxed);
        vpn_watch.set_active(!guarded.is_empty());
        vpn_watch.set_paused(idle);
        update_status(&mut status, &ctrl, in_flight.contains(&generation));
        if status != reported {
            reporter(&status);
            reported.clone_from(&status);
        }
    }

    log::info!("引擎退出，移除阻断规则");
    drop(ctrl); // 关闭 WFP 会话 / 清空 pf 规则
    status.running = false;
    status.checking = false;
    status.blocked = false;
    reporter(&status);
    Ok(())
}

/// 从现在起过 `d` 之后的时刻；`d` 大到超出时钟范围时取一个很远的时刻，而不是让引擎线程 panic
/// （引擎退出会移除全部阻断规则）。
fn later(d: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(d).or_else(|| now.checked_add(Duration::from_secs(10 * 365 * 86400))).unwrap_or(now)
}

/// 网卡可能有增减：让拦截后端按现在的网卡核对规则。失败时后端记下，引擎每 5 秒重试（见 `needs_retry`）。
fn backend_network_changed(ctrl: &mut Controller) {
    if let Err(e) = ctrl.network_changed() {
        log::error!("按新的网卡更新规则失败，稍后重试: {e:#}");
    }
}

/// 既没有受控应用、也没开全局断网和防泄露锁：阻断不拦任何连接，VPN 守护没有意义，也不必定时检查网卡。
fn nothing_to_protect(cfg: &Config) -> bool {
    cfg.apps.is_empty() && !cfg.block_all.enabled && !cfg.leak_lock.enabled
}

/// 放行时要守护的 VPN 网卡：已经放行、开了 VPN 守护、有要保护的对象时，现在连着的 VPN 网卡；否则为空。
fn guard_links(ctrl: &Controller, adapters: &[Adapter]) -> Vec<vpn::Link> {
    let vcfg = &ctrl.config().vpn;
    if !ctrl.is_blocked() && vcfg.guard && !nothing_to_protect(ctrl.config()) {
        vpn::links(adapters, vcfg)
    } else {
        Vec::new()
    }
}

/// 一次检测完成后等多久再测：平时是检测间隔；网络变化后的下一次检测提前（最多 15 秒），
/// 以便 VPN 等慢速连接建立后尽快放行；检测失败（`failures` 是连续失败次数）时很快再测一次
/// （5、10、20、40 秒……），而不是等满一个间隔：连续失败够了次数才按设置阻断或放行，网络恢复后也能尽快放行。
/// 都不超过检测间隔。
fn next_wait(interval: Duration, after_change: bool, failures: u32) -> Duration {
    let mut wait = if after_change { interval.min(Duration::from_secs(15)) } else { interval };
    if failures > 0 {
        wait = wait.min(DETECT_RETRY.saturating_mul(1 << (failures - 1).min(16)));
    }
    wait
}

/// 防抖的截止时刻：每次变化都从现在起再等 `debounce`，但从这一轮变化开始算最多等 [`max_settle`]。
/// 网络一直抖动（例如每 1.5 秒一次通知、防抖 2 秒）时，检测不会被无限期推迟，阻断也不会一直不解除。
fn settle_deadline(now: Instant, started: Instant, debounce: Duration) -> Instant {
    let cap = started.checked_add(max_settle(debounce)).unwrap_or(now);
    now.checked_add(debounce).map_or(cap, |d| d.min(cap)).max(now)
}

/// 一轮网络变化最多等多久就检测一次：防抖的 5 倍，至少 10 秒。
fn max_settle(debounce: Duration) -> Duration {
    debounce.saturating_mul(5).max(Duration::from_secs(10))
}

/// 有上限的指数退避：5 秒起，每次失败加倍，最多 5 分钟。
struct Backoff {
    at: Option<Instant>,
    delay: Duration,
}

impl Backoff {
    const FIRST: Duration = Duration::from_secs(5);
    const MAX: Duration = Duration::from_secs(300);

    fn new(active: bool) -> Self {
        Self { at: active.then(|| later(Self::FIRST)), delay: Self::FIRST }
    }

    fn due(&self, now: Instant) -> bool {
        self.at.is_some_and(|t| t <= now)
    }

    /// 又失败了一次：返回下次重试前等待的时间。
    fn failed(&mut self) -> Duration {
        self.delay = (self.delay * 2).min(Self::MAX);
        self.at = Some(later(self.delay));
        self.delay
    }

    fn done(&mut self) {
        self.at = None;
        self.delay = Self::FIRST;
    }
}

fn update_status(s: &mut Status, ctrl: &Controller, checking: bool) {
    s.egress_ip = ctrl.last_ip();
    s.whitelisted = ctrl.last_ip().map(|ip| ctrl.config().is_whitelisted(ip));
    s.egress_v6 = ctrl.last_v6();
    s.v6_whitelisted = ctrl.last_v6().map(|ip| ctrl.config().is_whitelisted(ip));
    s.blocked = ctrl.is_blocked();
    s.block_reason = ctrl.block_reason().map(str::to_owned);
    s.per_app = ctrl.per_app();
    s.filter_ext = ctrl.extension();
    s.block_all = ctrl.config().block_all.enabled;
    s.checking = checking;
    s.detect_error = ctrl.last_error().map(str::to_owned);
    s.failures = ctrl.failures();
    s.apply_error = ctrl.apply_error().map(str::to_owned);
    s.degraded = ctrl.degraded();
    s.limitation = ctrl.limitation();
    s.leak_lock = ctrl.leak_lock();
}

/// 推送给 macOS 网络扩展的规则的版本（见 `filterfeed`；其他平台没有网络扩展，始终为 0）。
#[cfg(target_os = "macos")]
fn feed_version() -> u64 {
    crate::filterfeed::hub().version()
}

#[cfg(not(target_os = "macos"))]
fn feed_version() -> u64 {
    0
}

/// 网卡/地址/路由变化监听；返回值需保持存活。
fn start_netwatch(net: NetNotifier) -> Option<Box<dyn std::any::Any>> {
    #[cfg(windows)]
    let r = crate::win::netwatch::NetWatcher::start(net).map(|w| Box::new(w) as Box<dyn std::any::Any>);
    #[cfg(target_os = "macos")]
    let r = crate::mac::netwatch::start(net).map(|w| Box::new(w) as Box<dyn std::any::Any>);
    #[cfg(not(any(windows, target_os = "macos")))]
    let r: Result<Box<dyn std::any::Any>> = {
        let _ = net;
        Err(anyhow!("此平台不支持"))
    };
    match r {
        Ok(w) => Some(w),
        Err(e) => {
            log::warn!("网卡变化监听启动失败，仅使用定时检测: {e:#}");
            None
        }
    }
}

#[cfg(windows)]
fn snapshot_fn() -> discovery::SnapshotFn {
    crate::win::procs::snapshot
}

#[cfg(target_os = "macos")]
fn snapshot_fn() -> discovery::SnapshotFn {
    crate::mac::procs::snapshot
}

#[cfg(not(any(windows, target_os = "macos")))]
fn snapshot_fn() -> discovery::SnapshotFn {
    Vec::new
}

#[cfg(windows)]
fn open_backend(cfg: &Config, tx: Sender<Event>) -> Result<Box<dyn Firewall>> {
    let _ = (cfg, tx);
    Ok(Box::new(crate::win::wfp::open()?))
}

/// macOS：pf 负责全局断网，网络扩展（连上后）负责按应用阻断。
#[cfg(target_os = "macos")]
fn open_backend(cfg: &Config, tx: Sender<Event>) -> Result<Box<dyn Firewall>> {
    Ok(Box::new(crate::mac::firewall::MacFirewall::open(tx, cfg.behavior.start_blocked)?))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn open_backend(_cfg: &Config, _tx: Sender<Event>) -> Result<Box<dyn Firewall>> {
    anyhow::bail!("只支持 Windows（WFP）和 macOS（pf）；在其他平台请使用 --dry-run")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一批通知只发一个事件；引擎开始处理之后再来的通知会再发一个。
    #[test]
    fn net_notifier_coalesces_bursts_but_keeps_trailing_change() {
        let (tx, rx) = mpsc::channel();
        let n = NetNotifier::new(tx);
        for _ in 0..30 {
            assert!(n.notify());
        }
        assert!(matches!(rx.try_recv(), Ok(Event::NetworkChanged)));
        assert!(rx.try_recv().is_err());
        n.taken();
        assert!(n.notify() && n.notify());
        assert!(matches!(rx.try_recv(), Ok(Event::NetworkChanged)));
        assert!(rx.try_recv().is_err());
        drop(rx);
        n.taken();
        assert!(!n.notify(), "引擎已退出");
    }

    #[test]
    fn nothing_to_protect_only_without_apps_and_block_all() {
        let cfg = |apps: &[&str], block_all: bool| {
            let mut raw = crate::config::RawConfig { apps: apps.iter().map(PathBuf::from).collect(), ..Default::default() };
            raw.block_all.enabled = block_all;
            Config::from_raw(raw).unwrap()
        };
        let app = if cfg!(windows) { r"C:\a\curl.exe" } else { "/usr/bin/curl" };
        assert!(nothing_to_protect(&cfg(&[], false)));
        assert!(!nothing_to_protect(&cfg(&[app], false)));
        assert!(!nothing_to_protect(&cfg(&[], true)));
        assert!(!nothing_to_protect(&cfg(&[app], true)));
        // 只开了防泄露锁：有要保护的对象（要定时检查网卡，新网卡才会被锁住）
        let mut raw = crate::config::RawConfig::default();
        raw.leak_lock.enabled = true;
        assert!(!nothing_to_protect(&Config::from_raw(raw).unwrap()));
    }

    #[test]
    fn failed_checks_are_retried_sooner() {
        let s = Duration::from_secs;
        assert_eq!(next_wait(s(60), false, 0), s(60));
        assert_eq!(next_wait(s(60), true, 0), s(15));
        let waits: Vec<Duration> = (1..=6).map(|n| next_wait(s(60), false, n)).collect();
        assert_eq!(waits, [s(5), s(10), s(20), s(40), s(60), s(60)]);
        assert_eq!(next_wait(s(60), false, u32::MAX), s(60));
        // 检测间隔本来就短：不会因为失败反而变长
        assert_eq!(next_wait(s(3), false, 1), s(3));
        assert_eq!(next_wait(s(600), true, 2), s(10));
    }

    #[test]
    fn panic_payload_is_readable() {
        let p = std::panic::catch_unwind(|| panic!("出错了 {}", 1)).unwrap_err();
        assert_eq!(panic_message(p.as_ref()), "出错了 1");
        let p = std::panic::catch_unwind(|| std::panic::panic_any(7u8)).unwrap_err();
        assert_eq!(panic_message(p.as_ref()), "未知原因");
    }

    /// 等网络扩展确认规则的宽限时间过了才重新算状态，否则「还没确认」的提示出不来。
    #[cfg(unix)]
    #[test]
    fn ack_recheck_is_after_grace() {
        assert!(ACK_RECHECK > crate::filterfeed::ACK_GRACE);
    }

    // 下面几个测试真的运行引擎循环。与 tests/ 里的引擎测试一样不在 macOS 上跑（以 root 运行时检测走降权子进程，
    // 测试程序不认识那个子命令）；它们测的是与平台无关的引擎逻辑。

    /// 本机的假检测服务：每个请求都回复 `ip`。
    #[cfg(not(target_os = "macos"))]
    fn ip_server(ip: &'static str) -> u16 {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let mut b = [0u8; 2048];
                let _ = s.read(&mut b);
                let body = format!("{ip}\n");
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        port
    }

    /// 一个受控应用、只用本机假检测服务的配置。
    #[cfg(not(target_os = "macos"))]
    fn local_config(port: u16, whitelist: &str) -> Config {
        let mut raw = crate::config::RawConfig { whitelist: vec![whitelist.into()], ..Default::default() };
        raw.apps = vec![if cfg!(windows) { r"C:\a\curl.exe" } else { "/usr/bin/curl" }.into()];
        raw.detect.services = vec![format!("http://127.0.0.1:{port}/")];
        Config::from_raw(raw).unwrap()
    }

    /// 网络状态一直不变：系统发来的网络通知都当作没有实际变化。
    #[cfg(not(target_os = "macos"))]
    fn fixed_state() -> StateFn {
        let ip: IpAddr = "192.168.1.5".parse().unwrap();
        let snap = Snapshot::from_parts(
            vec![("eth0".into(), "eth0".into(), vec![ip])],
            None,
            std::collections::BTreeMap::new(),
            Some(ip),
            None,
        );
        Arc::new(move |_| Some(snap.clone()))
    }

    /// 模仿 Windows 后端对暂不存在的程序的处理：程序不在时加不上规则，也不算 has_pending，只报告在等它出现；
    /// has_pending 最多每 5 秒查一次文件（其间沿用上一次的结果），files_appeared 现查。
    #[cfg(not(target_os = "macos"))]
    struct WaitingFw {
        exists: Arc<AtomicBool>,
        installed: Arc<AtomicBool>,
        /// 引擎调用 files_appeared 的次数。
        checks: Arc<AtomicU64>,
        blocked: bool,
        cached: std::cell::Cell<Option<(Instant, bool)>>,
    }

    #[cfg(not(target_os = "macos"))]
    impl WaitingFw {
        fn look(&self) -> bool {
            let v = self.exists.load(Ordering::SeqCst);
            self.cached.set(Some((Instant::now(), v)));
            v
        }
    }

    #[cfg(not(target_os = "macos"))]
    impl Firewall for WaitingFw {
        fn block(&mut self) -> Result<()> {
            self.blocked = true;
            Ok(())
        }
        fn unblock(&mut self) -> Result<()> {
            self.blocked = false;
            Ok(())
        }
        fn is_blocked(&self) -> bool {
            self.blocked
        }
        fn set_rules(&mut self, _: crate::controller::Rules) -> Result<()> {
            self.cached.set(None);
            if self.exists.load(Ordering::SeqCst) {
                self.installed.store(true, Ordering::SeqCst);
            }
            Ok(())
        }
        fn has_pending(&self) -> bool {
            if self.installed.load(Ordering::SeqCst) {
                return false;
            }
            match self.cached.get() {
                Some((at, v)) if at.elapsed() < RETRY_INTERVAL => v,
                _ => self.look(),
            }
        }
        fn waiting_for_files(&self) -> bool {
            !self.installed.load(Ordering::SeqCst)
        }
        fn files_appeared(&self) -> bool {
            self.checks.fetch_add(1, Ordering::SeqCst);
            self.look()
        }
    }

    /// 等着出现的程序出现了：最多一个检查间隔（5 秒）就补上规则。事件不断（网卡通知、刷新）时也一样，
    /// 不会被一直往后推，也不会再多等一个重试间隔。
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn appeared_file_is_blocked_within_one_check_despite_events() {
        let exists = Arc::new(AtomicBool::new(false));
        let installed = Arc::new(AtomicBool::new(false));
        let checks = Arc::new(AtomicU64::new(0));
        let (e, i, c) = (exists.clone(), installed.clone(), checks.clone());
        let make = move || -> Box<dyn Firewall> {
            Box::new(WaitingFw { exists: e, installed: i, checks: c, blocked: false, cached: Default::default() })
        };
        let port = ip_server("203.0.113.9");
        let reporter: Reporter = Arc::new(|_| {});
        let eng = spawn_backend(
            local_config(port, "203.0.113.0/24"),
            Backend::Custom(Box::new(make)),
            Box::new(|| 0),
            false,
            None,
            reporter,
            fixed_state(),
        );
        std::thread::sleep(Duration::from_millis(500));
        assert!(!installed.load(Ordering::SeqCst));

        // 程序出现了；其间事件不断（每 0.2 秒一个）
        let t0 = Instant::now();
        exists.store(true, Ordering::SeqCst);
        while !installed.load(Ordering::SeqCst) {
            assert!(t0.elapsed() < Duration::from_secs(6), "程序出现 6 秒了还没有补上规则");
            eng.send(Event::Refresh);
            std::thread::sleep(Duration::from_millis(200));
        }
        // 按检查间隔现查，不是每个事件都去查文件
        let n = checks.load(Ordering::SeqCst);
        assert!((1..=2).contains(&n), "查了 {n} 次");
        // 补上之后不再等
        std::thread::sleep(Duration::from_millis(5500));
        assert_eq!(checks.load(Ordering::SeqCst), n);
        let _ = eng.shutdown();
    }

    /// 启动时第一次提交的规则（启动先阻断）网络扩展一直没有确认：确认的宽限时间一过界面上就有提示，
    /// 不用等下一个事件或下一次自检（15 秒后）。
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn unacked_first_rules_are_reported_after_grace() {
        use crate::filterfeed::{FeedFirewall, FilterHello, FilterHub, CAP_ACK, CAP_BLOCK_IPV6};
        let hub: &'static FilterHub = Box::leak(Box::default());
        // 支持确认的扩展连着，但一直不确认
        let caps = vec![CAP_BLOCK_IPV6.into(), CAP_ACK.into()];
        let _ext = hub.register(FilterHello { version: "0.9.20".into(), protocol: 1, caps });
        // 出口不在白名单：一直阻断，启动之后规则不再变
        let port = ip_server("203.0.113.9");
        let last: Arc<Mutex<Option<Status>>> = Arc::default();
        let l = last.clone();
        let reporter: Reporter = Arc::new(move |s| *l.lock().unwrap() = Some(s.clone()));
        let make = move || -> Box<dyn Firewall> { Box::new(FeedFirewall::new(Box::new(DryRunFirewall::default()), hub)) };
        let t = Instant::now();
        let eng = spawn_backend(
            local_config(port, "198.51.100.0/24"),
            Backend::Custom(Box::new(make)),
            Box::new(move || hub.version()),
            false,
            None,
            reporter,
            fixed_state(),
        );
        loop {
            let s = last.lock().unwrap().clone();
            if s.as_ref().and_then(|s| s.degraded.as_deref()).is_some_and(|d| d.contains("还没有确认")) {
                let s = s.unwrap();
                assert!(s.blocked && s.verified_generation.is_some(), "{s:?}");
                break;
            }
            assert!(t.elapsed() < Duration::from_secs(6), "宽限时间过了还没有提示：{s:?}");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(t.elapsed() > crate::filterfeed::ACK_GRACE);
        assert_eq!(hub.version(), 1, "启动之后规则没有再变");
        let _ = eng.shutdown();
    }

    #[test]
    fn settle_deadline_slides_but_is_capped() {
        let t0 = Instant::now();
        let d = Duration::from_secs(2);
        // 第一个通知：等满防抖
        assert_eq!(settle_deadline(t0, t0, d), t0 + d);
        // 之后的通知继续往后推
        let t = t0 + Duration::from_millis(1500);
        assert_eq!(settle_deadline(t, t0, d), t + d);
        // 推到上限（10 秒）为止
        let t = t0 + Duration::from_secs(9);
        assert_eq!(settle_deadline(t, t0, d), t0 + Duration::from_secs(10));
        // 已经过了上限：立刻检测
        let t = t0 + Duration::from_secs(12);
        assert_eq!(settle_deadline(t, t0, d), t);
        // 防抖很长时上限是它的 5 倍
        assert_eq!(max_settle(Duration::from_secs(5)), Duration::from_secs(25));
        assert_eq!(max_settle(Duration::ZERO), Duration::from_secs(10));
    }
}
