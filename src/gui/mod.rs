//! 图形界面（eframe/egui），苹果风格：侧边栏导航、大标题、分组圆角卡片、开关控件，
//! 浅色/深色跟随系统。另有系统托盘（Windows）/ 菜单栏图标（macOS）。

mod auto;
pub mod backend;
pub mod icons;
mod leak;
mod lock;
mod notify;
mod park;
mod pfview;
mod platform;
mod services;
mod theme;
#[cfg(windows)]
mod tray;
#[cfg(target_os = "macos")]
#[path = "tray_mac.rs"]
mod tray;
#[cfg(not(any(windows, target_os = "macos")))]
#[path = "tray_stub.rs"]
mod tray;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::Result;
use eframe::egui::{self, Align, Color32, CornerRadius, Layout, Margin, RichText};

use crate::config::{self, parse_net, Appearance, ChildMode, Config, FailMode, Ipv6Mode, RawConfig};
use crate::discovery::Source;
use crate::engine::{self, Status};
use crate::eventlog::Kind;
use backend::{Backend, ServiceState};
use icons::Shade;
use platform::procs;
use theme::{Glyph, Palette};

pub const WINDOW_TITLE: &str = "出口 IP 网络控制 - egress-guard";

/// 全局断网能否按程序放行例外（macOS 的全局断网用 pf，分不清程序）。
const ALLOW_APPS: bool = !cfg!(target_os = "macos");

/// 网络扩展的说明文档。
const NETEXT_DOC: &str = "https://github.com/RollingL/egress-guard/blob/main/docs/macos-network-extension.md";

/// macOS 窗口不显示标题栏：侧边栏一直延伸到顶部，红绿灯按钮浮在侧边栏上（与「系统设置」一致）。
/// 内容需要给标题栏区域（约 28pt）留出空间。
const UNIFIED_TITLEBAR: bool = cfg!(target_os = "macos");
const TITLEBAR_H: f32 = 28.0;

/// 与平台相关的界面文字。
#[cfg(not(target_os = "macos"))]
mod text {
    pub const ENGINE_RUNNING: &str = "WFP 运行中";
    pub const OVERVIEW_SUB: &str = "根据本机公网出口 IP，自动放行或阻断受控应用的网络连接。";
    pub const DNS_SUB: &str = "域名解析（端口 53）。关闭后本工具也可能无法检测出口 IP";
    pub const NETWORK_SUB: &str = "出口 IP 不在白名单内时，切断本机的全部网络连接，而不只是受控应用。";
    pub const BLOCK_ALL_OFF: &str = "关闭时只阻断「受控应用」中的程序";
    pub const NETWORK_FOOTNOTE: &str = "受控应用不受下面的例外影响，阻断时仍然完全断网。退出程序会立即恢复全部网络。";
    pub const CHILDREN_SUB: &str = "受控应用启动的其他程序（即使是不同的 exe）自动加入阻断";
    pub const BACKEND_UNAVAILABLE: &str = "WFP 不可用，当前为模拟模式。请以管理员身份运行。";
    pub const CLOSE_HINT: &str = "点窗口右上角的 × 会隐藏到托盘，程序继续运行。要退出，请右键托盘图标选择「退出程序」，退出后所有阻断随之解除。";
    pub const PROGRAM: &str = "exe";
    pub const APPS_SUB: &str = "出口 IP 不在白名单内时，以下程序的全部网络连接会被阻断。";
    pub const KILL_EXISTING_SUB: &str = "切换为阻断时，主动断开受控应用的 TCP 连接";
    pub const SYSTEM_DIRS_HINT: &str = "Windows 系统目录下的程序（cmd、PowerShell、conhost 等）不会被自动加入。识别到的子进程会被记住，下次启动立即生效。";
    pub const BROWSER_HINT: &str = "受控应用里打开网页链接时，浏览器可能由它启动。阻断按程序生效，一并阻断后无论从哪里打开这个浏览器都会断网。";
    pub const AUTOSTART_TITLE: &str = "登录时自动启动";
    pub const AUTOSTART_SUB: &str = "以管理员权限在托盘中运行，不弹出 UAC";
    pub const SELF_SUB: &str = "用于在断网期间继续检测出口 IP，以便自动恢复";
    pub const VPN_HINT: &str = "部分 VPN（如 WireGuard）由系统内核发送流量，按程序放行无效，请在这里填写 VPN 服务器的 IP。";
}

#[cfg(target_os = "macos")]
mod text {
    pub const ENGINE_RUNNING: &str = "pf 运行中";
    pub const OVERVIEW_SUB: &str = "根据本机公网出口 IP，自动放行或阻断受控应用、或者整台 Mac 的网络连接。";
    // macOS 的域名解析由系统服务 mDNSResponder 代为发出，无法只放行本工具的 DNS 查询
    pub const DNS_SUB: &str = "域名解析（端口 53）。关闭后断网期间无法解析检测服务的域名，出口回到白名单也不会自动恢复";
    pub const NETWORK_SUB: &str = "出口 IP 不在白名单内时，用 pf 防火墙切断本机的全部网络连接，而不只是受控应用。";
    pub const BLOCK_ALL_OFF: &str = "关闭时只阻断「受控应用」中的应用（需要启用网络扩展）";
    pub const NETWORK_FOOTNOTE: &str = "断网时只放行下面列出的连接；启用了网络扩展时，受控应用连这些例外也不能访问。退出程序会立即恢复全部网络。";
    pub const CHILDREN_SUB: &str = "受控应用启动的其他程序自动加入阻断";
    pub const BACKEND_UNAVAILABLE: &str = "pf 不可用，当前为模拟模式。";
    pub const CLOSE_HINT: &str = "关闭窗口后程序在菜单栏继续运行。要退出，请点菜单栏图标选择「退出并解除阻断」。";
    pub const PROGRAM: &str = "应用";
    pub const APPS_SUB: &str = "出口 IP 不在白名单内时，以下应用的全部网络连接会被阻断（由网络扩展执行）。";
    pub const KILL_EXISTING_SUB: &str = "切换为阻断时，立即切断受控应用正在进行的连接（网络扩展会持续检查这些连接）";
    pub const SYSTEM_DIRS_HINT: &str = "系统目录（/System、/usr、/bin 等）下的程序不会被自动加入。识别到的子进程会被记住。";
    pub const BROWSER_HINT: &str = "受控应用直接启动浏览器时会出现在这里。阻断按应用生效，一并阻断后无论从哪里打开这个浏览器都会断网。";
    pub const AUTOSTART_TITLE: &str = "开机自动启动";
    pub const AUTOSTART_SUB: &str = "开机即由后台服务保护，登录后在菜单栏显示图标";
    pub const SELF_SUB: &str = "检测出口 IP 的请求（以 nobody 身份发出），以便断网期间自动恢复";
    pub const VPN_HINT: &str = "VPN 断开、正在重连时也会被断网。请在这里填写 VPN 服务器的 IP，让它能重新连上。";
}

/// 后台的安装/卸载任务（会弹出系统密码对话框，放在线程里运行）。
type Job = Arc<Mutex<Option<Result<(), String>>>>;

pub struct Options {
    pub config_path: PathBuf,
    pub start_minimized: bool,
    /// 打开时显示的页面（overview / whitelist / apps / network / leaklock / leaktest / events / settings / log），用于截图。
    pub start_page: Option<String>,
    /// 打开后立即开始泄露测试（截图、CI 用）。
    pub run_leak_test: bool,
    /// 打开时页面向下滚动的距离（截图用）。
    pub scroll: Option<f32>,
}

#[derive(PartialEq, Clone, Copy)]
enum Page {
    Overview,
    Whitelist,
    Apps,
    Network,
    /// 防泄露锁（物理网卡锁）。
    LeakLock,
    /// pf 规则概览（macOS）。
    PfRules,
    Leak,
    Events,
    Settings,
    Log,
}

impl Page {
    fn from_name(name: &str) -> Option<Page> {
        Some(match name {
            "overview" => Page::Overview,
            "whitelist" => Page::Whitelist,
            "apps" => Page::Apps,
            "network" => Page::Network,
            "leaklock" => Page::LeakLock,
            "pfrules" => Page::PfRules,
            "leaktest" => Page::Leak,
            "events" => Page::Events,
            "settings" => Page::Settings,
            "log" => Page::Log,
            _ => return None,
        })
    }

    fn editable(self) -> bool {
        matches!(self, Page::Whitelist | Page::Apps | Page::Network | Page::LeakLock | Page::Leak | Page::Settings)
    }
}

/// 程序选择器选中的程序加到哪个列表。
#[derive(PartialEq, Clone, Copy)]
enum PickFor {
    /// 受控应用。
    Apps,
    /// 全局断网的例外程序。
    AllowApps,
    /// 防泄露锁的放行程序。
    LockApps,
}

struct ProcPicker {
    filter: String,
    list: Vec<procs::ProcInfo>,
    target: PickFor,
    /// 后台线程正在读取的进程列表（列出全部进程要逐个打开，不在界面线程里做）。
    loading: Option<mpsc::Receiver<Vec<procs::ProcInfo>>>,
}

impl ProcPicker {
    fn open(target: PickFor, ctx: &egui::Context) -> Self {
        let mut p = Self { filter: String::new(), list: Vec::new(), target, loading: None };
        p.reload(ctx);
        p
    }

    fn reload(&mut self, ctx: &egui::Context) {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new().name("list-processes".into()).spawn(move || {
            let _ = tx.send(procs::list_processes());
            ctx.request_repaint();
        });
        match spawned {
            Ok(_) => self.loading = Some(rx),
            Err(_) => self.list = procs::list_processes(),
        }
    }

    /// 取回后台读到的列表；返回是否还在读取。
    fn poll(&mut self) -> bool {
        let Some(rx) = &self.loading else { return false };
        match rx.try_recv() {
            Ok(list) => {
                self.list = list;
                self.loading = None;
                false
            }
            Err(mpsc::TryRecvError::Empty) => true,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.loading = None;
                false
            }
        }
    }
}

/// 概览上最近一条连接记录最多多久重新读取一次（状态变化时立即读取）。
const OVERVIEW_EVENTS_EVERY: Duration = Duration::from_secs(10);

/// 列表里的程序文件还在不在（「文件不存在」标记）。在后台线程里检查，结果用一会儿：
/// 页面每帧都要显示这一列，程序放在网络共享上、共享连不上时，一次检查可能卡上几十秒，界面也会跟着卡住。
/// 检查线程最多 [`FileCheck::WORKERS`] 个，从同一个队列里取路径：列表很长、共享又连不上时也不会一下子开出几十个线程。
#[derive(Default)]
struct FileCheck {
    shared: Arc<Mutex<FileState>>,
}

#[derive(Default)]
struct FileState {
    known: std::collections::HashMap<PathBuf, FileEntry>,
    /// 等着检查的路径（先进先出）。
    queue: std::collections::VecDeque<PathBuf>,
    /// 正在运行的检查线程数。
    workers: usize,
}

#[derive(Default)]
struct FileEntry {
    /// 上次检查的结果（还没有结果时为 None）。
    exists: Option<bool>,
    /// 上次开始检查的时刻。
    checked: Option<Instant>,
    /// 在排队或正在检查（卡住时不再重复排队）。
    pending: bool,
}

impl FileCheck {
    /// 显示着的时候多久重新检查一次。
    const EVERY: Duration = Duration::from_secs(5);
    /// 最多同时几个检查线程。
    const WORKERS: usize = 4;

    /// 文件不存在。还没有结果时当作存在；结果有变化时刷新界面。
    fn missing(&self, path: &std::path::Path, ctx: &egui::Context) -> bool {
        self.missing_with(path, ctx, |p| p.exists())
    }

    /// 同 [`FileCheck::missing`]，用 `exists` 检查（测试里换成慢的、或者会卡住的）。
    fn missing_with(&self, path: &std::path::Path, ctx: &egui::Context, exists: fn(&std::path::Path) -> bool) -> bool {
        let mut s = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let e = s.known.entry(path.to_path_buf()).or_default();
        let missing = e.exists == Some(false);
        if e.pending || e.checked.is_some_and(|t| t.elapsed() < Self::EVERY) {
            return missing;
        }
        e.pending = true;
        e.checked = Some(Instant::now());
        s.queue.push_back(path.to_path_buf());
        if s.workers >= Self::WORKERS {
            return missing;
        }
        s.workers += 1;
        drop(s);
        let (shared, ctx2) = (self.shared.clone(), ctx.clone());
        let spawned = std::thread::Builder::new().name("file-check".into()).spawn(move || Self::work(&shared, &ctx2, exists));
        if spawned.is_err() {
            // 开不出线程（资源耗尽）：别的检查线程也没有时，排着的路径没人取，撤掉它们的排队标记，过一会儿再试
            let mut s = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
            s.workers -= 1;
            if s.workers == 0 {
                let FileState { known, queue, .. } = &mut *s;
                for p in queue.drain(..) {
                    if let Some(e) = known.get_mut(&p) {
                        e.pending = false;
                    }
                }
            }
        }
        missing
    }

    /// 检查线程：从队列里取路径检查，队列空了就结束。
    fn work(shared: &Mutex<FileState>, ctx: &egui::Context, exists: fn(&std::path::Path) -> bool) {
        loop {
            let path = {
                let mut s = shared.lock().unwrap_or_else(PoisonError::into_inner);
                match s.queue.pop_front() {
                    Some(p) => p,
                    None => {
                        s.workers -= 1;
                        return;
                    }
                }
            };
            let now = exists(&path);
            let changed = {
                let mut s = shared.lock().unwrap_or_else(PoisonError::into_inner);
                s.known.get_mut(&path).is_some_and(|e| {
                    e.pending = false;
                    e.exists.replace(now) != Some(now)
                })
            };
            // 放开锁之后再请求刷新
            if changed {
                ctx.request_repaint();
            }
        }
    }
}

/// 每帧都要显示、但不必每帧重新取的数据（日志、连接记录）：最多每 [`Refreshing::EVERY`] 取一次，
/// 各帧共用同一份，不再每帧复制几百行日志或上千条记录。
struct Refreshing<T> {
    at: Option<Instant>,
    data: Arc<T>,
}

impl<T: Default> Default for Refreshing<T> {
    fn default() -> Self {
        Self { at: None, data: Arc::new(T::default()) }
    }
}

impl<T> Refreshing<T> {
    const EVERY: Duration = Duration::from_millis(500);

    fn get(&mut self, ctx: &egui::Context, fetch: impl FnOnce() -> T) -> Arc<T> {
        self.get_every(ctx, Self::EVERY, fetch)
    }

    /// 同 [`Self::get`]，最多每 `every` 取一次。
    fn get_every(&mut self, ctx: &egui::Context, every: Duration, fetch: impl FnOnce() -> T) -> Arc<T> {
        if self.at.is_none_or(|t| t.elapsed() >= every) {
            self.data = Arc::new(fetch());
            self.at = Some(Instant::now());
        }
        // 页面开着时按这个间隔刷新，新内容最多晚这么久出现
        ctx.request_repaint_after(every);
        self.data.clone()
    }

    /// 内容刚被清空等：下一帧重新取。
    fn invalidate(&mut self) {
        self.at = None;
    }
}

struct App {
    /// 显卡支持的最大贴图边长（第一帧由界面框架给出），见 [`theme::atlas_side`]。
    gpu_max_texture: Option<usize>,
    backend: Arc<dyn Backend>,
    status: Arc<Mutex<Status>>,
    show_requested: Arc<AtomicBool>,
    /// 已保存/已应用的配置。
    applied: RawConfig,
    /// 正在编辑的配置。
    draft: RawConfig,
    /// 出口 IP 查询服务、IPv6 查询服务的列表（调整顺序、增删、检测）。
    services: services::ServiceList,
    v6_services: services::ServiceList,
    page: Page,
    new_entry: String,
    entry_error: Option<String>,
    /// 全局断网例外地址的输入框。
    new_remote: String,
    remote_error: Option<String>,
    /// 「防泄露锁」页的输入状态。
    lock: lock::LockUi,
    /// 「pf 规则」页的状态。
    pf: pfview::PfUi,
    /// (是否成功, 文本, 时间)
    message: Option<(bool, String, Instant)>,
    /// 刚保存、还没确认规则已按它更新的配置版本。
    applying: Option<u64>,
    /// 保存后规则没能马上按新配置生效、正在重试：配置版本，以及保存栏上那条提示的时间。
    /// 引擎重试成功后把提示换成「已生效」（否则红色的提示会一直留着）。
    retrying: Option<(u64, Instant)>,
    load_error: Option<String>,
    picker: Option<ProcPicker>,
    files: FileCheck,
    logs_cache: Refreshing<Vec<String>>,
    events_cache: Refreshing<Vec<crate::eventlog::ConnEvent>>,
    /// 概览「连接记录」一行显示的最近一条阻断 / 恢复记录；状态（代次，是否阻断）和它上次变化的时刻。
    last_event: Refreshing<Option<crate::eventlog::ConnEvent>>,
    last_event_key: Option<((u64, bool), Instant)>,
    autostart: bool,
    hide_on_first_frame: bool,
    /// 窗口收在托盘 / 菜单栏里。这时不画页面、不定时刷新：Windows 上隐藏的窗口每次请求刷新
    /// 仍会把整个界面完整地画一遍（系统不告诉界面框架窗口看不见了）。后台状态照常在 `logic` 里处理。
    hidden: bool,
    /// 这次收起的时刻：刚收起的一小会儿照常画页面，见 `ui`。
    hidden_since: Instant,
    /// macOS：窗口收到菜单栏后释放画布，见 [`park`]。
    park: park::Park,
    /// macOS：主窗口（设置不透明度用，见 `tray::set_window_alpha`）。
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    window_view: Option<usize>,
    /// 已经处理过第一帧。
    started: bool,
    /// 当前已应用到界面的外观。
    shown_appearance: Option<Appearance>,
    /// 页面切换动效：上一帧显示的页面及切换时刻。
    shown_page: Page,
    page_since: f64,
    /// 正在进行的后台服务安装/卸载及其说明。
    service_job: Option<(Job, &'static str)>,
    service_error: Option<String>,
    /// macOS 网络扩展的安装状态（系统一侧），以及上次请求刷新的时间。
    netext: crate::netext::State,
    netext_refreshed: Option<Instant>,
    /// 泄露测试页的状态与结果。
    leak: leak::LeakUi,
    /// 第一帧开始泄露测试。
    run_leak_test: bool,
    /// 开头几帧把页面滚动到这里（截图用），以及还剩几帧。
    start_scroll: Option<(f32, u32)>,
    /// 已保存的配置，供后台任务（自动泄露测试、检查更新）读取。
    shared_cfg: Arc<Mutex<RawConfig>>,
    auto_leak: Arc<Mutex<auto::AutoLeak>>,
    update: Arc<Mutex<auto::UpdateState>>,
    /// 「立即检查更新」。
    update_tx: mpsc::Sender<config::UpdateConfig>,
    gui_state: auto::GuiState,
    /// 「VPN 守护」网卡名称的文本框。
    vpn_text: String,
    /// 本机网卡（设置页显示可选的 VPN 网卡），以及上次读取的时间。
    adapters: (Option<Instant>, Vec<(String, String, bool)>),
    /// 连接记录页的筛选。
    event_filter: Option<Kind>,
}

/// 启动时读取配置，返回配置和要在概览上提示的问题。
#[cfg(not(target_os = "macos"))]
fn load_config(path: &std::path::Path) -> Result<(Config, Option<String>)> {
    let saved_as = |broken: &Option<std::path::PathBuf>| match broken {
        Some(b) => format!("原文件已另存为 {}。", b.display()),
        None => String::new(),
    };
    // 与后台服务共用的启动入口：配置文件丢失但最近有效的副本还在时用副本恢复，而不是当作首次启动
    Ok(match Config::load_startup(path) {
        config::Loaded::Missing => {
            log::info!("配置文件不存在，将使用默认设置：{}", path.display());
            (Config::from_raw(RawConfig::default())?, None)
        }
        config::Loaded::Ok(c) => (c, None),
        config::Loaded::LastGood { cfg: c, error, broken } => {
            let msg = format!(
                "已改用最近一次有效的配置（受控应用、白名单等与上次成功保存时相同）。{}检查各项设置后点「保存并应用」，会覆盖有误的文件。{error}",
                saved_as(&broken)
            );
            (c, Some(msg))
        }
        config::Loaded::Failed { error: e, broken } => {
            log::error!("{e}");
            let msg = format!(
                "没有可用的最近有效配置，当前按默认设置运行：没有受控应用，也没有开启全局断网，出口不在白名单时不会拦截任何连接。{}请检查各项设置后点「保存并应用」。{e}",
                saved_as(&broken)
            );
            (Config::from_raw(RawConfig::default())?, Some(msg))
        }
    })
}

/// macOS：配置文件属于 root 运行的后台服务，界面连上服务后以服务的配置为准（见 [`start_backend`]），
/// 这里读到的只在连不上服务时占位。所以只读：不像服务那样在它的目录里写最近有效配置的副本、
/// 另存有误的文件（界面以登录用户运行，没有权限，每次启动都会失败）。
/// 存了令牌或代理密码后配置文件只让 root 读写：读不了时直接用默认设置占位，不当作配置有误。
#[cfg(target_os = "macos")]
fn load_config(path: &std::path::Path) -> Result<(Config, Option<String>)> {
    let default = || Config::from_raw(RawConfig::default());
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied) => {
            log::debug!("不读取配置文件 {}（{e}），以后台服务的配置为准", path.display());
            return Ok((default()?, None));
        }
        Err(e) => {
            log::warn!("无法读取配置文件 {}: {e}", path.display());
            return Ok((default()?, None));
        }
    };
    match Config::parse_lenient(&text) {
        Ok(c) => Ok((c, None)),
        Err(e) => {
            log::warn!("配置文件 {} 有误: {e:#}", path.display());
            let msg = format!("配置文件 {} 有误，连上后台服务后以服务正在使用的设置为准：{e:#}", path.display());
            Ok((default()?, Some(msg)))
        }
    }
}

pub fn run(opts: Options) -> Result<()> {
    let (cfg, load_error) = load_config(&opts.config_path)?;

    let viewport = egui::ViewportBuilder::default()
        .with_title(if UNIFIED_TITLEBAR { "Egress Guard" } else { WINDOW_TITLE })
        .with_fullsize_content_view(UNIFIED_TITLEBAR)
        .with_titlebar_shown(!UNIFIED_TITLEBAR)
        .with_title_shown(!UNIFIED_TITLEBAR)
        .with_inner_size(park::DEFAULT_SIZE)
        .with_min_inner_size(park::MIN_SIZE)
        .with_icon(egui::IconData { rgba: icons::shield_rgba(64, Shade::Green), width: 64, height: 64 });
    let native = native_options(viewport);
    let start_page = opts.start_page.as_deref().and_then(Page::from_name).unwrap_or(Page::Overview);

    eframe::run_native(
        "egress-guard",
        native,
        Box::new(move |cc| {
            theme::setup_fonts(&cc.egui_ctx);
            theme::apply_style(&cc.egui_ctx);
            #[cfg(target_os = "macos")]
            let window_view = tray::window_view(cc);
            #[cfg(not(target_os = "macos"))]
            let window_view = None;
            let ctx = cc.egui_ctx.clone();
            let status = Arc::new(Mutex::new(Status::default()));
            let (tray_tx, tray_rx) = mpsc::channel();

            let reporter: engine::Reporter = {
                let status = status.clone();
                let ctx = ctx.clone();
                // 托盘只在显示的内容变了时更新
                let last_tray: Mutex<Option<tray::TrayState>> = Mutex::new(None);
                Arc::new(move |s: &Status| {
                    *status.lock().unwrap() = s.clone();
                    notify_new_pending(s);
                    let t = tray_state(s);
                    let mut last = last_tray.lock().unwrap();
                    if last.as_ref() != Some(&t) {
                        let _ = tray_tx.send(tray_state(s));
                        *last = Some(t);
                        tray::wake();
                    }
                    drop(last);
                    ctx.request_repaint();
                })
            };
            let (backend, cfg, from_service) = start_backend(cfg, &opts.config_path, reporter);
            let load_error = load_error.filter(|_| !from_service);
            let show_requested = Arc::new(AtomicBool::new(false));
            tray::spawn(
                tray::TrayCtx {
                    egui_ctx: ctx.clone(),
                    show_requested: show_requested.clone(),
                    backend: backend.clone(),
                    window_title: WINDOW_TITLE.into(),
                },
                tray_rx,
            );

            let raw = cfg.to_raw();
            let leak = leak::LeakUi::new(&raw.leak_test.stun_servers);
            let shared_cfg = Arc::new(Mutex::new(raw.clone()));
            let auto_leak = Arc::new(Mutex::new(auto::AutoLeak::default()));
            auto::LeakScheduler {
                status: status.clone(),
                config: shared_cfg.clone(),
                job: leak.job.clone(),
                backend: backend.clone(),
                ctx: ctx.clone(),
                state: auto_leak.clone(),
            }
            .spawn();
            let update = Arc::new(Mutex::new(auto::UpdateState::default()));
            let (update_tx, update_rx) = mpsc::channel();
            auto::UpdateChecker { config: shared_cfg.clone(), state: update.clone(), manual: update_rx, ctx: ctx.clone() }
                .spawn();
            Ok(Box::new(App {
                leak,
                shared_cfg,
                auto_leak,
                update,
                update_tx,
                gui_state: auto::GuiState::load(),
                vpn_text: raw.vpn.interfaces.join("\n"),
                adapters: (None, Vec::new()),
                event_filter: None,
                run_leak_test: opts.run_leak_test,
                start_scroll: opts.scroll.map(|y| (y, 30)),
                autostart: backend.autostart_enabled(),
                backend,
                status,
                show_requested,
                services: Default::default(),
                v6_services: Default::default(),
                applied: raw.clone(),
                draft: raw,
                page: start_page,
                new_entry: String::new(),
                entry_error: None,
                new_remote: String::new(),
                remote_error: None,
                lock: lock::LockUi::default(),
                pf: Default::default(),
                message: None,
                applying: None,
                retrying: None,
                load_error,
                picker: None,
                files: Default::default(),
                logs_cache: Default::default(),
                events_cache: Default::default(),
                last_event: Default::default(),
                last_event_key: None,
                hide_on_first_frame: opts.start_minimized,
                hidden: false,
                hidden_since: Instant::now(),
                park: park::Park::new(window_view.is_some()),
                window_view,
                started: false,
                shown_appearance: None,
                shown_page: start_page,
                page_since: f64::NEG_INFINITY,
                service_job: None,
                service_error: None,
                netext: Default::default(),
                netext_refreshed: None,
                gpu_max_texture: None,
            }))
        }),
    )
    .map_err(|e| anyhow::anyhow!("界面启动失败: {e}"))
}

/// 界面窗口的 eframe 设置（正式界面与剪贴板自检共用，保证自检测到的就是用户用的那一套）。
fn native_options(viewport: egui::ViewportBuilder) -> eframe::NativeOptions {
    #[allow(unused_mut)]
    let mut native = eframe::NativeOptions { viewport, ..Default::default() };
    // macOS：菜单栏应用，不在程序坞显示图标（与 Info.plist 的 LSUIElement 一致）
    #[cfg(target_os = "macos")]
    {
        native.event_loop_builder = Some(Box::new(|b| {
            use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
            b.with_activation_policy(ActivationPolicy::Accessory);
        }));
    }
    native
}

/// 剪贴板自检（CI 用）：程序启动时复制的文字。
pub const CLIPBOARD_PROBE_COPY: &str = "egress-guard-copy-ok";

/// 发一条测试通知，打印使用的方式（CI 用：之后截图看通知有没有出现）。
pub fn notify_selftest() -> Result<()> {
    let how = notify::try_show("Egress Guard 通知测试", "自动泄露测试发现泄露、发现新版本时会这样提醒你。")?;
    eprintln!("已发送通知：{how}");
    Ok(())
}

/// 剪贴板自检（CI 用）：打开一个只有输入框的窗口并让它获得焦点。
///
/// 第一帧把 [`CLIPBOARD_PROBE_COPY`] 复制到系统剪贴板（检查「复制」能到达其他程序）；复制完、窗口也拿到焦点后
/// 写出空文件 `<out>.ready`。CI 看到它再往系统剪贴板放一段文字、模拟按下 ⌘V / Ctrl+V，输入框里一有内容
/// 就写入 `out`（JSON：`{"pasted": "..."}`）并退出（检查「粘贴」能从其他程序拿到内容）；按键没送到这个窗口时
/// CI 可以把窗口调到前台再按。`seconds` 秒后还没有粘贴进来也照样写入（内容为空）并退出。
///
/// 窗口不在前台时每 0.5 秒再要一次焦点：Windows 不一定答应把窗口放到前台（前台锁），只要一次的话
/// 窗口可能一直在后面，按键就送到了别的窗口。
pub fn clipboard_selftest(out: PathBuf, seconds: f64) -> Result<()> {
    struct Probe {
        text: String,
        out: PathBuf,
        deadline: f64,
        started: bool,
        /// 上次要焦点的时间。
        focus_asked: f64,
        ready: bool,
        done: bool,
    }
    /// 先写临时文件再改名：CI 看到文件时内容已经完整。
    fn write_file(path: &std::path::Path, text: &str) {
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        if let Err(e) = std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, path)) {
            eprintln!("无法写入 {}: {e}", path.display());
        }
    }
    impl eframe::App for Probe {
        fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
            let (now, focused) = ctx.input(|i| (i.time, i.viewport().focused == Some(true)));
            if !self.started {
                self.started = true;
                ctx.copy_text(CLIPBOARD_PROBE_COPY.to_owned());
            } else if focused && !self.ready {
                // 第一帧结束时复制的文字已经交给了系统剪贴板
                self.ready = true;
                let mut ready = self.out.as_os_str().to_owned();
                ready.push(".ready");
                write_file(std::path::Path::new(&ready), "");
            }
            if !focused && now - self.focus_asked >= 0.5 {
                self.focus_asked = now;
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                #[cfg(target_os = "macos")]
                tray::bring_to_front();
            }
            if !self.done && (!self.text.is_empty() || now >= self.deadline) {
                self.done = true;
                write_file(&self.out, &serde_json::json!({ "pasted": self.text }).to_string());
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            ctx.request_repaint_after(Duration::from_millis(100));
        }

        fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.label("剪贴板自检");
                let r = ui.add(egui::TextEdit::singleline(&mut self.text).desired_width(f32::INFINITY));
                r.request_focus();
            });
        }
    }

    let viewport = egui::ViewportBuilder::default().with_title("Egress Guard 剪贴板自检").with_inner_size([420.0, 120.0]);
    eframe::run_native(
        "egress-guard-clipboard-selftest",
        native_options(viewport),
        Box::new(move |cc| {
            theme::setup_fonts(&cc.egui_ctx);
            Ok(Box::new(Probe {
                text: String::new(),
                out,
                deadline: seconds,
                started: false,
                focus_asked: f64::NEG_INFINITY,
                ready: false,
                done: false,
            }))
        }),
    )
    .map_err(|e| anyhow::anyhow!("界面启动失败: {e}"))
}

/// 启动引擎。Windows/Linux：在本进程中运行；macOS：连接 root 后台服务，并以服务的配置为准。
/// 第三项：配置是不是后台服务给的（是的话，界面自己读配置文件时的问题已经过时）。
#[cfg(not(target_os = "macos"))]
fn start_backend(cfg: Config, config_path: &std::path::Path, reporter: engine::Reporter) -> (Arc<dyn Backend>, Config, bool) {
    let learned = crate::learned_file(config_path);
    crate::eventlog::init(&crate::events_file(config_path));
    let engine = Arc::new(engine::spawn(cfg.clone(), false, false, Some(learned), reporter));
    (Arc::new(backend::Local { engine, config_path: config_path.to_path_buf(), commit: Default::default() }), cfg, false)
}

#[cfg(target_os = "macos")]
fn start_backend(cfg: Config, _config_path: &std::path::Path, reporter: engine::Reporter) -> (Arc<dyn Backend>, Config, bool) {
    let remote = backend::Remote::start(reporter);
    match remote.take_new_config().and_then(|raw| Config::from_raw(raw).ok()) {
        Some(c) => (remote, c, true),
        None => (remote, cfg, false),
    }
}

/// 引擎在界面进程里运行（Windows）：没有「连不上后台服务」这回事，
/// 没在运行、又报告了错误，是引擎线程异常退出了（见 `engine::spawn`）。
const LOCAL_ENGINE: bool = !cfg!(target_os = "macos");

/// 引擎线程异常退出（Windows）：已有的阻断规则保持在退出前的样子，要重新打开程序才能恢复。
fn engine_failed(s: &Status) -> bool {
    LOCAL_ENGINE && !s.running && s.backend_error.is_some()
}

fn tray_state(s: &Status) -> tray::TrayState {
    let (shade, what) = if engine_failed(s) {
        (Shade::Amber, "引擎已停止，请退出并重新打开程序".to_string())
    } else if !s.running {
        (Shade::Gray, if s.backend_error.is_some() { "未连接后台服务" } else { "已停止" }.to_string())
    } else if inert(s) {
        (Shade::Amber, "未拦截（网络扩展、全局断网都未启用）".to_string())
    } else if let Some(e) = &s.apply_error {
        (Shade::Amber, shorten(e, 60))
    } else if s.blocked && s.degraded.is_some() {
        // 例如有受控应用的阻断规则没能加上：不能只显示「已阻断」
        (Shade::Amber, "已阻断，但规则没有全部生效".to_string())
    } else if s.blocked {
        (Shade::Red, "已阻断".to_string())
    } else if s.egress_ip.is_some() {
        (Shade::Green, "已放行".to_string())
    } else {
        (Shade::Gray, "检测中".to_string())
    };
    let shade = if s.simulated && s.running { Shade::Amber } else { shade };
    let mut tooltip = format!("出口 IP 网络控制：{what}");
    if let Some(ip) = s.egress_ip {
        tooltip.push_str(&format!("\n出口 IP：{ip}"));
    }
    if let Some(r) = s.block_reason.as_deref().filter(|_| s.blocked) {
        tooltip.push_str(&format!("\n{}", shorten(r, 60)));
    }
    if let Some(d) = s.degraded.as_deref().filter(|_| s.running) {
        tooltip.push_str(&format!("\n{}", shorten(d, 60)));
    }
    if s.simulated {
        tooltip.push_str("\n模拟模式（规则未生效）");
    }
    // Windows 的托盘提示最多 128 个字符（含结尾的 0），超出的部分由这里截掉，而不是交给系统
    if cfg!(windows) {
        tooltip = shorten(&tooltip, 120);
    }
    tray::TrayState {
        shade,
        tooltip,
        #[cfg(target_os = "macos")]
        status_line: status_line(s),
    }
}

/// macOS 菜单栏菜单第一行：一句话说明现在的状态。
#[cfg(target_os = "macos")]
fn status_line(s: &Status) -> String {
    let line = if !s.running {
        if s.backend_error.is_some() { "未连接后台服务".to_owned() } else { "已停止".to_owned() }
    } else if inert(s) {
        "未拦截：网络扩展、全局断网都没有启用".to_owned()
    } else if let Some(e) = &s.apply_error {
        shorten(e, 40)
    } else if let (true, Some(d)) = (s.blocked, &s.degraded) {
        format!("已切断网络，但规则没有全部生效：{}", shorten(d, 30))
    } else if s.blocked {
        match s.egress_ip {
            Some(ip) => format!("已切断网络：出口 IP {ip} 不在白名单"),
            None => "已切断网络：正在确认出口 IP".to_owned(),
        }
    } else if let Some(ip) = s.egress_ip {
        format!("网络已放行：出口 IP {ip}")
    } else {
        "正在检测出口 IP…".to_owned()
    };
    if s.simulated { format!("{line}（模拟模式）") } else { line }
}

/// 阻断范围的名称。只能整机断网时（macOS 网络扩展未连接）直接说「网络」。
fn scope_name(s: &Status) -> &'static str {
    if !s.per_app {
        "网络"
    } else if s.block_all {
        "全部网络"
    } else {
        "受控应用"
    }
}

/// 引擎判定要阻断，但按应用断网不可用（macOS 网络扩展未连接）而全局断网又没开，实际什么也不拦截。
fn inert(s: &Status) -> bool {
    s.running && s.blocked && !s.per_app && !s.block_all && !s.simulated
}

/// 保存的配置（版本 `version`）现在的情况，见 [`App::poll_applying`]。
#[derive(Debug, PartialEq)]
enum Applied {
    /// 引擎还没处理到这个版本。
    Pending,
    /// 之后又有新的配置。
    Superseded,
    /// 规则没能按新配置更新（引擎在重试）。
    ConfigFailed(String),
    /// 规则还没生效：阻断 / 放行没能切换（引擎每 5 秒重试）。
    SwitchFailed(String),
    /// 已按这个版本生效。
    Done,
}

fn applied_state(s: &Status, version: u64) -> Applied {
    if s.config_version < version {
        Applied::Pending
    } else if s.config_version > version {
        Applied::Superseded
    } else if let Some(e) = &s.config_apply_error {
        Applied::ConfigFailed(e.clone())
    } else if let Some(e) = &s.apply_error {
        Applied::SwitchFailed(e.clone())
    } else {
        Applied::Done
    }
}

/// 概览主视觉的闸门状态。只有真的在检测时才播放「检测中」的动效：检测失败、出口未知但没有阻断时
/// （失败次数还没到、或者设置为失败时放行 / 保持）是静止的「未确认」，否则会一直以屏幕刷新率重画。
fn route_state(s: &Status) -> theme::Route {
    if inert(s) {
        theme::Route::Open
    } else if !s.running || s.blocked {
        theme::Route::Closed
    } else if s.egress_ip.is_some() {
        theme::Route::Open
    } else if s.checking {
        theme::Route::Checking
    } else {
        theme::Route::Unknown
    }
}

/// 概览大标题：带上阻断范围（「受控应用已阻断」），未运行或未拦截时不带。
fn headline(s: &Status, title: &str) -> String {
    if !s.running || inert(s) { title.to_owned() } else { format!("{}{title}", scope_name(s)) }
}

/// 状态的展示信息：标题、说明（说的是接下来会发生什么）、颜色。
fn describe(s: &Status, p: &Palette) -> (&'static str, String, Color32) {
    if !s.running {
        match &s.backend_error {
            // 引擎自己的说明里已经写了规则保持不变、重新启动程序后恢复
            Some(e) if engine_failed(s) => ("引擎已停止", format!("{e}。"), p.orange),
            Some(e) => ("未连接", format!("{e}。"), p.gray),
            None => ("已停止", "后台引擎没有运行。".into(), p.gray),
        }
    } else if inert(s) {
        ("未拦截", "出口 IP 没有通过白名单，但网络扩展没有启用、全局断网也没有开启，什么也没有切断。".into(), p.orange)
    } else if let Some(e) = &s.apply_error {
        ("未生效", format!("{e}。每 5 秒自动重试一次。"), p.orange)
    } else if s.blocked {
        let why = match (&s.block_reason, s.egress_ip, &s.detect_error) {
            (Some(r), _, _) if s.egress_ip.is_some() || !s.checking => format!("{r}。出口回到白名单后会自动恢复。"),
            (_, Some(_), _) => "出口 IP 不在白名单内。出口回到白名单后会自动恢复。".into(),
            (_, None, Some(_)) => "无法确定出口 IP，为安全起见保持断网。".into(),
            (_, None, None) => "正在确认出口 IP，确认前保持断网。".into(),
        };
        ("已阻断", why, p.red)
    } else if s.egress_ip.is_some() {
        let why = if s.vpn_guarded.is_empty() {
            "出口 IP 在白名单内。网络一有变化就会重新检查。".to_owned()
        } else {
            format!("出口 IP 在白名单内。VPN（{}）一断开就立即断网。", s.vpn_guarded.join("、"))
        };
        ("已放行", why, p.green)
    } else if s.detect_error.is_some() {
        ("状态未知", "出口 IP 检测失败，按「检测失败时」的设置保持当前状态。".into(), p.orange)
    } else {
        ("检测中", "正在确认出口 IP…".into(), p.gray)
    }
}

impl App {
    fn dirty(&self) -> bool {
        self.draft != self.applied
    }

    fn notify(&mut self, ok: bool, text: impl Into<String>) {
        self.message = Some((ok, text.into(), Instant::now()));
    }

    fn save_and_apply(&mut self) {
        self.sync_services();
        match Config::from_raw(self.draft.clone()).and_then(|cfg| {
            let version = self.backend.apply(&cfg)?;
            Ok((cfg, version))
        }) {
            Ok((cfg, version)) => {
                self.set_applied(cfg.to_raw());
                self.load_error = None;
                if version == 0 {
                    self.notify(true, "已保存并生效");
                } else {
                    // 等引擎处理到这个版本再说结果（poll_applying）
                    self.applying = Some(version);
                    self.notify(true, "已保存，正在应用规则…");
                }
            }
            Err(e) => self.notify(false, format!("保存失败：{e:#}")),
        }
    }

    /// 保存后，引擎处理到这个版本时报告规则是否已按新配置更新；没能更新时继续跟踪，
    /// 引擎重试成功后告诉用户。
    fn poll_applying(&mut self) {
        if let Some(version) = self.applying {
            let r = applied_state(&self.status.lock().unwrap(), version);
            let retrying = matches!(r, Applied::ConfigFailed(_) | Applied::SwitchFailed(_));
            match r {
                Applied::Pending => return,
                // 之后又有一次保存（可能来自另一个界面）：以最新状态为准
                Applied::Superseded => self.notify(true, "已保存；之后又有新的配置，按最新配置生效"),
                Applied::ConfigFailed(e) => self.notify(false, format!("已保存，但规则没能按新配置更新：{e}")),
                Applied::SwitchFailed(e) => self.notify(false, format!("已保存，规则还没生效，正在每 5 秒重试：{e}")),
                Applied::Done => self.notify(true, "已保存并生效"),
            }
            self.applying = None;
            self.retrying = if retrying { self.message.as_ref().map(|m| (version, m.2)) } else { None };
            return;
        }
        let Some((version, at)) = self.retrying else { return };
        // 提示已经被别的操作换掉了（撤销、再次保存等）：不再跟踪
        if self.message.as_ref().map(|m| m.2) != Some(at) {
            self.retrying = None;
            return;
        }
        let r = {
            let s = self.status.lock().unwrap();
            // 后台没在运行（例如与后台服务断开）时看不出结果，等它回来
            if !s.running {
                return;
            }
            applied_state(&s, version)
        };
        match r {
            Applied::Done => {
                self.retrying = None;
                self.notify(true, "规则已按新配置生效");
            }
            // 之后又有新的配置：这条提示说的已经不是现在的配置了
            Applied::Superseded => {
                self.retrying = None;
                self.message = None;
            }
            Applied::Pending | Applied::ConfigFailed(_) | Applied::SwitchFailed(_) => {}
        }
    }

    /// 采用新的已保存配置（保存成功、后台服务推来新配置时）。
    fn set_applied(&mut self, raw: RawConfig) {
        *self.shared_cfg.lock().unwrap() = raw.clone();
        self.applied = raw;
        self.draft = self.applied.clone();
        self.reset_texts();
    }

    /// 让文本框与 draft 一致。
    fn reset_texts(&mut self) {
        self.vpn_text = self.draft.vpn.interfaces.join("\n");
        self.leak.reset_text(&self.draft.leak_test.stun_servers);
    }

    fn revert(&mut self) {
        self.draft = self.applied.clone();
        self.reset_texts();
        self.message = None;
        self.entry_error = None;
        self.remote_error = None;
        self.lock.clear_error();
    }

    /// 让 draft 与文本框（VPN 守护的网卡名称）一致。
    fn sync_services(&mut self) {
        self.draft.vpn.interfaces = self.vpn_text.lines().map(|l| l.trim().to_owned()).filter(|l| !l.is_empty()).collect();
    }

    /// 设置页检测查询服务用的设置：正在编辑的超时和代理。
    fn probe_settings(&self, family: crate::egress::Family) -> services::ProbeSettings {
        services::ProbeSettings::from_config(&self.draft.detect, family)
    }

    /// macOS 的全局断网（pf）只放行后台服务自己的检测，界面发出的检测请求在断网期间也会被切断。
    /// Windows 上引擎就在界面进程里，规则放行本程序，不受影响。
    fn probe_blocked_note(&self, ui: &mut egui::Ui, p: &Palette) {
        if cfg!(target_os = "macos") && self.applied.block_all.enabled && self.status.lock().unwrap().blocked {
            theme::footnote(ui, p, "全局断网正在生效：这里的检测请求也会被切断，会显示失败。放行后再检测，结果才准确。");
        }
    }

    fn add_whitelist_entry(&mut self, entry: String) {
        let entry = entry.trim().to_owned();
        if entry.is_empty() {
            return;
        }
        match parse_net(&entry) {
            Ok(_) if self.draft.whitelist.iter().any(|e| e == &entry) => {
                self.entry_error = Some("该条目已存在".into());
            }
            Ok(_) => {
                self.draft.whitelist.push(entry);
                self.new_entry.clear();
                self.entry_error = None;
            }
            Err(e) => self.entry_error = Some(format!("{e}")),
        }
    }

    fn add_app(&mut self, path: PathBuf) {
        let key = procs::normalize_path(&path.to_string_lossy());
        if !self.draft.apps.iter().any(|a| procs::normalize_path(&a.to_string_lossy()) == key) {
            self.draft.apps.push(path);
        }
    }

    fn add_allow_app(&mut self, path: PathBuf) {
        let key = procs::normalize_path(&path.to_string_lossy());
        let list = &mut self.draft.block_all.allow_apps;
        if !list.iter().any(|a| procs::normalize_path(&a.to_string_lossy()) == key) {
            list.push(path);
        }
    }

    fn add_remote_entry(&mut self) {
        let entry = self.new_remote.trim().to_owned();
        if entry.is_empty() {
            return;
        }
        match parse_net(&entry) {
            Ok(net) => {
                let text = crate::config::format_net(&net);
                if self.draft.block_all.allow_remote.contains(&text) {
                    self.remote_error = Some("该地址已存在".into());
                } else {
                    self.draft.block_all.allow_remote.push(text);
                    self.new_remote.clear();
                    self.remote_error = None;
                }
            }
            Err(_) => self.remote_error = Some(format!("无法解析为 IP 或 CIDR：{entry}")),
        }
    }

    // ---------------- 后台服务（macOS） ----------------

    /// 在线程中安装/卸载后台服务（期间系统会弹出管理员密码对话框）。
    fn start_service_job(&mut self, ctx: &egui::Context, install: bool) {
        let job: Job = Arc::new(Mutex::new(None));
        let (b, j, ctx) = (self.backend.clone(), job.clone(), ctx.clone());
        std::thread::spawn(move || {
            let r = if install { b.install_service() } else { b.uninstall_service() };
            *j.lock().unwrap() = Some(r.map_err(|e| format!("{e:#}")));
            ctx.request_repaint();
        });
        self.service_error = None;
        self.service_job = Some((job, if install { "后台服务已安装" } else { "后台服务已卸载" }));
    }

    fn poll_service_job(&mut self) {
        let done = self.service_job.as_ref().and_then(|(j, msg)| j.lock().unwrap().take().map(|r| (r, *msg)));
        if let Some((r, msg)) = done {
            self.service_job = None;
            // 安装/卸载会改变自动启动的状态（卸载时一并关闭）
            self.autostart = self.backend.autostart_enabled();
            match r {
                Ok(()) => self.notify(true, msg),
                Err(e) if e == "已取消" => {}
                Err(e) => {
                    self.notify(false, e.clone());
                    self.service_error = Some(e);
                }
            }
        }
    }

    /// 概览顶部：后台服务未安装、连不上或版本不一致时的提示。
    fn service_card(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let ours = env!("CARGO_PKG_VERSION");
        let (title, body, button) = match self.backend.service() {
            ServiceState::NotApplicable => return,
            ServiceState::Running { version } if version == ours => return,
            // 后台服务比这个应用新（装了新版以后又打开了旧版的应用）：不能用这个应用里的旧版服务替换它
            ServiceState::Running { version } if crate::update::is_newer(&version, ours) => {
                warning_card(
                    ui,
                    p,
                    "这个应用比后台服务旧",
                    &format!("后台服务是 {version} 版，这个应用是 {ours} 版。请改用 {version} 或更新版本的 Egress Guard；不要用这个应用重新安装后台服务：旧版的服务可能读不懂新版保存的配置。"),
                );
                ui.add_space(4.0);
                return;
            }
            ServiceState::Running { version } => (
                "后台服务需要更新",
                format!("后台服务是 {version} 版，界面是 {ours} 版。更新时需要输入管理员密码。"),
                "更新后台服务…",
            ),
            ServiceState::NotInstalled => (
                "需要安装后台服务",
                "macOS 上由一个以 root 运行的后台服务负责检测出口 IP、设置 pf 防火墙。安装时需要输入一次管理员密码，之后日常使用不再需要。".to_owned(),
                "安装后台服务…",
            ),
            // 刚启动、还没尝试连接过
            ServiceState::Unreachable(e) if e.is_empty() => return,
            ServiceState::Unreachable(e) => ("正在连接后台服务", format!("{e}。如果一直连不上，可以重新安装。"), "重新安装…"),
        };
        let body = match &self.service_error {
            Some(e) => format!("{body}\n上次操作失败：{e}"),
            None => body,
        };
        let busy = self.service_job.is_some();
        let mut clicked = false;
        warning_card_with(ui, p, title, &body, |ui| {
            if busy {
                ui.label(RichText::new("等待管理员授权…").size(12.5).color(p.secondary));
                ui.add(egui::Spinner::new().size(14.0));
            } else {
                clicked = theme::accent_button(ui, p, button, true).clicked();
            }
        });
        if clicked {
            self.start_service_job(ui.ctx(), true);
        }
        ui.add_space(4.0);
    }

    /// 设置页「启动」分组里的后台服务一行（仅 macOS）。
    fn service_rows(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let state = self.backend.service();
        let (color, label) = match &state {
            ServiceState::NotApplicable => return,
            ServiceState::Running { version } => (p.green, format!("运行中 · {version}")),
            ServiceState::NotInstalled => (p.gray, "未安装".to_owned()),
            ServiceState::Unreachable(_) => (p.orange, "未连接".to_owned()),
        };
        theme::hairline(ui, p);
        let mut action = None;
        let busy = self.service_job.is_some();
        theme::row(ui, p, "后台服务", Some("以 root 运行，负责检测出口 IP、设置 pf 防火墙"), |ui| {
            if busy {
                ui.add(egui::Spinner::new().size(14.0));
            } else if state == ServiceState::NotInstalled {
                if theme::text_button(ui, p.accent, "安装…").clicked() {
                    action = Some(true);
                }
            } else if theme::text_button(ui, p.red, "卸载…").on_hover_text("停止后台服务并移除全部 pf 规则").clicked() {
                action = Some(false);
            }
            theme::chip(ui, color, &label);
        });
        if let Some(install) = action {
            self.start_service_job(ui.ctx(), install);
        }
    }

    // ---------------- 检查更新 ----------------

    /// 概览顶部：发现新版本时的提示。
    fn update_card(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let rel = match self.update.lock().unwrap().newer() {
            Some(r) if r.version != self.gui_state.dismissed_version => r.clone(),
            _ => return,
        };
        let notes = rel.notes.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).unwrap_or("");
        let body = format!(
            "当前是 {}。{}",
            crate::update::CURRENT,
            if notes.is_empty() { String::new() } else { shorten(notes.trim_start_matches(['-', '*', ' ']), 120) }
        );
        let (mut download, mut dismiss) = (false, false);
        info_card_with(ui, p, &format!("Egress Guard {} 已发布", rel.version), &body, |ui| {
            dismiss = theme::text_button(ui, p.secondary, "忽略这个版本").clicked();
            download = theme::accent_button(ui, p, if rel.download.is_some() { "下载" } else { "查看" }, true).clicked();
        });
        if download {
            open_url(rel.download.as_deref().unwrap_or(&rel.url));
        }
        if dismiss {
            // 后台线程也会写这个文件（已通知的版本）：在最新的内容上改
            self.gui_state = auto::GuiState::update(|gs| gs.dismissed_version = rel.version.clone()).0;
        }
        ui.add_space(4.0);
    }

    fn update_section(&mut self, ui: &mut egui::Ui, p: &Palette) {
        theme::section(ui, p, "检查更新");
        let st = self.update.lock().unwrap().clone();
        let mut check_now = false;
        theme::card(ui, p, |ui| {
            let u = &mut self.draft.update;
            theme::row(ui, p, "自动检查新版本", Some("启动时和之后每天一次，读取 GitHub 上的发布版本；发现新版本时通知你"), |ui| {
                theme::toggle(ui, p, &mut u.check);
            });
            theme::hairline(ui, p);
            theme::row(ui, p, "仓库", None, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut u.repo)
                        .desired_width(220.0)
                        .font(egui::TextStyle::Monospace)
                        .margin(Margin::symmetric(8, 4)),
                );
            });
            theme::hairline(ui, p);
            theme::row(ui, p, "访问令牌", Some("私有仓库才需要：GitHub 细粒度令牌，只给这个仓库 Contents 只读权限"), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut u.token)
                        .password(true)
                        .hint_text("公开仓库留空")
                        .desired_width(220.0)
                        .margin(Margin::symmetric(8, 4)),
                );
            });
            theme::hairline(ui, p);
            let (color, text) = match (&st.newer(), &st.latest, &st.error) {
                _ if st.checking => (p.secondary, "正在检查…".to_owned()),
                (Some(r), _, _) => (p.accent, format!("有新版本 {}", r.version)),
                (None, Some(r), _) => (p.green, format!("已是最新（最新发布 {}）", r.version)),
                (None, None, Some(e)) => (p.orange, shorten(e, 60)),
                _ => (p.secondary, "尚未检查".to_owned()),
            };
            let sub = st.checked_at.as_ref().map(|t| format!("上次检查：{t}"));
            theme::row(ui, p, &format!("当前版本 {}", crate::update::CURRENT), sub.as_deref(), |ui| {
                if st.checking {
                    ui.add(egui::Spinner::new().size(14.0));
                } else {
                    check_now = theme::gray_button(ui, p, "立即检查").clicked();
                }
                ui.label(RichText::new(text).size(12.5).color(color))
                    .on_hover_text(st.error.clone().unwrap_or_default());
            });
            if let Some(r) = st.newer() {
                theme::hairline(ui, p);
                let r = r.clone();
                theme::row(ui, p, &format!("新版本 {}", r.version), None, |ui| {
                    if theme::text_button(ui, p.accent, "打开发布页  ›").on_hover_text(&r.url).clicked() {
                        open_url(&r.url);
                    }
                });
            }
        });
        if check_now {
            // 用正在编辑的仓库和令牌（尚未保存时也能先试试）。只用于这一次：
            // 不放进已保存的配置，之后的定时检查仍按已保存的设置（没保存、撤销了的修改不会留在后台）
            let mut u = self.draft.update.clone();
            u.repo = u.repo.trim().trim_matches('/').to_owned();
            u.token = u.token.trim().to_owned();
            let _ = self.update_tx.send(u);
        }
        theme::footnote(ui, p, "只读取发布信息，不会自动下载或安装。令牌保存在配置文件里。");
    }

    // ---------------- VPN 守护、IPv6 ----------------

    fn vpn_section(&mut self, ui: &mut egui::Ui, p: &Palette, s: &Status) {
        theme::section(ui, p, "VPN 守护");
        if self.adapters.0.is_none_or(|t| t.elapsed() >= Duration::from_secs(2)) {
            self.adapters = (Some(Instant::now()), crate::vpn::candidates(&crate::vpn::scan().unwrap_or_default()));
        }
        let mut add = None;
        theme::card(ui, p, |ui| {
            let v = &mut self.draft.vpn;
            theme::row(
                ui,
                p,
                "VPN 断开时立即断网",
                Some("放行时记下正在使用的 VPN 网卡，它断开、关闭或失去地址就立即阻断，不等下一次检测"),
                |ui| {
                    theme::toggle(ui, p, &mut v.guard);
                },
            );
            theme::hairline(ui, p);
            theme::row(ui, p, "连着 VPN 时的检测间隔", Some("更勤地确认出口 IP，VPN 服务器一侧换了出口也能尽快发现；0 表示与平时相同"), |ui| {
                ui.add(number_input(&mut v.check_interval_secs, 0..=config::MAX_INTERVAL_SECS, " 秒"));
            });
            theme::hairline(ui, p);
            ui.add_space(4.0);
            ui.label(RichText::new("守护的网卡").color(p.label));
            ui.add_space(-2.0);
            ui.label(
                RichText::new("每行一个网卡名称（Windows 也可以填网卡描述）。留空时自动识别 utun、wg、ppp、TAP、WireGuard、OpenVPN 等 VPN 网卡")
                    .size(12.0)
                    .color(p.secondary),
            );
            ui.add(
                egui::TextEdit::multiline(&mut self.vpn_text)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .hint_text("自动识别")
                    .font(egui::TextStyle::Monospace)
                    .margin(Margin::symmetric(8, 6)),
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                ui.label(RichText::new("本机网卡（点击加入）：").size(12.0).color(p.secondary));
                for (name, desc, vpnish) in &self.adapters.1 {
                    let on = s.vpn_connected.contains(name);
                    let color = if s.vpn_guarded.contains(name) { p.green } else if on || *vpnish { p.accent } else { p.gray };
                    let hover = if desc.is_empty() { name.clone() } else { format!("{name}\n{desc}") };
                    let hover = if s.vpn_guarded.contains(name) {
                        format!("{hover}\n守护中")
                    } else if on {
                        format!("{hover}\n识别为 VPN")
                    } else {
                        hover
                    };
                    if theme::chip(ui, color, name).on_hover_text(hover).interact(egui::Sense::click()).clicked() {
                        add = Some(name.clone());
                    }
                }
            });
            ui.add_space(4.0);
        });
        if let Some(name) = add {
            if !self.vpn_text.lines().any(|l| l.trim().eq_ignore_ascii_case(&name)) {
                if !self.vpn_text.trim().is_empty() && !self.vpn_text.ends_with('\n') {
                    self.vpn_text.push('\n');
                }
                self.vpn_text.push_str(&name);
            }
        }
        let status = if !s.vpn_guarded.is_empty() {
            format!("正在守护：{}。", s.vpn_guarded.join("、"))
        } else if !s.vpn_connected.is_empty() {
            format!("识别到的 VPN：{}（出口通过白名单后开始守护）。", s.vpn_connected.join("、"))
        } else {
            "现在没有识别到 VPN 网卡。".to_owned()
        };
        theme::footnote(ui, p, &format!("{status}VPN 重新连上、出口回到白名单后自动恢复。"));
    }

    fn ipv6_section(&mut self, ui: &mut egui::Ui, p: &Palette) {
        theme::section(ui, p, "IPv6");
        theme::card(ui, p, |ui| {
            theme::row(ui, p, "IPv6 防护", None, |ui| {
                theme::segmented(
                    ui,
                    p,
                    &mut self.draft.ipv6.mode,
                    &[(Ipv6Mode::Off, "不处理"), (Ipv6Mode::Block, "始终阻断"), (Ipv6Mode::Check, "检测出口")],
                );
            });
            let explain = match self.draft.ipv6.mode {
                Ipv6Mode::Check => "另外只走 IPv6 检测一次出口：本机能直连 IPv6、而 IPv6 出口不在白名单时也阻断（IPv6 流量常常绕过只支持 IPv4 的 VPN）",
                Ipv6Mode::Block => {
                    if cfg!(target_os = "macos") {
                        "放行期间也一直切断 IPv6：受控应用的 IPv6 连接由网络扩展切断，开启全局断网时用 pf 切断整机 IPv6（例外同全局断网）"
                    } else {
                        "放行期间也一直切断 IPv6：受控应用的 IPv6 连接，开启全局断网时为整机 IPv6（例外同全局断网）。适合不支持 IPv6 的 VPN"
                    }
                }
                Ipv6Mode::Off => "只按默认路由检测到的出口 IP 决定（0.8 及以前的行为）",
            };
            ui.label(RichText::new(explain).size(12.0).color(p.secondary));
            ui.add_space(4.0);
        });
        if self.draft.ipv6.mode == Ipv6Mode::Check {
            theme::footnote(ui, p, "IPv6 出口不在白名单而又用不到 IPv6 时，可以改为「始终阻断」，或者把 IPv6 出口加入白名单。");
            theme::section(ui, p, &format!("IPv6 查询服务 {} 个", self.draft.ipv6.services.len()));
            let settings = self.probe_settings(crate::egress::Family::V6);
            let defaults = config::Ipv6Config::default().services;
            self.v6_services.ui(ui, p, "ipv6", &mut self.draft.ipv6.services, &settings, false, &defaults);
            theme::footnote(
                ui,
                p,
                "只走 IPv6、同时请求，第一个成功的结果生效，所以顺序无关；本机有 IPv6 路由却都失败时按检测失败处理。",
            );
        }
    }

    // ---------------- 连接记录 ----------------

    fn events_page(&mut self, ui: &mut egui::Ui, p: &Palette) {
        theme::page_title(ui, p, "连接记录", "每次阻断、恢复的时间、原因和当时的出口 IP，以及自动泄露测试发现的泄露。");
        let backend = self.backend.clone();
        let events = self.events_cache.get(ui.ctx(), || backend.events());
        let mut clear = false;
        ui.horizontal(|ui| {
            theme::segmented(
                ui,
                p,
                &mut self.event_filter,
                &[(None, "全部"), (Some(Kind::Block), "阻断"), (Some(Kind::Restore), "恢复"), (Some(Kind::Leak), "泄露")],
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !events.is_empty() {
                    clear = theme::gray_button(ui, p, "清空").clicked();
                }
                let n = events.iter().filter(|e| e.kind == Kind::Block).count();
                ui.label(RichText::new(format!("共 {} 条，阻断 {n} 次", events.len())).size(12.5).color(p.secondary));
            });
        });
        ui.add_space(6.0);
        const SHOWN: usize = 300;
        let list: Vec<_> = events.iter().rev().filter(|e| self.event_filter.is_none_or(|k| e.kind == k)).take(SHOWN).collect();
        theme::card(ui, p, |ui| {
            if list.is_empty() {
                empty_state(ui, p, "暂无记录", "阻断、恢复和自动泄露测试发现的泄露会记在这里。");
                return;
            }
            let n = list.len();
            for (i, e) in list.iter().enumerate() {
                let color = match e.kind {
                    Kind::Block => p.red,
                    Kind::Restore => p.green,
                    Kind::Leak => p.orange,
                };
                ui.horizontal(|ui| {
                    ui.set_min_height(44.0);
                    ui.allocate_ui_with_layout(egui::vec2(52.0, 40.0), Layout::top_down(Align::Min), |ui| {
                        ui.add_space(6.0);
                        theme::chip(ui, color, e.kind.label());
                    });
                    ui.vertical(|ui| {
                        ui.add_space(4.0);
                        ui.add(egui::Label::new(RichText::new(&e.reason).color(p.label)).wrap());
                        ui.add_space(-5.0);
                        let mut sub = vec![e.time.clone()];
                        if let Some(ip) = e.egress {
                            sub.push(format!("出口 {ip}"));
                        }
                        if let Some(ip) = e.egress_v6 {
                            sub.push(format!("IPv6 {ip}"));
                        }
                        if !e.scope.is_empty() {
                            sub.push(e.scope.clone());
                        }
                        ui.label(RichText::new(sub.join(" · ")).size(12.0).color(p.secondary));
                        ui.add_space(2.0);
                    });
                });
                if i + 1 < n {
                    theme::hairline(ui, p);
                }
            }
        });
        let file = crate::events_file(std::path::Path::new(&self.backend.config_location()));
        theme::footnote(
            ui,
            p,
            &format!("最多保留最近 {} 条，这里显示最近 {SHOWN} 条。记录文件：{}", crate::eventlog::MAX_EVENTS, file.display()),
        );
        if clear {
            self.events_cache.invalidate();
            self.last_event.invalidate();
            match self.backend.clear_events() {
                Ok(()) => self.notify(true, "已清空连接记录"),
                Err(e) => self.notify(false, format!("{e:#}")),
            }
        }
        ui.ctx().request_repaint_after(Duration::from_secs(2));
    }

    // ---------------- 网络扩展（macOS） ----------------

    /// 定时读取网络扩展的安装状态；「受控应用」页显示着的时候每 10 秒向系统查询一次。
    /// 窗口收起后不再查询、不再定时刷新（`logic` 在窗口隐藏时也会被调用）。
    fn poll_netext(&mut self, ctx: &egui::Context) {
        if !crate::netext::supported() {
            return;
        }
        let shown = self.page == Page::Apps && !self.hidden;
        if shown && self.netext_refreshed.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
            self.netext_refreshed = Some(Instant::now());
            crate::netext::refresh();
        }
        self.netext = crate::netext::state();
        if shown {
            ctx.request_repaint_after(Duration::from_millis(if self.netext.busy() { 300 } else { 1000 }));
        }
    }

    /// 「受控应用」页顶部：网络扩展的状态与操作。
    fn netext_card(&mut self, ui: &mut egui::Ui, p: &Palette) {
        enum Act {
            Activate,
            EnableFilter,
            OpenSettings,
        }
        let s = self.status.lock().unwrap().clone();
        let st = self.netext.clone();

        if let Some(v) = &s.filter_ext {
            let mut deactivate = false;
            theme::card(ui, p, |ui| {
                theme::row(ui, p, "按应用断网", Some(&format!("网络扩展 {v} 已连接后台服务，逐个放行或切断受控应用的连接")), |ui| {
                    theme::chip(ui, p.green, "已启用");
                });
                theme::hairline(ui, p);
                theme::row(ui, p, "网络扩展", Some("也可以在「系统设置 → 通用 → 登录项与扩展」中查看"), |ui| {
                    if st.busy() {
                        ui.add(egui::Spinner::new().size(14.0));
                    } else if theme::text_button(ui, p.red, "停用…").on_hover_text("关闭内容过滤并卸载网络扩展").clicked() {
                        deactivate = true;
                    }
                });
            });
            if deactivate {
                crate::netext::deactivate();
                self.netext_refreshed = None;
            }
            ui.add_space(4.0);
            return;
        }

        let ext_on = st.ext_enabled == Some(true);
        let (title, mut body, action): (&str, String, Option<(&str, Act)>) = if !st.loaded {
            ("正在检查网络扩展", "正在向系统查询网络扩展的安装状态…".into(), None)
        } else if !st.bundled {
            ("这个版本没有附带网络扩展", "应用包里找不到 Egress Guard 网络扩展，无法按应用断网。请使用完整的发布版本，或者使用「全局断网」。".into(), None)
        } else if !st.signed() {
            (
                "需要签名版本才能按应用断网",
                "按应用断网依赖 Apple 的网络扩展（内容过滤）。macOS 只加载用 Developer ID 签名、并经过 Apple 公证的网络扩展，\
                 当前这个版本没有签名，系统会拒绝启用。受控应用可以照常添加、保存，换成签名版本并启用扩展后立即生效；在那之前请使用「全局断网」。"
                    .into(),
                Some(("仍要尝试启用…", Act::Activate)),
            )
        } else if st.awaiting_approval() {
            (
                "等待你在系统设置中允许",
                "打开「系统设置 → 隐私与安全性」，在页面下方找到 Egress Guard 被阻止的系统扩展，点「允许」并输入密码。\
                 之后系统会询问是否允许过滤网络内容，请选择「允许」。"
                    .into(),
                Some(("打开系统设置", Act::OpenSettings)),
            )
        } else if st.phase == "reboot_required" {
            ("需要重新启动", "网络扩展将在重新启动 Mac 后生效。".into(), None)
        } else if ext_on && !st.filter_enabled {
            (
                "内容过滤未开启",
                "网络扩展已安装，但内容过滤没有开启（可能在系统设置里被关闭了）。开启时系统会询问是否允许过滤网络内容。".into(),
                Some(("开启内容过滤", Act::EnableFilter)),
            )
        } else if ext_on && self.backend.service() != ServiceState::NotApplicable && !s.running {
            ("等待后台服务", "网络扩展已启用。后台服务运行后，它会自动连接并开始按应用断网。".into(), None)
        } else if ext_on {
            ("正在连接后台服务", "网络扩展已启用，正在等待它连接后台服务…如果一直连不上，可以重新启用。".into(), Some(("重新启用", Act::Activate)))
        } else {
            (
                "启用按应用断网",
                "受控应用的连接由 Egress Guard 网络扩展逐个放行或切断。启用时系统会先要求你在「系统设置 → 隐私与安全性」中允许这个系统扩展，\
                 然后询问是否允许过滤网络内容。"
                    .into(),
                Some(("启用网络扩展…", Act::Activate)),
            )
        };
        if let Some(e) = st.last_error() {
            body.push_str(&format!("\n上次操作失败：{e}"));
        }
        let mut clicked = None;
        let mut doc = false;
        warning_card_with(ui, p, title, &body, |ui| {
            if st.busy() {
                ui.label(RichText::new("等待系统…").size(12.5).color(p.secondary));
                ui.add(egui::Spinner::new().size(14.0));
            } else if let Some((label, act)) = action {
                let primary = !matches!(act, Act::Activate) || st.signed();
                let r = if primary { theme::accent_button(ui, p, label, true) } else { theme::gray_button(ui, p, label) };
                if r.clicked() {
                    clicked = Some(act);
                }
            }
            if !st.signed() || st.last_error().is_some() {
                doc = theme::text_button(ui, p.accent, "说明  ›").on_hover_text(NETEXT_DOC).clicked();
            }
        });
        match clicked {
            Some(Act::Activate) => crate::netext::activate(),
            Some(Act::EnableFilter) => crate::netext::set_filter(true),
            Some(Act::OpenSettings) => open_url("x-apple.systempreferences:com.apple.preference.security"),
            None => {}
        }
        if clicked.is_some() {
            self.netext_refreshed = None;
        }
        if doc {
            open_url(NETEXT_DOC);
        }
        ui.add_space(4.0);
    }

    // ---------------- 侧边栏 ----------------

    fn sidebar(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let s = self.status.lock().unwrap().clone();
        ui.add_space(if UNIFIED_TITLEBAR { TITLEBAR_H + 4.0 } else { 6.0 });
        ui.horizontal(|ui| {
            theme::app_icon(ui, 34.0, p.green, Glyph::Shield);
            ui.vertical(|ui| {
                ui.add_space(1.0);
                ui.label(RichText::new("Egress Guard").font(theme::bold(15.0)).color(p.label));
                ui.add_space(-7.0);
                ui.label(RichText::new("出口 IP 网络控制").size(11.5).color(p.secondary));
            });
        });
        ui.add_space(16.0);

        let wl = self.draft.whitelist.len().to_string();
        let apps = self.draft.apps.len().to_string();
        let scope = if self.draft.block_all.enabled { "开" } else { "关" };
        let lock = if self.draft.leak_lock.enabled { "开" } else { "关" };
        let all = [
            (Page::Overview, theme::NavItem { glyph: Glyph::Shield, icon_bg: p.green, text: "概览", badge: None }),
            (Page::Whitelist, theme::NavItem { glyph: Glyph::Check, icon_bg: p.accent, text: "出口 IP 白名单", badge: Some(&wl) }),
            (Page::Apps, theme::NavItem { glyph: Glyph::Grid, icon_bg: p.orange, text: "受控应用", badge: Some(&apps) }),
            (Page::Network, theme::NavItem { glyph: Glyph::Globe, icon_bg: p.red, text: "全局断网", badge: Some(scope) }),
            (Page::LeakLock, theme::NavItem { glyph: Glyph::Lock, icon_bg: p.indigo, text: "防泄露锁", badge: Some(lock) }),
            (Page::PfRules, theme::NavItem { glyph: Glyph::Bar, icon_bg: p.red, text: "pf 规则", badge: None }),
            (Page::Leak, theme::NavItem { glyph: Glyph::Drop, icon_bg: p.teal, text: "泄露测试", badge: None }),
            (Page::Events, theme::NavItem { glyph: Glyph::Clock, icon_bg: p.purple, text: "连接记录", badge: None }),
            (Page::Settings, theme::NavItem { glyph: Glyph::Gear, icon_bg: p.gray, text: "设置", badge: None }),
            (Page::Log, theme::NavItem { glyph: Glyph::Lines, icon_bg: p.indigo, text: "日志", badge: None }),
        ];
        // 这个平台的拦截后端还没有实现防泄露锁时不显示这一页；pf 规则页只有 macOS 有（Windows 用 WFP）
        let (pages, items): (Vec<Page>, Vec<theme::NavItem>) = all
            .into_iter()
            .filter(|(pg, _)| (*pg != Page::LeakLock || crate::leaklock::SUPPORTED) && (*pg != Page::PfRules || pfview::SHOWN))
            .unzip();
        let selected = pages.iter().position(|x| *x == self.page).unwrap_or(0);
        if let Some(i) = theme::nav_list(ui, p, &items, selected) {
            self.page = pages[i];
        }

        // 底部：状态摘要 + 隐藏/退出（顶部留白把它们推到底部）
        let bottom_h = if s.simulated { 84.0 } else { 66.0 };
        ui.add_space((ui.available_height() - bottom_h).max(8.0));
        let (title, _, color) = describe(&s, p);
        egui::Frame::new()
            .fill(p.card.gamma_multiply(if p.dark { 0.6 } else { 0.8 }))
            .corner_radius(CornerRadius::same(9))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                    ui.painter().circle_filled(r.center(), 4.5, color);
                    ui.label(RichText::new(title).font(theme::bold(13.0)).color(p.label));
                    if s.checking {
                        ui.add(egui::Spinner::new().size(12.0));
                    }
                });
                let ip = s.egress_ip.map(|i| i.to_string()).unwrap_or_else(|| "出口 IP 未知".into());
                ui.label(RichText::new(ip).size(12.0).color(p.secondary));
                if s.simulated {
                    ui.label(RichText::new("模拟模式 · 规则未生效").size(12.0).color(p.orange));
                }
            });
    }

    // ---------------- 页面 ----------------

    fn overview(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let s = self.status.lock().unwrap().clone();
        theme::page_title(ui, p, "概览", text::OVERVIEW_SUB);

        if let Some(e) = self.backend.config_error() {
            // 0.9.3 起后台服务给出完整说明；更早的服务只给错误本身
            let body = if e.starts_with("后台服务") || e.starts_with("为安全起见") {
                e
            } else {
                format!("为安全起见，后台服务正按默认设置运行并开启了全局断网。检查各项设置后点「保存并应用」，会覆盖损坏的文件。{e}")
            };
            warning_card(ui, p, "后台服务的配置文件有误", &body);
            ui.add_space(4.0);
        } else if let Some(e) = &self.load_error {
            warning_card(ui, p, "配置文件有误", e);
            ui.add_space(4.0);
        }
        self.service_card(ui, p);
        self.update_card(ui, p);
        if let (true, Some(e)) = (s.running, &s.backend_error) {
            warning_card(ui, p, "拦截规则未生效", &format!("{}{e}", text::BACKEND_UNAVAILABLE));
            ui.add_space(4.0);
        }
        if let (true, Some(e)) = (s.running, &s.apply_error) {
            warning_card(ui, p, "切换没有生效，正在重试", &format!("{e}。每 5 秒自动重试一次，生效后这条提示会消失。"));
            ui.add_space(4.0);
        }
        // macOS：网络扩展没连上时只有 pf 全局断网有效（这时由下面的卡片说明，不再重复提示）
        let no_ext = !s.per_app && s.running && !s.simulated && !self.applied.block_all.enabled;
        if let (true, Some(e)) = (s.running, &s.degraded) {
            // macOS 的 pf 规则没生效：照常提示，切换失败的提示里已经说了同一个原因时不重复
            let pf = e.starts_with(crate::controller::PF_NOT_APPLIED);
            let show = if pf { s.apply_error.is_none() } else { cfg!(windows) || !no_ext };
            let title = if cfg!(windows) {
                "部分拦截规则没能加上"
            } else if pf {
                "系统防火墙（pf）的规则没有生效"
            } else {
                "网络扩展的规则没有完全生效"
            };
            if show {
                warning_card(ui, p, title, e);
                ui.add_space(4.0);
            }
        }
        // 保护范围的已知限制（不是故障）
        if let (true, Some(e)) = (s.running && !s.simulated, &s.limitation) {
            info_card(ui, p, "受控应用的保护范围", e);
            ui.add_space(4.0);
        }
        if no_ext {
            let mut go = None;
            let body = if self.applied.apps.is_empty() {
                "还没有添加受控应用，全局断网也没有开启：出口 IP 不在白名单时不会拦截任何连接。".to_owned()
            } else {
                let v6 = if self.applied.ipv6.mode == Ipv6Mode::Block {
                    "「始终阻断 IPv6」对受控应用也不会生效。"
                } else {
                    ""
                };
                format!("网络扩展没有启用，出口 IP 不在白名单时受控应用不会被断网。{v6}可以启用网络扩展，或者开启全局断网。")
            };
            warning_card_with(ui, p, "按应用断网未生效", &body, |ui| {
                if theme::text_button(ui, p.accent, "全局断网  ›").clicked() {
                    go = Some(Page::Network);
                }
                if theme::text_button(ui, p.accent, "网络扩展  ›").clicked() {
                    go = Some(Page::Apps);
                }
            });
            if let Some(pg) = go {
                self.page = pg;
            }
            ui.add_space(4.0);
        }

        // 主视觉：本机 ── 闸门 ── 互联网
        let (title, desc, color) = describe(&s, p);
        let route = route_state(&s);
        let scope = if s.block_all || !s.per_app { "全部网络".to_owned() } else { format!("{} 个受控应用", self.applied.apps.len()) };
        let gate = match (s.whitelisted, s.blocked) {
            _ if engine_failed(&s) => "引擎已停止",
            _ if !s.running => if s.backend_error.is_some() { "未连接" } else { "已停止" },
            _ if inert(&s) => "未通过，未拦截",
            // 出口命中但仍阻断：IPv6 出口未命中，或者 VPN 断开、网络变化后在等重新检测
            (Some(true), true) if s.v6_whitelisted == Some(false) => "IPv6 未命中，阻断",
            (Some(true), true) => "命中，暂时阻断",
            (Some(true), false) => "命中，放行",
            (Some(false), _) => "未命中，阻断",
            (None, true) => "未确认，阻断",
            (None, false) if s.detect_error.is_some() => "检测失败",
            (None, false) => "检测中",
        };
        let ip = s.egress_ip.map(|i| i.to_string()).unwrap_or_else(|| "未知".into());
        theme::card(ui, p, |ui| {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new(headline(&s, title)).font(theme::bold(22.0)).color(p.label));
                    ui.add_space(-4.0);
                    ui.label(RichText::new(desc).color(p.secondary));
                });
                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                    if s.checking {
                        ui.add_space(8.0);
                        ui.add(egui::Spinner::new().size(18.0));
                    } else if theme::gray_button(ui, p, "立即检测").clicked() {
                        self.backend.check_now();
                    }
                });
            });
            ui.add_space(14.0);
            theme::route_diagram(ui, p, route, color, [("本机", &scope), ("白名单", gate), (&ip, "出口 IP")]);
        });

        theme::section(ui, p, "检测");
        theme::card(ui, p, |ui| {
            theme::row(ui, p, "检测方式", None, |ui| {
                let mut secs = self.applied.detect.interval_secs;
                let fast = self.applied.vpn.check_interval_secs;
                if !s.vpn_guarded.is_empty() && fast > 0 {
                    secs = secs.min(fast);
                }
                ui.label(RichText::new(format!("每 {secs} 秒，网络变化时立即")).color(p.secondary));
            });
            theme::hairline(ui, p);
            theme::row(ui, p, "IPv6 出口", None, |ui| {
                match (self.applied.ipv6.mode, s.egress_v6, s.v6_whitelisted) {
                    (Ipv6Mode::Block, _, _) => theme::chip(ui, p.indigo, "始终阻断"),
                    (Ipv6Mode::Off, _, _) => theme::chip(ui, p.gray, "不单独检测"),
                    (Ipv6Mode::Check, Some(ip), Some(ok)) => {
                        let r = theme::chip(ui, if ok { p.green } else { p.red }, if ok { "白名单内" } else { "不在白名单" });
                        ui.label(RichText::new(ip.to_string()).monospace().color(p.secondary));
                        r
                    }
                    (Ipv6Mode::Check, _, _) if s.egress_ip.is_some_and(|i| i.is_ipv6()) => {
                        theme::chip(ui, p.gray, "与出口 IP 相同")
                    }
                    (Ipv6Mode::Check, _, _) if s.egress_ip.is_some() => theme::chip(ui, p.gray, "没有（不能直连 IPv6）"),
                    (Ipv6Mode::Check, _, _) => theme::chip(ui, p.gray, "未检测"),
                };
            });
            theme::hairline(ui, p);
            theme::row(ui, p, "上次检测", None, |ui| {
                ui.label(RichText::new(s.last_check.clone().unwrap_or_else(|| "尚未完成".into())).color(p.secondary));
            });
            if let Some(err) = &s.detect_error {
                theme::hairline(ui, p);
                theme::row(ui, p, "检测失败", Some(&shorten(err, 90)), |ui| {
                    theme::chip(ui, p.orange, &format!("连续 {} 次", s.failures));
                });
            }
        });

        theme::section(ui, p, "保护");
        let mut goto = None;
        theme::card(ui, p, |ui| {
            theme::row(ui, p, "拦截引擎", None, |ui| {
                // 没在运行时的错误是连不上后台服务、或者引擎线程异常退出，不是模拟模式
                if engine_failed(&s) {
                    theme::chip(ui, p.orange, "已停止");
                } else if s.running && s.backend_error.is_some() {
                    theme::chip(ui, p.orange, "模拟模式");
                } else if s.running {
                    if let Some(v) = &s.filter_ext {
                        theme::chip(ui, p.green, &format!("网络扩展 {v}"));
                    }
                    theme::chip(ui, p.green, text::ENGINE_RUNNING);
                } else {
                    theme::chip(ui, p.gray, "未运行");
                }
            });
            theme::hairline(ui, p);
            let scope = match (self.applied.block_all.enabled, s.per_app || !s.running) {
                (true, _) => "全部网络",
                (false, true) => "仅受控应用",
                (false, false) => "未开启",
            };
            theme::row(ui, p, "断网范围", None, |ui| {
                if theme::text_button(ui, p.accent, &format!("{scope}  ›")).clicked() {
                    goto = Some(Page::Network);
                }
            });
            theme::hairline(ui, p);
            let extra_n = s.extra_apps.len();
            let pending_n = s.pending_children.len();
            let sub = match (extra_n, pending_n) {
                (0, 0) => None,
                (e, 0) => Some(format!("另有 {e} 个自动识别的关联程序")),
                (0, b) => Some(format!("{b} 个浏览器待确认是否阻断")),
                (e, b) => Some(format!("另有 {e} 个自动识别的关联程序，{b} 个浏览器待确认")),
            };
            theme::row(ui, p, "受控应用", sub.as_deref(), |ui| {
                if theme::text_button(ui, p.accent, &format!("{} 个  ›", self.applied.apps.len())).clicked() {
                    goto = Some(Page::Apps);
                }
            });
            theme::hairline(ui, p);
            theme::row(ui, p, "白名单条目", None, |ui| {
                if theme::text_button(ui, p.accent, &format!("{} 条  ›", self.applied.whitelist.len())).clicked() {
                    goto = Some(Page::Whitelist);
                }
            });
            theme::hairline(ui, p);
            if crate::leaklock::SUPPORTED {
                if self.leak_lock_overview_row(ui, p, &s) {
                    goto = Some(Page::LeakLock);
                }
                theme::hairline(ui, p);
            }
            theme::row(ui, p, "VPN 守护", Some("VPN 一断开就立即断网，不等下一次检测"), |ui| {
                let (color, text) = if !self.applied.vpn.guard {
                    (p.gray, "已关闭".to_owned())
                } else if !s.vpn_guarded.is_empty() {
                    (p.green, format!("守护中 · {}", s.vpn_guarded.join("、")))
                } else if !s.vpn_connected.is_empty() {
                    (p.gray, format!("等待放行 · {}", s.vpn_connected.join("、")))
                } else {
                    (p.gray, "没有连接 VPN".to_owned())
                };
                if theme::text_button(ui, color, &format!("{}  ›", shorten(&text, 40))).clicked() {
                    goto = Some(Page::Settings);
                }
            });
            theme::hairline(ui, p);
            if self.leak_overview_row(ui, p) {
                goto = Some(Page::Leak);
            }
            theme::hairline(ui, p);
            // 新的阻断、恢复记录总是伴随着状态变化（状态一变界面就会刷新）：状态变了马上重新读取，
            // 其余时候每 10 秒读一次。macOS 上每次都要经过后台服务取回整个记录（最多上千条）
            let key = (s.generation, s.blocked);
            if self.last_event_key.is_none_or(|(k, _)| k != key) {
                self.last_event_key = Some((key, Instant::now()));
                self.last_event.invalidate();
            }
            // 状态刚变过的几秒里每 2 秒读一次：macOS 上取记录最多每 2 秒经过后台服务一次，变化后第一次读到的可能还是旧的
            let recent = self.last_event_key.is_some_and(|(_, t)| t.elapsed() < Duration::from_secs(5));
            let every = if recent { Duration::from_secs(2) } else { OVERVIEW_EVENTS_EVERY };
            let backend = self.backend.clone();
            let last = self.last_event.get_every(ui.ctx(), every, || {
                backend.events().into_iter().rev().find(|e| e.kind != Kind::Leak)
            });
            let sub = Option::as_ref(&last).map(|e| format!("{} {} · {}", e.time, e.kind.label(), shorten(&e.reason, 40)));
            theme::row(ui, p, "连接记录", sub.as_deref(), |ui| {
                if theme::text_button(ui, p.accent, "查看  ›").clicked() {
                    goto = Some(Page::Events);
                }
            });
        });
        if let Some(pg) = goto {
            self.page = pg;
        }
        theme::footnote(ui, p, text::CLOSE_HINT);
    }

    fn whitelist(&mut self, ui: &mut egui::Ui, p: &Palette) {
        theme::page_title(
            ui,
            p,
            "出口 IP 白名单",
            "出口 IP 命中任一条目时放行受控应用，否则阻断。支持单个 IPv4/IPv6 地址和 CIDR 网段。",
        );

        theme::card(ui, p, |ui| {
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                let w = ui.available_width() - 80.0;
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut self.new_entry)
                        .hint_text("例如 203.0.113.10 或 198.51.100.0/24")
                        .desired_width(w)
                        .margin(Margin::symmetric(8, 5)),
                );
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if theme::accent_button(ui, p, "添加", true).clicked() || enter {
                    let e = self.new_entry.clone();
                    self.add_whitelist_entry(e);
                }
            });
            if let Some(e) = &self.entry_error {
                ui.label(RichText::new(e).size(12.0).color(p.red));
            }
            let current = self.status.lock().unwrap().egress_ip;
            if let Some(ip) = current {
                let s = ip.to_string();
                if !self.draft.whitelist.contains(&s)
                    && theme::text_button(ui, p.accent, &format!("＋ 添加当前出口 IP（{s}）")).clicked()
                {
                    self.add_whitelist_entry(s);
                }
            }
        });

        theme::section(ui, p, &format!("已添加 {} 条", self.draft.whitelist.len()));
        let current = self.status.lock().unwrap().egress_ip;
        let mut remove = None;
        theme::card(ui, p, |ui| {
            if self.draft.whitelist.is_empty() {
                empty_state(ui, p, "白名单为空", "任何出口 IP 都会阻断受控应用。");
                return;
            }
            let n = self.draft.whitelist.len();
            for (i, entry) in self.draft.whitelist.iter().enumerate() {
                let kind = match parse_net(entry) {
                    Ok(net) if net.prefix_len() == net.max_prefix_len() => "单个地址",
                    Ok(_) => "网段",
                    Err(_) => "无效",
                };
                ui.horizontal(|ui| {
                    ui.set_min_height(32.0);
                    ui.label(RichText::new(entry).monospace().color(p.label));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::minus_button(ui, p).on_hover_text("移除").clicked() {
                            remove = Some(i);
                        }
                        ui.label(RichText::new(kind).size(12.0).color(p.secondary));
                        let hit = match (parse_net(entry), current) {
                            (Ok(net), Some(ip)) => net.contains(&ip),
                            _ => false,
                        };
                        if hit {
                            theme::chip(ui, p.green, "当前出口");
                        }
                    });
                });
                if i + 1 < n {
                    theme::hairline(ui, p);
                }
            }
        });
        if let Some(i) = remove {
            self.draft.whitelist.remove(i);
        }
    }

    fn apps(&mut self, ui: &mut egui::Ui, p: &Palette) {
        theme::page_title(ui, p, "受控应用", text::APPS_SUB);
        if crate::netext::supported() {
            self.netext_card(ui, p);
        }

        ui.horizontal(|ui| {
            if theme::gray_button(ui, p, "浏览选择程序…").clicked() {
                for f in platform::pick_exe_files() {
                    self.add_app(f);
                }
            }
            if theme::gray_button(ui, p, "从正在运行的程序中选择…").clicked() {
                self.picker = Some(ProcPicker::open(PickFor::Apps, ui.ctx()));
            }
        });
        ui.add_space(4.0);

        theme::section(ui, p, &format!("{} 个应用", self.draft.apps.len()));
        let mut remove = None;
        theme::card(ui, p, |ui| {
            if self.draft.apps.is_empty() {
                empty_state(ui, p, "尚未添加受控应用", "添加后，出口 IP 不在白名单内时这些程序会被断网。");
                return;
            }
            let n = self.draft.apps.len();
            for (i, app) in self.draft.apps.iter().enumerate() {
                let name = exe_name(&app.to_string_lossy());
                ui.horizontal(|ui| {
                    ui.set_min_height(44.0);
                    letter_icon(ui, p, &name);
                    ui.vertical(|ui| {
                        ui.add_space(3.0);
                        ui.label(RichText::new(&name).font(theme::bold(14.0)).color(p.label));
                        ui.add_space(-6.0);
                        ui.label(RichText::new(shorten(&app.display().to_string(), 70)).size(12.0).color(p.secondary))
                            .on_hover_text(app.display().to_string());
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::minus_button(ui, p).on_hover_text("移除").clicked() {
                            remove = Some(i);
                        }
                        if self.files.missing(app, ui.ctx()) {
                            theme::chip(ui, p.red, "文件不存在");
                        }
                    });
                });
                if i + 1 < n {
                    theme::hairline_inset(ui, p, theme::ICON_INSET);
                }
            }
        });
        if let Some(i) = remove {
            self.draft.apps.remove(i);
        }
        theme::footnote(ui, p, &format!("同一个{}的所有进程都会被阻断；它启动的其他程序见下方「自动识别」。", text::PROGRAM));

        // ---- 自动识别关联程序 ----
        theme::section(ui, p, "自动识别");
        theme::card(ui, p, |ui| {
            let c = &mut self.draft.children;
            let mut tree = c.mode == ChildMode::Tree;
            theme::row(
                ui,
                p,
                "一并阻断子进程",
                Some(text::CHILDREN_SUB),
                |ui| {
                    if theme::toggle(ui, p, &mut tree).changed() {
                        c.mode = if tree { ChildMode::Tree } else { ChildMode::Off };
                    }
                },
            );
            theme::hairline(ui, p);
            theme::row(
                ui,
                p,
                "阻断所在目录的全部程序",
                Some(if cfg!(target_os = "macos") {
                    "受控应用是包里的单个程序时，同一个 .app 包里的其他程序也提前阻断（选的是整个 .app 时包里的程序本来就全部阻断）"
                } else {
                    "受控应用 exe 所在目录（含子目录）下的所有 exe，未运行的也提前阻断"
                }),
                |ui| {
                    theme::toggle(ui, p, &mut c.include_app_dir);
                },
            );
        });
        theme::footnote(ui, p, text::SYSTEM_DIRS_HINT);

        // 刚点了"忽略"、尚未保存的项先隐藏
        let pending: Vec<String> =
            self.draft.children.exclude.iter().map(|p| crate::discovery::normalize_path(p)).collect();

        // 受控应用启动的浏览器：确认前不阻断
        let browsers: Vec<_> = self
            .status
            .lock()
            .unwrap()
            .pending_children
            .iter()
            .filter(|x| !pending.contains(&crate::discovery::normalize_path(&x.path)))
            .cloned()
            .collect();
        if !browsers.is_empty() {
            theme::section(ui, p, &format!("{} 个浏览器待确认", browsers.len()));
            let mut confirm = None;
            let mut skip = None;
            theme::card(ui, p, |ui| {
                let n = browsers.len();
                for (i, x) in browsers.iter().enumerate() {
                    let path = x.path.display().to_string();
                    let name = exe_name(&path);
                    let by: Vec<String> = x.apps.iter().map(|a| exe_name(&a.display().to_string())).collect();
                    ui.horizontal(|ui| {
                        ui.set_min_height(40.0);
                        letter_icon(ui, p, &name);
                        ui.vertical(|ui| {
                            ui.add_space(2.0);
                            ui.label(RichText::new(&name).color(p.label));
                            ui.add_space(-6.0);
                            ui.label(
                                RichText::new(format!("由 {} 启动，还没有阻断", by.join("、")))
                                    .size(12.0)
                                    .color(p.secondary),
                            )
                            .on_hover_text(&path);
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::gray_button(ui, p, "不阻断")
                                .on_hover_text("以后不再自动阻断这个浏览器（加入已忽略，保存后生效）")
                                .clicked()
                            {
                                skip = Some(x.path.clone());
                            }
                            if theme::accent_button(ui, p, "一并阻断", true)
                                .on_hover_text("阻断受控应用时，这个浏览器也一起断网")
                                .clicked()
                            {
                                confirm = Some(x.path.clone());
                            }
                        });
                    });
                    if i + 1 < n {
                        theme::hairline_inset(ui, p, theme::ICON_INSET);
                    }
                }
            });
            theme::footnote(ui, p, text::BROWSER_HINT);
            if let Some(path) = confirm {
                self.backend.confirm_child(&path);
                self.notify(true, format!("{} 将一并阻断", exe_name(&path.display().to_string())));
            }
            if let Some(path) = skip {
                self.draft.children.exclude.push(path);
            }
        }
        let extra: Vec<_> = self
            .status
            .lock()
            .unwrap()
            .extra_apps
            .iter()
            .filter(|x| !pending.contains(&crate::discovery::normalize_path(&x.path)))
            .cloned()
            .collect();
        theme::section(ui, p, &format!("已自动识别 {} 个", extra.len()));
        let mut ignore = None;
        theme::card(ui, p, |ui| {
            if extra.is_empty() {
                empty_state(ui, p, "暂无", "受控应用运行并启动其他程序后，会出现在这里。");
                return;
            }
            let n = extra.len();
            for (i, x) in extra.iter().enumerate() {
                let path = x.path.display().to_string();
                let name = exe_name(&path);
                ui.horizontal(|ui| {
                    ui.set_min_height(40.0);
                    letter_icon(ui, p, &name);
                    ui.vertical(|ui| {
                        ui.add_space(2.0);
                        ui.label(RichText::new(&name).color(p.label));
                        ui.add_space(-6.0);
                        ui.label(RichText::new(shorten(&path, 70)).size(12.0).color(p.secondary))
                            .on_hover_text(&path);
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::gray_button(ui, p, "忽略").on_hover_text("不再自动阻断这个程序").clicked() {
                            ignore = Some(x.path.clone());
                        }
                        match x.source {
                            Source::Child => theme::chip(ui, p.indigo, "子进程"),
                            Source::AppDir => theme::chip(ui, p.teal, "同目录"),
                        };
                    });
                });
                if i + 1 < n {
                    theme::hairline_inset(ui, p, theme::ICON_INSET);
                }
            }
        });
        if let Some(path) = ignore {
            self.draft.children.exclude.push(path);
        }
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            if theme::text_button(ui, p.accent, "清空子进程识别记录").clicked() {
                self.backend.clear_learned();
                self.notify(true, "已清空子进程识别记录");
            }
        });

        if !self.draft.children.exclude.is_empty() {
            theme::section(ui, p, &format!("已忽略 {} 个", self.draft.children.exclude.len()));
            let mut restore = None;
            theme::card(ui, p, |ui| {
                let n = self.draft.children.exclude.len();
                for (i, path) in self.draft.children.exclude.iter().enumerate() {
                    let s = path.display().to_string();
                    ui.horizontal(|ui| {
                        ui.set_min_height(32.0);
                        ui.label(RichText::new(shorten(&s, 80)).size(13.0).color(p.secondary)).on_hover_text(&s);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::text_button(ui, p.accent, "恢复").clicked() {
                                restore = Some(i);
                            }
                        });
                    });
                    if i + 1 < n {
                        theme::hairline(ui, p);
                    }
                }
            });
            if let Some(i) = restore {
                self.draft.children.exclude.remove(i);
            }
        }
    }

    fn picker_window(&mut self, ctx: &egui::Context, p: &Palette) {
        let Some(picker) = &mut self.picker else { return };
        let target = picker.target;
        let mut open = true;
        let mut chosen = None;
        egui::Window::new("从正在运行的程序中选择")
            .open(&mut open)
            .default_size([620.0, 440.0])
            .collapsible(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut picker.filter)
                            .hint_text("搜索名称或路径")
                            .desired_width(ui.available_width() - 70.0)
                            .margin(Margin::symmetric(8, 5)),
                    );
                    if theme::gray_button(ui, p, "刷新").clicked() && picker.loading.is_none() {
                        picker.reload(ui.ctx());
                    }
                });
                if picker.poll() && picker.list.is_empty() {
                    ui.label(RichText::new("正在读取正在运行的程序…").color(p.secondary));
                }
                ui.add_space(4.0);
                let f = picker.filter.to_lowercase();
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    for proc_ in picker.list.iter().filter(|x| {
                        f.is_empty() || x.name.to_lowercase().contains(&f) || x.path.to_lowercase().contains(&f)
                    }) {
                        ui.horizontal(|ui| {
                            ui.set_min_height(40.0);
                            letter_icon(ui, p, &proc_.name);
                            ui.vertical(|ui| {
                                ui.add_space(2.0);
                                ui.label(RichText::new(&proc_.name).color(p.label));
                                ui.add_space(-6.0);
                                ui.label(RichText::new(shorten(&proc_.path, 60)).size(12.0).color(p.secondary))
                                    .on_hover_text(format!("{}\nPID {}", proc_.path, proc_.pid));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if theme::accent_button(ui, p, "添加", true).clicked() {
                                    chosen = Some(PathBuf::from(&proc_.path));
                                }
                            });
                        });
                        theme::hairline_inset(ui, p, theme::ICON_INSET);
                    }
                });
            });
        if let Some(path) = chosen {
            match target {
                PickFor::Apps => self.add_app(path),
                PickFor::AllowApps => self.add_allow_app(path),
                PickFor::LockApps => self.add_lock_app(path),
            }
            self.notify(true, "已添加，记得保存");
        }
        if !open {
            self.picker = None;
        }
    }

    fn network(&mut self, ui: &mut egui::Ui, p: &Palette) {
        theme::page_title(
            ui,
            p,
            "全局断网",
            text::NETWORK_SUB,
        );

        theme::card(ui, p, |ui| {
            theme::row(
                ui,
                p,
                "不在白名单时切断全部网络",
                Some(text::BLOCK_ALL_OFF),
                |ui| {
                    theme::toggle(ui, p, &mut self.draft.block_all.enabled);
                },
            );
        });
        let enabled = self.draft.block_all.enabled;
        if enabled && self.draft.whitelist.is_empty() {
            ui.add_space(4.0);
            warning_card(ui, p, "白名单为空", "开启后本机会一直断网，直到添加白名单条目或退出程序。");
        }
        theme::footnote(
            ui,
            p,
            text::NETWORK_FOOTNOTE,
        );

        let b = &mut self.draft.block_all;
        theme::section(ui, p, "始终放行");
        theme::card(ui, p, |ui| {
            let mut fixed = vec![
                ("Egress Guard 本身", text::SELF_SUB),
                ("本机回环", "127.0.0.1、::1 等本机内部通信"),
                ("DHCP", "自动获取 IP 地址，否则网卡可能拿不到地址"),
            ];
            if cfg!(target_os = "macos") {
                fixed.push(("IPv6 邻居发现", "同一网段内的地址解析与路由通告，否则 IPv6 无法工作"));
            }
            for (i, (title, sub)) in fixed.iter().enumerate() {
                if i > 0 {
                    theme::hairline(ui, p);
                }
                theme::row(ui, p, title, Some(sub), |ui| {
                    theme::chip(ui, p.green, "放行");
                });
            }
        });

        theme::section(ui, p, "可选放行");
        theme::card(ui, p, |ui| {
            theme::row(
                ui,
                p,
                "局域网",
                Some("10.x、172.16–31.x、192.168.x、链路本地与组播地址，例如路由器、打印机、共享文件夹"),
                |ui| {
                    theme::toggle(ui, p, &mut b.allow_lan);
                },
            );
            theme::hairline(ui, p);
            theme::row(ui, p, "DNS 查询", Some(text::DNS_SUB), |ui| {
                theme::toggle(ui, p, &mut b.allow_dns);
            });
        });

        theme::section(ui, p, &format!("例外程序 {} 个", self.draft.block_all.allow_apps.len()));
        if !ALLOW_APPS {
            info_card(ui, p, "macOS 版不支持按程序放行", "pf 防火墙不能区分程序。VPN 客户端请改为把 VPN 服务器地址填到下面的「例外地址」。");
            ui.add_space(4.0);
        }
        if ALLOW_APPS {
        ui.horizontal(|ui| {
            if theme::gray_button(ui, p, "浏览选择程序…").clicked() {
                for f in platform::pick_exe_files() {
                    self.add_allow_app(f);
                }
            }
            if theme::gray_button(ui, p, "从正在运行的程序中选择…").clicked() {
                self.picker = Some(ProcPicker::open(PickFor::AllowApps, ui.ctx()));
            }
        });
        ui.add_space(4.0);
        }
        let mut remove = None;
        if ALLOW_APPS || !self.draft.block_all.allow_apps.is_empty() {
        theme::card(ui, p, |ui| {
            let list = &self.draft.block_all.allow_apps;
            if list.is_empty() {
                empty_state(ui, p, "暂无例外程序", "例如 VPN 客户端：断网期间仍需要它连上 VPN，出口才能回到白名单。");
                return;
            }
            let n = list.len();
            for (i, app) in list.iter().enumerate() {
                let name = exe_name(&app.to_string_lossy());
                ui.horizontal(|ui| {
                    ui.set_min_height(40.0);
                    letter_icon(ui, p, &name);
                    ui.vertical(|ui| {
                        ui.add_space(2.0);
                        ui.label(RichText::new(&name).color(p.label));
                        ui.add_space(-6.0);
                        ui.label(RichText::new(shorten(&app.display().to_string(), 70)).size(12.0).color(p.secondary))
                            .on_hover_text(app.display().to_string());
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::minus_button(ui, p).on_hover_text("移除").clicked() {
                            remove = Some(i);
                        }
                        if self.files.missing(app, ui.ctx()) {
                            theme::chip(ui, p.red, "文件不存在");
                        }
                    });
                });
                if i + 1 < n {
                    theme::hairline_inset(ui, p, theme::ICON_INSET);
                }
            }
        });
        }
        if let Some(i) = remove {
            self.draft.block_all.allow_apps.remove(i);
        }

        theme::section(ui, p, &format!("例外地址 {} 条", self.draft.block_all.allow_remote.len()));
        let mut remove = None;
        theme::card(ui, p, |ui| {
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                let w = ui.available_width() - 80.0;
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut self.new_remote)
                        .hint_text("VPN 服务器地址，例如 198.51.100.7 或 198.51.100.0/24")
                        .desired_width(w)
                        .margin(Margin::symmetric(8, 5)),
                );
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if theme::accent_button(ui, p, "添加", true).clicked() || enter {
                    self.add_remote_entry();
                }
            });
            if let Some(e) = &self.remote_error {
                ui.label(RichText::new(e).size(12.0).color(p.red));
            }
            for (i, entry) in self.draft.block_all.allow_remote.iter().enumerate() {
                theme::hairline(ui, p);
                ui.horizontal(|ui| {
                    ui.set_min_height(32.0);
                    ui.label(RichText::new(entry).monospace().color(p.label));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::minus_button(ui, p).on_hover_text("移除").clicked() {
                            remove = Some(i);
                        }
                    });
                });
            }
        });
        if let Some(i) = remove {
            self.draft.block_all.allow_remote.remove(i);
        }
        theme::footnote(ui, p, text::VPN_HINT);
    }

    fn settings(&mut self, ui: &mut egui::Ui, p: &Palette) {
        theme::page_title(ui, p, "设置", "");

        theme::section(ui, p, "外观");
        theme::card(ui, p, |ui| {
            theme::row(ui, p, "界面外观", None, |ui| {
                theme::segmented(
                    ui,
                    p,
                    &mut self.draft.ui.appearance,
                    &[(Appearance::Dark, "深色"), (Appearance::Light, "浅色"), (Appearance::System, "跟随系统")],
                );
            });
        });

        theme::section(ui, p, "出口 IP 检测");
        theme::card(ui, p, |ui| {
            let d = &mut self.draft.detect;
            theme::row(ui, p, "定时检测间隔", Some("网卡、地址或路由变化时还会立即检测"), |ui| {
                ui.add(number_input(&mut d.interval_secs, 5..=config::MAX_INTERVAL_SECS, " 秒"));
            });
            theme::hairline(ui, p);
            theme::row(ui, p, "单个服务超时", None, |ui| {
                ui.add(number_input(&mut d.timeout_secs, 1..=config::MAX_TIMEOUT_SECS, " 秒"));
            });
            theme::hairline(ui, p);
            theme::row(ui, p, "检测失败时", None, |ui| {
                egui::ComboBox::from_id_salt("fail_mode")
                    .selected_text(fail_mode_text(d.fail_mode))
                    .show_ui(ui, |ui| {
                        for m in [FailMode::Block, FailMode::Allow, FailMode::Keep] {
                            ui.selectable_value(&mut d.fail_mode, m, fail_mode_text(m));
                        }
                    });
            });
            theme::hairline(ui, p);
            theme::row(ui, p, "连续失败几次后执行", None, |ui| {
                ui.add(number_input(&mut d.failure_threshold, 1..=20, " 次"));
            });
            theme::hairline(ui, p);
            theme::row(ui, p, "通过代理检测", Some("如 http://127.0.0.1:7890 或 socks5://127.0.0.1:7891"), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut d.proxy)
                        .hint_text("留空 = 直连（推荐）")
                        .desired_width(220.0)
                        .font(egui::TextStyle::Monospace)
                        .margin(Margin::symmetric(8, 4)),
                );
            });
        });
        if !self.draft.detect.proxy.trim().is_empty() {
            let mut note = String::from(
                "填了代理后，检测到的是代理的出口，不是本机直连的出口。只有受控应用的流量全部经过这个代理时才适合这样设置；\
                 有任何受控应用直连时，它会在代理出口在白名单内时被一起放行。",
            );
            if self.draft.block_all.enabled {
                note.push_str(if ALLOW_APPS {
                    "已开启全局断网：请把代理程序加入全局断网的例外，否则断网后代理也连不出去，检测会一直失败，无法自动恢复。"
                } else {
                    "已开启全局断网：请把代理连接的远端服务器地址加入全局断网的例外地址，否则断网后代理也连不出去，检测会一直失败，无法自动恢复。"
                });
            }
            if self.draft.ipv6.mode == Ipv6Mode::Check {
                note.push_str("「检测 IPv6 出口」也会通过代理检测，代理没有 IPv6 出口时会按检测失败处理。");
            }
            theme::footnote(ui, p, &note);
        }

        theme::section(ui, p, &format!("出口 IP 查询服务 {} 个", self.draft.detect.services.len()));
        let settings = self.probe_settings(crate::egress::Family::for_main(self.draft.ipv6.mode));
        let defaults = config::DetectConfig::default().services;
        self.services.ui(ui, p, "detect", &mut self.draft.detect.services, &settings, true, &defaults);
        theme::footnote(
            ui,
            p,
            "按顺序尝试，第一个成功的结果生效，建议把又快又稳的排在前面。「全部检测」按当前（还没保存的）超时、代理和 IPv6 设置向每个服务各查询一次，\
             显示返回的 IP 和一次完整查询的耗时。各服务返回的 IP 不一样时，说明它们走的出口不同（例如按应用或域名分流的 VPN/代理），\
             请把与受控应用走同一出口的服务排在前面。",
        );
        self.probe_blocked_note(ui, p);

        theme::section(ui, p, "行为");
        theme::card(ui, p, |ui| {
            let b = &mut self.draft.behavior;
            theme::row(ui, p, "启动时先阻断", Some("确认出口 IP 在白名单后再放行"), |ui| {
                theme::toggle(ui, p, &mut b.start_blocked);
            });
            theme::hairline(ui, p);
            theme::row(ui, p, "网络变化时先阻断", Some("防止切换网络的瞬间泄漏"), |ui| {
                theme::toggle(ui, p, &mut b.block_on_network_change);
            });
            // macOS 的全局断网（pf 不建立状态）总会切断已有连接；这个选项只影响受控应用
            theme::hairline(ui, p);
            theme::row(ui, p, "断开已有连接", Some(text::KILL_EXISTING_SUB), |ui| {
                theme::toggle(ui, p, &mut b.kill_existing_tcp);
            });
            theme::hairline(ui, p);
            theme::row(ui, p, "网络变化防抖", None, |ui| {
                ui.add(number_input(&mut b.debounce_ms, 0..=config::MAX_DEBOUNCE_MS, " 毫秒"));
            });
        });

        let s = self.status.lock().unwrap().clone();
        self.vpn_section(ui, p, &s);
        self.ipv6_section(ui, p);
        self.sync_services();
        self.update_section(ui, p);

        theme::section(ui, p, "启动");
        let mut auto = self.autostart;
        let mut changed = false;
        theme::card(ui, p, |ui| {
            theme::row(ui, p, text::AUTOSTART_TITLE, Some(text::AUTOSTART_SUB), |ui| {
                changed = theme::toggle(ui, p, &mut auto).changed();
            });
            self.service_rows(ui, p);
        });
        if changed {
            match self.backend.set_autostart(auto) {
                Ok(()) => self.notify(true, if auto { "已开启开机自启" } else { "已关闭开机自启" }),
                Err(e) => self.notify(false, format!("{e:#}")),
            }
            self.autostart = self.backend.autostart_enabled();
        }
        theme::footnote(ui, p, &format!("配置文件：{}", self.backend.config_location()));
    }

    fn log(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("日志").font(theme::bold(26.0)).color(p.label));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::gray_button(ui, p, "清空").clicked() {
                    self.backend.clear_logs();
                    self.logs_cache.invalidate();
                }
            });
        });
        if let Some(path) = self.backend.log_location() {
            ui.label(RichText::new(format!("完整日志：{path}")).color(p.secondary));
        }
        ui.add_space(8.0);
        theme::card(ui, p, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
                let backend = self.backend.clone();
                for line in self.logs_cache.get(ui.ctx(), || backend.logs()).iter() {
                    let c = if line.contains(" ERROR ") {
                        p.red
                    } else if line.contains(" WARN ") {
                        p.orange
                    } else {
                        p.label
                    };
                    ui.label(RichText::new(line).monospace().size(12.5).color(c));
                }
            });
        });
    }

    /// 底部浮动保存栏：有未保存修改或刚保存时显示。
    fn save_bar(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let dirty = self.dirty();
        // 成功的提示显示一会儿；出错的一直显示，直到下一次操作（保存后规则在重试时，见 poll_applying）
        let recent = self.message.as_ref().filter(|m| m.2.elapsed() < MESSAGE_SHOWN || !m.0).cloned();
        let visible = dirty || recent.is_some();
        let t = theme::ease(ui.ctx(), egui::Id::unique("save-bar"), visible, 0.2);
        if !visible {
            return;
        }
        ui.multiply_opacity(t);
        egui::Frame::new()
            .fill(p.card)
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(16, 10))
            .stroke(egui::Stroke::new(0.5, p.separator))
            .shadow(ui.visuals().popup_shadow)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    match (&recent, dirty) {
                        (Some((false, msg, _)), _) => {
                            ui.label(RichText::new(shorten(msg, 80)).color(p.red)).on_hover_text(msg);
                        }
                        (_, true) => {
                            ui.label(RichText::new("有未保存的修改").color(p.label));
                        }
                        (Some((true, msg, _)), false) => {
                            ui.label(RichText::new(msg).color(p.green));
                        }
                        _ => {}
                    }
                    if dirty {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::accent_button(ui, p, "保存并应用", true).clicked() {
                                self.save_and_apply();
                            }
                            if theme::gray_button(ui, p, "撤销").clicked() {
                                self.revert();
                            }
                        });
                    }
                });
            });
        // 成功的提示到时候消失：那时再刷新一次。出错的提示不会自己消失，不用定时刷新
        if let Some((true, _, at)) = &recent {
            ui.ctx().request_repaint_after(MESSAGE_SHOWN.saturating_sub(at.elapsed()) + Duration::from_millis(20));
        }
    }
}

/// 保存栏上成功的提示显示多久。
const MESSAGE_SHOWN: Duration = Duration::from_secs(4);

/// 数值设置的输入框。拖动、输入时限制在 `range` 内（上限与配置文件的上限一致，见 `Config::from_raw`）；
/// 已有的值不按范围改动：egui 默认每次绘制都把值夹到范围内，配置里有效、但在范围以外的值
/// （例如手写的更短间隔）一打开页面就会被改掉，显示「有未保存的修改」，保存时被悄悄改写。
fn number_input<'a, N: egui::emath::Numeric>(value: &'a mut N, range: std::ops::RangeInclusive<N>, suffix: &'static str) -> egui::DragValue<'a> {
    egui::DragValue::new(value).range(range).clamp_existing_to_range(false).suffix(suffix)
}

fn fail_mode_text(m: FailMode) -> &'static str {
    match m {
        FailMode::Block => "阻断（推荐）",
        FailMode::Allow => "放行",
        FailMode::Keep => "保持当前状态",
    }
}

fn warning_card(ui: &mut egui::Ui, p: &Palette, title: &str, text: &str) {
    egui::Frame::new()
        .fill(p.orange.gamma_multiply(0.12))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 8.0, p.orange);
                ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, "!", theme::bold(12.0), Color32::WHITE);
                ui.label(RichText::new(title).font(theme::bold(14.0)).color(p.orange));
            });
            ui.label(RichText::new(text).size(12.5).color(p.label));
        });
}

/// 带右侧操作的警告卡片。
fn warning_card_with(ui: &mut egui::Ui, p: &Palette, title: &str, text: &str, action: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(p.orange.gamma_multiply(0.12))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 8.0, p.orange);
                ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, "!", theme::bold(12.0), Color32::WHITE);
                ui.label(RichText::new(title).font(theme::bold(14.0)).color(p.orange));
                ui.with_layout(Layout::right_to_left(Align::Center), action);
            });
            ui.label(RichText::new(text).size(12.5).color(p.label));
        });
}

/// 说明性的提示卡片（蓝色，不表示出错）。
fn info_card(ui: &mut egui::Ui, p: &Palette, title: &str, text: &str) {
    egui::Frame::new()
        .fill(p.accent.gamma_multiply(if p.dark { 0.16 } else { 0.08 }))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 8.0, p.accent);
                ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, "i", theme::bold(12.0), Color32::WHITE);
                ui.label(RichText::new(title).font(theme::bold(14.0)).color(p.accent));
            });
            ui.label(RichText::new(text).size(12.5).color(p.label));
        });
}

/// 带右侧操作的提示卡片（蓝色）。
fn info_card_with(ui: &mut egui::Ui, p: &Palette, title: &str, text: &str, action: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(p.accent.gamma_multiply(if p.dark { 0.16 } else { 0.08 }))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 8.0, p.accent);
                ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, "↑", theme::bold(12.0), Color32::WHITE);
                ui.label(RichText::new(title).font(theme::bold(14.0)).color(p.accent));
                ui.with_layout(Layout::right_to_left(Align::Center), action);
            });
            ui.label(RichText::new(text).size(12.5).color(p.label));
        });
}

fn empty_state(ui: &mut egui::Ui, p: &Palette, title: &str, text: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space(14.0);
        ui.label(RichText::new(title).font(theme::bold(15.0)).color(p.secondary));
        ui.label(RichText::new(text).size(12.5).color(p.tertiary));
        ui.add_space(14.0);
    });
}

/// 用首字母做的应用图标。
fn letter_icon(ui: &mut egui::Ui, p: &Palette, name: &str) {
    let colors = [p.accent, p.orange, p.green, p.indigo, p.teal, p.red];
    let idx = name.bytes().fold(0usize, |a, b| a.wrapping_mul(31).wrapping_add(b as usize)) % colors.len();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
    // 浅色底 + 同色字母：比实心色块安静，列表里不会显得花哨
    ui.painter().rect_filled(rect, CornerRadius::same(8), colors[idx].gamma_multiply(if p.dark { 0.24 } else { 0.14 }));
    let letter: String = name.chars().next().map(|c| c.to_uppercase().collect()).unwrap_or_default();
    ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, letter, theme::bold(15.0), colors[idx]);
}

impl App {
    /// 把窗口收到托盘 / 菜单栏（macOS 上隐藏后再释放画布，见 [`park`]）。
    fn hide_window(&mut self, ctx: &egui::Context) {
        let (current, fullscreen) = ctx.input(|i| {
            let v = i.viewport();
            let current = v.inner_rect.map(|r| park::Placement { size: r.size(), pos: v.outer_rect.map(|o| o.min) });
            (current, v.fullscreen.unwrap_or(false))
        });
        let steps = self.park.hide(current, fullscreen, std::time::Instant::now());
        self.do_park_steps(ctx, steps);
        if !self.hidden {
            self.hidden = true;
            self.hidden_since = Instant::now();
        }
        ctx.request_repaint();
    }

    fn do_park_steps(&self, ctx: &egui::Context, steps: Vec<park::Step>) {
        for s in steps {
            match s {
                park::Step::Cmd(c) => ctx.send_viewport_cmd(c),
                #[cfg(target_os = "macos")]
                park::Step::Alpha(a) => {
                    if let Some(v) = self.window_view {
                        tray::set_window_alpha(v, a);
                    }
                }
                #[cfg(target_os = "macos")]
                park::Step::Ghost(on) => {
                    if let Some(v) = self.window_view {
                        tray::set_window_ghost(v, on);
                    }
                }
                #[cfg(not(target_os = "macos"))]
                park::Step::Alpha(_) | park::Step::Ghost(_) => {}
            }
        }
    }
}

impl eframe::App for App {
    /// 每帧先铺的底色：用页面的背景色（界面框架默认是近于黑色）。页面盖满整个窗口，平时看不到它；
    /// 窗口收起后只画底色（见 `ui`），Windows 上窗口不经过界面直接显示出来时（见 `logic`），
    /// 画出新的一帧之前露出的就是它。
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        let bg = if visuals.dark_mode { Palette::DARK.bg } else { Palette::LIGHT.bg };
        bg.to_normalized_gamma_f32()
    }

    /// 限制字形图集的大小（省内存，见 [`theme::atlas_side`]）。界面框架只在第一帧给出显卡上限，
    /// 之后每帧按当前的屏幕倍率设置；倍率不变时值也不变，图集不会被重建。
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        if let Some(gpu) = raw_input.max_texture_side {
            self.gpu_max_texture = Some(gpu);
        }
        if let Some(side) = self.gpu_max_texture.and_then(|gpu| theme::atlas_side(ctx.pixels_per_point(), gpu)) {
            raw_input.max_texture_side = Some(side);
        }
    }

    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Windows：窗口也可能不经过界面直接显示出来（再次启动程序时、托盘的兜底，见 tray::force_show）。
        // 要在这一帧可能收起窗口之前看：收起的命令在这一帧画完后才执行
        #[cfg(windows)]
        if self.hidden && platform::window_shown(WINDOW_TITLE) {
            self.hidden = false;
        }
        self.poll_service_job();
        self.poll_netext(ctx);
        self.poll_applying();
        // macOS：连上后台服务后以服务里的配置为准（没有未保存的修改时）
        if let Some(raw) = self.backend.take_new_config() {
            // 界面自己读配置文件时遇到的问题已经过时（服务的配置有问题时由服务报告，见 Backend::config_error）
            self.load_error = None;
            if !self.dirty() && raw != self.applied {
                self.set_applied(raw);
            }
        }
        // --leak-test：等出口 IP 检测出来（最多 15 秒）再开始，结果才能和出口对照
        if self.run_leak_test {
            let known = self.status.lock().unwrap().egress_ip.is_some();
            if known || ctx.input(|i| i.time) > 15.0 {
                self.run_leak_test = false;
                self.start_leak_test(ctx);
            } else {
                ctx.request_repaint_after(Duration::from_millis(200));
            }
        }
        let gone = ctx.input(|i| i.viewport().occluded == Some(true));
        let (steps, next) = self.park.tick(std::time::Instant::now(), gone);
        self.do_park_steps(ctx, steps);
        match next {
            park::Next::Frame => ctx.request_repaint(),
            park::Next::After(d) => ctx.request_repaint_after(d),
            park::Next::Idle => {}
        }
        if !self.started {
            self.started = true;
            if self.hide_on_first_frame {
                self.hide_window(ctx);
            } else {
                // macOS 菜单栏应用启动时不会自动成为前台应用
                #[cfg(target_os = "macos")]
                tray::bring_to_front();
            }
        }
        if self.show_requested.swap(false, Ordering::SeqCst) {
            let steps = self.park.show(egui::ViewportCommand::center_on_screen(ctx));
            self.do_park_steps(ctx, steps);
            // 这一帧就画出页面：显示窗口的命令在这一帧画完后才执行，窗口一出现就有内容
            self.hidden = false;
            ctx.request_repaint();
        }
        // 点窗口的关闭按钮：隐藏到托盘，程序继续在后台保护
        if ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_window(ctx);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // 收在托盘 / 菜单栏里：不画页面，也就不取数据、不定时刷新。刚收起的一小会儿照常画：
        // 收起的命令在这一帧画完后才执行，之后系统也可能还把窗口显示片刻，这时只画底色的话
        // 窗口消失前会闪一下。启动时直接隐藏（--minimized）也一样：界面框架会先把第一帧显示一下
        if self.hidden && self.hidden_since.elapsed() >= park::PARK_DELAY {
            return;
        }
        if theme::center_glyphs(&ctx) {
            ctx.request_repaint();
        }
        // 外观修改立即预览，保存后写入配置
        if self.shown_appearance != Some(self.draft.ui.appearance) {
            self.shown_appearance = Some(self.draft.ui.appearance);
            ctx.set_theme(match self.draft.ui.appearance {
                Appearance::System => egui::ThemePreference::System,
                Appearance::Light => egui::ThemePreference::Light,
                Appearance::Dark => egui::ThemePreference::Dark,
            });
        }
        let p = Palette::of(ui);

        egui::Panel::left("sidebar")
            .exact_size(220.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(p.sidebar).inner_margin(Margin::symmetric(12, 14)))
            .show(ui, |ui| self.sidebar(ui, &p));

        if self.page.editable() {
            egui::Panel::bottom("save")
                .show_separator_line(false)
                .frame(egui::Frame::new().fill(p.bg).inner_margin(Margin { left: 28, right: 28, top: 0, bottom: 14 }))
                .show(ui, |ui| self.save_bar(ui, &p));
        }

        // 切换页面时内容淡入并轻微上移（约 0.2 秒），首次打开不播放
        let now = ctx.input(|i| i.time);
        if self.page != self.shown_page {
            self.shown_page = self.page;
            self.page_since = now;
        }
        let raw = if theme::reduced_motion() { 1.0 } else { ((now - self.page_since) / 0.2).clamp(0.0, 1.0) as f32 };
        if raw < 1.0 {
            ctx.request_repaint();
        }
        let enter = egui::emath::easing::cubic_out(raw);

        let top = if UNIFIED_TITLEBAR { 22 + TITLEBAR_H as i8 / 2 } else { 22 };
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.bg).inner_margin(Margin { left: 28, right: 28, top, bottom: 8 }))
            .show(ui, |ui| {
                ui.multiply_opacity(0.25 + 0.75 * enter);
                ui.add_space((1.0 - enter) * 6.0);
                if self.page == Page::Log {
                    self.log(ui, &p);
                    return;
                }
                let mut area = egui::ScrollArea::vertical().auto_shrink([false, false]);
                // 内容高度要等排版过几帧才知道，所以连续几帧都设一次
                if let Some((y, n)) = self.start_scroll.as_mut() {
                    area = area.vertical_scroll_offset(*y);
                    *n -= 1;
                    if *n == 0 {
                        self.start_scroll = None;
                    }
                    ui.ctx().request_repaint();
                }
                area.show(ui, |ui| {
                    ui.set_max_width(ui.available_width().min(760.0));
                    match self.page {
                        Page::Overview => self.overview(ui, &p),
                        Page::Whitelist => self.whitelist(ui, &p),
                        Page::Apps => self.apps(ui, &p),
                        Page::Network => self.network(ui, &p),
                        Page::LeakLock => self.leak_lock_page(ui, &p),
                        Page::PfRules => self.pf_rules_page(ui, &p),
                        Page::Leak => self.leak_page(ui, &p),
                        Page::Events => self.events_page(ui, &p),
                        Page::Settings => self.settings(ui, &p),
                        Page::Log => {}
                    }
                    ui.add_space(12.0);
                });
            });

        self.picker_window(&ctx, &p);
        if self.page == Page::Log {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
        if UNIFIED_TITLEBAR {
            titlebar_drag_area(ui);
        }
    }
}

/// 隐藏标题栏后，顶部一条仍然可以拖动窗口、双击缩放（系统通常自己处理，这里兜底）。
fn titlebar_drag_area(ui: &mut egui::Ui) {
    let rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(ui.ctx().content_rect().width(), TITLEBAR_H));
    let r = ui.interact(rect, egui::Id::unique("titlebar-drag"), egui::Sense::click_and_drag());
    if r.drag_started() {
        ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
    } else if r.double_clicked() {
        let max = ui.ctx().input(|i| i.viewport().maximized.unwrap_or(false));
        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Maximized(!max));
    }
}

/// 用系统默认方式打开链接（macOS 的 open，Windows 的 ShellExecute）。
fn open_url(url: &str) {
    if !url_allowed(url) {
        log::warn!("不打开这个地址: {url}");
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let url = url.to_owned();
        // 等 open 退出，不留下僵尸进程
        std::thread::spawn(move || {
            if let Err(e) = std::process::Command::new("/usr/bin/open").arg(&url).status() {
                log::warn!("无法打开 {url}: {e}");
            }
        });
    }
    #[cfg(windows)]
    {
        use windows::core::{w, PCWSTR};
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let u: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe { ShellExecuteW(None, w!("open"), PCWSTR(u.as_ptr()), PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL) };
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    log::info!("打开 {url}");
}

/// [`open_url`] 只打开 https 链接（以及 macOS 系统设置里的页面），不把任意文字交给系统：
/// 本地路径、其他协议会直接打开文件或启动程序，以「-」开头的文字会被 open 当成选项。
/// 发布页、下载地址来自 GitHub 返回的发布信息。
fn url_allowed(url: &str) -> bool {
    url.starts_with("https://") || (cfg!(target_os = "macos") && url.starts_with("x-apple.systempreferences:"))
}

/// 已经通知过、还在待确认的浏览器（规范路径）；None 表示还没从状态文件载入。
static NOTIFIED_PENDING: Mutex<Option<std::collections::HashSet<String>>> = Mutex::new(None);

/// 出现新的待确认浏览器时发一条系统通知（窗口通常隐藏着）。每个浏览器只通知一次，记在界面的状态文件里；
/// 它离开待确认（确认阻断、不阻断、清空识别记录）后忘掉，之后再被识别到时重新通知。
fn notify_new_pending(s: &Status) {
    // 还没连上引擎（默认状态）时不能据此忘掉记录
    if !s.running {
        return;
    }
    let mut g = NOTIFIED_PENDING.lock().unwrap();
    let known = g.get_or_insert_with(|| auto::GuiState::load().notified_children.into_iter().collect());
    let now: std::collections::HashSet<String> =
        s.pending_children.iter().map(|x| crate::discovery::normalize_path(&x.path)).collect();
    let new: Vec<_> = s
        .pending_children
        .iter()
        .filter(|x| !known.contains(&crate::discovery::normalize_path(&x.path)))
        .cloned()
        .collect();
    if new.is_empty() && known.is_subset(&now) {
        return;
    }
    *known = now;
    drop(g);
    std::thread::spawn(move || {
        auto::GuiState::update(|gs| {
            // 写入时的最新名单：几次变化接连写入时，不会用旧的名单覆盖新的
            if let Some(known) = NOTIFIED_PENDING.lock().unwrap().as_ref() {
                let mut keys: Vec<String> = known.iter().cloned().collect();
                keys.sort();
                gs.notified_children = keys;
            }
        });
        if new.is_empty() {
            return;
        }
        let name = |p: &std::path::Path| exe_name(&p.display().to_string());
        let browsers: Vec<String> = new.iter().map(|x| name(&x.path)).collect();
        let mut apps: Vec<String> = new.iter().flat_map(|x| x.apps.iter().map(|a| name(a))).collect();
        apps.sort();
        apps.dedup();
        notify::show(
            "受控应用打开了浏览器",
            &format!(
                "{} 由 {} 启动，还没有阻断。打开 Egress Guard 的「受控应用」页确认是否一并阻断。",
                browsers.join("、"),
                apps.join("、")
            ),
        );
    });
}

/// 从路径中取出不带扩展名（.exe / .app）的程序名（与运行平台无关）。
fn exe_name(path: &str) -> String {
    let file = path.trim_end_matches(['\\', '/']).rsplit(['\\', '/']).next().unwrap_or(path);
    match file.rsplit_once('.') {
        Some((stem, ext)) if ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("app") => stem.to_owned(),
        _ => file.to_owned(),
    }
}


fn shorten(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_owned()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 「文件不存在」标记：一次提交很多路径、每个都要检查一会儿，检查线程也不超过上限；
    /// 排着队或正在检查的路径不重复提交；结果出来后显示出来，5 秒之内不再查。
    #[test]
    fn file_checks_use_bounded_workers() {
        use std::sync::atomic::AtomicUsize;
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        static PEAK: AtomicUsize = AtomicUsize::new(0);
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn slow(p: &std::path::Path) -> bool {
            let n = RUNNING.fetch_add(1, Ordering::SeqCst) + 1;
            PEAK.fetch_max(n, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(50));
            RUNNING.fetch_sub(1, Ordering::SeqCst);
            CALLS.fetch_add(1, Ordering::SeqCst);
            !p.to_string_lossy().contains("gone")
        }
        let ctx = egui::Context::default();
        let fc = FileCheck::default();
        let paths: Vec<PathBuf> =
            (0..32).map(|i| PathBuf::from(format!("/x/{}{i}", if i % 2 == 0 { "gone" } else { "here" }))).collect();
        for p in &paths {
            assert!(!fc.missing_with(p, &ctx, slow), "还没有结果时当作存在");
            assert!(!fc.missing_with(p, &ctx, slow));
        }
        let t = Instant::now();
        while CALLS.load(Ordering::SeqCst) < paths.len() || fc.shared.lock().unwrap().workers > 0 {
            assert!(t.elapsed() < Duration::from_secs(10), "检查没有做完");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(CALLS.load(Ordering::SeqCst), paths.len(), "排着队的路径重复提交了");
        let peak = PEAK.load(Ordering::SeqCst);
        assert!((1..=FileCheck::WORKERS).contains(&peak), "同时 {peak} 个检查线程");
        for (i, p) in paths.iter().enumerate() {
            assert_eq!(fc.missing_with(p, &ctx, slow), i % 2 == 0, "{}", p.display());
        }
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(CALLS.load(Ordering::SeqCst), paths.len(), "5 秒之内又查了");
        assert!(fc.shared.lock().unwrap().queue.is_empty());
    }

    #[test]
    fn exe_names() {
        assert_eq!(super::exe_name(r"C:\Program Files\App\app.EXE"), "app");
        assert_eq!(super::exe_name("/Applications/Google Chrome.app"), "Google Chrome");
        assert_eq!(super::exe_name("/Applications/Foo.app/"), "Foo");
        assert_eq!(super::exe_name("/usr/local/bin/curl"), "curl");
    }

    #[test]
    fn number_input_keeps_valid_values_outside_its_range() {
        // 配置里有效、但在输入框范围以外的值：打开页面时不会被改掉
        let (mut low, mut high) = (2u64, 900u64);
        egui::__run_test_ui(|ui| {
            ui.add(number_input(&mut low, 5..=100, " 秒"));
            ui.add(number_input(&mut high, 5..=100, " 秒"));
        });
        assert_eq!((low, high), (2, 900));
        // 对照：egui 默认每次绘制都把值夹到范围内
        let mut v = 2u64;
        egui::__run_test_ui(|ui| {
            ui.add(egui::DragValue::new(&mut v).range(5..=100));
        });
        assert_eq!(v, 5);
    }

    #[test]
    fn gate_only_animates_while_checking() {
        let base = Status { running: true, ..Default::default() };
        assert!(route_state(&Status { checking: true, ..base.clone() }) == theme::Route::Checking);
        // 检测失败、出口未知但还没有阻断（失败次数没到，或者设置为失败时放行）：静止
        assert!(route_state(&base) == theme::Route::Unknown);
        assert!(route_state(&Status { egress_ip: Some([203, 0, 113, 9].into()), ..base.clone() }) == theme::Route::Open);
        assert!(route_state(&Status { blocked: true, per_app: true, checking: true, ..base.clone() }) == theme::Route::Closed);
        assert!(route_state(&Status { blocked: true, ..base.clone() }) == theme::Route::Open, "没有拦截手段");
        assert!(route_state(&Status::default()) == theme::Route::Closed);
    }

    #[test]
    fn saved_config_is_followed_until_applied() {
        let s = |v: u64| Status { running: true, config_version: v, ..Default::default() };
        assert_eq!(applied_state(&s(3), 4), Applied::Pending);
        assert_eq!(applied_state(&s(5), 4), Applied::Superseded);
        assert_eq!(applied_state(&s(4), 4), Applied::Done);
        let failed = Status { config_apply_error: Some("规则没能更新".into()), ..s(4) };
        assert_eq!(applied_state(&failed, 4), Applied::ConfigFailed("规则没能更新".into()));
        let switching = Status { apply_error: Some("放行未生效".into()), ..s(4) };
        assert_eq!(applied_state(&switching, 4), Applied::SwitchFailed("放行未生效".into()));
    }

    #[test]
    fn crashed_engine_is_not_shown_as_disconnected() {
        let crashed = Status { backend_error: Some("引擎线程异常退出".into()), ..Default::default() };
        // macOS 上没在运行、有错误是连不上后台服务
        assert_eq!(engine_failed(&crashed), !cfg!(target_os = "macos"));
        if engine_failed(&crashed) {
            assert_eq!(tray_state(&crashed).shade, Shade::Amber);
            assert_eq!(describe(&crashed, &Palette::LIGHT).0, "引擎已停止");
        }
        assert!(!engine_failed(&Status { running: true, backend_error: Some("模拟模式".into()), ..Default::default() }));
        assert!(!engine_failed(&Status::default()));
    }

    /// 阻断时有规则没能加上（例如某个受控应用的阻断规则）：托盘不能只显示红色的「已阻断」。
    #[test]
    fn partly_applied_block_is_not_shown_as_fully_blocked() {
        let blocked = Status { running: true, blocked: true, per_app: true, ..Default::default() };
        assert_eq!(tray_state(&blocked).shade, Shade::Red);
        let partial = Status { degraded: Some("1 个受控应用的阻断规则没能加上".into()), ..blocked };
        let t = tray_state(&partial);
        assert_eq!(t.shade, Shade::Amber);
        assert!(t.tooltip.contains("没有全部生效") && t.tooltip.contains("阻断规则没能加上"), "{}", t.tooltip);
    }

    #[test]
    fn only_web_links_are_opened() {
        assert!(url_allowed("https://github.com/RollingL/egress-guard/releases/latest"));
        assert!(url_allowed(NETEXT_DOC));
        for bad in ["http://example.com", "file:///Applications/Calculator.app", "/Applications/Calculator.app", "-a Calculator", r"C:\Windows\System32\calc.exe", ""] {
            assert!(!url_allowed(bad), "{bad}");
        }
        assert_eq!(url_allowed("x-apple.systempreferences:com.apple.preference.security"), cfg!(target_os = "macos"));
    }

    #[test]
    fn missing_files_are_checked_in_the_background() {
        let dir = std::env::temp_dir().join(format!("eg-file-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (present, absent) = (dir.join("a.exe"), dir.join("b.exe"));
        std::fs::write(&present, b"").unwrap();
        let ctx = egui::Context::default();
        let files = FileCheck::default();
        // 还没有结果时当作存在
        assert!(!files.missing(&absent, &ctx));
        assert!(!files.missing(&present, &ctx));
        let deadline = Instant::now() + Duration::from_secs(10);
        while files.shared.lock().unwrap().known.values().any(|e| e.pending) {
            assert!(Instant::now() < deadline, "后台检查没有结果");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(files.missing(&absent, &ctx));
        assert!(!files.missing(&present, &ctx));
        // 刚检查过：不再开始新的检查
        assert!(files.shared.lock().unwrap().known.values().all(|e| !e.pending));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
