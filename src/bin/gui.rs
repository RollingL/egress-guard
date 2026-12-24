//! 图形界面版本：egress-guard-gui（Windows 上需要管理员权限，清单中已声明；
//! macOS 上以普通用户运行，拦截由 root 后台服务负责）。
//!
//! 参数：
//!   --minimized        启动后直接隐藏到托盘 / 菜单栏（开机自启时使用）
//!   -c, --config PATH  配置文件路径（Windows，默认：exe 所在目录下的 config.toml）
//!   --page NAME        打开时显示的页面（截图用）
//!   --leak-test        打开后立即开始 DNS / WebRTC 泄露测试（截图用）
//!   --scroll PX        打开时页面向下滚动的距离（截图用）
//!   --handover VERSION 一键更新时由旧版本启动，来接替它（见 `selfupdate::handover`）
//!   --update           立即检查更新，有新版本就开始更新（CI 用）
//!   --netext-selftest [秒]  macOS：查询网络扩展状态并尝试安装，打印结果后退出（CI 用）
//!   --notify-selftest  发一条测试通知后退出（CI 用）
//!   --clipboard-selftest 输出文件 [秒]  打开一个输入框窗口检查系统剪贴板的复制、粘贴（CI 用）
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::path::PathBuf;

use egress_guard::gui::{self, Options, Takeover};
use egress_guard::logbuf;

/// `--clipboard-selftest 输出文件 [秒]`：见 [`egress_guard::gui::clipboard_selftest`]。
fn clipboard_selftest(mut args: impl Iterator<Item = String>) -> ! {
    let out = args.next().map(PathBuf::from).unwrap_or_else(|| "clipboard-selftest.json".into());
    let secs = args.next().and_then(|s| s.parse().ok()).unwrap_or(10.0);
    if let Err(e) = gui::clipboard_selftest(out, secs) {
        eprintln!("{e:#}");
        std::process::exit(1);
    }
    std::process::exit(0);
}

/// `--notify-selftest`：见 [`egress_guard::gui::notify_selftest`]。
fn notify_selftest() -> ! {
    match gui::notify_selftest() {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            eprintln!("无法发送通知：{e:#}");
            std::process::exit(1);
        }
    }
}

#[derive(Default)]
struct Args {
    minimized: bool,
    config: Option<PathBuf>,
    page: Option<String>,
    leak_test: bool,
    scroll: Option<f32>,
    /// 旧版本号：由它启动，来接替它。
    handover: Option<String>,
    update: bool,
}

impl Args {
    /// 自检参数在这里直接运行，运行完就退出。
    fn parse() -> Self {
        let mut a = Self::default();
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--minimized" => a.minimized = true,
                "-c" | "--config" => a.config = args.next().map(PathBuf::from),
                "--page" => a.page = args.next(),
                "--leak-test" => a.leak_test = true,
                "--scroll" => a.scroll = args.next().and_then(|s| s.parse().ok()),
                egress_guard::selfupdate::handover::ARG => a.handover = args.next(),
                "--update" => a.update = true,
                // CI 自检：查询网络扩展状态并尝试安装，打印结果（JSON）后退出
                #[cfg(target_os = "macos")]
                "--netext-selftest" => {
                    egress_guard::netext::selftest(args.next().and_then(|s| s.parse().ok()).unwrap_or(10.0));
                    std::process::exit(0);
                }
                "--clipboard-selftest" => clipboard_selftest(args),
                "--notify-selftest" => notify_selftest(),
                _ => {}
            }
        }
        a
    }

    /// 打开界面，直到退出。`begin`：打开日志文件等启动时要做的事；接替旧版本时等它退出以后才做。
    fn run(self, config_path: PathBuf, begin: impl FnOnce() + 'static) -> anyhow::Result<()> {
        let takeover = match self.handover {
            Some(from) => Some(Takeover { from, begin: Box::new(begin) }),
            None => {
                begin();
                None
            }
        };
        gui::run(Options {
            config_path,
            start_minimized: self.minimized,
            start_page: self.page,
            run_leak_test: self.leak_test,
            scroll: self.scroll,
            auto_update: self.update,
            takeover,
        })
    }
}

/// 接替旧版本时取单实例锁：旧版本刚退出，锁可能还没放开，最多等 15 秒。
#[cfg(any(windows, target_os = "macos"))]
fn acquire_after_handover(lock: impl Fn() -> bool) -> bool {
    use std::time::{Duration, Instant};
    let until = Instant::now() + Duration::from_secs(15);
    while !lock() {
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

#[cfg(windows)]
mod single {
    use egress_guard::gui;
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE};

    /// 取得单实例锁（保留到进程结束）；已经有一个在运行时返回 false。
    pub fn acquire() -> bool {
        unsafe {
            let mutex = CreateMutexW(None, false, w!("Local\\egress-guard-gui"));
            if GetLastError() != ERROR_ALREADY_EXISTS {
                // 句柄不关闭，进程结束时由系统释放
                return true;
            }
            if let Ok(m) = mutex {
                let _ = CloseHandle(m);
            }
        }
        false
    }

    /// 把已经在运行的那个的窗口调出来。
    pub fn show_running() {
        let title: Vec<u16> = gui::WINDOW_TITLE.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            if let Ok(hwnd) = FindWindowW(PCWSTR::null(), PCWSTR(title.as_ptr())) {
                let _ = ShowWindow(hwnd, SW_RESTORE);
                let _ = SetForegroundWindow(hwnd);
            }
        }
    }
}

#[cfg(windows)]
fn main() {
    use windows::core::{w, PCWSTR};
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let args = Args::parse();
    let dir = egress_guard::exe_dir().unwrap_or_else(|| PathBuf::from("."));
    let config_path = args.config.clone().unwrap_or_else(|| dir.join("config.toml"));

    // 单实例：已在运行则把已有窗口调出来
    let taking_over = args.handover.is_some();
    if !taking_over && !single::acquire() {
        single::show_running();
        return;
    }

    let config = config_path.clone();
    let begin = move || {
        if taking_over && !acquire_after_handover(single::acquire) {
            single::show_running();
            std::process::exit(0);
        }
        logbuf::init("info", false, Some(&dir.join("egress-guard.log")));
        log::info!("egress-guard-gui {} 启动", env!("CARGO_PKG_VERSION"));
        // 开机自启任务：旧版本注册的按新规则更新；程序换了位置的改为启动当前这一份（不拖慢启动）
        std::thread::spawn(move || egress_guard::win::autostart::refresh(&config));
    };
    if let Err(e) = args.run(config_path, begin) {
        log::error!("{e:#}");
        let text: Vec<u16> = format!("{e:#}").encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            MessageBoxW(None, PCWSTR(text.as_ptr()), w!("egress-guard"), MB_OK | MB_ICONERROR);
        }
        std::process::exit(1);
    }
}

/// macOS：普通用户运行的界面 + 菜单栏图标；拦截由 root 后台服务负责（见 egress-guard daemon）。
#[cfg(target_os = "macos")]
fn main() {
    use std::os::fd::AsRawFd;

    use egress_guard::mac::{paths, service};

    let args = Args::parse();

    // 单实例：从 Finder 再次打开时系统会激活已有实例；这里再用文件锁兜底（保留到进程结束）
    let acquire = || {
        let dir = paths::gui_data_dir();
        let _ = std::fs::create_dir_all(&dir);
        let Ok(f) = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("gui.lock")) else {
            return true;
        };
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return false;
        }
        std::mem::forget(f);
        true
    };
    let taking_over = args.handover.is_some();
    if !taking_over && !acquire() {
        eprintln!("egress-guard-gui 已在运行");
        return;
    }

    let begin = move || {
        if taking_over && !acquire_after_handover(acquire) {
            std::process::exit(0);
        }
        let log_dir = std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Logs"));
        logbuf::init("info", true, log_dir.map(|d| d.join("egress-guard-gui.log")).as_deref());
        log::info!("egress-guard-gui {} 启动", env!("CARGO_PKG_VERSION"));
        // 登录项：旧版本的改为通过不随版本变化的小脚本启动（更新后不再弹「可在后台运行」的通知）；
        // .app 换了位置的改为启动当前这一份
        service::refresh_login_item();
    };
    // 配置由后台服务保存；这里的路径只在连不上服务时作为占位
    if let Err(e) = args.run(paths::config_path(), begin) {
        log::error!("{e:#}");
        let msg = format!("{e:#}").replace('\\', "\\\\").replace('"', "\\\"");
        let _ = std::process::Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(format!("display alert \"Egress Guard 无法启动\" message \"{msg}\" as critical"))
            .status();
        std::process::exit(1);
    }
}

/// 其他平台：仅用于开发时预览界面（无托盘、无拦截后端，进入模拟模式）。
#[cfg(not(any(windows, target_os = "macos")))]
fn main() {
    let args = Args::parse();
    let config_path = args.config.clone().unwrap_or_else(|| "config.toml".into());
    if let Err(e) = args.run(config_path, || logbuf::init("info", true, None)) {
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}
