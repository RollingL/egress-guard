//! 界面用到的平台功能。Windows、macOS 上为真实实现；其他平台为空实现，仅用于开发时预览界面。

use std::path::PathBuf;

#[cfg(windows)]
pub use crate::win::{autostart, procs};

#[cfg(target_os = "macos")]
pub use crate::mac::procs;

/// 标题为 `title` 的窗口（主窗口）是否显示着（没有隐藏；最小化也算显示着）。
#[cfg(windows)]
pub fn window_shown(title: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, IsWindowVisible};
    let w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: w 以 0 结尾，在调用期间有效
    unsafe { FindWindowW(PCWSTR::null(), PCWSTR(w.as_ptr())).is_ok_and(|h| IsWindowVisible(h).as_bool()) }
}

#[cfg(windows)]
pub fn pick_exe_files() -> Vec<PathBuf> {
    rfd::FileDialog::new()
        .set_title("选择要控制的程序")
        .add_filter("程序", &["exe"])
        .pick_files()
        .unwrap_or_default()
}

/// macOS：选择 .app 应用（应用包本身就是要控制的对象，里面的辅助程序一并算作该应用）。
#[cfg(target_os = "macos")]
pub fn pick_exe_files() -> Vec<PathBuf> {
    rfd::FileDialog::new()
        .set_title("选择要控制的应用")
        .set_directory("/Applications")
        .add_filter("应用", &["app"])
        .pick_files()
        .unwrap_or_default()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn pick_exe_files() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub mod procs {
    #[derive(Debug, Clone)]
    pub struct ProcInfo {
        pub pid: u32,
        pub name: String,
        pub path: String,
    }
    pub use crate::discovery::normalize as normalize_path;
    pub fn list_processes() -> Vec<ProcInfo> {
        vec![ProcInfo { pid: 1234, name: "chrome.exe".into(), path: r"C:\Program Files\Google\Chrome\Application\chrome.exe".into() }]
    }
}

/// 开机自启。macOS 由后台服务与登录项实现（见 gui::backend），这里不用。
#[cfg(not(windows))]
pub mod autostart {
    use std::path::Path;
    pub fn is_enabled() -> bool {
        false
    }
    pub fn enable(_exe: &Path, _config: &Path) -> anyhow::Result<()> {
        anyhow::bail!("此平台不支持")
    }
    pub fn disable() -> anyhow::Result<()> {
        Ok(())
    }
}

/// 让用户选择把文本文件存到哪里（「pf 规则」页的导出记录）；取消时为 None。
#[cfg(any(windows, target_os = "macos"))]
pub fn save_text_file(default_name: &str) -> Option<PathBuf> {
    let mut d = rfd::FileDialog::new().set_title("导出记录").set_file_name(default_name).add_filter("文本文件", &["txt"]);
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let desktop = PathBuf::from(home).join("Desktop");
        if desktop.is_dir() {
            d = d.set_directory(desktop);
        }
    }
    d.save_file()
}

/// 其他平台（开发时预览界面）：直接存到临时目录。
#[cfg(not(any(windows, target_os = "macos")))]
pub fn save_text_file(default_name: &str) -> Option<PathBuf> {
    Some(std::env::temp_dir().join(default_name))
}

/// 其他平台（开发时预览界面）没有 pf：「pf 规则」页显示一份示例。
#[cfg(not(any(windows, target_os = "macos")))]
pub fn sample_pf_report() -> crate::pfreport::PfReport {
    use crate::blockall::BlockAllPolicy;
    use crate::leaklock::LeakLockPolicy;
    use crate::pfreport::{ExceptPlan, LockPlan, PfLoaded, PfPlan, PfReport, PfUser};
    let lock = LeakLockPolicy {
        allow_remote: vec!["203.0.113.10/32".parse().expect("示例地址")],
        allow_users: vec!["root".into()],
        ..Default::default()
    };
    let block = BlockAllPolicy { allow_lan: true, allow_dns: true, ..Default::default() };
    let ifaces: Vec<String> = (0..16).map(|i| format!("en{i}")).collect();
    let mut text = crate::pfrules::render_lock(&lock, &ifaces, &[0], false);
    text.push_str(&crate::pfrules::render_v6(&block, false));
    // pf 显示的样子：没有注释，表名换成 pf 自动起的名字
    let shown: String = text.lines().filter(|l| !l.starts_with('#')).map(|l| format!("{l}\n")).collect();
    let verbose: String = shown.lines().map(|l| format!("{l}\n  [ Evaluations: 120       Packets: 0         Bytes: 0           States: 0     ]\n")).collect();
    let plan = PfPlan {
        lock: Some(LockPlan::new(&lock, &ifaces, vec![PfUser { name: "root".into(), uid: 0 }], true, Vec::new())),
        block_all: None,
        v6_only: Some(ExceptPlan::new(&block, false, true)),
    };
    PfReport {
        version: env!("CARGO_PKG_VERSION").into(),
        at: crate::logbuf::now_string(),
        loaded: Some(PfLoaded { at: crate::logbuf::now_string(), text, plan, shown: Some(shown.clone()), verify_error: None }),
        pending_error: None,
        pf_enabled: Some(true),
        anchor_evaluated: Some(true),
        rules_now: Some(shown),
        rules_verbose: Some(verbose),
        lock_table: Some(vec!["203.0.113.10".into()]),
        states: Some(42),
        info: Some("Status: Enabled for 0 days 01:02:03           Debug: Urgent\n".into()),
        errors: Vec::new(),
        updating: false,
    }
}
