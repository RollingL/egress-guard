//! egress-guard：根据本机公网出口 IP 判断是否阻断网络连接。
//!
//! 出口 IP 在白名单内 → 放行；否则 → 阻断配置中列出的应用（Windows：WFP，macOS：网络扩展），
//! 或者切断全部网络（全局断网；Windows：WFP，macOS：pf）。

pub mod blockall;
pub mod config;
pub mod controller;
#[cfg(unix)]
pub mod daemon;
pub mod discovery;
pub mod egress;
pub mod engine;
pub mod eventlog;
#[cfg(unix)]
pub mod filterfeed;
pub mod leaktest;
pub mod gui;
pub mod interim;
#[cfg(unix)]
pub mod ipc;
pub mod leaklock;
pub mod logbuf;
#[cfg(target_os = "macos")]
pub mod mac;
pub mod netext;
pub mod netstate;
pub mod pfreport;
pub mod pfstate;
pub mod pfrules;
pub mod selfupdate;
pub mod uninstall;
pub mod update;
pub mod vpn;
pub mod wfpcore;
#[cfg(windows)]
pub mod win;

use std::path::{Path, PathBuf};

/// exe 所在目录。
pub fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf))
}

/// 文件确实不在了：系统明确说找不到。一时读不到的（没有权限、Windows 上网络盘没连上）不算。
pub fn file_gone(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(_) => false,
        // Windows 上只认「找不到文件」（2）和「找不到路径」（3）：标准库把「找不到网络路径」也归为 NotFound
        Err(e) if cfg!(windows) => matches!(e.raw_os_error(), Some(2 | 3)),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

fn config_dir(config_path: &Path) -> &Path {
    config_path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

/// 子进程识别记录文件：与配置文件放在同一目录。
pub fn learned_file(config_path: &Path) -> PathBuf {
    config_dir(config_path).join("learned-apps.txt")
}

/// 连接记录（阻断、恢复、泄露）文件：与配置文件放在同一目录。
pub fn events_file(config_path: &Path) -> PathBuf {
    config_dir(config_path).join("connection-log.jsonl")
}
