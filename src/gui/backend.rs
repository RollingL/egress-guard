//! 界面背后的引擎。
//!
//! - Windows / Linux：引擎运行在界面进程里（界面以管理员身份运行）。
//! - macOS：引擎运行在 root 后台服务里（pf 需要 root），界面以普通用户运行，通过本地套接字通信。

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Context, Result};

use crate::config::{Config, RawConfig};
use crate::engine::{EngineHandle, Event};
use crate::eventlog::{self, ConnEvent};
use crate::logbuf;

/// macOS 后台服务的状态。
#[derive(Debug, Clone, PartialEq)]
pub enum ServiceState {
    /// 本平台不需要后台服务。
    NotApplicable,
    NotInstalled,
    /// 已安装但连不上（正在启动，或启动失败）。
    Unreachable(String),
    Running { version: String },
}

pub trait Backend: Send + Sync {
    fn check_now(&self);
    fn clear_learned(&self);
    /// 确认一并阻断识别到的浏览器。
    fn confirm_child(&self, path: &std::path::Path);
    /// 校验、保存并应用配置，返回配置版本（0 表示不知道，例如旧版本的后台服务）。
    /// 引擎应用后 [`crate::engine::Status::config_version`] 会追上这个版本。
    fn apply(&self, cfg: &Config) -> Result<u64>;
    fn logs(&self) -> Vec<String>;
    fn clear_logs(&self);
    /// 连接记录（阻断、恢复、泄露），从旧到新。
    fn events(&self) -> Vec<ConnEvent>;
    fn clear_events(&self) -> Result<()>;
    /// 写入一条泄露测试的结果。
    fn record_event(&self, e: ConnEvent);
    /// 完整日志文件的位置。
    fn log_location(&self) -> Option<String>;
    fn config_location(&self) -> String;
    fn autostart_enabled(&self) -> bool;
    fn set_autostart(&self, on: bool) -> Result<()>;
    /// 后台服务重新连上后取得的最新配置（界面没有未保存修改时采用）。
    fn take_new_config(&self) -> Option<RawConfig> {
        None
    }
    fn service(&self) -> ServiceState {
        ServiceState::NotApplicable
    }
    /// 后台服务读取配置文件失败（正在按默认设置并开启全局断网运行）的原因。
    fn config_error(&self) -> Option<String> {
        None
    }
    /// 安装或更新后台服务（会弹出管理员密码对话框，阻塞直到完成）。
    fn install_service(&self) -> Result<()> {
        bail!("此平台不需要后台服务")
    }
    fn uninstall_service(&self) -> Result<()> {
        bail!("此平台不需要后台服务")
    }
    /// 「pf 规则」页的报告：本工具装进 pf 的规则和 pf 现在的情况（会等后台服务运行几次 pfctl，不要在界面线程里调用）。
    fn pf_report(&self) -> Result<crate::pfreport::PfReport> {
        bail!("这个平台不使用 pf")
    }
    /// 退出程序：移除全部阻断规则后结束进程。
    fn quit(&self) -> !;
    /// 一键更新：新版本已经准备好接替，结束本进程。macOS 的后台服务不停，继续保护。
    fn hand_over(&self) -> !;
}

/// 引擎在界面进程里运行。
pub struct Local {
    pub engine: Arc<EngineHandle>,
    pub config_path: PathBuf,
    /// 配置提交锁和最近分配的版本：写盘和通知引擎按同一顺序进行。
    pub commit: std::sync::Mutex<u64>,
}

impl Backend for Local {
    fn check_now(&self) {
        self.engine.send(Event::CheckNow);
    }

    fn clear_learned(&self) {
        self.engine.send(Event::ClearLearned);
    }

    fn confirm_child(&self, path: &std::path::Path) {
        self.engine.send(Event::ConfirmChild(path.to_path_buf()));
    }

    fn apply(&self, cfg: &Config) -> Result<u64> {
        let mut version = self.commit.lock().unwrap();
        cfg.save(&self.config_path)?;
        *version += 1;
        self.engine
            .try_send(Event::Reconfigure(Box::new(cfg.clone()), *version))
            .context("配置已保存，但规则没有更新")?;
        Ok(*version)
    }

    fn logs(&self) -> Vec<String> {
        logbuf::recent_lines()
    }

    fn clear_logs(&self) {
        logbuf::clear();
    }

    fn events(&self) -> Vec<ConnEvent> {
        eventlog::recent()
    }

    fn clear_events(&self) -> Result<()> {
        eventlog::clear()
    }

    fn record_event(&self, e: ConnEvent) {
        eventlog::record(e);
    }

    fn log_location(&self) -> Option<String> {
        crate::exe_dir().map(|d| d.join("egress-guard.log").display().to_string())
    }

    fn config_location(&self) -> String {
        self.config_path.display().to_string()
    }

    fn autostart_enabled(&self) -> bool {
        super::platform::autostart::is_enabled()
    }

    fn set_autostart(&self, on: bool) -> Result<()> {
        if on {
            super::platform::autostart::enable(&std::env::current_exe()?, &self.config_path)
        } else {
            super::platform::autostart::disable()
        }
    }

    /// 开发时预览界面用的示例（这些平台没有 pf）。
    #[cfg(not(any(windows, target_os = "macos")))]
    fn pf_report(&self) -> Result<crate::pfreport::PfReport> {
        Ok(super::platform::sample_pf_report())
    }

    fn quit(&self) -> ! {
        log::info!("用户选择退出");
        let _ = self.engine.shutdown();
        std::process::exit(0);
    }

    fn hand_over(&self) -> ! {
        // 引擎停不下来也要退出：新版本在等着，它的过渡规则已经装好了
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(10));
            end_process()
        });
        let _ = self.engine.shutdown();
        end_process()
    }
}

/// 马上结束进程，不运行 atexit、DLL 卸载时的清理：从后台线程退出时，主线程还在用窗口和显卡，清理会和它冲突。
fn end_process() -> ! {
    #[cfg(windows)]
    unsafe {
        use windows::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
        let _ = TerminateProcess(GetCurrentProcess(), 0);
    }
    #[cfg(unix)]
    unsafe {
        libc::_exit(0)
    }
    #[cfg(not(unix))]
    std::process::exit(0)
}

#[cfg(target_os = "macos")]
pub use remote::Remote;

#[cfg(target_os = "macos")]
mod remote {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result};

    use super::{Backend, ServiceState};
    use crate::config::{Config, RawConfig};
    use crate::engine::Status;
    use crate::eventlog::ConnEvent;
    use crate::ipc::{Client, HelloInfo, Request};
    use crate::mac::{paths, service};

    const T: Duration = Duration::from_secs(10);

    pub struct Remote {
        client: Client,
        hello: Mutex<Option<HelloInfo>>,
        last_error: Mutex<String>,
        new_config: Mutex<Option<RawConfig>>,
        logs: Mutex<(Option<Instant>, Vec<String>)>,
        events: Mutex<(Option<Instant>, Vec<ConnEvent>)>,
    }

    impl Remote {
        /// 连接后台服务，并在后台线程中持续接收状态（断开后自动重连）。
        pub fn start(report: Arc<dyn Fn(&Status) + Send + Sync>) -> Arc<Self> {
            let me = Arc::new(Self {
                client: Client::new(paths::SOCKET),
                hello: Mutex::new(None),
                last_error: Mutex::new(String::new()),
                new_config: Mutex::new(None),
                logs: Mutex::new((None, Vec::new())),
                events: Mutex::new((None, Vec::new())),
            });
            // 先同步取一次配置，界面打开时就能显示
            if service::is_installed() {
                if let Ok(c) = me.client.get_config() {
                    *me.new_config.lock().unwrap() = Some(c);
                }
            }
            let w = me.clone();
            std::thread::Builder::new()
                .name("service-watch".into())
                .spawn(move || w.watch_loop(report))
                .expect("无法创建服务连接线程");
            me
        }

        fn watch_loop(&self, report: Arc<dyn Fn(&Status) + Send + Sync>) {
            loop {
                let err = if !service::is_installed() {
                    "后台服务未安装".to_owned()
                } else {
                    match self.client.hello() {
                        Ok(h) => {
                            log::info!("已连接后台服务 {}", h.version);
                            *self.hello.lock().unwrap() = Some(h);
                            if let Ok(c) = self.client.get_config() {
                                *self.new_config.lock().unwrap() = Some(c);
                            }
                            let e = self.client.watch(|s| report(&s)).unwrap_err();
                            format!("与后台服务的连接断开：{e:#}")
                        }
                        Err(e) => format!("{e:#}"),
                    }
                };
                *self.hello.lock().unwrap() = None;
                *self.last_error.lock().unwrap() = err.clone();
                report(&Status { running: false, backend_error: Some(err), ..Default::default() });
                std::thread::sleep(Duration::from_secs(2));
            }
        }

        /// 让后台服务停止（移除全部规则）。连不上时（服务正在重启，或者界面刚断开、正在重连）稍等再试几次。
        fn stop_service(&self) -> Result<()> {
            let mut tries = 0;
            loop {
                tries += 1;
                match self.client.command(&Request::Stop, Duration::from_secs(5)) {
                    // 只重试请求没送到的情况（套接字不存在、没有在监听）；送到了却没有回复时不再等
                    Err(e) if tries < 3 && not_listening(&e) => {
                        log::warn!("无法停止后台服务（{e:#}），稍后重试");
                        std::thread::sleep(Duration::from_secs(1));
                    }
                    r => return r,
                }
            }
        }

        /// .app 包里的命令行程序（与界面程序在同一目录）。
        fn cli_path() -> Result<PathBuf> {
            let exe = std::env::current_exe()?;
            let cli = exe.parent().context("无法确定程序目录")?.join("egress-guard");
            anyhow::ensure!(cli.exists(), "找不到 {}", cli.display());
            Ok(cli)
        }
    }

    impl Backend for Remote {
        fn check_now(&self) {
            if let Err(e) = self.client.command(&Request::CheckNow, T) {
                log::warn!("{e:#}");
            }
        }

        fn clear_learned(&self) {
            if let Err(e) = self.client.command(&Request::ClearLearned, T) {
                log::warn!("{e:#}");
            }
        }

        fn confirm_child(&self, path: &std::path::Path) {
            if let Err(e) = self.client.command(&Request::ConfirmChild(path.to_path_buf()), T) {
                log::warn!("{e:#}");
            }
        }

        fn apply(&self, cfg: &Config) -> Result<u64> {
            let version = self.client.set_config(cfg.to_raw(), T)?;
            // 服务保存成功后损坏的配置已被覆盖
            if let Some(h) = self.hello.lock().unwrap().as_mut() {
                h.config_error = None;
            }
            Ok(version)
        }

        fn logs(&self) -> Vec<String> {
            // 日志页每帧都会取；最多每秒向服务请求一次
            let mut g = self.logs.lock().unwrap();
            if g.0.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
                g.0 = Some(Instant::now());
                match self.client.logs() {
                    Ok(l) => g.1 = l,
                    Err(e) => g.1 = vec![format!("（无法读取后台服务日志：{e:#}）")],
                }
            }
            g.1.clone()
        }

        fn clear_logs(&self) {
            let _ = self.client.command(&Request::ClearLogs, T);
            *self.logs.lock().unwrap() = (None, Vec::new());
        }

        fn events(&self) -> Vec<ConnEvent> {
            // 连接记录页每帧都会取；最多每 2 秒向服务请求一次
            let mut g = self.events.lock().unwrap();
            if g.0.is_none_or(|t| t.elapsed() >= Duration::from_secs(2)) {
                g.0 = Some(Instant::now());
                match self.client.events() {
                    Ok(l) => g.1 = l,
                    Err(e) => log::debug!("无法读取连接记录: {e:#}"),
                }
            }
            g.1.clone()
        }

        fn clear_events(&self) -> Result<()> {
            self.client.command(&Request::ClearEvents, T)?;
            *self.events.lock().unwrap() = (None, Vec::new());
            Ok(())
        }

        fn record_event(&self, e: ConnEvent) {
            if let Err(err) = self.client.command(&Request::RecordEvent(Box::new(e)), T) {
                log::warn!("无法写入连接记录: {err:#}");
            }
            self.events.lock().unwrap().0 = None;
        }

        fn log_location(&self) -> Option<String> {
            Some(paths::LOG_FILE.into())
        }

        fn config_location(&self) -> String {
            paths::config_path().display().to_string()
        }

        fn autostart_enabled(&self) -> bool {
            service::login_item_enabled()
        }

        fn set_autostart(&self, on: bool) -> Result<()> {
            let exe = std::env::current_exe()?;
            if on && service::translocated(&exe) {
                anyhow::bail!("请先把 Egress Guard 移到「应用程序」文件夹，从那里打开后再开启");
            }
            // 后台服务开机启动 + 界面登录时在菜单栏启动
            self.client.command(&Request::SetAutostart(on), T).context("无法修改后台服务的自动启动")?;
            service::set_login_item(on, &exe)
        }

        fn take_new_config(&self) -> Option<RawConfig> {
            self.new_config.lock().unwrap().take()
        }

        fn service(&self) -> ServiceState {
            if !service::is_installed() {
                return ServiceState::NotInstalled;
            }
            match &*self.hello.lock().unwrap() {
                Some(h) => ServiceState::Running { version: h.version.clone() },
                None => ServiceState::Unreachable(self.last_error.lock().unwrap().clone()),
            }
        }

        fn config_error(&self) -> Option<String> {
            self.hello.lock().unwrap().as_ref().and_then(|h| h.config_error.clone())
        }

        fn pf_report(&self) -> Result<crate::pfreport::PfReport> {
            let hello = self.hello.lock().unwrap().clone();
            let Some(h) = hello else {
                let e = self.last_error.lock().unwrap().clone();
                anyhow::bail!("没有连上后台服务{}", if e.is_empty() { String::new() } else { format!("：{e}") });
            };
            // 旧版本的后台服务不认识这个请求
            if !h.features.iter().any(|f| f == crate::ipc::FEATURE_PF_REPORT) {
                anyhow::bail!("后台服务 {} 不支持查看 pf 规则，请在「概览」点「更新后台服务…」", h.version);
            }
            self.client.pf_report()
        }

        fn install_service(&self) -> Result<()> {
            let cli = Self::cli_path()?;
            let why = if matches!(self.service(), ServiceState::Running { .. }) {
                concat!("Egress Guard 要把后台服务更新到 ", env!("CARGO_PKG_VERSION"), "。更新期间保护会中断几秒。")
            } else {
                "Egress Guard 要安装后台服务，用 pf 防火墙在出口 IP 不在白名单时断网。"
            };
            service::run_as_admin(&[&cli.to_string_lossy(), "service", "install"], why)
        }

        fn uninstall_service(&self) -> Result<()> {
            let cli = Self::cli_path()?;
            service::run_as_admin(
                &[&cli.to_string_lossy(), "service", "uninstall"],
                "Egress Guard 要卸载后台服务并移除全部 pf 规则。",
            )?;
            // 服务没了，登录时自动打开界面也就没有意义了
            if let Err(e) = service::set_login_item(false, Path::new("")) {
                log::warn!("无法移除登录项: {e:#}");
            }
            // 网络扩展也一并停用（系统可能再要求输入一次密码）；没有服务时它本来就放行全部连接
            let ext = crate::netext::state();
            if ext.signed() && (ext.ext_enabled == Some(true) || ext.filter_configured) {
                log::info!("停用网络扩展");
                crate::netext::deactivate();
            }
            Ok(())
        }

        fn quit(&self) -> ! {
            log::info!("用户选择退出");
            // 此刻没连上（服务正在重启、界面正在重连）时也要停止服务：否则退出后阻断规则仍然有效，用户却不知道
            if service::is_installed() {
                if let Err(e) = self.stop_service() {
                    log::warn!("无法停止后台服务: {e:#}");
                    // 菜单写的是「退出并解除阻断」，做不到时必须告诉用户网络仍可能被切断
                    let (title, text) = if not_listening(&e) {
                        (
                            "后台服务没有响应",
                            format!(
                                "无法连接后台服务，没能确认阻断规则已经解除：{e:#}\n\n\
                                 后台服务可能正在重启。如果网络仍被切断，请重新打开 Egress Guard 再退出。"
                            ),
                        )
                    } else {
                        (
                            "后台服务仍在运行",
                            format!(
                                "无法停止后台服务，阻断规则仍然有效：{e:#}\n\n\
                                 修改或停止后台服务需要管理员账户。可以用管理员账户打开 Egress Guard 退出，\
                                 或在终端用 sudo 运行 .app 里的 Contents/MacOS/egress-guard stop。"
                            ),
                        )
                    };
                    rfd::MessageDialog::new()
                        .set_level(rfd::MessageLevel::Warning)
                        .set_title(title)
                        .set_description(text)
                        .set_buttons(rfd::MessageButtons::Ok)
                        .show();
                }
            }
            std::process::exit(0);
        }

        fn hand_over(&self) -> ! {
            super::end_process()
        }
    }

    /// 连接后台服务时套接字不存在或没有在监听（请求没有送到）。
    fn not_listening(e: &anyhow::Error) -> bool {
        e.root_cause()
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::{Error, ErrorKind};

        #[test]
        fn stop_is_retried_only_when_not_delivered() {
            let err = |kind: ErrorKind, ctx: &'static str| Err::<(), _>(Error::from(kind)).context(ctx).unwrap_err();
            assert!(not_listening(&err(ErrorKind::ConnectionRefused, "无法连接后台服务")));
            assert!(not_listening(&err(ErrorKind::NotFound, "无法连接后台服务")));
            // 请求送到了但没有回复、或者服务拒绝了：不再重试
            assert!(!not_listening(&err(ErrorKind::WouldBlock, "后台服务没有回复")));
            assert!(!not_listening(&anyhow::anyhow!("需要管理员账户")));
        }
    }
}
