//! 系统托盘：在独立线程中运行自己的 Win32 消息循环，
//! 这样主窗口隐藏时托盘图标、提示文字和菜单仍能实时更新。

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, FindWindowW, IsWindowVisible, MsgWaitForMultipleObjects, PeekMessageW, PostThreadMessageW,
    SetForegroundWindow, ShowWindow, TranslateMessage, MSG, PM_NOREMOVE, PM_REMOVE, QS_ALLINPUT, SW_RESTORE, WM_NULL,
};

/// 托盘线程的 ID（0：还没启动）。有新状态时向它投递一条空消息，把它从等待中唤醒。
static TRAY_THREAD: AtomicU32 = AtomicU32::new(0);

/// 要撤掉托盘图标；已经撤掉了（见 [`remove`]）。
static REMOVE: AtomicBool = AtomicBool::new(false);
static REMOVED: AtomicBool = AtomicBool::new(false);

/// 等待消息的最长时间：唤醒消息万一丢了，状态也最多晚这么久更新。
const MAX_WAIT_MS: u32 = 2000;

/// 有新状态时唤醒托盘线程。
pub fn wake() {
    let id = TRAY_THREAD.load(Ordering::Acquire);
    if id != 0 {
        let _ = unsafe { PostThreadMessageW(id, WM_NULL, WPARAM(0), LPARAM(0)) };
    }
}

/// 撤掉托盘图标，等它消失（最多 1 秒）。进程直接结束的话，图标会一直留到鼠标移上去。
pub fn remove() {
    REMOVE.store(true, Ordering::Release);
    wake();
    let until = Instant::now() + Duration::from_secs(1);
    while TRAY_THREAD.load(Ordering::Acquire) != 0 && !REMOVED.load(Ordering::Acquire) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
}

use super::backend::Backend;
use super::icons::{shield_rgba, Shade};

/// 托盘需要显示的状态。
#[derive(PartialEq)]
pub struct TrayState {
    pub shade: Shade,
    pub tooltip: String,
}

pub struct TrayCtx {
    pub egui_ctx: eframe::egui::Context,
    pub show_requested: Arc<AtomicBool>,
    pub backend: Arc<dyn Backend>,
    pub window_title: String,
}

fn icon(shade: Shade) -> Option<Icon> {
    Icon::from_rgba(shield_rgba(32, shade), 32, 32).ok()
}

/// 已经显示在托盘上的图标颜色和提示文字。
#[derive(Default)]
struct Shown {
    shade: Option<Shade>,
    tooltip: Option<String>,
}

impl Shown {
    /// 显示 `s`（只设置变了的部分），返回是否都设置上了。
    ///
    /// 设置失败时（例如资源管理器正在重启、登录后任务栏还没出来）托盘库不会记住新的图标和文字，
    /// 任务栏恢复后显示的仍是旧的；状态又只在变化时才发过来，所以要留着稍后再试。
    fn update(&mut self, s: &TrayState, set_icon: impl FnOnce(Shade) -> bool, set_tooltip: impl FnOnce(&str) -> bool) -> bool {
        // 颜色没变时不重新生成、设置图标
        if self.shade != Some(s.shade) && set_icon(s.shade) {
            self.shade = Some(s.shade);
        }
        if self.tooltip.as_deref() != Some(s.tooltip.as_str()) && set_tooltip(&s.tooltip) {
            self.tooltip = Some(s.tooltip.clone());
        }
        self.shade == Some(s.shade) && self.tooltip.as_deref() == Some(s.tooltip.as_str())
    }
}

/// 请求显示主窗口：先走 eframe 的正常流程，若稍后窗口仍未出现，再直接调用 Win32 兜底。
fn request_show(t: &TrayCtx, fallback_at: &mut Option<Instant>) {
    t.show_requested.store(true, Ordering::SeqCst);
    t.egui_ctx.request_repaint();
    *fallback_at = Some(Instant::now() + Duration::from_millis(600));
}

fn force_show(title: &str) {
    let w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        if let Ok(hwnd) = FindWindowW(PCWSTR::null(), PCWSTR(w.as_ptr())) {
            if !IsWindowVisible(hwnd).as_bool() {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            }
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

pub fn spawn(t: TrayCtx, state_rx: Receiver<TrayState>) {
    std::thread::Builder::new()
        .name("tray".into())
        .spawn(move || {
            if let Err(e) = run(t, state_rx) {
                log::error!("托盘图标创建失败: {e:#}");
            }
        })
        .expect("无法创建托盘线程");
}

fn run(t: TrayCtx, state_rx: Receiver<TrayState>) -> anyhow::Result<()> {
    // 先建好本线程的消息队列再登记 ID，之后投递的唤醒消息不会丢
    unsafe {
        let mut m = MSG::default();
        let _ = PeekMessageW(&mut m, None, 0, 0, PM_NOREMOVE);
    }
    TRAY_THREAD.store(unsafe { GetCurrentThreadId() }, Ordering::Release);
    let show = MenuItem::new("显示主窗口", true, None);
    let check = MenuItem::new("立即检测出口 IP", true, None);
    let quit = MenuItem::new("退出程序（解除所有阻断）", true, None);
    let menu = Menu::new();
    menu.append_items(&[&show, &check, &PredefinedMenuItem::separator(), &quit])?;

    let mut builder = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .with_tooltip("出口 IP 网络控制：启动中");
    if let Some(i) = icon(Shade::Gray) {
        builder = builder.with_icon(i);
    }
    let tray = builder.build()?;

    let mut fallback_at: Option<Instant> = None;
    let mut shown = Shown::default();
    // 还没完全设置上的最新状态
    let mut pending: Option<TrayState> = None;
    let mut msg = MSG::default();
    loop {
        // 菜单和图标的点击都是本线程的窗口消息；新状态由 wake() 投递的消息唤醒。
        // 只有等待显示主窗口的兜底时刻需要定时醒来
        let wait = fallback_at
            .map(|d| d.saturating_duration_since(Instant::now()).as_millis().min(MAX_WAIT_MS as u128) as u32)
            .unwrap_or(MAX_WAIT_MS);
        unsafe {
            MsgWaitForMultipleObjects(None, false, wait, QS_ALLINPUT);
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        if REMOVE.load(Ordering::Acquire) {
            drop(tray);
            REMOVED.store(true, Ordering::Release);
            return Ok(());
        }

        while let Ok(ev) = MenuEvent::receiver().try_recv() {
            if ev.id == show.id() {
                request_show(&t, &mut fallback_at);
            } else if ev.id == check.id() {
                t.backend.check_now();
            } else if ev.id == quit.id() {
                // 先撤掉图标：进程直接结束的话，它会一直留到鼠标移上去
                drop(tray);
                t.backend.quit();
            }
        }

        while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
            match ev {
                TrayIconEvent::DoubleClick { button: MouseButton::Left, .. }
                | TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } => request_show(&t, &mut fallback_at),
                _ => {}
            }
        }

        // 只取最新的状态
        if let Some(s) = state_rx.try_iter().last() {
            pending = Some(s);
        }
        // 没设置上的部分留到下一轮（最多 2 秒后）再试
        if let Some(s) = &pending {
            if shown.update(s, |shade| tray.set_icon(icon(shade)).is_ok(), |tip| tray.set_tooltip(Some(tip)).is_ok()) {
                pending = None;
            }
        }

        if fallback_at.is_some_and(|d| Instant::now() >= d) {
            fallback_at = None;
            force_show(&t.window_title);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_tray_updates_are_retried() {
        let mut shown = Shown::default();
        let s = TrayState { shade: Shade::Green, tooltip: "已放行".into() };
        // 任务栏还没出来：都没设置上
        assert!(!shown.update(&s, |_| false, |_| false));
        // 图标设置上了、文字没有：下一轮只再设置文字
        assert!(!shown.update(&s, |_| true, |_| false));
        assert!(shown.update(&s, |_| panic!("图标已经设置过"), |_| true));
        // 没有变化时什么都不设置
        assert!(shown.update(&s, |_| panic!("图标没变"), |_| panic!("文字没变")));
        // 只有文字变了
        let s = TrayState { shade: Shade::Green, tooltip: "出口 203.0.113.9".into() };
        assert!(shown.update(&s, |_| panic!("图标没变"), |t| t == "出口 203.0.113.9"));
    }
}
