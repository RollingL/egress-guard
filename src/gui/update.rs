//! 检查更新、一键更新：概览上的提示、设置页的「检查更新」一节，以及更新的后台线程（步骤见 [`crate::selfupdate`]）。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use eframe::egui::{self, Align, Color32, CornerRadius, Layout, Margin, RichText};

use super::auto::GuiState;
use super::backend::{Backend, ServiceState};
use super::services::friendly_error;
use super::theme::{self, Glyph, Palette};
use super::{notify, open_url, shorten, tray, warning_card_with, App};
use crate::config::UpdateConfig;
use crate::selfupdate::download::{self, Limits, Progress};
use crate::selfupdate::Install;
use crate::update::{self, Release};

/// 新版本最多准备多久：第一次运行新程序，杀毒软件要先扫描一遍。
const READY_TIMEOUT: Duration = Duration::from_secs(60);

/// 更新进行到哪一步。
#[derive(Debug, Clone, PartialEq)]
enum Phase {
    Downloading(Progress),
    /// 核对、解开安装包。
    Unpacking,
    /// 准备好了，等界面同意替换（见 [`App::poll_update`]）。
    Prepared,
    /// 替换文件、启动新版本。从这里开始不能取消。
    Switching,
    Failed(String),
}

impl Phase {
    /// `dirty`：有没有未保存的修改。
    fn text(&self, dirty: bool) -> String {
        match self {
            Phase::Downloading(p) => {
                let size = format!("{:.1} / {:.1} MB", p.done as f64 / 1e6, p.total as f64 / 1e6);
                if p.retry > 0 { format!("连接中断，正在重试（{size}）") } else { format!("正在下载 {size}") }
            }
            Phase::Unpacking => "正在校验安装包".into(),
            Phase::Prepared if dirty => "有未保存的修改，保存或撤销后继续".into(),
            Phase::Prepared => "正在替换文件".into(),
            Phase::Switching => "正在启动新版本".into(),
            Phase::Failed(e) => e.clone(),
        }
    }
}

/// 一次更新（正在进行，或者失败了、等用户处理）。
struct Job {
    release: Release,
    phase: Arc<Mutex<Phase>>,
    cancel: Arc<AtomicBool>,
    /// 同意替换；内容是新版本要不要直接收进托盘 / 菜单栏。
    go: Option<Sender<bool>>,
    /// 窗口收着的时候失败了，已经发过通知。
    notified: bool,
}

/// 「检查更新」的界面状态。
#[derive(Default)]
pub(super) struct UpdateUi {
    job: Option<Job>,
    /// 不能自动更新的原因（例如没有从「应用程序」文件夹打开）。
    unsupported: Option<String>,
    /// 刚从这个版本更新过来。
    from: Option<String>,
    /// macOS：刚更新过来，后台服务也要更新一次。
    renew_service: bool,
    /// 发现新版本就开始更新（CI 用）。
    auto: bool,
}

impl UpdateUi {
    pub(super) fn new(from: Option<String>, auto: bool) -> Self {
        Self {
            job: None,
            unsupported: Install::current().err().map(|e| format!("{e:#}")),
            renew_service: from.is_some(),
            from,
            auto,
        }
    }

    /// 新版本已经准备好，在等着替换文件。
    pub(super) fn waiting(&self) -> bool {
        self.job.as_ref().is_some_and(|j| *j.phase.lock().unwrap() == Phase::Prepared)
    }
}

/// 删除更新留下的临时文件夹（没有时什么也不做）。旧版本刚退出时它的程序文件可能还删不掉，过一会儿再试。
pub(super) fn clean_up() {
    std::thread::spawn(|| {
        let Ok(install) = Install::current() else { return };
        for i in 0.. {
            match install.clean() {
                Ok(()) => return,
                Err(e) if i == 30 => {
                    log::warn!("{e:#}");
                    return;
                }
                Err(_) => std::thread::sleep(Duration::from_secs(1)),
            }
        }
    });
}

/// 更新失败的原因在界面上的说法。
fn reason(e: &str) -> String {
    // macOS 按签名决定一个应用能不能改别的应用。本程序没有开发者证书签名，换自己的 .app 时也可能被当成改别的应用
    if cfg!(target_os = "macos") && e.contains("Operation not permitted") {
        return "macOS 不允许替换应用，在「系统设置 → 隐私与安全性 → App 管理」里允许 Egress Guard 以后重试".into();
    }
    e.to_owned()
}

/// 在后台线程里更新。
struct Worker {
    release: Release,
    /// 查到这个版本时用的仓库和令牌。
    source: UpdateConfig,
    config_path: PathBuf,
    backend: Arc<dyn Backend>,
    phase: Arc<Mutex<Phase>>,
    cancel: Arc<AtomicBool>,
    go: Receiver<bool>,
    ctx: egui::Context,
}

impl Worker {
    fn run(self) {
        let e = match self.update() {
            Ok(never) => match never {},
            Err(e) => e,
        };
        if self.cancel.load(Ordering::Relaxed) {
            log::info!("已取消更新到 {}", self.release.version);
            return;
        }
        log::error!("没能更新到 {}：{e:#}", self.release.version);
        self.set(Phase::Failed(reason(&format!("{e:#}"))));
    }

    fn set(&self, phase: Phase) {
        *self.phase.lock().unwrap() = phase;
        self.ctx.request_repaint();
    }

    /// 成功时不返回：本进程退出，由新版本接替。
    fn update(&self) -> Result<std::convert::Infallible> {
        // 取消后马上又点了「更新」：等上一次停下来（它可能还在等数据），两次用的是同一个临时文件夹
        static ONE: Mutex<()> = Mutex::new(());
        let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
        if self.cancel.load(Ordering::Relaxed) {
            bail!("已取消");
        }
        let version = &self.release.version;
        let package = self.release.package.as_ref().context("这个版本没有适合本机的安装包")?;
        let sha256 = package.sha256.context("GitHub 没有给出安装包的校验值")?;
        let install = Install::current()?;
        install.prepare()?;
        let result = (|| {
            log::info!("开始更新：{} → {version}", update::CURRENT);
            let sources = download::sources(&self.source.repo, &self.source.token, package);
            let data = download::download(&sources, package.size, &sha256, &Limits::default(), &self.cancel, &|p| {
                *self.phase.lock().unwrap() = Phase::Downloading(p);
                self.ctx.request_repaint_after(Duration::from_millis(100));
            })
            .map_err(|e| anyhow!("下载失败：{}", friendly_error(&format!("{e:#}"))))?;
            self.set(Phase::Unpacking);
            let files = install.unpack(&data)?;
            drop(data);
            log::info!("安装包已下载并核对");
            self.set(Phase::Prepared);
            let minimized = self.wait_for_go()?;
            self.set(Phase::Switching);
            let mut args = Vec::new();
            if cfg!(not(target_os = "macos")) {
                args.extend(["--config".into(), self.config_path.clone().into_os_string()]);
            }
            if minimized {
                args.push("--minimized".into());
            }
            install.switch(&files, version, &args, READY_TIMEOUT)
        })();
        let _new = match result {
            Ok(ready) => ready,
            Err(e) => {
                if let Err(c) = install.abandon() {
                    log::warn!("{c:#}");
                }
                return Err(e);
            }
        };
        log::info!("新版本已准备好，由它接替");
        tray::remove();
        self.backend.hand_over()
    }

    /// 等界面同意替换。
    fn wait_for_go(&self) -> Result<bool> {
        loop {
            match self.go.recv_timeout(Duration::from_millis(100)) {
                Ok(minimized) => return Ok(minimized),
                Err(RecvTimeoutError::Timeout) if !self.cancel.load(Ordering::Relaxed) => {}
                Err(_) => bail!("已取消"),
            }
        }
    }
}

impl App {
    /// 每帧调用：该替换文件时替换，刚更新完时接着更新后台服务。窗口收着时也要进行。
    pub(super) fn poll_update(&mut self, ctx: &egui::Context) {
        if self.updates.renew_service && self.service_job.is_none() {
            match self.backend.service() {
                // 还没连上
                ServiceState::Unreachable(_) => {}
                ServiceState::Running { version } if update::is_newer(update::CURRENT, &version) => {
                    self.updates.renew_service = false;
                    self.start_service_job(ctx, true);
                }
                _ => self.updates.renew_service = false,
            }
        }
        if self.updates.auto && self.updates.job.is_none() {
            let newer = self.update.lock().unwrap().newer().cloned();
            if let Some(rel) = newer {
                self.updates.auto = false;
                self.start_update(ctx, rel);
            }
        }
        // 重新启动会丢掉没保存的修改；配置、后台服务正在变的时候也先不动
        let free = !self.dirty() && self.applying.is_none() && self.service_job.is_none();
        let hidden = self.hidden;
        let Some(job) = &mut self.updates.job else { return };
        let phase = job.phase.lock().unwrap().clone();
        match phase {
            Phase::Prepared if free => {
                if let Some(go) = job.go.take() {
                    let _ = go.send(hidden);
                }
            }
            Phase::Failed(e) if hidden && !job.notified => {
                job.notified = true;
                let title = format!("没能更新到 {}", job.release.version);
                std::thread::spawn(move || notify::show(&title, &e));
            }
            _ => {}
        }
    }

    fn start_update(&mut self, ctx: &egui::Context, release: Release) {
        let source = self.update.lock().unwrap().source.clone();
        let phase = Arc::new(Mutex::new(Phase::Downloading(Progress {
            done: 0,
            total: release.package.as_ref().map_or(0, |p| p.size),
            retry: 0,
        })));
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let worker = Worker {
            release: release.clone(),
            source,
            config_path: self.config_path.clone(),
            backend: self.backend.clone(),
            phase: phase.clone(),
            cancel: cancel.clone(),
            go: rx,
            ctx: ctx.clone(),
        };
        std::thread::spawn(move || worker.run());
        self.updates.job = Some(Job { release, phase, cancel, go: Some(tx), notified: false });
    }

    /// 现在不能一键更新的原因。
    fn update_problem(&self, rel: &Release) -> Option<String> {
        if rel.package.as_ref().is_none_or(|p| p.sha256.is_none()) {
            return Some("没有可以自动安装的安装包".into());
        }
        self.updates.unsupported.clone()
    }

    /// 概览顶部：发现新版本、正在更新、更新失败、刚更新完时的提示。
    pub(super) fn update_card(&mut self, ui: &mut egui::Ui, p: &Palette) {
        if let Some(from) = self.updates.from.clone() {
            let (mut notes, mut close) = (false, false);
            let title = format!("已更新到 {}", update::CURRENT);
            card(ui, p, true, &title, &format!("之前是 {from}。"), None, |ui| {
                close = theme::text_button(ui, p.secondary, "关闭").clicked();
                notes = theme::gray_button(ui, p, "更新内容").clicked();
            });
            if notes {
                open_url(&format!("https://github.com/{}/releases/tag/v{}", self.applied.update.repo, update::CURRENT));
            }
            if close {
                self.updates.from = None;
            }
            ui.add_space(4.0);
        }
        if self.updates.job.is_some() {
            self.update_progress(ui, p);
            return;
        }
        let rel = match self.update.lock().unwrap().newer() {
            Some(r) if r.version != self.gui_state.dismissed_version => r.clone(),
            _ => return,
        };
        let problem = self.update_problem(&rel);
        let blocked = self.own_traffic_blocked();
        let mut body = format!("当前是 {}。{}", update::CURRENT, shorten(&rel.summary(), 120));
        if let Some(why) = &problem {
            body.push_str(&format!("\n不能自动更新：{why}。"));
        } else if blocked {
            body.push_str("\n全局断网生效中，暂时不能下载。");
        }
        let (mut act, mut dismiss) = (false, false);
        card(ui, p, false, &format!("Egress Guard {} 已发布", rel.version), &body, None, |ui| {
            dismiss = theme::text_button(ui, p.secondary, "忽略这个版本").clicked();
            act = if problem.is_none() {
                theme::accent_button(ui, p, "更新", !blocked).clicked()
            } else {
                theme::accent_button(ui, p, if rel.package.is_some() { "下载" } else { "查看" }, true).clicked()
            };
        });
        if dismiss {
            // 后台线程也会写这个文件（已通知的版本）：在最新的内容上改
            self.gui_state = GuiState::update(|gs| gs.dismissed_version = rel.version.clone()).0;
        }
        if act {
            if problem.is_none() {
                self.start_update(ui.ctx(), rel);
            } else {
                open_url(rel.package.as_ref().map_or(&rel.url, |p| &p.url));
            }
        }
        ui.add_space(4.0);
    }

    /// 正在更新（或者失败了）的提示。
    fn update_progress(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let Some(job) = &self.updates.job else { return };
        let (rel, phase) = (job.release.clone(), job.phase.lock().unwrap().clone());
        let (mut retry, mut manual, mut close) = (false, false, false);
        if let Phase::Failed(e) = &phase {
            warning_card_with(ui, p, &format!("没能更新到 {}", rel.version), &format!("{e}。"), |ui| {
                close = theme::text_button(ui, p.secondary, "关闭").clicked();
                manual = theme::gray_button(ui, p, "手动下载").clicked();
                retry = theme::accent_button(ui, p, "重试", true).clicked();
            });
        } else {
            let done = match &phase {
                Phase::Downloading(d) => d.done as f32 / d.total.max(1) as f32,
                _ => 1.0,
            };
            let text = phase.text(self.dirty());
            card(ui, p, false, &format!("正在更新到 {}", rel.version), &text, Some(done), |ui| {
                if phase == Phase::Switching {
                    ui.add(egui::Spinner::new().size(14.0));
                } else {
                    close = theme::gray_button(ui, p, "取消").clicked();
                }
            });
        }
        if manual {
            open_url(rel.package.as_ref().map_or(&rel.url, |p| &p.url));
        }
        if close || retry {
            if let Some(job) = self.updates.job.take() {
                job.cancel.store(true, Ordering::Relaxed);
            }
        }
        if retry {
            self.start_update(ui.ctx(), rel);
        }
        ui.add_space(4.0);
    }

    pub(super) fn update_section(&mut self, ui: &mut egui::Ui, p: &Palette) {
        theme::section(ui, p, "检查更新");
        let st = self.update.lock().unwrap().clone();
        let (mut check_now, mut start, mut cancel) = (false, false, false);
        let ready = st.newer().is_some_and(|r| self.update_problem(r).is_none()) && !self.own_traffic_blocked();
        let phase = self.updates.job.as_ref().map(|j| j.phase.lock().unwrap().clone());
        let dirty = self.dirty();
        theme::card(ui, p, |ui| {
            let u = &mut self.draft.update;
            theme::row(ui, p, "自动检查新版本", Some("启动时和每天一次，查询 GitHub 发布页"), |ui| {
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
            theme::row(ui, p, "访问令牌", Some("仅私有仓库需要：细粒度令牌，Contents 只读"), |ui| {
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
                (None, None, Some(e)) => (p.orange, shorten(&friendly_error(e), 60)),
                _ => (p.secondary, "尚未检查".to_owned()),
            };
            let sub = st.checked_at.as_ref().map(|t| format!("上次检查：{t}"));
            theme::row(ui, p, &format!("当前版本 {}", update::CURRENT), sub.as_deref(), |ui| {
                if st.checking {
                    ui.add(egui::Spinner::new().size(14.0));
                } else {
                    check_now = theme::gray_button(ui, p, "立即检查").clicked();
                }
                ui.label(RichText::new(text).size(12.5).color(p.text_of(color)))
                    .on_hover_text(st.error.clone().unwrap_or_default());
            });
            let Some(r) = st.newer() else { return };
            theme::hairline(ui, p);
            theme::row(ui, p, &format!("新版本 {}", r.version), None, |ui| match &phase {
                None => {
                    if ready {
                        start = theme::accent_button(ui, p, "更新", true).clicked();
                    }
                    if theme::text_button(ui, p.accent, "打开发布页  ›").on_hover_text(&r.url).clicked() {
                        open_url(&r.url);
                    }
                }
                Some(Phase::Failed(e)) => {
                    start = theme::gray_button(ui, p, "重试").clicked();
                    ui.label(RichText::new(shorten(&format!("更新失败：{e}"), 40)).size(12.5).color(p.text_of(p.orange)))
                        .on_hover_text(e);
                }
                Some(ph) => {
                    if *ph == Phase::Switching {
                        ui.add(egui::Spinner::new().size(14.0));
                    } else {
                        cancel = theme::gray_button(ui, p, "取消").clicked();
                    }
                    ui.label(RichText::new(ph.text(dirty)).size(12.5).color(p.secondary));
                }
            });
        });
        if start || cancel {
            if let Some(job) = self.updates.job.take() {
                job.cancel.store(true, Ordering::Relaxed);
            }
        }
        if let (true, Some(r)) = (start, st.newer()) {
            self.start_update(ui.ctx(), r.clone());
        }
        if check_now {
            // 用正在编辑的仓库和令牌（尚未保存时也能先试试）。只用于这一次：
            // 不放进已保存的配置，之后的定时检查仍按已保存的设置（没保存、撤销了的修改不会留在后台）
            let mut u = self.draft.update.clone();
            u.repo = u.repo.trim().trim_matches('/').to_owned();
            u.token = u.token.trim().to_owned();
            let _ = self.update_tx.send(u);
        }
        theme::footnote(ui, p, "点「更新」后才下载安装。令牌存在配置文件里。");
    }
}

/// 蓝色的提示卡片：圆标（向上的箭头，更新完是对勾）、标题、右侧的按钮，下面是说明和进度条（正在更新时）。
fn card(
    ui: &mut egui::Ui,
    p: &Palette,
    updated: bool,
    title: &str,
    text: &str,
    progress: Option<f32>,
    action: impl FnOnce(&mut egui::Ui),
) {
    egui::Frame::new()
        .fill(p.accent.gamma_multiply(if p.dark { 0.16 } else { 0.08 }))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
                ui.painter().circle_filled(r.center(), 8.0, p.accent);
                if updated {
                    // 微软雅黑里没有对勾这个字
                    theme::paint_glyph(ui.painter(), r.shrink(1.5), Glyph::Check, Color32::WHITE);
                } else {
                    ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, "↑", theme::bold(12.0), Color32::WHITE);
                }
                ui.label(RichText::new(title).font(theme::bold(14.0)).color(p.label));
                ui.with_layout(Layout::right_to_left(Align::Center), action);
            });
            ui.label(RichText::new(text).size(12.5).color(p.label));
            if let Some(done) = progress {
                let (r, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 4.0), egui::Sense::hover());
                ui.painter().rect_filled(r, CornerRadius::same(2), p.accent.gamma_multiply(0.2));
                let part = r.with_max_x(egui::lerp(r.left()..=r.right(), done.clamp(0.0, 1.0)));
                ui.painter().rect_filled(part, CornerRadius::same(2), p.accent);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_text() {
        let at = |done, retry| Phase::Downloading(Progress { done, total: 7_665_331, retry }).text(false);
        assert_eq!(at(0, 0), "正在下载 0.0 / 7.7 MB");
        assert_eq!(at(3_200_000, 0), "正在下载 3.2 / 7.7 MB");
        assert_eq!(at(3_200_000, 2), "连接中断，正在重试（3.2 / 7.7 MB）");
    }
}
