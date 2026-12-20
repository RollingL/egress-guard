//! 「pf 规则」页（macOS）：本工具装进 pf 防火墙的规则的概览，可以复制、导出一份记录发给别人帮忙检查。
//!
//! 规则由后台服务（root）装入、读取（见 `mac::pf::report`），这里只负责要报告和显示；
//! 概览怎么写、导出的记录长什么样见 `crate::pfreport`。读报告、生成记录都在后台线程里做，不卡界面。

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Layout, RichText, Stroke};

use super::backend::Backend;
use super::theme::{self, Palette};
use super::{platform, warning_card, App};
use crate::config::RawConfig;
use crate::engine::Status;
use crate::pfreport::{self, ExportInput, Item, Level, PfReport, Section};

/// 侧栏里有没有这一页：pf 是 macOS 的防火墙，Windows 用 WFP，没有这一页（其他平台只用来预览界面，显示示例）。
pub(super) const SHOWN: bool = !cfg!(windows);

/// 页面开着时多久重新读一次。
const REFRESH: Duration = Duration::from_secs(10);

/// 状态变了以后，离上次读完至少隔这么久再读。
const CHANGED_REFRESH: Duration = Duration::from_secs(2);

/// 复制、导出的结果在按钮下面显示多久（出错的一直显示到下一次操作）。
const NOTE_SHOWN: Duration = Duration::from_secs(6);

/// 概览里名称一列的宽度、字号，每行上下的留白。
const LABEL_W: f32 = 112.0;
const TEXT_SIZE: f32 = 13.0;
const ROW_PAD: f32 = 7.0;

/// 后台线程读到的报告和系统版本，或者读不到的原因。
type Fetched = Result<(PfReport, Option<String>), String>;

/// 后台线程做完的事放在这里，界面每帧看一眼。
type Slot<T> = Arc<Mutex<Option<T>>>;

/// 生成好的记录：复制（文字交给界面线程放进剪贴板）或者已经存好的文件。
enum Exported {
    Copy(String),
    Saved(PathBuf),
}

/// 在后台线程里做 `f`，做完叫界面重画。出了意外（panic）时交回 `on_panic()`，页面不会一直等着。
fn spawn<T: Send + 'static>(
    name: &str,
    ctx: &egui::Context,
    f: impl FnOnce() -> T + Send + 'static,
    on_panic: impl FnOnce() -> T + Send + 'static,
) -> Result<Slot<T>, String> {
    let slot: Slot<T> = Arc::new(Mutex::new(None));
    let (out, ctx) = (slot.clone(), ctx.clone());
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|_| on_panic());
            *out.lock().unwrap_or_else(PoisonError::into_inner) = Some(r);
            ctx.request_repaint();
        })
        .map_err(|e| format!("无法创建线程：{e}"))?;
    Ok(slot)
}

/// 后台线程做完了：取回结果（没做完时为 None）。
fn take<T>(slot: &Option<Slot<T>>) -> Option<T> {
    slot.as_ref()?.lock().unwrap_or_else(PoisonError::into_inner).take()
}

/// 状态里和 pf 规则有关的部分：变了（切换了阻断、保存了设置、锁的网卡变了）就马上重新读。
#[derive(Clone, PartialEq)]
struct StatusKey {
    running: bool,
    blocked: bool,
    config_version: u64,
    degraded: Option<String>,
    lock: Option<(Vec<String>, Option<String>)>,
}

impl StatusKey {
    fn of(s: &Status) -> Self {
        Self {
            running: s.running,
            blocked: s.blocked,
            config_version: s.config_version,
            degraded: s.degraded.clone(),
            lock: s.leak_lock.as_ref().map(|l| (l.locked.clone(), l.error.clone())),
        }
    }
}

/// 这一页的状态。
#[derive(Default)]
pub(super) struct PfUi {
    /// 最近一次读到的报告和系统版本。
    report: Option<(PfReport, Option<String>)>,
    /// 读到第几份报告了：算好的概览按它缓存。
    seq: u64,
    /// 最近一次读取失败的原因（还有上一份报告时照样显示上一份）。
    error: Option<String>,
    /// 最近一次读完（成功或失败）的时刻；None 表示马上读。
    fetched_at: Option<Instant>,
    /// 正在后台读。
    pending: Option<Slot<Fetched>>,
    /// 上次开始读时的状态。
    seen: Option<StatusKey>,
    /// 算好的概览：（第几份报告，按哪份设置算的，结果）。报告和设置都没变时不重算。
    view: Option<(u64, RawConfig, Vec<Section>)>,
    /// 正在生成记录（复制、导出）。
    exporting: Option<Slot<Result<Exported, String>>>,
    /// 复制、导出的结果：（是否成功，文字，时刻）。
    note: Option<(bool, String, Instant)>,
}

impl PfUi {
    /// 后台线程读完了、记录生成好了：取回结果。
    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(r) = take(&self.pending) {
            self.pending = None;
            self.fetched_at = Some(Instant::now());
            match r {
                Ok(rep) => {
                    self.report = Some(rep);
                    self.seq += 1;
                    self.error = None;
                }
                Err(e) => self.error = Some(e),
            }
        }
        if let Some(r) = take(&self.exporting) {
            self.exporting = None;
            let note = match r {
                Ok(Exported::Copy(text)) => {
                    ctx.copy_text(text);
                    (true, "已复制".to_owned())
                }
                Ok(Exported::Saved(path)) => (true, format!("已导出到 {}", path.display())),
                Err(e) => (false, e),
            };
            self.note = Some((note.0, note.1, Instant::now()));
        }
    }

    /// 在后台线程里向后台服务要一份报告（要运行几次 pfctl，不能卡住界面）。
    fn start(&mut self, backend: Arc<dyn Backend>, ctx: &egui::Context) {
        let read = move || backend.pf_report().map(|r| (r, pfreport::os_version())).map_err(|e| format!("{e:#}"));
        match spawn("pf-report", ctx, read, || Err("读取时程序出错，请看日志".to_owned())) {
            Ok(slot) => self.pending = Some(slot),
            Err(e) => {
                self.error = Some(e);
                self.fetched_at = Some(Instant::now());
            }
        }
    }
}

/// 一块的情况用什么颜色：正常绿色，正在拦橙色，没开灰色，有问题红色。
fn level_color(p: &Palette, l: Level) -> egui::Color32 {
    match l {
        Level::Ok => p.green,
        Level::Active => p.orange,
        Level::Off => p.gray,
        Level::Warn => p.red,
    }
}

/// 卡片里的分隔线（画在当前位置，不占高度）。
fn separator(ui: &mut egui::Ui, p: &Palette) {
    let rect = ui.available_rect_before_wrap();
    let y = ui.cursor().top();
    ui.painter().line_segment([egui::pos2(rect.left(), y), egui::pos2(rect.right() + 16.0, y)], Stroke::new(0.7, p.separator));
}

/// 卡片里的一行：左边一列是名称，右边是内容（自动换行），两列同一字号、第一行对齐，上下留白一样。
/// 有问题的一行用红色，名称前一个红色的「!」。
fn item_row(ui: &mut egui::Ui, p: &Palette, it: &Item) {
    let (name_color, text_color) = if it.warn { (p.text_of(p.red), p.text_of(p.red)) } else { (p.secondary, p.label) };
    ui.add_space(ROW_PAD);
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(egui::vec2(LABEL_W, 0.0), Layout::left_to_right(Align::Min), |ui| {
            ui.set_width(LABEL_W);
            ui.spacing_mut().item_spacing.x = 4.0;
            if it.warn {
                let (r, _) = ui.allocate_exact_size(egui::vec2(13.0, 1.0), egui::Sense::hover());
                let label = ui.add(egui::Label::new(RichText::new(&it.label).size(TEXT_SIZE).color(name_color)).wrap());
                // 圆点和名称第一行的中线对齐
                let y = label.rect.top() + TEXT_SIZE * 0.68;
                ui.painter().circle_filled(egui::pos2(r.center().x, y), 6.0, p.red);
                ui.painter().text(egui::pos2(r.center().x, y), egui::Align2::CENTER_CENTER, "!", theme::bold(9.5), egui::Color32::WHITE);
            } else {
                ui.add(egui::Label::new(RichText::new(&it.label).size(TEXT_SIZE).color(name_color)).wrap());
            }
        });
        ui.add(egui::Label::new(RichText::new(&it.text).size(TEXT_SIZE).color(text_color)).wrap());
    });
    ui.add_space(ROW_PAD);
}

fn section_card(ui: &mut egui::Ui, p: &Palette, sec: &Section) {
    theme::card(ui, p, |ui| {
        // 行与行的间距全部由 item_row 的留白决定
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.horizontal(|ui| {
            ui.set_min_height(30.0);
            ui.label(RichText::new(sec.title).font(theme::bold(15.0)).color(p.label));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                theme::chip(ui, level_color(p, sec.level), &sec.state);
            });
        });
        if !sec.items.is_empty() {
            ui.add_space(4.0);
        }
        for it in &sec.items {
            separator(ui, p);
            item_row(ui, p, it);
        }
    });
    ui.add_space(8.0);
}

/// 导出文件的默认名字：egress-guard-pf-20261220-120000.txt。
fn export_name(at: &str) -> String {
    let stamp: String = at.chars().filter(|c| c.is_ascii_digit() || *c == ' ').map(|c| if c == ' ' { '-' } else { c }).collect();
    if stamp.is_empty() {
        "egress-guard-pf.txt".to_owned()
    } else {
        format!("egress-guard-pf-{stamp}.txt")
    }
}

const EXPORT_NOTE: &str = "导出的记录含放行地址、放行账户；不含出口 IP、白名单、检测代理、检测服务网址和令牌。";

/// 折叠的规则原文（展开时才显示）。
fn raw_rules(ui: &mut egui::Ui, p: &Palette, id: &str, title: &str, text: &str, empty: &str) {
    egui::CollapsingHeader::new(RichText::new(title).color(p.label)).id_salt(id).default_open(false).show(ui, |ui| {
        let text = if text.is_empty() { empty } else { text };
        ui.add(egui::Label::new(RichText::new(text).monospace().size(11.5).color(p.label)).wrap());
    });
}

impl App {
    pub(super) fn pf_rules_page(&mut self, ui: &mut egui::Ui, p: &Palette) {
        theme::page_title(ui, p, "pf 规则", "");
        let s = self.status.lock().unwrap().clone();
        self.pf.poll(ui.ctx());
        // 第一次打开、到了刷新时间、状态变了：重新读（同一时间只读一份）。状态变得很勤时最多每 2 秒读一次
        let key = StatusKey::of(&s);
        let changed = self.pf.seen.as_ref() != Some(&key);
        let since = self.pf.fetched_at.map(|t| t.elapsed());
        let due = since.is_none_or(|d| d >= REFRESH || (changed && d >= CHANGED_REFRESH));
        if due && self.pf.pending.is_none() {
            self.pf.seen = Some(key);
            self.pf.start(self.backend.clone(), ui.ctx());
        }
        ui.ctx().request_repaint_after(if changed { CHANGED_REFRESH } else { REFRESH });

        let (mut copy, mut export) = (false, false);
        let ready = self.pf.report.is_some() && self.pf.exporting.is_none();
        ui.horizontal(|ui| {
            if theme::gray_button(ui, p, "刷新").clicked() {
                self.pf.fetched_at = None;
                ui.ctx().request_repaint();
            }
            if self.pf.pending.is_some() {
                ui.add(egui::Spinner::new().size(14.0));
            } else if let Some((r, _)) = &self.pf.report {
                ui.label(RichText::new(format!("读取于 {}", r.at.split(' ').nth(1).unwrap_or(&r.at))).size(12.0).color(p.secondary));
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                export = theme::accent_button(ui, p, "导出记录…", ready).clicked();
                if ready {
                    copy = theme::gray_button(ui, p, "复制记录").clicked();
                } else if self.pf.exporting.is_some() {
                    ui.add(egui::Spinner::new().size(14.0));
                }
            });
        });
        if let Some((ok, text, at)) = &self.pf.note {
            if !*ok || at.elapsed() < NOTE_SHOWN {
                ui.label(RichText::new(text).size(12.5).color(p.text_of(if *ok { p.green } else { p.red })));
                if *ok {
                    ui.ctx().request_repaint_after(NOTE_SHOWN.saturating_sub(at.elapsed()) + Duration::from_millis(20));
                }
            }
        }
        ui.add_space(6.0);

        if let Some(e) = &self.pf.error {
            let body = if self.pf.report.is_some() { format!("{e}。下面是上次读到的内容。") } else { e.clone() };
            warning_card(ui, p, "读取失败", &body);
            ui.add_space(6.0);
        }
        let Some((report, _)) = &self.pf.report else {
            if self.pf.error.is_none() {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0));
                    ui.label(RichText::new("正在读取…").color(p.secondary));
                });
            }
            return;
        };

        // 概览：报告、设置变了才重算
        if !matches!(&self.pf.view, Some((seq, cfg, _)) if *seq == self.pf.seq && *cfg == self.applied) {
            self.pf.view = Some((self.pf.seq, self.applied.clone(), pfreport::describe(report, Some(&self.applied))));
        }
        if let Some((_, _, sections)) = &self.pf.view {
            for sec in sections {
                section_card(ui, p, sec);
            }
        }

        // 规则原文：默认收起
        let now = report.rules_verbose.as_deref().or(report.rules_now.as_deref()).unwrap_or("").trim_end();
        let loaded = report.loaded.as_ref().map_or("", |l| l.text.trim_end());
        theme::card(ui, p, |ui| {
            raw_rules(ui, p, "pf-raw-now", "pf 当前规则（含命中次数）", now, "（锚点为空）");
            raw_rules(ui, p, "pf-raw-loaded", "本工具装入的规则", loaded, "（未装入规则）");
        });
        theme::footnote(ui, p, EXPORT_NOTE);

        if copy || export {
            self.pf_export(ui.ctx(), export);
        }
    }

    /// 生成记录：复制到剪贴板，或者另存为文本文件。取日志、生成文字、写文件都在后台线程里做；
    /// 选保存位置的对话框、放进剪贴板留在界面线程。
    fn pf_export(&mut self, ctx: &egui::Context, to_file: bool) {
        let Some((report, os)) = self.pf.report.clone() else { return };
        let path = if to_file {
            match platform::save_text_file(&export_name(&report.at)) {
                Some(p) => Some(p),
                None => return,
            }
        } else {
            None
        };
        let status = self.status.lock().unwrap().clone();
        let cfg = self.applied.clone();
        let refresh_error = self.pf.error.clone();
        let backend = self.backend.clone();
        let make = move || {
            let logs = backend.logs();
            let text = pfreport::export_text(&ExportInput {
                report: &report,
                app_version: env!("CARGO_PKG_VERSION"),
                os: os.as_deref(),
                cfg: Some(&cfg),
                status: Some(&status),
                logs: &logs,
                refresh_error: refresh_error.as_deref(),
            });
            match path {
                Some(path) => std::fs::write(&path, text).map(|()| Exported::Saved(path)).map_err(|e| format!("导出失败：{e}")),
                None => Ok(Exported::Copy(text)),
            }
        };
        self.pf.note = None;
        match spawn("pf-export", ctx, make, || Err("生成记录时程序出错，请看日志".to_owned())) {
            Ok(slot) => self.pf.exporting = Some(slot),
            Err(e) => self.pf.note = Some((false, e, Instant::now())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_file_name_uses_report_time() {
        assert_eq!(export_name("2026-12-20 12:00:05"), "egress-guard-pf-20261220-120005.txt");
        assert_eq!(export_name(""), "egress-guard-pf.txt");
    }

    #[test]
    fn status_changes_trigger_refresh() {
        let s = Status { running: true, ..Default::default() };
        let a = StatusKey::of(&s);
        assert!(a == StatusKey::of(&s.clone()));
        let blocked = Status { blocked: true, ..s.clone() };
        assert!(a != StatusKey::of(&blocked));
        let saved = Status { config_version: 3, ..s.clone() };
        assert!(a != StatusKey::of(&saved));
        // 出口 IP 变了不用重新读
        let ip = Status { egress_ip: Some("203.0.113.9".parse().unwrap()), ..s };
        assert!(a == StatusKey::of(&ip));
    }

    /// 后台线程做完、出意外都交回结果。
    #[test]
    fn background_jobs_always_report_back() {
        let ctx = egui::Context::default();
        let ok = spawn("t1", &ctx, || 7, || 0).unwrap();
        let boom = spawn("t2", &ctx, || -> i32 { panic!("出错") }, || -1).unwrap();
        let wait = |s: &Slot<i32>| {
            let t = Instant::now();
            loop {
                if let Some(v) = take(&Some(s.clone())) {
                    return v;
                }
                assert!(t.elapsed() < Duration::from_secs(5));
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        assert_eq!((wait(&ok), wait(&boom)), (7, -1));
    }
}
