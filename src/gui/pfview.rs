//! 「pf 规则」页（macOS）：把本工具装进 pf 防火墙的规则用大白话讲一遍，可以复制、导出一份记录发给别人帮忙检查。
//!
//! 规则由后台服务（root）装入、读取（见 `mac::pf::report`），这里只负责要报告和显示；
//! 怎么讲、导出的记录长什么样见 `crate::pfreport`。

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Layout, RichText};

use super::backend::Backend;
use super::theme::{self, Palette};
use super::{platform, warning_card, App};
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

/// 后台线程读到的报告和系统版本，或者读不到的原因。
type Fetched = Result<(PfReport, Option<String>), String>;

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
    /// 最近一次读取失败的原因（还有上一份报告时照样显示上一份）。
    error: Option<String>,
    /// 最近一次读完（成功或失败）的时刻；None 表示马上读。
    fetched_at: Option<Instant>,
    /// 正在后台读：读完把结果放在这里。
    pending: Option<Arc<Mutex<Option<Fetched>>>>,
    /// 上次开始读时的状态。
    seen: Option<StatusKey>,
    /// 复制、导出的结果：（是否成功，文字，时刻）。
    note: Option<(bool, String, Instant)>,
}

impl PfUi {
    /// 后台线程读完了：取回结果。
    fn poll(&mut self) {
        let done = match &self.pending {
            Some(slot) => slot.lock().unwrap_or_else(PoisonError::into_inner).take(),
            None => return,
        };
        let Some(r) = done else { return };
        self.pending = None;
        self.fetched_at = Some(Instant::now());
        match r {
            Ok(rep) => {
                self.report = Some(rep);
                self.error = None;
            }
            Err(e) => self.error = Some(e),
        }
    }

    /// 在后台线程里向后台服务要一份报告（要运行几次 pfctl，不能卡住界面）。
    fn start(&mut self, backend: Arc<dyn Backend>, ctx: &egui::Context) {
        let slot = Arc::new(Mutex::new(None));
        let (out, ctx) = (slot.clone(), ctx.clone());
        let spawned = std::thread::Builder::new().name("pf-report".into()).spawn(move || {
            // 读的时候出了意外（panic）也要交回一个结果，否则页面会一直显示「正在读取」
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                backend.pf_report().map(|r| (r, pfreport::os_version())).map_err(|e| format!("{e:#}"))
            }))
            .unwrap_or_else(|_| Err("读取时程序出错了，请看日志".to_owned()));
            *out.lock().unwrap_or_else(PoisonError::into_inner) = Some(r);
            ctx.request_repaint();
        });
        match spawned {
            Ok(_) => self.pending = Some(slot),
            Err(e) => {
                self.error = Some(format!("无法创建读取线程：{e}"));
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

/// 卡片里的一行：左边一列是名称，右边是说明（自动换行）。有问题的一行用红色。
fn item_row(ui: &mut egui::Ui, p: &Palette, it: &Item) {
    const LABEL_W: f32 = 132.0;
    let color = if it.warn { p.red } else { p.label };
    ui.horizontal_top(|ui| {
        ui.add_space(0.0);
        ui.allocate_ui_with_layout(egui::vec2(LABEL_W, 18.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(LABEL_W);
            ui.horizontal_top(|ui| {
                // 有问题的一行：名称前一个红色的「!」
                if it.warn {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(14.0, 17.0), egui::Sense::hover());
                    ui.painter().circle_filled(r.center(), 6.5, p.red);
                    ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, "!", theme::bold(10.0), egui::Color32::WHITE);
                }
                let color = if it.warn { p.red } else { p.secondary };
                ui.add(egui::Label::new(RichText::new(&it.label).size(12.5).color(color)).wrap());
            });
        });
        ui.vertical(|ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(RichText::new(&it.text).size(13.0).color(color)).wrap());
        });
    });
    ui.add_space(2.0);
}

fn section_card(ui: &mut egui::Ui, p: &Palette, sec: &Section) {
    theme::card(ui, p, |ui| {
        ui.horizontal(|ui| {
            ui.set_min_height(28.0);
            ui.label(RichText::new(sec.title).font(theme::bold(15.0)).color(p.label));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                theme::chip(ui, level_color(p, sec.level), &sec.state);
            });
        });
        for it in &sec.items {
            theme::hairline(ui, p);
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

const SUBTITLE: &str = "Egress Guard 装进 macOS 防火墙（pf）的拦截规则，用大白话讲一遍。\
    觉得哪里不对劲时，可以复制或导出一份记录，发给别人帮忙看。";

const EXPORT_NOTE: &str = "记录里有：上面的概览、相关设置、pf 规则原文和后台服务最近的相关日志；\
    包含设置里的放行地址（VPN / 代理服务器）和放行账户，不含出口 IP、白名单、检测代理和令牌。";

impl App {
    pub(super) fn pf_rules_page(&mut self, ui: &mut egui::Ui, p: &Palette) {
        theme::page_title(ui, p, "pf 规则", SUBTITLE);
        let s = self.status.lock().unwrap().clone();
        self.pf.poll();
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
        let ready = self.pf.report.is_some();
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
                }
            });
        });
        if let Some((ok, text, at)) = &self.pf.note {
            if !*ok || at.elapsed() < NOTE_SHOWN {
                ui.label(RichText::new(text).size(12.5).color(if *ok { p.green } else { p.red }));
                if *ok {
                    ui.ctx().request_repaint_after(NOTE_SHOWN.saturating_sub(at.elapsed()) + Duration::from_millis(20));
                }
            }
        }
        ui.add_space(6.0);

        if let Some(e) = &self.pf.error {
            let body = if ready { format!("{e}。下面是上一次读到的内容。") } else { e.clone() };
            warning_card(ui, p, "读不到 pf 的规则", &body);
            ui.add_space(6.0);
        }
        let Some((report, _)) = &self.pf.report else {
            if self.pf.error.is_none() {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0));
                    ui.label(RichText::new("正在读取 pf 的规则…").color(p.secondary));
                });
            }
            return;
        };

        for sec in pfreport::describe(report, Some(&self.applied)) {
            section_card(ui, p, &sec);
        }

        // 规则原文：给懂行的人看，默认收起
        let raw = report.rules_verbose.as_deref().or(report.rules_now.as_deref()).unwrap_or("").trim_end().to_owned();
        let loaded_text = report.loaded.as_ref().map(|l| l.text.trim_end().to_owned()).unwrap_or_default();
        theme::card(ui, p, |ui| {
            egui::CollapsingHeader::new(RichText::new("规则原文（pf 现在显示的，带命中次数）").color(p.label))
                .id_salt("pf-raw-now")
                .default_open(false)
                .show(ui, |ui| {
                    let text = if raw.is_empty() { "（锚点里没有规则）" } else { &raw };
                    ui.add(egui::Label::new(RichText::new(text).monospace().size(11.5).color(p.label)).wrap());
                });
            egui::CollapsingHeader::new(RichText::new("本工具装入时写的规则").color(p.label))
                .id_salt("pf-raw-loaded")
                .default_open(false)
                .show(ui, |ui| {
                    let text = if loaded_text.is_empty() { "（没有装入规则）" } else { &loaded_text };
                    ui.add(egui::Label::new(RichText::new(text).monospace().size(11.5).color(p.label)).wrap());
                });
        });
        theme::footnote(ui, p, EXPORT_NOTE);

        if copy || export {
            self.pf_export(ui.ctx(), export);
        }
    }

    /// 生成记录：复制到剪贴板，或者另存为文本文件。
    fn pf_export(&mut self, ctx: &egui::Context, to_file: bool) {
        let Some((report, os)) = &self.pf.report else { return };
        let status = self.status.lock().unwrap().clone();
        let logs = self.backend.logs();
        let text = pfreport::export_text(&ExportInput {
            report,
            app_version: env!("CARGO_PKG_VERSION"),
            os: os.as_deref(),
            cfg: Some(&self.applied),
            status: Some(&status),
            logs: &logs,
        });
        let note = if to_file {
            let Some(path) = platform::save_text_file(&export_name(&report.at)) else { return };
            match std::fs::write(&path, text) {
                Ok(()) => (true, format!("已导出到 {}", path.display())),
                Err(e) => (false, format!("导出失败：{e}")),
            }
        } else {
            ctx.copy_text(text);
            (true, "已复制记录，可以直接粘贴发给别人".to_owned())
        };
        self.pf.note = Some((note.0, note.1, Instant::now()));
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
}
