//! 「防泄露锁」页：物理网卡上始终只放行名单里的地址（见 `crate::leaklock`）。
//!
//! 两个平台共用这一页；与平台有关的说明文字放在下面的 `text` 里，各平台各一块。

use std::path::PathBuf;

use eframe::egui::{self, Align, Layout, Margin, RichText};

use super::theme::{self, Palette};
use super::{empty_state, exe_name, letter_icon, platform, shorten, warning_card, App, PickFor, ProcPicker, ALLOW_APPS};
use crate::config::{format_net, parse_net};
use crate::engine::Status;

/// macOS 的说明文字（pf）。
#[cfg(target_os = "macos")]
mod text {
    pub const TOGGLE_SUB: &str = "包括之后插上的网卡";
    pub const FOOTNOTE: &str = "物理网卡上不放行全局断网的例外和出口检测（VPN 未连接时检测会失败）。退出程序或停止后台服务后解除。";
    pub const NICS_HINT: &str = "名字为 en 加数字的网卡都按物理网卡锁住。";
    pub const ADDR_HINT: &str = "填 VPN / 代理服务器的 IP；服务器用域名时，还要加上解析它的 DNS 服务器。";
}

/// Windows 的说明文字（WFP）。其他平台只用来预览界面，也用这一份。
#[cfg(not(target_os = "macos"))]
mod text {
    pub const TOGGLE_SUB: &str = "包括之后出现的网卡";
    pub const FOOTNOTE: &str = "物理网卡上不放行全局断网的例外和出口检测（VPN 未连接时检测会失败）。退出程序后解除。";
    pub const NICS_HINT: &str = "VPN 网卡被误锁时，到「设置 → VPN 守护 → 守护的网卡」填上它的名称。";
    pub const ADDR_HINT: &str = "填 VPN / 代理服务器的 IP；服务器用域名时，还要加上解析它的 DNS 服务器。TUN 模式的代理改为放行它的内核程序。";
}

/// 能不能按账户放行（macOS 的 pf 分不清程序，只分得清程序以哪个账户运行）。
/// Windows 按程序放行，不显示这一节；其他平台只用来预览界面。
const ALLOW_USERS: bool = !cfg!(windows);

/// 运行本界面的账户（登录账户）：以它运行的代理程序和用户自己的应用分不开，不能单独放行。
#[cfg(unix)]
fn my_uid() -> Option<u32> {
    // SAFETY: getuid 没有参数，也不会失败。
    Some(unsafe { libc::getuid() })
}

#[cfg(not(unix))]
fn my_uid() -> Option<u32> {
    None
}

/// 放行账户里的 root（账户名或 uid 0）。
fn is_root(user: &str) -> bool {
    user == "root" || user == "0"
}

/// 这一页的输入状态。
#[derive(Default)]
pub(super) struct LockUi {
    /// 放行地址的输入框。
    new_remote: String,
    error: Option<String>,
}

impl LockUi {
    /// 放弃修改时清掉输入框下面的错误提示。
    pub(super) fn clear_error(&mut self) {
        self.error = None;
    }
}

/// 概览、侧栏上的一句话状态：（文字，是否需要注意）。
pub(super) fn summary(enabled: bool, s: &Status) -> (String, bool) {
    if !enabled {
        return ("未开启".to_owned(), false);
    }
    if !s.running {
        return ("已开启，后台没有运行".to_owned(), true);
    }
    match &s.leak_lock {
        Some(st) if st.active() && st.locked.is_empty() => ("已开启，现在没有连着的物理网卡".to_owned(), false),
        Some(st) if st.active() => (format!("已锁住 {}", shorten(&st.locked.join("、"), 28)), false),
        _ => ("没有生效".to_owned(), true),
    }
}

impl App {
    fn add_lock_remote(&mut self) {
        let entry = self.lock.new_remote.trim().to_owned();
        if entry.is_empty() {
            return;
        }
        match parse_net(&entry) {
            Ok(net) => {
                let text = format_net(&net);
                if self.draft.leak_lock.allow_remote.contains(&text) {
                    self.lock.error = Some("该地址已存在".into());
                } else {
                    self.draft.leak_lock.allow_remote.push(text);
                    self.lock.new_remote.clear();
                    self.lock.error = None;
                }
            }
            Err(_) => self.lock.error = Some(format!("无法解析：{entry}（只能填 IP 或网段）")),
        }
    }

    /// 把程序加到防泄露锁的放行程序里（去重）。
    pub(super) fn add_lock_app(&mut self, path: PathBuf) {
        let key = platform::procs::normalize_path(&path.to_string_lossy());
        let list = &mut self.draft.leak_lock.allow_apps;
        if !list.iter().any(|a| platform::procs::normalize_path(&a.to_string_lossy()) == key) {
            list.push(path);
        }
    }

    /// 概览页「保护」里的一行。点了返回 true（跳到这一页）。
    pub(super) fn leak_lock_overview_row(&mut self, ui: &mut egui::Ui, p: &Palette, s: &Status) -> bool {
        let mut go = false;
        let (text, attention) = summary(self.applied.leak_lock.enabled, s);
        let color = if attention {
            p.orange
        } else if self.applied.leak_lock.enabled {
            p.green
        } else {
            p.accent
        };
        theme::row(ui, p, "防泄露锁", Some("物理网卡只放行名单内的地址"), |ui| {
            if theme::text_button(ui, color, &format!("{text}  ›")).clicked() {
                go = true;
            }
        });
        go
    }

    pub(super) fn leak_lock_page(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let s = self.status.lock().unwrap().clone();
        theme::page_title(ui, p, "防泄露锁", "物理网卡只放行下面的名单，VPN / TUN 虚拟网卡不受影响。");

        // 已经保存为开启、却没有生效：说明原因
        if self.applied.leak_lock.enabled && s.running {
            let problem = match &s.leak_lock {
                Some(st) => st.error.clone().map(|e| format!("{e}（每 5 秒重试）")),
                None if s.simulated => Some("拦截引擎不可用（模拟模式），规则未装上。".to_owned()),
                None => Some("后台服务没有报告锁的状态，可能版本过旧：请更新后台服务。".to_owned()),
            };
            if let Some(body) = problem {
                warning_card(ui, p, "防泄露锁没有生效", &body);
                ui.add_space(4.0);
            }
        }

        theme::card(ui, p, |ui| {
            theme::row(ui, p, "锁住物理网卡", Some(text::TOGGLE_SUB), |ui| {
                theme::toggle(ui, p, &mut self.draft.leak_lock.enabled);
            });
        });
        let l = &self.draft.leak_lock;
        let by_program = (ALLOW_APPS && !l.allow_apps.is_empty()) || (ALLOW_USERS && !l.allow_users.is_empty());
        if l.enabled && l.allow_remote.is_empty() && !by_program {
            ui.add_space(4.0);
            let body = if l.allow_lan {
                "保存后物理网卡只能连局域网，VPN 也连不上服务器。请先添加 VPN / 代理服务器的地址。"
            } else {
                "保存后物理网卡无法联网，VPN 也连不上服务器。请先添加 VPN / 代理服务器的地址。"
            };
            warning_card(ui, p, "放行名单是空的", body);
        }
        theme::footnote(ui, p, text::FOOTNOTE);

        // 现在的网卡：哪些锁住了，哪些不受影响（锁生效时由后台报告）
        if let Some(st) = s.leak_lock.as_ref().filter(|st| self.applied.leak_lock.enabled && st.active()) {
            theme::section(ui, p, "现在的网卡");
            theme::card(ui, p, |ui| {
                if st.locked.is_empty() && st.exempt.is_empty() {
                    empty_state(ui, p, "没有连着的网卡", "连上后自动锁住");
                    return;
                }
                let rows = st.locked.iter().map(|n| (n, true)).chain(st.exempt.iter().map(|n| (n, false)));
                for (i, (name, locked)) in rows.enumerate() {
                    if i > 0 {
                        theme::hairline(ui, p);
                    }
                    theme::row(ui, p, name, None, |ui| {
                        if locked {
                            theme::chip(ui, p.indigo, "已锁住");
                        } else {
                            theme::chip(ui, p.green, "不受影响");
                        }
                    });
                }
            });
            theme::footnote(ui, p, text::NICS_HINT);
        }

        theme::section(ui, p, "始终放行");
        theme::card(ui, p, |ui| {
            let fixed = ["DHCP、DHCPv6", "IPv6 邻居发现", "VPN / TUN 虚拟网卡、回环"];
            for (i, title) in fixed.iter().enumerate() {
                if i > 0 {
                    theme::hairline(ui, p);
                }
                theme::row(ui, p, title, None, |ui| {
                    theme::chip(ui, p.green, "放行");
                });
            }
        });

        theme::section(ui, p, "可选放行");
        theme::card(ui, p, |ui| {
            theme::row(ui, p, "局域网", Some("私有网段、链路本地、组播（含路由器上的 DNS）"), |ui| {
                theme::toggle(ui, p, &mut self.draft.leak_lock.allow_lan);
            });
        });

        if ALLOW_APPS {
            self.lock_apps(ui, p);
        }
        if ALLOW_USERS {
            self.lock_users(ui, p, &s);
        }

        theme::section(ui, p, &format!("放行地址 {} 条", self.draft.leak_lock.allow_remote.len()));
        // 全局断网的例外地址里还没加进来的：多数人两边填的是同一批 VPN 服务器，给一个一键导入
        let missing: Vec<String> = self
            .draft
            .block_all
            .allow_remote
            .iter()
            .filter(|e| !self.draft.leak_lock.allow_remote.contains(e))
            .cloned()
            .collect();
        let mut remove = None;
        theme::card(ui, p, |ui| {
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                let w = ui.available_width() - 80.0;
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut self.lock.new_remote)
                        .hint_text("IP 或网段，如 198.51.100.7、198.51.100.0/24")
                        .desired_width(w)
                        .margin(Margin::symmetric(8, 5)),
                );
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if theme::accent_button(ui, p, "添加", true).clicked() || enter {
                    self.add_lock_remote();
                }
            });
            if let Some(e) = &self.lock.error {
                ui.label(RichText::new(e).size(12.0).color(p.red));
            }
            for (i, entry) in self.draft.leak_lock.allow_remote.iter().enumerate() {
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
            self.draft.leak_lock.allow_remote.remove(i);
        }
        if !missing.is_empty() {
            ui.add_space(4.0);
            let label = format!("从全局断网的例外地址导入 {} 条", missing.len());
            if theme::gray_button(ui, p, &label).on_hover_text(shorten(&missing.join("、"), 200)).clicked() {
                self.draft.leak_lock.allow_remote.extend(missing);
                self.notify(true, "已导入，记得保存");
            }
        }
        theme::footnote(ui, p, text::ADDR_HINT);
    }

    /// 放行代理程序（macOS）：按账户放行，并列出建了 VPN / TUN 虚拟网卡的程序，让用户知道该放行哪个账户。
    fn lock_users(&mut self, ui: &mut egui::Ui, p: &Palette, s: &Status) {
        theme::section(ui, p, "放行代理程序");
        let mut root = self.draft.leak_lock.allow_users.iter().any(|u| is_root(u));
        let was_root = root;
        let mut remove = None;
        theme::card(ui, p, |ui| {
            theme::row(ui, p, "放行以 root 运行的程序", Some("TUN 模式代理内核（sing-box、mihomo 等）"), |ui| {
                theme::toggle(ui, p, &mut root);
            });
            for (i, user) in self.draft.leak_lock.allow_users.iter().enumerate().filter(|(_, u)| !is_root(u)) {
                theme::hairline(ui, p);
                theme::row(ui, p, &format!("账户 {user}"), None, |ui| {
                    if theme::minus_button(ui, p).on_hover_text("移除").clicked() {
                        remove = Some(i);
                    }
                });
            }
        });
        if let Some(i) = remove {
            self.draft.leak_lock.allow_users.remove(i);
        }
        if root != was_root {
            let list = &mut self.draft.leak_lock.allow_users;
            list.retain(|u| !is_root(u));
            if root {
                list.insert(0, "root".to_owned());
            }
        }

        // 建了 VPN / TUN 虚拟网卡的程序（锁生效时由后台报告）：以哪个账户运行、放行了没有
        let owners = match s.leak_lock.as_ref().filter(|st| self.applied.leak_lock.enabled && st.active()) {
            Some(st) => st.tun_owners.clone(),
            None => Vec::new(),
        };
        let me = my_uid();
        let mut add = None;
        if !owners.is_empty() {
            ui.add_space(6.0);
            theme::card(ui, p, |ui| {
                for (i, o) in owners.iter().enumerate() {
                    if i > 0 {
                        theme::hairline(ui, p);
                    }
                    let name = if o.program.is_empty() { "未知程序".to_owned() } else { exe_name(&o.program) };
                    let sub = format!("{} · 账户 {}", o.iface, o.user);
                    theme::row(ui, p, &shorten(&name, 40), Some(&sub), |ui| {
                        if o.allowed_by(&self.applied.leak_lock.allow_users) && o.allowed_by(&self.draft.leak_lock.allow_users) {
                            theme::chip(ui, p.green, "已放行");
                        } else if o.allowed_by(&self.draft.leak_lock.allow_users) {
                            theme::chip(ui, p.accent, "保存后放行");
                        } else if Some(o.uid) == me {
                            theme::chip(ui, p.orange, "无法单独放行").on_hover_text("与登录账户相同：放行它等于不锁");
                        } else if theme::text_button(ui, p.accent, "放行这个账户").on_hover_text(&o.program).clicked() {
                            add = Some(if crate::leaklock::valid_user(&o.user) { o.user.clone() } else { o.uid.to_string() });
                        }
                    });
                }
            });
        }
        if let Some(user) = add {
            let list = &mut self.draft.leak_lock.allow_users;
            if !list.contains(&user) {
                list.push(user);
            }
        }
        let mut note = String::from("其他以 root 运行的系统程序也会被放行。代理服务器的 IP 仍建议填到放行地址。");
        if owners.iter().any(|o| Some(o.uid) == me && !is_root(&o.user)) {
            note.push_str("标「无法单独放行」的程序与登录账户相同：改用以 root 运行的内核，或把直连地址加到放行地址。");
        }
        theme::footnote(ui, p, &note);
    }

    /// 放行程序（只有能按程序区分的平台显示）。
    fn lock_apps(&mut self, ui: &mut egui::Ui, p: &Palette) {
        theme::section(ui, p, &format!("放行程序 {} 个", self.draft.leak_lock.allow_apps.len()));
        ui.horizontal(|ui| {
            if theme::gray_button(ui, p, "浏览选择程序…").clicked() {
                for f in platform::pick_exe_files() {
                    self.add_lock_app(f);
                }
            }
            if theme::gray_button(ui, p, "从正在运行的程序中选择…").clicked() {
                self.picker = Some(ProcPicker::open(PickFor::LockApps, ui.ctx()));
            }
        });
        ui.add_space(4.0);
        let mut remove = None;
        theme::card(ui, p, |ui| {
            let list = &self.draft.leak_lock.allow_apps;
            if list.is_empty() {
                empty_state(ui, p, "暂无放行程序", "如 VPN / 代理客户端");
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
        if let Some(i) = remove {
            self.draft.leak_lock.allow_apps.remove(i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leaklock::LeakLockStatus;

    #[test]
    fn summary_says_whether_the_lock_holds() {
        let running = Status { running: true, ..Default::default() };
        assert_eq!(summary(false, &running), ("未开启".to_owned(), false));
        // 开了，但后台没有报告（旧版本的服务、模拟模式）或者报告了错误：要提醒
        assert_eq!(summary(true, &running), ("没有生效".to_owned(), true));
        let failed = Status {
            running: true,
            leak_lock: Some(LeakLockStatus { error: Some("pfctl 失败".into()), ..Default::default() }),
            ..Default::default()
        };
        assert!(summary(true, &failed).1);
        assert!(summary(true, &Status::default()).1, "后台没有运行时锁不在");
        // 生效：列出锁住的网卡（同时连着 Wi-Fi 和网线时两块都在）
        let ok = Status {
            running: true,
            leak_lock: Some(LeakLockStatus { locked: vec!["en0".into(), "en1".into()], exempt: vec!["utun4".into()], ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(summary(true, &ok), ("已锁住 en0、en1".to_owned(), false));
        let none = Status { running: true, leak_lock: Some(LeakLockStatus::default()), ..Default::default() };
        assert_eq!(summary(true, &none), ("已开启，现在没有连着的物理网卡".to_owned(), false));
    }

    #[test]
    fn root_account_by_name_or_uid() {
        assert!(is_root("root") && is_root("0"));
        assert!(!is_root("501") && !is_root("nobody") && !is_root("Root"));
    }
}
