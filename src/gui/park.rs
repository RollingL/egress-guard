//! 窗口收到菜单栏后释放它的画布（macOS）。
//!
//! 窗口隐藏后，系统仍按原尺寸保留它的画布（显卡画图用的几块缓冲区）。Retina 屏上窗口按 2 倍像素绘制，
//! 900×620 的窗口每块缓冲区约 9 MB，几块加起来几十 MB，一直算在程序的内存里，
//! 而程序大部分时间只是在菜单栏里待着。
//!
//! 关窗口时先直接隐藏（和普通的隐藏一样，屏幕上不做任何缩小之类的动作），之后在看不见的状态下
//! 把窗口缩到很小，再让画图的上下文丢掉旧画布：隐藏的窗口改了大小也不会重新分配画布，
//! 最后显示在屏幕上的那两块会一直留着。再次显示时先在隐藏状态下恢复大小和位置，
//! 再以全透明显示、画好几帧，然后变回不透明，这样不会先露出一帧空白。

use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui::{Pos2, Vec2, ViewportCommand};

/// 窗口的默认大小（逻辑像素）。
pub const DEFAULT_SIZE: Vec2 = Vec2::new(900.0, 620.0);
/// 窗口的最小大小。
pub const MIN_SIZE: Vec2 = Vec2::new(720.0, 480.0);
/// 收起后的大小：足够小，画布几乎不占内存。
const PARKED_SIZE: Vec2 = Vec2::new(64.0, 64.0);
/// 全透明显示后先画几帧再变回不透明（大小的变化可能晚一帧才生效）。
const PAINTS: u8 = 2;

/// 窗口当前是否处于收起（缩小）状态。菜单栏的「显示窗口」据此决定能否直接把窗口调到前面：
/// 收起时要等界面先恢复大小再显示。
pub static WINDOW_PARKED: AtomicBool = AtomicBool::new(false);

/// 收起前的窗口大小和位置。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Placement {
    pub size: Vec2,
    pub pos: Option<Pos2>,
}

/// 要做的一步：发给界面框架的命令，设置窗口的不透明度（0 全透明，1 不透明），或丢掉旧画布。
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    Cmd(ViewportCommand),
    Alpha(f64),
    DropCanvas,
}

use Step::{Alpha, Cmd, DropCanvas};

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Shown,
    /// 已隐藏；下一帧缩小（`shrunk` 为 false 时），再下一帧丢掉旧画布。
    Parking { restore: Placement, shrunk: bool },
    /// 已隐藏、缩小，旧画布已丢掉。
    Parked { restore: Placement },
    /// 已在隐藏状态下恢复大小；下一帧全透明显示（`shown`），再画 `paints` 帧后变回不透明。
    Revealing { restore: Placement, shown: bool, paints: u8 },
}

pub struct Park {
    enabled: bool,
    state: State,
}

/// 全透明的窗口可能被系统当作被遮住，界面框架就不画了：明确要求它画这一帧。
fn paint() -> Step {
    Cmd(ViewportCommand::RequestPaintWhileHidden)
}

fn hide_now() -> Vec<Step> {
    vec![Cmd(ViewportCommand::Visible(false))]
}

fn show_now() -> Vec<Step> {
    vec![Alpha(1.0), Cmd(ViewportCommand::Visible(true)), Cmd(ViewportCommand::Minimized(false)), Cmd(ViewportCommand::Focus)]
}

impl Park {
    /// `enabled` 为 false（不是 macOS，或拿不到窗口）时只是普通的隐藏、显示。
    pub fn new(enabled: bool) -> Self {
        Park { enabled, state: State::Shown }
    }

    /// 窗口是否处于收起（缩小）或正在收起、恢复的状态。
    #[cfg(test)]
    fn parked(&self) -> bool {
        !matches!(self.state, State::Shown)
    }

    fn set(&mut self, state: State) {
        self.state = state;
        WINDOW_PARKED.store(!matches!(state, State::Shown), Ordering::SeqCst);
    }

    /// 收起窗口：这一帧直接隐藏，之后由 [`Self::tick`] 在看不见的状态下缩小、丢掉旧画布。
    /// `current` 是当前的大小和位置；全屏时只隐藏（退出全屏要动画，缩小不了）。
    pub fn hide(&mut self, current: Option<Placement>, fullscreen: bool) -> Vec<Step> {
        match self.state {
            State::Shown if self.enabled && !fullscreen => {
                let restore = current
                    .filter(|p| p.size.x >= MIN_SIZE.x && p.size.y >= MIN_SIZE.y)
                    .unwrap_or(Placement { size: DEFAULT_SIZE, pos: current.and_then(|p| p.pos) });
                self.set(State::Parking { restore, shrunk: false });
                hide_now()
            }
            // 正在恢复时又被收起：大小已经恢复，按原来记下的大小再收起一次
            State::Revealing { restore, .. } => {
                self.set(State::Parking { restore, shrunk: false });
                hide_now()
            }
            State::Parking { .. } => Vec::new(),
            State::Shown | State::Parked { .. } => hide_now(),
        }
    }

    /// 显示窗口。收起过的窗口先在隐藏状态下恢复大小、位置（没有记下位置时用 `center`），
    /// 之后由 [`Self::tick`] 全透明显示、画好，再变回不透明。
    pub fn show(&mut self, center: Option<ViewportCommand>) -> Vec<Step> {
        match self.state {
            State::Shown => show_now(),
            State::Parking { restore, .. } | State::Parked { restore } => {
                self.set(State::Revealing { restore, shown: false, paints: PAINTS });
                let mut steps = vec![Alpha(0.0), Cmd(ViewportCommand::MinInnerSize(MIN_SIZE)), Cmd(ViewportCommand::InnerSize(restore.size))];
                steps.extend(restore.pos.map(ViewportCommand::OuterPosition).or(center).map(Cmd));
                steps
            }
            State::Revealing { .. } => Vec::new(),
        }
    }

    /// 每帧调用，继续没做完的步骤。返回这一帧要做的步骤，以及是否还需要下一帧。
    pub fn tick(&mut self) -> (Vec<Step>, bool) {
        match self.state {
            State::Shown | State::Parked { .. } => (Vec::new(), false),
            State::Parking { restore, shrunk: false } => {
                self.set(State::Parking { restore, shrunk: true });
                (vec![Cmd(ViewportCommand::MinInnerSize(PARKED_SIZE)), Cmd(ViewportCommand::InnerSize(PARKED_SIZE))], true)
            }
            State::Parking { restore, shrunk: true } => {
                self.set(State::Parked { restore });
                (vec![DropCanvas], false)
            }
            State::Revealing { restore, shown: false, paints } => {
                self.set(State::Revealing { restore, shown: true, paints });
                (vec![Cmd(ViewportCommand::Visible(true)), paint()], true)
            }
            State::Revealing { restore, shown: true, paints: p @ 1.. } => {
                self.set(State::Revealing { restore, shown: true, paints: p - 1 });
                (vec![paint()], true)
            }
            State::Revealing { paints: 0, .. } => {
                self.set(State::Shown);
                (show_now(), false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(x: f32, y: f32, w: f32, h: f32) -> Option<Placement> {
        Some(Placement { size: Vec2::new(w, h), pos: Some(Pos2::new(x, y)) })
    }

    /// 一次收起或显示的全过程：第一帧的步骤，加上之后每帧 tick 的步骤，直到不需要下一帧。
    fn frames(p: &mut Park, first: Vec<Step>) -> Vec<Vec<Step>> {
        let mut all = vec![first];
        for _ in 0..10 {
            let (steps, more) = p.tick();
            all.push(steps);
            if !more {
                return all;
            }
        }
        panic!("tick 没有结束");
    }

    fn pos(frames: &[Vec<Step>], s: &Step) -> Option<usize> {
        frames.iter().position(|f| f.contains(s))
    }

    fn cmd(c: ViewportCommand) -> Step {
        Cmd(c)
    }

    #[test]
    fn hide_is_immediate_then_shrinks_and_drops_canvas_while_hidden() {
        let mut p = Park::new(true);
        let first = p.hide(at(100.0, 50.0, 1000.0, 700.0), false);
        assert_eq!(first, hide_now(), "关窗口的这一帧只隐藏，屏幕上不做别的");
        let f = frames(&mut p, first);
        let shrunk = pos(&f, &cmd(ViewportCommand::InnerSize(PARKED_SIZE))).unwrap();
        let dropped = pos(&f, &DropCanvas).unwrap();
        assert!(0 < shrunk && shrunk < dropped, "隐藏之后才缩小，缩小生效之后才丢掉旧画布");
        assert!(f.iter().flatten().all(|s| !matches!(s, Alpha(_) | Cmd(ViewportCommand::Visible(true)))));
        assert!(f.iter().flatten().all(|s| *s != paint()), "隐藏期间不画");
        assert!(p.parked());
    }

    #[test]
    fn show_restores_size_while_hidden_then_paints_transparent_then_becomes_opaque() {
        let mut p = Park::new(true);
        let first = p.hide(at(100.0, 50.0, 1000.0, 700.0), false);
        frames(&mut p, first);
        let first = p.show(None);
        assert_eq!(first[0], Alpha(0.0), "先变成全透明");
        assert!(first.contains(&cmd(ViewportCommand::InnerSize(Vec2::new(1000.0, 700.0)))));
        assert!(first.contains(&cmd(ViewportCommand::MinInnerSize(MIN_SIZE))));
        assert!(first.contains(&cmd(ViewportCommand::OuterPosition(Pos2::new(100.0, 50.0)))));
        assert!(!first.contains(&cmd(ViewportCommand::Visible(true))), "恢复大小的这一帧还不显示");
        let f = frames(&mut p, first);
        let shown = pos(&f, &cmd(ViewportCommand::Visible(true))).unwrap();
        let opaque = pos(&f, &Alpha(1.0)).unwrap();
        assert!(shown > 0 && shown < opaque && opaque == f.len() - 1, "画好之后最后才变回不透明");
        let paints = f[shown..opaque].iter().filter(|fr| fr.contains(&paint())).count();
        assert!(paints >= PAINTS as usize);
        assert_eq!(f[opaque], show_now());
        assert!(!p.parked());
        // 已显示时再显示：直接显示，并确保不透明
        assert_eq!(p.show(None), show_now());
    }

    #[test]
    fn disabled_or_fullscreen_only_hides() {
        let mut p = Park::new(false);
        assert_eq!(p.hide(at(0.0, 0.0, 900.0, 620.0), false), hide_now());
        assert_eq!(p.tick(), (Vec::new(), false));
        assert_eq!(p.show(None), show_now());

        let mut p = Park::new(true);
        assert_eq!(p.hide(at(0.0, 0.0, 1920.0, 1080.0), true), hide_now());
        assert_eq!(p.tick(), (Vec::new(), false));
        assert_eq!(p.show(None), show_now());
    }

    #[test]
    fn unknown_or_tiny_size_restores_default() {
        let mut p = Park::new(true);
        let first = p.hide(None, false);
        frames(&mut p, first);
        let center = ViewportCommand::OuterPosition(Pos2::new(7.0, 8.0));
        let first = p.show(Some(center.clone()));
        assert!(first.contains(&cmd(ViewportCommand::InnerSize(DEFAULT_SIZE))));
        assert!(first.contains(&cmd(center)), "没有记下位置时居中");

        let mut p = Park::new(true);
        p.hide(at(5.0, 6.0, 64.0, 64.0), false);
        let first = p.show(None);
        assert!(first.contains(&cmd(ViewportCommand::InnerSize(DEFAULT_SIZE))));
        assert!(first.contains(&cmd(ViewportCommand::OuterPosition(Pos2::new(5.0, 6.0)))));
    }

    #[test]
    fn interrupted_transitions_keep_original_size() {
        let size = Vec2::new(800.0, 600.0);
        // 刚关窗口、还没缩小就要显示：直接恢复
        let mut p = Park::new(true);
        p.hide(at(10.0, 20.0, 800.0, 600.0), false);
        let first = p.show(None);
        assert!(first.contains(&cmd(ViewportCommand::InnerSize(size))));
        // 恢复到一半又被收起：直接隐藏，之后重新缩小、丢掉画布
        p.tick();
        assert_eq!(p.hide(at(10.0, 20.0, 800.0, 600.0), false), hide_now());
        // 收起中重复收起：什么也不做
        assert_eq!(p.hide(None, false), Vec::new());
        let f = frames(&mut p, Vec::new());
        assert!(pos(&f, &cmd(ViewportCommand::InnerSize(PARKED_SIZE))).is_some());
        assert!(pos(&f, &DropCanvas).is_some());
        // 收起后再收起：只隐藏
        assert_eq!(p.hide(None, false), hide_now());
        // 恢复中重复显示：什么也不做；恢复的仍是最早记下的大小
        let first = p.show(None);
        assert!(first.contains(&cmd(ViewportCommand::InnerSize(size))));
        assert_eq!(p.show(None), Vec::new());
        let f = frames(&mut p, first);
        assert!(f.last().unwrap().contains(&Alpha(1.0)));
    }
}
