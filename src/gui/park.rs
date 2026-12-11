//! 窗口收到菜单栏时把它缩到很小（macOS）。
//!
//! 窗口隐藏后，系统仍按原尺寸保留它的画布（显卡画图用的几块缓冲区）。Retina 屏上窗口按 2 倍像素绘制，
//! 900×620 的窗口每块缓冲区约 9 MB，几块加起来四十多 MB，一直算在程序的内存里，
//! 而程序大部分时间只是在菜单栏里待着。
//!
//! 只在隐藏状态下改小窗口不够：系统还留着最后显示在屏幕上的那一帧。所以收起时先把窗口变成全透明，
//! 缩小、画出几帧小画面（看不见），再隐藏；再次显示时同样先在全透明状态下恢复大小、显示、画好，
//! 再变回不透明。用户看到的仍是窗口直接消失、直接出现。

use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui::{Pos2, Vec2, ViewportCommand};

/// 窗口的默认大小（逻辑像素）。
pub const DEFAULT_SIZE: Vec2 = Vec2::new(900.0, 620.0);
/// 窗口的最小大小。
pub const MIN_SIZE: Vec2 = Vec2::new(720.0, 480.0);
/// 收起后的大小：足够小，画布几乎不占内存。
const PARKED_SIZE: Vec2 = Vec2::new(64.0, 64.0);
/// 改变大小后再画几帧才隐藏 / 变回不透明（大小的变化可能晚一帧才生效）。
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

/// 要做的一步：发给界面框架的命令，或设置窗口的不透明度（0 全透明，1 不透明）。
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    Cmd(ViewportCommand),
    Alpha(f64),
}

use Step::{Alpha, Cmd};

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Shown,
    /// 全透明、正在缩小；再画 `paints` 帧后隐藏。`resized`：已经发出缩小的命令。
    Shrinking { restore: Placement, paints: u8, resized: bool },
    /// 已隐藏并缩小。
    Parked { restore: Placement },
    /// 全透明、恢复大小并显示；再画 `paints` 帧后变回不透明。`placed`：已经发出恢复大小、显示的命令。
    Revealing { restore: Placement, paints: u8, placed: bool },
}

pub struct Park {
    enabled: bool,
    /// 临时（复测用）：false 时按 0.9.13 的做法，变透明和改大小在同一帧。
    delay: bool,
    state: State,
    /// 恢复时没有记下位置就居中：显示的那一帧才用到。
    center: Option<ViewportCommand>,
}

/// 全透明的窗口可能被系统当作被遮住，界面框架就不画了：明确要求它画这一帧。
fn paint() -> Step {
    Cmd(ViewportCommand::RequestPaintWhileHidden)
}

fn show_now() -> Vec<Step> {
    vec![Alpha(1.0), Cmd(ViewportCommand::Visible(true)), Cmd(ViewportCommand::Minimized(false)), Cmd(ViewportCommand::Focus)]
}

impl Park {
    /// `enabled` 为 false（不是 macOS，或拿不到窗口）时只是普通的隐藏、显示。
    pub fn new(enabled: bool) -> Self {
        Park { enabled, delay: true, state: State::Shown, center: None }
    }

    /// 临时（复测用）。
    pub fn with_delay(mut self, delay: bool) -> Self {
        self.delay = delay;
        self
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

    fn shrink_steps() -> Vec<Step> {
        vec![Cmd(ViewportCommand::MinInnerSize(PARKED_SIZE)), Cmd(ViewportCommand::InnerSize(PARKED_SIZE)), paint()]
    }

    fn place_steps(restore: Placement, center: Option<ViewportCommand>) -> Vec<Step> {
        let mut steps = vec![Cmd(ViewportCommand::MinInnerSize(MIN_SIZE)), Cmd(ViewportCommand::InnerSize(restore.size))];
        steps.extend(restore.pos.map(ViewportCommand::OuterPosition).or(center).map(Cmd));
        steps.extend([Cmd(ViewportCommand::Visible(true)), paint()]);
        steps
    }

    /// 先只变成全透明（并画一帧，让透明先生效），下一帧再缩小：同一帧里又变透明又改大小时，
    /// 系统可能先按原来的不透明度显示出改了大小的窗口，看起来就是闪一下。
    fn shrink(&mut self, restore: Placement) -> Vec<Step> {
        let mut steps = vec![Alpha(0.0)];
        if self.delay {
            steps.push(paint());
        } else {
            steps.extend(Self::shrink_steps());
        }
        self.set(State::Shrinking { restore, paints: PAINTS, resized: !self.delay });
        steps
    }

    fn reveal(&mut self, restore: Placement, center: Option<ViewportCommand>) -> Vec<Step> {
        let mut steps = vec![Alpha(0.0)];
        if self.delay {
            steps.push(paint());
        } else {
            steps.extend(Self::place_steps(restore, center.clone()));
        }
        self.center = center;
        self.set(State::Revealing { restore, paints: PAINTS, placed: !self.delay });
        steps
    }

    /// 收起窗口。`current` 是当前的大小和位置；全屏时不缩小（退出全屏要动画，缩小不了）。
    pub fn hide(&mut self, current: Option<Placement>, fullscreen: bool) -> Vec<Step> {
        match self.state {
            State::Shown if self.enabled && !fullscreen => {
                let restore = current
                    .filter(|p| p.size.x >= MIN_SIZE.x && p.size.y >= MIN_SIZE.y)
                    .unwrap_or(Placement { size: DEFAULT_SIZE, pos: current.and_then(|p| p.pos) });
                self.shrink(restore)
            }
            // 正在恢复时又被收起：按原来记下的大小再缩小一次
            State::Revealing { restore, .. } => self.shrink(restore),
            State::Shrinking { .. } => Vec::new(),
            State::Shown | State::Parked { .. } => vec![Cmd(ViewportCommand::Visible(false))],
        }
    }

    /// 显示窗口。收起过的窗口先在全透明状态下恢复大小、位置（没有记下位置时用 `center`）并显示，
    /// 画好之后由 [`Self::tick`] 变回不透明。
    pub fn show(&mut self, center: Option<ViewportCommand>) -> Vec<Step> {
        match self.state {
            State::Shown => show_now(),
            State::Shrinking { restore, .. } | State::Parked { restore } => self.reveal(restore, center),
            State::Revealing { .. } => Vec::new(),
        }
    }

    /// 每帧调用，继续没做完的步骤。返回这一帧要做的步骤，以及是否还需要下一帧。
    pub fn tick(&mut self) -> (Vec<Step>, bool) {
        match self.state {
            State::Shown | State::Parked { .. } => (Vec::new(), false),
            State::Shrinking { restore, paints, resized: false } => {
                self.set(State::Shrinking { restore, paints, resized: true });
                (Self::shrink_steps(), true)
            }
            State::Shrinking { restore, paints: p @ 1.., resized: true } => {
                self.set(State::Shrinking { restore, paints: p - 1, resized: true });
                (vec![paint()], true)
            }
            State::Shrinking { restore, paints: 0, .. } => {
                self.set(State::Parked { restore });
                (vec![Cmd(ViewportCommand::Visible(false))], false)
            }
            State::Revealing { restore, paints, placed: false } => {
                self.set(State::Revealing { restore, paints, placed: true });
                (Self::place_steps(restore, self.center.take()), true)
            }
            State::Revealing { restore, paints: p @ 1.., placed: true } => {
                self.set(State::Revealing { restore, paints: p - 1, placed: true });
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
    fn hide_turns_transparent_before_shrinking_and_hides_last() {
        let mut p = Park::new(true);
        let first = p.hide(at(100.0, 50.0, 1000.0, 700.0), false);
        let f = frames(&mut p, first);
        let transparent = pos(&f, &Alpha(0.0)).unwrap();
        let shrunk = pos(&f, &cmd(ViewportCommand::InnerSize(PARKED_SIZE))).unwrap();
        let hidden = pos(&f, &cmd(ViewportCommand::Visible(false))).unwrap();
        assert_eq!(transparent, 0);
        assert!(transparent < shrunk, "透明生效之后的一帧才缩小，否则会闪一下");
        assert_eq!(hidden, f.len() - 1, "最后才隐藏");
        // 缩小之后、隐藏之前至少画了 PAINTS 帧小画面
        let paints = f[shrunk + 1..hidden].iter().filter(|fr| fr.contains(&paint())).count();
        assert!(paints >= PAINTS as usize);
        assert!(p.parked());
    }

    #[test]
    fn show_restores_size_while_transparent_then_becomes_opaque() {
        let mut p = Park::new(true);
        let first = p.hide(at(100.0, 50.0, 1000.0, 700.0), false);
        frames(&mut p, first);
        let first = p.show(None);
        assert_eq!(first[0], Alpha(0.0));
        let f = frames(&mut p, first);
        let placed = pos(&f, &cmd(ViewportCommand::InnerSize(Vec2::new(1000.0, 700.0)))).unwrap();
        assert!(f[placed].contains(&cmd(ViewportCommand::MinInnerSize(MIN_SIZE))));
        assert!(f[placed].contains(&cmd(ViewportCommand::OuterPosition(Pos2::new(100.0, 50.0)))));
        let shown = pos(&f, &cmd(ViewportCommand::Visible(true))).unwrap();
        let opaque = pos(&f, &Alpha(1.0)).unwrap();
        assert!(placed > 0, "透明生效之后的一帧才恢复大小、显示");
        assert!(shown < opaque && opaque == f.len() - 1, "画好之后最后才变回不透明");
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
        assert_eq!(p.hide(at(0.0, 0.0, 900.0, 620.0), false), vec![cmd(ViewportCommand::Visible(false))]);
        assert_eq!(p.show(None), show_now());

        let mut p = Park::new(true);
        assert_eq!(p.hide(at(0.0, 0.0, 1920.0, 1080.0), true), vec![cmd(ViewportCommand::Visible(false))]);
        assert_eq!(p.show(None), show_now());
    }

    #[test]
    fn unknown_or_tiny_size_restores_default() {
        let mut p = Park::new(true);
        let first = p.hide(None, false);
        frames(&mut p, first);
        let center = ViewportCommand::OuterPosition(Pos2::new(7.0, 8.0));
        let first = p.show(Some(center.clone()));
        let f = frames(&mut p, first);
        let placed = pos(&f, &cmd(ViewportCommand::InnerSize(DEFAULT_SIZE))).unwrap();
        assert!(f[placed].contains(&cmd(center)), "没有记下位置时居中");

        let mut p = Park::new(true);
        p.hide(at(5.0, 6.0, 64.0, 64.0), false);
        let first = p.show(None);
        let f = frames(&mut p, first);
        let placed = pos(&f, &cmd(ViewportCommand::InnerSize(DEFAULT_SIZE))).unwrap();
        assert!(f[placed].contains(&cmd(ViewportCommand::OuterPosition(Pos2::new(5.0, 6.0)))));
    }

    #[test]
    fn interrupted_transitions_keep_original_size() {
        let size = Vec2::new(800.0, 600.0);
        // 缩小到一半就要显示（刚关窗口又点了显示）：直接开始恢复
        let mut p = Park::new(true);
        p.hide(at(10.0, 20.0, 800.0, 600.0), false);
        p.tick();
        let first = p.show(None);
        let (second, _) = p.tick();
        assert!(first.iter().chain(&second).any(|s| *s == cmd(ViewportCommand::InnerSize(size))));
        // 恢复到一半又被收起
        p.hide(at(10.0, 20.0, 64.0, 64.0), false);
        // 缩小中重复收起：什么也不做
        assert_eq!(p.hide(None, false), Vec::new());
        let (steps, _) = p.tick();
        assert!(steps.contains(&cmd(ViewportCommand::InnerSize(PARKED_SIZE))));
        frames(&mut p, Vec::new());
        // 收起后再收起：只隐藏
        assert_eq!(p.hide(None, false), vec![cmd(ViewportCommand::Visible(false))]);
        // 恢复中重复显示：什么也不做；恢复的仍是最早记下的大小
        let first = p.show(None);
        assert_eq!(p.show(None), Vec::new());
        let f = frames(&mut p, first);
        assert!(pos(&f, &cmd(ViewportCommand::InnerSize(size))).is_some());
        assert!(f.last().unwrap().contains(&Alpha(1.0)));
    }
}
