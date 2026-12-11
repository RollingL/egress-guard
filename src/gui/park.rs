//! 窗口收到菜单栏时把它缩到很小（macOS）。
//!
//! 窗口隐藏后，系统仍按原尺寸保留它的画布（显卡画图用的几块缓冲区）。Retina 屏上窗口按 2 倍像素绘制，
//! 900×620 的窗口每块缓冲区约 9 MB，几块加起来四十多 MB，一直算在程序的内存里，
//! 而程序大部分时间只是在菜单栏里待着。所以隐藏时把窗口缩到很小，并在隐藏状态下重画几帧，
//! 让系统按小尺寸重新分配画布；再次显示时先恢复原来的大小、位置，在隐藏状态下画好，再显示出来，
//! 不会先露出缩小后的画面。

use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui::{Pos2, Vec2, ViewportCommand};

/// 窗口的默认大小（逻辑像素）。
pub const DEFAULT_SIZE: Vec2 = Vec2::new(900.0, 620.0);
/// 窗口的最小大小。
pub const MIN_SIZE: Vec2 = Vec2::new(720.0, 480.0);
/// 收起后的大小：足够小，画布几乎不占内存。
const PARKED_SIZE: Vec2 = Vec2::new(64.0, 64.0);
/// 改变大小后，在隐藏状态下重画几帧（大小的变化可能晚一帧才生效）。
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Shown,
    /// 已隐藏并缩小；还要在隐藏状态下重画 `paints` 帧。
    Parked { restore: Placement, paints: u8 },
    /// 已恢复大小和位置，在隐藏状态下重画 `paints` 帧后再显示。
    Restoring { restore: Placement, paints: u8 },
}

pub struct Park {
    enabled: bool,
    state: State,
}

impl Park {
    /// `enabled` 为 false 时只是普通的隐藏、显示。
    pub fn new(enabled: bool) -> Self {
        Park { enabled, state: State::Shown }
    }

    /// 窗口是否处于收起（缩小）或正在恢复的状态。
    #[cfg(test)]
    fn parked(&self) -> bool {
        !matches!(self.state, State::Shown)
    }

    fn set(&mut self, state: State) {
        self.state = state;
        WINDOW_PARKED.store(!matches!(state, State::Shown), Ordering::SeqCst);
    }

    /// 隐藏窗口。`current` 是当前的大小和位置；全屏时不缩小（退出全屏要动画，缩小不了）。
    pub fn hide(&mut self, current: Option<Placement>, fullscreen: bool) -> Vec<ViewportCommand> {
        let mut cmds = vec![ViewportCommand::Visible(false)];
        let restore = match self.state {
            State::Shown if self.enabled && !fullscreen => current
                .filter(|p| p.size.x >= MIN_SIZE.x && p.size.y >= MIN_SIZE.y)
                .unwrap_or(Placement { size: DEFAULT_SIZE, pos: current.and_then(|p| p.pos) }),
            State::Shown => return cmds,
            // 正在恢复时又被收起：按原来记下的大小再缩小一次
            State::Restoring { restore, .. } => restore,
            State::Parked { .. } => return cmds,
        };
        cmds.extend([
            ViewportCommand::MinInnerSize(PARKED_SIZE),
            ViewportCommand::InnerSize(PARKED_SIZE),
            ViewportCommand::RequestPaintWhileHidden,
        ]);
        self.set(State::Parked { restore, paints: PAINTS });
        cmds
    }

    /// 显示窗口。收起过的窗口先恢复大小、位置（没有记下位置时用 `center`），几帧之后由 [`Self::tick`] 显示。
    pub fn show(&mut self, center: Option<ViewportCommand>) -> Vec<ViewportCommand> {
        match self.state {
            State::Shown => {
                vec![ViewportCommand::Visible(true), ViewportCommand::Minimized(false), ViewportCommand::Focus]
            }
            State::Parked { restore, .. } => {
                let mut cmds = vec![ViewportCommand::MinInnerSize(MIN_SIZE), ViewportCommand::InnerSize(restore.size)];
                cmds.extend(restore.pos.map(ViewportCommand::OuterPosition).or(center));
                cmds.push(ViewportCommand::RequestPaintWhileHidden);
                self.set(State::Restoring { restore, paints: PAINTS });
                cmds
            }
            State::Restoring { .. } => Vec::new(),
        }
    }

    /// 每帧调用，继续没做完的步骤。返回这一帧要发的命令，以及是否还需要下一帧。
    pub fn tick(&mut self) -> (Vec<ViewportCommand>, bool) {
        match self.state {
            State::Shown | State::Parked { paints: 0, .. } => (Vec::new(), false),
            State::Parked { restore, paints } => {
                self.set(State::Parked { restore, paints: paints - 1 });
                (vec![ViewportCommand::RequestPaintWhileHidden], true)
            }
            State::Restoring { restore, paints: p @ 1.. } => {
                self.set(State::Restoring { restore, paints: p - 1 });
                (vec![ViewportCommand::RequestPaintWhileHidden], true)
            }
            State::Restoring { paints: 0, .. } => {
                self.set(State::Shown);
                (vec![ViewportCommand::Visible(true), ViewportCommand::Minimized(false), ViewportCommand::Focus], false)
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

    fn shown(cmds: &[ViewportCommand]) -> bool {
        cmds.contains(&ViewportCommand::Visible(true))
    }

    /// 一直调用 tick 直到不需要下一帧，返回期间所有命令。
    fn settle(p: &mut Park) -> Vec<ViewportCommand> {
        let mut all = Vec::new();
        for _ in 0..10 {
            let (cmds, more) = p.tick();
            all.extend(cmds);
            if !more {
                return all;
            }
        }
        panic!("tick 没有结束");
    }

    #[test]
    fn hide_shrinks_and_show_restores_before_showing() {
        let mut p = Park::new(true);
        let cmds = p.hide(at(100.0, 50.0, 1000.0, 700.0), false);
        assert_eq!(cmds[0], ViewportCommand::Visible(false));
        assert!(cmds.contains(&ViewportCommand::InnerSize(PARKED_SIZE)));
        assert!(p.parked());
        let rest = settle(&mut p);
        assert!(rest.iter().all(|c| *c == ViewportCommand::RequestPaintWhileHidden));
        assert_eq!(rest.len(), PAINTS as usize);

        let cmds = p.show(None);
        assert!(!shown(&cmds), "大小恢复、画好之前不能显示");
        assert!(cmds.contains(&ViewportCommand::InnerSize(Vec2::new(1000.0, 700.0))));
        assert!(cmds.contains(&ViewportCommand::OuterPosition(Pos2::new(100.0, 50.0))));
        assert!(cmds.contains(&ViewportCommand::MinInnerSize(MIN_SIZE)));
        let rest = settle(&mut p);
        assert!(shown(&rest));
        assert_eq!(rest.iter().filter(|c| **c == ViewportCommand::RequestPaintWhileHidden).count(), PAINTS as usize);
        assert!(!p.parked());

        // 已显示时再显示：直接显示
        assert!(shown(&p.show(None)));
    }

    #[test]
    fn disabled_or_fullscreen_only_hides() {
        let mut p = Park::new(false);
        assert_eq!(p.hide(at(0.0, 0.0, 900.0, 620.0), false), vec![ViewportCommand::Visible(false)]);
        assert!(shown(&p.show(None)));

        let mut p = Park::new(true);
        assert_eq!(p.hide(at(0.0, 0.0, 1920.0, 1080.0), true), vec![ViewportCommand::Visible(false)]);
        assert!(shown(&p.show(None)));
    }

    #[test]
    fn unknown_or_tiny_size_restores_default() {
        let mut p = Park::new(true);
        p.hide(None, false);
        settle(&mut p);
        let center = ViewportCommand::OuterPosition(Pos2::new(7.0, 8.0));
        let cmds = p.show(Some(center.clone()));
        assert!(cmds.contains(&ViewportCommand::InnerSize(DEFAULT_SIZE)));
        assert!(cmds.contains(&center), "没有记下位置时居中");
        settle(&mut p);

        let mut p = Park::new(true);
        p.hide(at(5.0, 6.0, 64.0, 64.0), false);
        let cmds = p.show(None);
        assert!(cmds.contains(&ViewportCommand::InnerSize(DEFAULT_SIZE)));
        assert!(cmds.contains(&ViewportCommand::OuterPosition(Pos2::new(5.0, 6.0))));
    }

    #[test]
    fn hide_while_restoring_keeps_original_size() {
        let mut p = Park::new(true);
        p.hide(at(10.0, 20.0, 800.0, 600.0), false);
        p.show(None);
        // 恢复到一半又被收起（例如刚点了显示就关窗口）
        let cmds = p.hide(at(10.0, 20.0, 800.0, 600.0), false);
        assert!(cmds.contains(&ViewportCommand::InnerSize(PARKED_SIZE)));
        settle(&mut p);
        let cmds = p.show(None);
        assert!(cmds.contains(&ViewportCommand::InnerSize(Vec2::new(800.0, 600.0))));
        // 收起后重复隐藏、显示中重复显示不会出错
        assert_eq!(p.show(None), Vec::new());
        assert!(shown(&settle(&mut p)));
        p.hide(at(10.0, 20.0, 800.0, 600.0), false);
        assert_eq!(p.hide(None, false), vec![ViewportCommand::Visible(false)]);
    }
}
