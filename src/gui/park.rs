//! 窗口收到菜单栏后释放它的画布（macOS）。
//!
//! 窗口隐藏后，系统仍按原尺寸保留它的画布（显卡画图用的几块缓冲区）。Retina 屏上窗口按 2 倍像素绘制，
//! 900×620 的窗口每块缓冲区约 9 MB，几块加起来几十 MB，一直算在程序的内存里，
//! 而程序大部分时间只是在菜单栏里待着。画布只在窗口显示在屏幕上、按新大小画出来时才会重新分配，
//! 隐藏状态下改大小、画图都不会释放旧画布。
//!
//! 关窗口时只直接隐藏，屏幕上不做别的：刚隐藏的一小会儿里系统可能还在显示这个窗口，
//! 这时改大小、画图都会被看到（闪一下）。等系统告知窗口已经看不见、并且过了 [`PARK_DELAY`]，
//! 确定窗口撤下了，
//! 再在看不见的状态下把它变成全透明、缩到很小，然后放到所有窗口后面显示出来（全透明、不接收鼠标，
//! 看不见也点不到），在 [`GHOST_TIME`] 里画几帧小画面让系统按小尺寸重新分配画布，再隐藏。
//! 再次显示时先在隐藏状态下恢复大小和位置，再以全透明显示、画好几帧，然后变回不透明，
//! 这样不会先露出一帧空白。

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use eframe::egui::{Pos2, Vec2, ViewportCommand};

/// 窗口的默认大小（逻辑像素）。
pub const DEFAULT_SIZE: Vec2 = Vec2::new(900.0, 620.0);
/// 窗口的最小大小。
pub const MIN_SIZE: Vec2 = Vec2::new(720.0, 480.0);
/// 收起后的大小：足够小，画布几乎不占内存。
const PARKED_SIZE: Vec2 = Vec2::new(64.0, 64.0);
/// 隐藏后至少等多久再缩小：等系统确实把窗口从屏幕上撤下。
pub const PARK_DELAY: Duration = Duration::from_secs(1);
/// 系统告知窗口已经看不见之后，再等这么久。
const GONE_SETTLE: Duration = Duration::from_millis(300);
/// 一直没收到「看不见」的通知时，最多等这么久也开始缩小。
const PARK_MAX_DELAY: Duration = Duration::from_secs(5);
/// 等待期间多久检查一次。
const POLL: Duration = Duration::from_millis(200);
/// 隐藏状态下缩小、变透明之后，等这么久再放到后面显示出来，确保这些变化已经生效。
const SETTLE: Duration = Duration::from_millis(100);
/// 全透明地放在后面显示多久：期间每隔 [`GHOST_PAINT_GAP`] 画一帧小画面。只画一两帧、马上隐藏的话，
/// 系统有时来不及换下旧画布，会留下一块。
const GHOST_TIME: Duration = Duration::from_millis(300);
const GHOST_PAINT_GAP: Duration = Duration::from_millis(50);
/// 显示时全透明地先画几帧，再变回不透明（大小的变化可能晚一帧才生效）。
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

/// 要做的一步：发给界面框架的命令，设置窗口的不透明度（0 全透明，1 不透明），
/// 或 `Ghost(true)`：窗口不接收鼠标并放到所有窗口后面显示出来；`Ghost(false)`：恢复接收鼠标。
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    Cmd(ViewportCommand),
    Alpha(f64),
    Ghost(bool),
}

use Step::{Alpha, Cmd, Ghost};

/// 下一次需要调用 [`Park::tick`] 的时间：下一帧、过一段时间、或不需要。
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Next {
    Frame,
    After(Duration),
    Idle,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Shown,
    /// 已在 `since` 直接隐藏，窗口还是原来的大小；`gone_at`：第一次看到系统告知窗口已经看不见的时间。
    Hidden { restore: Placement, since: Instant, gone_at: Option<Instant> },
    /// 隐藏状态下已在 `since` 变成全透明、发出缩小的命令；等 [`SETTLE`] 后放到所有窗口后面显示出来。
    Shrinking { restore: Placement, since: Instant },
    /// 全透明地显示在所有窗口后面，一边画小画面，到 `until` 时隐藏。
    Ghost { restore: Placement, until: Instant },
    /// 已隐藏、缩小，画布已按小尺寸重新分配。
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
    vec![
        Ghost(false),
        Alpha(1.0),
        Cmd(ViewportCommand::Visible(true)),
        Cmd(ViewportCommand::Minimized(false)),
        Cmd(ViewportCommand::Focus),
    ]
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

    /// 收起窗口：这一帧只直接隐藏，之后由 [`Self::tick`] 在看不见的状态下缩小、重新分配画布。
    /// `current` 是当前的大小和位置；全屏时只隐藏（退出全屏要动画，缩小不了）。
    pub fn hide(&mut self, current: Option<Placement>, fullscreen: bool, now: Instant) -> Vec<Step> {
        match self.state {
            State::Shown if self.enabled && !fullscreen => {
                let restore = current
                    .filter(|p| p.size.x >= MIN_SIZE.x && p.size.y >= MIN_SIZE.y)
                    .unwrap_or(Placement { size: DEFAULT_SIZE, pos: current.and_then(|p| p.pos) });
                self.set(State::Hidden { restore, since: now, gone_at: None });
                hide_now()
            }
            // 正在恢复时又被收起：按原来记下的大小重新开始
            State::Revealing { restore, .. } => {
                self.set(State::Hidden { restore, since: now, gone_at: None });
                hide_now()
            }
            // 已经隐藏（全透明地显示在后面时也看不见、点不到）
            State::Hidden { .. } | State::Shrinking { .. } | State::Ghost { .. } => Vec::new(),
            State::Shown | State::Parked { .. } => hide_now(),
        }
    }

    /// 显示窗口。还没缩小时直接显示；缩小过的窗口先在隐藏状态下恢复大小、位置
    /// （没有记下位置时用 `center`），之后由 [`Self::tick`] 全透明显示、画好，再变回不透明。
    pub fn show(&mut self, center: Option<ViewportCommand>) -> Vec<Step> {
        match self.state {
            State::Shown => show_now(),
            State::Hidden { .. } => {
                self.set(State::Shown);
                show_now()
            }
            State::Shrinking { restore, .. } | State::Ghost { restore, .. } | State::Parked { restore } => {
                self.set(State::Revealing { restore, shown: false, paints: PAINTS });
                let mut steps = vec![Alpha(0.0), Cmd(ViewportCommand::MinInnerSize(MIN_SIZE)), Cmd(ViewportCommand::InnerSize(restore.size))];
                steps.extend(restore.pos.map(ViewportCommand::OuterPosition).or(center).map(Cmd));
                steps
            }
            State::Revealing { .. } => Vec::new(),
        }
    }

    /// 继续没做完的步骤：返回现在要做的步骤，以及下一次什么时候再调用。
    /// `gone`：系统是否已告知窗口看不见了（被遮住或已隐藏）。
    pub fn tick(&mut self, now: Instant, gone: bool) -> (Vec<Step>, Next) {
        match self.state {
            State::Shown | State::Parked { .. } => (Vec::new(), Next::Idle),
            State::Hidden { restore, since, gone_at } => {
                let gone_at = gone_at.or(gone.then_some(now));
                let waited = now.saturating_duration_since(since);
                let settled = gone_at.is_some_and(|t| now.saturating_duration_since(t) >= GONE_SETTLE);
                if !(waited >= PARK_DELAY && settled || waited >= PARK_MAX_DELAY) {
                    self.set(State::Hidden { restore, since, gone_at });
                    return (Vec::new(), Next::After(POLL));
                }
                self.set(State::Shrinking { restore, since: now });
                (vec![Alpha(0.0), Cmd(ViewportCommand::MinInnerSize(PARKED_SIZE)), Cmd(ViewportCommand::InnerSize(PARKED_SIZE))], Next::After(SETTLE))
            }
            State::Shrinking { restore, since } => {
                let waited = now.saturating_duration_since(since);
                if waited < SETTLE {
                    return (Vec::new(), Next::After(SETTLE - waited));
                }
                self.set(State::Ghost { restore, until: now + GHOST_TIME });
                (vec![Ghost(true), paint()], Next::After(GHOST_PAINT_GAP))
            }
            State::Ghost { restore, until } => {
                if now < until {
                    // 画的是下一次调用时的那一帧
                    return (vec![paint()], Next::After(GHOST_PAINT_GAP.min(until - now)));
                }
                self.set(State::Parked { restore });
                (hide_now(), Next::Idle)
            }
            State::Revealing { restore, shown: false, paints } => {
                self.set(State::Revealing { restore, shown: true, paints });
                (vec![Cmd(ViewportCommand::Visible(true)), paint()], Next::Frame)
            }
            State::Revealing { restore, shown: true, paints: p @ 1.. } => {
                self.set(State::Revealing { restore, shown: true, paints: p - 1 });
                (vec![paint()], Next::Frame)
            }
            State::Revealing { paints: 0, .. } => {
                self.set(State::Shown);
                (show_now(), Next::Idle)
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

    /// 一次收起或显示的全过程：第一帧的步骤，加上之后每次 tick 的步骤，直到不需要再调用。
    /// 要等一段时间时把时间往后拨。
    fn frames(p: &mut Park, first: Vec<Step>, now: &mut Instant) -> Vec<Vec<Step>> {
        let mut all = vec![first];
        for _ in 0..20 {
            let (steps, next) = p.tick(*now, true);
            all.push(steps);
            match next {
                Next::Idle => return all,
                Next::Frame => *now += Duration::from_millis(16),
                Next::After(d) => *now += d,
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
    fn hide_is_immediate_and_nothing_happens_until_the_delay() {
        let t0 = Instant::now();
        let mut p = Park::new(true);
        let first = p.hide(at(100.0, 50.0, 1000.0, 700.0), false, t0);
        assert_eq!(first, hide_now(), "关窗口的这一帧只隐藏，屏幕上不做别的");
        assert!(p.parked());
        // 等待期间什么也不做，过一会儿再来看
        let (steps, next) = p.tick(t0 + Duration::from_millis(300), true);
        assert!(steps.is_empty());
        assert_eq!(next, Next::After(POLL));
        // 等待期间显示：窗口没动过，直接显示
        assert_eq!(p.show(None), show_now());
        assert!(!p.parked());
        assert_eq!(p.tick(t0 + PARK_DELAY, true), (Vec::new(), Next::Idle));
    }

    #[test]
    fn waits_for_the_window_to_be_gone() {
        let t0 = Instant::now();
        let shrinks = |steps: &Vec<Step>| steps.contains(&cmd(ViewportCommand::InnerSize(PARKED_SIZE)));
        // 系统一直没说窗口看不见：等到 PARK_MAX_DELAY 才缩小
        let mut p = Park::new(true);
        p.hide(at(0.0, 0.0, 900.0, 620.0), false, t0);
        assert!(!shrinks(&p.tick(t0 + PARK_DELAY * 2, false).0));
        assert!(shrinks(&p.tick(t0 + PARK_MAX_DELAY, false).0));
        // 刚隐藏就说看不见了：仍至少等 PARK_DELAY
        let mut p = Park::new(true);
        p.hide(at(0.0, 0.0, 900.0, 620.0), false, t0);
        assert!(!shrinks(&p.tick(t0, true).0));
        assert!(!shrinks(&p.tick(t0 + PARK_DELAY - Duration::from_millis(1), true).0));
        assert!(shrinks(&p.tick(t0 + PARK_DELAY, true).0));
        // 过了 PARK_DELAY 才说看不见：从那时起再等 GONE_SETTLE
        let mut p = Park::new(true);
        p.hide(at(0.0, 0.0, 900.0, 620.0), false, t0);
        let t1 = t0 + PARK_DELAY * 2;
        assert!(!shrinks(&p.tick(t1, true).0));
        assert!(!shrinks(&p.tick(t1 + GONE_SETTLE - Duration::from_millis(1), true).0));
        assert!(shrinks(&p.tick(t1 + GONE_SETTLE, true).0));
    }

    #[test]
    fn after_the_delay_shrinks_invisibly_then_hides_again() {
        let mut now = Instant::now();
        let mut p = Park::new(true);
        let first = p.hide(at(100.0, 50.0, 1000.0, 700.0), false, now);
        let start = now;
        let f = frames(&mut p, first, &mut now);
        let transparent = pos(&f, &Alpha(0.0)).unwrap();
        let shrunk = pos(&f, &cmd(ViewportCommand::InnerSize(PARKED_SIZE))).unwrap();
        let ghost = pos(&f, &Ghost(true)).unwrap();
        let hidden = f.iter().rposition(|fr| *fr == hide_now()).unwrap();
        assert!(now - start >= PARK_DELAY + SETTLE + GHOST_TIME, "等窗口撤下、变化生效，并在后面停留一会儿");
        assert!(transparent > 0 && transparent <= shrunk, "等过之后、窗口已撤下时才变透明、缩小");
        assert!(shrunk < ghost, "缩小生效之后的一帧才放到后面显示出来");
        assert_eq!(hidden, f.len() - 1, "最后再隐藏");
        let paints = f[ghost..hidden].iter().filter(|fr| fr.contains(&paint())).count();
        assert!(paints >= 3, "显示出来后画几帧小画面");
        assert!(f.iter().flatten().all(|s| !matches!(s, Alpha(a) if *a > 0.0)), "收起过程中一直全透明");
        assert!(f.iter().flatten().all(|s| *s != cmd(ViewportCommand::Visible(true)) && *s != cmd(ViewportCommand::Focus)));
        assert!(p.parked());
    }

    #[test]
    fn show_restores_size_while_hidden_then_paints_transparent_then_becomes_opaque() {
        let mut now = Instant::now();
        let mut p = Park::new(true);
        let first = p.hide(at(100.0, 50.0, 1000.0, 700.0), false, now);
        frames(&mut p, first, &mut now);
        let first = p.show(None);
        assert_eq!(first[0], Alpha(0.0));
        assert!(first.contains(&cmd(ViewportCommand::InnerSize(Vec2::new(1000.0, 700.0)))));
        assert!(first.contains(&cmd(ViewportCommand::MinInnerSize(MIN_SIZE))));
        assert!(first.contains(&cmd(ViewportCommand::OuterPosition(Pos2::new(100.0, 50.0)))));
        assert!(!first.contains(&cmd(ViewportCommand::Visible(true))), "恢复大小的这一帧还不显示");
        let f = frames(&mut p, first, &mut now);
        let shown = pos(&f, &cmd(ViewportCommand::Visible(true))).unwrap();
        let opaque = pos(&f, &Alpha(1.0)).unwrap();
        assert!(shown > 0 && shown < opaque && opaque == f.len() - 1, "画好之后最后才变回不透明");
        let paints = f[shown..opaque].iter().filter(|fr| fr.contains(&paint())).count();
        assert!(paints >= PAINTS as usize);
        assert_eq!(f[opaque], show_now());
        assert!(f[opaque].contains(&Ghost(false)), "恢复接收鼠标");
        assert!(!p.parked());
        // 已显示时再显示：直接显示，并确保不透明
        assert_eq!(p.show(None), show_now());
    }

    #[test]
    fn disabled_or_fullscreen_only_hides() {
        let now = Instant::now();
        let mut p = Park::new(false);
        assert_eq!(p.hide(at(0.0, 0.0, 900.0, 620.0), false, now), hide_now());
        assert_eq!(p.tick(now + PARK_MAX_DELAY, true), (Vec::new(), Next::Idle));
        assert_eq!(p.show(None), show_now());

        let mut p = Park::new(true);
        assert_eq!(p.hide(at(0.0, 0.0, 1920.0, 1080.0), true, now), hide_now());
        assert_eq!(p.tick(now + PARK_MAX_DELAY, true), (Vec::new(), Next::Idle));
        assert_eq!(p.show(None), show_now());
    }

    #[test]
    fn unknown_or_tiny_size_restores_default() {
        let mut now = Instant::now();
        let mut p = Park::new(true);
        let first = p.hide(None, false, now);
        frames(&mut p, first, &mut now);
        let center = ViewportCommand::OuterPosition(Pos2::new(7.0, 8.0));
        let first = p.show(Some(center.clone()));
        assert!(first.contains(&cmd(ViewportCommand::InnerSize(DEFAULT_SIZE))));
        assert!(first.contains(&cmd(center)), "没有记下位置时居中");

        let mut p = Park::new(true);
        let first = p.hide(at(5.0, 6.0, 64.0, 64.0), false, now);
        frames(&mut p, first, &mut now);
        let first = p.show(None);
        assert!(first.contains(&cmd(ViewportCommand::InnerSize(DEFAULT_SIZE))));
        assert!(first.contains(&cmd(ViewportCommand::OuterPosition(Pos2::new(5.0, 6.0)))));
    }

    #[test]
    fn interrupted_transitions_keep_original_size() {
        let size = Vec2::new(800.0, 600.0);
        let mut now = Instant::now();
        let mut p = Park::new(true);
        p.hide(at(10.0, 20.0, 800.0, 600.0), false, now);
        // 缩小到一半（已放到后面显示）时要显示：恢复记下的大小
        p.tick(now, true);
        now += PARK_DELAY;
        p.tick(now, true);
        now += SETTLE;
        assert!(p.tick(now, true).0.contains(&Ghost(true)));
        assert_eq!(p.hide(None, false, now), Vec::new(), "收起中重复收起：什么也不做");
        let first = p.show(None);
        assert!(first.contains(&cmd(ViewportCommand::InnerSize(size))));
        // 恢复到一半又被收起：直接隐藏，等过之后重新缩小
        p.tick(now, true);
        assert_eq!(p.hide(at(10.0, 20.0, 64.0, 64.0), false, now), hide_now());
        let f = frames(&mut p, Vec::new(), &mut now);
        assert!(pos(&f, &cmd(ViewportCommand::InnerSize(PARKED_SIZE))).is_some());
        // 收起后再收起：只隐藏
        assert_eq!(p.hide(None, false, now), hide_now());
        // 恢复中重复显示：什么也不做；恢复的仍是最早记下的大小
        let first = p.show(None);
        assert!(first.contains(&cmd(ViewportCommand::InnerSize(size))));
        assert_eq!(p.show(None), Vec::new());
        let f = frames(&mut p, first, &mut now);
        assert!(f.last().unwrap().contains(&Alpha(1.0)));
    }
}
