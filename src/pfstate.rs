//! 「pf 规则」页的数据从哪来：后台服务每次装入规则都发布一份记录（[`Board`]），界面要报告时按记录读一遍 pf（[`Collector`]）。
//! 与平台无关，在任何平台上都能测试（macOS 的用法见 `mac::pf`）。
//!
//! - 装入规则前 [`Board::begin`]、装完 [`Board::finish`]：其间规则可能已经写进 pf、记录还没更新，
//!   读报告的等它装完再读，不会拿旧记录对新规则（误报「被改过」）。
//! - 开始装入、装完、出错情况变了，版本号都加一：缓存的报告据此作废；读的过程中版本变了就重读，
//!   几次都对不上时标记「正在更新」（[`PfReport::updating`]）。
//! - 同一时间只读一份：其他请求等它读完、共用结果。读一份有总时限，不会超过界面等回复的时间；
//!   装入规则的一方（引擎）从不等读报告的一方。

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::pfreport::{PfLoaded, PfReport};

/// 发布出来的记录。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Snapshot {
    /// 最近一次装进 pf 的规则。
    pub loaded: Option<PfLoaded>,
    /// 现在要的规则没装上的原因。
    pub error: Option<String>,
    /// 版本：开始装入、装完、出错情况变化时加一。
    pub version: u64,
    /// 正在装入。
    pub loading: bool,
}

/// 装入规则的一方发布记录的地方。
pub struct Board {
    state: Mutex<Snapshot>,
    idle: Condvar,
}

impl Default for Board {
    fn default() -> Self {
        Self::new()
    }
}

impl Board {
    pub const fn new() -> Self {
        Self { state: Mutex::new(Snapshot { loaded: None, error: None, version: 0, loading: false }), idle: Condvar::new() }
    }

    fn lock(&self) -> MutexGuard<'_, Snapshot> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 开始装入规则。
    pub fn begin(&self) {
        let mut g = self.lock();
        g.loading = true;
        g.version += 1;
    }

    /// 记下刚装进 pf 的规则（装入过程中调用）。
    pub fn record(&self, loaded: PfLoaded) {
        self.lock().loaded = Some(loaded);
    }

    /// 装入结束（成功或失败）。`error`：现在要的规则没装上的原因。
    pub fn finish(&self, error: Option<String>) {
        let mut g = self.lock();
        g.error = error;
        g.loading = false;
        g.version += 1;
        drop(g);
        self.idle.notify_all();
    }

    /// 出错情况变了（例如自检发现规则不起作用）。
    pub fn set_error(&self, error: Option<String>) {
        let mut g = self.lock();
        if g.error != error {
            g.error = error;
            g.version += 1;
        }
    }

    /// 装入后 pf 显示的规则（自检据此看规则有没有被改过）。没装过、装入后没读到时为 None。
    pub fn shown(&self) -> Option<String> {
        self.lock().loaded.as_ref().and_then(|l| l.shown.clone())
    }

    pub fn snapshot(&self) -> Snapshot {
        self.lock().clone()
    }

    fn version(&self) -> (u64, bool) {
        let g = self.lock();
        (g.version, g.loading)
    }

    /// 等正在进行的装入结束（最多等到 `deadline`），返回那时的记录（到时间还没装完时 `loading` 仍为 true）。
    pub fn wait_idle(&self, deadline: Instant) -> Snapshot {
        let mut g = self.lock();
        while g.loading {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            g = self.idle.wait_timeout(g, left).unwrap_or_else(PoisonError::into_inner).0;
        }
        g.clone()
    }
}

/// 同一份报告多久内可以直接再用（其间记录没变时）。
const REUSE: Duration = Duration::from_secs(2);

/// 读的过程中正好装入了新规则：最多读几次。
const TRIES: usize = 3;

/// 等别人读完时，在自己的时限之外再多等一会儿（那一份也受同样的时限约束，按时会结束）。
const WAIT_GRACE: Duration = Duration::from_secs(5);

struct Cached {
    at: Instant,
    /// 读这一份时记录的版本；读的时候在装入规则（对不上）时为 None，不再用。
    version: Option<u64>,
    report: PfReport,
}

#[derive(Default)]
struct Inflight {
    /// 有一个请求正在读。
    busy: bool,
    /// 读完了几次（等别人读完的请求据此知道有了新结果）。
    done: u64,
    last: Option<Cached>,
}

/// 读报告的地方：缓存、共用正在进行的读取。
pub struct Collector {
    state: Mutex<Inflight>,
    cv: Condvar,
}

impl Default for Collector {
    fn default() -> Self {
        Self::new()
    }
}

/// 正在读：结束时（包括读的时候 panic）让出位置，叫醒等着的请求。
struct Busy<'a> {
    c: &'a Collector,
    result: Option<Cached>,
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        let mut g = self.c.lock();
        g.busy = false;
        g.done += 1;
        if let Some(r) = self.result.take() {
            g.last = Some(r);
        }
        drop(g);
        self.c.cv.notify_all();
    }
}

impl Collector {
    pub const fn new() -> Self {
        Self { state: Mutex::new(Inflight { busy: false, done: 0, last: None }), cv: Condvar::new() }
    }

    fn lock(&self) -> MutexGuard<'_, Inflight> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 要一份报告。2 秒内、其间记录没变时直接用上一份；别的请求正在读时等它读完、用它的结果；
    /// 否则自己读：`read` 按给定的记录读 pf，第二个参数是读完的时限。整个过程最多 `budget`（等别人时另加几秒余量）。
    pub fn report(&self, board: &Board, budget: Duration, read: &dyn Fn(&Snapshot, Instant) -> PfReport) -> PfReport {
        let deadline = Instant::now() + budget;
        let mut g = self.lock();
        let (version, loading) = board.version();
        if let Some(c) = &g.last {
            if c.version == Some(version) && !loading && c.at.elapsed() < REUSE {
                return c.report.clone();
            }
        }
        if g.busy {
            let seen = g.done;
            let until = deadline + WAIT_GRACE;
            while g.busy && g.done == seen {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                g = self.cv.wait_timeout(g, left).unwrap_or_else(PoisonError::into_inner).0;
            }
            if g.done != seen {
                if let Some(c) = &g.last {
                    return c.report.clone();
                }
            }
            drop(g);
            let s = board.snapshot();
            return PfReport::unavailable(s.loaded, s.error, "另一份读取一直没有结束");
        }
        g.busy = true;
        drop(g);
        let mut busy = Busy { c: self, result: None };
        let (report, version) = collect(board, deadline, read);
        busy.result = Some(Cached { at: Instant::now(), version, report: report.clone() });
        report
    }
}

/// 按记录读一份报告。读的过程中装入了新规则（版本变了）就重读；几次都对不上、或者到了时限，标记正在更新。
/// 返回报告和它对应的记录版本（对不上时为 None）。
fn collect(board: &Board, deadline: Instant, read: &dyn Fn(&Snapshot, Instant) -> PfReport) -> (PfReport, Option<u64>) {
    let mut last = None;
    for _ in 0..TRIES {
        let snap = board.wait_idle(deadline);
        let r = read(&snap, deadline);
        let (version, loading) = board.version();
        if !snap.loading && !loading && version == snap.version {
            return (r, Some(version));
        }
        last = Some(r);
        if Instant::now() >= deadline {
            break;
        }
    }
    let mut r = last.unwrap_or_default();
    r.updating = true;
    (r, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// 测试用的「读 pf」：报告里带上记录（装入时间、出错原因），并数一数读了几次。
    fn reader(count: &AtomicUsize) -> impl Fn(&Snapshot, Instant) -> PfReport + '_ {
        move |snap, _| {
            count.fetch_add(1, Ordering::SeqCst);
            PfReport { loaded: snap.loaded.clone(), pending_error: snap.error.clone(), rules_now: Some("pass all\n".into()), ..Default::default() }
        }
    }

    fn loaded(at: &str) -> PfLoaded {
        PfLoaded { at: at.into(), text: "pass all\n".into(), shown: Some("pass all\n".into()), ..Default::default() }
    }

    fn load(board: &Board, at: &str, error: Option<&str>) {
        board.begin();
        board.record(loaded(at));
        board.finish(error.map(str::to_owned));
    }

    const BUDGET: Duration = Duration::from_secs(5);

    #[test]
    fn report_is_reused_until_the_record_changes() {
        let (board, c, n) = (Board::new(), Collector::new(), AtomicUsize::new(0));
        load(&board, "1", None);
        let read = reader(&n);
        let a = c.report(&board, BUDGET, &read);
        let b = c.report(&board, BUDGET, &read);
        assert_eq!((a, n.load(Ordering::SeqCst)), (b, 1), "记录没变：用上一份");
        // 更新规则失败：出错情况要马上反映出来，不能等缓存过期
        board.begin();
        board.finish(Some("pfctl 失败".into()));
        let r = c.report(&board, BUDGET, &read);
        assert_eq!(r.pending_error.as_deref(), Some("pfctl 失败"));
        assert_eq!(n.load(Ordering::SeqCst), 2);
        // 自检发现的问题也一样
        board.set_error(Some("pf 被关掉了".into()));
        assert_eq!(c.report(&board, BUDGET, &read).pending_error.as_deref(), Some("pf 被关掉了"));
        // 同样的出错情况不算变化
        board.set_error(Some("pf 被关掉了".into()));
        c.report(&board, BUDGET, &read);
        assert_eq!(n.load(Ordering::SeqCst), 3);
    }

    /// 规则已经写进 pf、记录还没更新的时候来要报告：等装完再读，拿到的是新记录。
    #[test]
    fn report_waits_for_a_load_in_progress() {
        let board = Arc::new(Board::new());
        load(&board, "old", None);
        board.begin();
        let b = board.clone();
        let engine = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            b.record(loaded("new"));
            b.finish(None);
        });
        let n = AtomicUsize::new(0);
        let r = Collector::new().report(&board, BUDGET, &reader(&n));
        engine.join().unwrap();
        assert_eq!(r.loaded.map(|l| l.at).as_deref(), Some("new"));
        assert!(!r.updating);
        assert_eq!(n.load(Ordering::SeqCst), 1);
    }

    /// 读的过程中装入了新规则：重读一次，结果和新记录对得上；一直在装：标记正在更新，不缓存。
    #[test]
    fn report_rereads_when_a_load_happens_while_reading() {
        let board = Board::new();
        load(&board, "1", None);
        let n = AtomicUsize::new(0);
        let once = |snap: &Snapshot, d: Instant| {
            if n.load(Ordering::SeqCst) == 0 {
                load(&board, "2", None);
            }
            reader(&n)(snap, d)
        };
        let c = Collector::new();
        let r = c.report(&board, BUDGET, &once);
        assert_eq!((r.loaded.map(|l| l.at).as_deref(), r.updating), (Some("2"), false));
        assert_eq!(n.load(Ordering::SeqCst), 2);

        let m = AtomicUsize::new(0);
        let always = |snap: &Snapshot, d: Instant| {
            load(&board, "x", None);
            reader(&m)(snap, d)
        };
        let c = Collector::new();
        let r = c.report(&board, BUDGET, &always);
        assert!(r.updating);
        assert_eq!(m.load(Ordering::SeqCst), TRIES);
        // 对不上的那份不再用
        c.report(&board, BUDGET, &always);
        assert_eq!(m.load(Ordering::SeqCst), 2 * TRIES);
    }

    /// 一直在装（例如 pfctl 卡住）：到了时限就交出结果，标记正在更新。
    #[test]
    fn report_gives_up_waiting_at_the_deadline() {
        let board = Board::new();
        load(&board, "1", None);
        board.begin();
        let n = AtomicUsize::new(0);
        let t = Instant::now();
        let r = Collector::new().report(&board, Duration::from_millis(200), &reader(&n));
        assert!(r.updating);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }

    /// 同时来了几个请求：只读一次，大家共用结果。
    #[test]
    fn concurrent_requests_share_one_read() {
        let board = Arc::new(Board::new());
        load(&board, "1", None);
        let c = Arc::new(Collector::new());
        let n = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let (board, c, n) = (board.clone(), c.clone(), n.clone());
                std::thread::spawn(move || {
                    let slow = |snap: &Snapshot, d: Instant| {
                        std::thread::sleep(Duration::from_millis(200));
                        reader(&n)(snap, d)
                    };
                    c.report(&board, BUDGET, &slow)
                })
            })
            .collect();
        let reports: Vec<PfReport> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(n.load(Ordering::SeqCst), 1);
        assert!(reports.iter().all(|r| *r == reports[0]));
    }

    /// 读的时候程序出错（panic）：位置让出来，下一个请求照常能读。
    #[test]
    fn a_failed_read_does_not_block_later_requests() {
        let board = Board::new();
        load(&board, "1", None);
        let c = Collector::new();
        let boom = |_: &Snapshot, _: Instant| -> PfReport { panic!("读的时候出错") };
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.report(&board, BUDGET, &boom))).is_err());
        let n = AtomicUsize::new(0);
        let r = c.report(&board, Duration::from_millis(500), &reader(&n));
        assert_eq!(r.loaded.map(|l| l.at).as_deref(), Some("1"));
    }
}
