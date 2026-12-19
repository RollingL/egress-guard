//! 连接记录：每次阻断、恢复，以及自动泄露测试发现的泄露，带时间、原因、当时的出口 IP。
//!
//! 记录保存在配置文件旁的 `connection-log.jsonl`（每行一条 JSON），程序重启后仍在。
//! 只保留最近 [`MAX_EVENTS`] 条；文件超过两倍时整体重写一次。
//! macOS 上由后台服务写入，界面通过本地套接字读取。

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use serde::{Deserialize, Serialize};

/// 最多保留的记录数。
pub const MAX_EVENTS: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// 切换为阻断。
    Block,
    /// 恢复放行。
    Restore,
    /// 自动泄露测试发现泄露。
    Leak,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Block => "阻断",
            Kind::Restore => "恢复",
            Kind::Leak => "泄露",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnEvent {
    /// 本地时间 "YYYY-MM-DD HH:MM:SS"。
    pub time: String,
    pub kind: Kind,
    /// 原因，例如「出口 IP 不在白名单」「VPN 断开（utun4）」。
    pub reason: String,
    /// 当时的出口 IP。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<IpAddr>,
    /// 当时的 IPv6 出口（与 egress 不同时）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_v6: Option<IpAddr>,
    /// 阻断范围：「受控应用」「全部网络」「IPv6」等。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,
}

impl ConnEvent {
    pub fn now(kind: Kind, reason: impl Into<String>) -> Self {
        Self {
            time: crate::logbuf::now_string(),
            kind,
            reason: reason.into(),
            egress: None,
            egress_v6: None,
            scope: String::new(),
        }
    }
}

/// 记录本（进程内唯一的实例由 [`global`] 提供；测试可以单独创建）。
#[derive(Default)]
pub struct EventLog {
    path: Option<PathBuf>,
    items: VecDeque<ConnEvent>,
    /// 文件里的行数（含无法解析的行），用来决定何时重写。
    file_lines: usize,
    /// 文件末尾可能缺换行（上次写到一半中断，或者没能读到文件）：下一条记录先补一个换行，
    /// 不能接在半截的行后面（那样两条都解析不了）。多出的空行读取时跳过。
    unterminated: bool,
    /// 打开时没能读到文件（不是文件不存在，例如被别的程序占着）：文件里可能还有没读到的记录。
    /// 这时只追加、不重写（重写会丢掉它们），下次记录时再读一次。
    unread: bool,
    /// 测试用：读文件总是失败。
    #[cfg(test)]
    fail_load: bool,
}

impl EventLog {
    /// 打开（或创建）记录文件，载入最近的记录。
    pub fn open(path: &Path) -> Self {
        let mut me = Self { path: Some(path.to_path_buf()), ..Default::default() };
        // 0.9.0 建的文件是 0644：升级后立刻收紧，不等下次重写
        #[cfg(unix)]
        if let Err(e) = std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600)) {
            if e.kind() != std::io::ErrorKind::NotFound {
                log::warn!("无法收紧连接记录的权限 {}: {e}", path.display());
            }
        }
        if let Err(e) = me.load() {
            me.unread = true;
            me.unterminated = true;
            log::warn!("无法读取连接记录 {}: {e}", path.display());
        }
        me
    }

    /// 载入文件里的记录，替换内存里的。读不到文件（不是不存在）时什么也不改。
    /// 按字节读、逐行解析：个别行写坏（包括不是 UTF-8 的字节）只跳过那几行，其余的记录照常载入。
    fn load(&mut self) -> std::io::Result<()> {
        #[cfg(test)]
        if self.fail_load {
            return Err(std::io::Error::other("测试：读取失败"));
        }
        let bytes = match self.path.as_deref().map(std::fs::read) {
            None => return Ok(()),
            Some(Ok(bytes)) => bytes,
            Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Some(Err(e)) => return Err(e),
        };
        self.items.clear();
        self.file_lines = 0;
        self.unterminated = !bytes.is_empty() && !bytes.ends_with(b"\n");
        for line in String::from_utf8_lossy(&bytes).lines().filter(|l| !l.trim().is_empty()) {
            self.file_lines += 1;
            if let Ok(e) = serde_json::from_str::<ConnEvent>(line) {
                self.push_mem(e);
            }
        }
        self.unread = false;
        Ok(())
    }

    fn push_mem(&mut self, e: ConnEvent) {
        if self.items.len() >= MAX_EVENTS {
            self.items.pop_front();
        }
        self.items.push_back(e);
    }

    pub fn record(&mut self, e: ConnEvent) {
        let line = serde_json::to_string(&e).unwrap_or_default();
        // 打开时没能读到文件：再读一次。读到了，文件里的旧记录照常显示（之后的新记录都追加在文件里，一并读回）
        if self.unread && self.load().is_ok() {
            log::info!("已读到连接记录");
        }
        self.push_mem(e);
        let Some(path) = &self.path else { return };
        // 还有没读到的记录时不重写，只追加
        if self.file_lines >= 2 * MAX_EVENTS && !self.unread {
            self.rewrite();
            return;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        // 记录里有出口 IP 和时间：只让写入它的账户读（macOS 上是 root 后台服务，界面通过本地套接字读取）
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        // 连同换行一次写入（writeln! 分两次写，中间中断时下一条记录会接在这一行后面）
        let mut data = String::with_capacity(line.len() + 2);
        if self.unterminated {
            data.push('\n');
        }
        data.push_str(&line);
        data.push('\n');
        let r = opts.open(path).and_then(|mut f| f.write_all(data.as_bytes()));
        match r {
            Ok(()) => {
                self.file_lines += 1;
                self.unterminated = false;
            }
            Err(e) => {
                // 可能写了一半
                self.unterminated = true;
                log::warn!("无法写入连接记录 {}: {e}", path.display());
            }
        }
    }

    /// 只保留内存里的最近记录，重写文件。先写临时文件再替换，写到一半中断时原文件保持完整。
    fn rewrite(&mut self) {
        if let Err(e) = self.try_rewrite() {
            log::warn!("{e:#}");
        }
    }

    fn try_rewrite(&mut self) -> anyhow::Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        let text: String =
            self.items.iter().filter_map(|e| serde_json::to_string(e).ok()).map(|l| l + "\n").collect();
        crate::config::write_atomic(path, text.as_bytes(), Some(true))?;
        self.file_lines = self.items.len();
        self.unterminated = false;
        // 文件现在和内存里的一样（清空时是用户要求丢掉旧记录）
        self.unread = false;
        Ok(())
    }

    pub fn recent(&self) -> Vec<ConnEvent> {
        self.items.iter().cloned().collect()
    }

    /// 清空记录。文件没能清空时返回错误，内存里的记录保持不变（界面不会显示「已清空」而文件里还在）。
    pub fn clear(&mut self) -> anyhow::Result<()> {
        let items = std::mem::take(&mut self.items);
        if let Err(e) = self.try_rewrite() {
            self.items = items;
            return Err(e);
        }
        Ok(())
    }
}

fn global() -> &'static Mutex<EventLog> {
    static LOG: OnceLock<Mutex<EventLog>> = OnceLock::new();
    LOG.get_or_init(|| Mutex::new(EventLog::default()))
}

/// 取全局记录本。别的线程拿着锁时 panic 过也照常使用：[`record`] 在引擎线程里调用，
/// 不能因为别处的一次 panic 让引擎跟着停下。
fn lock() -> MutexGuard<'static, EventLog> {
    global().lock().unwrap_or_else(PoisonError::into_inner)
}

/// 指定记录文件（程序启动时调用一次）。之前记在内存里的会一并写入。
pub fn init(path: &Path) {
    let mut g = lock();
    let pending: Vec<ConnEvent> = g.items.drain(..).collect();
    *g = EventLog::open(path);
    for e in pending {
        g.record(e);
    }
}

pub fn record(e: ConnEvent) {
    #[cfg(test)]
    TEST_RECORDED.with(|r| r.borrow_mut().push(e.clone()));
    lock().record(e);
}

#[cfg(test)]
thread_local! {
    /// 测试用：本线程写入的记录（全局记录本被并行的测试共用）。
    pub static TEST_RECORDED: std::cell::RefCell<Vec<ConnEvent>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub fn recent() -> Vec<ConnEvent> {
    lock().recent()
}

pub fn clear() -> anyhow::Result<()> {
    lock().clear()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_and_trims() {
        let path = std::env::temp_dir().join(format!("eg-events-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let mut l = EventLog::open(&path);
            let mut e = ConnEvent::now(Kind::Block, "出口 IP 不在白名单");
            e.egress = Some("198.51.100.7".parse().unwrap());
            l.record(e);
            l.record(ConnEvent::now(Kind::Restore, "出口 IP 回到白名单"));
        }
        // 无法解析的行跳过
        OpenOptions::new().append(true).open(&path).unwrap().write_all(b"garbage\n").unwrap();
        let mut l = EventLog::open(&path);
        let r = l.recent();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].kind, Kind::Block);
        assert_eq!(r[0].egress, Some("198.51.100.7".parse().unwrap()));
        assert_eq!(r[1].reason, "出口 IP 回到白名单");

        for i in 0..(2 * MAX_EVENTS + 5) {
            l.record(ConnEvent::now(Kind::Leak, format!("{i}")));
        }
        assert_eq!(l.recent().len(), MAX_EVENTS);
        assert_eq!(l.recent().last().unwrap().reason, format!("{}", 2 * MAX_EVENTS + 4));
        let lines = std::fs::read_to_string(&path).unwrap().lines().count();
        assert!(lines <= 2 * MAX_EVENTS, "{lines}");
        // 重新打开后最新的那条还在
        assert_eq!(EventLog::open(&path).recent().last(), l.recent().last());

        l.clear().unwrap();
        assert!(EventLog::open(&path).recent().is_empty());
        let _ = std::fs::remove_file(&path);

        // 文件写不进去：清空失败，内存里的记录还在
        let dir = std::env::temp_dir().join(format!("eg-events-missing-{}", std::process::id()));
        let mut l = EventLog::open(&dir.join("sub").join("log.jsonl"));
        l.items.push_back(ConnEvent::now(Kind::Block, "x"));
        assert!(l.clear().is_err());
        assert_eq!(l.recent().len(), 1);
    }

    /// 文件里有写坏的行（包括不是 UTF-8 的字节）、最后一行缺换行（写到一半中断）：其余记录照常载入，
    /// 新记录另起一行，不会和半截的行接在一起。
    #[test]
    fn damaged_file_keeps_other_records() {
        let path = std::env::temp_dir().join(format!("eg-events-damaged-{}.jsonl", std::process::id()));
        let line = |reason: &str| serde_json::to_string(&ConnEvent::now(Kind::Block, reason)).unwrap();
        let mut bytes = format!("{}\n", line("first")).into_bytes();
        bytes.extend_from_slice(b"{\"time\":\"t\",\"kind\":\"block\",\"reason\":\"\xff\"}\ngarbage\n");
        bytes.extend_from_slice(line("last").as_bytes());
        std::fs::write(&path, &bytes).unwrap();
        let reasons = |l: &EventLog| l.recent().into_iter().map(|e| e.reason).collect::<Vec<_>>();
        let mut l = EventLog::open(&path);
        assert_eq!(reasons(&l), vec!["first", "\u{fffd}", "last"]);
        l.record(ConnEvent::now(Kind::Restore, "next"));
        l.record(ConnEvent::now(Kind::Restore, "after"));
        assert_eq!(reasons(&EventLog::open(&path)), vec!["first", "\u{fffd}", "last", "next", "after"]);
        let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
        assert!(!text.contains("}{") && !text.contains("\n\n") && text.ends_with("}\n"), "{text}");
        let _ = std::fs::remove_file(&path);
    }

    /// 打开时没能读到文件（例如被别的程序占着）：之后只追加、不重写，文件里的旧记录不会被重写掉；
    /// 下次记录时读到了，旧记录照常显示。
    #[test]
    fn unread_file_is_not_rewritten() {
        let path = std::env::temp_dir().join(format!("eg-events-unread-{}.jsonl", std::process::id()));
        let line = |reason: &str| serde_json::to_string(&ConnEvent::now(Kind::Block, reason)).unwrap();
        std::fs::write(&path, format!("{}\n{}\n", line("old1"), line("old2"))).unwrap();
        let reasons = |l: &EventLog| l.recent().into_iter().map(|e| e.reason).collect::<Vec<_>>();
        let mut l = EventLog { path: Some(path.clone()), fail_load: true, ..Default::default() };
        assert!(l.load().is_err());
        let mut l = EventLog { unread: true, unterminated: true, file_lines: 2 * MAX_EVENTS, ..l };
        l.record(ConnEvent::now(Kind::Restore, "new1"));
        assert_eq!(reasons(&l), vec!["new1"]);
        assert_eq!(reasons(&EventLog::open(&path)), vec!["old1", "old2", "new1"], "没有重写");
        // 读得到了：旧记录和之后追加的一并读回
        l.fail_load = false;
        l.record(ConnEvent::now(Kind::Restore, "new2"));
        assert_eq!(reasons(&l), vec!["old1", "old2", "new1", "new2"]);
        assert!(!l.unread && l.file_lines == 4);
        assert_eq!(reasons(&EventLog::open(&path)), reasons(&l));
        let _ = std::fs::remove_file(&path);
    }

    /// 别的线程拿着全局记录本的锁时 panic 过：照常记录和读取（引擎线程里记录时不会因此停下）。
    #[test]
    fn poisoned_global_lock_still_works() {
        let _ = std::thread::spawn(|| {
            let _g = lock();
            panic!("测试：拿着连接记录的锁时 panic");
        })
        .join();
        assert!(global().is_poisoned());
        record(ConnEvent::now(Kind::Leak, "poisoned-lock-test"));
        assert!(recent().iter().any(|e| e.reason == "poisoned-lock-test"));
        global().clear_poison();
    }

    #[cfg(unix)]
    #[test]
    fn old_world_readable_log_is_tightened_on_open() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("eg-events-perm-{}.jsonl", std::process::id()));
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _l = EventLog::open(&path);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn json_shape() {
        let e = ConnEvent { time: "t".into(), kind: Kind::Restore, reason: "r".into(), egress: None, egress_v6: None, scope: String::new() };
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"time":"t","kind":"restore","reason":"r"}"#);
    }
}
