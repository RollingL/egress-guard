//! 日志：输出到 stderr / 日志文件，并保留最近若干行供界面显示。

use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use log::{Level, LevelFilter, Log, Metadata, Record};

const MAX_LINES: usize = 500;

/// 日志文件超过这个大小时轮转：当前文件改名为 `<文件名>.1`（覆盖上一份），再新建一个。
/// 后台服务可能几个月不重启，以前日志文件只增不减。
const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;

/// 日志文件建不起来时，隔这么久再试一次。
const REOPEN_INTERVAL: Duration = Duration::from_secs(60);

/// 日志文件及已写入的字节数。
struct FileSink {
    path: PathBuf,
    file: Option<File>,
    written: u64,
    limit: u64,
    /// 日志文件建不起来（例如目录暂时不可写）时，下次再试的时刻。
    retry_at: Option<Instant>,
}

/// 新建一个空的日志文件。Unix：不跟随符号链接（root 运行的后台服务写在 /Library/Logs，
/// 不能被别人预先放的链接引到别的文件上去）；同名的文件或链接已经存在时删掉再建一次。
#[cfg(unix)]
fn open_new(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let open = || std::fs::OpenOptions::new().write(true).create_new(true).custom_flags(libc::O_NOFOLLOW).open(path);
    match open() {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists || e.raw_os_error() == Some(libc::ELOOP) => {
            std::fs::remove_file(path)?;
            open()
        }
        r => r,
    }
}

#[cfg(not(unix))]
fn open_new(path: &Path) -> std::io::Result<File> {
    File::create(path)
}

impl FileSink {
    /// 打开日志文件。上一次运行的日志改名为 `<文件名>.1` 留着：后台服务崩溃、被 launchd 重启时，
    /// 崩溃前的日志不会被新的覆盖。
    fn create(path: &Path, limit: u64) -> Self {
        let mut sink = Self { path: path.to_path_buf(), file: None, written: 0, limit, retry_at: None };
        sink.rotate();
        sink
    }

    fn write_line(&mut self, line: &str) {
        if self.file.is_none() {
            if self.retry_at.is_some_and(|t| Instant::now() >= t) {
                self.reopen();
            }
        } else if self.written >= self.limit {
            self.rotate();
        }
        if let Some(f) = self.file.as_mut() {
            if writeln!(f, "{line}").is_ok() {
                self.written += line.len() as u64 + 1;
            }
        }
    }

    /// 当前文件改名为 `.1`（覆盖上一份），再新建一个。
    fn rotate(&mut self) {
        self.file = None; // 先关闭（Windows 上打开的文件不能改名）
        let mut old = self.path.clone().into_os_string();
        old.push(".1");
        let _ = std::fs::rename(&self.path, &old);
        self.reopen();
    }

    /// 新建日志文件；失败时暂不写文件（stderr 和界面里的日志照常），过一会儿再试。
    fn reopen(&mut self) {
        self.written = 0;
        self.file = open_new(&self.path).ok();
        self.retry_at = self.file.is_none().then(|| Instant::now() + REOPEN_INTERVAL);
    }
}

struct Logger {
    level: LevelFilter,
    stderr: bool,
    file: Mutex<Option<FileSink>>,
    lines: Mutex<VecDeque<String>>,
}

static LOGGER: std::sync::OnceLock<Logger> = std::sync::OnceLock::new();

impl Log for Logger {
    fn enabled(&self, m: &Metadata) -> bool {
        // 本程序按配置级别输出；第三方库（ureq 等）只输出警告以上
        if m.target().starts_with("egress_guard") {
            m.level() <= self.level
        } else {
            m.level() <= Level::Warn
        }
    }

    fn log(&self, r: &Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        let line = format!("{} {:<5} {}", now_string(), r.level(), r.args());
        if self.stderr {
            // 不用 eprintln!：stderr 写不进去（磁盘满、管道断开）时它会 panic，日志不能让调用的线程崩掉
            let _ = writeln!(std::io::stderr().lock(), "{line}");
        }
        // 某个线程拿着锁时 panic 了也照常写日志（panic 展开时 Drop 里还在写日志）
        if let Some(f) = self.file.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
            f.write_line(&line);
        }
        let mut lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
        if lines.len() >= MAX_LINES {
            lines.pop_front();
        }
        lines.push_back(line);
    }

    fn flush(&self) {}
}

/// 初始化全局日志。`file` 为 Some 时同时写入该文件（上一次的日志改名为 `.1`），超过 5 MB 时轮转一次。
pub fn init(level: &str, stderr: bool, file: Option<&Path>) {
    let level = level.parse().unwrap_or(LevelFilter::Info);
    // 只在真正初始化时打开文件：已经初始化过（命令行会调用两次）时不能再把正在写的日志改名
    let logger = LOGGER.get_or_init(|| Logger {
        level,
        stderr,
        file: Mutex::new(file.map(|p| FileSink::create(p, MAX_FILE_BYTES))),
        lines: Mutex::new(VecDeque::new()),
    });
    let _ = log::set_logger(logger);
    // 不输出的级别在调用处就跳过；第三方库的警告始终要（见 enabled）
    log::set_max_level(logger.level.max(LevelFilter::Warn));
}

/// 最近的日志行。
pub fn recent_lines() -> Vec<String> {
    LOGGER
        .get()
        .map(|l| l.lines.lock().unwrap_or_else(PoisonError::into_inner).iter().cloned().collect())
        .unwrap_or_default()
}

pub fn clear() {
    if let Some(l) = LOGGER.get() {
        l.lines.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }
}

/// 当前本地时间 "YYYY-MM-DD HH:MM:SS"。
pub fn now_string() -> String {
    let (y, mo, d, h, mi, s) = local_now();
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

/// 当前本地时间 "HH:MM:SS"。
pub fn now_hms() -> String {
    let (_, _, _, h, mi, s) = local_now();
    format!("{h:02}:{mi:02}:{s:02}")
}

#[cfg(windows)]
fn local_now() -> (u32, u32, u32, u32, u32, u32) {
    let t = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    (
        t.wYear as u32,
        t.wMonth as u32,
        t.wDay as u32,
        t.wHour as u32,
        t.wMinute as u32,
        t.wSecond as u32,
    )
}

/// macOS 等 Unix：按系统时区（/etc/localtime，launchd 启动的后台服务也一样）换算。
#[cfg(unix)]
fn local_now() -> (u32, u32, u32, u32, u32, u32) {
    let t: libc::time_t = unsafe { libc::time(std::ptr::null_mut()) };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return utc_now();
    }
    (
        (tm.tm_year + 1900) as u32,
        (tm.tm_mon + 1) as u32,
        tm.tm_mday as u32,
        tm.tm_hour as u32,
        tm.tm_min as u32,
        tm.tm_sec as u32,
    )
}

#[cfg(not(any(windows, unix)))]
fn local_now() -> (u32, u32, u32, u32, u32, u32) {
    utc_now()
}

/// UTC 时间（取不到本地时区时退回）。
#[cfg(not(windows))]
fn utc_now() -> (u32, u32, u32, u32, u32, u32) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    // 公历换算（Howard Hinnant 算法）
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (
        y as u32,
        m as u32,
        d as u32,
        (rem / 3600) as u32,
        (rem % 3600 / 60) as u32,
        (rem % 60) as u32,
    )
}

#[cfg(test)]
mod rotate_tests {
    use super::*;

    #[test]
    fn log_file_rotates_at_limit() {
        let dir = std::env::temp_dir().join(format!("eg-logrot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.log");
        let mut sink = FileSink::create(&path, 1024);
        for i in 0..100 {
            sink.write_line(&format!("{i:03} {}", "x".repeat(40)));
        }
        let mut names: Vec<String> =
            std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, vec!["t.log", "t.log.1"]);
        let total: u64 = ["t.log", "t.log.1"].iter().map(|n| std::fs::metadata(dir.join(n)).unwrap().len()).sum();
        assert!(total <= 2 * 1024 + 64, "{total}");
        assert!(std::fs::read_to_string(&path).unwrap().contains("099 "), "最新的行在当前文件里");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 重新启动时上一次的日志留作 .1，不被覆盖。
    #[test]
    fn previous_log_is_kept() {
        let dir = std::env::temp_dir().join(format!("eg-logkeep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.log");
        std::fs::write(&path, "崩溃前的日志\n").unwrap();
        let mut sink = FileSink::create(&path, 1 << 20);
        sink.write_line("新的一行");
        assert_eq!(std::fs::read_to_string(dir.join("t.log.1")).unwrap(), "崩溃前的日志\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "新的一行\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 日志文件的位置被换成指向别处的符号链接：不跟着链接写，链接指向的文件不受影响。
    #[cfg(unix)]
    #[test]
    fn log_file_never_follows_symlinks() {
        let dir = std::env::temp_dir().join(format!("eg-loglink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("victim");
        std::fs::write(&target, "原内容\n").unwrap();
        let path = dir.join("t.log");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        // 轮转出来的 .1 也是链接：改名会替换掉链接本身
        std::os::unix::fs::symlink(&target, dir.join("t.log.1")).unwrap();
        let mut sink = FileSink::create(&path, 64);
        for i in 0..10 {
            sink.write_line(&format!("第 {i} 行 {}", "x".repeat(20)));
        }
        // 写的过程中又被换成链接：下一次轮转时照样不跟随
        let _ = std::fs::remove_file(&path);
        std::os::unix::fs::symlink(&target, &path).unwrap();
        for i in 0..10 {
            sink.write_line(&format!("第 {i} 行 {}", "y".repeat(20)));
        }
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "原内容\n");
        assert!(!std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 日志文件暂时建不起来：先不写文件，过一会儿再试，而不是从此不再写。
    #[test]
    fn log_file_is_retried_after_failure() {
        let dir = std::env::temp_dir().join(format!("eg-logretry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("t.log");
        let mut sink = FileSink::create(&path, 1 << 20);
        assert!(sink.file.is_none() && sink.retry_at.is_some(), "目录不存在");
        std::fs::create_dir_all(&dir).unwrap();
        sink.write_line("还没到重试的时间");
        assert!(!path.exists());
        sink.retry_at = Some(Instant::now());
        sink.write_line("目录有了");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "目录有了\n");
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// 本地时间 = UTC + 系统时区的偏移（以前非 Windows 直接显示 UTC，却称本地时间）。
    #[test]
    fn local_time_follows_system_timezone() {
        let t: libc::time_t = unsafe { libc::time(std::ptr::null_mut()) };
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        assert!(!unsafe { libc::localtime_r(&t, &mut tm) }.is_null());
        let off = tm.tm_gmtoff as i64;
        let (_, _, _, lh, lm, _) = local_now();
        let (_, _, _, uh, um, _) = utc_now();
        let local = (lh * 60 + lm) as i64;
        let utc = (uh * 60 + um) as i64;
        let diff = (local - utc - off / 60).rem_euclid(24 * 60);
        // 两次取时间之间可能跨过一分钟
        assert!(diff == 0 || diff == 1 || diff == 24 * 60 - 1, "local {lh}:{lm} utc {uh}:{um} off {off}");
    }
}
