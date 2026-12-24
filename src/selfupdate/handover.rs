//! 新版本接替旧版本：旧版本换好文件后启动新版本，等它说准备好了再退出；新版本等旧版本退出后才开始工作。
//! 新版本起不来时，旧版本恢复原来的文件、继续运行，任何时候都有一个版本在保护网络。
//!
//! 约定（旧版本里的这段代码已经装在用户的电脑上，以后的每个版本都要照这个约定来接替）：
//!
//! - 旧版本用 `--handover <旧版本号>` 启动新的界面程序，标准输入、标准输出是管道；
//! - 新版本能打开窗口、能装上阻断规则以后，在标准输出写一行 `ready <自己的版本号>`；
//!   不行时写一行 `failed <原因>` 并退出。其他内容的行旧版本不理会；
//! - 旧版本看到 `ready` 就退出。它退出时标准输入随之关闭，新版本读到结尾才去取单实例锁、打开日志文件、启动引擎。

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

/// 启动新版本用的参数，后面跟着旧版本号。
pub const ARG: &str = "--handover";

const READY: &str = "ready ";
const FAILED: &str = "failed ";

/// 新版本出错时，最多把它在标准错误里写的最后这么多字节记进日志。
const STDERR_TAIL: usize = 2000;

// ---------------- 旧版本一侧 ----------------

/// 已经启动、正在准备的新版本。
pub struct Successor {
    child: Child,
    lines: mpsc::Receiver<String>,
    stderr: Arc<Mutex<Vec<u8>>>,
}

/// 准备好接替的新版本。它在等本进程退出；一直拿着它（它的标准输入开着），到退出为止。
pub struct Ready {
    _child: Child,
}

impl Successor {
    /// 启动新版本（`cmd` 里已经放好参数）。
    pub fn spawn(mut cmd: Command) -> Result<Self> {
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        // 界面由登录项启动时是 launchd 的一个任务：任务的主进程（旧版本）退出后，launchd 会结束同一个进程组里剩下的进程。
        // 新版本单独放一个进程组，不跟着一起被结束
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let mut child = cmd.spawn().with_context(|| format!("无法启动 {}", cmd.get_program().to_string_lossy()))?;
        let (tx, lines) = mpsc::channel();
        let stdout = child.stdout.take().context("标准输出")?;
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    return;
                }
            }
        });
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let (mut from, tail) = (child.stderr.take().context("标准错误")?, stderr.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            while let Ok(n @ 1..) = from.read(&mut buf) {
                let mut t = tail.lock().unwrap_or_else(PoisonError::into_inner);
                t.extend_from_slice(&buf[..n]);
                let extra = t.len().saturating_sub(STDERR_TAIL);
                t.drain(..extra);
            }
        });
        Ok(Self { child, lines, stderr })
    }

    /// 等新版本准备好。它报告失败、退出了、版本不对，或者超过 `timeout` 还没准备好时，结束它并返回原因。
    pub fn wait_ready(mut self, version: &str, timeout: Duration) -> Result<Ready> {
        match self.answer(version, timeout) {
            Ok(()) => Ok(Ready { _child: self.child }),
            Err(e) => {
                let _ = self.child.kill();
                let _ = self.child.wait();
                let said = self.stderr.lock().unwrap_or_else(PoisonError::into_inner);
                if !said.is_empty() {
                    log::warn!("新版本的输出：{}", String::from_utf8_lossy(&said).trim());
                }
                Err(e)
            }
        }
    }

    fn answer(&mut self, version: &str, timeout: Duration) -> Result<()> {
        let until = Instant::now() + timeout;
        loop {
            match self.lines.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(line) => {
                    if let Some(v) = line.strip_prefix(READY) {
                        if v.trim() != version {
                            bail!("安装包里的版本是 {}，不是 {version}", v.trim());
                        }
                        return Ok(());
                    }
                    if let Some(why) = line.strip_prefix(FAILED) {
                        bail!("{}", why.trim());
                    }
                }
                Err(RecvTimeoutError::Timeout) => bail!("新版本 {} 秒内没有准备好", timeout.as_secs()),
                // 标准输出关了：新版本退出了（等它真正结束，才知道退出码）
                Err(RecvTimeoutError::Disconnected) => {
                    let until = Instant::now() + Duration::from_secs(2);
                    let status = loop {
                        match self.child.try_wait().context("等待新版本结束")? {
                            Some(status) => break status,
                            None if Instant::now() >= until => bail!("新版本没有回应"),
                            None => std::thread::sleep(Duration::from_millis(20)),
                        }
                    };
                    bail!("新版本启动后就退出了（{status}）");
                }
            }
        }
    }
}

// ---------------- 新版本一侧 ----------------

/// 新版本已经能打开窗口、装上阻断规则：告诉旧版本，等它退出（最多 `timeout`）。返回它是否退出了。
///
/// 之后标准输入、输出不再连着任何东西。
pub fn ready_and_wait(timeout: Duration) -> bool {
    say(&format!("{READY}{}", crate::update::CURRENT));
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        // 旧版本什么都不写，读到结尾就是它退出了
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
        let _ = tx.send(());
    });
    let gone = rx.recv_timeout(timeout).is_ok();
    detach_stdio();
    gone
}

/// 没能准备好：把原因告诉旧版本。调用之后应当退出。
pub fn report_failure(why: &str) {
    say(&format!("{FAILED}{}", why.replace(['\r', '\n'], " ")));
}

/// 旧版本可能已经不在了，写不进去时不当作错误（`println!` 会 panic）。
fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}").and_then(|()| out.flush());
}

/// 旧版本退出后管道断开，再往里写会出错（`println!`、`eprintln!` 会 panic）：换成空设备。
#[cfg(unix)]
fn detach_stdio() {
    use std::os::fd::AsRawFd;
    if let Ok(null) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/null") {
        for fd in 0..3 {
            // SAFETY: 两个都是打开着的描述符；dup2 让 fd 指向空设备
            unsafe { libc::dup2(null.as_raw_fd(), fd) };
        }
    }
}

#[cfg(windows)]
fn detach_stdio() {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
    // 没有标准输入输出（界面程序平时就是这样）：写入时什么也不发生
    for h in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        let _ = unsafe { SetStdHandle(h, HANDLE::default()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROLE: &str = "EG_TEST_HANDOVER_ROLE";

    /// 不是单独的测试：下面的测试把本测试程序再启动一次，只运行这一个，扮演新版本。
    #[test]
    fn child_process() {
        // 测试框架在前面写了半行「test … ...」；也看看别的输出影响不影响
        println!("别的内容");
        match std::env::var(ROLE).as_deref() {
            Ok("ready") => {
                let gone = ready_and_wait(Duration::from_secs(30));
                // 管道断开以后照样能写
                println!("旧版本已退出");
                eprintln!("旧版本已退出");
                let mark = std::env::var_os("EG_TEST_HANDOVER_MARK").unwrap();
                std::fs::write(mark, if gone { "接替" } else { "超时" }).unwrap();
            }
            Ok("failed") => report_failure("打不开窗口：\n没有显卡驱动"),
            Ok("crash") => {
                eprintln!("出错的细节");
                std::process::exit(3);
            }
            Ok("hang") => std::thread::sleep(Duration::from_secs(60)),
            _ => {}
        }
    }

    fn spawn(role: &str, mark: &std::path::Path) -> Successor {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["selfupdate::handover::tests::child_process", "--exact", "--nocapture", "--test-threads=1"]);
        cmd.env(ROLE, role).env("EG_TEST_HANDOVER_MARK", mark);
        Successor::spawn(cmd).unwrap()
    }

    fn mark(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("eg-handover-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    /// 新版本说准备好了以后一直等着，旧版本退出（管道关闭）后才接替。
    #[test]
    fn takes_over_only_after_the_old_one_is_gone() {
        let m = mark("ready");
        let ready = spawn("ready", &m).wait_ready(crate::update::CURRENT, Duration::from_secs(30)).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert!(!m.exists(), "旧版本还在，不能开始");
        let Ready { _child: mut child } = ready;
        // 旧版本退出：它这边的管道全部关闭
        drop((child.stdin.take(), child.stdout.take()));
        assert!(child.wait().unwrap().success());
        assert_eq!(std::fs::read_to_string(&m).unwrap(), "接替");
        let _ = std::fs::remove_file(&m);
    }

    #[test]
    fn failures_are_reported_to_the_old_version() {
        let m = mark("failed");
        let wait = |role: &str, version: &str, secs: u64| {
            let r = spawn(role, &m).wait_ready(version, Duration::from_secs(secs));
            format!("{:#}", r.err().expect("应当失败"))
        };
        let v = crate::update::CURRENT;
        assert_eq!(wait("failed", v, 30), "打不开窗口： 没有显卡驱动");
        let e = wait("crash", v, 30);
        assert!(e.contains("退出了") && e.contains('3'), "{e}");
        assert!(wait("hang", v, 1).contains("1 秒内没有准备好"));
        assert!(wait("ready", "99.0.0", 30).contains("不是 99.0.0"));
        assert!(!m.exists(), "没被接受的新版本不能开始工作");
        let mut cmd = Command::new(std::env::temp_dir().join("eg-no-such-program"));
        cmd.arg(ARG);
        assert!(Successor::spawn(cmd).is_err());
    }
}
