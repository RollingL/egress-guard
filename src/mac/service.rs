//! macOS 后台服务（LaunchDaemon）与登录项（LaunchAgent）。
//!
//! - 后台服务以 root 运行引擎（pf 需要 root），界面以普通用户运行，二者经本地套接字通信。
//! - 套接字由 launchd 创建（`Sockets`），界面连接时服务会被按需拉起；
//!   「退出」时服务正常退出（退出码 0，`KeepAlive.SuccessfulExit = false` 不会重启），
//!   崩溃时由 launchd 重启。`RunAtLoad` 对应「开机/登录自动启动」。
//! - 安装、卸载需要管理员密码：界面通过 osascript 以管理员权限运行 `egress-guard service install`。

use std::os::fd::FromRawFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use super::paths::{self, DAEMON_LABEL, DAEMON_PLIST, LOG_FILE, SOCKET, SUPPORT_DIR};

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn bool_tag(b: bool) -> &'static str {
    if b { "<true/>" } else { "<false/>" }
}

/// 后台服务的 plist。
pub fn daemon_plist(bin: &Path, run_at_load: bool) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{DAEMON_LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{bin}</string>
		<string>daemon</string>
	</array>
	<key>RunAtLoad</key>
	{run}
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>Sockets</key>
	<dict>
		<key>Listeners</key>
		<dict>
			<key>SockPathName</key>
			<string>{SOCKET}</string>
			<key>SockPathMode</key>
			<integer>438</integer>
		</dict>
	</dict>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>StandardErrorPath</key>
	<string>/Library/Logs/egress-guard.stderr.log</string>
</dict>
</plist>
"#,
        bin = xml_escape(&bin.to_string_lossy()),
        run = bool_tag(run_at_load),
    )
}

/// 当前用户登录时启动界面的 LaunchAgent plist：运行 `launcher`（见 [`gui_launcher_script`]）。
pub fn gui_agent_plist(launcher: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{label}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{launcher}</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
"#,
        label = paths::GUI_LABEL,
        launcher = xml_escape(&launcher.to_string_lossy()),
    )
}

/// 登录项运行的小脚本：在菜单栏启动 `exe`。
///
/// 登录项不直接指向 .app 里的程序：没有开发者签名时，macOS 的「后台项目管理」按程序文件本身识别登录项，
/// 程序每次更新都会变，系统就当成一个新的后台项目，更新后的下一次登录都会弹「可在后台运行」的通知。
/// 这个脚本只在 .app 的位置变了时才改写，内容与版本无关，更新后系统看到的登录项不变，也就不再提醒。
/// 脚本文件名就是通知和「登录项」设置里显示的名字。内容一旦改动，已有用户都会再收到一次通知，所以不要随意修改。
pub fn gui_launcher_script(exe: &Path) -> String {
    format!("#!/bin/sh\nexec {} --minimized\n", shell_quote(&exe.to_string_lossy()))
}

/// 小脚本启动的程序（见 [`gui_launcher_script`]）；不是本程序写的内容时为 None。
fn launcher_exe(script: &str) -> Option<PathBuf> {
    let quoted = script.strip_prefix("#!/bin/sh\nexec '")?.strip_suffix("' --minimized\n")?;
    Some(quoted.replace("'\\''", "'").into())
}

/// 从本程序写的 LaunchAgent plist 里取出 ProgramArguments 的第一项。
fn plist_program(plist: &str) -> Option<String> {
    let rest = plist.split("<key>ProgramArguments</key>").nth(1)?;
    let start = rest.find("<string>")? + "<string>".len();
    let len = rest[start..].find("</string>")?;
    let s = &rest[start..start + len];
    Some(s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&"))
}

/// 内容不同时才写入（文件不变，系统就不会认为登录项改过）。
fn write_if_changed(path: &Path, text: &str, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::read_to_string(path).is_ok_and(|old| old == text) {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("无法创建 {}", dir.display()))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).with_context(|| format!("无法写入 {}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path).with_context(|| format!("无法写入 {}", path.display()))
}

fn write_login_item(plist: &Path, launcher: &Path, exe: &Path) -> Result<()> {
    write_if_changed(launcher, &gui_launcher_script(exe), 0o755)?;
    write_if_changed(plist, &gui_agent_plist(launcher), 0o644)
}

fn remove_login_item(plist: &Path, launcher: &Path) -> Result<()> {
    for p in [plist, launcher] {
        match std::fs::remove_file(p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("无法删除 {}", p.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// 核对已有的登录项，需要时更新（`current`：正在运行的界面程序）。返回做了什么，没有改动时为 None。
/// - 旧版本的登录项直接指向 .app 里的程序：改为指向小脚本，脚本启动的仍是原来那个程序；
/// - 登录项启动的程序已经不在了（.app 换了位置），或者小脚本被删了：改为启动 `current`。
///   另一份 .app 还在时不改：用户可能特意留着两份，登录时启动的仍是原来那份。
///
/// 改动后的下一次登录，macOS 会再提醒一次「可在后台运行」。
fn refresh_login_item_at(plist: &Path, launcher: &Path, current: &Path) -> Result<Option<&'static str>> {
    let Ok(text) = std::fs::read_to_string(plist) else { return Ok(None) };
    let Some(program) = plist_program(&text) else { return Ok(None) };
    let direct = Path::new(&program) != launcher;
    let exe = if direct {
        PathBuf::from(program)
    } else {
        match std::fs::read_to_string(launcher) {
            Ok(script) => match launcher_exe(&script) {
                Some(exe) => exe,
                None => return Ok(None),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PathBuf::new(),
            Err(e) => return Err(e).with_context(|| format!("无法读取 {}", launcher.display())),
        }
    };
    // 正在运行的这份在系统的临时位置（没移动过的下载文件）时不能写进登录项，它下次就不在那里了
    if crate::file_gone(&exe) && !translocated(current) {
        write_login_item(plist, launcher, current)?;
        return Ok(Some("原来的程序已经不在，改为启动当前这个程序"));
    }
    if direct {
        write_login_item(plist, launcher, &exe)?;
        return Ok(Some("改为通过小脚本启动"));
    }
    Ok(None)
}

/// 程序是不是在 macOS 给没移动过的下载文件用的临时位置运行（App Translocation）。
pub fn translocated(exe: &Path) -> bool {
    exe.to_string_lossy().contains("/AppTranslocation/")
}

pub fn is_installed() -> bool {
    Path::new(DAEMON_PLIST).exists()
}

/// 已安装服务的 plist 里 RunAtLoad 是否开启。
pub fn run_at_load() -> bool {
    std::fs::read_to_string(DAEMON_PLIST)
        .map(|t| {
            t.split("<key>RunAtLoad</key>").nth(1).is_some_and(|rest| rest.trim_start().starts_with("<true/>"))
        })
        .unwrap_or(false)
}

fn require_root() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("需要 root 权限（sudo）");
    }
    Ok(())
}

fn launchctl(args: &[&str]) -> Result<()> {
    let out = Command::new("/bin/launchctl").args(args).output().context("无法运行 launchctl")?;
    if !out.status.success() {
        bail!(
            "launchctl {} 失败: {}{}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// 写入 root 拥有的文件（后台服务的 plist）：内容、权限都没变时不动它；否则先写到同目录下唯一的临时文件、
/// 落盘之后再改名替换。中途断电不会留下写了一半的 plist（launchd 读不了，开机就没有保护），
/// 安装和服务自己改「开机自动启动」同时写时也不会互相踩到对方的临时文件。
fn write_root_file(path: &Path, text: &str, mode: u32) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    let same = std::fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o7777 == mode)
        && std::fs::read_to_string(path).is_ok_and(|old| old == text);
    if same {
        return Ok(());
    }
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.{}.{}.tmp", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    fn write_synced(tmp: &Path, text: &str, mode: u32) -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW).open(tmp)?;
        f.write_all(text.as_bytes())?;
        // 创建时的权限受 umask 影响，这里按要求设好
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.sync_all()
    }
    let r = write_synced(&tmp, text, mode)
        .with_context(|| format!("无法写入 {}", tmp.display()))
        .and_then(|()| std::fs::rename(&tmp, path).with_context(|| format!("无法写入 {}", path.display())));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return r;
    }
    // 改名也要落盘
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// 安装（或更新）后台服务并启动。需要 root。
///
/// `src_bin` 是 .app 包里的命令行程序；会被复制到 `/Library/Application Support/EgressGuard/bin/`。
pub fn install(src_bin: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    require_root()?;
    let bin = paths::daemon_bin();
    let dir = bin.parent().context("服务程序目录")?;
    std::fs::create_dir_all(dir).with_context(|| format!("无法创建 {}", dir.display()))?;
    // root 运行的程序放在这里，目录必须只有 root 能写
    for d in [Path::new(SUPPORT_DIR), dir] {
        std::os::unix::fs::chown(d, Some(0), Some(0)).with_context(|| format!("无法设置 {} 的所有者", d.display()))?;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755))?;
    }
    if src_bin != bin {
        let tmp = bin.with_extension("new");
        copy_root_owned(src_bin, &tmp)?;
        std::fs::rename(&tmp, &bin)?;
    }
    // 程序由 root 运行，必须只有 root 能改：旧版本装出来的文件归普通用户所有，这里一并改正
    std::os::unix::fs::chown(&bin, Some(0), Some(0)).with_context(|| format!("无法设置 {} 的所有者", bin.display()))?;
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755))?;
    // 重新安装时保留原来的「自动启动」设置；首次安装默认关闭（与界面的开关一致，开启后才开机自动保护）
    let run = is_installed() && run_at_load();
    // 先停止旧服务（它收到 SIGTERM 后会清空自己的规则）
    let target = format!("system/{DAEMON_LABEL}");
    let _ = launchctl(&["bootout", &target]);
    write_root_file(Path::new(DAEMON_PLIST), &daemon_plist(&bin, run), 0o644)?;

    // bootout 是异步的，刚停掉时 bootstrap 可能报 "Input/output error"，稍等重试
    let mut last = Ok(());
    for _ in 0..20 {
        last = launchctl(&["bootstrap", "system", DAEMON_PLIST]);
        if last.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    last?;
    // 立即启动一次（RunAtLoad 关闭时也让保护马上生效）；没能启动要告诉调用者
    launchctl(&["kickstart", &target]).context("后台服务已安装，但没能启动")?;
    println!("后台服务已安装：{}", bin.display());
    Ok(())
}

/// 把 `src` 的内容复制成一个新文件 `dst`，归 root:wheel 所有、权限 0755。
///
/// 不能用 `std::fs::copy`：它在 macOS 上用 clonefile，以 root 运行时会把源文件的所有者、ACL 和扩展属性
/// 一起复制过来。.app 里的程序归普通用户所有，复制出来的服务程序也就归普通用户所有，
/// 任何以该用户身份运行的程序都能替换这个由 root 运行的程序，从而拿到 root 权限。
/// 这里只复制内容：新文件由 root 创建，不带隔离属性（从网上下载的 .app 带有 com.apple.quarantine）。
fn copy_root_owned(src: &Path, dst: &Path) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    match std::fs::remove_file(dst) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("无法删除 {}", dst.display()));
        }
        _ => {}
    }
    let mut from = std::fs::File::open(src).with_context(|| format!("无法读取 {}", src.display()))?;
    let mut to = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(dst)
        .with_context(|| format!("无法创建 {}", dst.display()))?;
    std::io::copy(&mut from, &mut to).with_context(|| format!("无法复制 {}", src.display()))?;
    std::os::unix::fs::fchown(&to, Some(0), Some(0)).with_context(|| format!("无法设置 {} 的所有者", dst.display()))?;
    to.set_permissions(std::fs::Permissions::from_mode(0o755))?;
    to.sync_all()?;
    Ok(())
}

/// 卸载后台服务（保留配置文件）。需要 root。
///
/// 先确认服务已经卸载、并取得 pf 锚点的独占锁，之后才删除文件、清空规则（见 [`crate::uninstall`]）。
pub fn uninstall() -> Result<()> {
    require_root()?;
    crate::uninstall::uninstall(&mut MacOps)?;
    println!("后台服务已卸载；配置保留在 {SUPPORT_DIR}，日志在 {LOG_FILE}");
    Ok(())
}

struct MacOps;

/// `launchctl print` 找不到服务时的退出码。
const LAUNCHCTL_NOT_FOUND: i32 = 113;

impl crate::uninstall::Ops for MacOps {
    type Lock = std::fs::File;

    fn bootout(&mut self) -> Result<()> {
        // 没有加载时 bootout 也会失败：以之后查询到的状态为准
        launchctl(&["bootout", &format!("system/{DAEMON_LABEL}")])
    }

    fn state(&mut self) -> crate::uninstall::ServiceState {
        use crate::uninstall::ServiceState;
        let out = Command::new("/bin/launchctl").args(["print", &format!("system/{DAEMON_LABEL}")]).output();
        match out {
            Ok(o) if o.status.success() => ServiceState::Loaded,
            Ok(o) => {
                let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
                if o.status.code() == Some(LAUNCHCTL_NOT_FOUND) || text.contains("Could not find service") {
                    ServiceState::NotLoaded
                } else {
                    ServiceState::Unknown(format!("launchctl print 失败（{}）：{}", o.status, text.trim()))
                }
            }
            Err(e) => ServiceState::Unknown(format!("无法运行 launchctl：{e}")),
        }
    }

    fn wait(&mut self) {
        // bootout 是异步的，稍等
        std::thread::sleep(std::time::Duration::from_millis(250));
    }

    fn lock_anchor(&mut self) -> Result<Option<std::fs::File>> {
        super::pf::try_lock()
    }

    fn flush_anchor(&mut self) -> Result<()> {
        super::pf::flush_anchor()
    }

    fn remove(&mut self, item: crate::uninstall::Item) -> Result<()> {
        use crate::uninstall::Item;
        let (path, dir) = match item {
            Item::Plist => (PathBuf::from(DAEMON_PLIST), false),
            Item::BinDir => (paths::daemon_bin().parent().context("服务程序目录")?.to_path_buf(), true),
            Item::Socket => (PathBuf::from(SOCKET), false),
            Item::RunMarker => (crate::filterfeed::run_marker(Path::new(SOCKET)), false),
        };
        let r = if dir { std::fs::remove_dir_all(&path) } else { std::fs::remove_file(&path) };
        match r {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => bail!("无法删除 {}：{e}", path.display()),
            _ => Ok(()),
        }
    }
}

/// 修改「开机自动启动」（服务自己以 root 调用）。下次开机生效；当前运行状态不受影响。
pub fn set_run_at_load(on: bool) -> Result<()> {
    require_root()?;
    if !is_installed() {
        bail!("后台服务未安装");
    }
    write_root_file(Path::new(DAEMON_PLIST), &daemon_plist(&paths::daemon_bin(), on), 0o644)
}

/// 取得 launchd 为服务创建的监听套接字；不是由 launchd 启动时返回 None。
pub fn launchd_listener() -> Result<Option<UnixListener>> {
    extern "C" {
        fn launch_activate_socket(name: *const libc::c_char, fds: *mut *mut libc::c_int, cnt: *mut libc::size_t) -> libc::c_int;
    }
    let mut fds: *mut libc::c_int = std::ptr::null_mut();
    let mut cnt: libc::size_t = 0;
    let r = unsafe { launch_activate_socket(c"Listeners".as_ptr(), &mut fds, &mut cnt) };
    if r != 0 {
        // ESRCH：不是由 launchd 管理；ENOENT：plist 里没有这个套接字
        if r == libc::ESRCH || r == libc::ENOENT {
            return Ok(None);
        }
        bail!("launch_activate_socket 失败: {}", std::io::Error::from_raw_os_error(r));
    }
    let list = unsafe { std::slice::from_raw_parts(fds, cnt) }.to_vec();
    unsafe { libc::free(fds.cast()) };
    let mut it = list.into_iter();
    let first = it.next().context("launchd 没有提供套接字")?;
    for extra in it {
        unsafe { libc::close(extra) };
    }
    // launchd 给的描述符没有 FD_CLOEXEC：不设的话 pfctl、以 nobody 运行的检测子进程都会继承这个监听套接字，
    // 能替服务接受界面和网络扩展的连接
    unsafe { libc::fcntl(first, libc::F_SETFD, libc::FD_CLOEXEC) };
    Ok(Some(unsafe { UnixListener::from_raw_fd(first) }))
}

// ---------------- 界面一侧（普通用户） ----------------

/// 界面登录项是否已开启。
pub fn login_item_enabled() -> bool {
    paths::gui_agent_plist().is_some_and(|p| p.exists())
}

/// 开启或关闭「登录时在菜单栏启动界面」（登录项运行 [`gui_launcher_script`]，由它启动 `exe`）。
pub fn set_login_item(on: bool, exe: &Path) -> Result<()> {
    let plist = paths::gui_agent_plist().context("无法确定用户主目录")?;
    let launcher = paths::gui_launcher().context("无法确定用户主目录")?;
    if on {
        write_login_item(&plist, &launcher, exe)
    } else {
        remove_login_item(&plist, &launcher)
    }
}

/// 界面启动时调用：核对登录项，见 [`refresh_login_item_at`]。
pub fn refresh_login_item() {
    let (Some(plist), Some(launcher)) = (paths::gui_agent_plist(), paths::gui_launcher()) else { return };
    let r = std::env::current_exe().context("无法确定程序路径").and_then(|exe| refresh_login_item_at(&plist, &launcher, &exe));
    match r {
        Ok(Some(what)) => log::info!("已更新登录项：{what}"),
        Ok(None) => {}
        Err(e) => log::warn!("无法更新登录项: {e:#}"),
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn applescript_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// 以管理员权限运行命令（弹出系统的密码对话框）。用户取消时返回错误"已取消"。
pub fn run_as_admin(args: &[&str], prompt: &str) -> Result<()> {
    let cmd: Vec<String> = args.iter().map(|a| shell_quote(a)).collect();
    let script = format!(
        "do shell script {} with prompt {} with administrator privileges",
        applescript_string(&cmd.join(" ")),
        applescript_string(prompt)
    );
    let out = Command::new("/usr/bin/osascript").arg("-e").arg(script).output().context("无法运行 osascript")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("-128") {
            bail!("已取消");
        }
        bail!("{}", err.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(shell_quote("/Applications/Egress Guard.app/x"), "'/Applications/Egress Guard.app/x'");
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
        assert_eq!(applescript_string("say \"hi\" \\"), "\"say \\\"hi\\\" \\\\\"");
    }

    #[test]
    fn plist_contents() {
        let p = daemon_plist(Path::new("/Library/Application Support/EgressGuard/bin/egress-guard"), false);
        assert!(p.contains("<string>daemon</string>"));
        assert!(p.contains("<key>RunAtLoad</key>\n\t<false/>"));
        assert!(p.contains("<integer>438</integer>"));
        let g = gui_agent_plist(Path::new("/Users/a&b/Library/Application Support/EgressGuard/Egress Guard"));
        assert!(g.contains("a&amp;b"));
        assert!(!g.contains("--minimized"), "参数在脚本里");
        assert_eq!(plist_program(&g).as_deref(), Some("/Users/a&b/Library/Application Support/EgressGuard/Egress Guard"));
    }

    #[test]
    fn launcher_script_quotes_path() {
        let s = gui_launcher_script(Path::new("/Applications/Tom's Egress Guard.app/Contents/MacOS/egress-guard-gui"));
        assert_eq!(s, "#!/bin/sh\nexec '/Applications/Tom'\\''s Egress Guard.app/Contents/MacOS/egress-guard-gui' --minimized\n");
        assert_eq!(launcher_exe(&s).unwrap(), Path::new("/Applications/Tom's Egress Guard.app/Contents/MacOS/egress-guard-gui"));
        assert_eq!(launcher_exe("#!/bin/sh\necho 用户自己改过\n"), None);
    }

    /// 0.9.12 及以前写的登录项。
    fn old_plist(exe: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\t<string>com.egressguard.gui</string>\n\
             \t<key>ProgramArguments</key>\n\t<array>\n\t\t<string>{}</string>\n\t\t<string>--minimized</string>\n\t</array>\n</dict>\n</plist>\n",
            xml_escape(exe)
        )
    }

    #[test]
    fn login_item_upgrade_and_stability() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("egress-guard-login-item-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let plist = dir.join("LaunchAgents/com.egressguard.gui.plist");
        let launcher = dir.join("Application Support/EgressGuard/Egress Guard");
        // 登录项启动的程序（文件名里带要转义的字符）和正在运行的程序
        let exe = dir.join("A&B \"Egress\" Guard.app/egress-guard-gui");
        let current = dir.join("Applications/Tom's Guard.app/egress-guard-gui");
        for p in [&exe, &current] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"x").unwrap();
        }
        let old_exe = exe.to_str().unwrap();
        let started = || launcher_exe(&std::fs::read_to_string(&launcher).unwrap()).unwrap();

        // 没有登录项：什么也不做
        assert_eq!(refresh_login_item_at(&plist, &launcher, &current).unwrap(), None);
        assert!(!launcher.exists());

        // 旧版本的登录项：改为通过脚本启动原来的程序
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        std::fs::write(&plist, old_plist(old_exe)).unwrap();
        assert!(refresh_login_item_at(&plist, &launcher, &current).unwrap().is_some());
        assert_eq!(std::fs::read_to_string(&plist).unwrap(), gui_agent_plist(&launcher));
        assert_eq!(std::fs::read_to_string(&launcher).unwrap(), gui_launcher_script(&exe));
        assert_eq!(std::fs::metadata(&launcher).unwrap().permissions().mode() & 0o777, 0o755);

        // 已经是新的，原来的程序也还在：不再改动，文件保持原样（修改时间不变）
        let before = (std::fs::metadata(&plist).unwrap().modified().unwrap(), std::fs::metadata(&launcher).unwrap().modified().unwrap());
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(refresh_login_item_at(&plist, &launcher, &current).unwrap(), None);
        write_login_item(&plist, &launcher, &exe).unwrap();
        let after = (std::fs::metadata(&plist).unwrap().modified().unwrap(), std::fs::metadata(&launcher).unwrap().modified().unwrap());
        assert_eq!(before, after);

        // 原来的程序不在了：改为启动正在运行的这份，只改脚本；这份在系统的临时位置时不改
        std::fs::remove_file(&exe).unwrap();
        let temp = Path::new("/private/var/folders/x/AppTranslocation/1/d/Egress Guard.app/Contents/MacOS/egress-guard-gui");
        assert_eq!(refresh_login_item_at(&plist, &launcher, temp).unwrap(), None);
        assert_eq!(started(), exe);
        assert!(refresh_login_item_at(&plist, &launcher, &current).unwrap().is_some());
        assert_eq!(started(), current);
        assert_eq!(std::fs::read_to_string(&plist).unwrap(), gui_agent_plist(&launcher));
        assert_eq!(refresh_login_item_at(&plist, &launcher, &current).unwrap(), None);
        // 旧版本的登录项，程序也不在了：一次改好
        std::fs::write(&plist, old_plist(old_exe)).unwrap();
        std::fs::remove_file(&launcher).unwrap();
        assert!(refresh_login_item_at(&plist, &launcher, &current).unwrap().is_some());
        assert_eq!((started(), std::fs::read_to_string(&plist).unwrap()), (current.clone(), gui_agent_plist(&launcher)));
        // 小脚本被删了：补上
        std::fs::remove_file(&launcher).unwrap();
        assert!(refresh_login_item_at(&plist, &launcher, &current).unwrap().is_some());
        assert_eq!(started(), current);

        // .app 换了位置：只改脚本
        write_login_item(&plist, &launcher, Path::new("/Applications/Egress Guard.app/Contents/MacOS/egress-guard-gui")).unwrap();
        assert!(std::fs::read_to_string(&launcher).unwrap().contains("'/Applications/Egress Guard.app/"));
        assert_eq!(std::fs::read_to_string(&plist).unwrap(), gui_agent_plist(&launcher));

        // 关闭：两个文件都删掉；再关一次也没问题
        remove_login_item(&plist, &launcher).unwrap();
        assert!(!plist.exists() && !launcher.exists());
        remove_login_item(&plist, &launcher).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
