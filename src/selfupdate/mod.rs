//! 一键更新：下载发布的安装包，核对后替换正在运行的这一份，启动新版本接替自己。
//!
//! 只在用户点了「更新」之后进行，分四步，前两步不动现有的程序：
//!
//! 1. 下载到内存，核对大小和 GitHub 记录的 SHA-256（[`download`]）；
//! 2. 解开放进程序旁边的临时文件夹 [`WORK_DIR`]。放在旁边而不是系统的临时文件夹：权限与程序所在的文件夹相同
//!    （能改这里的人本来就能改程序本身），又在同一个磁盘分区上，下一步改个名就换上了；
//! 3. 用改名换上新文件，旧的留在临时文件夹里（[`swap`]）；
//! 4. 启动新版本，等它说准备好了再退出（[`handover`]）。新版本起不来时换回旧文件，继续运行。
//!
//! 新版本接替之后删除临时文件夹（[`Install::clean`]），没有更新成时由旧版本删除（[`Install::abandon`]）。

pub mod download;
pub mod handover;
pub mod swap;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use handover::{Ready, Successor};
use swap::Item;

/// 放新文件和换下来的旧文件的文件夹，建在程序（macOS：.app）旁边。
pub const WORK_DIR: &str = ".egress-guard-update";

/// 安装包里界面程序的名字。
const GUI: &str = "egress-guard-gui";
/// 安装包里命令行程序的名字。
#[cfg(not(target_os = "macos"))]
const CLI: &str = "egress-guard";

/// 正在运行的这一份装在哪里。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Install {
    /// 界面程序，更新后从这里启动新版本。
    exe: PathBuf,
    /// 要整个换掉的 .app。
    #[cfg(target_os = "macos")]
    bundle: PathBuf,
    /// 程序（macOS：.app）所在的文件夹。
    dir: PathBuf,
}

impl Install {
    /// 找到正在运行的这一份；不能自动更新时返回原因。
    pub fn current() -> Result<Self> {
        Self::of(&std::env::current_exe().context("无法确定程序的位置")?)
    }

    #[cfg(not(target_os = "macos"))]
    fn of(exe: &Path) -> Result<Self> {
        let dir = exe.parent().context("无法确定程序所在的文件夹")?;
        Ok(Self { exe: exe.to_path_buf(), dir: dir.to_path_buf() })
    }

    #[cfg(target_os = "macos")]
    fn of(exe: &Path) -> Result<Self> {
        if crate::mac::service::translocated(exe) {
            bail!("请先把 Egress Guard 移到「应用程序」文件夹，从那里打开后再更新");
        }
        // 从别处的链接打开时，换掉的是它指向的那一份
        let exe = std::fs::canonicalize(exe).with_context(|| format!("无法读取 {}", exe.display()))?;
        // …/Egress Guard.app/Contents/MacOS/egress-guard-gui
        let bundle = exe
            .ancestors()
            .nth(3)
            .filter(|b| b.extension().is_some_and(|e| e == "app") && exe.starts_with(b.join("Contents/MacOS")))
            .context("不是从 .app 打开的")?;
        let dir = bundle.parent().context("无法确定应用所在的文件夹")?;
        Ok(Self { bundle: bundle.to_path_buf(), dir: dir.to_path_buf(), exe: exe.clone() })
    }

    fn work(&self) -> PathBuf {
        self.dir.join(WORK_DIR)
    }

    fn new_dir(&self) -> PathBuf {
        self.work().join("new")
    }

    fn old_dir(&self) -> PathBuf {
        self.work().join("old")
    }

    /// 建好空的临时文件夹。放在下载之前：没有写入权限时马上就能告诉用户。
    pub fn prepare(&self) -> Result<()> {
        self.abandon()?;
        std::fs::create_dir_all(self.new_dir()).with_context(|| format!("无法写入 {}", self.dir.display()))
    }

    /// 更新没有进行下去：删除临时文件夹。换下来的旧文件没能全部换回去时留着它们，返回错误。
    pub fn abandon(&self) -> Result<()> {
        self.restore()?;
        gone(std::fs::remove_dir_all(self.new_dir()), &self.new_dir())?;
        // 里面还有东西的文件夹删不掉
        gone(std::fs::remove_dir(self.old_dir()), &self.old_dir())?;
        gone(std::fs::remove_dir(self.work()), &self.work())
    }

    /// 已经更新完（现在运行的就是换上的新版本）：删除临时文件夹，连同换下来的旧文件。没有时什么也不做。
    pub fn clean(&self) -> Result<()> {
        self.restore()?;
        gone(std::fs::remove_dir_all(self.work()), &self.work())
    }

    /// 换下来的旧文件，原来的位置空着的（例如换到一半断电）放回去。
    fn restore(&self) -> Result<()> {
        for old in std::fs::read_dir(self.old_dir()).into_iter().flatten().flatten() {
            let home = self.dir.join(old.file_name());
            if home.symlink_metadata().is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
                std::fs::rename(old.path(), &home).with_context(|| format!("无法恢复 {}", home.display()))?;
            }
        }
        Ok(())
    }

    /// 解开安装包，返回要换上的文件。不动现有的程序。
    pub fn unpack(&self, package: &[u8]) -> Result<Vec<Item>> {
        let new = self.new_dir();
        extract(package, &new).context("无法解开安装包")?;
        let items = self.items(&new)?;
        // 换上之前先确保写进了磁盘：换完马上断电，也不会留下内容不完整的程序
        sync_tree(&new).with_context(|| format!("无法写入 {}", new.display()))?;
        Ok(items)
    }

    /// 从安装包里挑出要换的文件。
    #[cfg(not(target_os = "macos"))]
    fn items(&self, new: &Path) -> Result<Vec<Item>> {
        let program = |name: &str| format!("{name}{}", std::env::consts::EXE_SUFFIX);
        let (gui, cli) = (program(GUI), program(CLI));
        if !new.join(&gui).is_file() {
            bail!("安装包里没有 {gui}");
        }
        let mut names = std::fs::read_dir(new)?.map(|e| Ok(e?.file_name())).collect::<std::io::Result<Vec<_>>>()?;
        names.sort();
        let mut items = Vec::new();
        for name in names {
            let it = Item { new: new.join(&name), dst: self.dir.join(&name) };
            let replace = match name.to_str() {
                Some(n) if n == gui => false,
                // 用户可能只留下了界面程序
                Some(n) if n == cli => it.dst.exists(),
                // 文件夹里同名的文件可能是用户自己的：第一行一样才当作是本程序的
                Some("README.md" | "config.example.toml") => same_first_line(&it.new, &it.dst),
                // 现在的安装包里没有别的。以后的版本要是多带了文件（例如 DLL），也要放好，否则它打不开
                _ => true,
            };
            if replace {
                items.push(it);
            }
        }
        // 界面程序最后换：前面出错时它还没有动。它可能被改过名，换到正在运行的这个位置
        items.push(Item { new: new.join(gui), dst: self.exe.clone() });
        Ok(items)
    }

    #[cfg(target_os = "macos")]
    fn items(&self, new: &Path) -> Result<Vec<Item>> {
        let app = std::fs::read_dir(new)?
            .filter_map(|e| Some(e.ok()?.path()))
            .find(|p| p.extension().is_some_and(|e| e == "app"))
            .context("安装包里没有应用")?;
        if !app.join("Contents/MacOS").join(GUI).is_file() {
            bail!("安装包里的应用不完整");
        }
        // 用自己的开发者证书签名的（按应用断网需要）：换成没有这个签名的安装包，网络扩展就不能用了
        let team = team_id(&self.bundle)?;
        if team.is_some() && team_id(&app)? != team {
            bail!("正在使用的是用开发者证书签名的版本，发布的安装包没有这个签名，需要自己重新打包");
        }
        Ok(vec![Item { new: app, dst: self.bundle.clone() }])
    }

    /// 换上新版本并启动它（带上 `args`），等它准备好接替。
    ///
    /// 成功后本进程应当尽快退出：新版本等着这个。失败时已经换回原来的文件，返回原因。
    pub fn switch(&self, items: &[Item], version: &str, args: &[OsString], timeout: Duration) -> Result<Ready> {
        let swapped = swap::swap(items, &self.old_dir())?;
        log::info!("已换上 {version}，启动新版本");
        let mut cmd = Command::new(&self.exe);
        cmd.arg(handover::ARG).arg(crate::update::CURRENT).args(args);
        match Successor::spawn(cmd).and_then(|s| s.wait_ready(version, timeout)) {
            Ok(ready) => Ok(ready),
            Err(e) => {
                swapped.undo().with_context(|| format!("{e:#}"))?;
                log::warn!("新版本没能启动，已换回原来的文件：{e:#}");
                Err(e)
            }
        }
    }
}

/// 删除的结果：本来就没有也算删掉了。
fn gone(removed: std::io::Result<()>, what: &Path) -> Result<()> {
    match removed {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("无法删除 {}", what.display())),
        _ => Ok(()),
    }
}

/// 两个文件的第一行一样。
#[cfg(not(target_os = "macos"))]
fn same_first_line(a: &Path, b: &Path) -> bool {
    use std::io::BufRead;
    let first = |p: &Path| -> std::io::Result<Vec<u8>> {
        let mut line = Vec::new();
        std::io::BufReader::new(std::fs::File::open(p)?).read_until(b'\n', &mut line)?;
        Ok(line.trim_ascii().to_vec())
    };
    matches!((first(a), first(b)), (Ok(a), Ok(b)) if a == b && !a.is_empty())
}

#[cfg(not(target_os = "macos"))]
fn extract(package: &[u8], into: &Path) -> Result<()> {
    zip::ZipArchive::new(std::io::Cursor::new(package))?.extract(into)?;
    Ok(())
}

/// 用系统的 ditto 解开（安装包也是它打的）：保留签名、可执行权限和符号链接。
#[cfg(target_os = "macos")]
fn extract(package: &[u8], into: &Path) -> Result<()> {
    let zip = into.join("package.zip");
    std::fs::write(&zip, package).with_context(|| format!("无法写入 {}", zip.display()))?;
    let out = Command::new("/usr/bin/ditto").args(["-x", "-k"]).arg(&zip).arg(into).output().context("无法运行 ditto")?;
    let _ = std::fs::remove_file(&zip);
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// 签名用的开发者团队 ID；没有用开发者证书签名（ad-hoc）时为 None。
#[cfg(target_os = "macos")]
fn team_id(app: &Path) -> Result<Option<String>> {
    let out = Command::new("/usr/bin/codesign").arg("-dv").arg(app).output().context("无法运行 codesign")?;
    let text = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && !text.contains("not signed at all") {
        bail!("无法读取 {} 的签名：{}", app.display(), text.trim());
    }
    Ok(text.lines().find_map(|l| l.strip_prefix("TeamIdentifier=")).filter(|t| *t != "not set").map(str::to_owned))
}

/// 把文件夹里的全部文件写进磁盘。
fn sync_tree(dir: &Path) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let kind = e.file_type()?;
        if kind.is_dir() {
            sync_tree(&e.path())?;
        } else if kind.is_file() {
            // Windows 上要能写才能同步
            std::fs::OpenOptions::new().read(true).write(cfg!(windows)).open(e.path())?.sync_all()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// 一份装好的程序，文件内容都是「旧」。测试结束时删掉。
    struct Fixture {
        dir: PathBuf,
        install: Install,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    impl Fixture {
        #[cfg(not(target_os = "macos"))]
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("eg-install-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            // 界面程序被用户改过名
            let exe = dir.join(format!("我的 Egress{}", std::env::consts::EXE_SUFFIX));
            fs::write(&exe, "旧").unwrap();
            fs::write(dir.join(cli()), "旧").unwrap();
            fs::write(dir.join("README.md"), "# egress-guard\r\n旧").unwrap();
            fs::write(dir.join("config.example.toml"), "# 我自己写的\n旧").unwrap();
            fs::write(dir.join("config.toml"), "用户的配置").unwrap();
            Self { install: Install::of(&exe).unwrap(), dir }
        }

        #[cfg(target_os = "macos")]
        fn new(name: &str) -> Self {
            // /var 是链接，Install 里是实际位置
            let dir = fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("eg-install-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            app(&dir.join("My Egress.app"), "旧");
            let exe = dir.join("My Egress.app/Contents/MacOS/egress-guard-gui");
            Self { install: Install::of(&exe).unwrap(), dir }
        }

        fn gui(&self) -> String {
            fs::read_to_string(&self.install.exe).unwrap()
        }

        fn names(&self) -> Vec<String> {
            let mut v: Vec<String> =
                fs::read_dir(&self.dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
            v.sort();
            v
        }

        fn unpacked(&self, gui: &str) -> Vec<Item> {
            self.install.prepare().unwrap();
            self.install.unpack(&package(gui)).unwrap()
        }

        /// 刚写好的脚本偶尔会因为别的测试线程正在启动程序而「Text file busy」：再试一次。
        #[cfg(unix)]
        fn switch(&self, items: &[Item], version: &str) -> Result<Ready> {
            loop {
                match self.install.switch(items, version, &["--minimized".into()], Duration::from_secs(20)) {
                    Err(e) if format!("{e:#}").contains("os error 26") => std::thread::sleep(Duration::from_millis(50)),
                    r => return r,
                }
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn cli() -> String {
        format!("egress-guard{}", std::env::consts::EXE_SUFFIX)
    }

    #[cfg(target_os = "macos")]
    fn app(at: &Path, gui: &str) {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(at.join("Contents/MacOS")).unwrap();
        let exe = at.join("Contents/MacOS/egress-guard-gui");
        fs::write(&exe, gui).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        let plist = "<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>egress-guard-gui</string>\
            <key>CFBundleIdentifier</key><string>com.egressguard.test</string></dict></plist>";
        fs::write(at.join("Contents/Info.plist"), plist).unwrap();
    }

    /// 发布的安装包的样子，界面程序的内容是 `gui`。
    #[cfg(not(target_os = "macos"))]
    fn package(gui: &str) -> Vec<u8> {
        use std::io::Write;
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let program = zip::write::SimpleFileOptions::default().unix_permissions(0o755);
        for (name, text) in [
            (format!("egress-guard-gui{}", std::env::consts::EXE_SUFFIX), gui),
            (cli(), "新"),
            ("README.md".into(), "# egress-guard\n新"),
            ("config.example.toml".into(), "# egress-guard 配置示例\n新"),
            ("以后才有的.dll".into(), "新"),
        ] {
            z.start_file(name, program).unwrap();
            z.write_all(text.as_bytes()).unwrap();
        }
        z.finish().unwrap().into_inner()
    }

    #[cfg(target_os = "macos")]
    fn package(gui: &str) -> Vec<u8> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("eg-package-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        app(&dir.join("Egress Guard.app"), gui);
        let zip = dir.join("p.zip");
        let ok = Command::new("/usr/bin/ditto").args(["-c", "-k", "--keepParent"]).arg(dir.join("Egress Guard.app")).arg(&zip).status();
        assert!(ok.unwrap().success());
        let data = fs::read(&zip).unwrap();
        let _ = fs::remove_dir_all(&dir);
        data
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn replaces_only_its_own_files() {
        let f = Fixture::new("files");
        let before = f.names();
        let items = f.unpacked("新");
        assert_eq!(f.gui(), "旧", "解开时不动现有的程序");
        let dst: Vec<_> = items.iter().map(|i| i.dst.file_name().unwrap().to_string_lossy().into_owned()).collect();
        // 示例配置是用户自己的（第一行不同），不换；界面程序最后换，保留用户起的名字
        let gui = format!("我的 Egress{}", std::env::consts::EXE_SUFFIX);
        assert_eq!(dst, ["README.md".into(), cli(), "以后才有的.dll".into(), gui]);
        // 用户删掉了命令行程序：不再加回来
        fs::remove_file(f.dir.join(cli())).unwrap();
        assert_eq!(f.unpacked("新").len(), 3);
        fs::write(f.dir.join(cli()), "旧").unwrap();
        f.install.abandon().unwrap();
        assert_eq!(f.names(), before);
        assert!(f.install.clean().is_ok(), "没有临时文件夹时什么也不做");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn replaces_the_whole_app() {
        let f = Fixture::new("files");
        let items = f.unpacked("新");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].dst, f.dir.join("My Egress.app"), "保留用户起的名字");
        assert_eq!(f.gui(), "旧", "解开时不动现有的程序");
        f.install.abandon().unwrap();
        assert_eq!(f.names(), ["My Egress.app"]);
        // 不在 .app 里、在系统给下载文件用的临时位置：不能更新
        assert!(Install::of(&std::env::current_exe().unwrap()).is_err());
        let e = Install::of(Path::new("/private/var/folders/x/AppTranslocation/1/d/A.app/Contents/MacOS/egress-guard-gui"));
        assert!(format!("{:#}", e.unwrap_err()).contains("应用程序"));
    }

    #[test]
    fn broken_packages_are_refused() {
        let f = Fixture::new("broken");
        f.install.prepare().unwrap();
        assert!(f.install.unpack(b"not a zip").is_err());
        assert_eq!(f.gui(), "旧");
    }

    /// 旧文件没能放回去（例如换到一半断电）：清理时放回去，不会删掉。
    #[test]
    fn old_files_are_never_lost() {
        let f = Fixture::new("left");
        // 程序（macOS：.app）换下来以后
        let home = f.install.exe.ancestors().find(|p| p.parent() == Some(&f.dir)).unwrap().to_path_buf();
        let old = f.install.old_dir().join(home.file_name().unwrap());
        let cleaners: [fn(&Install) -> Result<()>; 2] = [Install::clean, Install::abandon];
        for clean in cleaners {
            f.install.prepare().unwrap();
            fs::create_dir_all(f.install.old_dir()).unwrap();
            fs::rename(&home, &old).unwrap();
            clean(&f.install).unwrap();
            assert_eq!(f.gui(), "旧");
            assert!(!f.install.work().exists());
        }
        // 原来的位置上是没能挪走的新文件：更新没成功时留着旧的，也不能接着再更新一次；新版本运行起来以后才删
        fs::create_dir_all(&old).unwrap();
        assert!(f.install.abandon().is_err());
        assert!(f.install.prepare().is_err());
        assert!(old.exists());
        f.install.clean().unwrap();
        assert!(!f.install.work().exists());
    }

    /// 新版本起不来：换回旧文件，返回原因。
    #[test]
    fn a_version_that_does_not_start_is_rolled_back() {
        let f = Fixture::new("rollback");
        let items = f.unpacked("这不是程序");
        let r = f.install.switch(&items, "9.9.9", &[], Duration::from_secs(20));
        assert!(r.is_err());
        assert_eq!(f.gui(), "旧");
        #[cfg(not(target_os = "macos"))]
        assert_eq!(fs::read_to_string(f.dir.join(cli())).unwrap(), "旧");
    }

    #[cfg(unix)]
    #[test]
    fn switches_to_a_version_that_reports_ready() {
        let f = Fixture::new("switch");
        // 启动后把收到的参数写下来，说准备好了，然后等旧版本退出
        let script = "#!/bin/sh\necho \"$@\" > \"$0.args\"\necho 'ready 9.9.9'\ncat > /dev/null\n";
        let items = f.unpacked(script);
        let ready = f.switch(&items, "9.9.9").unwrap();
        assert_eq!(f.gui(), script);
        let args = fs::read_to_string(format!("{}.args", f.install.exe.display())).unwrap();
        assert_eq!(args.trim(), format!("--handover {} --minimized", crate::update::CURRENT));
        drop(ready);
        f.install.clean().unwrap();
        assert_eq!(f.gui(), script);

        // 安装包里的版本不对：换回来
        let items = f.unpacked(&script.replace("9.9.9", "1.0.0"));
        let e = f.switch(&items, "9.9.9").err().expect("版本不对");
        assert!(format!("{e:#}").contains("1.0.0"), "{e:#}");
        assert_eq!(f.gui(), script);
    }
}
