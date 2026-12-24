//! 开机（登录）自启：用任务计划程序以最高权限启动界面程序，避免每次弹出 UAC。
//!
//! 任务记录程序和配置文件的绝对路径。查询、注册、删除都通过任务计划程序的 COM 接口：
//! 任务定义直接从内存提交，不经过临时文件，其他进程没有机会在注册前替换要注册的内容；
//! 也不用启动 schtasks（它的输出是系统代码页，中文系统上读不出出错原因）。

use std::ffi::c_void;
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use windows::core::{Interface, BSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, ERROR_FILE_NOT_FOUND, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, TokenUser, PSID, TOKEN_QUERY, TOKEN_USER};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::System::TaskScheduler::{
    IExecAction, IRegisteredTask, ITaskFolder, ITaskService, TaskScheduler, TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::System::Variant::VARIANT;

pub const TASK_NAME: &str = "egress-guard";

/// 任务的优先级。4–6 是普通优先级；不设时是 7，程序以「低于正常」的优先级运行，
/// 电脑忙的时候，网络变化后的检测和切断都要排在别的程序后面。
const PRIORITY: i32 = 4;

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// 开机自启是否开着：有这个任务，并且没有在任务计划程序里被停用。
pub fn is_enabled() -> bool {
    enabled_named(TASK_NAME).unwrap_or_else(|e| {
        log::warn!("无法查询开机自启任务：{e:#}");
        false
    })
}

fn enabled_named(name: &str) -> Result<bool> {
    with_tasks(|folder| match find(folder, name)? {
        Some(task) => Ok(unsafe { task.Enabled()? }.as_bool()),
        None => Ok(false),
    })
}

/// 按名字取任务；没有这个任务时为 None。
fn find(folder: &ITaskFolder, name: &str) -> Result<Option<IRegisteredTask>> {
    match unsafe { folder.GetTask(&BSTR::from(name)) } {
        Ok(task) => Ok(Some(task)),
        Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(None),
        Err(e) => Err(anyhow!("读取计划任务失败：{e}")),
    }
}

/// 某个 SID 的字符串形式
unsafe fn sid_string(sid: PSID) -> Result<String> {
    let mut s = PWSTR::null();
    unsafe {
        ConvertSidToStringSidW(sid, &mut s).context("无法读取账户 SID")?;
        let out = s.to_string().unwrap_or_default();
        LocalFree(Some(HLOCAL(s.0 as *mut c_void)));
        Ok(out)
    }
}

/// 当前进程的账户 SID（不读环境变量）
fn current_user_sid() -> Result<String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .context("无法读取当前账户")?;
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        let r = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            len,
            &mut len,
        );
        let _ = CloseHandle(token);
        r.context("无法读取当前账户")?;
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        sid_string(tu.User.Sid)
    }
}

/// 命令行参数里的一个路径（Windows 路径不会含双引号，也不会以反斜杠结尾的文件名）
fn quote_arg(p: &Path) -> String {
    format!("\"{}\"", p.display())
}

/// 注册登录时启动的计划任务（不限运行时长、使用电池时也运行）。`config` 写入任务参数，登录后加载同一份配置。
pub fn enable(exe: &Path, config: &Path) -> Result<()> {
    enable_named(TASK_NAME, exe, config)
}

fn enable_named(name: &str, exe: &Path, config: &Path) -> Result<()> {
    let exe = std::path::absolute(exe).context("无法确定程序路径")?;
    let dir = exe.parent().context("无法确定程序目录")?.to_path_buf();
    let config = std::path::absolute(config).context("无法确定配置文件路径")?;
    let args = format!("--minimized --config {}", quote_arg(&config));
    register(name, &task_xml(&current_user_sid()?, &exe, &args, &dir))
}

fn register(name: &str, xml: &str) -> Result<()> {
    with_tasks(|folder| unsafe {
        let empty = VARIANT::default();
        folder
            .RegisterTask(
                &BSTR::from(name),
                &BSTR::from(xml),
                TASK_CREATE_OR_UPDATE.0,
                &empty,
                &empty,
                TASK_LOGON_INTERACTIVE_TOKEN,
                &empty,
            )
            .map(|_| ())
            .map_err(|e| anyhow!("创建计划任务失败：{e}"))
    })
}

/// 任务定义（XML）。
fn task_xml(user: &str, exe: &Path, args: &str, dir: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>egress-guard：按出口 IP 控制应用联网</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>{PRIORITY}</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{exe}</Command><Arguments>{args}</Arguments><WorkingDirectory>{dir}</WorkingDirectory></Exec></Actions>
</Task>
"#,
        user = xml_escape(user),
        exe = xml_escape(&exe.to_string_lossy()),
        args = xml_escape(args),
        dir = xml_escape(&dir.to_string_lossy()),
    )
}

/// 在独立线程里初始化 COM、连接本机任务计划程序，对根目录执行 `f`。
/// 独立线程避免与界面线程已有的 COM 套间设置冲突。
fn with_tasks<T: Send>(f: impl FnOnce(&ITaskFolder) -> Result<T> + Send) -> Result<T> {
    std::thread::scope(|s| {
        s.spawn(move || unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED)
                .ok()
                .context("无法初始化 COM")?;
            let r = (|| -> Result<T> {
                let svc: ITaskService =
                    CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
                        .context("无法打开任务计划程序")?;
                let empty = VARIANT::default();
                svc.Connect(&empty, &empty, &empty, &empty)
                    .context("无法连接任务计划程序")?;
                let folder = svc
                    .GetFolder(&BSTR::from("\\"))
                    .context("无法打开任务计划程序的根目录")?;
                f(&folder)
            })();
            CoUninitialize();
            r
        })
        .join()
        .map_err(|_| anyhow!("访问任务计划程序的线程异常退出"))?
    })
}

pub fn disable() -> Result<()> {
    disable_named(TASK_NAME)
}

fn disable_named(name: &str) -> Result<()> {
    with_tasks(|folder| match unsafe { folder.DeleteTask(&BSTR::from(name), 0) } {
        Err(e) if e.code() != ERROR_FILE_NOT_FOUND.to_hresult() => Err(anyhow!("删除计划任务失败：{e}")),
        _ => Ok(()),
    })
}

/// 任务里要核对的内容。
#[derive(Debug)]
struct Registered {
    /// 启动的程序，按任务里写的原样（可能带引号或 `%变量%`）。
    exe: String,
    args: String,
    priority: i32,
}

/// 任务要怎么更新。
#[derive(Debug, PartialEq, Eq)]
enum Update {
    /// 重新注册：启动当前这个程序，带上当前的配置文件路径。
    Register(&'static str),
    /// 只改优先级，其他设置不动。
    Priority,
}

impl Registered {
    fn read(task: &IRegisteredTask) -> Result<Self> {
        unsafe {
            let def = task.Definition()?;
            let mut priority = 0;
            def.Settings()?.Priority(&mut priority)?;
            let action: IExecAction = def.Actions()?.get_Item(1)?.cast()?;
            let (mut exe, mut args) = (BSTR::new(), BSTR::new());
            action.Path(&mut exe)?;
            action.Arguments(&mut args)?;
            Ok(Registered { exe: exe.to_string(), args: args.to_string(), priority })
        }
    }

    /// 登记的程序已经不在了（被移走或删掉）。另一份还在时不算：用户可能特意留着两份，开机启动的仍是原来那份。
    /// 写法认不出来（带 `%变量%`、相对路径），或者一时读不到（网络盘没连上）时也不算。
    fn exe_gone(&self) -> bool {
        let p = Path::new(self.exe.trim().trim_matches('"'));
        p.is_absolute() && crate::file_gone(p)
    }

    fn update(&self) -> Option<Update> {
        if self.exe_gone() {
            Some(Update::Register("原来的程序已经不在，改为启动当前这个程序"))
        } else if !self.args.contains("--config") {
            // 旧版本注册的任务没有记录配置路径，登录后可能加载另一份配置
            Some(Update::Register("记录配置文件路径"))
        } else if self.priority > 6 {
            Some(Update::Priority)
        } else {
            None
        }
    }
}

/// 界面启动时核对开机自启任务，需要时更新（见 [`Registered::update`]）。没开自启时什么也不做。
pub fn refresh(config: &Path) {
    match refresh_named(TASK_NAME, config) {
        Ok(Some(what)) => log::info!("已更新开机自启任务：{what}"),
        Ok(None) => {}
        Err(e) => log::warn!("开机自启任务没能更新：{e:#}"),
    }
}

fn refresh_named(name: &str, config: &Path) -> Result<Option<&'static str>> {
    let update = with_tasks(|folder| {
        // 在任务计划程序里停用了的不动
        let Some(task) = find(folder, name)? else { return Ok(None) };
        if !unsafe { task.Enabled()? }.as_bool() {
            return Ok(None);
        }
        let update = Registered::read(&task).context("无法读取计划任务的内容")?.update();
        if update == Some(Update::Priority) {
            set_priority(folder, name, &task)?;
        }
        Ok(update)
    })?;
    match update {
        Some(Update::Register(what)) => {
            enable_named(name, &std::env::current_exe().context("无法确定程序路径")?, config)?;
            Ok(Some(what))
        }
        Some(Update::Priority) => Ok(Some("改为普通优先级")),
        None => Ok(None),
    }
}

/// 只改任务的优先级（用户在任务计划程序里改过的其他设置保持原样）。
fn set_priority(folder: &ITaskFolder, name: &str, task: &IRegisteredTask) -> Result<()> {
    unsafe {
        let def = task.Definition()?;
        def.Settings()?.SetPriority(PRIORITY)?;
        let empty = VARIANT::default();
        folder
            .RegisterTaskDefinition(
                &BSTR::from(name),
                &def,
                TASK_CREATE_OR_UPDATE.0,
                &empty,
                &empty,
                TASK_LOGON_INTERACTIVE_TOKEN,
                &empty,
            )
            .map(|_| ())
            .map_err(|e| anyhow!("修改计划任务失败：{e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 实际注册一个测试任务，读回任务计划程序里保存的定义，核对账户 SID、命令和配置参数，然后删除。
    /// 需要管理员权限（GitHub 的 Windows 虚拟机满足）；没有权限时跳过。
    #[test]
    fn registers_task_from_memory() {
        let name = format!("egress-guard-test-{}", std::process::id());
        let exe = std::env::current_exe().unwrap();
        let config = std::env::temp_dir().join("eg 测试 & config.toml");
        match enable_named(&name, &exe, &config) {
            Err(e) if format!("{e:#}").contains("0x80070005") => {
                eprintln!("没有管理员权限，跳过：{e:#}");
                return;
            }
            r => r.unwrap(),
        }
        let n = name.clone();
        let xml = with_tasks(move |folder| unsafe {
            let task = folder.GetTask(&BSTR::from(n.as_str()))?;
            let xml = task.Xml()?.to_string();
            folder.DeleteTask(&BSTR::from(n.as_str()), 0)?;
            Ok(xml)
        })
        .unwrap();
        let user = current_user_sid().unwrap();
        // 任务计划程序可能把 SID 换成账户名保存
        let name_ok = std::env::var("USERNAME").is_ok_and(|u| !u.is_empty() && xml.to_lowercase().contains(&u.to_lowercase()));
        assert!(xml.contains(&user) || name_ok, "{xml}");
        assert!(xml.contains(&xml_escape(&exe.to_string_lossy())), "{xml}");
        assert!(xml.contains("--minimized --config"), "{xml}");
        assert!(
            xml.contains(&xml_escape(
                &std::path::absolute(&config).unwrap().to_string_lossy()
            )),
            "{xml}"
        );
        assert!(xml.contains("HighestAvailable"), "{xml}");
        // 已删除
        let n = name.clone();
        assert!(with_tasks(move |folder| unsafe {
            Ok(folder.GetTask(&BSTR::from(n.as_str())).is_err())
        })
        .unwrap());
    }

    #[test]
    fn task_xml_escapes_paths() {
        let x = task_xml(
            "S-1-5-21-1",
            Path::new("C:\\A&B\\eg.exe"),
            "--config \"C:\\<x>.toml\"",
            Path::new("C:\\A&B"),
        );
        assert!(x.contains("<Command>C:\\A&amp;B\\eg.exe</Command>"), "{x}");
        assert!(x.contains("&quot;C:\\&lt;x&gt;.toml&quot;"), "{x}");
        assert!(x.contains("<UserId>S-1-5-21-1</UserId>"));
    }

    /// 核对已有的任务：旧版本的优先级改成普通（其他设置不动）、缺配置路径的补上、程序不在了的改为启动当前程序；
    /// 都对了就不再改。登记的是另一份还在的程序时不改它。需要管理员权限，没有时跳过。
    #[test]
    fn refreshes_existing_task() {
        let name = format!("egress-guard-test-refresh-{}", std::process::id());
        let dir = std::env::temp_dir().join(&name);
        std::fs::create_dir_all(&dir).unwrap();
        let other = dir.join("另一份 & 程序.exe");
        std::fs::write(&other, b"x").unwrap();
        let config = dir.join("config.toml");
        let me = std::env::current_exe().unwrap();
        let read = || with_tasks(|folder| Registered::read(&find(folder, &name)?.context("没有任务")?)).unwrap();
        // 0.9.22 及以前注册的任务：优先级 7；另外加一项用户自己改的设置（登录后延迟 30 秒）
        let old = |args: &str| {
            task_xml(&current_user_sid().unwrap(), &other, args, &dir)
                .replace("<Priority>4<", "<Priority>7<")
                .replace("</UserId></LogonTrigger>", "</UserId><Delay>PT30S</Delay></LogonTrigger>")
        };

        // 没有任务：什么也不做
        assert_eq!(refresh_named(&name, &config).unwrap(), None);
        assert!(!enabled_named(&name).unwrap());

        let xml = old("--minimized --config \"C:\\别处\\config.toml\"");
        assert!(xml.contains("<Priority>7<") && xml.contains("PT30S"), "{xml}");
        match register(&name, &xml) {
            Err(e) if format!("{e:#}").contains("0x80070005") => {
                eprintln!("没有管理员权限，跳过：{e:#}");
                return;
            }
            r => r.unwrap(),
        }
        assert!(enabled_named(&name).unwrap());
        assert_eq!(read().priority, 7);
        assert_eq!(refresh_named(&name, &config).unwrap(), Some("改为普通优先级"));
        let t = read();
        assert_eq!((t.priority, t.exe.as_str()), (PRIORITY, &*other.to_string_lossy()), "另一份程序还在，不改");
        assert!(t.args.contains("C:\\别处\\config.toml"), "{t:?}");
        let xml = with_tasks(|folder| Ok(unsafe { find(folder, &name)?.context("没有任务")?.Xml()? }.to_string())).unwrap();
        assert!(xml.contains("PT30S") && xml.contains("HighestAvailable"), "其他设置保持原样：{xml}");
        assert_eq!(refresh_named(&name, &config).unwrap(), None, "已经对了，不再改");

        // 很早的版本：没有记录配置路径
        register(&name, &old("--minimized")).unwrap();
        assert_eq!(refresh_named(&name, &config).unwrap(), Some("记录配置文件路径"));
        let t = read();
        assert!(t.args.contains(&*config.to_string_lossy()) && t.priority == PRIORITY, "{t:?}");

        // 登记的程序不在了：改为启动当前程序，用当前的配置
        register(&name, &old("--minimized --config \"C:\\别处\\config.toml\"")).unwrap();
        std::fs::remove_file(&other).unwrap();
        assert_eq!(refresh_named(&name, &config).unwrap(), Some("原来的程序已经不在，改为启动当前这个程序"));
        let t = read();
        assert_eq!(t.exe, me.to_string_lossy());
        assert!(t.args.contains(&*config.to_string_lossy()) && t.priority == PRIORITY, "{t:?}");
        assert_eq!(refresh_named(&name, &config).unwrap(), None);

        // 删除；再删一次也没问题
        disable_named(&name).unwrap();
        assert!(!enabled_named(&name).unwrap());
        disable_named(&name).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_program_is_recognised() {
        let task = |exe: &str| Registered { exe: exe.into(), args: "--config x".into(), priority: PRIORITY };
        let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        assert!(!task(&me).exe_gone() && !task(&format!("\"{me}\"")).exe_gone());
        assert!(task(&format!("{me}.old")).exe_gone() && task(&format!("\"{me}.old\"")).exe_gone());
        // 认不出来的写法不当成不在
        assert!(!task("%ProgramFiles%\\eg\\egress-guard-gui.exe").exe_gone());
        assert!(!task("egress-guard-gui.exe").exe_gone() && !task("").exe_gone());
        assert_eq!(task(&me).update(), None);
        assert_eq!(Registered { priority: 7, ..task(&me) }.update(), Some(Update::Priority));
    }
}
