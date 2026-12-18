//! 进程枚举与进程路径查询（libproc）。

use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::c_void;

pub use crate::discovery::normalize as normalize_path;
use crate::discovery::ProcEntry;

#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

const PATH_MAX: usize = 4 * libc::MAXPATHLEN as usize;

fn all_pids() -> Vec<i32> {
    let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if n <= 0 {
        return Vec::new();
    }
    let mut pids = vec![0i32; n as usize + 64];
    let bytes = (pids.len() * std::mem::size_of::<i32>()) as libc::c_int;
    let n = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), bytes) };
    pids.truncate(n.max(0) as usize);
    pids
}

/// 进程的可执行文件完整路径。
pub fn process_image_path(pid: u32) -> Option<String> {
    image_path(pid, &mut vec![0u8; PATH_MAX])
}

fn image_path(pid: u32, buf: &mut [u8]) -> Option<String> {
    let n = unsafe { libc::proc_pidpath(pid as i32, buf.as_mut_ptr().cast(), buf.len() as u32) };
    (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

/// (父进程 ID, 创建时间（微秒）)
fn parent_and_start(pid: i32) -> Option<(u32, u64)> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let n = unsafe {
        libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size)
    };
    (n == size).then(|| (info.pbi_ppid, info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec))
}

thread_local! {
    /// 查路径用的缓冲区，每次扫描复用（以前每个进程分配一次 4KB）。
    static PATH_BUF: RefCell<Vec<u8>> = RefCell::new(vec![0u8; PATH_MAX]);
}

/// 进程树快照（含父进程 ID、创建时间、可执行文件路径），用于识别子进程。
///
/// 每次都查每个进程的路径：exec 换了程序映像时 PID 和启动时间都不变，不能按它们缓存路径。
pub fn snapshot() -> Vec<ProcEntry> {
    PATH_BUF.with(|b| {
        let mut buf = b.borrow_mut();
        all_pids()
            .into_iter()
            .filter(|&pid| pid > 1)
            .filter_map(|pid| {
                let (ppid, created) = parent_and_start(pid)?;
                let path = image_path(pid as u32, &mut buf).unwrap_or_default();
                Some(ProcEntry { pid: pid as u32, ppid, created, path })
            })
            .collect()
    })
}

/// 显示用的程序名：可执行文件名（.app 包里的辅助程序如 "Google Chrome Helper (Renderer)" 也显示自己的名字）。
fn display_name(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_owned()
}

/// 列出正在运行、能取到路径的进程（按路径去重，按名称排序）。
pub fn list_processes() -> Vec<ProcInfo> {
    let mut seen = HashSet::new();
    let mut out: Vec<ProcInfo> = all_pids()
        .into_iter()
        .filter(|&pid| pid > 1)
        .filter_map(|pid| {
            let path = process_image_path(pid as u32)?;
            seen.insert(normalize_path(&path)).then(|| ProcInfo { pid: pid as u32, name: display_name(&path), path })
        })
        .collect();
    out.sort_by_key(|p| p.name.to_lowercase());
    out
}

/// 开着 utun 控制套接字的进程：（虚拟网卡名，进程 ID）。VPN / 代理的内核建了 TUN 虚拟网卡以后会一直开着它，
/// 所以由此能知道某块 utun 是哪个程序的。要 root 才看得到别的账户的进程；查不到时返回空列表。
pub fn utun_owners() -> Vec<(String, u32)> {
    // 逐个进程列出打开的文件，再逐个套接字取信息（struct socket_fdinfo，libc 里没有这个结构）。
    // 只用其中的内核控制名称 kcsi_name 和紧挨在它前面的 kcsi_unit（utunN 的 unit 是 N+1），
    // 所以不照抄整个结构，直接在返回的数据里找名称，不依赖各项的偏移。
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const NAME: &[u8] = b"com.apple.net.utun_control\0";
    const FD: usize = std::mem::size_of::<libc::proc_fdinfo>();
    let mut out: Vec<(String, u32)> = Vec::new();
    let mut info = vec![0u8; 4096];
    for pid in all_pids() {
        // SAFETY: 缓冲区的长度如实传入；返回值是写入的字节数。
        let size = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if size <= 0 {
            continue;
        }
        // 多留一些：两次调用之间进程可能又打开了文件
        let empty = libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 };
        let mut fds = vec![empty; size as usize / FD + 32];
        let size = unsafe {
            libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast::<c_void>(), (fds.len() * FD) as libc::c_int)
        };
        if size <= 0 {
            continue;
        }
        fds.truncate(size as usize / FD);
        for f in fds.iter().filter(|f| f.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32) {
            let fd = f.proc_fd;
            let n = unsafe {
                libc::proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, info.as_mut_ptr().cast::<c_void>(), info.len() as libc::c_int)
            };
            if n <= 0 {
                continue;
            }
            let data = &info[..(n as usize).min(info.len())];
            let Some(at) = data.windows(NAME.len()).position(|w| w == NAME).filter(|&at| at >= 4) else {
                continue;
            };
            let unit = u32::from_ne_bytes([data[at - 4], data[at - 3], data[at - 2], data[at - 1]]);
            if unit > 0 {
                let name = format!("utun{}", unit - 1);
                if !out.iter().any(|(n, p)| *n == name && *p == pid as u32) {
                    out.push((name, pid as u32));
                }
            }
        }
    }
    out
}

/// 运行这个进程的账户（有效 uid）。
pub fn process_uid(pid: u32) -> Option<u32> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let n = unsafe {
        libc::proc_pidinfo(pid as i32, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size)
    };
    (n == size).then_some(info.pbi_uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_finds_this_process() {
        let me = std::process::id();
        let snap = snapshot();
        let e = snap.iter().find(|e| e.pid == me).expect("找不到本进程");
        let exe = std::env::current_exe().unwrap();
        assert_eq!(normalize_path(&e.path), normalize_path(&exe.to_string_lossy()));
        assert!(e.ppid > 0 && e.created > 0);
    }

    #[test]
    fn uid_and_utun_owner_scan() {
        assert_eq!(process_uid(std::process::id()), Some(unsafe { libc::geteuid() }));
        // 不是 root 时看不到别的进程，结果可能是空的；只要求能跑完，名字都是 utun 加数字
        for (name, pid) in utun_owners() {
            assert!(name.strip_prefix("utun").is_some_and(|n| n.parse::<u32>().is_ok()), "{name}");
            assert!(pid > 0);
        }
    }
}
