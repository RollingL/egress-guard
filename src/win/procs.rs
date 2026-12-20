//! 进程枚举与进程路径查询。

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, FILETIME};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

pub use crate::discovery::normalize as normalize_path;
use crate::discovery::ProcEntry;

/// 查询进程的 exe 路径和创建时间。`buf` 由调用方复用，避免每个进程都分配 64KB。
fn path_and_time(pid: u32, buf: &mut [u16]) -> (Option<String>, u64) {
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return (None, 0);
        };
        let mut len = buf.len() as u32;
        let path = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
            .ok()
            .map(|_| String::from_utf16_lossy(&buf[..len as usize]));
        let (mut c, mut e, mut k, mut u) =
            (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
        let created = if GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u).is_ok() {
            ((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64
        } else {
            0
        };
        let _ = CloseHandle(h);
        (path, created)
    }
}

/// 快照缓存的一项：同一 PID、同一父进程、同一创建时间、同一映像名（一次系统调用就能拿到
/// 全部进程的这几项）时直接复用路径，不再打开进程。Windows 没有 exec：进程的映像在它的一生中不会换。
struct Cached {
    ppid: u32,
    created: u64,
    name_hash: u64,
    /// exe 路径；打不开的进程（受保护）为空。
    path: String,
    /// 能否打开这个进程。打不开时对外报告的创建时间为 0，识别时会断开祖先链（与以前一致）。
    opened: bool,
    /// 没查到路径（打不开、查询失败）的项到这个时刻之后重新查：受保护的进程不必每 2 秒打开一次，
    /// 偶尔一次查询失败也不能一直当作查不到。查到了路径的项为 None。
    retry_at: Option<Instant>,
}

/// 没查到路径的进程多久之后再查一次。
const RETRY_FAILED: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Scanner {
    cache: HashMap<u32, Cached>,
    /// NtQuerySystemInformation 的缓冲区（u64 保证对齐），按需增长、反复使用。
    buf: Vec<u64>,
    path_buf: Vec<u16>,
}

thread_local! {
    static SCANNER: RefCell<Scanner> = RefCell::new(Scanner::default());
}

/// 进程树快照（含父进程 ID、创建时间、exe 路径），用于识别子进程。
///
/// 每 2 秒调用一次。用 NtQuerySystemInformation 一次取到全部进程的 PID、父 PID 和创建时间；
/// 三项都没变的进程直接用缓存，只对新进程调用 OpenProcess 查路径。已退出进程的缓存项随之清掉。
/// 系统调用失败时退回逐个打开进程的旧做法。
pub fn snapshot() -> Vec<ProcEntry> {
    SCANNER.with(|s| {
        let mut s = s.borrow_mut();
        match system_processes(&mut s.buf) {
            Some(list) => s.resolve(list),
            None => toolhelp_snapshot(&mut s.path_buf),
        }
    })
}

impl Scanner {
    fn resolve(&mut self, list: Vec<SysProc>) -> Vec<ProcEntry> {
        if self.path_buf.is_empty() {
            self.path_buf = vec![0u16; 32768];
        }
        let now = Instant::now();
        let mut out = Vec::with_capacity(list.len());
        let mut next: HashMap<u32, Cached> = HashMap::with_capacity(list.len());
        for SysProc { pid, ppid, created, name_hash } in list {
            if pid <= 4 {
                continue;
            }
            // PID 可能在两次快照之间被复用：父进程、创建时间、映像名都一致才算同一个进程。
            // 创建时间取不到（0）时不复用，每次重新查询；没查到路径的项过一段时间再查
            let hit = self.cache.remove(&pid).filter(|c| {
                c.ppid == ppid
                    && c.created == created
                    && c.name_hash == name_hash
                    && created != 0
                    && c.retry_at.is_none_or(|t| now < t)
            });
            let entry = hit.unwrap_or_else(|| {
                let failed = Some(now + RETRY_FAILED);
                match path_and_time(pid, &mut self.path_buf) {
                    // 打开的已经不是快照里的那个进程（两次调用之间它退出了、PID 被新进程复用）：
                    // 新进程的路径不能算到快照里的这一项（父进程不同）上。这次不报告路径，下次重新查
                    (_, t) if t != 0 && created != 0 && t != created => {
                        Cached { ppid, created, name_hash, path: String::new(), opened: false, retry_at: Some(now) }
                    }
                    (Some(path), t) if t != 0 => Cached { ppid, created, name_hash, path, opened: true, retry_at: None },
                    (path, t) => {
                        Cached { ppid, created, name_hash, path: path.unwrap_or_default(), opened: t != 0, retry_at: failed }
                    }
                }
            });
            let created = if entry.opened { entry.created } else { 0 };
            out.push(ProcEntry { pid, ppid, created, path: entry.path.clone() });
            next.insert(pid, entry);
        }
        self.cache = next;
        out
    }
}

/// 系统调用取到的一个进程。
struct SysProc {
    pid: u32,
    ppid: u32,
    /// 与 GetProcessTimes 的创建时间单位相同（FILETIME）。
    created: u64,
    /// 映像名（exe 文件名）的散列。
    name_hash: u64,
}

/// FNV-1a，不必为每个进程分配字符串。
fn hash_name(name: &[u16]) -> u64 {
    name.iter().fold(0xcbf2_9ce4_8422_2325, |h, &c| (h ^ c as u64).wrapping_mul(0x0100_0000_01b3))
}

/// 全部进程的 PID、父 PID、创建时间和映像名。
fn system_processes(buf: &mut Vec<u64>) -> Option<Vec<SysProc>> {
    use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SystemProcessInformation};
    use windows::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    if buf.is_empty() {
        buf.resize(64 * 1024, 0);
    }
    let mut tries = 0;
    loop {
        let bytes = (buf.len() * 8) as u32;
        let mut need = 0u32;
        let st = unsafe { NtQuerySystemInformation(SystemProcessInformation, buf.as_mut_ptr().cast(), bytes, &mut need) };
        if st.0 == STATUS_INFO_LENGTH_MISMATCH && tries < 4 {
            // 两次调用之间可能又多了进程：多留一些余量
            buf.resize((need as usize).max(bytes as usize * 2) / 8 + 4096, 0);
            tries += 1;
            continue;
        }
        if st.is_err() {
            return None;
        }
        break;
    }
    let mut out = Vec::with_capacity(512);
    let base = buf.as_ptr() as *const u8;
    let len = buf.len() * 8;
    let mut off = 0usize;
    loop {
        if off + std::mem::size_of::<SYSTEM_PROCESS_INFORMATION>() > len {
            break;
        }
        // SAFETY: 偏移在缓冲区内，系统按 8 字节对齐每一项
        let e = unsafe { &*(base.add(off) as *const SYSTEM_PROCESS_INFORMATION) };
        // Reserved1 的第 24..32 字节是 CreateTime，Reserved2 是 InheritedFromUniqueProcessId（父 PID）
        let created = u64::from_le_bytes(e.Reserved1[24..32].try_into().unwrap());
        let name: &[u16] = if e.ImageName.Buffer.is_null() {
            &[]
        } else {
            // SAFETY: 系统填写的 UNICODE_STRING，指向同一缓冲区内，Length 以字节计
            unsafe { std::slice::from_raw_parts(e.ImageName.Buffer.0, e.ImageName.Length as usize / 2) }
        };
        out.push(SysProc {
            pid: e.UniqueProcessId.0 as usize as u32,
            ppid: e.Reserved2 as usize as u32,
            created,
            name_hash: hash_name(name),
        });
        if e.NextEntryOffset == 0 {
            break;
        }
        off += e.NextEntryOffset as usize;
    }
    Some(out)
}

/// 退回的做法：ToolHelp 枚举，再逐个打开进程查路径和创建时间。
fn toolhelp_snapshot(buf: &mut Vec<u16>) -> Vec<ProcEntry> {
    if buf.is_empty() {
        buf.resize(32768, 0);
    }
    let mut out = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return out;
        };
        let mut e = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut ok = Process32FirstW(snap, &mut e).is_ok();
        while ok {
            let pid = e.th32ProcessID;
            if pid > 4 {
                // 无法打开的进程（受保护）创建时间未知，记为 0，识别时会断开祖先链
                let (path, created) = path_and_time(pid, buf);
                out.push(ProcEntry { pid, ppid: e.th32ParentProcessID, created, path: path.unwrap_or_default() });
            }
            ok = Process32NextW(snap, &mut e).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    out
}

/// 查询进程的完整 exe 路径。
pub fn process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let r = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len);
        let _ = CloseHandle(h);
        r.ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// 列出正在运行、能取到路径的进程（按路径去重，按名称排序）。
pub fn list_processes() -> Vec<ProcInfo> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return out;
        };
        let mut e = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = Process32FirstW(snap, &mut e).is_ok();
        while ok {
            let pid = e.th32ProcessID;
            let n = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(e.szExeFile.len());
            let name = String::from_utf16_lossy(&e.szExeFile[..n]);
            if pid > 4 {
                if let Some(path) = process_image_path(pid) {
                    if seen.insert(normalize_path(&path)) {
                        out.push(ProcInfo { pid, name, path });
                    }
                }
            }
            ok = Process32NextW(snap, &mut e).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    out.sort_by_key(|p| p.name.to_lowercase());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 系统调用取到的父 PID、创建时间与逐个打开进程查到的一致（结构体里保留字段的偏移没有取错）。
    #[test]
    fn system_snapshot_matches_per_process_query() {
        let me = std::process::id();
        let list = system_processes(&mut Vec::new()).expect("NtQuerySystemInformation");
        assert!(list.len() > 10, "{}", list.len());
        let mine = list.iter().find(|p| p.pid == me).expect("找不到本进程");
        let (ppid, created) = (mine.ppid, mine.created);
        let (path, want) = path_and_time(me, &mut vec![0u16; 32768]);
        assert_eq!(created, want);
        assert!(ppid > 0 && list.iter().any(|p| p.pid == ppid), "父进程 {ppid}");
        let exe = std::env::current_exe().unwrap();
        let file: Vec<u16> = exe.file_name().unwrap().to_string_lossy().encode_utf16().collect();
        assert_eq!(mine.name_hash, hash_name(&file), "映像名");
        let snap = snapshot();
        let e = snap.iter().find(|e| e.pid == me).unwrap();
        assert_eq!(normalize_path(&e.path), normalize_path(&path.unwrap()));
        assert_eq!((e.ppid, e.created), (ppid, created));
        // 第二次走缓存，结果一样
        let again = snapshot();
        let e2 = again.iter().find(|e| e.pid == me).unwrap();
        assert_eq!((e2.ppid, e2.created, &e2.path), (e.ppid, e.created, &e.path));
    }
}
