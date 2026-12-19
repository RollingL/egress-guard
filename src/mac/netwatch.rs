//! 监听网卡、IP 地址和默认路由的变化（PF_ROUTE 路由套接字），用于立即触发出口 IP 重新检测。
//!
//! 路由套接字很"吵"：ARP/邻居表项、按目的地克隆的主机路由都会产生消息。这里只关心
//! 地址增删、网卡状态变化和非主机路由的增删改；AirDrop 等使用的 awdl/llw 接口频繁开关，忽略。
//! 剩下的消息里仍有不少什么都没变的（例如只带 fe80:: 的系统接口），由引擎比较网络状态快照
//! （见 `netstate`）后再决定是不是网络变化。

use std::collections::HashMap;
use std::ffi::CStr;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};

use crate::engine::NetNotifier;

const RTM_ADD: u8 = 0x1;
const RTM_DELETE: u8 = 0x2;
const RTM_CHANGE: u8 = 0x3;
const RTM_NEWADDR: u8 = 0xc;
const RTM_DELADDR: u8 = 0xd;
const RTM_IFINFO: u8 = 0xe;

const RTF_HOST: i32 = 0x4;
const RTF_LLINFO: i32 = 0x400;
const RTF_WASCLONED: i32 = 0x20000;

/// 监听线程的句柄（线程随进程结束）。
pub struct Watcher;

use crate::netstate::ignored_interface;

fn if_name(index: u16) -> String {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    let p = unsafe { libc::if_indextoname(index as libc::c_uint, buf.as_mut_ptr()) };
    if p.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned()
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([b[off], b[off + 1]])
}

fn i32_at(b: &[u8], off: usize) -> i32 {
    i32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// 接口索引 → 是不是不关心的接口。一阵路由消息（例如 VPN 连上时）里同一个接口反复出现，
/// 而查一次名称（if_indextoname）要把全部网卡列一遍。接口删掉后索引可能被新接口重用：
/// 网卡状态消息（RTM_IFINFO，接口出现、启停时都有）总是重新查，缓存最多用 10 秒。
struct Ignored {
    map: HashMap<u16, bool>,
    since: Instant,
}

impl Ignored {
    const TTL: Duration = Duration::from_secs(10);

    fn new() -> Self {
        Self { map: HashMap::new(), since: Instant::now() }
    }

    fn get(&mut self, index: u16, fresh: bool) -> bool {
        if self.since.elapsed() >= Self::TTL {
            self.map.clear();
            self.since = Instant::now();
        }
        if fresh {
            self.map.remove(&index);
        }
        *self.map.entry(index).or_insert_with(|| ignored_interface(&if_name(index)))
    }
}

/// 判断一条路由消息是否值得重新检测出口 IP。
fn relevant(msg: &[u8], ignored: &mut Ignored) -> bool {
    if msg.len() < 14 {
        return false;
    }
    match msg[3] {
        // rt_msghdr：u16 msglen, u8 version, u8 type, u16 index, (2 字节填充), i32 flags
        RTM_ADD | RTM_DELETE | RTM_CHANGE => {
            let flags = i32_at(msg, 8);
            flags & (RTF_HOST | RTF_LLINFO | RTF_WASCLONED) == 0 && !ignored.get(u16_at(msg, 4), false)
        }
        // ifa_msghdr / if_msghdr：u16 msglen, u8 version, u8 type, i32 addrs, i32 flags, u16 index
        RTM_NEWADDR | RTM_DELADDR => !ignored.get(u16_at(msg, 12), false),
        RTM_IFINFO => !ignored.get(u16_at(msg, 12), true),
        _ => false,
    }
}

/// 打开路由套接字。设 FD_CLOEXEC：pfctl、检测子进程等不继承它。
fn open_socket() -> std::io::Result<libc::c_int> {
    // SAFETY: 只创建套接字、设置标志；失败时如实返回错误
    unsafe {
        let fd = libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        Ok(fd)
    }
}

pub fn start(tx: NetNotifier) -> Result<Watcher> {
    let fd = open_socket().map_err(|e| anyhow!("无法打开路由套接字: {e}"))?;
    let spawned = std::thread::Builder::new().name("netwatch".into()).spawn(move || {
        let mut fd = fd;
        let mut buf = vec![0u8; 8192];
        let mut ignored = Ignored::new();
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                // 例如消息太多、接收缓冲区溢出（ENOBUFS）：重新打开套接字接着监听，而不是从此不再监听。
                // 期间可能漏掉了变化：让引擎核对一次网络状态（没变时它会忽略）
                log::warn!("路由套接字读取失败，重新打开: {e}");
                unsafe { libc::close(fd) };
                let mut wait = Duration::from_secs(1);
                fd = loop {
                    std::thread::sleep(wait);
                    match open_socket() {
                        Ok(f) => break f,
                        Err(e) => {
                            wait = (wait * 2).min(Duration::from_secs(60));
                            log::warn!("无法重新打开路由套接字，{} 秒后再试: {e}", wait.as_secs());
                        }
                    }
                };
                if !tx.notify() {
                    break;
                }
                continue;
            }
            let msg = &buf[..n as usize];
            if relevant(msg, &mut ignored) {
                log::debug!("路由消息 type={} 触发网络变化", msg[3]);
                // 一连串路由消息只给引擎发一个事件（见 NetNotifier）
                if !tx.notify() {
                    break;
                }
            }
        }
        unsafe { libc::close(fd) };
    });
    if let Err(e) = spawned {
        // 线程没开起来：套接字不能留着
        unsafe { libc::close(fd) };
        return Err(e.into());
    }
    Ok(Watcher)
}
