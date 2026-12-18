//! 列出本机的网卡（防泄露锁用）：接口 LUID、名称、类型、是不是硬件网卡、是否已连接。
//!
//! 与 `leaktest::ifaces` 不同：这里也列出没连上的网卡（VPN 网卡提前放行，连上的那一刻不用等规则更新），
//! 不关心地址。哪些网卡不上锁由 [`crate::wfpcore::lock_exempt`] 决定。

use std::collections::HashSet;

use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetIfEntry2, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GAA_FLAG_SKIP_UNICAST, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::Rras::{RasEnumConnectionsW, ERROR_BUFFER_TOO_SMALL, RASCONNW};
use windows::Win32::Networking::WinSock::AF_UNSPEC;

use crate::wfpcore::{Nic, IF_TYPE_PPP};

/// `MIB_IF_ROW2.InterfaceAndOperStatusFlags` 的第 0 位：HardwareInterface。
const FLAG_HARDWARE: u8 = 0x01;

fn utf16(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// 系统认定的硬件网卡。查不到时按硬件处理（上锁）。
fn is_hardware(a: &IP_ADAPTER_ADDRESSES_LH) -> bool {
    let mut row = MIB_IF_ROW2 { InterfaceLuid: a.Luid, ..Default::default() };
    // SAFETY: row 是完整的 MIB_IF_ROW2，系统按 InterfaceLuid 填写其余字段
    let r = unsafe { GetIfEntry2(&mut row) };
    if r.0 != 0 {
        log::debug!("GetIfEntry2 失败：{}（按硬件网卡处理）", r.0);
        return true;
    }
    row.InterfaceAndOperStatusFlags._bitfield & FLAG_HARDWARE != 0
}

/// 现在连着的系统 VPN 连接（拨号网络里设备类型是 vpn 的条目）的名称，小写。查不到时为 None。
fn ras_vpn_names() -> Option<HashSet<String>> {
    let size = std::mem::size_of::<RASCONNW>() as u32;
    let mut n = 8usize;
    for _ in 0..3 {
        let mut buf = vec![RASCONNW::default(); n];
        buf[0].dwSize = size;
        let mut bytes = size * n as u32;
        let mut count = 0u32;
        // SAFETY: 缓冲区有 n 个 RASCONNW，长度随 bytes 传入；第一个的 dwSize 已填
        let r = unsafe { RasEnumConnectionsW(Some(buf.as_mut_ptr()), &mut bytes, &mut count) };
        if r == ERROR_BUFFER_TOO_SMALL {
            n = (bytes / size) as usize + 2;
            continue;
        }
        if r != 0 {
            log::debug!("RasEnumConnectionsW 失败：{r}");
            return None;
        }
        let mut out = HashSet::new();
        for c in buf.iter().take(count as usize) {
            // 结构体按 4 字节对齐打包：先把数组复制出来再读
            let (kind, name) = (c.szDeviceType, c.szEntryName);
            if utf16(&kind).eq_ignore_ascii_case("vpn") {
                out.insert(utf16(&name).to_lowercase());
            }
        }
        return Some(out);
    }
    None
}

/// 本机的网卡（不含回环）；系统调用失败时返回 None。
pub fn list() -> Option<Vec<Nic>> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u64>;
    let mut tries = 0;
    let mut out = Vec::new();
    // SAFETY: 缓冲区按 8 字节对齐、大小由系统告知；链表只在 buf 存活期间读取。
    unsafe {
        loop {
            buf = vec![0u64; (size as usize).div_ceil(8)];
            let r = GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            );
            if r == ERROR_BUFFER_OVERFLOW.0 && tries < 3 {
                tries += 1;
                continue;
            }
            if r != 0 {
                log::warn!("GetAdaptersAddresses 失败：{r}");
                return None;
            }
            break;
        }
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !p.is_null() {
            let a = &*p;
            p = a.Next;
            if a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            out.push(Nic {
                luid: a.Luid.Value,
                name: a.FriendlyName.to_string().unwrap_or_default(),
                description: a.Description.to_string().unwrap_or_default(),
                if_type: a.IfType,
                hardware: is_hardware(a),
                ras_vpn: false,
                up: a.OperStatus == IfOperStatusUp,
            });
        }
    }
    // PPP 类型：系统的 VPN 连接和宽带拨号（PPPoE）长得一样，问拨号网络它是不是 VPN
    if out.iter().any(|n| n.if_type == IF_TYPE_PPP) {
        if let Some(vpn) = ras_vpn_names() {
            for n in out.iter_mut().filter(|n| n.if_type == IF_TYPE_PPP) {
                n.ras_vpn = vpn.contains(&n.name.to_lowercase()) || vpn.contains(&n.description.to_lowercase());
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    /// 在本机上列网卡：能列出来，没有回环，名称不为空。
    #[test]
    fn lists_this_machine() {
        let nics = super::list().expect("列出网卡");
        for n in &nics {
            assert!(!n.name.is_empty(), "{n:?}");
            assert_ne!(n.if_type, 24, "{n:?}");
        }
        // 拨号网络的查询不会出错退出（没有连接时是空集合；服务没运行时可能查不到）
        let _ = super::ras_vpn_names();
    }
}
