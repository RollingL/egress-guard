//! 临时实验（开 PR 前删除）：全局断网没有放行邻居发现时，ICMPv6 邻居请求会不会被 WFP 拦下；
//! 同一个地址条件写两遍时 WFP 收不收。
#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    use egress_guard::blockall::BlockAllPolicy;
    use egress_guard::controller::{Firewall, Rules};
    use egress_guard::win::{nics, procs, wfp};
    use std::net::{SocketAddr, TcpStream};
    use std::process::Command;
    use std::time::Duration;
    use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let sh = |c: &str| {
        let o = Command::new("cmd").args(["/C", c]).output().unwrap();
        format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
    };
    let nic = nics::list().unwrap().into_iter().find(|n| n.hardware && n.up).unwrap();
    let mut idx = 0;
    unsafe { ConvertInterfaceLuidToIndex(&NET_LUID_LH { Value: nic.luid }, &mut idx) }.ok().unwrap();
    println!("{}", sh(&format!("netsh interface ipv6 add address interface={idx} address=2001:db8:99::2/64 store=active")));
    std::thread::sleep(Duration::from_secs(3));
    let runner: Vec<std::path::PathBuf> =
        procs::list_processes().into_iter().filter(|p| p.name.to_lowercase().starts_with("runner.")).map(|p| p.path.into()).collect();
    for (n, no_ndp) in [true, false].into_iter().enumerate() {
        if no_ndp { std::env::set_var("EG_NO_NDP", "1") } else { std::env::remove_var("EG_NO_NDP") }
        let mut fw = wfp::open().unwrap();
        let p = BlockAllPolicy { allow_apps: runner.clone(), ..Default::default() };
        fw.set_rules(Rules { block_all: Some(p), ..Default::default() }).unwrap();
        fw.block().unwrap();
        println!("==== {}", if no_ndp { "不放行邻居发现（旧规则）" } else { "放行邻居发现（新规则）" });
        let before = sh("netsh interface ipv6 show global >nul & netstat -s -p icmpv6");
        // 同一网段里不存在的邻居：本程序是放行的，连接本身不会被拦，要先发邻居请求
        for i in 0..3 {
            let a: SocketAddr = format!("[2001:db8:99::{}]:80", 10 + n * 10 + i).parse().unwrap();
            println!("连 {a}：{:?}", TcpStream::connect_timeout(&a, Duration::from_secs(4)).map(|_| ()));
        }
        let after = sh("netstat -s -p icmpv6");
        let pick = |s: &str| s.lines().filter(|l| l.contains("Neighbor")).map(|l| l.trim().to_owned()).collect::<Vec<_>>().join(" | ");
        println!("之前：{}\n之后：{}", pick(&before), pick(&after));
        println!("{}", sh("netsh interface ipv6 show neighbors | findstr 2001:db8:99"));
        let ev = sh("netsh wfp show netevents file=- timewindow=20 protocol=58");
        println!("ICMPv6 事件 {} 字节，丢弃 {} 条", ev.len(), ev.matches("CLASSIFY_DROP").count());
        for l in ev.lines().filter(|l| ["<localPort>", "<remoteAddrV6>", "<localAddrV6>", "<type>", "<filterId>", "<msFwpDirection>", "<layerId>"].iter().any(|k| l.contains(k))).take(60) {
            println!("  {}", l.trim());
        }
        drop(fw);
    }
    println!("{}", sh(&format!("netsh interface ipv6 delete address interface={idx} address=2001:db8:99::2 store=active")));

    // 同一个网段写两遍
    std::env::set_var("EG_DUP", "1");
    let mut fw = wfp::open().unwrap();
    let p = BlockAllPolicy {
        allow_lan: true,
        allow_apps: runner,
        allow_remote: vec!["10.0.0.0/8".parse().unwrap(), "198.51.100.7/32".parse().unwrap(), "198.51.100.7/32".parse().unwrap()],
        ..Default::default()
    };
    let r = fw.set_rules(Rules { block_all: Some(p), ..Default::default() }).and_then(|()| fw.block());
    println!("==== 重复的地址条件：{r:?}");
}
