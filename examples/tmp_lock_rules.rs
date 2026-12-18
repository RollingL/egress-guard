use egress_guard::blockall::BlockAllPolicy;
use egress_guard::leaklock::LeakLockPolicy;
use egress_guard::pfrules;

fn main() {
    let which = std::env::args().nth(1).unwrap_or_default();
    let ifaces = pfrules::lock_interfaces(&["en0".to_owned(), "en17".to_owned()], &[]);
    let lock = LeakLockPolicy { allow_remote: vec!["1.1.1.1/32".parse().unwrap(), "2606:4700:4700::1111/128".parse().unwrap()], ..Default::default() };
    let mut text = pfrules::render_lock(&lock, &ifaces, &[], true);
    if which == "blocked" {
        text.push_str(&pfrules::render(&BlockAllPolicy { allow_lan: true, allow_dns: true, ..Default::default() }));
    }
    if which == "empty" {
        text = pfrules::render_lock(&LeakLockPolicy::default(), &ifaces, &[], true);
    }
    if which == "lan" {
        text = pfrules::render_lock(&LeakLockPolicy { allow_lan: true, ..Default::default() }, &ifaces, &[], true);
    }
    if which == "root" {
        text = pfrules::render_lock(&LeakLockPolicy::default(), &ifaces, &[0], false);
    }
    if which == "daemon" {
        text = pfrules::render_lock(&LeakLockPolicy::default(), &ifaces, &[1], true);
    }
    print!("{text}");
}
