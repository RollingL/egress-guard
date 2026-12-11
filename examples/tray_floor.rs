//! 临时（内存测量用，不合并）：只有菜单栏图标、没有窗口和 OpenGL 的最小进程，
//! 估算「窗口关掉后只留一个菜单栏小程序」能降到多少内存。
//! TRAY_FLOOR_HTTP=1 时再做一次 HTTPS 请求（加载系统 TLS），TRAY_FLOOR_IPC=1 时连接后台服务接收状态。

#[cfg(target_os = "macos")]
fn main() {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};
    use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, TrayIconBuilder};

    use egress_guard::gui::icons::{shield_rgba, Shade};

    let mtm = MainThreadMarker::new().expect("main thread");
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);

    let menu = Menu::new();
    let status = MenuItem::new("已放行", false, None);
    let _ = menu.append_items(&[
        &status,
        &PredefinedMenuItem::separator(),
        &MenuItem::new("显示窗口", true, None),
        &MenuItem::new("立即检测", true, None),
        &PredefinedMenuItem::separator(),
        &MenuItem::new("退出并解除阻断", true, None),
    ]);
    let icon = Icon::from_rgba(shield_rgba(36, Shade::Green), 36, 36).expect("icon");
    let _tray = TrayIconBuilder::new().with_menu(Box::new(menu)).with_icon(icon).build().expect("tray");

    if std::env::var_os("TRAY_FLOOR_HTTP").is_some() {
        std::thread::spawn(|| {
            let d = egress_guard::egress::EgressDetector::with_family(
                vec!["https://api.ipify.org".into()],
                std::time::Duration::from_secs(10),
                egress_guard::egress::Family::Any,
            );
            eprintln!("http: {:?}", d.detect_direct());
        });
    }
    if std::env::var_os("TRAY_FLOOR_IPC").is_some() {
        let backend = egress_guard::gui::backend::Remote::start(std::sync::Arc::new(|_s: &egress_guard::engine::Status| {}));
        std::mem::forget(backend);
    }
    app.run();
}

#[cfg(not(target_os = "macos"))]
fn main() {}
