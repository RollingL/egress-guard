//! 一键更新时的过渡规则（Windows）。
//!
//! 引擎在界面进程里，旧版本一退出，它装的规则就没了；新版本的引擎又要等旧版本退出以后才能启动。
//! 所以新版本先装上一套过渡规则，再让旧版本退出，等自己的引擎装好规则以后撤掉：中间没有不受保护的空档。
//! 过渡规则与引擎刚启动时的一样，用另外两个子层，不与旧版本的冲突。
//!
//! 装不上过渡规则，说明新版本的引擎也装不上：这时不接替，旧版本继续运行。

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::config::{Config, Loaded};
use crate::controller::{Controller, Firewall};
use crate::discovery::{self, WatchSettings};

/// 过渡规则最多保留多久：引擎一直起不来时，不能让用户一直断着网又看不出原因。
const MAX_HOLD: Duration = Duration::from_secs(60);

/// 装上了的过渡规则，丢弃时撤掉。
pub struct Interim {
    _release: Sender<()>,
}

/// 按 `config_path` 的配置装上过渡规则。还没有配置文件时没有要保护的，什么也不装。
pub fn install(
    config_path: &Path,
    open: impl FnOnce() -> Result<Box<dyn Firewall>> + Send + 'static,
) -> Result<Option<Interim>> {
    let cfg = match Config::peek_startup(config_path) {
        Loaded::Missing => return Ok(None),
        Loaded::Ok(cfg) | Loaded::LastGood { cfg, .. } => cfg,
        Loaded::Failed { error, .. } => bail!("{error}"),
    };
    let learned = crate::learned_file(config_path);
    let (release, released) = mpsc::channel::<()>();
    let (tx, rx) = mpsc::channel();
    // 拦截后端不能换线程，由这个线程从头到尾拿着
    std::thread::Builder::new()
        .name("interim-rules".into())
        .spawn(move || match apply(cfg, learned, open) {
            Ok(rules) => {
                let _ = tx.send(Ok(()));
                if released.recv_timeout(MAX_HOLD) == Err(mpsc::RecvTimeoutError::Timeout) {
                    log::warn!("引擎 {} 秒内没有装好规则，不再保留过渡规则", MAX_HOLD.as_secs());
                }
                drop(rules);
            }
            Err(e) => {
                let _ = tx.send(Err(e));
            }
        })
        .context("无法创建线程")?;
    rx.recv().context("无法装上阻断规则")??;
    Ok(Some(Interim { _release: release }))
}

/// 与引擎启动时相同的步骤（见 `engine::run`）。引擎遇到错误会接着重试，这里直接报告。
fn apply(cfg: Config, learned: PathBuf, open: impl FnOnce() -> Result<Box<dyn Firewall>>) -> Result<Controller> {
    let mut ctrl = Controller::new(cfg.clone(), open()?);
    ctrl.apply_rules()?;
    if cfg.behavior.start_blocked {
        ctrl.block_for("正在更新")?;
    }
    let known = discovery::initial_extra(&WatchSettings::from_config(&cfg, 0), Some(learned), &discovery::default_system_dirs());
    ctrl.set_extra(known.extra.into_iter().map(|x| x.path).collect())?;
    Ok(ctrl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RawConfig;
    use crate::controller::Rules;
    use std::sync::{Arc, Mutex};

    /// 记下装了什么；丢弃时记「撤掉」。
    struct Fake {
        log: Arc<Mutex<Vec<String>>>,
        blocked: bool,
        fail: bool,
    }

    impl Firewall for Fake {
        fn block(&mut self) -> Result<()> {
            if self.fail {
                bail!("拒绝访问");
            }
            self.blocked = true;
            self.log.lock().unwrap().push("阻断".into());
            Ok(())
        }
        fn unblock(&mut self) -> Result<()> {
            self.blocked = false;
            Ok(())
        }
        fn is_blocked(&self) -> bool {
            self.blocked
        }
        fn set_rules(&mut self, rules: Rules) -> Result<()> {
            self.log.lock().unwrap().push(format!("{} 个应用，防泄露锁 {}", rules.apps.len(), rules.leak_lock.is_some()));
            Ok(())
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            self.log.lock().unwrap().push("撤掉".into());
        }
    }

    fn setup(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("eg-interim-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        (dir.join("config.toml"), dir)
    }

    fn try_install(config: &Path, fail: bool) -> (Result<Option<Interim>>, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        (install(config, move || Ok(Box::new(Fake { log: l, blocked: false, fail }))), log)
    }

    #[test]
    fn rules_stay_until_released() {
        let (config, dir) = setup("ok");
        let app = if cfg!(windows) { r"C:\a\curl.exe" } else { "/opt/a/curl" };
        let mut raw = RawConfig { apps: vec![app.into()], ..Default::default() };
        raw.leak_lock.enabled = true;
        std::fs::write(&config, toml::to_string(&raw).unwrap()).unwrap();
        let (r, log) = try_install(&config, false);
        let rules = r.unwrap().expect("有要保护的");
        let now = log.lock().unwrap().clone();
        assert!(now.contains(&"1 个应用，防泄露锁 true".to_owned()) && now.contains(&"阻断".to_owned()), "{now:?}");
        assert!(!now.contains(&"撤掉".to_owned()));
        drop(rules);
        for _ in 0..200 {
            if log.lock().unwrap().last().is_some_and(|l| l == "撤掉") {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(log.lock().unwrap().last().unwrap(), "撤掉");
        // 只看不动：旁边没有多出文件
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn problems_are_reported_instead_of_taking_over() {
        let (config, dir) = setup("bad");
        assert!(try_install(&config, false).0.unwrap().is_none(), "还没有配置");
        std::fs::write(&config, "apps = 1\n[").unwrap();
        assert!(try_install(&config, false).0.is_err(), "读不懂配置");
        std::fs::write(&config, toml::to_string(&RawConfig::default()).unwrap()).unwrap();
        let e = try_install(&config, true).0.err().expect("装不上规则");
        assert!(format!("{e:#}").contains("拒绝访问"), "{e:#}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
