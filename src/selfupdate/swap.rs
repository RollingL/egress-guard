//! 用改名的办法换上新文件：旧的挪进备份文件夹，新的挪到原来的位置；中途出错时全部换回来。
//!
//! 新旧文件在同一个磁盘分区上，改名不复制内容。Windows 上正在运行的程序文件不能覆盖、不能删除，但可以改名。

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};

/// 要换上的一个文件或文件夹（macOS 的 .app）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// 已经准备好的新文件。
    pub new: PathBuf,
    /// 装在哪里。
    pub dst: PathBuf,
}

/// 已经换上的文件，可以换回来。
#[derive(Debug)]
pub struct Swapped {
    /// 换上的文件，和原来的文件现在在哪里（原来没有这个文件时为 None）。
    done: Vec<(Item, Option<PathBuf>)>,
}

/// 依次换上 `items`，原来的文件放进 `backup`。出错时已经换上的全部换回来。
pub fn swap(items: &[Item], backup: &Path) -> Result<Swapped> {
    std::fs::create_dir_all(backup).with_context(|| format!("无法创建 {}", backup.display()))?;
    let mut s = Swapped { done: Vec::new() };
    for it in items {
        if let Err(e) = s.put(it, backup) {
            return Err(match s.undo() {
                Ok(()) => e,
                Err(u) => e.context(format!("{u:#}")),
            });
        }
    }
    Ok(s)
}

impl Swapped {
    fn put(&mut self, it: &Item, backup: &Path) -> Result<()> {
        let old = match std::fs::symlink_metadata(&it.dst) {
            Ok(_) => {
                let old = backup.join(it.dst.file_name().context("文件名")?);
                rename(&it.dst, &old)?;
                Some(old)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| format!("无法读取 {}", it.dst.display())),
        };
        // 先记下再挪新的：挪不过去时由 undo 把旧的放回去
        self.done.push((it.clone(), old));
        rename(&it.new, &it.dst)
    }

    /// 全部换回来：新的挪回原处，旧的放回原来的位置。有一个换不回来也接着换其他的。
    pub fn undo(self) -> Result<()> {
        let mut failed = Vec::new();
        for (it, old) in self.done.iter().rev() {
            // 新文件没挪过去时，原来的位置上没有东西
            let back = if it.dst.symlink_metadata().is_ok() { rename(&it.dst, &it.new) } else { Ok(()) };
            let back = back.and_then(|()| old.as_ref().map_or(Ok(()), |old| rename(old, &it.dst)));
            if let Err(e) = back {
                log::error!("{e:#}");
                failed.push(match old {
                    Some(old) => format!("请把 {} 移回 {}", old.display(), it.dst.display()),
                    None => format!("请删除 {}", it.dst.display()),
                });
            }
        }
        if !failed.is_empty() {
            bail!("没能恢复原来的文件，{}", failed.join("；"));
        }
        Ok(())
    }
}

/// 改名。Windows 上刚写好的文件可能正被杀毒软件扫描，刚结束的程序也可能还占着文件：改不了时过一会儿再试。
fn rename(from: &Path, to: &Path) -> Result<()> {
    let mut wait = Duration::from_millis(50);
    loop {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) if in_use(&e) && wait < Duration::from_secs(4) => {
                std::thread::sleep(wait);
                wait *= 2;
            }
            Err(e) => return Err(e).with_context(|| format!("无法把 {} 移到 {}", from.display(), to.display())),
        }
    }
}

/// 文件正被别的程序占用（ERROR_ACCESS_DENIED、ERROR_SHARING_VIOLATION、ERROR_LOCK_VIOLATION）。
fn in_use(e: &std::io::Error) -> bool {
    cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32 | 33))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Dirs {
        root: PathBuf,
    }

    impl Dirs {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("eg-swap-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("new")).unwrap();
            Self { root }
        }
        fn put(&self, name: &str, text: &str) -> PathBuf {
            let p = self.root.join(name);
            fs::write(&p, text).unwrap();
            p
        }
        fn text(&self, name: &str) -> Option<String> {
            fs::read_to_string(self.root.join(name)).ok()
        }
        fn item(&self, name: &str) -> Item {
            Item { new: self.root.join("new").join(name), dst: self.root.join(name) }
        }
    }

    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn swaps_and_undoes() {
        let d = Dirs::new("ok");
        for n in ["a", "b"] {
            d.put(n, &format!("旧 {n}"));
            d.put(&format!("new/{n}"), &format!("新 {n}"));
        }
        d.put("new/c", "新 c");
        let items = [d.item("a"), d.item("c"), d.item("b")];
        let s = swap(&items, &d.root.join("old")).unwrap();
        for n in ["a", "b", "c"] {
            assert_eq!(d.text(n), Some(format!("新 {n}")));
        }
        assert_eq!(d.text("old/a"), Some("旧 a".into()));
        s.undo().unwrap();
        for n in ["a", "b"] {
            assert_eq!(d.text(n), Some(format!("旧 {n}")));
        }
        assert_eq!(d.text("c"), None, "原来没有的文件不留下");
        // 换回来以后还能再换一次（重试）
        swap(&items, &d.root.join("old")).unwrap();
        assert_eq!(d.text("a"), Some("新 a".into()));
    }

    #[test]
    fn failure_in_the_middle_restores_everything() {
        let d = Dirs::new("fail");
        d.put("a", "旧 a");
        d.put("b", "旧 b");
        d.put("new/a", "新 a");
        // new/b 不存在：换到 b 时失败
        let e = swap(&[d.item("a"), d.item("b")], &d.root.join("old")).unwrap_err();
        assert!(format!("{e:#}").contains("无法把"), "{e:#}");
        assert_eq!(d.text("a"), Some("旧 a".into()));
        assert_eq!(d.text("b"), Some("旧 b".into()));
        assert_eq!(d.text("new/a"), Some("新 a".into()));
    }

    /// 文件夹（macOS 的 .app）整个换。
    #[test]
    fn swaps_directories() {
        let d = Dirs::new("dir");
        for (n, v) in [("X.app", "旧"), ("new/X.app", "新")] {
            fs::create_dir_all(d.root.join(n).join("Contents")).unwrap();
            d.put(&format!("{n}/Contents/v"), v);
        }
        let s = swap(&[d.item("X.app")], &d.root.join("old")).unwrap();
        assert_eq!(d.text("X.app/Contents/v"), Some("新".into()));
        s.undo().unwrap();
        assert_eq!(d.text("X.app/Contents/v"), Some("旧".into()));
    }

    #[test]
    fn undo_reports_what_to_do_by_hand() {
        let d = Dirs::new("lost");
        d.put("a", "旧 a");
        d.put("new/a", "新 a");
        let s = swap(&[d.item("a")], &d.root.join("old")).unwrap();
        fs::remove_file(d.root.join("old/a")).unwrap();
        let e = format!("{:#}", s.undo().unwrap_err());
        assert!(e.contains("请把") && e.contains("移回"), "{e}");
    }
}
