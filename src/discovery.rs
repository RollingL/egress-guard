//! 自动识别受控应用的关联程序：
//!
//! - **子进程**：周期性扫描进程树，受控应用（及已识别程序）的后代进程，即使是不同的 exe，
//!   也会被记录并加入阻断。识别结果写入 `learned-apps.txt`，下次启动时立即生效。
//! - **同目录**（可选）：受控应用 exe 所在目录（含子目录）下的全部 exe。
//!
//! 系统目录（Windows 的 %WINDIR%，macOS 的 /System、/usr/bin 等）下的程序永远不会被自动加入，
//! 以免误伤系统组件（例如应用调用 cmd.exe、powershell.exe、conhost.exe 或 /bin/sh）。
//!
//! 识别到的子进程是常见浏览器时不自动加入，先列为「待确认」（见 [`is_browser`]）。

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::{ChildMode, Config};
use crate::engine::Event;

/// 路径比较用的规范形式（统一反斜杠、小写），与运行平台无关。
pub fn normalize(p: &str) -> String {
    p.replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

pub fn normalize_path(p: &Path) -> String {
    normalize(&p.to_string_lossy())
}

/// Windows 路径的父目录（规范形式），与运行平台无关。
fn parent_dir(norm: &str) -> Option<&str> {
    norm.rsplit_once('\\').map(|(d, _)| d)
}

/// 本平台的系统目录（规范形式）。
pub fn default_system_dirs() -> Vec<String> {
    let dirs: Vec<String> = if cfg!(windows) {
        vec![std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into())]
    } else if cfg!(target_os = "macos") {
        ["/System", "/usr/bin", "/usr/sbin", "/usr/libexec", "/bin", "/sbin", "/Library/Apple"]
            .map(String::from)
            .to_vec()
    } else {
        ["/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec", "/bin", "/sbin"].map(String::from).to_vec()
    };
    dirs.iter().map(|d| normalize(d)).collect()
}

/// 是否位于系统目录下。
pub fn is_system_path(norm: &str, system_dirs: &[String]) -> bool {
    system_dirs
        .iter()
        .any(|d| !d.is_empty() && (norm == d || norm.starts_with(&format!("{d}\\"))))
}

/// Windows 目录是否太宽泛，不能整体扫描（盘符根目录及一级目录、Program Files、Common Files、AppData 等）。
pub fn is_too_broad_dir(dir_norm: &str, system_dirs: &[String]) -> bool {
    if is_system_path(dir_norm, system_dirs) {
        return true;
    }
    // parts[0] 为盘符（或 UNC 主机名）。根目录和一级目录（如 C:\Tools）都可能装着许多无关程序。
    let parts: Vec<&str> = dir_norm.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() < 3 {
        return true;
    }
    let rel = parts[1..].join("\\");
    const BROAD: &[&str] = &[
        "program files\\common files",
        "program files (x86)\\common files",
        "program files\\windowsapps",
        "programdata\\microsoft",
        "users\\public",
        "users\\default",
    ];
    if BROAD.contains(&rel.as_str()) {
        return true;
    }
    // users\<name>\... 下的常见公共目录
    if parts[1] == "users" {
        let rest = parts[3..].join("\\");
        const USER_BROAD: &[&str] = &[
            "",
            "appdata",
            "appdata\\local",
            "appdata\\roaming",
            "appdata\\locallow",
            "appdata\\local\\programs",
            "appdata\\local\\temp",
            "appdata\\local\\microsoft\\windowsapps",
            "desktop",
            "downloads",
            "documents",
        ];
        return USER_BROAD.contains(&rest.as_str());
    }
    false
}

/// 进程快照中的一项。
#[derive(Debug, Clone)]
pub struct ProcEntry {
    pub pid: u32,
    pub ppid: u32,
    /// 创建时间（任意单调单位，用于识别 PID 复用）。
    pub created: u64,
    /// exe 完整路径；无法获取时为空。
    pub path: String,
}

/// 一个程序所属的受控应用（规范路径）。同一个辅助程序可以被多个受控应用启动。
pub type Roots = BTreeSet<String>;

/// 程序（规范路径）属于哪个目标：完全相同，或者位于作为目标的 `.app` 应用包里
/// （macOS 上受控应用通常是应用包本身，例如 `/Applications/Foo.app`，进程路径是包内的可执行文件）。
/// 返回目标的键和值。
pub fn lookup_target<'a, V>(norm: &str, targets: &'a HashMap<String, V>) -> Option<(&'a String, &'a V)> {
    if let Some(kv) = targets.get_key_value(norm) {
        return Some(kv);
    }
    norm.match_indices(".app\\").find_map(|(i, _)| targets.get_key_value(&norm[..i + 4]))
}

/// 常见浏览器的程序名（Windows，规范形式）。
const BROWSER_EXES: &[&str] = &[
    "chrome.exe",
    "chromium.exe",
    "msedge.exe",
    "iexplore.exe",
    "firefox.exe",
    "librewolf.exe",
    "waterfox.exe",
    "floorp.exe",
    "zen.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "thorium.exe",
    "arc.exe",
    "browser.exe", // Yandex
    "360se.exe",
    "360chrome.exe",
    "360chromex.exe",
    "qqbrowser.exe",
    "sogouexplorer.exe",
    "ucbrowser.exe",
    "maxthon.exe",
    "liebao.exe",
    "2345explorer.exe",
    "quark.exe",
];

/// 常见浏览器的应用包名（macOS，规范形式，不含 `.app`）。包名相同或以「名字 + 空格」开头都算，
/// 例如 `google chrome canary`、`firefox developer edition`。
const BROWSER_BUNDLES: &[&str] = &[
    "safari",
    "google chrome",
    "chromium",
    "microsoft edge",
    "firefox",
    "librewolf",
    "waterfox",
    "floorp",
    "zen",
    "brave browser",
    "opera",
    "vivaldi",
    "arc",
    "orion",
    "tor browser",
    "yandex",
    "duckduckgo",
    "qqbrowser",
    "quark",
];

/// 程序（规范路径）是不是常见浏览器：Windows 按程序名，macOS 按最外层 `.app` 包名（包里的辅助程序也算）。
///
/// 受控应用里点开网页链接、而浏览器还没开时，浏览器会作为它的子进程启动。阻断按程序路径生效，
/// 自动加入会让浏览器从此断网，所以识别到浏览器时先列为待确认，由用户决定。
/// 嵌入式网页组件（例如 Windows 的 msedgewebview2.exe）属于受控应用自己的联网，不在其列。
pub fn is_browser(norm: &str) -> bool {
    let name = norm.rsplit('\\').next().unwrap_or(norm);
    if BROWSER_EXES.contains(&name) {
        return true;
    }
    norm.split('\\').find_map(|c| c.strip_suffix(".app")).is_some_and(|bundle| {
        BROWSER_BUNDLES
            .iter()
            .any(|b| bundle.strip_prefix(b).is_some_and(|rest| rest.is_empty() || rest.starts_with(' ')))
    })
}

/// 识别到、等待用户确认的浏览器：确认前不阻断，它启动的程序也不识别。
/// 所属受控应用本身就是浏览器时（用户明确要阻断浏览器）不需要确认。
/// `roots` 只传还在配置里的（见 [`active_roots`]）：以前受控、现在已经移除的浏览器启动过它，不算用户要阻断它。
fn needs_confirm(key: &str, roots: &Roots, learned: &Learned) -> bool {
    is_browser(key) && !learned.confirmed.contains(key) && !roots.iter().any(|r| is_browser(r))
}

/// 记录里的所属受控应用中，现在还在配置里的那些（`apps`：配置里的受控应用，规范路径）。
fn active_roots(roots: &Roots, apps: &HashSet<String>) -> Roots {
    roots.iter().filter(|r| apps.contains(*r)).cloned().collect()
}

/// 目标本身就是受控应用（而不是识别出来的关联程序）。
fn is_direct(key: &str, roots: &Roots) -> bool {
    roots.contains(key)
}

/// 最近几次扫描里见到的目标进程和已归属到受控应用的后代进程：PID → 创建时间、所属受控应用。
///
/// 父进程在识别线程看到子进程之前就退出时（启动器启动游戏后马上退出、批处理或 PowerShell 包装、
/// 已识别程序启动工作进程后退出），子进程的祖先链在快照里断开。Windows 上孤儿进程仍保留原来的父 PID，
/// 靠这里记住的父进程接上；macOS 上孤儿进程的父进程会变成 launchd（PID 1），用不到这里。
/// 父进程只活了不到一个扫描间隔、一次也没被看到时仍然接不上。
#[derive(Default)]
pub struct Tainted {
    procs: HashMap<u32, TaintedProc>,
    /// 已经做过的扫描次数。
    scans: u64,
}

struct TaintedProc {
    created: u64,
    roots: Roots,
    /// 最后一次作为目标或已归属的后代出现在快照里的扫描。
    seen: u64,
    /// 之后快照里同一 PID 的另一个进程（PID 已被复用）最早的创建时间：这个进程在那之前已经退出，
    /// 那之后创建的进程不会是它的子进程。
    reused: Option<u64>,
    /// 第一次不在快照里时，那次快照里最晚的创建时间。它的子进程都在它退出前创建，还活着的都在那次快照里，
    /// 所以都不晚于这个时间；更晚创建的是复用了这个 PID、又在两次扫描之间退出的进程的子进程。
    gone: Option<u64>,
}

/// 进程退出后还记住它几次扫描（约 6 秒）。
const TAINT_SCANS: u64 = 3;

impl Tainted {
    pub fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }

    /// 快照里已经没有（或 PID 已被复用）的父进程 `ppid`：最近见过、而且不晚于子进程创建时，返回它所属的受控应用。
    fn parent(&self, ppid: u32, child_created: u64) -> Option<&Roots> {
        let t = self.procs.get(&ppid)?;
        (t.created <= child_created
            && t.reused.is_none_or(|r| child_created < r)
            && t.gone.is_none_or(|g| child_created <= g))
            .then_some(&t.roots)
    }

    /// 记下这次扫描的结果（`roots[i]`：第 i 个进程是目标或已归属的后代时，它所属的受控应用），
    /// 忘掉几次扫描都没再见到的。
    fn update(&mut self, procs: &[ProcEntry], roots: Vec<Option<Roots>>) {
        self.scans += 1;
        for (p, roots) in procs.iter().zip(roots) {
            match roots {
                // 创建时间未知的无法排除 PID 复用，不记
                Some(roots) if p.created != 0 => {
                    let t = TaintedProc { created: p.created, roots, seen: self.scans, reused: None, gone: None };
                    self.procs.insert(p.pid, t);
                }
                _ => {
                    if let Some(t) = self.procs.get_mut(&p.pid).filter(|t| t.created != p.created) {
                        t.reused = Some(t.reused.map_or(p.created, |r| r.min(p.created)));
                    }
                }
            }
        }
        let scans = self.scans;
        self.procs.retain(|_, t| scans - t.seen < TAINT_SCANS);
        // 这次快照里没有的（已经退出）：记下这次快照里最晚的创建时间（见 `TaintedProc::gone`）
        let present: HashSet<(u32, u64)> = procs.iter().map(|p| (p.pid, p.created)).collect();
        let newest = procs.iter().map(|p| p.created).max();
        for (pid, t) in &mut self.procs {
            if t.gone.is_none() && !present.contains(&(*pid, t.created)) {
                t.gone = newest;
            }
        }
    }
}

/// 找出所有“祖先链上有目标进程”的进程，以及最近那个目标祖先所属的受控应用。
/// `targets`：目标程序的规范路径 → 它所属的受控应用（规范路径）。
///
/// 受控应用本身（及其 .app 包里的程序）不算；已经识别过的辅助程序照样返回：
/// 它可能这次是被另一个受控应用启动的，需要补记这个来源。
/// 祖先链经过一个不是目标的浏览器（待确认或已忽略）时断开：浏览器自己的辅助进程、
/// 从浏览器里打开的程序都不属于受控应用。
/// 父进程已经不在快照里（或 PID 已被复用）时，看 `recent` 里记住的最近几次扫描见过的目标和后代；
/// 这次的目标进程和找到的后代也记进去。
/// 返回 (进程下标, 所属受控应用)。
pub fn descendants_of_targets(
    procs: &[ProcEntry],
    targets: &HashMap<String, Roots>,
    recent: &mut Tainted,
) -> Vec<(usize, Roots)> {
    let by_pid: HashMap<u32, usize> = procs.iter().enumerate().map(|(i, p)| (p.pid, i)).collect();
    // 每个进程只规范化一次路径（祖先链会反复经过同一个进程）
    let hits: Vec<Option<(&String, &Roots)>> = procs
        .iter()
        .map(|p| if p.path.is_empty() { None } else { lookup_target(&normalize(&p.path), targets) })
        .collect();
    // 是不是浏览器：同上，祖先链反复经过同一个进程时只判断一次
    let browser: Vec<std::cell::OnceCell<bool>> = procs.iter().map(|_| std::cell::OnceCell::new()).collect();
    let browser_at =
        |i: usize| *browser[i].get_or_init(|| !procs[i].path.is_empty() && is_browser(&normalize(&procs[i].path)));
    // 记住的进程只归属到还在配置里的受控应用（设置可能刚改过）
    let active: HashSet<&String> = targets.values().flatten().collect();
    let mut out = Vec::new();
    for (i, p) in procs.iter().enumerate() {
        if p.pid <= 4 || hits[i].is_some_and(|(k, r)| is_direct(k, r)) {
            continue;
        }
        let mut cur = p;
        for _ in 0..32 {
            // 创建时间未知（0）时无法排除 PID 复用，保守起见断开链条
            if cur.created == 0 || cur.ppid == cur.pid {
                break;
            }
            match by_pid.get(&cur.ppid).map(|&pi| (pi, &procs[pi])) {
                // 父进程还在。比子进程晚创建的不是父进程（父 PID 已被复用），按已经退出处理
                Some((pi, parent)) if parent.created != 0 && parent.created <= cur.created => {
                    if let Some((_, roots)) = hits[pi] {
                        out.push((i, roots.clone()));
                        break;
                    }
                    if browser_at(pi) {
                        break;
                    }
                    cur = parent;
                }
                Some((_, parent)) if parent.created == 0 => break,
                // 父进程已经退出（Windows 上孤儿进程保留原来的父 PID）：最近见过的目标或后代也算
                _ => {
                    if let Some(r) = recent.parent(cur.ppid, cur.created) {
                        let roots: Roots = r.iter().filter(|r| active.contains(r)).cloned().collect();
                        if !roots.is_empty() {
                            out.push((i, roots));
                        }
                    }
                    break;
                }
            }
        }
    }
    // 记下这次的目标进程和找到的后代。不是目标的浏览器不记：经过它的祖先链要断开
    let mut tainted: Vec<Option<Roots>> = hits.iter().map(|h| h.map(|(_, r)| r.clone())).collect();
    for (i, roots) in &out {
        if tainted[*i].is_none() && !browser_at(*i) {
            tainted[*i] = Some(roots.clone());
        }
    }
    recent.update(procs, tainted);
    out
}

/// 受控应用"所在目录"模式要扫描的目录。
///
/// - Windows 路径：exe 所在目录（太宽泛的目录除外）。
/// - Unix 路径（macOS）：应用所在的最外层 `.app` 包，例如
///   `/Applications/Foo.app/Contents/MacOS/foo` 扫描 `/Applications/Foo.app`；不在 `.app` 包里的程序不整体扫描。
pub fn app_scan_root(app: &Path, system_dirs: &[String]) -> Option<PathBuf> {
    let text = app.to_string_lossy();
    if crate::config::is_windows_absolute(&text) {
        let norm = normalize(&text);
        let dir_norm = parent_dir(&norm)?;
        if is_too_broad_dir(dir_norm, system_dirs) {
            return None;
        }
        return app.parent().map(Path::to_path_buf);
    }
    let bundle = app
        .ancestors()
        .filter(|a| a.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")))
        .last()?;
    (!is_system_path(&normalize_path(bundle), system_dirs)).then(|| bundle.to_path_buf())
}

/// 是否为可执行程序：Windows 上看扩展名 .exe；Unix 上还看可执行权限位。
fn is_program(path: &Path, meta: &std::fs::Metadata) -> bool {
    if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 != 0 {
            return true;
        }
    }
    let _ = meta;
    false
}

/// 递归列出目录下的程序（限制深度和数量）。
pub fn scan_dir_exes(dir: &Path, max_depth: usize, max_count: usize) -> Vec<PathBuf> {
    let mut scan = DirWalk::new(dir);
    while !scan.step(max_depth, max_count, usize::MAX).0 {}
    scan.found
}

/// 扩展名是 .exe 的不必再取文件属性；其余的（Unix 上没有扩展名的可执行文件）才看权限位。
fn is_program_entry(path: &Path, entry: &std::fs::DirEntry) -> bool {
    if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        return true;
    }
    cfg!(unix) && entry.metadata().is_ok_and(|m| is_program(path, &m))
}

/// 可以分几次走完的目录遍历：每次最多看大约 `budget` 个条目（按整个目录计），下次从停下的位置继续。
struct DirWalk {
    stack: Vec<(PathBuf, usize)>,
    found: Vec<PathBuf>,
}

impl DirWalk {
    fn new(root: &Path) -> Self {
        Self { stack: vec![(root.to_path_buf(), 0)], found: Vec::new() }
    }

    /// 走一批；返回（是否已经走完，这一批看过的条目数）。
    fn step(&mut self, max_depth: usize, max_count: usize, budget: usize) -> (bool, usize) {
        let mut n = 0usize;
        while let Some((d, depth)) = self.stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else { continue };
            for entry in rd.flatten() {
                n += 1;
                let Ok(ft) = entry.file_type() else { continue };
                let path = entry.path();
                if ft.is_dir() && !ft.is_symlink() {
                    if depth < max_depth {
                        self.stack.push((path, depth + 1));
                    }
                } else if ft.is_file() && is_program_entry(&path, &entry) {
                    self.found.push(path);
                    if self.found.len() >= max_count {
                        self.stack.clear();
                        return (true, n);
                    }
                }
            }
            if n >= budget {
                return (self.stack.is_empty(), n);
            }
        }
        (true, n)
    }
}

/// 一轮应用目录扫描（同目录模式）：依次走完每个根目录，可以分批进行。整轮完成后才替换旧结果。
struct AppDirScan {
    roots: Vec<(PathBuf, Roots)>,
    next: usize,
    walk: Option<DirWalk>,
    found: Vec<(PathBuf, Roots)>,
}

impl AppDirScan {
    fn new(roots: Vec<(PathBuf, Roots)>) -> Self {
        Self { roots, next: 0, walk: None, found: Vec::new() }
    }

    /// 走一批（最多大约 `budget` 个条目、`time` 时间）；返回是否整轮完成。
    fn step(&mut self, budget: usize, time: Duration) -> bool {
        let start = Instant::now();
        let mut left = budget;
        loop {
            if self.walk.is_none() {
                let Some((root, _)) = self.roots.get(self.next) else { return true };
                self.walk = Some(DirWalk::new(root));
            }
            let walk = self.walk.as_mut().unwrap();
            // macOS 应用包的辅助程序可能嵌套较深（Frameworks/…/Helpers/…app/Contents/MacOS）
            let (done, used) = walk.step(12, 1000, left);
            left = left.saturating_sub(used);
            if done {
                let owners = self.roots[self.next].1.clone();
                let walk = self.walk.take().unwrap();
                self.found.extend(walk.found.into_iter().map(|p| (p, owners.clone())));
                self.next += 1;
            }
            if left == 0 || start.elapsed() >= time {
                return self.next >= self.roots.len();
            }
        }
    }
}

/// 自动识别到的程序的来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    /// 受控应用启动的子进程。
    Child,
    /// 受控应用所在目录下的程序。
    AppDir,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraApp {
    pub path: PathBuf,
    pub source: Source,
}

/// 识别到、等待用户确认是否一并阻断的浏览器（见 [`is_browser`]）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingChild {
    pub path: PathBuf,
    /// 启动它的受控应用（配置里的写法）。
    pub apps: Vec<PathBuf>,
}

/// 识别结果：一并阻断的程序，和等待确认的浏览器。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    pub extra: Vec<ExtraApp>,
    pub pending: Vec<PendingChild>,
}

/// 已识别的子进程程序及其所属的受控应用，持久化为文本文件（每行"子程序路径<TAB>受控应用路径"，
/// 同一个子程序属于多个受控应用时有多行；与只有一个来源的旧文件兼容）。
/// 子程序只要还有一个所属应用在配置里就继续生效；全部移出配置后不再生效。
///
/// 用户确认要阻断的浏览器记为 `#confirmed<TAB>规范路径`：旧版本把它当注释跳过（照旧直接阻断浏览器）。
///
/// 改动先记在内存里，由 [`Learned::flush`] 一次写入（识别线程每轮扫描最多写一次）。
pub struct Learned {
    file: Option<PathBuf>,
    /// 规范路径 → (原始路径, 所属受控应用的规范路径)
    map: BTreeMap<String, (PathBuf, Roots)>,
    /// 用户确认要阻断的浏览器（规范路径）。
    confirmed: BTreeSet<String>,
    /// 有改动还没写入文件。
    dirty: bool,
    /// 文件在、但读不出来（不是「不存在」）：先不写入，免得用不全的记录把它覆盖掉；之后再试着读（[`Learned::retry_read`]）。
    unread: bool,
    /// 上一次写文件失败了：之后每一轮重试（只在第一次失败时警告），写成功时说一声。
    save_failed: bool,
}

const CONFIRMED_PREFIX: &str = "#confirmed\t";

/// 子进程记录超过这么多条时，启动时清掉文件已经不在了的（见 [`Learned::prune`]）。
const PRUNE_ABOVE: usize = 200;

impl Learned {
    pub fn load(file: Option<PathBuf>) -> Self {
        let mut me =
            Self { file, map: BTreeMap::new(), confirmed: BTreeSet::new(), dirty: false, unread: false, save_failed: false };
        if let Err(e) = me.read_file() {
            me.unread = true;
            if let Some(f) = &me.file {
                log::warn!("无法读取子进程记录 {}: {e}；先不写入这个文件（免得覆盖原有的记录），稍后再试", f.display());
            }
        }
        me
    }

    /// 读入文件里的记录，与内存里的合并。文件不存在不算出错。
    fn read_file(&mut self) -> std::io::Result<()> {
        let Some(f) = &self.file else { return Ok(()) };
        let bytes = match std::fs::read(f) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        // 逐行解析：手工用其他编码（GBK 等）编辑过、有字节不是 UTF-8 时，只影响那几行，其余的记录照常读入
        let text = String::from_utf8_lossy(&bytes);
        if matches!(text, std::borrow::Cow::Owned(_)) {
            log::warn!("子进程记录 {} 里有不是 UTF-8 的内容（可能用其他编码编辑过），这几行的路径无法识别", f.display());
        }
        for line in text.lines() {
            if let Some(p) = line.strip_prefix(CONFIRMED_PREFIX) {
                self.confirmed.insert(normalize(p.trim()));
                continue;
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // 没有所属应用的旧格式记录直接丢弃
            if let Some((child, root)) = line.split_once('\t') {
                self.map
                    .entry(normalize(child.trim()))
                    .or_insert_with(|| (PathBuf::from(child.trim()), Roots::new()))
                    .1
                    .insert(normalize(root.trim()));
            }
        }
        Ok(())
    }

    /// 之前读不出来的文件再读一次：读到了就与内存里的记录合并，之后照常写入。
    pub fn retry_read(&mut self) {
        if self.unread && self.read_file().is_ok() {
            self.unread = false;
            if let Some(f) = &self.file {
                log::info!("已读取子进程记录 {}", f.display());
            }
        }
    }

    /// 记录太多时去掉文件已经不在了的。有的程序每次更新、每次启动都换目录（`app-1.2.3\`、临时目录），
    /// 旧路径只增不减，Windows 上每一条都要隔几秒查一次文件有没有出现。去掉的以后再运行时会重新识别。
    /// 一时读不到的留着（见 [`crate::file_gone`]），用户确认过的浏览器（`confirmed`）不动。
    fn prune(&mut self) {
        let before = self.map.len();
        if before <= PRUNE_ABOVE {
            return;
        }
        self.map.retain(|_, (p, _)| !crate::file_gone(p));
        let gone = before - self.map.len();
        if gone > 0 {
            self.dirty = true;
            log::info!("子进程记录有 {before} 条，去掉文件已经不在了的 {gone} 条");
        }
    }

    /// 用户确认阻断这个浏览器，返回是否是新的确认。
    pub fn confirm(&mut self, path: &Path) -> bool {
        if !self.confirmed.insert(normalize_path(path)) {
            return false;
        }
        self.dirty = true;
        true
    }

    /// 记下"这个子程序属于这个受控应用"，返回是否是新的关系。
    pub fn add(&mut self, path: &Path, root_norm: &str) -> bool {
        let key = normalize_path(path);
        let entry = self.map.entry(key).or_insert_with(|| (path.to_path_buf(), Roots::new()));
        if !entry.1.insert(root_norm.to_owned()) {
            return false;
        }
        self.dirty = true;
        true
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.confirmed.clear();
        // 用户要清空：文件里原有的记录都不要了，读不出来也照样覆盖
        self.unread = false;
        self.dirty = true;
    }

    /// (规范路径, 原始路径, 所属受控应用的规范路径)
    pub fn iter(&self) -> impl Iterator<Item = (&String, &PathBuf, &Roots)> {
        self.map.iter().map(|(k, (p, r))| (k, p, r))
    }

    /// 有改动时写入文件（整个文件重写并同步到磁盘）。文件读不出来时先不写，等读到以后合并再写；
    /// 写失败时留着改动，下一轮再写。
    pub fn flush(&mut self) {
        if self.dirty && !self.unread {
            self.dirty = !self.save();
        }
    }

    /// 写入文件，返回是否成功（没有文件时算成功）。
    fn save(&mut self) -> bool {
        let Some(f) = &self.file else { return true };
        let mut text = String::from("# egress-guard 自动识别的子进程程序：子程序路径<TAB>所属受控应用（可删除此文件以清空）\n");
        for (p, roots) in self.map.values() {
            for root in roots {
                text.push_str(&format!("{}\t{}\n", p.to_string_lossy(), root));
            }
        }
        for c in &self.confirmed {
            text.push_str(&format!("{CONFIRMED_PREFIX}{c}\n"));
        }
        // 原子替换：写到一半崩溃不会留下截断的记录
        match crate::config::write_atomic(f, text.as_bytes(), None) {
            Ok(()) => {
                if std::mem::take(&mut self.save_failed) {
                    log::info!("子进程记录已保存到 {}", f.display());
                }
                true
            }
            Err(e) => {
                if std::mem::replace(&mut self.save_failed, true) {
                    log::debug!("仍然无法保存子进程记录 {}: {e}", f.display());
                } else {
                    log::warn!("无法保存子进程记录 {}: {e}；之后每一轮重试", f.display());
                }
                false
            }
        }
    }
}

/// 识别线程使用的设置（随配置更新）。
#[derive(Debug, Clone, Default)]
pub struct WatchSettings {
    pub apps: Vec<PathBuf>,
    pub mode: ChildMode,
    pub include_app_dir: bool,
    pub exclude: Vec<PathBuf>,
    /// 设置版本号，变化时立即重扫目录。
    pub version: u64,
    /// 请求清空子进程记录。
    pub clear_learned: bool,
    /// 用户确认要阻断、还没记下的浏览器。
    pub confirm: Vec<PathBuf>,
}

impl WatchSettings {
    pub fn from_config(cfg: &Config, version: u64) -> Self {
        Self {
            apps: cfg.apps.clone(),
            mode: cfg.children.mode,
            include_app_dir: cfg.children.include_app_dir,
            exclude: cfg.children.exclude.clone(),
            version,
            clear_learned: false,
            confirm: Vec::new(),
        }
    }
}

/// 进程快照函数：Windows 上为真实实现，其他平台返回空。
pub type SnapshotFn = fn() -> Vec<ProcEntry>;

/// 子进程识别的扫描间隔：受控应用启动的子进程最多晚这么久被识别并加入阻断。
const POLL: Duration = Duration::from_secs(2);
/// 上一轮应用目录核对完成后，隔多久开始下一轮。
const DIR_RESCAN: Duration = Duration::from_secs(30);
/// 定期核对应用目录时，每次（每个扫描间隔）最多查看的条目数和花的时间：大目录分几秒走完，
/// 不会把同一线程里的子进程识别推迟几秒。
const DIR_STEP_ENTRIES: usize = 2000;
const DIR_STEP_TIME: Duration = Duration::from_millis(50);

/// 启动识别线程。识别结果变化时向引擎发送 `Event::ExtraApps`。
pub fn spawn(
    settings: Arc<Mutex<WatchSettings>>,
    learned_file: Option<PathBuf>,
    snapshot: SnapshotFn,
    system_dirs: Vec<String>,
    tx: Sender<Event>,
) {
    std::thread::Builder::new()
        .name("child-watch".into())
        .spawn(move || run(settings, learned_file, snapshot, system_dirs, tx))
        .expect("无法创建子进程识别线程");
}

/// 受控应用所在目录模式要扫描的根目录及其所属的受控应用（include_app_dir 开启时）。
/// `warn`：报告太宽泛、不整体扫描的目录（只在设置变化后报告一次）。
fn app_dir_roots(s: &WatchSettings, system_dirs: &[String], warn: bool) -> Vec<(PathBuf, Roots)> {
    if !s.include_app_dir {
        return Vec::new();
    }
    let mut dirs: BTreeMap<String, (PathBuf, Roots)> = BTreeMap::new();
    for app in &s.apps {
        // 受控应用就是整个 .app 包：网络扩展按路径前缀匹配，包里的程序（包括更新后新增的）本来就都受控，
        // 不用扫描。受控应用是包里的单个程序时，才需要扫描找出同一个包里的其他程序。
        if is_whole_bundle(app) {
            continue;
        }
        let Some(root) = app_scan_root(app, system_dirs) else {
            if warn {
                log::warn!(
                    "目录太宽泛，不整体阻断: {}",
                    app.parent().map(|d| d.display().to_string()).unwrap_or_default()
                );
            }
            continue;
        };
        dirs.entry(normalize_path(&root)).or_insert_with(|| (root, Roots::new())).1.insert(normalize_path(app));
    }
    dirs.into_values().collect()
}

/// 受控应用是不是整个 macOS 应用包（Unix 路径，以 `.app` 结尾）。
fn is_whole_bundle(app: &Path) -> bool {
    !crate::config::is_windows_absolute(&app.to_string_lossy())
        && app.extension().is_some_and(|e| e.eq_ignore_ascii_case("app"))
}

/// 一次扫描完受控应用所在的目录。返回 (exe, 所属受控应用规范路径)；
/// 几个受控应用在同一个目录里时，目录下的程序同时属于它们。
fn scan_app_dirs(roots: Vec<(PathBuf, Roots)>) -> Vec<(PathBuf, Roots)> {
    let mut scan = AppDirScan::new(roots);
    while !scan.step(usize::MAX, Duration::MAX) {}
    scan.found
}

/// 当前生效的目标程序：规范路径 → 所属受控应用（只算还在配置里的）。
/// 被忽略的、所属应用都已不在配置中的记录不计入。
fn targets(s: &WatchSettings, learned: &Learned, dir_exes: &[(PathBuf, Roots)]) -> HashMap<String, Roots> {
    let excluded: HashSet<String> = s.exclude.iter().map(|p| normalize_path(p)).collect();
    let apps = configured(s);
    let mut t: HashMap<String, Roots> = HashMap::new();
    for k in &apps {
        t.entry(k.clone()).or_default().insert(k.clone());
    }
    let mut add = |k: &String, active: Roots| {
        if !active.is_empty() && !excluded.contains(k) {
            t.entry(k.clone()).or_default().extend(active);
        }
    };
    if s.mode == ChildMode::Tree {
        for (k, _, roots) in learned.iter() {
            let active = active_roots(roots, &apps);
            if !needs_confirm(k, &active, learned) {
                add(k, active);
            }
        }
    }
    for (p, roots) in dir_exes {
        add(&normalize_path(p), active_roots(roots, &apps));
    }
    t
}

/// 配置里的受控应用（规范路径）。
fn configured(s: &WatchSettings) -> HashSet<String> {
    s.apps.iter().map(|p| normalize_path(p)).collect()
}

/// 汇总需要额外阻断的程序（去掉已配置的和被忽略的）和等待确认的浏览器。
fn collect(s: &WatchSettings, learned: &Learned, dir_exes: &[(PathBuf, Roots)]) -> Found {
    let t = targets(s, learned, dir_exes);
    let configured = configured(s);
    let mut seen = configured.clone();
    let mut extra = Vec::new();
    for (k, p, _) in learned.iter() {
        if t.contains_key(k) && seen.insert(k.clone()) {
            extra.push(ExtraApp { path: p.clone(), source: Source::Child });
        }
    }
    for (p, _) in dir_exes {
        let k = normalize_path(p);
        if t.contains_key(&k) && seen.insert(k) {
            extra.push(ExtraApp { path: p.clone(), source: Source::AppDir });
        }
    }
    let mut pending = Vec::new();
    if s.mode == ChildMode::Tree {
        let excluded: HashSet<String> = s.exclude.iter().map(|p| normalize_path(p)).collect();
        for (k, p, roots) in learned.iter() {
            if seen.contains(k) || excluded.contains(k) || !needs_confirm(k, &active_roots(roots, &configured), learned) {
                continue;
            }
            let apps: Vec<PathBuf> = s.apps.iter().filter(|a| roots.contains(&normalize_path(a))).cloned().collect();
            if !apps.is_empty() {
                pending.push(PendingChild { path: p.clone(), apps });
            }
        }
    }
    Found { extra, pending }
}

/// 启动时同步计算一次（读取历史记录 + 目录扫描）。
pub fn initial_extra(s: &WatchSettings, learned_file: Option<PathBuf>, system_dirs: &[String]) -> Found {
    let learned = Learned::load(learned_file);
    collect(s, &learned, &scan_app_dirs(app_dir_roots(s, system_dirs, false)))
}

/// 有没有目标进程（受控应用、已识别程序、同目录程序）正在运行。
fn any_target_running(procs: &[ProcEntry], targets: &HashMap<String, Roots>) -> bool {
    procs.iter().any(|p| !p.path.is_empty() && lookup_target(&normalize(&p.path), targets).is_some())
}

/// 根据一次进程快照记下受控应用（及已识别程序）启动的子程序和它们的来源。
/// `recent`：最近几次扫描见过的目标和后代（父进程已经退出的子进程靠它归属）。
/// 返回是否找了后代：没有目标进程在运行、最近也没见过目标和后代时不必找。
fn learn_children(
    s: &WatchSettings,
    learned: &mut Learned,
    dir_exes: &[(PathBuf, Roots)],
    procs: &[ProcEntry],
    system_dirs: &[String],
    recent: &mut Tainted,
) -> bool {
    let t = targets(s, learned, dir_exes);
    // 目标进程刚刚退出时还要找：它启动的子进程可能这次才第一次出现
    if recent.is_empty() && !any_target_running(procs, &t) {
        return false;
    }
    let excluded: HashSet<String> = s.exclude.iter().map(|p| normalize_path(p)).collect();
    for (i, roots) in descendants_of_targets(procs, &t, recent) {
        let p = &procs[i];
        if p.path.is_empty() {
            continue;
        }
        let norm = normalize(&p.path);
        if is_system_path(&norm, system_dirs) || excluded.contains(&norm) {
            continue;
        }
        // 已经是目标、而且已经属于这个受控应用（例如同目录扫描到的程序）：不用再记
        let have = lookup_target(&norm, &t).map(|(_, r)| r);
        let known = have.is_some();
        for root in &roots {
            if have.is_some_and(|r| r.contains(root)) {
                continue;
            }
            if learned.add(Path::new(&p.path), root) {
                if known {
                    log::info!("{} 也由 {root} 启动，记下这个来源 (PID {})", p.path, p.pid);
                } else if learned.map.get(&norm).is_some_and(|(_, r)| needs_confirm(&norm, &active_roots(r, &configured(s)), learned)) {
                    log::warn!("受控应用 {root} 启动了浏览器，等待确认是否阻断: {} (PID {})", p.path, p.pid);
                } else {
                    log::warn!("识别到受控应用的子进程，加入阻断: {} (PID {})", p.path, p.pid);
                }
            }
        }
    }
    true
}

fn run(
    settings: Arc<Mutex<WatchSettings>>,
    learned_file: Option<PathBuf>,
    snapshot: SnapshotFn,
    system_dirs: Vec<String>,
    tx: Sender<Event>,
) {
    let mut learned = Learned::load(learned_file);
    // 查文件在不在可能要等（网络盘），所以放在这个线程里，不放在引擎启动时（initial_extra）
    learned.prune();
    let mut recent = Tainted::default();
    let mut dir_exes: Vec<(PathBuf, Roots)> = Vec::new();
    // 目录结果对应的设置版本、上一轮核对完成的时刻、正在分批进行的这一轮核对
    let mut scanned_version: Option<u64> = None;
    let mut last_round = Instant::now();
    let mut round: Option<AppDirScan> = None;
    let mut last_sent: Option<Found> = None;

    loop {
        // 引擎退出后只剩本线程持有设置，随之结束
        if Arc::strong_count(&settings) == 1 {
            return;
        }
        // 只在锁里取走引擎转来的请求（清空记录、确认浏览器），锁外处理：引擎处理配置和请求时也要拿这把锁
        let (s, clear, confirm) = {
            let mut g = settings.lock().unwrap_or_else(PoisonError::into_inner);
            let clear = std::mem::take(&mut g.clear_learned);
            let confirm = std::mem::take(&mut g.confirm);
            (g.clone(), clear, confirm)
        };
        if clear {
            learned.clear();
            recent = Tainted::default();
            log::info!("已清空子进程识别记录");
        }
        for p in confirm {
            if learned.confirm(&p) {
                log::info!("用户确认阻断浏览器: {}", p.display());
            }
        }
        learned.retry_read();

        // 第一次和设置变了时一次扫完（与以前一样立即生效）；之后每 DIR_RESCAN 完整核对一轮，
        // 分批进行，整轮完成后才替换旧结果
        if scanned_version != Some(s.version) {
            dir_exes = scan_app_dirs(app_dir_roots(&s, &system_dirs, true));
            scanned_version = Some(s.version);
            last_round = Instant::now();
            round = None;
        } else if s.include_app_dir {
            if round.is_none() && last_round.elapsed() >= DIR_RESCAN {
                round = Some(AppDirScan::new(app_dir_roots(&s, &system_dirs, false)));
            }
            if round.as_mut().is_some_and(|r| r.step(DIR_STEP_ENTRIES, DIR_STEP_TIME)) {
                dir_exes = round.take().unwrap().found;
                last_round = Instant::now();
            }
        }

        // 子进程识别
        if s.mode == ChildMode::Tree && !s.apps.is_empty() {
            learn_children(&s, &mut learned, &dir_exes, &snapshot(), &system_dirs, &mut recent);
        } else {
            // 不识别期间看不到进程的变化，之前记住的进程不再可信
            recent = Tainted::default();
        }

        let found = collect(&s, &learned, &dir_exes);
        if last_sent.as_ref() != Some(&found) {
            if tx.send(Event::ExtraApps(found.clone())).is_err() {
                learned.flush();
                return; // 引擎已退出
            }
            last_sent = Some(found);
        }
        // 先让引擎按新结果阻断，再写文件：写文件要整个重写并同步到磁盘（还可能等杀毒软件扫描），
        // 一轮识别到几个新程序也只写一次
        learned.flush();

        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, ppid: u32, created: u64, path: &str) -> ProcEntry {
        ProcEntry { pid, ppid, created, path: path.into() }
    }

    #[test]
    fn finds_descendants_across_exes() {
        let procs = vec![
            p(100, 1, 10, r"C:\Apps\Foo\foo.exe"),
            p(200, 100, 20, r"C:\Apps\Foo\helper.exe"),
            p(300, 200, 30, r"C:\Other\worker.exe"),
            p(400, 1, 40, r"C:\Apps\Bar\bar.exe"),
            p(500, 300, 50, ""),  // 路径未知，但仍可作为中间节点
            p(600, 500, 60, r"D:\x\deep.exe"),
        ];
        let root = normalize(r"C:\Apps\Foo\foo.exe");
        let targets: HashMap<String, Roots> = [(root.clone(), [root.clone()].into())].into();
        let found = descendants_of_targets(&procs, &targets, &mut Tainted::default());
        let mut pids: Vec<u32> = found.iter().map(|(i, _)| procs[*i].pid).collect();
        pids.sort();
        // 500 路径未知，但创建时间已知，可作为中间节点
        assert_eq!(pids, vec![200, 300, 500, 600]);
        assert!(found.iter().all(|(_, r)| r.len() == 1 && r.contains(&root)));
    }

    #[test]
    fn mac_bundle_processes_are_targets() {
        // 受控应用是 .app 包：包里的主程序、辅助程序都算目标本身，包外的子进程才需要识别
        let procs = vec![
            p(100, 1, 10, "/Applications/Foo.app/Contents/MacOS/Foo"),
            p(200, 100, 20, "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app/Contents/MacOS/Foo Helper"),
            p(300, 200, 30, "/usr/local/bin/worker"),
            p(400, 1, 40, "/Applications/Foo.appx/Contents/MacOS/x"),
        ];
        let root = normalize("/Applications/Foo.app");
        let targets: HashMap<String, Roots> = [(root.clone(), [root.clone()].into())].into();
        assert_eq!(lookup_target(&normalize(&procs[1].path), &targets).map(|(k, _)| k), Some(&root));
        assert_eq!(lookup_target(&normalize(&procs[3].path), &targets), None);
        let found = descendants_of_targets(&procs, &targets, &mut Tainted::default());
        let pids: Vec<u32> = found.iter().map(|(i, _)| procs[*i].pid).collect();
        assert_eq!(pids, vec![300]);
    }

    #[test]
    fn pid_reuse_breaks_chain() {
        // 父 PID 100 已退出并被一个更晚创建的目标进程复用
        let procs = vec![p(100, 1, 99, r"C:\Apps\Foo\foo.exe"), p(200, 100, 20, r"C:\Other\x.exe")];
        let root = normalize(r"C:\Apps\Foo\foo.exe");
        let targets: HashMap<String, Roots> = [(root.clone(), [root].into())].into();
        assert!(descendants_of_targets(&procs, &targets, &mut Tainted::default()).is_empty());
        // 父进程创建时间未知时，也不认定父子关系
        let procs = vec![p(100, 1, 0, r"C:\Apps\Foo\foo.exe"), p(200, 100, 20, r"C:\Other\x.exe")];
        assert!(descendants_of_targets(&procs, &targets, &mut Tainted::default()).is_empty());
    }

    fn pids(found: &[(usize, Roots)], procs: &[ProcEntry]) -> Vec<u32> {
        found.iter().map(|(i, _)| procs[*i].pid).collect()
    }

    /// 父进程已经退出（启动器启动游戏后马上退出、包装脚本、已识别程序启动工作进程后退出）：
    /// 用最近几次扫描见过的目标和后代接上祖先链（Windows 上孤儿进程保留原来的父 PID）。
    #[test]
    fn exited_parents_are_remembered() {
        let launcher = r"C:\Games\Launcher\launcher.exe";
        let root = normalize(launcher);
        let targets: HashMap<String, Roots> = [(root.clone(), [root.clone()].into())].into();

        // 启动器启动游戏后马上退出：下一次扫描只看到游戏
        let mut recent = Tainted::default();
        let s1 = vec![p(100, 1, 10, launcher), p(900, 1, 5, r"C:\Other\x.exe")];
        assert!(descendants_of_targets(&s1, &targets, &mut recent).is_empty());
        let s2 = vec![p(200, 100, 20, r"D:\Game\game.exe"), p(900, 1, 5, r"C:\Other\x.exe")];
        let found = descendants_of_targets(&s2, &targets, &mut recent);
        assert_eq!(pids(&found, &s2), vec![200]);
        assert_eq!(found[0].1, Roots::from([root.clone()]));
        // 归属了的后代也记住：游戏退出后才出现的子进程同样归属
        let s3 = vec![p(300, 200, 30, r"D:\Game\crash-reporter.exe")];
        assert_eq!(pids(&descendants_of_targets(&s3, &targets, &mut recent), &s3), vec![300]);

        // 包装脚本：cmd.exe 只在一次快照里出现过，之后退出了（受控应用还在）
        let mut recent = Tainted::default();
        let s1 = vec![p(100, 1, 10, launcher), p(150, 100, 15, r"C:\Windows\System32\cmd.exe")];
        assert_eq!(pids(&descendants_of_targets(&s1, &targets, &mut recent), &s1), vec![150]);
        let s2 = vec![p(100, 1, 10, launcher), p(200, 150, 20, r"D:\Game\game.exe")];
        assert_eq!(pids(&descendants_of_targets(&s2, &targets, &mut recent), &s2), vec![200]);

        // 已识别的辅助程序启动工作进程后退出（受控应用没在运行）
        let helper = r"D:\Shared\helper.exe";
        let with_helper: HashMap<String, Roots> =
            [(root.clone(), [root.clone()].into()), (normalize(helper), [root.clone()].into())].into();
        let mut recent = Tainted::default();
        let s1 = vec![p(400, 1, 40, helper)];
        assert!(descendants_of_targets(&s1, &with_helper, &mut recent).is_empty());
        let s2 = vec![p(410, 400, 41, r"D:\Shared\worker.exe")];
        let found = descendants_of_targets(&s2, &with_helper, &mut recent);
        assert_eq!(pids(&found, &s2), vec![410]);
        assert_eq!(found[0].1, Roots::from([root.clone()]));

        // 父进程还在、但中间的进程是第一次见到：照样经过它往上找到记住的
        let mut recent = Tainted::default();
        descendants_of_targets(&[p(100, 1, 10, launcher)], &targets, &mut recent);
        let s2 = vec![p(150, 100, 15, r"C:\Windows\System32\cmd.exe"), p(200, 150, 20, r"D:\Game\game.exe")];
        assert_eq!(pids(&descendants_of_targets(&s2, &targets, &mut recent), &s2), vec![150, 200]);
    }

    /// 记住的父进程有这些限制：PID 复用、只记几次扫描、浏览器、创建时间未知、已移出配置的受控应用、
    /// macOS 上父进程变成 launchd 的孤儿。
    #[test]
    fn remembered_parents_have_limits() {
        let launcher = r"C:\Games\Launcher\launcher.exe";
        let root = normalize(launcher);
        let targets: HashMap<String, Roots> = [(root.clone(), [root.clone()].into())].into();
        let seen = |recent: &mut Tainted| {
            descendants_of_targets(&[p(100, 1, 10, launcher)], &targets, recent);
        };
        let orphan = vec![p(200, 100, 20, r"D:\Game\game.exe")];

        // PID 被另一个进程复用：复用之前创建的孤儿仍然归属，之后创建的（新进程的子进程）不算
        let mut recent = Tainted::default();
        seen(&mut recent);
        let s2 = vec![
            p(100, 1, 50, r"C:\Other\unrelated.exe"),
            p(200, 100, 20, r"D:\Game\game.exe"),
            p(210, 100, 60, r"C:\Other\child.exe"),
        ];
        assert_eq!(pids(&descendants_of_targets(&s2, &targets, &mut recent), &s2), vec![200]);
        // 复用 PID 的进程也退出了：记得 PID 已被复用，它的子进程仍然不算
        let s3 = vec![p(210, 100, 60, r"C:\Other\child.exe")];
        assert!(descendants_of_targets(&s3, &targets, &mut recent).is_empty());

        // PID 在两次扫描之间被复用、复用它的进程也已经退出（一次也没被看到）：
        // 目标退出后第一次扫描之后才创建的进程不是它的子进程
        let mut recent = Tainted::default();
        seen(&mut recent);
        let s2 = vec![p(200, 100, 20, r"D:\Game\game.exe"), p(900, 1, 40, r"C:\Other\x.exe")];
        assert_eq!(pids(&descendants_of_targets(&s2, &targets, &mut recent), &s2), vec![200]);
        let s3 = vec![p(210, 100, 60, r"C:\Other\child.exe"), p(220, 100, 35, r"D:\Game\late.exe")];
        assert_eq!(pids(&descendants_of_targets(&s3, &targets, &mut recent), &s3), vec![220]);

        // 记住的父进程比子进程晚创建：不是它的子进程
        let mut recent = Tainted::default();
        seen(&mut recent);
        assert!(descendants_of_targets(&[p(200, 100, 5, r"D:\Game\game.exe")], &targets, &mut recent).is_empty());

        // 退出后还记得几次扫描，再往后就忘了
        let mut recent = Tainted::default();
        seen(&mut recent);
        for _ in 1..TAINT_SCANS {
            descendants_of_targets(&[], &targets, &mut recent);
        }
        assert_eq!(pids(&descendants_of_targets(&orphan, &targets, &mut recent), &orphan), vec![200]);
        let mut recent = Tainted::default();
        seen(&mut recent);
        for _ in 0..TAINT_SCANS {
            descendants_of_targets(&[], &targets, &mut recent);
        }
        assert!(descendants_of_targets(&orphan, &targets, &mut recent).is_empty());
        assert!(recent.is_empty());

        // 待确认的浏览器退出后，从它打开的程序不算
        let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        let mut recent = Tainted::default();
        let s1 = vec![p(100, 1, 10, launcher), p(200, 100, 20, chrome)];
        assert_eq!(pids(&descendants_of_targets(&s1, &targets, &mut recent), &s1), vec![200]);
        let s2 = vec![p(100, 1, 10, launcher), p(300, 200, 30, r"D:\Downloads\setup.exe")];
        assert!(descendants_of_targets(&s2, &targets, &mut recent).is_empty());

        // 受控应用已经移出配置：记住的来源不再算
        let mut recent = Tainted::default();
        seen(&mut recent);
        let other = normalize(r"C:\Apps\Other\other.exe");
        let others: HashMap<String, Roots> = [(other.clone(), [other].into())].into();
        assert!(descendants_of_targets(&orphan, &others, &mut recent).is_empty());

        // 创建时间未知（打不开）的进程不记
        let mut recent = Tainted::default();
        descendants_of_targets(&[p(100, 1, 0, launcher)], &targets, &mut recent);
        assert!(recent.is_empty());

        // macOS：孤儿进程的父进程变成 launchd（PID 1），不归属
        let mut recent = Tainted::default();
        seen(&mut recent);
        assert!(descendants_of_targets(&[p(200, 1, 20, r"D:\Game\game.exe")], &targets, &mut recent).is_empty());
    }

    /// 启动器启动游戏后马上退出：下一次扫描时已经没有目标进程在运行，也要找后代，游戏照常识别、阻断；
    /// 几次扫描以后忘掉，没有目标进程时又直接返回。
    #[test]
    fn child_of_exited_launcher_is_learned() {
        let sys = vec![normalize(r"C:\Windows")];
        let launcher = r"C:\Games\Launcher\launcher.exe";
        let s = WatchSettings { apps: vec![PathBuf::from(launcher)], mode: ChildMode::Tree, ..Default::default() };
        let mut learned = Learned::load(None);
        let mut recent = Tainted::default();
        assert!(learn_children(&s, &mut learned, &[], &[p(100, 1, 10, launcher)], &sys, &mut recent));
        assert!(learn_children(&s, &mut learned, &[], &[p(200, 100, 20, r"D:\Game\game.exe")], &sys, &mut recent));
        let found = collect(&s, &learned, &[]);
        assert_eq!(found.extra, vec![ExtraApp { path: PathBuf::from(r"D:\Game\game.exe"), source: Source::Child }]);
        for _ in 0..TAINT_SCANS {
            learn_children(&s, &mut learned, &[], &[], &sys, &mut recent);
        }
        assert!(recent.is_empty());
        assert!(!learn_children(&s, &mut learned, &[], &[p(900, 1, 90, r"C:\Other\x.exe")], &sys, &mut recent));
    }

    #[test]
    fn system_and_broad_dirs() {
        let win = vec![normalize(r"C:\Windows")];
        assert!(is_system_path(&normalize(r"C:\Windows\System32\cmd.exe"), &win));
        assert!(!is_system_path(&normalize(r"C:\WindowsApps\x.exe"), &win));
        assert!(is_too_broad_dir(&normalize(r"C:\"), &win));
        assert!(is_too_broad_dir(&normalize(r"C:\Program Files"), &win));
        assert!(is_too_broad_dir(&normalize(r"C:\Users\me\AppData\Local"), &win));
        assert!(is_too_broad_dir(&normalize(r"C:\Users\me\Downloads"), &win));
        assert!(is_too_broad_dir(&normalize(r"C:\Tools"), &win));
        assert!(is_too_broad_dir(&normalize(r"C:\Program Files\Common Files"), &win));
        assert!(is_too_broad_dir(&normalize(r"C:\Users\me\AppData\Local\Microsoft\WindowsApps"), &win));
        assert!(!is_too_broad_dir(&normalize(r"C:\Program Files\Common Files\Vendor"), &win));
        assert!(!is_too_broad_dir(&normalize(r"C:\Program Files\Google\Chrome\Application"), &win));
        assert!(!is_too_broad_dir(&normalize(r"C:\Users\me\AppData\Local\Programs\Telegram"), &win));
    }

    #[test]
    fn mac_bundle_scan_root() {
        let sys: Vec<String> = ["/System", "/usr/bin"].iter().map(|d| normalize(d)).collect();
        let root = |p: &str| app_scan_root(Path::new(p), &sys);
        assert_eq!(
            root("/Applications/Foo.app/Contents/MacOS/foo"),
            Some(PathBuf::from("/Applications/Foo.app"))
        );
        // 嵌套的辅助程序包：取最外层的 .app
        assert_eq!(
            root("/Applications/Foo.app/Contents/Frameworks/H.app/Contents/MacOS/h"),
            Some(PathBuf::from("/Applications/Foo.app"))
        );
        assert_eq!(root("/Applications/Foo.app"), Some(PathBuf::from("/Applications/Foo.app")));
        assert_eq!(root("/usr/local/bin/tool"), None);
        assert_eq!(root("/System/Applications/Safari.app/Contents/MacOS/Safari"), None);
        // Windows 路径仍按目录规则
        assert_eq!(root(r"C:\Tools\x.exe"), None);
        assert!(root(r"C:\Program Files\Vendor\App\app.exe").is_some());
    }

    #[test]
    fn learned_persists() {
        let dir = std::env::temp_dir().join(format!("eg-learned-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("learned-apps.txt");
        let _ = std::fs::remove_file(&f);
        let mut l = Learned::load(Some(f.clone()));
        assert!(l.add(Path::new(r"C:\A\b.exe"), "c:\\a\\root.exe"));
        assert!(!l.add(Path::new(r"c:/a/B.EXE"), "c:\\a\\root.exe"));
        // 改动先记在内存里，flush 时才写入
        assert!(!f.exists());
        l.flush();
        let l2 = Learned::load(Some(f.clone()));
        assert_eq!(l2.iter().count(), 1);
        assert!(l2.iter().next().unwrap().2.contains("c:\\a\\root.exe"));
        // 同一个子程序还属于另一个受控应用：多一行，重新载入后两个来源都在
        assert!(l.add(Path::new(r"C:\A\b.exe"), "c:\\other\\two.exe"));
        l.flush();
        let l3 = Learned::load(Some(f.clone()));
        assert_eq!(l3.iter().next().unwrap().2.len(), 2);
        assert_eq!(std::fs::read_to_string(&f).unwrap().lines().filter(|l| !l.starts_with('#')).count(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 记录很多时启动时去掉文件已经不在了的；不多时原样留着；用户确认过的浏览器一直留着。
    #[test]
    fn long_learned_list_drops_missing_files() {
        let dir = std::env::temp_dir().join(format!("egress-guard-learned-prune-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (f, kept) = (dir.join("learned.txt"), dir.join("kept.exe"));
        std::fs::write(&kept, b"x").unwrap();
        let mut l = Learned::load(Some(f.clone()));
        l.add(&kept, "root");
        l.confirm(Path::new(r"C:\Browsers\chrome.exe"));
        for i in 1..PRUNE_ABOVE {
            l.add(&dir.join(format!("app-{i}/helper.exe")), "root");
        }
        l.prune();
        assert_eq!(l.iter().count(), PRUNE_ABOVE, "不多时不清理");
        l.add(&dir.join("app-new/helper.exe"), "root");
        l.prune();
        l.flush();
        let l2 = Learned::load(Some(f));
        for l in [&l, &l2] {
            assert_eq!(l.iter().map(|(_, p, _)| p.clone()).collect::<Vec<_>>(), std::slice::from_ref(&kept));
            assert_eq!(l.confirmed.len(), 1);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 写文件失败（这里是目录还不存在）：改动留着，下一轮再写，而不是丢掉。
    #[test]
    fn failed_learned_save_is_retried() {
        let dir = std::env::temp_dir().join(format!("eg-learned-retry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let f = dir.join("learned-apps.txt");
        let mut l = Learned::load(Some(f.clone()));
        assert!(l.add(Path::new(r"C:\A\b.exe"), "c:\\a\\root.exe"));
        l.flush();
        assert!(!f.exists() && l.dirty, "写失败时留着改动");
        std::fs::create_dir_all(&dir).unwrap();
        l.flush();
        assert!(!l.dirty);
        assert_eq!(Learned::load(Some(f.clone())).iter().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 子进程记录里有不是 UTF-8 的字节（用其他编码手工编辑过）：只影响那几行，其余记录和确认照常读入、写回。
    #[test]
    fn learned_survives_non_utf8_lines() {
        let dir = std::env::temp_dir().join(format!("eg-learned-gbk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("learned-apps.txt");
        let mut bytes = b"# header\nC:\\A\\good.exe\tc:\\a\\root.exe\n".to_vec();
        // GBK 编码的「游戏」
        bytes.extend_from_slice(b"D:\\\xd3\xce\xcf\xb7\\game.exe\tc:\\a\\root.exe\n");
        bytes.extend_from_slice(b"#confirmed\tc:\\x\\chrome.exe\n");
        std::fs::write(&f, &bytes).unwrap();
        let mut l = Learned::load(Some(f.clone()));
        assert!(l.iter().any(|(k, _, _)| k == "c:\\a\\good.exe"));
        assert_eq!(l.iter().count(), 2);
        assert!(l.confirmed.contains("c:\\x\\chrome.exe"));
        // 之后的改动照常写入，原有的记录和确认都还在
        assert!(l.add(Path::new(r"C:\A\new.exe"), "c:\\a\\root.exe"));
        l.flush();
        let l2 = Learned::load(Some(f.clone()));
        assert_eq!(l2.iter().count(), 3);
        assert!(l2.iter().any(|(k, _, _)| k == "c:\\a\\good.exe"));
        assert!(l2.confirmed.contains("c:\\x\\chrome.exe"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 子进程记录在、但读不出来（不是不存在）：不能拿不全的记录覆盖它；读到以后与这期间识别到的合并再写。
    /// 用户要清空时照样覆盖。
    #[cfg(unix)]
    #[test]
    fn unreadable_learned_file_is_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("eg-learned-unreadable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("learned-apps.txt");
        let is_link = |f: &Path| std::fs::symlink_metadata(f).unwrap().file_type().is_symlink();
        // 读不出来：这里用指向自己的符号链接代替共享冲突、没下载的 OneDrive 占位文件等
        std::os::unix::fs::symlink(&f, &f).unwrap();
        let mut l = Learned::load(Some(f.clone()));
        assert!(l.add(Path::new(r"C:\A\new.exe"), "c:\\a\\root.exe"));
        l.flush();
        assert!(is_link(&f), "不能覆盖读不出来的文件");
        // 还是读不出来：仍然不写
        l.retry_read();
        l.flush();
        assert!(is_link(&f));
        // 能读了：合并后写入，原有的记录和确认都在
        std::fs::remove_file(&f).unwrap();
        std::fs::write(&f, "C:\\A\\old.exe\tc:\\a\\root.exe\n#confirmed\tc:\\x\\chrome.exe\n").unwrap();
        l.retry_read();
        l.flush();
        let l2 = Learned::load(Some(f.clone()));
        let keys: Vec<&String> = l2.iter().map(|(k, _, _)| k).collect();
        assert_eq!(keys, vec!["c:\\a\\new.exe", "c:\\a\\old.exe"]);
        assert!(l2.confirmed.contains("c:\\x\\chrome.exe"));

        // 读不出来时用户要清空：照样覆盖
        std::fs::remove_file(&f).unwrap();
        std::os::unix::fs::symlink(&f, &f).unwrap();
        let mut l = Learned::load(Some(f.clone()));
        l.clear();
        l.flush();
        assert!(!is_link(&f));
        assert_eq!(Learned::load(Some(f.clone())).iter().count(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn browsers() {
        for b in [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Users\me\AppData\Local\360Chrome\Chrome\Application\360chrome.exe",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
            "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
            "/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox",
            "/Applications/Arc.app/Contents/MacOS/Arc",
        ] {
            assert!(is_browser(&normalize(b)), "{b}");
        }
        for b in [
            r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\130.0\msedgewebview2.exe",
            r"C:\Apps\Foo\chrome_helper.exe",
            "/Applications/Archive Tool.app/Contents/MacOS/x",
            "/Applications/Zenith.app/Contents/MacOS/Zenith",
            "/Applications/Foo.app/Contents/MacOS/Foo",
        ] {
            assert!(!is_browser(&normalize(b)), "{b}");
        }
    }

    /// 受控应用启动的浏览器先待确认：不阻断，它的子进程也不识别；确认后照常阻断和识别。
    #[test]
    fn browser_child_waits_for_confirmation() {
        let dir = std::env::temp_dir().join(format!("eg-browser-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("learned-apps.txt");
        let sys = vec![normalize(r"C:\Windows")];
        let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        let procs = vec![
            p(100, 1, 10, r"C:\Apps\Foo\foo.exe"),
            p(200, 100, 20, chrome),
            p(210, 200, 21, chrome),
            p(220, 210, 22, r"D:\Downloads\setup.exe"),
            p(300, 100, 30, r"C:\Apps\Foo\helper.exe"),
        ];
        let s = WatchSettings { apps: vec![PathBuf::from(r"C:\Apps\Foo\foo.exe")], mode: ChildMode::Tree, ..Default::default() };
        let mut l = Learned::load(Some(f.clone()));
        learn_children(&s, &mut l, &[], &procs, &sys, &mut Tainted::default());
        let found = collect(&s, &l, &[]);
        let names: Vec<_> = found.extra.iter().map(|x| x.path.to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec![r"C:\Apps\Foo\helper.exe"]);
        assert_eq!(found.pending, vec![PendingChild { path: chrome.into(), apps: s.apps.clone() }]);
        // 浏览器的子进程、从浏览器打开的程序都没有记下
        assert!(!l.iter().any(|(k, _, _)| k.contains("setup.exe")));
        // 重新载入后仍是待确认，不会当成已确认
        l.flush();
        let l2 = Learned::load(Some(f.clone()));
        assert_eq!(collect(&s, &l2, &[]).pending.len(), 1);

        // 忽略：不再待确认，也不阻断
        let ignored = WatchSettings { exclude: vec![PathBuf::from(chrome)], ..s.clone() };
        let found = collect(&ignored, &l, &[]);
        assert!(found.pending.is_empty() && found.extra.len() == 1);

        // 确认：阻断，之后从它启动的程序照常识别；确认记录会保存
        assert!(l.confirm(Path::new(&chrome.to_uppercase())));
        learn_children(&s, &mut l, &[], &procs, &sys, &mut Tainted::default());
        let found = collect(&s, &l, &[]);
        assert!(found.pending.is_empty());
        assert_eq!(found.extra.len(), 3, "{:?}", found.extra);
        l.flush();
        let l3 = Learned::load(Some(f.clone()));
        assert!(collect(&s, &l3, &[]).pending.is_empty());
        // 旧版本把确认记录当注释，浏览器那一行照常读到
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(text.lines().any(|x| x.starts_with("#confirmed\t")));

        // 清空记录后重新待确认
        l.clear();
        learn_children(&s, &mut l, &[], &procs, &sys, &mut Tainted::default());
        assert_eq!(collect(&s, &l, &[]).pending.len(), 1);

        // 受控应用本身就是浏览器：它启动的浏览器程序不需要确认
        let other = r"C:\Program Files\Mozilla Firefox\firefox.exe";
        let procs = vec![p(100, 1, 10, chrome), p(200, 100, 20, other)];
        let s = WatchSettings { apps: vec![PathBuf::from(chrome)], mode: ChildMode::Tree, ..Default::default() };
        let mut l = Learned::load(None);
        learn_children(&s, &mut l, &[], &procs, &sys, &mut Tainted::default());
        let found = collect(&s, &l, &[]);
        assert!(found.pending.is_empty());
        assert_eq!(found.extra.len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 以前受控的浏览器启动过另一个浏览器；它从配置里移除以后，别的受控应用再启动那个浏览器，
    /// 照样要先确认，不能因为记录里还留着已移除的浏览器就直接阻断。
    #[test]
    fn removed_browser_does_not_confirm_for_other_apps() {
        let sys = vec![normalize(r"C:\Windows")];
        let edge = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";
        let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        let foo = r"C:\Apps\Foo\foo.exe";
        let settings = |apps: &[&str]| WatchSettings {
            apps: apps.iter().map(PathBuf::from).collect(),
            mode: ChildMode::Tree,
            ..Default::default()
        };
        // Edge 受控时启动了 Chrome：用户明确要阻断浏览器，直接一并阻断
        let mut l = Learned::load(None);
        let s = settings(&[edge]);
        learn_children(&s, &mut l, &[], &[p(10, 1, 1, edge), p(11, 10, 2, chrome)], &sys, &mut Tainted::default());
        assert_eq!(collect(&s, &l, &[]).extra.len(), 1);
        // 换成别的受控应用：Chrome 不再阻断，也没有待确认的
        let s = settings(&[foo]);
        assert_eq!(collect(&s, &l, &[]), Found::default());
        // 它也启动了 Chrome：先待确认，不阻断
        learn_children(&s, &mut l, &[], &[p(20, 1, 3, foo), p(21, 20, 4, chrome)], &sys, &mut Tainted::default());
        let found = collect(&s, &l, &[]);
        assert!(found.extra.is_empty(), "没有确认就阻断了 {:?}", found.extra);
        assert_eq!(found.pending, vec![PendingChild { path: chrome.into(), apps: vec![foo.into()] }]);
        // Edge 加回来：又不用确认了
        assert_eq!(collect(&settings(&[edge, foo]), &l, &[]).extra.len(), 1);
    }

    /// macOS：受控应用是整个 .app 包时不扫描（网络扩展已按前缀覆盖整个包），是包里的单个程序时扫描整个包。
    #[test]
    fn whole_bundle_is_not_scanned() {
        let sys: Vec<String> = ["/System"].iter().map(|d| normalize(d)).collect();
        let roots = |apps: &[&str]| {
            let s = WatchSettings {
                apps: apps.iter().map(PathBuf::from).collect(),
                include_app_dir: true,
                ..Default::default()
            };
            app_dir_roots(&s, &sys, false).into_iter().map(|(p, _)| p).collect::<Vec<_>>()
        };
        assert!(roots(&["/Applications/Foo.app"]).is_empty());
        assert!(roots(&["/Applications/Foo.APP"]).is_empty());
        assert_eq!(roots(&["/Applications/Foo.app/Contents/MacOS/foo"]), vec![PathBuf::from("/Applications/Foo.app")]);
        // Windows 路径照常扫描所在目录（只有 Windows 上 Path 认反斜杠）
        if cfg!(windows) {
            assert_eq!(roots(&[r"C:\Apps\Vendor\Foo.app"]), vec![PathBuf::from(r"C:\Apps\Vendor")]);
        } else {
            assert_eq!(roots(&[r"C:\Apps\Vendor\Foo.app"]).len(), 1);
        }
    }

    /// 没有目标进程在运行时直接返回（不找后代）；受控应用或已识别程序在运行时照常识别。
    #[test]
    fn reports_whether_any_target_is_running() {
        let sys = vec![normalize(r"C:\Windows")];
        let s = WatchSettings { apps: vec![PathBuf::from(r"C:\Apps\A\a.exe")], mode: ChildMode::Tree, ..Default::default() };
        let mut learned = Learned::load(None);
        let others = [p(10, 1, 1, r"C:\Other\x.exe"), p(11, 10, 2, r"C:\Other\y.exe")];
        assert!(!learn_children(&s, &mut learned, &[], &others, &sys, &mut Tainted::default()));
        assert_eq!(learned.iter().count(), 0);
        assert!(learn_children(&s, &mut learned, &[], &[p(20, 1, 3, r"C:\Apps\A\A.EXE"), p(21, 20, 4, r"D:\h.exe")], &sys, &mut Tainted::default()));
        assert_eq!(learned.iter().count(), 1);
        // 只剩已识别的辅助程序在运行：它的子进程也要识别
        assert!(learn_children(&s, &mut learned, &[], &[p(30, 1, 5, r"D:\h.exe")], &sys, &mut Tainted::default()));
    }

    /// 两个独立的受控应用先后启动同一个（在两者目录之外的）辅助程序：两个来源都记下，
    /// 重启后仍在；移除任一个仍受控，移除最后一个才解除；显式忽略始终有效。
    #[test]
    fn shared_helper_keeps_all_roots() {
        let dir = std::env::temp_dir().join(format!("eg-shared-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("learned-apps.txt");
        let sys = vec![normalize(r"C:\Windows")];
        let (a, b, h) = (r"C:\Apps\A\a.exe", r"C:\Apps\B\b.exe", r"D:\Shared\helper.exe");
        let settings = |apps: &[&str]| WatchSettings {
            apps: apps.iter().map(PathBuf::from).collect(),
            mode: ChildMode::Tree,
            ..Default::default()
        };
        let both = settings(&[a, b]);
        let mut learned = Learned::load(Some(f.clone()));
        // A 启动 helper
        learn_children(&both, &mut learned, &[], &[p(10, 1, 1, a), p(11, 10, 2, h)], &sys, &mut Tainted::default());
        // B 启动同一个 helper（这时 helper 已经是目标，也要补记 B）
        learn_children(&both, &mut learned, &[], &[p(20, 1, 3, b), p(21, 20, 4, h)], &sys, &mut Tainted::default());
        let roots: Vec<&String> = learned.iter().next().unwrap().2.iter().collect();
        assert_eq!(roots, vec![&normalize(a), &normalize(b)]);

        // 重启后仍在
        learned.flush();
        let learned = Learned::load(Some(f.clone()));
        let paths = |s: &WatchSettings| -> Vec<String> {
            collect(s, &learned, &[]).extra.iter().map(|e| e.path.to_string_lossy().into_owned()).collect()
        };
        assert_eq!(paths(&both), vec![h.to_string()]);
        assert_eq!(paths(&settings(&[b])), vec![h.to_string()], "移除 A 后 B 仍在使用");
        assert_eq!(paths(&settings(&[a])), vec![h.to_string()], "移除 B 后 A 仍在使用");
        assert!(paths(&settings(&[])).is_empty(), "两个都移除才解除");
        let mut excl = settings(&[a, b]);
        excl.exclude = vec![PathBuf::from(h)];
        assert!(paths(&excl).is_empty(), "显式忽略仍生效");

        // PID 复用：父进程比子进程晚创建，不继承来源
        let mut learned = Learned::load(None);
        learn_children(&both, &mut learned, &[], &[p(30, 1, 9, a), p(31, 30, 5, r"D:\X\other.exe")], &sys, &mut Tainted::default());
        assert_eq!(learned.iter().count(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn scans_exes() {
        let dir = std::env::temp_dir().join(format!("eg-scan-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.exe"), b"").unwrap();
        std::fs::write(dir.join("sub").join("b.EXE"), b"").unwrap();
        std::fs::write(dir.join("c.dll"), b"").unwrap();
        let mut found = scan_dir_exes(&dir, 8, 100);
        found.sort();
        assert_eq!(found.len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 分批扫描：每批只看一部分条目，下次接着走；整轮结果与一次扫完相同，深层新增的程序下一轮能找到。
    #[test]
    fn app_dir_scan_in_batches() {
        let dir = std::env::temp_dir().join(format!("eg-batch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["a", "b/c", "b/d/e"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
            for i in 0..5 {
                std::fs::write(dir.join(d).join(format!("{i}.exe")), b"").unwrap();
            }
        }
        let roots = || vec![(dir.clone(), Roots::from([String::from("app")]))];
        let sorted = |mut v: Vec<(PathBuf, Roots)>| {
            v.sort();
            v
        };
        let whole = sorted(scan_app_dirs(roots()));
        assert_eq!(whole.len(), 15);
        let mut scan = AppDirScan::new(roots());
        let mut steps = 1;
        while !scan.step(3, Duration::MAX) {
            steps += 1;
            assert!(steps < 100);
        }
        assert!(steps > 2, "应当分了几批：{steps}");
        assert_eq!(sorted(scan.found), whole);
        // 深层目录里新增程序：根目录和一级子目录的修改时间可能不变，下一轮仍能找到
        std::fs::write(dir.join("b/d/e/new.exe"), b"").unwrap();
        assert_eq!(scan_app_dirs(roots()).len(), 16);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn fake_snapshot() -> Vec<ProcEntry> {
        vec![
            p(100, 1, 10, r"C:\Apps\Foo\foo.exe"),
            p(200, 100, 20, r"C:\Apps\Foo\helper.exe"),
            p(300, 200, 30, r"D:\Tools\worker.exe"),
            p(310, 100, 31, r"C:\Windows\System32\cmd.exe"),
            p(320, 310, 32, r"C:\Windows\System32\conhost.exe"),
            p(400, 1, 40, r"C:\Other\unrelated.exe"),
        ]
    }

    fn recv_extra(rx: &std::sync::mpsc::Receiver<Event>) -> Vec<ExtraApp> {
        loop {
            match rx.recv_timeout(Duration::from_secs(5)).expect("没有收到识别结果") {
                Event::ExtraApps(x) => return x.extra,
                _ => continue,
            }
        }
    }

    #[test]
    fn watcher_end_to_end() {
        let dir = std::env::temp_dir().join(format!("eg-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let learned = dir.join("learned-apps.txt");

        // 应用目录：用于测试 include_app_dir
        let app_dir = dir.join("Vendor").join("App.app"); // macOS/Linux 上按 .app 包扫描
        std::fs::create_dir_all(app_dir.join("bin")).unwrap();
        std::fs::write(app_dir.join("app.exe"), b"").unwrap();
        std::fs::write(app_dir.join("bin").join("updater.exe"), b"").unwrap();

        let settings = Arc::new(Mutex::new(WatchSettings {
            apps: vec![PathBuf::from(r"C:\Apps\Foo\foo.exe")],
            mode: ChildMode::Tree,
            ..Default::default()
        }));
        let (tx, rx) = std::sync::mpsc::channel();
        spawn(settings.clone(), Some(learned.clone()), fake_snapshot, vec![normalize(r"C:\Windows")], tx);

        // 首次结果：子进程识别（系统目录下的 cmd/conhost 被排除，无关进程不受影响）
        let mut x = recv_extra(&rx);
        if x.is_empty() {
            x = recv_extra(&rx);
        }
        let mut names: Vec<String> = x.iter().map(|e| e.path.to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, vec![r"C:\Apps\Foo\helper.exe".to_string(), r"D:\Tools\worker.exe".to_string()]);
        assert!(x.iter().all(|e| e.source == Source::Child));
        // 已持久化（先发结果给引擎，随后写入文件）
        let read = || std::fs::read_to_string(&learned).unwrap_or_default();
        let t = Instant::now();
        while !read().contains("worker.exe") && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let text = read();
        assert!(text.contains("worker.exe") && text.contains("helper.exe") && !text.contains("cmd.exe"), "{text}");

        // 忽略 worker.exe
        {
            let mut g = settings.lock().unwrap();
            g.exclude = vec![PathBuf::from(r"d:\tools\WORKER.EXE")];
            g.version = 1;
        }
        let x = recv_extra(&rx);
        assert_eq!(x.len(), 1);
        assert!(x[0].path.to_string_lossy().ends_with("helper.exe"));

        // 同目录模式 + 关闭子进程
        {
            let mut g = settings.lock().unwrap();
            g.apps = vec![app_dir.join("app.exe")];
            g.mode = ChildMode::Off;
            g.include_app_dir = true;
            g.version = 2;
        }
        let x = recv_extra(&rx);
        assert_eq!(x.len(), 1, "{x:?}");
        assert_eq!(x[0].source, Source::AppDir);
        assert!(x[0].path.ends_with("bin/updater.exe") || x[0].path.to_string_lossy().contains("updater.exe"));

        // 清空记录
        settings.lock().unwrap().clear_learned = true;
        let t = Instant::now();
        while std::fs::read_to_string(&learned).unwrap().contains("helper.exe") && t.elapsed() < Duration::from_secs(6) {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!std::fs::read_to_string(&learned).unwrap().contains("helper.exe"));

        std::fs::remove_dir_all(dir).unwrap();
    }
}
