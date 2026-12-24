//! 检查新版本：读取 GitHub 仓库最新的发布版本（Release），与本程序的版本比较。
//!
//! 这里只读取发布信息。发现新版本后由界面提示，用户点了「更新」才下载、安装（见 [`crate::selfupdate`]）。

use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use serde::Deserialize;

/// 发布信息、安装包都从这里读。
pub const API: &str = "https://api.github.com";

/// 本程序的版本。
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// 一个发布版本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// 版本号（去掉开头的 v）。
    pub version: String,
    /// 发布页地址。
    pub url: String,
    /// 本平台的安装包（找不到时为 None）。
    pub package: Option<Package>,
    /// 发布说明（Markdown，可能很长）。
    pub notes: String,
}

/// 发布版本里本平台的安装包（zip）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// 在浏览器里打开就能下载的地址。
    pub url: String,
    /// GitHub 给这个文件的编号（通过 API 下载时用）。
    pub id: u64,
    /// 字节数。
    pub size: u64,
    /// GitHub 记录的 SHA-256。没有它就核对不了下载的内容，不能一键更新。
    pub sha256: Option<[u8; 32]>,
}

impl Release {
    /// 发布说明的第一条，用来在界面上概括这一版：去掉注释、标题、列表符号，以及 GitHub 自动加的作者和链接。
    pub fn summary(&self) -> String {
        let mut text = self.notes.as_str();
        let mut plain = String::new();
        while let Some((before, rest)) = text.split_once("<!--") {
            plain.push_str(before);
            text = rest.split_once("-->").map_or("", |(_, after)| after);
        }
        plain.push_str(text);
        let line = plain
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("**Full Changelog**"))
            .unwrap_or("");
        let line = line.trim_start_matches(['-', '*', ' ']);
        // GitHub 自动生成的条目：「标题 by @作者 in https://…」
        let line = line.rsplit_once(" by @").filter(|(_, r)| r.contains(" in https://")).map_or(line, |(l, _)| l);
        // 标题里的版本号已经显示在前面了
        let line = line.strip_prefix(&self.version).and_then(|l| l.strip_prefix(['：', ':'])).unwrap_or(line);
        line.trim().to_owned()
    }
}

#[derive(Deserialize)]
struct ApiRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<ApiAsset>,
}

#[derive(Deserialize)]
struct ApiAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    id: u64,
    #[serde(default)]
    size: u64,
    /// `sha256:<十六进制>`
    #[serde(default)]
    digest: Option<String>,
}

/// 解析 GitHub 给出的摘要（`sha256:<64 位十六进制>`）。
fn parse_digest(s: &str) -> Option<[u8; 32]> {
    let hex = s.trim().strip_prefix("sha256:")?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// 仓库名是否为 `owner/name` 的形式。
pub fn valid_repo(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let ok = |s: Option<&str>| {
        s.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
    };
    ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
}

/// 把 "v0.9.1"、"0.10.0-beta.1" 解析成可比较的数字（预发布部分忽略）。
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let s = s.trim().trim_start_matches(['v', 'V']);
    let core = s.split(['-', '+']).next()?;
    let mut it = core.split('.').map(|x| x.parse::<u64>());
    let major = it.next()?.ok()?;
    let minor = it.next().unwrap_or(Ok(0)).ok()?;
    let patch = it.next().unwrap_or(Ok(0)).ok()?;
    Some((major, minor, patch))
}

/// `latest` 是否比 `current` 新。
pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

/// 本平台安装包的名字里应该带的词。
fn platform_word() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(windows) {
        "windows"
    } else {
        "linux"
    }
}

fn parse_release(body: &str) -> Result<Release> {
    let r: ApiRelease = serde_json::from_str(body).map_err(|e| anyhow!("无法解析发布信息: {e}"))?;
    if r.draft || r.prerelease {
        bail!("最新的是草稿或预发布版本");
    }
    let version = r.tag_name.trim().trim_start_matches(['v', 'V']).to_owned();
    if parse_version(&version).is_none() {
        bail!("无法识别的版本号: {:?}", r.tag_name);
    }
    let word = platform_word();
    let package = r
        .assets
        .into_iter()
        .find(|a| {
            let name = a.name.to_ascii_lowercase();
            name.contains(word) && name.ends_with(".zip")
        })
        .map(|a| Package {
            sha256: a.digest.as_deref().and_then(parse_digest),
            url: a.browser_download_url,
            id: a.id,
            size: a.size,
        });
    Ok(Release { version, url: r.html_url, package, notes: r.body.unwrap_or_default() })
}

/// 访问 GitHub 用的 HTTP 设置（检查新版本、下载安装包共用）。
pub(crate) fn http_config() -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    ureq::Agent::config_builder()
        .tls_config(crate::egress::tls_config())
        .http_status_as_error(false)
        .user_agent(concat!("egress-guard/", env!("CARGO_PKG_VERSION")))
}

/// 查询仓库最新的正式发布版本。
pub fn fetch_latest(repo: &str, token: &str, timeout: Duration) -> Result<Release> {
    if !valid_repo(repo) {
        bail!("仓库应为 owner/name 的形式: {repo:?}");
    }
    let agent: ureq::Agent = http_config().timeout_global(Some(timeout)).build().into();
    let mut req = agent
        .get(&format!("{API}/repos/{repo}/releases/latest"))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if !token.is_empty() {
        req = req.header("Authorization", &format!("Bearer {token}"));
    }
    let mut resp = req.call()?;
    let status = resp.status().as_u16();
    let body = resp.body_mut().with_config().limit(1 << 20).read_to_string()?;
    match status {
        200 => parse_release(&body),
        404 if token.is_empty() => bail!("找不到发布版本：仓库还没有发布过版本，或者是私有仓库（私有仓库需要填写访问令牌）"),
        404 => bail!("找不到发布版本：仓库还没有发布过版本，或者令牌没有这个仓库的读取权限"),
        401 => bail!("访问令牌无效或已过期"),
        403 | 429 => bail!("GitHub 拒绝了请求（可能是访问太频繁），稍后再试"),
        s => bail!("GitHub 返回 HTTP {s}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.9.1"), Some((0, 9, 1)));
        assert_eq!(parse_version("1.2"), Some((1, 2, 0)));
        assert_eq!(parse_version("0.10.0-beta.1"), Some((0, 10, 0)));
        assert_eq!(parse_version("latest"), None);
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(!is_newer("0.9.0", "0.9.0"));
        assert!(!is_newer("0.8.5", "0.9.0"));
        assert!(!is_newer("garbage", "0.9.0"));
    }

    #[test]
    fn repos() {
        assert!(valid_repo("RollingL/egress-guard"));
        assert!(valid_repo("a.b/c_d"));
        assert!(!valid_repo("nope"));
        assert!(!valid_repo("a/b/c"));
        assert!(!valid_repo("a/"));
        assert!(!valid_repo("a b/c"));
    }

    #[test]
    fn release_json() {
        let digest = |c: &str| format!("sha256:{}", c.repeat(32));
        let body = format!(
            r#"{{"tag_name":"v0.9.2","html_url":"https://github.com/o/r/releases/tag/v0.9.2","body":"说明",
            "draft":false,"prerelease":false,"assets":[
              {{"name":"egress-guard-v0.9.2-windows.zip.sha256","browser_download_url":"https://x/w.txt","id":1,"size":9}},
              {{"name":"egress-guard-v0.9.2-windows.zip","browser_download_url":"https://x/w.zip","id":2,"size":20,"digest":"{}"}},
              {{"name":"egress-guard-v0.9.2-macos.zip","browser_download_url":"https://x/m.zip","id":3,"size":30,"digest":"{}"}}]}}"#,
            digest("0a"),
            digest("F1"),
        );
        let r = parse_release(&body).unwrap();
        assert_eq!(r.version, "0.9.2");
        assert_eq!(r.notes, "说明");
        if cfg!(windows) {
            let want = Package { url: "https://x/w.zip".into(), id: 2, size: 20, sha256: Some([0x0a; 32]) };
            assert_eq!(r.package, Some(want));
        } else if cfg!(target_os = "macos") {
            let want = Package { url: "https://x/m.zip".into(), id: 3, size: 30, sha256: Some([0xf1; 32]) };
            assert_eq!(r.package, Some(want));
        }
        assert!(parse_release(r#"{"tag_name":"v1.0.0","html_url":"u","prerelease":true}"#).is_err());
        assert!(parse_release(r#"{"tag_name":"nightly","html_url":"u"}"#).is_err());
    }

    #[test]
    fn digests() {
        assert_eq!(parse_digest(&format!("sha256:{}", "ab".repeat(32))), Some([0xab; 32]));
        assert_eq!(parse_digest(&"ab".repeat(32)), None);
        assert_eq!(parse_digest(&format!("sha512:{}", "ab".repeat(32))), None);
        assert_eq!(parse_digest(&format!("sha256:{}", "ab".repeat(31))), None);
        assert_eq!(parse_digest(&format!("sha256:{}", "字".repeat(32))), None);
        assert_eq!(parse_digest(&format!("sha256:{}zz", "ab".repeat(31))), None);
    }

    #[test]
    fn release_summary() {
        let of = |notes: &str| {
            Release { version: "0.9.22".into(), url: String::new(), package: None, notes: notes.into() }.summary()
        };
        // 发布脚本生成的说明的样子
        let auto = "<!-- egress-guard-release sha=0123 -->\n## What's Changed\n\
            * 0.9.22：界面改版 by @someone in https://github.com/o/r/pull/33\n\n\n\
            **Full Changelog**: https://github.com/o/r/compare/v0.9.21...v0.9.22";
        assert_eq!(of(auto), "界面改版");
        assert_eq!(of("- 修复若干问题\n- 其他"), "修复若干问题");
        assert_eq!(of("写着 by @someone 的一行"), "写着 by @someone 的一行");
        assert_eq!(of("<!-- 没有写完"), "");
        assert_eq!(of("**Full Changelog**: https://github.com/o/r/commits/v1"), "");
        assert_eq!(of(""), "");
    }
}
