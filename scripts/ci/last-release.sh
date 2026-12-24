#!/usr/bin/env bash
# 下载上一个发布的安装包，用来测试用户电脑上的旧版本能不能一键更新到这次构建的版本；打印它的路径。
# 不用测时什么也不打印：0.9.23 起才有一键更新；版本号没有变大的改动不会发布，旧版本也就不会更新到它。
#   scripts/ci/last-release.sh windows|macos 放在哪个文件夹        （需要 gh 和 GH_TOKEN）
set -euo pipefail
platform=$1 dir=$2
FIRST=0.9.23

cur=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
last=$(gh api "repos/$GITHUB_REPOSITORY/releases/latest" --jq .tag_name)
last=${last#v}
if [[ "$last" == "$cur" ]] || ! printf '%s\n' "$FIRST" "$last" "$cur" | sort -V -C; then
  echo "最新发布的是 ${last}，这次是 ${cur}：不测从它更新" >&2
  exit 0
fi
mkdir -p "$dir"
gh api "repos/$GITHUB_REPOSITORY/releases/tags/v$last" \
  --jq ".assets[] | select(.name | test(\"$platform.*[.]zip\$\")) | .id" | head -1 | {
  read -r id
  gh api -H 'Accept: application/octet-stream' "repos/$GITHUB_REPOSITORY/releases/assets/$id" > "$dir/published-$platform.zip"
}
echo "从发布的 ${last} 更新到 ${cur}" >&2
echo "$dir/published-$platform.zip"
