#!/bin/bash
# 在 GitHub 的 macOS 虚拟机上真的做「一键更新」：同一份代码编译一个版本号更小的「旧版本」装进「应用程序」、装上后台服务，
# 由它从假的 GitHub 发布页（scripts/ci/fake-github.py）更新到这次构建的版本（先运行 bundle.sh）。
#
#   1. 新版本是坏的（一启动就退出）：换回原来的 .app，旧版本继续运行；
#   2. 像双击打开一样启动，下载中途断开：接着下载，更新后只剩新版本，并接着更新后台服务；
#   3. 由登录项启动、收在菜单栏里：旧版本（登录项的主进程）退出后，系统不能把新版本一起结束；
#   4. 用上一个发布的安装包再做一遍 2（参数里给了它的 zip 时）：用户电脑上的旧版本要能更新到这次的版本。
#
# 会改 hosts、往系统里加一个自签的根证书、允许不输密码就取得管理员权限（结束时都恢复），所以只在 CI 的一次性虚拟机上运行。
set -uo pipefail
cd "$(dirname "$0")/../.."
if [[ "${GITHUB_ACTIONS:-}" != true ]]; then
  echo "这个测试会改 hosts、安装根证书、放开管理员授权，只在 CI 的虚拟机上运行" >&2
  exit 2
fi

REPO=RollingL/egress-guard
OLD=0.9.1
VERSION=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
PUBLISHED="${1:-}"
NEW_APP="$PWD/target/macos/Egress Guard.app"
SHOTS="$PWD/target/macos/shots"
W="${RUNNER_TEMP:-/tmp}/update-test"
APP="/Applications/Egress Guard.app"
GUI="$APP/Contents/MacOS/egress-guard-gui"
CLI="$APP/Contents/MacOS/egress-guard"
WORK_DIR="/Applications/.egress-guard-update"
LOG="$HOME/Library/Logs/egress-guard-gui.log"
AGENT="$HOME/Library/LaunchAgents/com.egressguard.ci-update.plist"
# 要临时放开的授权：以管理员权限运行命令（更新后台服务时的密码框）
RIGHT=system.privilege.admin
FAILED=0
mkdir -p "$W" "$SHOTS"

step() { echo; echo "==== $* ===="; }
check() { # $1 = 说明，其余 = 命令
  local what=$1
  shift
  if "$@"; then echo "OK：$what"; else echo "::error::$what"; FAILED=1; fi
}
wait_until() { # $1 = 最多几秒，其余 = 命令
  local until=$((SECONDS + $1))
  shift
  until "$@"; do
    ((SECONDS < until)) || return 1
    sleep 0.3
  done
}
logged() { grep -q -- "$1" "$LOG" 2>/dev/null; }
gui_pids() { pgrep -f "^$GUI" | tr '\n' ' '; }
gone() { ! kill -0 "$1" 2>/dev/null; }
no_work_dir() { [[ ! -e "$WORK_DIR" ]]; }
app_version() { plutil -extract CFBundleShortVersionString raw "$APP/Contents/Info.plist"; }
service_version() { "$CLI" status 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["service"]["version"])' 2>/dev/null; }
service_is() { [[ "$(service_version)" == "$1" ]]; }
quit_gui() { pkill -f "^$GUI"; wait_until 10 eval '[[ -z "$(gui_pids)" ]]'; }

stop_github() { [[ -f "$W/github/ready" ]] && sudo kill "$(cat "$W/github/ready")" 2>/dev/null; sudo rm -f "$W/github/ready" "$W/github/access.log"; }
start_github() { # 安装包 其他参数…
  stop_github
  sudo python3 scripts/ci/fake-github.py "$W/github" "$REPO" "$VERSION" "$@" &
  wait_until 30 test -f "$W/github/ready" || { echo "::error::假的 GitHub 没有启动"; exit 1; }
}

cleanup() {
  local rc=$?
  trap - EXIT
  launchctl bootout "gui/$(id -u)/com.egressguard.ci-update" 2>/dev/null
  rm -f "$AGENT"
  quit_gui
  [[ -x "$CLI" ]] && sudo "$CLI" service uninstall >/dev/null 2>&1
  stop_github
  [[ -f "$W/hosts" ]] && sudo cp "$W/hosts" /etc/hosts
  sudo security delete-certificate -c "Egress Guard CI" /Library/Keychains/System.keychain >/dev/null 2>&1
  [[ -s "$W/$RIGHT.plist" ]] && sudo security authorizationdb write "$RIGHT" < "$W/$RIGHT.plist" 2>/dev/null
  sudo rm -rf "$APP" "$WORK_DIR"
  git worktree remove --force "$W/src" 2>/dev/null
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

step "旧版本 $OLD"
csrutil status
git worktree add --quiet --detach "$W/src" HEAD
sed -i '' "1,/^version = /s/^version = .*/version = \"$OLD\"/" "$W/src/Cargo.toml"
(cd "$W/src" && CARGO_TARGET_DIR="$OLDPWD/target" cargo build --bins) || exit 1
ditto "$NEW_APP" "$W/old/Egress Guard.app"
cp target/debug/egress-guard target/debug/egress-guard-gui "$W/old/Egress Guard.app/Contents/MacOS/"
plutil -replace CFBundleShortVersionString -string "$OLD" "$W/old/Egress Guard.app/Contents/Info.plist"
codesign --force --sign - "$W/old/Egress Guard.app/Contents/MacOS/egress-guard"
codesign --force --sign - "$W/old/Egress Guard.app"

step "安装包"
ZIP="$W/egress-guard-v$VERSION-macos.zip"
ditto -c -k --keepParent "$NEW_APP" "$ZIP"
# 坏的新版本：界面程序换成一启动就退出的脚本
ditto "$NEW_APP" "$W/bad/Egress Guard.app"
printf '#!/bin/sh\necho "坏的新版本" >&2\nexit 3\n' > "$W/bad/Egress Guard.app/Contents/MacOS/egress-guard-gui"
ditto -c -k --keepParent "$W/bad/Egress Guard.app" "$W/broken-macos.zip"
SIZE=$(stat -f %z "$ZIP")
ls -l "$ZIP" "$W/broken-macos.zip"

step "假的 GitHub"
sudo security authorizationdb read "$RIGHT" > "$W/$RIGHT.plist" 2>/dev/null
sudo security authorizationdb write "$RIGHT" allow || exit 1
start_github "$W/broken-macos.zip" --rate 20000000
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$W/github/ca.pem" || exit 1
cp /etc/hosts "$W/hosts"
echo "127.0.0.1 api.github.com github.com release-assets.githubusercontent.com" | sudo tee -a /etc/hosts >/dev/null
sudo dscacheutil -flushcache
sudo killall -HUP mDNSResponder

install_old() { # $1 = 放着旧版本 .app 的文件夹
  quit_gui
  sudo rm -rf "$APP" "$WORK_DIR"
  ditto "$1/Egress Guard.app" "$APP"
  : > "$LOG" 2>/dev/null
}

step "新版本是坏的：换回来，$OLD 继续运行"
install_old "$W/old"
sudo "$CLI" service install || exit 1
check "后台服务是旧版本" wait_until 20 service_is "$OLD"
open "$APP" --args --update
check "报告了更新失败" wait_until 90 logged "没能更新到"
sleep 2
screencapture -x "$SHOTS/18-update-failed.png"
cat "$LOG"
PID=$(gui_pids)
ps -o pid,ppid,pgid,command -p "${PID// /,}0"
check "只有一个界面进程" test "$(wc -w <<<"$PID")" -eq 1
check "没有换上坏的版本" test "$(app_version)" = "$OLD"
check ".app 的签名完好" codesign --verify --deep --strict "$APP"
check "临时文件夹已删除" no_work_dir

update_opened() { # $1 = 放着旧版本 .app 的文件夹，$2 = 旧版本的版本号
  step "像双击打开一样启动，下载中途断开：$2 更新到 $VERSION"
  install_old "$1"
  sudo "$CLI" service install || exit 1
  check "后台服务是旧版本" wait_until 20 service_is "$2"
  start_github "$ZIP" --rate 6000000 --cut $((SIZE * 4 / 10)) --cut $((SIZE * 2 / 10))
  # 和用户那里的一样，带着「从浏览器下载、点过仍要打开、放进了应用程序」的隔离标记
  find "$APP" -exec xattr -w com.apple.quarantine "01c3;$(printf %x "$(date +%s)");Safari;$(uuidgen)" {} +
  open "$APP" --args --update
  check "旧版本已启动" wait_until 20 eval '[[ -n "$(gui_pids)" ]]'
  BEFORE=$(gui_pids)
  sleep 3
  screencapture -x "$SHOTS/19-update-progress-$2.png"
  check "新版本接替了旧版本" wait_until 120 logged "已从 $2 更新到 $VERSION"
  check "旧进程退出了" wait_until 20 gone "${BEFORE%% *}"
  check "临时文件夹已删除" wait_until 40 no_work_dir
  check ".app 是新版本" test "$(app_version)" = "$VERSION"
  check ".app 的签名完好" codesign --verify --deep --strict "$APP"
  check "新的 .app 没有隔离标记（不用再点一次「仍要打开」）" eval '! xattr -p com.apple.quarantine "$APP" 2>/dev/null'
  check "接着更新了后台服务" wait_until 60 service_is "$VERSION"
  sleep 5
  PID=$(gui_pids)
  ps -o pid,ppid,pgid,command -p "${PID// /,}0"
  check "只剩新进程" test "$(wc -w <<<"$PID")" -eq 1 -a "$PID" != "$BEFORE"
  screencapture -x "$SHOTS/20-update-done-$2.png"
  sudo cat "$W/github/access.log"
  check "断开两次，两次都是接着下载" test "$(sudo grep -c 'start=[1-9][0-9]* status=206' "$W/github/access.log")" -eq 2
  # 菜单栏应用：再次打开时系统要认得新进程就是这个应用，不启动第二个
  open "$APP"
  sleep 3
  check "再次打开时没有启动第二个" test "$(gui_pids)" = "$PID"
  cat "$LOG"
}
update_opened "$W/old" "$OLD"
if [[ -n "$PUBLISHED" ]]; then
  ditto -x -k "$PUBLISHED" "$W/published"
  update_opened "$W/published" "$(plutil -extract CFBundleShortVersionString raw "$W/published/Egress Guard.app/Contents/Info.plist")"
fi

step "由登录项启动、收在菜单栏里"
install_old "$W/old"
start_github "$ZIP"
mkdir -p "$(dirname "$AGENT")"
cat > "$AGENT" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.egressguard.ci-update</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/sh</string>
		<string>-c</string>
		<string>exec '$GUI' --minimized --update</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
PLIST
launchctl bootstrap "gui/$(id -u)" "$AGENT"
check "旧版本已启动" wait_until 20 eval '[[ -n "$(gui_pids)" ]]'
BEFORE=$(gui_pids)
check "新版本接替了旧版本" wait_until 120 logged "已从 $OLD 更新到 $VERSION"
check "旧进程退出了" wait_until 20 gone "${BEFORE%% *}"
launchctl print "gui/$(id -u)/com.egressguard.ci-update" | grep -E 'state|last exit|pid' | head -5
# launchd 结束登录项剩下的进程要过一会儿
sleep 10
PID=$(gui_pids)
ps -o pid,ppid,pgid,command -p "${PID// /,}0"
check "登录项的主进程退出后，新版本还在运行" test "$(wc -w <<<"$PID")" -eq 1 -a "$PID" != "$BEFORE"
check "临时文件夹已删除" wait_until 40 no_work_dir
check ".app 是新版本" test "$(app_version)" = "$VERSION"
cat "$LOG"

exit $FAILED
