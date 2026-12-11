#!/bin/bash
# 临时（复测用，不合并）：在 GitHub 的 macOS 虚拟机上验证
#   1. 窗口收起时缩小画布能否释放内存（新旧做法对比，EG_EXP_NO_PARK=1 是旧做法）；
#   2. 登录项改为小脚本后，程序更新时 macOS 的「后台项目管理」是否还把它当成改过的项目。
set -uo pipefail
cd "$(dirname "$0")/../.."

APP="$PWD/target/macos/Egress Guard.app"
GUI="$APP/Contents/MacOS/egress-guard-gui"
OUT="$PWD/target/park"
mkdir -p "$OUT/raw" "$OUT/shots"
RES="$OUT/results.md"
: > "$RES"
say() { echo "$*" | tee -a "$RES"; }

say "## 环境"
sw_vers | tee -a "$RES"
system_profiler SPDisplaysDataType 2>/dev/null | grep -E 'Resolution|Retina|Chipset|UI Looks' | tee -a "$RES"

# 某个进程的窗口：位置、大小、是否在屏幕上
windows() {
  osascript -l JavaScript -e "ObjC.import('CoreGraphics');
    var a = ObjC.deepUnwrap(ObjC.castRefToObject(\$.CGWindowListCopyWindowInfo(\$.kCGWindowListOptionAll, 0)));
    a.filter(w => w.kCGWindowOwnerPID == $1 && w.kCGWindowLayer == 0)
     .map(w => { var b = w.kCGWindowBounds; return b.Width + 'x' + b.Height + '@' + b.X + ',' + b.Y + (w.kCGWindowIsOnscreen ? ' 显示中' : ' 隐藏'); })
     .join('；')" 2>&1
}

measure() {
  local label="$1" pid="$2" f
  f="$OUT/raw/$(echo "$label" | tr ' /:@' '____')"
  if ! ps -p "$pid" >/dev/null 2>&1; then say "| $label | 进程已退出 | | | |"; return; fi
  sudo footprint -p "$pid" > "$f.footprint.txt" 2>&1 || sudo footprint "$pid" > "$f.footprint.txt" 2>&1
  sudo vmmap -summary "$pid" > "$f.vmmap.txt" 2>&1
  local fp io win
  fp=$(grep -m1 -o 'Footprint: [0-9.]* [KMG]*B' "$f.footprint.txt" | sed 's/Footprint: //')
  io=$(grep -m1 -E '^ *[0-9.]+ [KMG]*B +IOSurface' "$f.footprint.txt" | awk '{print $1" "$2}')
  win=$(windows "$pid")
  say "| $label | $fp | ${io:-0} | $win |"
}

# run_gui 标签 "秒:动作 ..." 环境变量... -- 界面参数...（动作：m 测量，s 截图，ms 两样都做）
run_gui() {
  local label="$1" plan="$2"; shift 2
  local envs=()
  while [[ "$1" != "--" ]]; do envs+=("$1"); shift; done
  shift
  env "${envs[@]}" "$GUI" "$@" > "$OUT/raw/gui-$(echo "$label" | tr ' /' '__').log" 2>&1 &
  local pid=$! start=$SECONDS
  for step in $plan; do
    local secs="${step%%:*}" act="${step#*:}"
    while (( SECONDS - start < secs )); do sleep 0.5; done
    [[ "$act" == *m* ]] && measure "$label @${secs}s" "$pid"
    [[ "$act" == *s* ]] && screencapture -x "$OUT/shots/$(echo "$label-$secs" | tr ' /' '__').png" 2>/dev/null
  done
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  sleep 2
}

say ""
say "## 窗口收起后的内存（footprint = 活动监视器「内存」）"
say ""
say "| 场景 | footprint | 其中画布 IOSurface | 窗口 |"
say "| --- | --- | --- | --- |"
for round in 1 2; do
  run_gui "旧 自启隐藏 #$round" "10:m 20:m" EG_EXP_NO_PARK=1 -- --minimized
  run_gui "新 自启隐藏 #$round" "10:m 20:m" X=1 -- --minimized
  run_gui "旧 打开后关闭 #$round" "4:m 15:m" EG_EXP_NO_PARK=1 EG_MEM_HIDE_AT=6 --
  run_gui "新 打开后关闭 #$round" "4:m 15:m" EG_MEM_HIDE_AT=6 --
done
# 自启 → 菜单栏「显示窗口」→ 关闭 → 再显示：窗口大小、位置是否恢复，界面是否正常
run_gui "新 显示与再收起" "4:ms 8:ms 14:ms 19:ms" EG_MEM_SHOW_AT=6,17 EG_MEM_HIDE_AT=12 -- --minimized
run_gui "旧 显示与再收起" "4:ms 8:ms 14:ms 19:ms" EG_EXP_NO_PARK=1 EG_MEM_SHOW_AT=6,17 EG_MEM_HIDE_AT=12 -- --minimized
# 用户拖大窗口后关闭再打开：恢复成拖大后的大小（这里用打开后立即关闭再显示，检查位置不跑）
run_gui "新 快速关开" "3:s 9:ms" EG_MEM_HIDE_AT=4 EG_MEM_SHOW_AT=4.05,6 --

say ""
say "## 登录项与 macOS 后台项目管理"
DST="/Applications/Egress Guard.app"
sudo rm -rf "$DST"
ditto "$APP" "$DST"
DGUI="$DST/Contents/MacOS/egress-guard-gui"
DCLI="$DST/Contents/MacOS/egress-guard"
LA="$HOME/Library/LaunchAgents"
mkdir -p "$LA"
PL="$LA/com.egressguard.gui.plist"
CTRL="$LA/com.egtest.direct.plist"
LAUNCHER="$HOME/Library/Application Support/EgressGuard/Egress Guard"
U=$(id -u)
T0=$(date '+%Y-%m-%d %H:%M:%S')

# 对照：旧做法，登录项直接指向 .app 里的程序（用命令行程序，跑一下就退出）
cat > "$CTRL" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.egtest.direct</string>
	<key>ProgramArguments</key>
	<array>
		<string>$DCLI</string>
		<string>--version</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
PLIST
# 0.9.12 写的登录项（界面启动时会把它改成指向小脚本）
cat > "$PL" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.egressguard.gui</string>
	<key>ProgramArguments</key>
	<array>
		<string>$DGUI</string>
		<string>--minimized</string>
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

load() {
  for p in "$PL" "$CTRL"; do
    local label
    label=$(basename "$p" .plist)
    launchctl bootout "gui/$U/$label" 2>/dev/null
  done
  sleep 2
  for p in "$PL" "$CTRL"; do launchctl bootstrap "gui/$U" "$p" || say "bootstrap 失败：$p"; done
  sleep 6
}
btm() {
  sudo sfltool dumpbtm > "$OUT/raw/btm-$1.txt" 2>&1
  say ""
  say "### 后台项目（$1）"
  say '```'
  python3 - "$OUT/raw/btm-$1.txt" <<'PY' | tee -a "$RES"
import re, sys
text = open(sys.argv[1], errors="replace").read()
for block in re.split(r"\n\s*#\d+:", text):
    if "egressguard" in block or "egtest" in block:
        keep = [l.strip() for l in block.splitlines() if re.match(r"\s*(Name|Type|Disposition|Identifier|Generation|Executable Path|URL|Developer Name|Parent Identifier|UUID)\b", l)]
        print("\n".join(keep)); print("--")
PY
  say '```'
}
# 模拟装新版本：程序内容变了（重新签名，代码哈希不同），文件也是新的
update_app() {
  for exe in "$DGUI" "$DCLI"; do
    cp "$exe" /tmp/eg.new
    codesign -f -s - -i "$(basename "$exe").$1" /tmp/eg.new 2>&1 | tail -1
    rm -f "$exe"
    cp /tmp/eg.new "$exe"
  done
  codesign -dvv "$DGUI" 2>&1 | grep -E 'Identifier|CDHash' | tee -a "$RES"
}

say ""
say "第 1 步：加载 0.9.12 的登录项（界面启动后会把它改成小脚本）"
load
say "界面进程：$(pgrep -fl egress-guard-gui || echo 无)"
say "plist 的 ProgramArguments："
plutil -extract ProgramArguments json -o - "$PL" | tee -a "$RES"; echo | tee -a "$RES"
say "小脚本："
ls -l@ "$LAUNCHER" | tee -a "$RES"
cat "$LAUNCHER" | tee -a "$RES"
btm "第 1 步后"

say ""
say "第 2 步：重新加载（现在由小脚本启动界面）"
pkill -f egress-guard-gui
load
say "界面进程：$(pgrep -fl egress-guard-gui || echo 无)"
GPID=$(pgrep -f egress-guard-gui | head -1)
[[ -n "$GPID" ]] && say "界面窗口：$(windows "$GPID")"
btm "第 2 步后"

say ""
say "第 3 步：模拟装新版本，再加载（相当于更新后重启）"
update_app v2
load
say "界面进程：$(pgrep -fl egress-guard-gui || echo 无)"
btm "第 3 步后"

say ""
say "第 4 步：再模拟一次更新"
update_app v3
load
btm "第 4 步后"

# launchd 只在 plist 变了（或登录、开机）时才请后台项目管理重新检查；改一下 plist 的修改时间来触发检查
say ""
say "第 5 步：再模拟一次更新，并让系统重新检查两个登录项（对照组应被判为改过，小脚本不应）"
update_app v4
T5=$(date '+%Y-%m-%d %H:%M:%S')
touch "$PL" "$CTRL"
load
btm "第 5 步后"
say "第 5 步的检查结果："
log show --start "$T5" --info --style compact --predicate 'subsystem == "com.apple.backgroundtaskmanagement"' 2>&1 | grep -i -E "egressguard|egtest" | grep -i -E "modified|updated item|found existing|checking" | cut -c1-260 | tee -a "$RES"

say ""
say "第 6 步：不更新，只让系统重新检查（校准：只改修改时间算不算改过）"
T6=$(date '+%Y-%m-%d %H:%M:%S')
touch "$PL" "$CTRL"
load
btm "第 6 步后"
say "第 6 步的检查结果："
log show --start "$T6" --info --style compact --predicate 'subsystem == "com.apple.backgroundtaskmanagement"' 2>&1 | grep -i -E "egressguard|egtest" | grep -i -E "modified|updated item|found existing|checking" | cut -c1-260 | tee -a "$RES"

say ""
say "### 后台项目管理的日志（从 $T0 起，与本程序有关的行）"
say '```'
log show --start "$T0" --info --style compact --predicate 'subsystem == "com.apple.backgroundtaskmanagement" OR process == "backgroundtaskmanagementd" OR process == "BackgroundTaskManagementAgent"' > "$OUT/raw/btm-log.txt" 2>&1
grep -i -E "egress|egtest|Egress Guard" "$OUT/raw/btm-log.txt" | grep -i -E "modified|updated|new item|registering|advisory|found existing|checking|added" | cut -c1-400 | head -120 | tee -a "$RES"
say '```'
say "advisory 行："
grep -i "advisory" "$OUT/raw/btm-log.txt" | cut -c1-300 | head -40 | tee -a "$RES"

for p in "$PL" "$CTRL"; do launchctl bootout "gui/$U/$(basename "$p" .plist)" 2>/dev/null; done
pkill -f egress-guard-gui
exit 0
