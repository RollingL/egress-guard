#!/bin/bash
# 临时（复测用，不合并）：录下关窗口、再打开窗口的过程，看会不会闪；并测收起后的内存。
# EG_EXP_PARK=old 直接隐藏（0.9.12）；其他值：直接隐藏，一秒后在看不见的状态下缩小、重新分配画布。
set -uo pipefail
cd "$(dirname "$0")/../.."

APP="$PWD/target/macos/Egress Guard.app"
GUI="$APP/Contents/MacOS/egress-guard-gui"
OUT="$PWD/target/flash"
mkdir -p "$OUT/raw"
RES="$OUT/results.md"
: > "$RES"
say() { echo "$*" | tee -a "$RES"; }
sw_vers | tee -a "$RES"
system_profiler SPDisplaysDataType 2>/dev/null | grep -E 'Resolution|UI Looks' | tee -a "$RES"

winbounds() {
  osascript -l JavaScript -e "ObjC.import('CoreGraphics');
    var a = ObjC.deepUnwrap(ObjC.castRefToObject(\$.CGWindowListCopyWindowInfo(\$.kCGWindowListOptionAll, 0)));
    a.filter(w => w.kCGWindowOwnerPID == $1 && w.kCGWindowLayer == 0 && w.kCGWindowIsOnscreen && w.kCGWindowBounds.Width > 300)
     .map(w => { var b = w.kCGWindowBounds; return [b.X, b.Y, b.Width, b.Height].join(' '); })[0] || ''" 2>&1
}

winlist() {
  osascript -l JavaScript -e "ObjC.import('CoreGraphics');
    var a = ObjC.deepUnwrap(ObjC.castRefToObject(\$.CGWindowListCopyWindowInfo(\$.kCGWindowListOptionAll, 0)));
    a.filter(w => w.kCGWindowOwnerPID == $1)
     .map(w => { var b = w.kCGWindowBounds; return '#' + w.kCGWindowNumber + ' L' + w.kCGWindowLayer + (w.kCGWindowIsOnscreen ? ' on' : ' off') + ' a' + w.kCGWindowAlpha + ' ' + [b.X, b.Y, b.Width, b.Height].join(' '); }).join(' | ')" 2>&1
}

clickat() {
  osascript -l JavaScript -e "ObjC.import('CoreGraphics');
    var p = \$.CGPointMake($1, $2);
    [\$.kCGEventMouseMoved, \$.kCGEventLeftMouseDown, \$.kCGEventLeftMouseUp].forEach(function (t) {
      \$.CGEventPost(\$.kCGHIDEventTap, \$.CGEventCreateMouseEvent(null, t, p, \$.kCGMouseButtonLeft));
      delay(0.05);
    });" 2>&1
}

footprint_of() {
  local pid="$1" f="$OUT/raw/$2.footprint.txt"
  sudo footprint -p "$pid" > "$f" 2>&1
  echo "$(grep -m1 -o 'Footprint: [0-9.]* [KMG]*B' "$f" | sed 's/Footprint: //')，IOSurface $(grep -m1 -E 'IOSurface$' "$f" | awk '{print $1" "$2}')"
}

front() { lsappinfo info -only name "$(lsappinfo front)" 2>&1 | sed 's/.*=//'; }

# hook：用测试开关在第 5 秒收起、第 9 秒显示、第 13 秒再收起；录第 3–16 秒，并在每一步之后测内存。
# 收起后马上把访达调到前台，看收起过程会不会抢走前台。
hook() {
  local name="$1" variant="$2"
  EG_EXP_PARK="$variant" EG_MEM_HIDE_AT=5,13 EG_MEM_SHOW_AT=9 "$GUI" > "$OUT/raw/$name.log" 2>&1 &
  local pid=$! start=$SECONDS
  sleep 3
  say "### ${name}（${variant}）窗口：$(winbounds "$pid")"
  screencapture -v -V 13 -x "$OUT/$name.mov" > "$OUT/raw/$name.rec.log" 2>&1 &
  local rec=$!
  while (( SECONDS - start < 6 )); do sleep 0.1; done
  osascript -e 'tell application "Finder" to activate' >/dev/null 2>&1
  say "收起后把访达调到前台：前台 $(front)"
  while (( SECONDS - start < 8 )); do sleep 0.2; done
  say "第一次收起后：$(footprint_of "$pid" "$name-1")；前台 $(front)；窗口：$(winlist "$pid")"
  while (( SECONDS - start < 11 )); do sleep 0.2; done
  say "再次显示后：$(footprint_of "$pid" "$name-2")，窗口：$(winlist "$pid")；前台 $(front)"
  wait "$rec"
  while (( SECONDS - start < 17 )); do sleep 0.2; done
  say "第二次收起后：$(footprint_of "$pid" "$name-3")；窗口：$(winlist "$pid")"
  say "$(grep "^park" "$OUT/raw/$name.log")"
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  sleep 2
}

# click：第 5 秒点窗口的关闭按钮
click() {
  local name="$1" variant="$2"
  EG_EXP_PARK="$variant" "$GUI" > "$OUT/raw/$name.log" 2>&1 &
  local pid=$! start=$SECONDS
  sleep 3
  local b
  b=$(winbounds "$pid")
  say "### ${name}（${variant}）窗口：${b}"
  screencapture -v -V 6 -x "$OUT/$name.mov" > "$OUT/raw/$name.rec.log" 2>&1 &
  local rec=$!
  while (( SECONDS - start < 5 )); do sleep 0.1; done
  read -r x y w h <<< "$b"
  # 红色关闭按钮在窗口左上角（统一标题栏：约 x+20、y+20）
  clickat $((x + 20)) $((y + 20)) | tee -a "$RES"
  wait "$rec"
  sleep 1
  say "关闭后：$(footprint_of "$pid" "$name")，窗口：$(winlist "$pid")；前台 $(front)"
  say "$(grep "^park" "$OUT/raw/$name.log")"
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  sleep 2
}

for v in new; do
  hook "hook-$v" "$v"
done
for v in new old; do
  click "click-$v" "$v"
done
exit 0
