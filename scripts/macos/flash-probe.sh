#!/bin/bash
# 临时（复测用，不合并）：录下关窗口、再打开窗口的过程，看会不会闪；并测收起后的内存。
# EG_EXP_PARK=old 不缩小（0.9.12 的做法）；alpha 变透明和缩小在同一帧（0.9.13）；delay 先变透明、下一帧再缩小。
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

click() {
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

# record 名称 变体 方式：方式 hook = 用测试开关在第 5 秒收起、第 9 秒显示；click = 第 5 秒点窗口的关闭按钮
record() {
  local name="$1" variant="$2" how="$3"
  local envs=(EG_EXP_PARK="$variant")
  [[ "$how" == hook ]] && envs+=(EG_MEM_HIDE_AT=5 EG_MEM_SHOW_AT=9)
  env "${envs[@]}" "$GUI" > "$OUT/raw/$name.log" 2>&1 &
  local pid=$! start=$SECONDS
  sleep 3
  local b
  b=$(winbounds "$pid")
  say "### ${name}（${variant}，${how}）窗口：${b}"
  screencapture -v -V 8 -x "$OUT/$name.mov" > "$OUT/raw/$name.rec.log" 2>&1 &
  local rec=$!
  if [[ "$how" == click ]]; then
    while (( SECONDS - start < 5 )); do sleep 0.1; done
    read -r x y w h <<< "$b"
    # 红色关闭按钮在窗口左上角（统一标题栏：约 x+20、y+20）
    click $((x + 20)) $((y + 20)) | tee -a "$RES"
    echo "点击时间：$(date +%T.%N)" >> "$OUT/raw/$name.log"
  fi
  wait "$rec"
  say "录像：$(ls -l "$OUT/$name.mov" 2>&1 | awk '{print $5}') 字节；$(cat "$OUT/raw/$name.rec.log")"
  sleep 1
  if [[ "$how" == click ]]; then
    say "关闭后：$(footprint_of "$pid" "$name")，窗口：$(winbounds "$pid")"
  else
    say "再次显示后：$(footprint_of "$pid" "$name")，窗口：$(winbounds "$pid")"
  fi
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  sleep 2
}

for v in old alpha delay; do
  record "hook-$v" "$v" hook
done
for v in alpha delay old; do
  record "click-$v" "$v" click
done
exit 0
