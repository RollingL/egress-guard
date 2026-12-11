#!/bin/bash
# 临时（内存测量用，不合并）：在 GitHub 的 macOS 虚拟机上测界面、后台服务、检测子进程的内存。
# 界面的几种试验写法用环境变量切换（见 src/gui/theme.rs、src/gui/mod.rs 里的 memprobe）。
set -uo pipefail
cd "$(dirname "$0")/../.."

APP="$PWD/target/macos/Egress Guard.app"
CLI="$APP/Contents/MacOS/egress-guard"
GUI="$APP/Contents/MacOS/egress-guard-gui"
OUT="$PWD/target/mem"
mkdir -p "$OUT/raw" "$OUT/shots"
RES="$OUT/results.md"
: > "$RES"

say() { echo "$*" | tee -a "$RES"; }
status_json() { "$CLI" status 2>/dev/null; }
wait_for() {
  local expr="$1" secs="${2:-60}"
  for _ in $(seq 1 "$secs"); do
    if status_json | python3 -c "import json,sys; s=json.load(sys.stdin)['status']; sys.exit(0 if ($expr) else 1)" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "等待超时：$expr"
  return 1
}
field() { status_json | python3 -c "import json,sys; print(json.load(sys.stdin)['status'].get('$1') or '')"; }

# measure 标签 PID：footprint、vmmap 摘要、RSS
measure() {
  local label="$1" pid="$2" f
  f="$OUT/raw/$(echo "$label" | tr ' /:' '___')"
  # 后台服务是 root 进程，普通用户 kill -0 会失败，所以用 ps 判断
  if ! ps -p "$pid" >/dev/null 2>&1; then say "| $label | 进程已退出 | | | |"; return; fi
  sudo footprint -p "$pid" > "$f.footprint.txt" 2>&1 || sudo footprint "$pid" > "$f.footprint.txt" 2>&1
  sudo vmmap -summary "$pid" > "$f.vmmap.txt" 2>&1
  local fp peak rss
  fp=$(grep -m1 -E '^Physical footprint:' "$f.vmmap.txt" | awk -F: '{gsub(/ /,"",$2); print $2}')
  peak=$(grep -m1 -E '^Physical footprint \(peak\):' "$f.vmmap.txt" | awk -F: '{gsub(/ /,"",$2); print $2}')
  rss=$(ps -o rss= -p "$pid" | tr -d ' ')
  local fp2
  fp2=$(grep -m1 -o 'Footprint: [0-9.]* [KMG]*B' "$f.footprint.txt" | sed 's/Footprint: //')
  say "| $label | $fp | $peak | $fp2 | $((rss / 1024)) MB |"
}

say "## 环境"
sw_vers | tee -a "$RES"
say "内存：$(( $(sysctl -n hw.memsize) / 1073741824 )) GB，CPU：$(sysctl -n machdep.cpu.brand_string)"
system_profiler SPDisplaysDataType 2>/dev/null | grep -E 'Resolution|Retina|Chipset|Metal' | tee -a "$RES"
say ""
say "字体文件："
ls -l "/System/Library/Fonts/Hiragino Sans GB.ttc" "/System/Library/Fonts/STHeiti Light.ttc" "/System/Library/Fonts/STHeiti Medium.ttc" /System/Library/Fonts/Menlo.ttc /System/Library/Fonts/PingFang.ttc 2>&1 | tee -a "$RES"
say ""
say "程序大小："
ls -l "$APP/Contents/MacOS/" | tee -a "$RES"
du -sh "$APP" | tee -a "$RES"

say ""
say "## 后台服务"
sudo "$CLI" service install || { say "安装失败"; exit 1; }
wait_for "s.get('running') and s.get('egress_ip')" 90 || say "服务没有检测到出口 IP"
IP=$(field egress_ip)
cat > /tmp/eg.toml <<TOML
whitelist = ["$IP"]
[ui]
appearance = "light"
TOML
"$CLI" apply /tmp/eg.toml
wait_for "not s.get('blocked')" 60 || say "没有放行"
DPID=$(pgrep -f "EgressGuard/bin/egress-guard daemon" | head -1)
say "后台服务 PID $DPID"
say ""
say "| 进程 / 场景 | vmmap 物理占用 | 峰值 | footprint | RSS |"
say "| --- | --- | --- | --- | --- |"
sleep 5
measure "后台服务 放行后空闲" "$DPID"
for _ in 1 2 3 4 5; do "$CLI" check-now >/dev/null; sleep 4; done
measure "后台服务 检测 5 次后" "$DPID"

# 检测子进程（nobody）与命令行 ip 走同一套检测代码：用 /usr/bin/time -l 取峰值
/usr/bin/time -l "$CLI" -c /tmp/eg.toml ip > "$OUT/raw/cli-ip.txt" 2>&1
say "| 一次出口检测（命令行 ip，与检测子进程同一套代码）峰值 | | $(grep -E 'peak memory footprint' "$OUT/raw/cli-ip.txt" | awk '{printf "%.1fMB", $1/1048576}') | | $(grep -E 'maximum resident set size' "$OUT/raw/cli-ip.txt" | awk '{printf "%.1f MB", $1/1048576}') |"

# run_gui 标签 秒数... -- 环境变量... -- 界面参数...：启动界面，到每个时间点测一次
run_gui() {
  local label="$1"; shift
  local times=()
  while [[ "$1" != "--" ]]; do times+=("$1"); shift; done
  shift
  local envs=()
  while [[ "$1" != "--" ]]; do envs+=("$1"); shift; done
  shift
  rm -f /tmp/eg-atlas.txt
  env "${envs[@]}" EG_MEM_REPORT=/tmp/eg-atlas.txt "$GUI" "$@" > "$OUT/raw/gui.log" 2>&1 &
  local pid=$! start=$SECONDS
  for t in "${times[@]}"; do
    local name="${t#*:}" secs="${t%%:*}"
    while (( SECONDS - start < secs )); do sleep 0.5; done
    measure "界面 $label @${secs}s $name" "$pid"
    if [[ "$label" == 现状* ]]; then screencapture -x "$OUT/shots/$(echo "$label-$secs" | tr ' /' '__').png" 2>/dev/null; fi
  done
  if [[ -s /tmp/eg-atlas.txt ]]; then
    echo "  字形图集（${label}）：$(tail -1 /tmp/eg-atlas.txt)" >> "$OUT/atlas.txt"
    cp /tmp/eg-atlas.txt "$OUT/raw/atlas-$(echo "$label" | tr ' /' '__').txt"
  fi
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  sleep 2
}

say ""
say "## 界面"
say ""
say "| 进程 / 场景 | vmmap 物理占用 | 峰值 | footprint | RSS |"
say "| --- | --- | --- | --- | --- |"
: > "$OUT/atlas.txt"
# 第二轮：2 倍缩放（模拟 Retina 的字形图集）浏览全部页面、隐藏 60 秒；自启隐藏 2 分钟后的稳定值
for variant in "现状:" "字体映射:EG_MEM_FONT=mmap" "映射+图集2048:EG_MEM_FONT=mmap EG_MEM_MAXTEX=2048" "映射+图集1024:EG_MEM_FONT=mmap EG_MEM_MAXTEX=1024"; do
  name="${variant%%:*}"
  # shellcheck disable=SC2206
  vars=(${variant#*:})
  vars+=(EG_MEM_DUMMY=1)
  run_gui "$name 2倍缩放 浏览全部页面" 20:窗口打开 90:隐藏60秒 -- "${vars[@]}" EG_MEM_ZOOM=2 EG_MEM_CYCLE=1 EG_MEM_HIDE_AT=30 -- --page overview
done
for variant in "现状:" "映射+图集2048:EG_MEM_FONT=mmap EG_MEM_MAXTEX=2048"; do
  name="${variant%%:*}"
  # shellcheck disable=SC2206
  vars=(${variant#*:})
  vars+=(EG_MEM_DUMMY=1)
  run_gui "$name 自启隐藏" 10:从未打开窗口 120:两分钟后 -- "${vars[@]}" -- --minimized
done

# 只有菜单栏图标的最小进程（没有窗口、没有 OpenGL）：估算「关窗后只留菜单栏小程序」的下限
FLOOR="$PWD/target/release/examples/tray_floor"
if [[ -x "$FLOOR" ]]; then
  for v in "只有菜单栏图标:" "菜单栏+HTTPS:TRAY_FLOOR_HTTP=1" "菜单栏+HTTPS+连接后台服务:TRAY_FLOOR_HTTP=1 TRAY_FLOOR_IPC=1"; do
    # shellcheck disable=SC2206
    fv=(${v#*:})
    fv+=(EG_MEM_DUMMY=1)
    env "${fv[@]}" "$FLOOR" > "$OUT/raw/floor.log" 2>&1 &
    fp=$!
    sleep 10
    measure "最小菜单栏进程 ${v%%:*}" "$fp"
    kill "$fp" 2>/dev/null
    wait "$fp" 2>/dev/null
  done
fi

say ""
say "## 字形图集（最后一次记录）"
cat "$OUT/atlas.txt" | tee -a "$RES"

say ""
say "## 后台服务（界面测完后）"
say "| 进程 / 场景 | vmmap 物理占用 | 峰值 | footprint | RSS |"
say "| --- | --- | --- | --- | --- |"
measure "后台服务 结束时" "$DPID"

"$CLI" stop || true
sudo "$CLI" service uninstall || true

echo
echo "================ 结果 ================"
cat "$RES"
echo
echo "================ vmmap 摘要（现状，浏览全部页面后隐藏 60 秒） ================"
cat "$OUT/raw/"*现状_2倍缩放_浏览全部页面*90s*.vmmap.txt 2>/dev/null | sed -n '/REGION TYPE/,$p' | head -80
echo
echo "================ footprint（现状，浏览全部页面后窗口打开） ================"
cat "$OUT/raw/"*最小菜单栏进程*连接后台服务*.footprint.txt 2>/dev/null | head -60
echo
echo "================ footprint（后台服务） ================"
cat "$OUT/raw/"后台服务_放行后空闲*.footprint.txt 2>/dev/null | head -40
exit 0
