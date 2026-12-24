#!/bin/bash
# 在 GitHub 的 macOS 虚拟机上做端到端测试（需要免密 sudo）：
# 界面与系统剪贴板互通（复制、⌘V 粘贴）→
# 安装后台服务 → 按应用断网的规则推送（用测试客户端代替网络扩展）→ 全局断网生效（检测仍可用、例外地址可达）
# → 出口进入白名单后放行 → 防泄露锁（物理网卡只放行名单里的地址和放行的账户，虚拟网卡不受影响）→ 退出 → 卸载。
# 中间启动界面截图，保存到 target/macos/shots/。
#
# 网络扩展本身（NEFilterDataProvider）需要 Developer ID 签名才能被系统加载，CI 里测不到；
# 这里测的是它与后台服务之间的协议，用的是扩展里同一份 Swift 代码（macos/Shared）。
#
# 注意：断网期间 Actions runner 自己也连不上 GitHub，所以断网阶段尽量短。
#
# 这个脚本会改动整台机器：删除 /Applications/Egress Guard.app、用这次构建的程序覆盖安装后台服务、改 pf 规则，
# 最后卸载服务但留下测试用的配置。所以只在 CI 的一次性虚拟机上运行；确实要在自己的 Mac 上跑，设置 EG_E2E_FORCE=1。
#   scripts/macos/ci-e2e.sh            运行测试（结束时、包括中途出错退出时自动清理，见 cleanup）
#   scripts/macos/ci-e2e.sh --cleanup  只清理（CI 在测试超时、被取消之后运行）
set -uo pipefail
cd "$(dirname "$0")/../.."

if [[ "${GITHUB_ACTIONS:-}" != true && "${EG_E2E_FORCE:-}" != 1 ]]; then
  echo "这个测试会删除 /Applications/Egress Guard.app、覆盖安装后台服务、修改 pf 规则并留下测试配置，只在 CI 的虚拟机上运行。" >&2
  echo "确实要在这台机器上运行，请设置 EG_E2E_FORCE=1" >&2
  exit 2
fi

APP="$PWD/target/macos/Egress Guard.app"
CLI="$APP/Contents/MacOS/egress-guard"
GUI="$APP/Contents/MacOS/egress-guard-gui"
SHOTS="$PWD/target/macos/shots"
FEEDTEST="$PWD/target/macos/feedtest"
SOCK=/var/run/egress-guard.sock
MARKER=/var/run/egress-guard.running
mkdir -p "$SHOTS"
FAILED=0
# 本脚本装了后台服务、还没有卸载时为 1
SERVICE=0
# 本脚本用 pfctl -E 取得的 pf 启用令牌（要归还）
EG_T=""
# 后台运行的剪贴板自检窗口
CPID=""

step() { echo; echo "==== $* ===="; }
fail() { echo "FAIL: $*"; FAILED=1; }

# 结束时（包括中途出错退出、被中断）收拾干净，退出码不变：结束还在后台运行的测试程序；卸载后台服务
# （先停掉服务，再清空本工具锚点里的规则，防泄露锁不会一直锁着网卡）；清掉测试自己的锚点；归还 pf 启用令牌。
cleanup() {
  local rc=$?
  trap '' INT TERM
  trap - EXIT
  [[ -n "$CPID" ]] && kill "$CPID" 2>/dev/null
  pkill -f "$GUI" 2>/dev/null
  # sudo 启动的后台程序按名字结束：给 sudo 发信号它不一定转发
  sudo pkill -f "$FEEDTEST" 2>/dev/null
  sudo pkill -f utun-probe.py 2>/dev/null
  if [[ "$SERVICE" == 1 ]] && ! sudo "$CLI" service uninstall >/dev/null 2>&1; then
    echo "清理：卸载后台服务失败，直接停掉服务、清空它的 pf 规则"
    sudo launchctl bootout system/com.egressguard.daemon 2>/dev/null
    sudo pfctl -a com.apple/egress-guard -F all 2>/dev/null
  fi
  sudo pfctl -a com.apple/100.eg-test -F all 2>/dev/null
  [[ -n "$EG_T" ]] && sudo pfctl -X "$EG_T" >/dev/null 2>&1
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# 只清理：CI 结束超时的步骤时不一定结束得了这个脚本，先把还在跑的测试结束掉
if [[ "${1:-}" == --cleanup ]]; then
  pkill -KILL -f 'ci-e2e\.sh$' 2>/dev/null
  [[ -e /Library/LaunchDaemons/com.egressguard.daemon.plist ]] && SERVICE=1
  exit 0
fi

status_json() { "$CLI" status 2>/dev/null; }
# 等待状态满足条件（python 表达式，s 为 status 字典）
wait_for() {
  local expr="$1" secs="${2:-60}"
  for _ in $(seq 1 "$secs"); do
    if status_json | python3 -c "import json,sys; s=json.load(sys.stdin)['status']; sys.exit(0 if ($expr) else 1)" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "等待超时：$expr"
  status_json
  return 1
}
field() { status_json | python3 -c "import json,sys; print(json.load(sys.stdin)['status'].get('$1') or '')"; }
# 后台服务的日志里某句话出现了几次
log_count() { local n; n=$(sudo grep -c -- "$1" /Library/Logs/egress-guard.log 2>/dev/null); echo "${n:-0}"; }
can_reach() { curl -sS -m 8 -o /dev/null "$1"; }

# 截图：启动界面打开指定页面，截全屏
shot() {
  local name="$1" page="$2"
  # 第 4 个参数是额外的界面参数（如 --leak-test）
  # shellcheck disable=SC2086
  "$GUI" --page "$page" ${4:-} >/dev/null 2>&1 &
  local pid=$!
  sleep "${3:-6}"
  screencapture -x "$SHOTS/$name.png" || echo "截图失败：$name"
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  sleep 1
}

write_cfg() { # $1 = 白名单（TOML 数组内容）$2 = 外观
  cat > /tmp/eg.toml <<TOML
whitelist = [$1]
[detect]
interval_secs = 10
[ui]
appearance = "$2"
[block_all]
enabled = true
allow_lan = true
allow_dns = true
allow_remote = ["1.1.1.1"]
TOML
}

step "环境"
sw_vers
sudo pfctl -s info | head -3
sudo pfctl -s rules 2>/dev/null | head -20

step "界面字体（各字形的字重，600 以上算粗体）"
python3 - <<'PY'
import struct
for path in ["/System/Library/Fonts/Hiragino Sans GB.ttc", "/System/Library/Fonts/STHeiti Medium.ttc"]:
    try:
        b = open(path, "rb").read()
    except OSError as e:
        print(path, "读不了：", e)
        continue
    offs = [struct.unpack(">I", b[12 + 4 * i:16 + 4 * i])[0] for i in range(struct.unpack(">I", b[8:12])[0])] if b[:4] == b"ttcf" else [0]
    for i, o in enumerate(offs):
        n = struct.unpack(">H", b[o + 4:o + 6])[0]
        tables = {b[o + 12 + 16 * k:o + 16 + 16 * k]: struct.unpack(">I", b[o + 20 + 16 * k:o + 24 + 16 * k])[0] for k in range(n)}
        os2 = tables.get(b"OS/2")
        weight = struct.unpack(">H", b[os2 + 4:os2 + 6])[0] if os2 is not None else None
        print(f"{path} 第 {i + 1} 个字形：字重 {weight}")
PY

step "未安装服务时的界面"
shot 0-not-installed overview 5
grep '界面字体' "$HOME/Library/Logs/egress-guard-gui.log" | tail -3 || echo "界面日志里没有字体信息"

step "网络扩展自检（未签名：预期系统拒绝安装，这里只确认桥接代码能运行并给出原因）"
sudo rm -rf "/Applications/Egress Guard.app"
sudo ditto "$APP" "/Applications/Egress Guard.app"
SELF=$("/Applications/Egress Guard.app/Contents/MacOS/egress-guard-gui" --netext-selftest 8 | tail -1)
echo "$SELF"
echo "$SELF" | python3 -c "import json,sys; s=json.load(sys.stdin); print('bundled', s['bundled'], 'team', s.get('team_id'), 'phase', s['phase']); sys.exit(0 if s['bundled'] and s['loaded'] else 1)" \
  || fail "网络扩展自检失败：$SELF"
sudo rm -rf "/Applications/Egress Guard.app"

step "复制粘贴：界面与系统剪贴板互通（⌘C / ⌘V）"
# 自检窗口复制好文字、拿到焦点后写出 $CLIP_OUT.ready，输入框一有内容就写出 $CLIP_OUT 并退出（最多开 60 秒）。
# 窗口不一定在前台，这时 ⌘V 会送到别的程序：最多按 3 次，每次之前先把它调到前台
CLIP_OUT=/tmp/eg-clipboard.json
rm -f "$CLIP_OUT" "$CLIP_OUT.ready"
printf 'before' | pbcopy
"$GUI" --clipboard-selftest "$CLIP_OUT" 60 >/tmp/eg-clipboard.log 2>&1 &
CPID=$!
for _ in $(seq 1 100); do
  [[ -e "$CLIP_OUT.ready" ]] && break
  kill -0 "$CPID" 2>/dev/null || break
  sleep 0.2
done
[[ -e "$CLIP_OUT.ready" ]] || echo "WARN：自检窗口 20 秒内没有拿到焦点，下面先把它调到前台再按键"
COPIED=$(pbpaste)
[[ "$COPIED" == "egress-guard-copy-ok" ]] && echo "OK：界面里复制的文字到了系统剪贴板" \
  || fail "界面里复制的文字没有到系统剪贴板（pbpaste：${COPIED}）"
printf '203.0.113.7' | pbcopy
screencapture -x "$SHOTS/10-clipboard-ready.png" || true
# 前台程序的名字（不需要辅助功能权限）
front_app() { lsappinfo info -only name "$(lsappinfo front 2>/dev/null)" 2>/dev/null | tr -d '\n'; }
# 模拟按下 ⌘V（发给前台程序，需要辅助功能权限；GitHub 的 macOS 虚拟机一般已授予）
KEYED=0
for attempt in 1 2 3; do
  osascript -e "tell application \"System Events\" to set frontmost of (first process whose unix id is $CPID) to true" >/dev/null 2>&1
  sleep 0.5
  if osascript -e 'tell application "System Events" to keystroke "v" using command down' 2>/tmp/eg-key.err; then
    KEYED=1
  else
    echo "System Events 发送按键失败：$(cat /tmp/eg-key.err)；改用 CGEvent"
    osascript -l JavaScript -e "ObjC.import('CoreGraphics');
      for (const down of [true, false]) {
        const e = \$.CGEventCreateKeyboardEvent(null, 9, down);
        \$.CGEventSetFlags(e, \$.kCGEventFlagMaskCommand);
        \$.CGEventPost(\$.kCGHIDEventTap, e);
      }" && KEYED=2
  fi
  for _ in $(seq 1 15); do
    [[ -e "$CLIP_OUT" ]] && break
    sleep 0.2
  done
  [[ -e "$CLIP_OUT" ]] && break
  kill -0 "$CPID" 2>/dev/null || break
  echo "第 ${attempt} 次按 ⌘V 后 3 秒内没有粘贴进去；前台程序：$(front_app)"
done
# 粘贴进来后自检窗口马上自己退出（最多等 10 秒）；没有粘贴进来就直接结束它
if [[ -e "$CLIP_OUT" ]]; then
  for _ in $(seq 1 50); do
    kill -0 "$CPID" 2>/dev/null || break
    sleep 0.2
  done
fi
kill "$CPID" 2>/dev/null
wait "$CPID" 2>/dev/null
CPID=""
PASTED=$(python3 -c "import json; print(json.load(open('$CLIP_OUT'))['pasted'])" 2>/dev/null)
echo "输入框内容：${PASTED}（按键方式 ${KEYED}）"
if [[ "$PASTED" == "203.0.113.7" ]]; then
  echo "OK：⌘V 把系统剪贴板的内容粘贴进了输入框"
elif [[ "$KEYED" == 1 ]]; then
  fail "按下 ⌘V 后输入框里没有系统剪贴板的内容"
  cat /tmp/eg-clipboard.log
else
  echo "WARN：没能模拟按键（没有辅助功能权限），只验证了复制"
fi

step "安装后台服务"
SERVICE=1
sudo "$CLI" service install || fail "安装失败"
ls -l /Library/LaunchDaemons/com.egressguard.daemon.plist /var/run/egress-guard.sock
# root 运行的服务程序必须只有 root 能改（以前复制时沿用了 .app 里文件的所有者，即普通用户）
SVC_BIN="/Library/Application Support/EgressGuard/bin/egress-guard"
SVC_OWNER=$(stat -f '%Su:%Sg %Lp' "$SVC_BIN")
echo "服务程序：$SVC_OWNER"
[[ "$SVC_OWNER" == "root:wheel 755" ]] || fail "服务程序应归 root:wheel、权限 755，实际是 $SVC_OWNER"
ls -le@ "$SVC_BIN"
wait_for "s.get('running') and s.get('egress_ip')" 60 || fail "服务没有检测到出口 IP"
IP=$(field egress_ip)
# GitHub 的虚拟机出网有时在相邻的几个地址之间轮换（同一次运行里先后检测到 13.105.220.4 和 13.105.220.5），
# 只把第一次检测到的地址加进白名单的话，后面的「放行」阶段全都等不到放行。
# 白名单按出口所在的 /24 网段写，换了地址也仍在白名单内。
WL=$(echo "$IP" | awk -F. 'NF == 4 { print $1 "." $2 "." $3 ".0/24" }')
[[ -n "$WL" ]] || WL="$IP"
echo "出口 IP：${IP}（白名单按 ${WL} 写）"
"$CLI" status
can_reach https://example.com || fail "默认配置（未开启全局断网）不应断网"
[[ -e "$MARKER" ]] && echo "OK：运行标记 $MARKER 存在" || fail "服务运行时没有 $MARKER"

step "按应用断网：没有网络扩展时规则不生效、不影响其他程序"
cat > /tmp/eg.toml <<TOML
whitelist = []
apps = ["/Applications/Safari.app", "/System/Applications/Calculator.app"]
[detect]
interval_secs = 10
[ui]
appearance = "light"
TOML
"$CLI" apply /tmp/eg.toml || fail "apply 失败"
wait_for "s.get('blocked') and not s.get('block_all')" 30 || fail "没有进入阻断"
[[ "$(field per_app)" == "" ]] && echo "OK：没有网络扩展时 per_app = false" || fail "没有网络扩展却报告 per_app"
can_reach https://example.com && echo "OK：其他程序不受影响" || fail "按应用阻断不应影响其他程序"
shot 7-apps-unsigned-light apps 5

step "按应用断网：测试客户端以网络扩展的身份接收规则"
sudo "$FEEDTEST" --feed "$SOCK" "$MARKER" --expect-app /Applications/Safari.app --expect blocked,allowed --timeout 120 \
  > /tmp/feedtest.log 2>&1 &
FEED_PID=$!
wait_for "s.get('filter_ext') and s.get('per_app')" 30 || fail "后台服务没有看到网络扩展连接"
"$CLI" status
shot 8-perapp-blocked-light overview 6
shot 9-apps-connected-light apps 5
write_cfg_apps_ok() {
  cat > /tmp/eg.toml <<TOML
whitelist = ["$WL"]
apps = ["/Applications/Safari.app", "/System/Applications/Calculator.app"]
[detect]
interval_secs = 10
[ui]
appearance = "dark"
TOML
}
write_cfg_apps_ok
"$CLI" apply /tmp/eg.toml || fail "apply 失败"
wait_for "not s.get('blocked')" 30 || fail "出口进入白名单后没有放行"
if wait "$FEED_PID"; then echo "OK：网络扩展依次收到 阻断 → 放行"; else fail "网络扩展测试客户端失败"; fi
cat /tmp/feedtest.log
wait_for "not s.get('filter_ext')" 30 || fail "网络扩展断开后后台服务仍报告已连接"

step "全局断网：白名单为空"
write_cfg "" light
"$CLI" apply /tmp/eg.toml || fail "apply 失败"
wait_for "s.get('blocked') and s.get('block_all')" 30 || fail "没有进入阻断"
sudo pfctl -a com.apple/egress-guard -s rules
# 断网时出口 IP 检测必须仍然可用（以 nobody 运行，被 pf 放行）
BEFORE=$(field last_check)
"$CLI" check-now
wait_for "s.get('last_check') != '$BEFORE' and not s.get('checking')" 40 || fail "断网时检测没有完成"
[[ -z "$(field detect_error)" ]] || fail "断网时检测失败：$(field detect_error)"
if can_reach https://example.com; then fail "全局断网没有生效：example.com 仍可访问"; else echo "OK：example.com 已被阻断"; fi
can_reach https://1.1.1.1 && echo "OK：例外地址 1.1.1.1 可访问" || fail "例外地址 1.1.1.1 不可访问"
dig +short +time=3 +tries=1 example.com | head -2 && echo "OK：DNS 可用" || fail "DNS 被阻断"
shot 1-blocked-light overview
shot 2-network-light network 4

step "出口 IP 加入白名单 → 放行"
write_cfg "\"$WL\"" dark
"$CLI" apply /tmp/eg.toml || fail "apply 失败"
wait_for "not s.get('blocked')" 30 || fail "没有放行"
can_reach https://example.com && echo "OK：已放行" || fail "放行后仍不能访问"
# IPv6 默认「始终阻断」：放行后锚点里只剩 IPv6 规则（和回环放行），IPv4 规则必须全部移除
RULES=$(sudo pfctl -a com.apple/egress-guard -s rules 2>/dev/null)
echo "$RULES"
LEFT=$(echo "$RULES" | grep -v '^$' | grep -v 'inet6' | grep -v ' on lo0 ' || true)
[[ -z "$LEFT" ]] || fail "放行后锚点里仍有 IPv4 规则：$LEFT"
grep -q '^block.*inet6' <<<"$RULES" && echo "OK：放行后仍始终阻断 IPv6" || fail "IPv6 默认始终阻断，放行后锚点里却没有 IPv6 阻断规则"
shot 3-allowed-dark overview
shot 4-settings-dark settings 4
shot 5-whitelist-dark whitelist 4

step "泄露测试（DNS、WebRTC）：以普通用户运行，结果与白名单对比"
"$CLI" -c /tmp/eg.toml leak-test || fail "泄露测试命令失败"
"$CLI" -c /tmp/eg.toml leak-test --json > /tmp/leak.json 2>/tmp/leak.err || fail "泄露测试（JSON）失败：$(cat /tmp/leak.err)"
# 依赖外部服务：结果只打印、不作为失败条件；但输出必须是完整的 JSON，并且至少测了默认路由
python3 - /tmp/leak.json <<'PY' || fail "泄露测试输出不完整"
import json, sys
r = json.load(open(sys.argv[1]))
d, w = r["dns"], r["webrtc"]
print("DNS：", d.get("summary", {}).get("text") or d.get("error"))
print("WebRTC：", w["summary"]["text"])
assert w["report"]["paths"], "WebRTC 没有测试任何路径"
assert "summary" in d or "error" in d
PY
shot 11-leaktest-dark leaktest 35 --leak-test
write_cfg "\"$WL\"" light
"$CLI" apply /tmp/eg.toml || fail "apply 失败"
shot 12-leaktest-light leaktest 35 --leak-test

step "连接记录：后台服务记下了阻断与恢复"
LOG="/Library/Application Support/EgressGuard/connection-log.jsonl"
sudo tail -5 "$LOG"
sudo grep -q '"kind":"block"' "$LOG" && echo "OK：有阻断记录" || fail "连接记录里没有阻断"
sudo grep -q '"kind":"restore"' "$LOG" && echo "OK：有恢复记录" || fail "连接记录里没有恢复"

step "防泄露锁：物理网卡上只放行名单里的地址，VPN 虚拟网卡不受影响"
# 锁住期间 runner 新开的连接也出不去：检查结果先存进变量，解锁后再统一打印和判断，锁住的时间尽量短
NIC=$(route -n get default | awk '/interface:/{print $2}')
PROBE="$PWD/scripts/macos/utun-probe.py"
# 连接测试：输出「curl 退出码 耗时秒」
timed() { local s e; s=$(date +%s); curl -sS -m 8 -o /dev/null "$1" 2>/dev/null; e=$?; echo "$e $(( $(date +%s) - s ))"; }
lock_field() { status_json | python3 -c "import json,sys; l=json.load(sys.stdin)['status'].get('leak_lock') or {}; print(' '.join(l.get('$1') or []) if '$1' != 'error' else (l.get('error') or ''))"; }
# IPv6 出站测试（虚拟机没有 IPv6 外网）：向网卡上的全体节点组播地址发 UDP 包，用 tcpdump 看包有没有真的从网卡出去。
# 被 pf 拦下的包到不了网卡，抓不到。$1 为 sudo 时以 root 发，为空时以当前用户发。输出 passed / blocked。
v6out() {
  local cap=/tmp/eg-v6.cap tp
  # tcpdump 最多抓 4 秒，到点自己结束（alarm 在 exec 之后仍然有效）：
  # 脚本里用 sudo kill 去结束 sudo 启动的程序并不可靠（同一进程组发来的信号 sudo 不转发）
  sudo python3 -c 'import os, signal, sys; signal.alarm(4); os.execvp(sys.argv[1], sys.argv[1:])' \
    tcpdump -i "$NIC" -n -l -c 1 'ip6 and udp dst port 39999' >"$cap" 2>/dev/null &
  tp=$!
  sleep 1.5
  $1 python3 - "$NIC" <<'PY' 2>/dev/null
import socket, sys, time
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
idx = socket.if_nametoindex(sys.argv[1])
for _ in range(3):
    try:
        s.sendto(b"egress-guard-v6", ("ff02::1", 39999, 0, idx))
    except OSError:
        pass
    time.sleep(0.2)
PY
  wait "$tp" 2>/dev/null
  grep -q 39999 "$cap" && echo passed || echo blocked
}
# 以指定账户连接，输出 curl 的退出码
as_user() { sudo -u "$1" curl -sS -m 8 -o /dev/null "$2" 2>/dev/null; echo $?; }
V6_BASE=$(v6out sudo)
# runner 和 GitHub 之间的地址：锁住期间也放行。整段要锁一两分钟，runner 和 GitHub 断联太久，
# 作业会被当成失联取消（0.9.17、0.9.19 发布时都出现过）。取本机已建立的 TCP 连接的对端（本工具自己的连接除外，
# 否则出口检测可能连着检测服务、被一起放行），再加上 runner 常连的几个域名当前解析到的地址；
# 避开测试用的 1.0.0.1、1.1.1.1、8.8.8.8 和本机地址
RUNNER_IPS=$( { sudo lsof -nP -iTCP -sTCP:ESTABLISHED -Fcn 2>/dev/null | awk '
    /^c/ { cmd = substr($0, 2) }
    /^n/ && cmd !~ /^egress/ && match($0, /->[0-9.]+:[0-9]+$/) { a = substr($0, RSTART + 2, RLENGTH - 2); sub(/:[0-9]+$/, "", a); print a }'
  python3 - <<'PY' 2>/dev/null
import socket
for h in ("broker.actions.githubusercontent.com", "pipelines.actions.githubusercontent.com",
          "results-receiver.actions.githubusercontent.com", "github.com", "api.github.com"):
    try:
        for a in socket.getaddrinfo(h, 443, socket.AF_INET, socket.SOCK_STREAM):
            print(a[4][0])
    except OSError:
        pass
PY
} | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -vE '^(1\.0\.0\.1|1\.1\.1\.1|8\.8\.8\.8|127\..*)$' | sort -u || true)
RUNNER_LIST=""
for ip in $RUNNER_IPS; do RUNNER_LIST+=", \"$ip\""; done
echo "锁住期间放行 runner 和 GitHub 的地址：${RUNNER_IPS:-（没找到）}" | tr '\n' ' '; echo
echo "默认路由走 ${NIC}；开锁前虚拟网卡：$(sudo "$PROBE")；开锁前 IPv6 出站：$V6_BASE"
# 旧版本（0.9.18 及更早）放行 root 的 TCP 时记状态，换网、代理重启后留下的旧状态会让同一端口的新连接握手失败。
# 装上锁时应清掉物理网卡上的旧状态、不动其他网卡上的：用一个排在本工具锚点前面的临时锚点，
# 在物理网卡和回环上各造一条状态（root 连着 1.0.0.1:443 和本机的一个端口），造好就撤掉临时规则（状态还在）
EG_T=$(sudo pfctl -E 2>&1 | awk '/Token/{print $NF}')
printf '%s\n' "pass out quick on $NIC inet proto tcp from any to 1.0.0.1 port 443 flags S/SA keep state" \
  "pass out quick on lo0 inet proto tcp from any to 127.0.0.1 port 39998 flags S/SA keep state" \
  | sudo pfctl -a com.apple/100.eg-test -f - 2>/dev/null
sudo python3 - <<'HOLD' >/tmp/eg-hold.out 2>&1 &
import signal, socket, time
signal.alarm(50)
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 39998))
srv.listen(1)
lo = socket.create_connection(("127.0.0.1", 39998), timeout=5)
peer, _ = srv.accept()
ext = socket.create_connection(("1.0.0.1", 443), timeout=8)
print("connected", flush=True)
time.sleep(40)
HOLD
sleep 3
S_NIC0=$(sudo pfctl -ss 2>/dev/null | grep -c '1\.0\.0\.1:443')
S_LO0=$(sudo pfctl -ss 2>/dev/null | grep -c '127\.0\.0\.1:39998')
sudo pfctl -a com.apple/100.eg-test -F rules 2>/dev/null
cat > /tmp/eg.toml <<TOML
whitelist = ["$WL"]
[detect]
interval_secs = 10
[ui]
appearance = "light"
[leak_lock]
enabled = true
allow_remote = ["1.1.1.1"${RUNNER_LIST}]
TOML
"$CLI" apply /tmp/eg.toml || fail "apply 失败"
wait_for "(s.get('leak_lock') or {}).get('locked') and not s['leak_lock'].get('error')" 20 || fail "防泄露锁没有生效"
S_NIC1=$(sudo pfctl -ss 2>/dev/null | grep -c '1\.0\.0\.1:443')
S_LO1=$(sudo pfctl -ss 2>/dev/null | grep -c '127\.0\.0\.1:39998')
L_IN=$(timed https://1.1.1.1)
L_OUT=$(timed https://1.0.0.1)
L_TUN=$(sudo "$PROBE")
L_V6=$(v6out sudo)
L_ROOT=$(as_user root https://1.0.0.1)
L_RULES=$(sudo pfctl -a com.apple/egress-guard -s rules 2>/dev/null)
L_LOCKED=$(lock_field locked)
L_EXEMPT=$(lock_field exempt)
# 出口 IP 检测在物理网卡上同样不放行：这台机器没有 VPN，检测应该失败
"$CLI" check-now
wait_for "s.get('detect_error')" 30; L_DETECT=$?
shot 18-leaklock-light leaklock 5
# 放行代理程序（按账户）：TUN 模式的代理内核以 root 运行，放行 root 后它按分流规则直连的流量才出得去。
# 名单是空的：root 的连接出得去，当前用户、nobody（本工具的出口检测）的出不去。
# IPv6 设置是默认的「始终阻断」，所以 root 也只放行 IPv4。
cat > /tmp/eg.toml <<TOML
whitelist = ["$WL"]
[detect]
interval_secs = 10
[ui]
appearance = "light"
[leak_lock]
enabled = true
allow_users = ["root"]
allow_remote = [${RUNNER_LIST#, }]
TOML
"$CLI" apply /tmp/eg.toml || fail "apply 失败"
for _ in $(seq 1 15); do
  grep -q ' user ' <<<"$(sudo pfctl -a com.apple/egress-guard -s rules 2>/dev/null)" && break
  sleep 1
done
U_ROOT=$(as_user root https://1.0.0.1)
# root 的 TCP 不记状态：连过之后 pf 里不该有到 1.0.0.1:443 的状态（开锁时已经清掉了之前的）
U_STATES=$(sudo pfctl -ss 2>/dev/null | grep -c '1\.0\.0\.1:443')
U_USER=$(timed https://1.0.0.1)
U_NOBODY=$(as_user nobody https://1.0.0.1)
U_DNS_ROOT=$(sudo dig +short +time=2 +tries=1 example.com @8.8.8.8 2>/dev/null | grep -E '^[0-9.]+$' | head -1)
U_DNS_USER=$(dig +short +time=2 +tries=1 example.com @8.8.8.8 2>/dev/null | grep -E '^[0-9.]+$' | head -1)
U_V6_ROOT=$(v6out sudo)
U_RULES=$(sudo pfctl -a com.apple/egress-guard -s rules 2>/dev/null | grep ' user ')
# 建了虚拟网卡的程序：像代理内核那样以 root 开着一块 utun，后台应该认出是哪个程序、哪个账户建的
sudo "$PROBE" 198.18.0.1 25 >/tmp/eg-probe.out 2>&1 &
HOLD=$!
wait_for "any(o.get('user') == 'root' and o.get('iface', '').startswith('utun') for o in (s.get('leak_lock') or {}).get('tun_owners') or [])" 12; U_OWNER=$?
U_OWNERS=$(status_json | python3 -c "import json,sys; print(json.load(sys.stdin)['status'].get('leak_lock', {}).get('tun_owners'))")
shot 19-leaklock-users leaklock 5 "--scroll 480"
sudo pkill -f utun-probe.py 2>/dev/null
wait "$HOLD" 2>/dev/null
# 同时开全局断网：物理网卡仍然只归锁管（全局断网的例外地址 1.0.0.1、DNS 在物理网卡上不生效），
# 虚拟网卡上的流量由全局断网决定（断网时被拦）
cat > /tmp/eg.toml <<TOML
whitelist = []
[detect]
interval_secs = 10
[ui]
appearance = "light"
[block_all]
enabled = true
allow_lan = true
allow_dns = true
allow_remote = ["1.0.0.1"]
[leak_lock]
enabled = true
allow_remote = ["1.1.1.1"${RUNNER_LIST}]
TOML
"$CLI" apply /tmp/eg.toml || fail "apply 失败"
wait_for "s.get('blocked') and s.get('block_all')" 30; B_STATE=$?
B_IN=$(timed https://1.1.1.1)
B_OUT=$(timed https://1.0.0.1)
B_DNS=$(dig +short +time=2 +tries=1 example.com @8.8.8.8 2>/dev/null | grep -E '^[0-9.]+$' | head -1)
B_TUN=$(sudo "$PROBE")
B_RULES=$(sudo pfctl -a com.apple/egress-guard -s rules 2>/dev/null)
# 「pf 规则」概览（界面上那一页、命令行 pf）：以普通用户向后台服务要，和界面一样
B_PF=$("$CLI" pf 2>&1)
B_PFJ=$("$CLI" pf --json 2>&1)
B_PFX=$("$CLI" pf --export 2>&1)
shot 20-pfrules-light pfrules 6
shot 21-pfrules-bottom-light pfrules 6 "--scroll 900"
# 锚点里的规则被换掉（还在、但和装入时不一样）：概览要指出来，自检要重新装入并记日志
H_MOD="30 秒内没有重新装入"
M_BEFORE=$(log_count '本工具的 pf 规则被改过')
echo 'pass out quick on en0 all no state' | sudo pfctl -a com.apple/egress-guard -f - 2>/dev/null
M_PF=$("$CLI" pf 2>&1)
M_SEEN=$(log_count '本工具的 pf 规则被改过')
for i in $(seq 1 30); do
  sleep 1
  r=$(sudo pfctl -a com.apple/egress-guard -s rules 2>/dev/null)
  grep -q '^block drop out quick all' <<<"$r" || continue
  H_MOD="重新装入了，但日志里没有记录"
  (( $(log_count '本工具的 pf 规则被改过') > M_BEFORE )) && { H_MOD="ok ${i}"; break; }
done
# pf 定时自检（锚点里有规则时每 15 秒一次）：本工具的规则被别人清掉要重新装入，pf 被关掉（pfctl -d）要重新启用，
# 两种情况都要记日志。放在锁住这一段的最后：pfctl -d 会收回所有启用令牌，包括上面的 EG_T
H_FLUSH="30 秒内没有重新装入"
FLUSH_BEFORE=$(log_count '本工具的 pf 规则不见了')
sudo pfctl -a com.apple/egress-guard -F rules 2>/dev/null
for i in $(seq 1 30); do
  sleep 1
  r=$(sudo pfctl -a com.apple/egress-guard -s rules 2>/dev/null)
  grep -q ' on en0 ' <<<"$r" && grep -q '^block drop out quick all' <<<"$r" || continue
  H_FLUSH="重新装入了，但日志里没有记录"
  (( $(log_count '本工具的 pf 规则不见了') > FLUSH_BEFORE )) && { H_FLUSH="ok ${i}"; break; }
done
H_PFD="30 秒内没有重新启用"
PFD_BEFORE=$(log_count 'pf 被关掉了')
sudo pfctl -d >/dev/null 2>&1
EG_T=""
for i in $(seq 1 30); do
  sleep 1
  grep -q '^Status: Enabled' <<<"$(sudo pfctl -s info 2>/dev/null)" || continue
  H_PFD="重新启用了，但日志里没有记录"
  (( $(log_count 'pf 被关掉了') > PFD_BEFORE )) && { H_PFD="ok ${i}"; break; }
done
H_RULES=$(sudo pfctl -a com.apple/egress-guard -s rules 2>/dev/null)
# 关掉锁和全局断网：规则全部撤掉（只剩默认的「始终阻断 IPv6」不涉及，这里没开全局断网）
cat > /tmp/eg.toml <<TOML
whitelist = ["$WL"]
[detect]
interval_secs = 10
[ui]
appearance = "light"
TOML
"$CLI" apply /tmp/eg.toml || fail "apply 失败"
wait_for "not s.get('leak_lock') and not s.get('blocked')" 40 || fail "关掉防泄露锁后没有恢复"
can_reach https://example.com && echo "OK：关掉锁后网络恢复" || fail "关掉锁后仍不能联网"
[[ -z "$(sudo pfctl -a com.apple/egress-guard -s rules 2>/dev/null)" ]] && echo "OK：关掉锁后锚点里没有规则" || fail "关掉锁后锚点里仍有规则"
[[ -n "$EG_T" ]] && sudo pfctl -X "$EG_T" >/dev/null 2>&1
EG_T=""
# 每块网卡一段规则，内容一样：只打印 en0 那一段
echo "$L_RULES" | grep ' on en0 '
echo "规则共 $(echo "$L_RULES" | wc -l | tr -d ' ') 条"
echo "被锁的网卡：${L_LOCKED}；不受影响的网卡：${L_EXEMPT}"
echo "开锁前造的旧状态：物理网卡 ${S_NIC0} 条 → 开锁后 ${S_NIC1} 条；回环 ${S_LO0} 条 → ${S_LO1} 条（$(tr '\n' ' ' </tmp/eg-hold.out 2>/dev/null)）"
[[ "$S_NIC0" -ge 1 ]] || fail "没能在物理网卡上造出 pf 状态（测试本身的问题）"
[[ "$S_NIC1" == 0 ]] && echo "OK：装上锁时清掉了物理网卡上的旧状态" || fail "装上锁后物理网卡上的旧状态还在（${S_NIC1} 条）"
[[ "$S_LO0" -ge 1 ]] || fail "没能在回环上造出 pf 状态（测试本身的问题）"
[[ "$S_LO1" -ge 1 ]] && echo "OK：装上锁时其他网卡上的状态不受影响" || fail "装上锁时把回环上的状态也清掉了"
sudo grep '旧的连接状态' /Library/Logs/egress-guard.log | tail -1
echo "只开锁：名单内 1.1.1.1（退出码 耗时）${L_IN}；名单外 1.0.0.1 ${L_OUT}；虚拟网卡 $L_TUN"
[[ " $L_LOCKED " == *" $NIC "* ]] && echo "OK：默认路由所在的网卡 $NIC 被锁住" || fail "状态里被锁的网卡没有 $NIC"
[[ "$L_IN" == 0\ * ]] && echo "OK：名单内的地址可以连" || fail "开锁后名单内的地址 1.1.1.1 连不上"
[[ "$L_OUT" != 0\ * ]] && echo "OK：名单外的地址连不上" || fail "开锁后名单外的地址 1.0.0.1 仍能连上"
# block return：程序立刻得到「连不上」，而不是一直等到超时（curl 的超时是 8 秒）。
# 由网卡计算校验和（TXCSUM，例如 Intel 的 Mac 虚拟机）时，pf 不为 IPv4 的 TCP 回 RST，只能等到超时（见 pfrules.rs 的 render_lock）
if grep -q TXCSUM <<<"$(ifconfig "$NIC")"; then
  echo "跳过「被拦的连接立即失败」：${NIC} 由网卡计算校验和，系统不回 RST（这次等了 ${L_OUT#* } 秒）"
else
  [[ "${L_OUT#* }" -le 3 ]] && echo "OK：被拦的连接立即失败" || fail "被拦的连接等了 ${L_OUT#* } 秒才失败"
fi
[[ "$L_TUN" == passed* ]] && echo "OK：VPN 虚拟网卡上的流量不受锁影响" || fail "开锁后虚拟网卡上的流量被拦了：$L_TUN"
grep -q ' on en15 ' <<<"$L_RULES" && echo "OK：还没插上的网卡（en15）也预先锁住" || fail "规则里没有预先锁住 en15"
# 用 awk 一次读完再判断：pipefail 下 `grep … | grep -q` 找到后提前退出，前面的 grep 可能因 SIGPIPE 失败，把找到当成没找到
awk 'NF && !/ on en[0-9]/ {bad = 1} END {exit !bad}' <<<"$L_RULES" && fail "只开锁时锚点里有不限定在物理网卡上的规则" || echo "OK：锁的规则全部限定在物理网卡上"
[[ "$L_ROOT" != 0 ]] && echo "OK：没有放行账户时 root 的连接同样出不去" || fail "没有放行账户时 root 仍能连上名单外的地址"
if [[ "$V6_BASE" == passed ]]; then
  [[ "$L_V6" == blocked ]] && echo "OK：物理网卡上的 IPv6 出站被拦住" || fail "开锁后 IPv6 的包仍从物理网卡出去了"
  [[ "$U_V6_ROOT" == blocked ]] && echo "OK：放行 root 后（IPv6 始终阻断）root 的 IPv6 出站仍被拦住" || fail "放行 root 后 root 的 IPv6 包从物理网卡出去了"
else
  echo "跳过 IPv6 出站检查：开锁前就抓不到这块网卡上的 IPv6 包（网卡没有 IPv6 地址）"
fi
echo "放行 root：root ${U_ROOT}；当前用户 ${U_USER}；nobody ${U_NOBODY}；root 的 DNS ${U_DNS_ROOT:-不通}；当前用户的 DNS ${U_DNS_USER:-不通}；root 的 IPv6 $U_V6_ROOT"
echo "$U_RULES" | head -8
[[ "$U_ROOT" == 0 ]] && echo "OK：放行 root 后 root 的连接出得去（代理的直连）" || fail "放行 root 后 root 的连接仍被拦"
[[ "$U_USER" != 0\ * ]] && echo "OK：放行 root 后当前用户的连接仍被锁住" || fail "放行 root 后当前用户也能连上名单外的地址"
[[ "$U_NOBODY" != 0 ]] && echo "OK：放行 root 后 nobody（出口检测）的连接仍被锁住" || fail "放行 root 后 nobody 也能连上名单外的地址"
[[ -n "$U_DNS_ROOT" ]] && echo "OK：放行 root 后 root 的 UDP 出得去" || fail "放行 root 后 root 的 UDP 仍被拦"
[[ -z "$U_DNS_USER" ]] && echo "OK：放行 root 后当前用户的 UDP 仍被锁住" || fail "放行 root 后当前用户的 UDP 也出去了"
awk '/pass in/ && !/proto tcp .*flags A\/A/ && !/proto tcp .*flags R\/R/ {bad = 1} END {exit !bad}' <<<"$U_RULES" \
  && fail "按账户放行进来的规则里有会放进新连接的" || echo "OK：按账户放行进来的只有已有 TCP 连接的回包（带 ACK / RST），新连接进不来"
awk '/proto tcp/ && /keep state/ {bad = 1} END {exit !bad}' <<<"$U_RULES" && fail "按账户放行的 TCP 规则仍然记状态" || echo "OK：按账户放行的 TCP 不记状态"
[[ "$U_STATES" == 0 ]] && echo "OK：root 的 TCP 连接在物理网卡上没有留下 pf 状态" || fail "root 的 TCP 连接留下了 ${U_STATES} 条 pf 状态"
echo "建了虚拟网卡的程序：${U_OWNERS}；$(cat /tmp/eg-probe.out 2>/dev/null)"
[[ "$U_OWNER" == 0 ]] && echo "OK：认出了建虚拟网卡的程序和它的账户（root）" || fail "没有认出建虚拟网卡的程序"
[[ "$L_DETECT" == 0 ]] && echo "OK：开锁后出口 IP 检测不从物理网卡出去（检测失败）" || fail "开锁后出口 IP 检测仍然成功"
echo "锁 + 全局断网：名单内 1.1.1.1 ${B_IN}；全局断网的例外 1.0.0.1 ${B_OUT}；DNS ${B_DNS:-不通}；虚拟网卡 $B_TUN"
[[ "$B_STATE" == 0 ]] || fail "锁 + 全局断网：没有进入阻断"
[[ "$B_IN" == 0\ * ]] && echo "OK：断网时锁名单里的地址仍可以连（VPN 能重连）" || fail "锁 + 全局断网：锁名单里的地址连不上"
[[ "$B_OUT" != 0\ * ]] && echo "OK：全局断网的例外地址在物理网卡上不生效" || fail "锁 + 全局断网：全局断网的例外地址在物理网卡上仍能连"
[[ -z "$B_DNS" ]] && echo "OK：全局断网放行的 DNS 在物理网卡上不生效" || fail "锁 + 全局断网：DNS 查询仍从物理网卡出去了"
[[ "$B_TUN" == blocked* ]] && echo "OK：断网时虚拟网卡上的流量由全局断网拦住" || fail "锁 + 全局断网：虚拟网卡上的流量没有被拦：$B_TUN"
grep -q '^block drop out quick all' <<<"$B_RULES" || fail "锁 + 全局断网：锚点里没有全局断网的规则"
sudo grep -E '本工具的 pf 规则不见了|pf 被关掉了' /Library/Logs/egress-guard.log | tail -2
[[ "$H_FLUSH" == ok* ]] && echo "OK：本工具的 pf 规则被清掉后，自检 ${H_FLUSH#ok } 秒内重新装入并记了日志" \
  || fail "清掉本工具的 pf 规则后：${H_FLUSH}"
[[ "$H_PFD" == ok* ]] && echo "OK：pf 被关掉（pfctl -d）后，自检 ${H_PFD#ok } 秒内重新启用并记了日志" \
  || fail "pfctl -d 之后：${H_PFD}"
[[ "$H_MOD" == ok* ]] && echo "OK：本工具的 pf 规则被换掉后，自检 ${H_MOD#ok } 秒内重新装入并记了日志" \
  || fail "换掉本工具的 pf 规则后：${H_MOD}"
echo "---- pf 规则概览（锁 + 全局断网）----"
echo "$B_PF"
echo "----"
grep -q '【检查结果】正常' <<<"$B_PF" && echo "OK：pf 规则概览的检查结果正常" || fail "pf 规则概览的检查结果不正常：$(grep '^!' <<<"$B_PF" | head -5)"
grep -q '规则行：与装入时一致' <<<"$B_PF" && echo "OK：概览认出 pf 里的规则和装入时一样" || fail "概览没有认出 pf 里的规则和装入时一样"
grep -q '放行表：与装入时一致' <<<"$B_PF" && ! grep -q '放行地址设置：' <<<"$B_PF" && echo "OK：概览核对了锁的放行表（和装入时一致，也跟上了设置）" \
  || fail "概览没有核对锁的放行表，或者和装入时、设置不一致"
grep -q '【防泄露锁】生效中' <<<"$B_PF" && grep -q '【全局断网】断网中' <<<"$B_PF" && echo "OK：概览讲到了锁和全局断网" || fail "概览没有讲到锁和全局断网"
python3 - "$B_PFJ" <<'PY' && echo "OK：pf --json 里有装入时记下的规则、放行表和 pf 的状态" || fail "pf --json 的内容不对：$(head -c 800 <<<"$B_PFJ")"
import json, sys
d = json.loads(sys.argv[1])
plan = d["loaded"]["plan"]
ok = (d["pf_enabled"] is True and d["anchor_evaluated"] is True
      and "en0" in plan["lock"]["ifaces"] and "en15" in plan["lock"]["ifaces"]
      and plan["block_all"]["allow_remote"] == ["1.0.0.1"]
      and "1.1.1.1" in (d.get("lock_table") or [])
      and isinstance(d.get("states"), int)
      and not d.get("errors") and not d.get("pending_error"))
sys.exit(0 if ok else 1)
PY
grep -q 'Evaluations' <<<"$B_PFX" && grep -q '== pf 的情况 ==' <<<"$B_PFX" && echo "OK：导出的记录里有 pf 的情况和规则原文（带命中次数）" \
  || fail "导出的记录里没有规则原文：$(head -c 600 <<<"$B_PFX")"
! grep -qF "$IP" <<<"$B_PFX" && ! grep -qF "${WL%/*}" <<<"$B_PFX" && echo "OK：导出的记录里没有出口 IP 和白名单" || fail "导出的记录里有出口 IP 或白名单"
if grep -q '规则行：与装入时不一致' <<<"$M_PF"; then
  echo "OK：规则被换掉后，概览指出「被改过」"
elif (( M_SEEN > M_BEFORE )); then
  echo "（概览读到时自检已经重新装好了，跳过这一项）"
else
  fail "规则被换掉后概览没有指出：$(grep -E '^!|规则行' <<<"$M_PF" | head -5)"
fi
# pf 为规则里直接写的地址列表建的匿名表每次装入都换名字（__automatic_<十六进制>_N）：比较前去掉这部分
pf_norm() { sed -E 's/__automatic_[0-9a-f]+_/__automatic_/g' <<<"$1"; }
[[ "$(pf_norm "$H_RULES")" == "$(pf_norm "$B_RULES")" ]] && echo "OK：自检恢复后的规则与原来的一样" \
  || fail "自检恢复后的规则与原来的不一样：$(diff <(pf_norm "$B_RULES") <(pf_norm "$H_RULES") | head -10)"

step "新功能截图：连接记录、VPN 守护、IPv6、检查更新、自动泄露测试、系统通知"
shot 13-events-light events 5
shot 14-settings-vpn-light settings 5 "--scroll 620"
shot 15-settings-ipv6-update-light settings 5 "--scroll 1050"
shot 16-leaktest-auto-light leaktest 5 "--scroll 330"
# 第一次发通知会请求权限（CI 里没人点，最多等 15 秒）；只截图，不作为失败条件
"$GUI" --notify-selftest || echo "通知自检失败（不影响测试结果）"
sleep 2
screencapture -x "$SHOTS/17-notification.png" || true

step "菜单栏应用：窗口隐藏后再次打开应用会显示窗口"
pkill -f "$GUI" 2>/dev/null
open "$APP" --args --minimized
sleep 6
GPID=$(pgrep -f "$GUI" | head -1)
# 本进程在屏幕上的普通窗口数（CGWindowList，不需要辅助功能权限）
windows() {
  osascript -l JavaScript -e "ObjC.import('CoreGraphics');
    const l = ObjC.deepUnwrap(ObjC.castRefToObject(\$.CGWindowListCopyWindowInfo(\$.kCGWindowListOptionOnScreenOnly, 0)));
    l.filter(w => w.kCGWindowOwnerPID == $GPID && w.kCGWindowLayer == 0).length" 2>/dev/null
}
echo "界面进程 ${GPID}，隐藏时窗口数：$(windows)"
open "$APP"
sleep 3
N=$(windows)
echo "再次打开后窗口数：$N"
screencapture -x "$SHOTS/6-reopened.png" || true
[[ "$N" == "0" ]] && fail "再次打开应用没有显示窗口"
[[ "$(pgrep -f "$GUI" | wc -l | tr -d ' ')" == "1" ]] || fail "再次打开应用启动了第二个界面进程"
pkill -f "$GUI" 2>/dev/null

step "退出（stop）后不再阻断"
write_cfg "" light
"$CLI" apply /tmp/eg.toml
wait_for "s.get('blocked')" 30 || fail "没有再次阻断"
"$CLI" stop || fail "stop 失败"
sleep 2
can_reach https://example.com && echo "OK：退出后网络恢复" || fail "退出后仍然断网"
[[ ! -e "$MARKER" ]] && echo "OK：退出后运行标记已删除（网络扩展不会再把服务拉起来）" || fail "退出后 $MARKER 仍存在"
[[ -z "$(sudo pfctl -a com.apple/egress-guard -s rules 2>/dev/null)" ]] || fail "退出后锚点里仍有规则"

step "卸载"
if sudo "$CLI" service uninstall; then SERVICE=0; else fail "卸载失败"; fi
[[ ! -e /Library/LaunchDaemons/com.egressguard.daemon.plist ]] || fail "plist 未删除"
can_reach https://example.com || fail "卸载后不能联网"

step "服务日志"
sudo tail -n 80 /Library/Logs/egress-guard.log
sudo cat /Library/Logs/egress-guard.stderr.log 2>/dev/null | tail -20

exit $FAILED
