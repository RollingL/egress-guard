#!/bin/bash
# 临时：在 GitHub 的 macOS 虚拟机上直接用 pfctl 装防泄露锁的规则，验证语法和实际效果（不编译程序）。
set -uo pipefail
cd "$(dirname "$0")"
A=com.apple/egress-guard
FAILED=0
fail() { echo "FAIL: $*"; FAILED=1; }
t() { python3 -c 'import time; print(time.time())'; }
# 连接测试：输出 curl 的退出码和耗时
try() { local s e; s=$(t); curl -sS -m 6 -o /dev/null "$@" 2>/tmp/curl.err; e=$?; printf '%s %.1f %s\n' "$e" "$(echo "$(t) - $s" | bc)" "$(head -c 120 /tmp/curl.err | tr '\n' ' ')"; }
load() { sudo pfctl -a $A -f "$1" 2>&1 | grep -v ALTQ; return "${PIPESTATUS[0]}"; }
flush() { sudo pfctl -a $A -F all 2>&1 | grep -v ALTQ; }

echo "==== 环境 ===="
sw_vers
ifconfig -l
route -n get default | grep -E 'interface|gateway'
scutil --dns | grep nameserver | sort -u | head
sudo pfctl -s info 2>/dev/null | head -3
sudo pfctl -s rules 2>/dev/null

echo "==== 语法检查（只解析，不装入）===="
for f in lock.conf lock-blocked.conf lock-empty.conf lock-lan.conf lock-root.conf lock-daemon.conf; do
  if sudo pfctl -n -a $A -f $f 2>/tmp/pf.err; then echo "OK $f"; else fail "$f 解析失败"; cat /tmp/pf.err; fi
done

echo "==== 开锁前 ===="
echo "1.1.1.1: $(try https://1.1.1.1)"
echo "1.0.0.1: $(try https://1.0.0.1)"
echo "utun: $(sudo ../utun-probe.py)"
TOKEN=$(sudo pfctl -E 2>&1 | awk -F': ' '/Token/{print $2}')
echo "token $TOKEN"

echo "==== 只有锁 ===="
load lock.conf || fail "装入 lock.conf 失败"
R1=$(try https://1.1.1.1); R2=$(try https://1.0.0.1); R3=$(try --resolve example.com:443:93.184.215.14 https://example.com)
U=$(sudo ../utun-probe.py)
LO=$(python3 - <<'PY'
import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
c = socket.socket(); c.settimeout(2)
try:
    c.connect(s.getsockname()); print("ok")
except OSError as e:
    print("fail", e)
PY
)
DNS=$(dig +short +time=2 +tries=1 example.com @8.8.8.8 2>&1 | head -1)
RULES=$(sudo pfctl -a $A -s rules 2>/dev/null)
TABLE=$(sudo pfctl -a $A -t egress_guard_lock -T show 2>/dev/null)
flush
echo "名单内 1.1.1.1: $R1"; echo "名单外 1.0.0.1: $R2"; echo "名单外 93.184.215.14: $R3"; echo "utun: $U"; echo "回环: $LO"; echo "DNS 8.8.8.8: $DNS"
echo "$RULES" | head -40; echo "规则 $(echo "$RULES" | wc -l) 条"; echo "表: $TABLE"
[[ "$R1" == 0\ * ]] || fail "名单内的地址连不上"
[[ "$R2" != 0\ * ]] || fail "名单外的地址仍能连上"
[[ "$U" == passed* ]] || fail "utun 上的流量被拦了"
[[ "$LO" == ok ]] || fail "回环被拦了"
echo "$RULES" | grep -q 'on en15 ' || fail "规则里没有预先锁住 en15"
echo "$RULES" | grep -q 'on en17 ' || fail "规则里没有 en17"
echo "清空后: 1.0.0.1 $(try https://1.0.0.1); 表 $(sudo pfctl -a $A -s Tables 2>/dev/null | tr '\n' ' ')"

echo "==== 锁 + 全局断网 ===="
load lock-blocked.conf || fail "装入 lock-blocked.conf 失败"
R1=$(try https://1.1.1.1); R2=$(try https://1.0.0.1)
U=$(sudo ../utun-probe.py)
DNS=$(dig +short +time=2 +tries=1 example.com @8.8.8.8 2>&1 | head -1)
NOBODY=$(sudo -u nobody curl -sS -m 5 -o /dev/null https://1.0.0.1 2>&1; echo " exit $?")
flush
echo "名单内 1.1.1.1: $R1"; echo "名单外 1.0.0.1: $R2"; echo "utun: $U"; echo "DNS 8.8.8.8（全局断网放行 DNS，但物理网卡归锁管）: $DNS"; echo "nobody: $NOBODY"
[[ "$R1" == 0\ * ]] || fail "锁 + 全局断网：名单内的地址连不上"
[[ "$R2" != 0\ * ]] || fail "锁 + 全局断网：名单外的地址仍能连上"
[[ "$U" == blocked* ]] || fail "全局断网时 utun 上的流量应该被拦"

echo "==== 名单为空 ===="
load lock-empty.conf || fail "装入 lock-empty.conf 失败"
R1=$(try https://1.1.1.1); U=$(sudo ../utun-probe.py)
flush
echo "1.1.1.1: $R1"; echo "utun: $U"
[[ "$R1" != 0\ * ]] || fail "名单为空时仍能连上"

echo "==== 放行局域网 ===="
GW=$(route -n get default | awk '/gateway/{print $2}')
load lock-lan.conf || fail "装入 lock-lan.conf 失败"
P=$(ping -c 1 -t 2 "$GW" >/dev/null 2>&1; echo $?); R1=$(try https://1.1.1.1)
flush
echo "网关 ${GW} ping: ${P}; 1.1.1.1: ${R1}"

echo "==== 放行 root 账户（名单为空）===="
id; id daemon
as() { local u=$1; shift; sudo -u "$u" curl -sS -m 6 -o /dev/null "$@" 2>&1 | head -c 100; echo " exit ${PIPESTATUS[0]}"; }
load lock-root.conf || fail "装入 lock-root.conf 失败"
RR=$(as root https://1.0.0.1); RU=$(try https://1.0.0.1); RN=$(as nobody https://1.0.0.1)
DR=$(sudo dig +short +time=2 +tries=1 example.com @8.8.8.8 2>&1 | head -1)
DU=$(dig +short +time=2 +tries=1 example.com @8.8.8.8 2>&1 | head -1)
U=$(sudo ../utun-probe.py)
RULES=$(sudo pfctl -a $A -s rules 2>/dev/null | grep user)
STATES=$(sudo pfctl -s states 2>/dev/null | grep -E '1\.0\.0\.1|8\.8\.8\.8' | head -5)
flush
echo "root: $RR"; echo "普通用户: $RU"; echo "nobody: $RN"; echo "root 的 DNS(UDP): $DR"; echo "普通用户的 DNS(UDP): $DU"; echo "utun: $U"
echo "$RULES"; echo "状态: $STATES"
[[ "$RR" == *"exit 0" ]] || fail "放行 root 后 root 的连接仍被拦"
[[ "$RU" != 0\ * ]] || fail "放行 root 后普通用户的连接也出去了"
[[ "$RN" != *"exit 0" ]] || fail "放行 root 后 nobody 的连接也出去了"
[[ "$DR" =~ ^[0-9]+\. ]] || fail "放行 root 后 root 的 UDP 仍被拦"
[[ ! "$DU" =~ ^[0-9]+\. ]] || fail "放行 root 后普通用户的 UDP 也出去了"

echo "==== 放行 daemon 账户（uid 1）===="
load lock-daemon.conf || fail "装入 lock-daemon.conf 失败"
RD=$(as daemon https://1.0.0.1); RR=$(as root https://1.0.0.1); RU=$(try https://1.0.0.1)
flush
echo "daemon: $RD"; echo "root: $RR"; echo "普通用户: $RU"
[[ "$RD" == *"exit 0" ]] || fail "放行 daemon 后它的连接仍被拦"
[[ "$RR" != *"exit 0" ]] || fail "只放行 daemon 时 root 的连接也出去了"
[[ "$RU" != 0\ * ]] || fail "只放行 daemon 时普通用户的连接也出去了"

echo "==== IPv6 出站（tcpdump 看包有没有从网卡出去）===="
NIC=$(route -n get default | awk '/interface:/{print $2}')
ifconfig "$NIC" | grep inet6
v6out() { # $1 = 以哪个账户发
  local cap=/tmp/eg-v6.cap tp
  sudo tcpdump -i "$NIC" -n -l -c 1 'ip6 and udp dst port 39999' >"$cap" 2>/dev/null &
  tp=$!
  sleep 1
  sudo -u "$1" python3 - "$NIC" <<'PY' 2>&1
import socket, sys, time
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
idx = socket.if_nametoindex(sys.argv[1])
for _ in range(3):
    try:
        s.sendto(b"egress-guard-v6", ("ff02::1", 39999, 0, idx))
    except OSError as e:
        print("发送报错", e, end=" ")
    time.sleep(0.2)
PY
  sleep 1
  sudo kill "$tp" 2>/dev/null
  wait "$tp" 2>/dev/null
  grep -q 39999 "$cap" && echo passed || echo blocked
}
V0=$(v6out root)
load lock-empty.conf || fail "装入 lock-empty.conf 失败"
V1=$(v6out root)
load lock-root.conf || fail "装入 lock-root.conf 失败"
V2=$(v6out root); V2U=$(v6out runner)
load lock-daemon.conf || fail "装入 lock-daemon.conf 失败"
V3=$(v6out daemon); V3R=$(v6out root)
flush
echo "开锁前 root: $V0"; echo "名单为空 root: $V1"; echo "放行 root（只放行 IPv4）root: $V2；普通用户: $V2U"; echo "放行 daemon（含 IPv6）daemon: $V3；root: $V3R"
if [[ "$V0" == *passed ]]; then
  [[ "$V1" == *blocked ]] || fail "锁住后 IPv6 的包仍出去了"
  [[ "$V2" == *blocked ]] || fail "只放行 IPv4 时 root 的 IPv6 包出去了"
  [[ "$V3" == *passed ]] || fail "放行 daemon（含 IPv6）后它的 IPv6 包没出去"
  [[ "$V3R" == *blocked ]] || fail "只放行 daemon 时 root 的 IPv6 包出去了"
else
  echo "这块网卡上抓不到 IPv6 包，跳过"
fi

echo "==== 识别建了 utun 的程序 ===="
sudo ../utun-probe.py 198.18.0.1 6 &
sleep 2
ifconfig -l
sudo ./utun-owners.py || fail "utun-owners 运行失败"
wait

[[ -n "$TOKEN" ]] && sudo pfctl -X "$TOKEN" 2>&1 | grep -v ALTQ
echo "结束后: example.com $(try https://example.com)"
exit $FAILED
