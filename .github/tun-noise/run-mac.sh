#!/bin/bash
# macOS：无 TUN → sing-box TUN → mihomo TUN，各阶段持续访问网站，记录路由套接字消息
set -u
H="$(cd "$(dirname "$0")" && pwd)"
D="$RUNNER_TEMP/tn"; mkdir -p "$D/mh"
now() { python3 -c 'import time;print("%.3f"%time.time())'; }
mark() { echo "$(now) $1" >> "$D/phases.txt"; echo "== $1"; }
traffic() {
  local end=$((SECONDS + $1))
  while [ $SECONDS -lt $end ]; do
    for u in https://example.com https://www.apple.com https://api.ipify.org https://www.cloudflare.com https://github.com https://4.ipw.cn; do
      curl -s -m 5 -o /dev/null "$u"
    done
    sleep 1
  done
}
show() {
  echo "--- 网卡 / 路由（$1）"
  ifconfig | grep -E '^utun|inet ' | head -30
  route -n get 1.1.1.1 | grep -E 'interface|gateway'
  netstat -rn -f inet | head -25
  echo "出口：$(curl -s -m 5 https://api.ipify.org)"
}
python3 -u "$H/routemon.py" 1200 > "$D/events.jsonl" &
MON=$!
sleep 2
mark "1-无TUN"; show 无TUN; traffic 60
mark "2-sing-box启动"; sudo "$(command -v sing-box)" run -c "$H/singbox.json" > "$D/sb.log" 2>&1 & sleep 15
mark "3-sing-box稳定运行"; show sing-box; traffic 150
mark "4-sing-box停止"; sudo pkill -f 'sing-box run'; sleep 15
if [ -x "$D/mihomo" ]; then
  cp "$H/mihomo.yaml" "$D/mh/config.yaml"
  mark "5-mihomo启动"; sudo "$D/mihomo" -d "$D/mh" > "$D/mh.log" 2>&1 & sleep 20
  mark "6-mihomo稳定运行"; show mihomo; traffic 150
  mark "7-mihomo停止"; sudo pkill -f "$D/mihomo"; sleep 15
fi
mark "结束"
kill $MON 2>/dev/null
echo "--- sing-box 日志"; tail -20 "$D/sb.log"
[ -f "$D/mh.log" ] && { echo "--- mihomo 日志"; tail -20 "$D/mh.log"; }
python3 "$H/summary.py" mac "$D/events.jsonl" "$D/phases.txt"
