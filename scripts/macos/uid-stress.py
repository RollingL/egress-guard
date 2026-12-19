#!/usr/bin/env python3
"""临时压力测试（不合并）：pf 按账户放行 TCP 的两种写法，在大量连接下有没有误拦。

用法（root）：python3 uid-stress.py <物理网卡> <runner 的 uid>
每段 PHASE 秒，依次：不加规则 / 记状态（0.9.18 写法）/ 不记状态（0.9.19 写法），各两轮。
连接都绑在物理网卡上（IP_BOUND_IF，和 sing-box 的 dial en0 一样），以 root 发起。
"""
import json
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections import Counter

NIC, RUNNER_UID = sys.argv[1], sys.argv[2]
IFX = socket.if_nametoindex(NIC)
IP_BOUND_IF = 25
ANCHOR = "com.apple/eg-stress"
PHASE = 30
THREADS = 8
TARGET = ("1.1.1.1", 443)
DL_HOST = "ash-speed.hetzner.com"
DL_IP = socket.gethostbyname(DL_HOST)  # 上锁前解析好：上锁后 mDNSResponder 出不去


def pfctl(*args, stdin=None):
    r = subprocess.run(["pfctl", *args], input=stdin, capture_output=True, text=True)
    return r.stdout + r.stderr


def rules(kind):
    users = "{ 0, %s }" % RUNNER_UID  # runner 也放行，免得作业和 GitHub 断联
    if kind == "none":
        return ""
    out = [
        f"pass out quick on {NIC} inet proto udp from any port 68 to any port 67 no state",
        f"pass in quick on {NIC} inet proto udp from any port 67 to any port 68 no state",
        f"pass in quick on {NIC} inet proto icmp all icmp-type unreach no state",
    ]
    if kind == "state":
        out.append(f"pass out quick on {NIC} inet proto tcp from any to any user {users} flags S/SA keep state")
    else:
        out += [
            f"pass out quick on {NIC} inet proto tcp from any to any user {users} no state",
            f"pass in quick on {NIC} inet proto tcp from any to any user {users} flags A/A no state",
            f"pass in quick on {NIC} inet proto tcp from any to any user {users} flags R/R no state",
        ]
    out += [
        f"pass out quick on {NIC} inet proto udp from any to any user {users} keep state",
        f"block return out quick on {NIC} all",
        f"block drop in quick on {NIC} all",
    ]
    return "\n".join(out) + "\n"


def bound():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, IFX)
    return s


CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def classify(e):
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(e, ConnectionRefusedError):
        return "refused"
    if isinstance(e, ConnectionResetError):
        return "reset"
    if isinstance(e, BrokenPipeError):
        return "broken_pipe"
    if isinstance(e, ssl.SSLError):
        return "ssl:" + (e.reason or "?")
    if isinstance(e, OSError):
        return f"errno{e.errno}"
    return type(e).__name__


def connector(stop, res):
    while not stop.is_set():
        s = bound()
        s.settimeout(5)
        t0 = time.monotonic()
        stage = "connect"
        try:
            s.connect(TARGET)
            ct = time.monotonic() - t0
            res["connect_ms"].append(ct * 1000)
            stage = "tls"
            t = CTX.wrap_socket(s, server_hostname="one.one.one.one")
            stage = "http"
            t.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n")
            data = b""
            while True:
                chunk = t.recv(4096)
                if not chunk:
                    break
                data += chunk
            res["kinds"]["ok" if b"200" in data[:20] else "bad_http"] += 1
            t.close()
        except Exception as e:  # noqa: BLE001
            k = f"{stage}_{classify(e)}"
            res["kinds"][k] += 1
            res["samples"].append((round(time.monotonic() - res["t0"], 2), k, round((time.monotonic() - t0) * 1000)))
            s.close()
        time.sleep(0.1)


def downloader(stop, res):
    while not stop.is_set():
        s = bound()
        s.settimeout(5)
        try:
            s.connect((DL_IP, 443))
            t = CTX.wrap_socket(s, server_hostname=DL_HOST)
            first = True
            t.sendall(f"GET /10GB.bin HTTP/1.1\r\nHost: {DL_HOST}\r\nUser-Agent: curl/8.7\r\nConnection: close\r\n\r\n".encode())
            while not stop.is_set():
                chunk = t.recv(65536)
                if not chunk:
                    res["kinds"]["dl_eof"] += 1
                    break
                if first:
                    first = False
                    res["dl_status"] = chunk[:15].decode(errors="replace")
                res["dl_bytes"] += len(chunk)
            t.close()
        except Exception as e:  # noqa: BLE001
            k = f"dl_{classify(e)}"
            res["kinds"][k] += 1
            res["samples"].append((round(time.monotonic() - res["t0"], 2), k, 0))
            s.close()
            time.sleep(0.5)


def mismatch():
    for line in pfctl("-si").splitlines():
        if "state-mismatch" in line:
            return int(line.split()[1])
    return -1


def phase(kind):
    text = rules(kind)
    if text:
        pfctl("-a", ANCHOR, "-f", "-", stdin=text)
    else:
        pfctl("-a", ANCHOR, "-F", "rules")
    m0 = mismatch()
    res = {"kinds": Counter(), "connect_ms": [], "samples": [], "dl_bytes": 0, "t0": time.monotonic()}
    stop = threading.Event()
    ths = [threading.Thread(target=connector, args=(stop, res)) for _ in range(THREADS)]
    ths += [threading.Thread(target=downloader, args=(stop, res)) for _ in range(2)]
    for t in ths:
        t.start()
    time.sleep(PHASE)
    stop.set()
    for t in ths:
        t.join(10)
    counters = pfctl("-a", ANCHOR, "-vsr")
    pfctl("-a", ANCHOR, "-F", "rules")
    ms = sorted(res["connect_ms"])
    slow = sum(1 for x in ms if x > 900)
    out = {
        "kind": kind,
        "results": dict(res["kinds"]),
        "connects": len(ms),
        "connect_p50_ms": round(ms[len(ms) // 2], 1) if ms else None,
        "connect_max_ms": round(ms[-1], 1) if ms else None,
        "connect_over_900ms": slow,
        "download_MB": round(res["dl_bytes"] / 1e6, 1),
        "download_status": res.get("dl_status"),
        "state_mismatch": mismatch() - m0,
        "failures": res["samples"][:15],
    }
    print(json.dumps(out, ensure_ascii=False))
    blocked = [l.strip() for l in counters.splitlines()]
    print("  规则计数：\n    " + "\n    ".join(blocked))
    sys.stdout.flush()
    time.sleep(3)
    return out


def main():
    tok = ""
    for line in pfctl("-E").splitlines():
        if "Token" in line:
            tok = line.split()[-1]
    print(f"网卡 {NIC}（{IFX}），runner uid {RUNNER_UID}，下载 {DL_HOST}={DL_IP}")
    print(pfctl("-sr")[:600])
    allres = []
    try:
        for kind in ["none", "state", "stateless", "none", "state", "stateless"]:
            allres.append(phase(kind))
    finally:
        pfctl("-a", ANCHOR, "-F", "rules")
        if tok:
            pfctl("-X", tok)
    print("\n==== 汇总 ====")
    for r in allres:
        bad = {k: v for k, v in r["results"].items() if k != "ok"}
        print(f"{r['kind']:10s} 成功 {r['results'].get('ok', 0):5d}  失败 {sum(bad.values()):4d} {bad}  "
              f"连接 p50 {r['connect_p50_ms']} ms 最慢 {r['connect_max_ms']} ms  >0.9s {r['connect_over_900ms']}  "
              f"下载 {r['download_MB']} MB  state-mismatch +{r['state_mismatch']}")


main()
