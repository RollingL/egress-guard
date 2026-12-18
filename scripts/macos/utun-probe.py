#!/usr/bin/env python3
"""端到端测试用：看 pf 规则有没有拦 VPN / TUN 虚拟网卡上的流量（需要 root）。

像 VPN 那样创建一块 utun 虚拟网卡，把一个测试地址的路由指向它，再从普通套接字向那个地址发一个 UDP 包，
看这个包有没有到达 utun。到了说明 utun 上的出站流量被放行，输出 passed；没到输出 blocked。
退出时虚拟网卡和路由一起消失。

用法：sudo utun-probe.py [测试地址] [保持秒数]

给了保持秒数时，输出结果后继续开着这块虚拟网卡这么久再退出（测试「识别建了虚拟网卡的程序」时用）。
"""
import select
import socket
import subprocess
import sys
import time

TARGET = sys.argv[1] if len(sys.argv) > 1 else "198.18.0.1"
HOLD = float(sys.argv[2]) if len(sys.argv) > 2 else 0
MARK = b"egress-guard-utun-probe"
UTUN_OPT_IFNAME = 2


def probe(tun, name):
    out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        out.sendto(MARK, (TARGET, 9))
    except OSError as e:
        # pf 用 block return 拒绝时，发送本身就会报错
        return f"blocked {name} ({e})"
    for _ in range(20):
        ready, _, _ = select.select([tun], [], [], 0.1)
        if not ready:
            continue
        packet = tun.recv(2048)
        # utun 的每个包前面有 4 字节的地址族
        if MARK in packet and socket.inet_aton(TARGET) in packet[4:24]:
            return f"passed {name}"
    return f"blocked {name}"


def main():
    tun = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
    # 用控制名称连接：系统分配下一个空闲的 utunN
    tun.connect("com.apple.net.utun_control")
    name = tun.getsockopt(socket.SYSPROTO_CONTROL, UTUN_OPT_IFNAME, 16).rstrip(b"\0").decode()
    subprocess.check_call(["ifconfig", name, "inet", "10.203.0.1", "10.203.0.2", "up"])
    subprocess.check_call(["route", "-q", "-n", "add", "-host", TARGET, "-interface", name], stdout=subprocess.DEVNULL)
    try:
        print(probe(tun, name), flush=True)
        time.sleep(HOLD)
    finally:
        subprocess.call(["route", "-q", "-n", "delete", "-host", TARGET], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        tun.close()


main()
