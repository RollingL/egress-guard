"""macOS：监听 PF_ROUTE 路由套接字，按 egress-guard（src/mac/netwatch.rs 的 relevant）同样的规则判断每条消息会不会触发「网络变化」。
用法：python3 -u routemon.py 秒数 > events.jsonl"""
import json, socket, sys, time

NAMES = {1: "ADD", 2: "DELETE", 3: "CHANGE", 4: "GET", 5: "LOSING", 6: "REDIRECT", 7: "MISS", 8: "LOCK",
         0xb: "RESOLVE", 0xc: "NEWADDR", 0xd: "DELADDR", 0xe: "IFINFO", 0xf: "NEWMADDR", 0x10: "DELMADDR",
         0x12: "IFINFO2", 0x13: "NEWMADDR2", 0x14: "GET2"}
RTF_HOST, RTF_LLINFO, RTF_WASCLONED = 0x4, 0x400, 0x20000
IGNORED = ["awdl", "llw", "anpi", "ap", "bridge", "gif", "stf"]


def ifname(i):
    try:
        return socket.if_indextoname(i)
    except OSError:
        return ""


def u16(b, o):
    return int.from_bytes(b[o:o + 2], sys.byteorder)


def i32(b, o):
    return int.from_bytes(b[o:o + 4], sys.byteorder, signed=True)


def sockaddrs(m, off, addrs):
    out = {}
    for bit in range(8):
        if not addrs & (1 << bit):
            continue
        if off >= len(m):
            break
        ln = m[off]
        fam = m[off + 1] if ln > 1 else 0
        ip = ""
        if fam == 2 and ln >= 8:
            ip = socket.inet_ntop(socket.AF_INET, bytes(m[off + 4:off + 8]))
        elif fam == 30 and ln >= 24:
            ip = socket.inet_ntop(socket.AF_INET6, bytes(m[off + 8:off + 24]))
        elif fam == 18:
            ip = "link#%d" % u16(m, off + 2)
        out[["dst", "gw", "mask", "genmask", "ifp", "ifa", "author", "brd"][bit]] = ip or ("fam%d" % fam)
        off += (1 + ((ln - 1) | 3)) if ln > 0 else 4
    return out


def classify(m):
    t = m[3]
    rec = {"type": NAMES.get(t, str(t))}
    relevant = False
    if t in (1, 2, 3):
        idx, flags, addrs = u16(m, 4), i32(m, 8), i32(m, 12)
        name = ifname(idx)
        rec.update(ifname=name, flags=hex(flags), host=bool(flags & RTF_HOST),
                   cloned=bool(flags & RTF_WASCLONED), llinfo=bool(flags & RTF_LLINFO), pid=i32(m, 16))
        rec.update(sockaddrs(m, 92, addrs))
        relevant = flags & (RTF_HOST | RTF_LLINFO | RTF_WASCLONED) == 0 and not any(name.startswith(p) for p in IGNORED)
    elif t in (0xc, 0xd, 0xe):
        addrs, flags, idx = i32(m, 4), i32(m, 8), u16(m, 12)
        name = ifname(idx)
        rec.update(ifname=name, flags=hex(flags))
        if t != 0xe:
            rec.update(sockaddrs(m, 20, addrs))
        relevant = not any(name.startswith(p) for p in IGNORED)
    rec["relevant"] = relevant
    return rec


def main():
    secs = float(sys.argv[1])
    s = socket.socket(getattr(socket, "AF_ROUTE", 17), socket.SOCK_RAW, socket.AF_UNSPEC)
    s.settimeout(1)
    end = time.time() + secs
    while time.time() < end:
        try:
            m = s.recv(16384)
        except socket.timeout:
            continue
        if len(m) < 14:
            continue
        rec = classify(m)
        rec["t"] = round(time.time(), 3)
        print(json.dumps(rec, ensure_ascii=False), flush=True)


main()
