"""汇总各阶段的网络通知：总数、按类型、会触发 egress-guard「网络变化」的条数、估算的断网次数。
用法：python3 summary.py mac events.jsonl phases.txt
      python  summary.py win events.tsv phases.txt ifmap.txt"""
import collections, json, sys

GAP = 3.0  # 防抖 2 秒 + 检测约 1 秒：相隔超过 3 秒的两批通知各自会断一次网
WTYPES = {0: "Parameter", 1: "Add", 2: "Delete", 3: "Initial"}


def load_phases(p):
    rows = []
    for line in open(p, encoding="utf-8"):
        t, name = line.split(None, 1)
        rows.append((float(t), name.strip()))
    return rows


def phase_of(t, phases):
    cur = None
    for pt, name in phases:
        if t >= pt:
            cur = name
    return cur


def clusters(ts):
    n, last = 0, None
    for t in sorted(ts):
        if last is None or t - last > GAP:
            n += 1
        last = t
    return n


def main():
    kind, ev, ph = sys.argv[1], sys.argv[2], sys.argv[3]
    phases = load_phases(ph)
    ifmap = {}
    if kind == "win" and len(sys.argv) > 4:
        for line in open(sys.argv[4], encoding="utf-8-sig"):
            parts = line.rstrip("\n").split("\t")
            if len(parts) >= 2 and parts[0].strip().isdigit():
                ifmap[int(parts[0])] = parts[1] + (" / " + parts[2] if len(parts) > 2 else "")
    events = []
    for line in open(ev, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        if kind == "mac":
            r = json.loads(line)
            key = f'{r["type"]} {r.get("ifname", "")}'
            if r["type"] in ("ADD", "DELETE", "CHANGE"):
                tag = "host" if r.get("host") else ("cloned" if r.get("cloned") else ("llinfo" if r.get("llinfo") else "net"))
                key += f' [{tag}] dst={r.get("dst", "")}'
            elif r["type"] in ("NEWADDR", "DELADDR"):
                key += f' ifa={r.get("ifa", "")}'
            events.append((r["t"], r["relevant"], key))
        else:
            t, k, typ, idx, detail = (line.split("\t") + [""] * 5)[:5]
            idx = int(idx)
            name = ifmap.get(idx, f"if#{idx}")
            d = detail.split(" valid=")[0]
            key = f"{k} {WTYPES.get(int(typ), typ)} [{name}] {d}"
            events.append((float(t), True, key))
    names = [n for _, n in phases]
    for i, name in enumerate(names):
        start = phases[i][0]
        end = phases[i + 1][0] if i + 1 < len(phases) else None
        if end is None:
            continue
        evs = [e for e in events if start <= e[0] < end]
        rel = [e for e in evs if e[1]]
        dur = end - start
        print(f"\n=== 阶段 {name}（{dur:.0f} 秒）：通知 {len(evs)} 条，会被当作网络变化的 {len(rel)} 条，"
              f"按防抖+检测估算会断网 {clusters([e[0] for e in rel])} 次")
        c = collections.Counter(e[2] for e in rel)
        for k, n in c.most_common(25):
            print(f"  {n:5d}  {k}")
        ign = collections.Counter(e[2] for e in evs if not e[1])
        if ign:
            print(f"  （被过滤掉的 {sum(ign.values())} 条，前 5 种：）")
            for k, n in ign.most_common(5):
                print(f"  {n:5d}  {k}")
        if rel:
            ts = sorted(e[0] for e in rel)
            print("  时间点（秒，相对阶段开始）：" + ", ".join(f"{t - start:.1f}" for t in ts[:60]) + (" …" if len(ts) > 60 else ""))


main()
