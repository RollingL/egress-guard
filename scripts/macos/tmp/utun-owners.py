#!/usr/bin/env python3
"""临时：用 libproc 找出哪些进程开着 utun 的控制套接字（验证识别办法，之后用 Rust 实现）。需要 root。"""
import ctypes
import struct

lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
PROC_PIDLISTFDS, PROC_PIDFDSOCKETINFO, PROX_FDTYPE_SOCKET, PROC_PIDTBSDINFO = 1, 3, 2, 3
NAME = b"com.apple.net.utun_control\0"

n = lib.proc_listallpids(None, 0)
pids = (ctypes.c_int * (n + 64))()
n = lib.proc_listallpids(pids, ctypes.sizeof(pids))
print("进程数", n)
socks = 0
sizes = set()
for pid in list(pids[:n]):
    size = lib.proc_pidinfo(pid, PROC_PIDLISTFDS, ctypes.c_uint64(0), None, 0)
    if size <= 0:
        continue
    fds = ctypes.create_string_buffer(size + 8 * 32)
    size = lib.proc_pidinfo(pid, PROC_PIDLISTFDS, ctypes.c_uint64(0), fds, len(fds))
    for off in range(0, max(size, 0), 8):
        fd, typ = struct.unpack_from("iI", fds.raw, off)
        if typ != PROX_FDTYPE_SOCKET:
            continue
        info = ctypes.create_string_buffer(4096)
        r = lib.proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, info, len(info))
        if r <= 0:
            continue
        socks += 1
        sizes.add(r)
        raw = info.raw[:r]
        i = raw.find(NAME)
        if i < 4:
            continue
        unit = struct.unpack_from("I", raw, i - 4)[0]
        family = struct.unpack_from("i", raw, 184)[0]
        kind = struct.unpack_from("i", raw, 256)[0]
        bsd = ctypes.create_string_buffer(512)
        b = lib.proc_pidinfo(pid, PROC_PIDTBSDINFO, ctypes.c_uint64(0), bsd, 136)
        uid = struct.unpack_from("I", bsd.raw, 20)[0] if b > 0 else -1
        path = ctypes.create_string_buffer(4096)
        lib.proc_pidpath(pid, path, len(path))
        print(f"pid {pid} fd {fd} 结构大小 {r} 名称偏移 {i} unit {unit} -> utun{unit - 1} family@184={family} kind@256={kind} uid {uid} {path.value.decode(errors='replace')}")
print("套接字数", socks, "结构大小", sizes)
