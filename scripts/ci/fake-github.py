#!/usr/bin/env python3
"""CI 用：在本机冒充 GitHub 的发布页，让「一键更新」真的走一遍。

用法：fake-github.py 工作文件夹 仓库 版本号 安装包 [--cut 字节数]... [--rate 每秒字节数]

在 127.0.0.1:443 上同时充当下面三个网站，用法和真的一样（查最新版本、跳转到下载地址、断点续传）：
  https://api.github.com                      查询最新的发布版本
  https://github.com                          安装包地址，跳转到下一个
  https://release-assets.githubusercontent.com  安装包内容

调用的脚本要先在 hosts 里把这三个域名指向 127.0.0.1，并让系统信任工作文件夹里的 ca.pem
（第一次运行时现场生成，私钥不离开这台虚拟机）。准备好以后在工作文件夹里写一个 ready 文件；
每个请求在 access.log 里记一行：域名、路径、请求的起始位置、状态码、发出的字节数。

--cut：安装包的下载在发出这么多字节以后断开。可以写多次，依次用在前几次下载上。
--rate：限制下载速度，用来截图看进度。
"""

import argparse
import hashlib
import http.server
import json
import os
import pathlib
import re
import ssl
import subprocess
import sys
import threading
import time

ASSETS = "release-assets.githubusercontent.com"
HOSTS = ["api.github.com", "github.com", ASSETS]


def make_certs(work: pathlib.Path) -> None:
    """自己的证书机构 ca.pem，和它签发的网站证书 server.pem。"""

    def openssl(*args: str) -> None:
        # Windows 上的 openssl 来自 Git，会把 /CN=… 当成路径改掉
        env = dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")
        subprocess.run(["openssl", *args], cwd=work, env=env, check=True, capture_output=True)

    (work / "ca.cnf").write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=Egress Guard CI\n"
        "[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
    )
    names = ",".join(f"DNS:{h}" for h in HOSTS)
    (work / "server.cnf").write_text(
        f"[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN={HOSTS[0]}\n[ext]\nbasicConstraints=CA:FALSE\n"
        f"keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName={names}\n"
    )
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "30", "-config", "ca.cnf",
            "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-sha256", "-config", "server.cnf",
            "-keyout", "server.key", "-out", "server.csr")
    openssl("x509", "-req", "-sha256", "-days", "30", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-extfile", "server.cnf", "-extensions", "ext", "-out", "server.pem")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def do_GET(self) -> None:
        host = self.headers.get("Host", "").split(":")[0]
        s = self.server
        start = int(m[1]) if (m := re.match(r"bytes=(\d+)-$", self.headers.get("Range", ""))) else 0
        path = self.path.lower()  # 仓库名不分大小写
        if host == HOSTS[0] and path == f"/repos/{s.repo}/releases/latest".lower():
            self.reply(host, 200, json.dumps(s.release).encode(), {"Content-Type": "application/json"})
        elif host == HOSTS[1] and path == s.download_path.lower():
            self.reply(host, 302, b"", {"Location": f"https://{ASSETS}/{s.name}?sig=test"})
        elif host == ASSETS and self.path == f"/{s.name}?sig=test":
            head = {"Content-Type": "application/octet-stream", "Accept-Ranges": "bytes"}
            if start:
                head["Content-Range"] = f"bytes {start}-{len(s.data) - 1}/{len(s.data)}"
            with s.lock:
                cut = s.cuts.pop(0) if s.cuts else None
            self.reply(host, 206 if start else 200, s.data[start:], head, start, cut)
        else:
            self.reply(host, 404, b"{}", {})

    def reply(self, host, status, body, head, start=0, cut=None) -> None:
        self.send_response(status)
        for k, v in head.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        rate, sent = self.server.rate, 0
        end = len(body) if cut is None else min(cut, len(body))
        try:
            while sent < end:
                n = min(65536 if not rate else max(rate // 20, 1), end - sent)
                self.wfile.write(body[sent:sent + n])
                sent += n
                if rate:
                    time.sleep(0.05)
        except OSError:
            pass
        if sent < len(body):
            # 像断网一样断开：不发 TLS 的结束通知
            self.close_connection = True
            self.connection.close()
        with self.server.lock, open(self.server.log, "a", encoding="utf-8") as f:
            f.write(f"{host} {self.path} start={start} status={status} sent={sent}/{len(body)}\n")

    def log_message(self, *_args) -> None:
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def finish_request(self, request, client_address) -> None:
        # 在各自的线程里握手：一个不说话的连接不影响别的
        request.settimeout(30)
        try:
            request = self.tls.wrap_socket(request, server_side=True)
        except (OSError, ssl.SSLError):
            return
        super().finish_request(request, client_address)

    def handle_error(self, request, client_address) -> None:
        pass


def main() -> None:
    # Windows 上重定向的输出默认不是 UTF-8，写中文会出错
    sys.stdout.reconfigure(encoding="utf-8")
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("work", type=pathlib.Path)
    a.add_argument("repo")
    a.add_argument("version")
    a.add_argument("package", type=pathlib.Path)
    a.add_argument("--cut", type=int, action="append", default=[])
    a.add_argument("--rate", type=int, default=0)
    a = a.parse_args()

    a.work.mkdir(parents=True, exist_ok=True)
    (a.work / "ready").unlink(missing_ok=True)
    if not (a.work / "server.pem").exists():
        make_certs(a.work)

    s = Server(("127.0.0.1", 443), Handler, bind_and_activate=False)
    s.allow_reuse_address = os.name != "nt"
    s.server_bind()
    s.server_activate()
    s.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    s.tls.load_cert_chain(a.work / "server.pem", a.work / "server.key")
    s.lock, s.log = threading.Lock(), a.work / "access.log"
    s.repo, s.cuts, s.rate = a.repo, list(a.cut), a.rate
    s.data, s.name = a.package.read_bytes(), a.package.name
    s.download_path = f"/{a.repo}/releases/download/v{a.version}/{s.name}"
    s.release = {
        "tag_name": f"v{a.version}",
        "html_url": f"https://github.com/{a.repo}/releases/tag/v{a.version}",
        "draft": False,
        "prerelease": False,
        "body": f"<!-- CI -->\n\n## 更新内容\n\n* {a.version}：CI 里的一键更新 by @ci in https://github.com/{a.repo}/pull/1\n",
        "assets": [{
            "id": 1,
            "name": s.name,
            "size": len(s.data),
            "digest": "sha256:" + hashlib.sha256(s.data).hexdigest(),
            "browser_download_url": f"https://github.com{s.download_path}",
        }],
    }
    (a.work / "ready").write_text(str(os.getpid()))
    print(f"假的 GitHub 已启动：{a.version}，{s.name}，{len(s.data)} 字节", flush=True)
    s.serve_forever()


if __name__ == "__main__":
    main()
