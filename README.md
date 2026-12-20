# egress-guard

根据**本机公网出口 IP** 自动控制选中应用的联网：

- 出口 IP 命中白名单 → 放行
- 出口 IP 不在白名单内（或检测失败）→ 用 **WFP（Windows Filtering Platform）** 阻断这些应用的全部网络连接
- 可选**全局断网**：出口 IP 不在白名单时切断本机全部网络，只保留必要的例外（本工具、回环、DHCP，以及可选的局域网、DNS、VPN 客户端和 VPN 服务器地址）

Rust 编写，只用 WFP 用户态 API（`fwpuclnt.dll`），**不需要安装驱动**。

另有 **macOS 版**（全局断网用系统自带的 pf 防火墙；按应用断网用网络扩展，需要 Developer ID 签名版本），见下文 [macOS 版](#macos-版)。

Windows 版提供两个程序：

| 程序 | 用途 |
| --- | --- |
| `egress-guard-gui.exe` | 图形界面 + 系统托盘（推荐日常使用）。启动时自动请求管理员权限。 |
| `egress-guard.exe` | 命令行版本，适合脚本或服务化部署。 |

| 浅色 | 深色 |
| --- | --- |
| ![概览（浅色）](docs/overview-light.png) | ![概览（深色）](docs/overview-dark.png) |
| ![白名单](docs/whitelist-light.png) | ![设置（深色）](docs/settings-dark.png) |
| ![受控应用与自动识别](docs/apps-light.png) | ![全局断网（深色）](docs/network-dark.png) |

界面采用苹果风格：左侧边栏导航、大标题、分组圆角卡片、iOS 式开关，浅色/深色可在 **设置 → 外观** 中切换（默认跟随系统）。概览页用一条"出口通路"（本机 ─ 白名单闸门 ─ 互联网）直观显示当前是放行还是阻断。点窗口的 × 会隐藏到托盘，右键托盘图标可以退出程序。动效保持克制（导航高亮滑动、页面淡入、按钮悬停与按下、状态切换），Windows 关闭了"动画效果"时不播放。

## 工作原理

| 部分 | 实现 |
| --- | --- |
| 拦截 | `FwpmEngineOpen0` 打开**动态会话**（`FWPM_SESSION_FLAG_DYNAMIC`），在自建的最高权重子层里，按应用 ID（`FwpmGetAppIdFromFileName0` + `FWPM_CONDITION_ALE_APP_ID`）在 `ALE_AUTH_CONNECT` / `ALE_AUTH_RECV_ACCEPT` 的 v4/v6 四个层添加 Block 过滤器（带 `CLEAR_ACTION_RIGHT`，硬阻断）。TCP、UDP、IPv4、IPv6 都覆盖。 |
| 规则自动失效 | 动态会话的规则在进程退出、崩溃或被结束时由系统自动删除，不会残留导致应用永久断网。 |
| 切断已有连接 | 切换到阻断时，额外用 `SetTcpEntry(DELETE_TCB)` 断开受控应用已建立的 IPv4 TCP 连接，让应用立即感知断网。 |
| 出口 IP 检测 | 定时（默认 60 秒）依次查询配置的公网 IP 服务，取第一个成功结果；同时用 `NotifyIpInterfaceChange` / `NotifyUnicastIpAddressChange` / `NotifyRouteChange2` 监听网卡、地址、路由变化，网络真的变了（见下面的「网络变化的判断」）就防抖 2 秒后立即重新检测。 |
| 防泄漏 | 默认启动时先阻断；网络变化时也先阻断，确认新出口 IP 在白名单后再放行。只有网卡地址、路由或去公网的源地址真的变了才算网络变化，系统发来的「参数刷新」类通知不会断网。 |
| 子进程 | 每 2 秒扫描一次进程树，受控应用启动的子进程（即使是不同的 exe，含多级后代）自动加入阻断，并记录到 `learned-apps.txt`。用进程创建时间排除 PID 复用误判；`%WINDIR%` 下的系统程序不会被加入；识别到常见浏览器时不自动加入，先列为待确认（见「注意事项」）。可选同时阻断受控应用所在目录下的全部 exe（macOS 上受控应用是整个 `.app` 时网络扩展本来就覆盖整个包，不用扫描）。规则增量更新，没有放行空档。 |
| 全局断网 | 开启后阻断时额外添加一条不带条件的兜底 Block 过滤器（四个层，`CLEAR_ACTION_RIGHT`）和若干 Permit 例外：本工具自身（按应用 ID）、回环（`FWP_CONDITION_FLAG_IS_LOOPBACK`）、DHCP（UDP 本地端口 68/546 且远端端口 67/547），以及可选的局域网网段、DNS（远端端口 53）、例外程序和例外地址。同一子层内按权重裁决：受控应用阻断 15 > 例外放行 8 > 兜底阻断 0，所以受控应用不享受这些例外。切换时同样断开非例外的 IPv4 TCP 连接。 |
| 白名单 | 单个 IPv4/IPv6 地址或 CIDR 网段（如 `198.51.100.0/24`、`2001:db8::/32`）。 |

## 快速开始（图形界面）

1. 把 `egress-guard-gui.exe` 放到一个固定目录（例如 `C:\Tools\egress-guard\`），双击运行，在 UAC 提示中选"是"。
2. 侧边栏 **出口 IP 白名单**：输入 IP 或 CIDR 后点"添加"，或直接点"添加当前出口 IP"。
3. 侧边栏 **受控应用**：点"浏览选择程序…"，或"从正在运行的程序中选择…"。它启动的子进程会被自动识别并一起阻断（可在同一页关闭，或对单个程序点"忽略"）。
4. 有修改时底部会出现保存栏，点"保存并应用"。配置写入 exe 同目录的 `config.toml`，并立即生效。
5. **概览** 页显示当前状态：红色 **已阻断** / 绿色 **已放行**，以及出口 IP、白名单是否命中、上次检测时间、拦截引擎状态。

托盘与退出：

- 点窗口右上角的 × 会隐藏到托盘，程序继续在后台保护；右键托盘图标选「退出程序」才会真正退出。托盘图标颜色表示状态：绿色为放行，红色为阻断，灰色为检测中，黄色为模拟模式（规则未生效）。
- 单击或双击托盘图标可以打开窗口；右键菜单里有"立即检测"和"退出"。
- **退出程序后，所有阻断规则会被移除。**
- 再次双击 exe 不会启动第二个实例，只会把已有的窗口调出来。

开机自启：在 **设置** 页勾选"登录 Windows 时自动启动"。程序会注册一个任务计划程序任务，登录后以最高权限在托盘中启动，不弹出 UAC。任务不限运行时长，用电池时也会运行，并记录当前使用的配置文件路径（用 `--config` 指定的配置在登录后照样加载）。

0.9.3 及以前注册的任务没有记录配置文件路径，新版本启动时会自动重新注册一次。

日志在 **日志** 页查看，同时写入 exe 同目录的 `egress-guard.log`，每次启动时覆盖。

如果概览页显示"拦截规则未生效"，说明 WFP 打开失败（通常是因为没有以管理员身份运行）。这时程序处于模拟模式，**不会真正阻断**。

## 泄露测试（DNS、WebRTC）

出口 IP 在白名单内，不代表所有流量都走了白名单出口。侧边栏 **泄露测试** 页（或命令行 `egress-guard leak-test`）检查两种常见的泄露，并把结果和出口 IP 白名单对比：

| 测试 | 做法 | 什么算泄露 |
| --- | --- | --- |
| DNS | 用系统解析器（和普通应用一样）查询几个随机子域名，由检测服务的权威服务器告诉本程序是哪些递归解析器来查的；同时查询这些解析器的运营商和所在地 | 解析器把与白名单完全不重叠的客户端网段（ECS）转发了出去。解析器本身既不在白名单内、也不在「可信 DNS 解析器」里、也不和白名单内的出口属于同一个网络（自治系统）时标为「未知解析器」，记为需要留意（VPN 也可能使用公共解析器） |
| WebRTC | 像浏览器收集 ICE 候选地址那样，从默认路由（IPv4、IPv6）和每个网卡地址分别向 STUN 服务器发送绑定请求，并列出网卡上的地址 | STUN 看到的公网 IP 不在白名单内（例如 VPN 之外的网卡还能直连外网，或者代理只管 TCP）；网卡上不在白名单内的公网地址标为「公网地址」，网页获得摄像头/麦克风权限后可以读到，记为需要留意 |

结论分四级，只有直接观察到白名单以外的地址才算「发现泄露」（自动测试只在这时通知，命令行 `--fail-on-leak` 也只在这时以退出码 2 结束）：

- **发现泄露**：ECS 网段与白名单完全不重叠（测试时的出口恰好在这个网段里、解析器可信或与出口同一自治系统也不例外；这说明解析器披露了白名单以外的网段，单凭它不能断定某个受控应用实际走了哪条路），或者 STUN 看到白名单以外的公网 IP。
- **需要留意**：有未知解析器，或者网卡上有白名单以外的公网地址。
- **证据不足**：没有观察到任何解析器、STUN 服务器都没有响应，或者 ECS 网段比白名单条目宽、只有一部分重叠（例如白名单是一个 /32，ECS 是包含它的 /24）。
- **未发现泄露**：其余情况。按自治系统推断的「同网络」、失败的检测源、没有响应的 STUN 路径会写在结论的说明里。

<p>
  <img src="docs/leaktest-windows-light.png" width="49%" alt="Windows 泄露测试页：解析器与出口属于同一网络，未发现泄露">
  <img src="docs/leaktest-macos-dark.png" width="49%" alt="macOS 泄露测试页（深色）：发现白名单以外的解析器和 WebRTC 公网 IP">
</p>

以上截图来自 GitHub Actions：Windows 虚拟机的解析器与出口同属 AS8075，判为未泄露；macOS 虚拟机用的是 Google 公共 DNS，且 STUN 看到的公网 IP 与出口 IP 不同，所以判为泄露。

- DNS 检测源：主要用 [addr.tools](https://github.com/brianshea2/addr.tools) 的 dnscheck 服务（`wss://ws.dnscheck.tools/watch/<ID>` 实时推送每一个查询的来源，能看到全部解析器和 ECS，服务端开源、可以自建）；另外参考 [MyIP](https://github.com/jason5ng32/MyIP)，并行使用 ip-api、every1dns、fastly、surfshark、ipleak、browserleaks 六个「一次 HTTP 请求」式的检测源，dnscheck 连不上时也能给出结果。这六个检测源本身不太稳定，失败时会换一个新的随机子域名自动再试，最多 3 次（0.9.18 起）。这些请求不走代理，域名一定由本机系统解析器解析。dnscheck.tools 的服务器从 2026 年 12 月起只接受 TLS 1.3，而 macOS 和 Windows 10 系统自带的 TLS 最高只到 1.2，所以这一条连接用 rustls 握手（0.9.17 起），证书仍然交给系统验证。
- 用 Cloudflare、Google 等公共解析器时，它们向外查询的 IP 不固定，可以在结果里点「信任 AS…」，按自治系统信任整个服务商。
- 解析器和出口 IP 的归属（运营商、自治系统号、地区）来自 `api.ip.sb`；它查不到或没有给出 AS 号时，用 RIPE NCC 的 `stat.ripe.net` 补上 AS 号和名称（原来用的 `ip.addr.tools` 已被作者停用）。`api.ip.sb` 的免费接口每个 IP 每秒最多 5 次，所以查询是排开发出的（每秒最多 4 个），被拒绝（HTTP 429）时等一会儿再试一次。查询结果显示在 DNS 结果下方「检测源」一行末尾的「归属查询」，没查到时变成橙色，悬停可以看原因。
- 自动测试（默认关闭）：在 **泄露测试 → 自动测试** 里打开「允许后台自动测试」后，界面在后台自动测试，窗口收在托盘 / 菜单栏里也照常进行。出口放行后、出口 IP 变化后等 10 秒测一次，之后默认每 60 分钟测一次（距上次测试，手动的也算）。发现泄露时发系统通知（同一出口、同样的结论只提醒一次），并写进「连接记录」。出口处于阻断、模拟模式、切换没有生效时不测试；测试期间网络、设置或阻断状态变了会停止发出后续探测，结果作废。命令行版本只在执行 `leak-test` 时测试。
  - 为什么默认关闭：测试本身会绕过代理直连上面的检测源和 STUN 服务器（用系统 DNS 解析检测域名，并从默认路由和每个网卡地址发 UDP）。只靠 HTTP 代理上网的用户，会因此在后台向这些第三方暴露直连的公网地址。0.9.0 保存的配置升级后同样是关闭的。
- 测试由 Egress Guard 自己发出：Windows 上全局断网会放行本程序，所以断网时测到的是「不断网时会怎样」；macOS 上测试以当前用户身份运行，全局断网时会被 pf 拦截。
- 两个参考项目都使用 AGPL-3.0 许可。本程序只调用它们（及上述检测源）的公开服务、按公开的协议自己实现，没有复制它们的代码。

```powershell
.\egress-guard.exe leak-test             # DNS + WebRTC，按 config.toml 的白名单判定
.\egress-guard.exe leak-test --dns       # 只测 DNS（--webrtc 只测 WebRTC）
.\egress-guard.exe leak-test --json      # JSON 输出；加 --fail-on-leak 时发现泄露（直接观察到白名单以外的地址）以退出码 2 结束，证据不足、需要留意不算
```

## VPN 断线保护、IPv6 防护

**网络变化的判断**：系统的网络变化通知里有很多什么都没变的，例如地址和路由的有效期刷新、跃点数调整、新地址的重复地址检测完成、只带 `fe80::` 地址的系统接口，以及 TUN 网卡建好几秒后补发的参数通知。收到通知后，程序把下面几项和上一次比较，**变了才当作网络变化**（按「网络变化时先阻断」先阻断，再重新检测出口 IP），没变就忽略，日志里会记下变了什么：已启用网卡的可用地址（不含链路本地地址）、路由表里的网段路由（目的网段、接口、下一跳；不看跃点数和有效期，不含主机路由、组播和链路本地路由）、系统去公网时选用的源地址。IPv6 设为「始终阻断」时 IPv6 的变化不算（受控应用的 IPv6 本来就被拦着）。读不到网卡列表时按变了处理。

**VPN 守护**：放行时记下正在使用的 VPN 网卡（名称和网卡标识），之后它断开（网卡消失、关闭、失去地址，或者被删掉后以同样的名字重建）就**立即阻断**，不等下一次出口 IP 检测，也不受「网络变化时先阻断」开关影响。Windows、macOS 上网卡或地址一变化，系统就会通知本程序立即检查，通常几毫秒内就会阻断；另外轮询网卡作为兜底：通过 VPN 放行期间每 0.25 秒一次，其余时候每 2 秒一次（只用来刷新界面）。VPN 网卡换了地址时不阻断，但会重新检测出口 IP。0.25 秒不是漏放窗口的上限：VPN 掉线到阻断之间还要加上系统更新网卡状态和防火墙提交规则的时间，系统可能已经把少量流量改走物理网卡。阻断没能生效（例如 WFP 事务失败）时界面显示「未生效」，每 5 秒重试，直到生效或有新的检测结果。VPN 重新连上、出口 IP 再次通过检查后自动放行。

- 默认自动识别 VPN 网卡：macOS 上是 `utun`、`tun`、`tap`、`ppp`、`ipsec`、`wg`、`tailscale` 等名称，Windows 上看接口类型（隧道、PPP、虚拟网卡）以及名称和描述（WireGuard、OpenVPN、TAP-Windows、Wintun、Clash、sing-box 等）。只算有可用地址（不只是 `fe80::`）的网卡，所以 macOS 自带的几个 utun（iCloud 专用代理等）不会被当成 VPN。
- 识别不准时，在 **设置 → VPN 守护** 里点本机网卡把它加入列表，就只守护列出的网卡。
- 通过 VPN 放行期间，出口 IP 默认每 15 秒检测一次，比平时更勤。这样 VPN 服务器那一侧换了出口、本机网卡又没变化时，也能尽快发现。

**IPv6 防护**（**设置 → IPv6**）：

| 模式 | 做法 |
| --- | --- |
| 始终阻断 IPv6（默认） | 放行时也阻断受控应用的全部 IPv6（Windows 在 WFP 的 v6 层，macOS 由网络扩展判定）。Windows 上某个应用的 IPv6 规则没能加上时，放行时先保留这个应用原来的阻断规则（IPv4 也不放行），每 5 秒重试，加上后再放行，概览页会提示。开启全局断网时阻断本机全部 IPv6，例外与全局断网相同（macOS 用 pf 的 `inet6` 规则）。 |
| 检查 IPv6 出口 | 每次检测时 IPv4、IPv6 **分别**检测出口（只走 IPv4、只走 IPv6，同时进行），两个都要在白名单内才放行。常见的情况是 VPN 只接管 IPv4，IPv6 流量仍然从本地网络直连出去。本机没有某个地址族的路由时不需要验证它；有路由却测不到出口（超时等）时按检测失败处理（见「检测失败时」），因为不知道这部分流量从哪里出去。VPN 不支持 IPv6 时建议改用「始终阻断」。 |
| 不处理 | 与旧版本相同。 |

0.9.2 起默认是「始终阻断」（之前是「检查 IPv6 出口」）。已有配置里写明了 `mode` 的，升级后保持不变。

## 防泄露锁（物理网卡锁）

侧边栏 **防泄露锁** 页（配置里是 `[leak_lock]`）。开启后，不管出口 IP 在不在白名单，**物理网卡上始终只放行名单里的地址**，其余流量全部拦掉；VPN / TUN 的虚拟网卡不受影响。Wi-Fi、网线、USB 网卡等有几块锁几块（同时连着 Wi-Fi 和网线时两块都锁），之后出现的网卡也会自动锁住。

与全局断网的区别：全局断网要等检测到「出口 IP 不在白名单」才生效，从 VPN 掉线到规则生效之间有一小段时间差；锁是常驻的规则，VPN 断开、流量改走物理网卡的那一刻就出不去，没有空档。两者可以同时开：锁管物理网卡，全局断网和受控应用的规则管其余网卡（例如 VPN 连上了、但出口 IP 不在白名单的情况）。

开了锁以后，物理网卡只归锁管：

| 物理网卡上的流量 | 处理 |
| --- | --- |
| DHCP / DHCPv6、IPv6 邻居发现与路由通告 | 始终放行，否则网卡拿不到地址 |
| 名单里的远端地址（**放行地址**） | 放行。填 VPN 或代理服务器的 IP；服务器填的是域名时，还要加上用来解析它的 DNS 服务器的 IP |
| 局域网（可选，默认关闭） | 开启后放行私有网段、链路本地和组播地址，例如路由器、打印机、共享文件夹。系统 DNS 是路由器时，域名查询会经路由器发出去 |
| 代理程序自己的连接（可选） | 用 TUN 模式的代理软件时，直连（direct）分流的流量由代理内核自己从物理网卡发出去，要放行内核才出得去：Windows 按程序放行，macOS 按运行它的账户放行，见下面各平台的说明 |
| 其余全部 | 拦掉。全局断网的例外（DNS、例外地址）在物理网卡上不生效；本工具自己的出口 IP 检测也不放行 |

- 锁开着、VPN 没连上时，出口 IP 检测的请求同样出不去，概览页会显示检测失败（按「检测失败时」的设置处理，默认阻断）。这是有意的：不会用真实 IP 去访问检测服务。VPN 连上后检测走 VPN，恢复正常。
- 名单为空时物理网卡上什么都连不出去（VPN 也连不上它的服务器），界面会提醒。
- 需要登录认证的 Wi-Fi（酒店、机场）在锁开着时打不开认证页面，先关掉锁，认证并连上 VPN 后再打开。
- 概览页「保护」里有一行显示锁现在锁住了哪些网卡；规则没装上时显示「没有生效」，后台每 5 秒重试。

### macOS

用 pf 实现，规则和全局断网放在同一个锚点（`com.apple/egress-guard`）里：锁的规则排在最前面，每条都限定在物理网卡上，物理网卡上的流量到这里就有了结果；其他网卡上的流量一条也不匹配，照旧由后面的规则决定。

- **哪些网卡上锁**：名字是 `en` 加数字的网卡都算物理网卡，包括 Wi-Fi、网线、USB / 雷雳网卡、iPhone USB 共享网络、蓝牙共享网络。`en0` 到 `en15` 预先写进规则，之后才插上的网卡一出现就已经锁住；编号更大的网卡出现时自动补上。VPN / TUN（`utun`、`ipsec`、`ppp`）、回环、AirDrop（`awdl`）、虚拟机网桥不锁；带 T2 芯片的 Mac 上连着芯片的内部网卡（触控 ID 靠它工作）自动排除。**防泄露锁** 页的「现在的网卡」会列出哪些上了锁、哪些不受影响。
- **放行代理程序（按账户）**：pf 分不清是哪个程序，只分得清程序以哪个账户运行。TUN 模式的代理软件（sing-box / SFM、mihomo 等）的内核以 root 运行，打开「放行以 root 运行的程序」（配置里 `allow_users = ["root"]`）后，内核按分流规则直连（direct）不受锁限制；你自己打开的应用（浏览器、聊天、下载软件）以登录账户运行，仍然被锁住。代价是其他以 root 运行的系统后台程序（苹果推送、系统更新等）和用 `sudo` 运行的命令在 VPN 断开时也能直接联网。只放行往外发起的 TCP / UDP 连接，别人从物理网卡连进来的照样拦。这些 TCP 连接 pf 不记状态，每个包按账户认（进来的只放行已有连接的回包）：拔网线切到 Wi-Fi、代理内核重启时连接来不及收尾，记下的状态会留 24 小时，之后同一端口的新连接会被当成旧连接、握手包被丢掉（代理内核报 `dial tcp …: i/o timeout`）。0.9.18 及更早的版本有这个问题，0.9.19 起不再记状态，装上锁时也会清掉物理网卡上留下的旧状态。代理服务器的 IP 仍建议填进放行地址（可以从全局断网的例外地址一键导入）：在一台用 SFM 的 Mac 上实测，只靠放行 root（0.9.18）时连代理服务器的新连接约两成会卡住 5 秒，把服务器按地址放行之后一次也没有；按地址放行的规则不认账户、不记状态，最稳。页面上会列出是哪个程序建了现在连着的 VPN 虚拟网卡、它以哪个账户运行；内核以登录账户运行的客户端和你的应用分不开，无法单独放行（页面会标出来）。
- **IPv6**：物理网卡上 IPv6 和 IPv4 一样处理，名单外的一律拦掉（放行地址里可以填 IPv6 地址）。「IPv6」设置为始终阻断时（默认），放行的账户也只放行 IPv4：代理的直连不会用真实的 IPv6 地址出去。
- 被拦的连接立即失败（程序马上得到「连不上」），不会一直等到超时。
- 开锁的那一刻，连着名单里地址的已有连接不受影响（VPN 不会断），其余已有连接的下一个包就被拦；放行账户的已有 TCP 连接也不受影响（0.9.18 及更早的版本会断开重连一次）。
- 退出程序、停止或卸载后台服务时规则清空、锁解除；更新后台服务时有几秒钟没有锁。后台服务异常退出时规则留在 pf 里（继续锁着），重启后接管。开机后到后台服务启动之前没有锁。

### Windows

用 WFP 实现，规则放在单独的子层里，和「按出口 IP 阻断」的规则互不影响：两边各自裁决，任何一边拦下，连接就出不去。所以全局断网的例外（DNS、本工具自身等）穿不过锁，锁的放行也解除不了受控应用的阻断。

- **哪些网卡上锁**：硬件网卡（有线、无线、USB 网卡、手机 USB 共享、移动宽带、蓝牙）一定上锁。虚拟网卡里只有识别为 VPN / TUN 的不上锁（WireGuard、Wintun、TAP、OpenVPN、sing-box / mihomo 的 TUN、系统自带的 VPN 连接等，判断方式与 VPN 守护相同）；其余的也会上锁，包括 Hyper-V / VMware 的虚拟机网卡、网桥、宽带拨号（PPPoE）。新出现的网卡默认就在锁里，VPN 网卡建好后会自动放行（没连上的 VPN 网卡也提前放行）。VPN 网卡被误锁时，把它的名称填到 **设置 → VPN 守护 → 守护的网卡**。**防泄露锁** 页的「现在的网卡」会列出哪些上了锁、哪些不受影响。
- **放行程序**：除了放行地址，还可以按程序放行（`allow_apps`）。用 TUN 模式的代理软件时，把它的内核程序（如 `mihomo.exe`、`sing-box.exe`，不是图形界面的外壳）加为放行程序：只有它能从物理网卡连出去，其他程序都只能走 TUN。这样节点的 IP 不用一个个填，分流规则里的直连（direct）也能正常用：直连的流量是内核程序自己从物理网卡发往各个网站的，只填服务器 IP 的话会被锁拦下。
- 锁同时拦入站和出站连接：别的设备从物理网卡连进来（远程桌面、共享文件夹）也会被拦，除非对方地址在名单里或开了「局域网」。
- 锁开启的那一刻，已经建立的直连连接也会被切断（Windows 会按新规则重新审查已有连接）。
- 只在 Egress Guard 运行期间生效：规则在 WFP 动态会话里，程序退出、崩溃或被结束时由系统自动删除，不会残留。开机后到程序启动之前没有锁。
- 虚拟机、WSL2 经本机转发出去的流量不经过这些规则（与全局断网相同）。

## 连接记录

每次阻断、恢复放行都会记下时间、原因（如「VPN 断开（utun4）」「出口 IP 203.0.113.9 不在白名单内」「IPv6 出口 2001:db8::1 不在白名单内」）和当时的出口 IP，自动泄露测试发现的泄露也会记下。在侧边栏 **连接记录** 页查看，可以按类型筛选、清空。记录保存在配置文件旁的 `connection-log.jsonl`（每行一条 JSON），保留最近 1000 条。macOS 上在 `/Library/Application Support/EgressGuard/connection-log.jsonl`。

## 检查更新

界面启动 20 秒后、之后每天检查一次 GitHub Releases，有新版本时在概览页顶部提示，并发一次系统通知。只提醒，不会自动下载安装：点「下载」打开对应平台的安装包。在 **设置 → 检查更新** 里可以关闭或立即检查。仓库是私有的时候需要填一个只有读取权限的 GitHub 令牌。

发布：合并到 `main` 后，如果 `Cargo.toml` 里的版本还没有发布过，`.github/workflows/release.yml` 会构建 Windows、macOS 两个安装包（`egress-guard-v<版本>-windows.zip`、`-macos.zip`），并创建标签为 `v<版本>` 的 Release。所以发新版本只需要改版本号。发布前会对同一个提交再跑一遍完整的 CI（三个平台），通过后才打包；两个安装包都会解开最终的 zip 再运行一次（版本号、文件齐全、macOS 签名和通用二进制），记录 SHA-256。Release 先建草稿（正文带本次提交的标记），上传后按大小和 SHA-256 逐个核对远端资产，确认标签指向本次提交（没有标签时先绑定到本次提交）后才公开；中途失败时保持草稿，重跑会接着用同一个草稿，已经公开的版本直接跳过。逻辑在 `scripts/release/publish.sh`，CI 用假 gh 测试各种情况（`scripts/release/test-publish.sh`）。手动运行只对 `main` 生效。

系统通知：Windows 用 Toast 通知，程序会在 `HKCU\Software\Classes\AppUserModelId\EgressGuard.App` 登记显示名称和图标。macOS 用系统通知中心，第一次会请求权限；被拒绝时改用 AppleScript 的 `display notification`。

## 命令行版本

```powershell
.\egress-guard.exe check            # 校验配置、检查应用路径（不需要管理员）
.\egress-guard.exe ip               # 检测一次出口 IP（不需要管理员）
.\egress-guard.exe run --dry-run    # 只打印决策，不改动网络（不需要管理员）
.\egress-guard.exe run              # 正式运行，需要管理员终端，Ctrl+C 退出
.\egress-guard.exe leak-test        # DNS / WebRTC 泄露测试（不需要管理员）
```

常用参数：`-c <配置文件路径>`、`--log-level debug`。命令行版本和界面版本使用同一种 `config.toml` 格式，但不要同时运行两者。

如果要让命令行版本开机自启，可以在管理员 PowerShell 中注册计划任务（路径按实际修改）：

```powershell
$exe = "C:\Tools\egress-guard\egress-guard.exe"
$action   = New-ScheduledTaskAction -Execute $exe -Argument "run" -WorkingDirectory (Split-Path $exe)
$trigger  = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "egress-guard-cli" -Action $action -Trigger $trigger -Settings $settings -RunLevel Highest
```

## 配置说明

见 `config.example.toml`，每一项都有注释。要点：

- `apps` 写 exe 完整路径，TOML 里用单引号就不用转义反斜杠。应用文件必须存在（WFP 根据文件路径生成应用 ID）。
- `detect.fail_mode`：检测失败时 `block`（默认）/ `allow` / `keep`，在连续失败 `failure_threshold` 次后生效。
- `detect.services`：任意返回包含 IP 文本的 HTTPS 地址都可以。界面的设置页里可以点上移 / 下移调整顺序、添加删除，点「全部检测」按当前设置向每个服务各查询一次，看返回的 IP 和耗时，再点「按速度排序」把又快又能用的排在前面。IPv6 查询服务（`[ipv6] services`）同样可以添加删除和检测。默认列表从 0.9.10 起不再包含 `4.ipw.cn` / `6.ipw.cn`（ipw.cn 已经没有域名记录）；配置里还是旧的默认列表时会自动换成新的默认列表，改过的列表保持不变。
- `detect.proxy`：通过代理检测出口，默认为空（直连检测），见下面「注意事项」。地址里可以带用户名密码（`http://user:pass@host:port`），这时和 GitHub 令牌一样当作凭据：配置文件只让所有者读写，日志、状态和错误信息里显示为 `***`，macOS 上非管理员账户读到的配置也是 `***`，检测子进程通过管道而不是命令行参数拿到它。
- `[block_all]`：全局断网，界面里在 **全局断网** 页设置。默认放行局域网和 DNS。
- `[leak_lock]`：防泄露锁（物理网卡上始终只放行名单里的地址），界面里在 **防泄露锁** 页设置。默认关闭；这一节全是默认值时保存配置不会写出它。
- `[leak_test]`：泄露测试的可信 DNS 解析器、检测源、STUN 服务器和自动测试，界面里在 **泄露测试** 页设置。
- `[vpn]`：VPN 守护（断开时立即阻断）、守护的网卡、连着 VPN 时的检测间隔。
- `[ipv6]`：IPv6 防护：`block`（始终阻断，默认）/ `check`（检查 IPv6 出口）/ `off`。
- `[update]`：检查新版本。
- 泄露测试、IPv6 查询服务、检查更新这几节写错时，只把写错的那一节改回默认值，其余设置保留（日志里会写明改了哪些）。
- 每次保存、每次成功读取配置后，会在旁边留一份最近有效的副本 `config.toml.last-good`。配置文件损坏或读不了时改用这份副本继续保护，界面概览页会提示；无法解析的原文件另存为 `config.toml.broken`。连副本也没有时：Windows 按默认设置运行（不拦截，概览页提示），macOS 后台服务按默认设置并开启全局断网。
- 时间类设置有上限（检测间隔、VPN 检测间隔最长 7 天，超时最长 600 秒，防抖最长 600000 毫秒，自动泄露测试间隔最长 30 天），超出时按上限处理。

## 注意事项与已知限制

- **分流 VPN / 代理**：工具检测的是"本工具访问 IP 服务时"的出口。若用了按域名/应用分流，受控应用实际出口可能不同，请选择与受控应用走同一路线的 IP 服务。
- 出口 IP 检测**默认不走任何代理**（不读 `HTTP(S)_PROXY`、`ALL_PROXY` 环境变量，也不读系统代理设置），每次都新建连接：放行决定针对的是受控应用的直连流量，测到代理的出口会误放行直连的应用。0.9.0 及以前会读环境变量里的代理。
- 如果受控应用的流量全部经过某个代理，可以在 **设置 → 出口 IP 检测 → 通过代理检测** 里明确填写代理地址（`detect.proxy`，支持 `http://`、`https://`、`socks4://`、`socks5://`），这时测到的是代理的出口。`socks5://` 与 `socks5h://` 一样由代理解析查询服务的域名（本机的 DNS 不参与）；`socks4://` 只能传 IPv4 地址，域名仍在本机解析。只要有受控应用直连，它就会在代理出口在白名单内时被一起放行，所以默认留空。走代理时不看本机路由：IPv4、IPv6（「检测 IPv6 出口」时）都要经代理测到出口，代理没有 IPv6 出口时按检测失败处理。开启全局断网时，要把代理程序加入例外程序（macOS 上把代理连接的远端服务器加入例外地址），否则断网后代理也连不出去，检测会一直失败、无法自动恢复。泄露测试始终直连，不受这个设置影响。
- 阻断同样会切断受控应用到本机（127.0.0.1）的连接，例如连接本地代理端口。
- 动态会话意味着**结束本进程即解除阻断**。如果需要"即使工具被关掉也保持阻断"，需要改为持久化规则（后续可选）。
- 主动断开已有连接只支持 IPv4 TCP（Windows API 限制）；其他已有流量依赖 WFP 在过滤器变更后的重新授权。
- **全局断网**期间 VPN 想要重连，需要把 VPN 客户端加入例外程序；WireGuard 等由系统内核发包的 VPN 按程序放行无效，需要把 VPN 服务器 IP 加入例外地址。白名单为空时开启全局断网，本机会一直断网直到退出程序。
- 全局断网放行 DNS 时，域名查询本身仍可能经非白名单出口发出；对此敏感可以关闭，但本工具的出口 IP 检测也需要 DNS，关闭后可能一直无法恢复（除非 DNS 走局域网）。
- 同一时间只能运行一个实例（固定子层 GUID，第二个实例会提示已存在）。
- 界面保存配置时会重写 `config.toml`，手写的注释不会保留。
- 子进程识别靠每 2 秒一次的进程快照：新出现的子进程在被识别前（约 2 秒内）可能已发出少量连接。识别结果会被记住，之后再启动就从第一刻起被阻断；对安全要求高的应用可以再开启"阻断所在目录的全部程序"，提前覆盖尚未运行的辅助程序。
- 阻断按程序路径生效：一个程序被识别为子进程后，无论从哪里启动都会被阻断。受控应用里点开网页链接时，浏览器可能由它启动，所以识别到常见浏览器（Chrome、Edge、Firefox、Safari、360、QQ 浏览器等）时不自动加入，而是发一条通知，并在"受控应用"页列为待确认：点"一并阻断"或"不阻断"（加入已忽略）后不再询问；清空子进程识别记录后会重新询问。确认之前，浏览器和从浏览器里打开的程序都不阻断。嵌入式网页组件（例如 msedgewebview2.exe）属于受控应用自己的联网，照常识别。
- 其他本不想阻断的程序被识别为子进程时，在"受控应用"页点"忽略"即可。

## macOS 版

macOS 版与 Windows 版共用同一套检测、决策逻辑和界面（苹果风格侧边栏、浅色/深色、克制动效），配置格式相同。差别在拦截方式：

| | Windows | macOS |
| --- | --- | --- |
| 拦截机制 | WFP（按应用 ID） | 全局断网：pf 防火墙；按应用断网：网络扩展（内容过滤） |
| 按应用断网 | ✅ | ⚠️ 已实现，但需要 Developer ID 签名版本才能启用（见下方说明） |
| 全局断网 | ✅ | ✅ 局域网、DNS、DHCP、IPv6 邻居发现、例外地址照常放行 |
| 例外程序（如 VPN 客户端） | ✅ | ❌ 请把 VPN 服务器 IP 填到「例外地址」 |
| 权限 | 界面以管理员身份运行 | 界面以普通用户运行；拦截由 root 后台服务（launchd）负责 |
| 托盘 | 系统托盘 | 菜单栏图标（不占程序坞） |
| 开机自启 | 任务计划程序 | 后台服务开机即保护 + 登录后在菜单栏显示 |
| 需要签名吗 | 不需要 | 全局断网不需要（ad-hoc 签名即可运行）；按应用断网需要 |

<p>
  <img src="docs/macos-blocked-light.png" width="49%" alt="macOS 概览：出口 IP 不在白名单，全部网络已阻断">
  <img src="docs/macos-allowed-dark.png" width="49%" alt="macOS 概览（深色）：出口 IP 命中白名单，已放行">
</p>
<p>
  <img src="docs/macos-network-light.png" width="49%" alt="macOS 全局断网设置页">
  <img src="docs/macos-setup-light.png" width="49%" alt="首次打开：安装后台服务">
</p>

以上截图来自 GitHub Actions 的 macOS 虚拟机，CI 每次都会真实安装后台服务并验证断网与恢复。菜单栏图标：<img src="docs/macos-menubar.png" height="22" alt="菜单栏中的红色盾牌图标">

### 按应用断网（网络扩展）

pf 只认地址、端口和用户，分不清是哪个应用发出的连接。macOS 上能按应用拦截的官方机制是 **Network Extension 内容过滤（NEFilterDataProvider 系统扩展）**，Little Snitch、LuLu 都用它。0.7.0 起 .app 里带有这样一个网络扩展：后台服务把「是否阻断 + 受控应用列表（含自动识别的子进程）」推送给它，它对受控应用的连接逐个放行或丢弃。

**但 macOS 只加载用付费 Apple Developer ID 签名、带描述文件并经过公证的网络扩展。** 发布的 zip 没有签名，「受控应用」页会说明这一点，点「仍要尝试启用」会显示系统拒绝的原因；在那之前请用「全局断网」。也就是说，**公开发布的 macOS 安装包里，按应用断网和按应用的「始终阻断 IPv6」都不可用**，只有 pf 全局断网（以及全局断网下的 IPv6 规则）生效。拿到开发者账号后怎么签名、用户怎么启用、以及第一次在真机上需要验证什么，见 [docs/macos-network-extension.md](docs/macos-network-extension.md)。

<p>
  <img src="docs/macos-apps-unsigned-light.png" width="49%" alt="macOS 受控应用页：未签名版本的说明">
  <img src="docs/macos-apps-connected-light.png" width="49%" alt="macOS 受控应用页：网络扩展已连接（CI 中用测试客户端模拟）">
</p>

右图来自 CI：没有签名的扩展无法真正加载，图中「已连接」的是用扩展里同一份通信代码写的测试客户端，用来验证后台服务与扩展之间的协议。

### 安装与使用

1. 下载 `egress-guard-<版本>-macos.zip`，解压后把 **Egress Guard.app** 拖到「应用程序」文件夹（Apple 芯片和 Intel 都可以用）。
2. 第一次打开：因为没有 Apple 公证，系统会提示"无法验证开发者"。在 Finder 里右键 → 打开；macOS 15 起需要到「系统设置 → 隐私与安全性」底部点"仍要打开"。也可以在终端执行 `xattr -dr com.apple.quarantine "/Applications/Egress Guard.app"`。
3. 概览页点 **安装后台服务…**，输入一次管理员密码。之后修改设置、开机自启都不再需要密码（修改设置要求当前用户是管理员）。
4. **出口 IP 白名单** 页添加当前出口 IP；**全局断网** 页打开"不在白名单时切断全部网络"，按需保留局域网、DNS，并把 VPN 服务器地址加入例外地址。底部点"保存并应用"。

菜单栏图标颜色与 Windows 托盘相同：绿色放行，红色阻断，灰色检测中/未连接，黄色表示规则没有真正生效（模拟模式，或者全局断网没开、出口 IP 不在白名单也不会断网）。点关闭按钮只是隐藏窗口；菜单栏图标里选「退出并解除阻断」会让后台服务移除全部规则并停止，下次打开界面时服务会自动重新启动。

**更新到新版本**不需要先卸载后台服务：菜单栏图标里选「退出并解除阻断」，把新的 Egress Guard.app 拖进「应用程序」替换旧的，再打开。界面发现后台服务的版本和自己不一样时，概览页顶部会出现「后台服务需要更新」，点 **更新后台服务…** 输入一次密码即可；白名单、受控应用等配置和「开机自动启动」设置都会保留。

### macOS 工作原理

| 部分 | 实现 |
| --- | --- |
| 后台服务 | `/Library/LaunchDaemons/com.egressguard.daemon.plist`，以 root 运行 `/Library/Application Support/EgressGuard/bin/egress-guard daemon`（安装时从 .app 里复制，移动或删除 .app 不影响已安装的服务）。配置在同目录的 `config.toml`，日志在 `/Library/Logs/egress-guard.log`（服务重启时上一次的日志改名为 `egress-guard.log.1` 保留一份）。 |
| 界面通信 | launchd 创建的本地套接字 `/var/run/egress-guard.sock`，每行一个 JSON。界面连接时服务按需启动；只读请求所有用户可用，修改设置只接受 root 和管理员组。 |
| 按应用断网 | 网络扩展（`com.egressguard.app.filter`，root）连接上面的套接字接收规则，逐个连接放行或丢弃，详见 [docs/macos-network-extension.md](docs/macos-network-extension.md)。服务运行期间存在 `/var/run/egress-guard.running`，扩展只在它存在时连接，避免「退出」后被扩展重新拉起。 |
| 全局断网 | 规则装入 `com.apple/egress-guard` 子锚点（系统默认的 `/etc/pf.conf` 已经引用 `com.apple/*`，不修改系统文件）。阻断时用 `pfctl -E` 取得启用令牌，放行时 `pfctl -X` 归还，不影响 pf 原本是否开启。同一时间只有一个实例管理这个锚点（锁文件 `/var/run/egress-guard.pf.lock`），后台服务运行时再用 sudo 运行命令行版本会直接报错。pf 主规则集已被其他防火墙软件或自定义规则替换、不再引用 `com.apple/*` 时，不会重新加载 `/etc/pf.conf` 覆盖它，而是报错说明。 |
| 断网期间检测出口 IP | 检测在以 `nobody` 身份运行的子进程里进行，pf 规则按套接字所属用户（`user nobody`）放行它，而不是放行全部 root 进程。 |
| 已有连接 | 例外规则不建立状态，兜底规则直接丢弃，所以开始阻断前已经建立的连接在下一个数据包就会被拦截，同时局域网等例外连接不受影响。 |
| 网络变化 | 监听路由套接字（地址增删、网卡状态、非主机路由变化），忽略 AirDrop 等频繁开关的 awdl/llw 接口；之后与 Windows 一样比较网络状态，真的变了才先阻断、防抖后重新检测。 |
| 异常退出 | pf 规则不会随进程消失：服务崩溃时 launchd 会重启它。启动时不清空残留规则，按配置（默认先阻断）第一次装入规则时直接替换，中间没有放行空档。紧急情况下可以执行 `sudo "/Applications/Egress Guard.app/Contents/MacOS/egress-guard" unblock`（后台服务还在运行时，它每 15 秒自检一次规则，最迟那时会重新装上；要持续解除请停止或卸载服务）。 |

命令行（在 `Egress Guard.app/Contents/MacOS/` 里）：

```bash
egress-guard status              # 后台服务状态（JSON）
egress-guard apply my.toml       # 把配置交给后台服务，立即生效
egress-guard check-now           # 立即检测出口 IP
egress-guard stop                # 移除全部规则并停止服务
sudo egress-guard service install    # 安装 / 更新后台服务
sudo egress-guard service uninstall  # 卸载（保留配置）
sudo egress-guard unblock        # 紧急恢复：清空 pf 规则（服务还在运行时 15 秒内会重新装上）
```

卸载：设置页"后台服务 → 卸载…"，输入管理员密码。它会停止后台服务、移除全部 pf 规则、删除 `/Library/LaunchDaemons/com.egressguard.daemon.plist` 和服务程序，并关闭登录时自动打开，网络立即恢复原样；之后把 .app 拖进废纸篓即可。配置文件会保留在 `/Library/Application Support/EgressGuard`，重新安装后沿用；不需要的话可以手动删除这个文件夹和日志 `/Library/Logs/egress-guard*.log`。没有界面时也可以在终端执行 `sudo "/Applications/Egress Guard.app/Contents/MacOS/egress-guard" service uninstall`。

## 从源码构建

```powershell
# Windows 上（需要 Rust 工具链，MSVC 或 GNU 均可）
cargo build --release
# 产物：target\release\egress-guard.exe 和 egress-guard-gui.exe
```

在 Linux 上交叉编译：

```bash
rustup target add x86_64-pc-windows-gnu
sudo apt install gcc-mingw-w64-x86-64
cargo build --release --target x86_64-pc-windows-gnu
```

macOS（需要 Xcode 命令行工具和 Rust）：

```bash
scripts/macos/bundle.sh              # 本机架构，生成 target/macos/Egress Guard.app 和 zip（含网络扩展，ad-hoc 签名）
scripts/macos/bundle.sh --universal  # Apple 芯片 + Intel 通用版本
```

单元测试（白名单匹配、IP 解析、决策逻辑、pf 规则生成、本地通信协议）可在任意平台运行：`cargo test`。

CI（`.github/workflows/ci.yml`）在 Linux、Windows、macOS 上测试和构建；macOS 任务还会编译网络扩展、运行它的 Swift 单元测试，并在 GitHub 的 Mac 虚拟机上安装后台服务，实际验证全局断网、例外地址、白名单放行、退出恢复，以及后台服务向网络扩展推送规则的协议（`scripts/macos/ci-e2e.sh`）。

## 代码结构

```
src/
  bin/cli.rs        命令行入口（macOS 上也是后台服务和管理工具）
  bin/gui.rs        界面入口（单实例、--minimized）
  engine.rs         后台引擎线程：定时检测、网络变化、配置热更新、退出
  daemon.rs         后台服务：运行引擎 + 本地套接字（macOS）
  ipc.rs            界面、网络扩展与后台服务的通信协议（JSON 行）
  filterfeed.rs     推送给 macOS 网络扩展的按应用阻断规则
  netext.rs         界面调用的网络扩展安装/开关（macOS，Swift 桥接）
  pfrules.rs        pf 规则文本生成（与平台无关，可测试）
  config.rs         TOML 配置解析/保存、白名单（IP/CIDR）匹配
  egress.rs         公网出口 IP 查询（ureq + 系统 TLS），可以只走 IPv6
  vpn.rs            VPN 网卡识别与断线检查
  eventlog.rs       连接记录（阻断、放行、泄露，JSON 行文件）
  update.rs         检查 GitHub Releases 上的新版本
  leaktest/         泄露测试：判定逻辑（mod.rs）、DNS（dns.rs）、WebRTC（webrtc.rs）、STUN 客户端（stun.rs）、网卡地址（ifaces.rs）
  controller.rs     阻断/放行决策逻辑，Firewall 抽象，dry-run 后端
  blockall.rs       全局断网的例外规则（局域网网段、DNS、DHCP 端口）
  leaklock.rs       防泄露锁（物理网卡锁）两个平台共用的部分：策略、状态
  discovery.rs      子进程 / 同目录关联程序识别
  logbuf.rs         日志（stderr / 文件 / 界面）
  gui/mod.rs        界面页面（eframe/egui）
  gui/leak.rs       「泄露测试」页
  gui/lock.rs       「防泄露锁」页
  gui/auto.rs       界面的后台任务：自动泄露测试、检查更新
  gui/notify.rs     系统通知（Windows Toast、macOS 通知中心）
  gui/backend.rs    界面背后的引擎：本进程（Windows）或后台服务（macOS）
  gui/theme.rs      苹果风格配色、样式和自绘控件（开关、分段控件、卡片、图标）
  gui/tray.rs       系统托盘（独立消息循环线程）
  gui/tray_mac.rs   macOS 菜单栏图标
  gui/icons.rs      运行时绘制的状态图标
  win/wfp.rs        WFP 动态会话、子层、按应用 ID 的阻断过滤器、全局断网规则
  win/netwatch.rs   网卡/地址/路由变化监听
  netstate.rs       网络状态快照（网卡地址、路由表、去公网的源地址）：判断系统通知是不是真的变了
  win/tcpkill.rs    断开已有的 IPv4 TCP 连接
  win/procs.rs      进程枚举
  win/autostart.rs  任务计划程序开机自启
  mac/firewall.rs   macOS 拦截后端：pf（全局断网）+ 网络扩展（按应用）
  mac/pf.rs         pf 锚点规则、启用令牌；防泄露锁覆盖的网卡、放行的账户
  mac/service.rs    launchd 后台服务安装/卸载、登录项、管理员授权
  mac/netwatch.rs   路由套接字监听网络变化
  mac/procs.rs      进程枚举（libproc），查是哪个程序建了 utun 虚拟网卡
macos/FilterExtension/  网络扩展（Swift，NEFilterDataProvider）、Info.plist、权限
macos/Shared/       网络扩展与测试共用：规则匹配、连接后台服务
macos/Bridge/       界面调用的网络扩展管理和系统通知（Swift，编译为静态库）
macos/Tests/        Swift 单元测试与协议测试客户端
assets/             exe 图标、界面程序清单（requireAdministrator）
scripts/macos/      .app 打包、Info.plist、CI 端到端测试
```

在 Linux 上可以预览界面布局（没有托盘和 WFP，会进入模拟模式）：`cargo run --bin egress-guard-gui -- config.toml`。
