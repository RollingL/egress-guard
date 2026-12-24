# 在 GitHub 的 Windows 虚拟机上真的做「一键更新」：同一份代码编译一个版本号更小的「旧版本」装好、运行，
# 由它从假的 GitHub 发布页（fake-github.py）更新到这次构建的版本。
#
#   1. 新版本是坏的（一启动就退出）：换回原来的文件，旧版本继续运行；
#   2. 从计划任务启动（和开机自启一样）、收在托盘里，下载中途断开：接着下载，更新后旧进程退出，新进程留下来；
#   3. 用上一个发布的安装包再做一遍 2（给了 -Published 时）：用户电脑上的旧版本要能更新到这次的版本。
#
# 整个过程中有一个受控应用（小程序 probe.exe）不停地尝试联网，一次都不能连上：更新期间不能断保护。
#
# 会改 hosts、往系统里加一个自签的根证书（结束时去掉），所以只在 CI 的一次性虚拟机上运行。
#   scripts\ci\update-windows.ps1 -New target\release -Mesa <放着 Mesa 软件渲染 DLL 的文件夹> -Shots <截图放哪里> [-Published <zip>]
param(
  [Parameter(Mandatory)] [string] $New,
  [Parameter(Mandatory)] [string] $Mesa,
  [Parameter(Mandatory)] [string] $Shots,
  [string] $Published
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($env:GITHUB_ACTIONS -ne 'true') { throw '这个测试会改 hosts、安装根证书，只在 CI 的虚拟机上运行' }

$repo = 'RollingL/egress-guard'
$old = '0.9.1'
$version = [regex]::Match((Get-Content -Raw Cargo.toml), '(?m)^version = "(.+?)"').Groups[1].Value
$work = Join-Path $env:RUNNER_TEMP 'update-test'
# 带空格和中文的位置：新版本的启动参数里有配置文件的路径
$install = Join-Path $work '我的 程序'
$gui = Join-Path $install 'egress-guard-gui.exe'
$log = Join-Path $install 'egress-guard.log'
$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
$failed = $false

function Step($text) { "`n==== $text ====" }
function Check([bool] $ok, $text) {
  if ($ok) { "OK：$text" } else { "::error::$text"; $script:failed = $true }
}
function Wait-Until($seconds, [scriptblock] $done) {
  $until = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $until) {
    if (& $done) { return $true }
    Start-Sleep -Milliseconds 200
  }
  $false
}
# 日志由另一个进程写着：允许它继续写
function Read-Log {
  if (-not (Test-Path $log)) { return '' }
  $s = [IO.File]::Open($log, 'Open', 'Read', 'ReadWrite, Delete')
  try { [IO.StreamReader]::new($s).ReadToEnd() } finally { $s.Dispose() }
}
# 受控应用现在被拦着吗（probe.txt 只在结果变了时加一行）
function Read-Probe { @(Get-Content "$work\probe.txt" -ErrorAction SilentlyContinue) }
function Test-Probe($result) { (Read-Probe | Select-Object -Last 1) -match " $result " }
function Get-Gui { @(Get-CimInstance Win32_Process -Filter "Name = 'egress-guard-gui.exe'") }
function Get-Sha($path) { (Get-FileHash -Algorithm SHA256 $path).Hash }
function Save-Screen($name) {
  $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
  $bmp = [System.Drawing.Bitmap]::new($b.Width, $b.Height)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen(0, 0, 0, 0, $bmp.Size)
  $bmp.Save((Join-Path $Shots "$name.png"), [System.Drawing.Imaging.ImageFormat]::Png)
  $g.Dispose(); $bmp.Dispose()
}
Add-Type -AssemblyName System.Drawing, System.Windows.Forms

Step "编译旧版本 $old"
New-Item -ItemType Directory -Force $work, $install, $Shots | Out-Null
$src = Join-Path $work 'src'
git worktree add --quiet --detach $src HEAD
$toml = Join-Path $src 'Cargo.toml'
[IO.File]::WriteAllText($toml, ([regex]'(?m)^version = ".+?"').Replace([IO.File]::ReadAllText($toml), "version = `"$old`"", 1))
$env:CARGO_TARGET_DIR = Join-Path (Get-Location) 'target'
Push-Location $src
cargo build --bins
if ($LASTEXITCODE -ne 0) { throw '旧版本编译失败' }
Pop-Location
Remove-Item Env:CARGO_TARGET_DIR
$bin = Join-Path $work 'old'
New-Item -ItemType Directory -Force $bin | Out-Null
Copy-Item target\debug\egress-guard.exe, target\debug\egress-guard-gui.exe $bin

Step '安装包'
# 和发布时一样打包
$zip = Join-Path $work "egress-guard-v$version-windows.zip"
Compress-Archive -Force -Path "$New\egress-guard.exe", "$New\egress-guard-gui.exe", config.example.toml, README.md -DestinationPath $zip
# 坏的新版本：界面程序换成系统自带的 where.exe（不认识参数，马上退出）
$bad = Join-Path $work 'bad'
New-Item -ItemType Directory -Force $bad | Out-Null
Copy-Item "$New\egress-guard.exe", config.example.toml, README.md $bad
Copy-Item "$env:SystemRoot\System32\where.exe" "$bad\egress-guard-gui.exe"
$badZip = Join-Path $work 'broken-windows.zip'
Compress-Archive -Force -Path "$bad\*" -DestinationPath $badZip
Get-Item $zip, $badZip | Format-Table Name, Length

Step '受控应用 probe.exe：不停地尝试联网'
$probe = Join-Path $work 'probe.exe'
@'
using System; using System.IO; using System.Net; using System.Net.Sockets; using System.Threading;
static class Probe {
  // 参数：输出文件、停止文件。结果变了才写一行：时间、结果
  static void Main(string[] a) {
    using (var w = new StreamWriter(a[0]) { AutoFlush = true }) {
      string last = null; long n = 0;
      while (!File.Exists(a[1])) {
        string now = Connect(); n++;
        if (now != last) { w.WriteLine(DateTime.Now.ToString("HH:mm:ss.fff") + " " + now + " " + n); last = now; }
        Thread.Sleep(2);
      }
      w.WriteLine(DateTime.Now.ToString("HH:mm:ss.fff") + " end " + n);
    }
  }
  static string Connect() {
    using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)) {
      try {
        var r = s.BeginConnect(IPAddress.Parse("1.1.1.1"), 443, null, null);
        if (!r.AsyncWaitHandle.WaitOne(3000)) return "timeout";
        s.EndConnect(r); return "connected";
      } catch (SocketException e) { return e.SocketErrorCode == SocketError.AccessDenied ? "blocked" : "error:" + e.SocketErrorCode; }
    }
  }
}
'@ | Set-Content -Encoding utf8 "$work\probe.cs"
& "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /optimize "/out:$probe" "$work\probe.cs"
if (-not (Test-Path $probe)) { throw 'probe.exe 没有编译出来' }

function Install-Old($from) {
  Get-ChildItem $install -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
  Copy-Item "$from\*.exe" $install
  Copy-Item "$Mesa\*.dll" $install
  # 说明是上一个版本的；示例配置被用户拿去改过
  ((Get-Content -TotalCount 1 README.md), '旧的说明') | Set-Content -Encoding utf8 "$install\README.md"
  '# 我自己的笔记' | Set-Content -Encoding utf8 "$install\config.example.toml"
  @"
# 白名单里没有本机的出口：受控应用一直被阻断
whitelist = ["192.0.2.1"]
apps = ['$probe']
[detect]
interval_secs = 10
"@ | Set-Content -Encoding utf8 "$install\config.toml"
}

$script:server = $null
function Start-GitHub($package, [string[]] $extra) {
  if ($script:server) { Stop-Process -Id $script:server.Id -Force }
  Remove-Item "$work\github\ready", "$work\github\access.log" -ErrorAction SilentlyContinue
  $script:server = Start-Process python -PassThru -NoNewWindow -ArgumentList (@('scripts\ci\fake-github.py', "$work\github", $repo, $version, $package) + $extra)
  if (-not (Wait-Until 30 { Test-Path "$work\github\ready" })) { throw '假的 GitHub 没有启动' }
}

# 装好 $from 里的旧版本（版本号 $fromVersion），让它更新到这次构建的版本
function Test-Update($from, $fromVersion) {
  Step "从计划任务启动、收在托盘里，下载中途断开：$fromVersion 更新到 $version"
  Install-Old $from
  $size = (Get-Item $zip).Length
  Start-GitHub $zip @('--rate', '4000000', '--cut', [int] ($size * 0.4), '--cut', [int] ($size * 0.2))
  # 计划任务不继承这里的环境变量
  [Environment]::SetEnvironmentVariable('GALLIUM_DRIVER', 'llvmpipe', 'User')
  $task = @{
    TaskName  = 'egress-guard-update-test'
    Action    = New-ScheduledTaskAction -Execute $gui -Argument '--minimized --update'
    Principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
    Settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0
  }
  Register-ScheduledTask @task -Force | Out-Null
  Start-ScheduledTask $task.TaskName
  Check (Wait-Until 30 { (Get-Gui).Count -eq 1 }) '计划任务启动了旧版本'
  $before = (Get-Gui)[0].ProcessId
  Check (Wait-Until 30 { Test-Probe blocked }) '旧版本拦住了 probe.exe'
  $mark = (Read-Probe).Count
  Check (Wait-Until 120 { (Read-Log) -match "已从 $([regex]::Escape($fromVersion)) 更新到 $([regex]::Escape($version))" }) '新版本接替了旧版本'
  Check (Wait-Until 20 { -not (Get-Process -Id $before -ErrorAction SilentlyContinue) }) '旧进程退出了'
  Check (Wait-Until 40 { -not (Test-Path "$install\.egress-guard-update") }) '临时文件夹已删除'
  # 计划任务的主进程退出之后，新版本不能跟着被结束
  Start-Sleep 5
  $running = Get-Gui
  $running | Format-List ProcessId, ParentProcessId, CommandLine
  Check ($running.Count -eq 1 -and $running[0].ProcessId -ne $before -and $running[0].CommandLine -match '--handover') '只剩新进程在运行'
  "计划任务的状态：$((Get-ScheduledTask $task.TaskName).State)"
  Check ((Get-Sha $gui) -eq (Get-Sha "$New\egress-guard-gui.exe")) '界面程序是新版本'
  Check ((Get-Sha "$install\egress-guard.exe") -eq (Get-Sha "$New\egress-guard.exe")) '命令行程序是新版本'
  Check ((Get-Sha "$install\README.md") -eq (Get-Sha README.md)) '说明换成了新的'
  Check ((Get-Content "$install\config.example.toml") -eq '# 我自己的笔记') '用户改过的示例配置没有动'
  Check ((Get-Content -Raw "$install\config.toml") -match '192\.0\.2\.1') '配置没有动'
  Get-Content "$work\github\access.log"
  $ranges = @(Select-String -Path "$work\github\access.log" -Pattern 'start=[1-9]\d* status=206')
  Check ($ranges.Count -eq 2) '断开两次，两次都是接着下载'
  # 再启动一次：把正在运行的新版本的窗口调出来
  Start-Process $gui
  Start-Sleep 4
  Save-Screen "update-done-$fromVersion"
  Check ((Get-Gui).Count -eq 1) '再次启动时只调出已有的窗口'
  Read-Log
  Read-Probe
  Check (-not ((Read-Probe | Select-Object -Skip $mark) -match ' connected ')) '整个更新期间 probe.exe 一次也没有连上'
  Get-Gui | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
  Check (Wait-Until 20 { Test-Probe connected }) '新版本被结束后 probe.exe 又能联网'
}

$hostsBefore = [IO.File]::ReadAllBytes($hosts)
$cert = $null
$prober = $null
try {
  Step '假的 GitHub'
  Start-GitHub $badZip @('--rate', '20000000')
  $cert = Import-Certificate -FilePath "$work\github\ca.pem" -CertStoreLocation Cert:\LocalMachine\Root
  Add-Content $hosts "`r`n127.0.0.1 api.github.com github.com release-assets.githubusercontent.com"
  ipconfig /flushdns | Out-Null
  (Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest").tag_name

  Install-Old $bin
  $prober = Start-Process $probe -PassThru -NoNewWindow -ArgumentList "`"$work\probe.txt`"", "`"$work\probe.stop`""
  Check (Wait-Until 20 { Test-Probe connected }) '运行之前 probe.exe 能联网'

  Step "新版本是坏的：换回来，$old 继续运行"
  $env:GALLIUM_DRIVER = 'llvmpipe'
  $a = Start-Process $gui -PassThru -ArgumentList '--update'
  Check (Wait-Until 30 { Test-Probe blocked }) '旧版本拦住了 probe.exe'
  $mark = (Read-Probe).Count
  Check (Wait-Until 90 { (Read-Log) -match '没能更新到' }) '报告了更新失败'
  Start-Sleep 2
  Save-Screen 'update-failed'
  $running = Get-Gui
  Check ($running.Count -eq 1 -and $running[0].ProcessId -eq $a.Id) '旧进程还在运行，没有多出别的'
  Check ((Get-Sha $gui) -eq (Get-Sha "$bin\egress-guard-gui.exe")) '界面程序换回了旧版本'
  Check ((Get-Sha "$install\egress-guard.exe") -eq (Get-Sha "$bin\egress-guard.exe")) '命令行程序换回了旧版本'
  Check (-not (Test-Path "$install\.egress-guard-update")) '临时文件夹已删除'
  Check (-not ((Read-Probe | Select-Object -Skip $mark) -match ' connected ')) '更新和恢复期间 probe.exe 一次也没有连上'
  Stop-Process -Id $a.Id -Force
  Read-Log
  Check (Wait-Until 20 { Test-Probe connected }) '界面被结束后 probe.exe 又能联网（说明之前确实是被它拦着）'

  Test-Update $bin $old
  if ($Published) {
    $dir = Join-Path $work 'published'
    Expand-Archive $Published -DestinationPath $dir -Force
    $v = [regex]::Match((& "$dir\egress-guard.exe" --version), '[\d.]+').Value
    Test-Update $dir $v
  }
} finally {
  Set-Content "$work\probe.stop" ''
  Get-Gui | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Unregister-ScheduledTask 'egress-guard-update-test' -Confirm:$false -ErrorAction SilentlyContinue
  if ($prober) { $prober.WaitForExit(10000) | Out-Null }
  if ($script:server) { Stop-Process -Id $script:server.Id -Force -ErrorAction SilentlyContinue }
  [IO.File]::WriteAllBytes($hosts, $hostsBefore)
  ipconfig /flushdns | Out-Null
  if ($cert) { Remove-Item "Cert:\LocalMachine\Root\$($cert.Thumbprint)" }
  git worktree remove --force $src
}
if ($failed) { exit 1 }
