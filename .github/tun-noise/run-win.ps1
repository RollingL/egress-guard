# Windows：无 TUN → sing-box TUN → mihomo TUN，各阶段持续访问网站，记录 IP Helper 通知
$ErrorActionPreference = 'Continue'
$H = $PSScriptRoot
$D = Join-Path $env:RUNNER_TEMP 'tn'
New-Item -ItemType Directory -Force "$D\mh" | Out-Null
function Mark($n) { Add-Content -Encoding utf8 "$D\phases.txt" (('{0:F3} ' -f ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0)) + $n); Write-Host "== $n" }
function Traffic($sec) {
  $end = (Get-Date).AddSeconds($sec)
  while ((Get-Date) -lt $end) {
    foreach ($u in 'https://example.com', 'https://www.microsoft.com', 'https://api.ipify.org', 'https://www.cloudflare.com', 'https://github.com', 'https://4.ipw.cn') {
      curl.exe -s -m 5 -o NUL $u
    }
    Start-Sleep 1
  }
}
function IfMap() {
  Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { "{0}`t{1}`t{2}" -f $_.ifIndex, $_.Name, $_.InterfaceDescription } | Add-Content -Encoding utf8 "$D\ifmap.txt"
  Get-NetIPInterface -ErrorAction SilentlyContinue | ForEach-Object { "{0}`t{1}" -f $_.ifIndex, $_.InterfaceAlias } | Add-Content -Encoding utf8 "$D\ifmap.txt"
}
function Show($n) {
  Write-Host "--- 网卡 / 路由（$n）"
  Get-NetAdapter | Format-Table ifIndex, Name, InterfaceDescription, Status -AutoSize | Out-String | Write-Host
  Find-NetRoute -RemoteIPAddress 1.1.1.1 -ErrorAction SilentlyContinue | Select-Object -Last 1 | Format-List InterfaceAlias, NextHop, DestinationPrefix | Out-String | Write-Host
  Write-Host ("出口：" + (curl.exe -s -m 5 https://api.ipify.org))
  IfMap
}
IfMap
$mon = Start-Process pwsh -ArgumentList '-NoProfile', '-File', "$H\monitor.ps1", '-Out', "$D\events.tsv", '-Seconds', '1200' -PassThru -WindowStyle Hidden
Start-Sleep 8
Mark '1-无TUN'; Show '无TUN'; Traffic 60
Mark '2-sing-box启动'; $sb = Start-Process "$D\sb\sing-box.exe" -ArgumentList 'run', '-c', "$H\singbox.json" -RedirectStandardError "$D\sb.log" -RedirectStandardOutput "$D\sb.out" -PassThru -WindowStyle Hidden; Start-Sleep 15
Mark '3-sing-box稳定运行'; Show 'sing-box'; Traffic 150
Mark '4-sing-box停止'; Stop-Process -Id $sb.Id -Force; Start-Sleep 15
if (Test-Path "$D\mihomo.exe") {
  Copy-Item "$H\mihomo.yaml" "$D\mh\config.yaml"
  Mark '5-mihomo启动'; $mh = Start-Process "$D\mihomo.exe" -ArgumentList '-d', "$D\mh" -RedirectStandardError "$D\mh.log" -RedirectStandardOutput "$D\mh.out" -PassThru -WindowStyle Hidden; Start-Sleep 20
  Mark '6-mihomo稳定运行'; Show 'mihomo'; Traffic 150
  Mark '7-mihomo停止'; Stop-Process -Id $mh.Id -Force; Start-Sleep 15
}
Mark '结束'
Stop-Process -Id $mon.Id -Force -ErrorAction SilentlyContinue
Write-Host '--- sing-box 日志'; Get-Content "$D\sb.log", "$D\sb.out" -Tail 20 -ErrorAction SilentlyContinue
Write-Host '--- mihomo 日志'; Get-Content "$D\mh.log", "$D\mh.out" -Tail 20 -ErrorAction SilentlyContinue
Write-Host ("通知记录行数：" + (Get-Content "$D\events.tsv" -ErrorAction SilentlyContinue | Measure-Object).Count)
python "$H\summary.py" win "$D\events.tsv" "$D\phases.txt" "$D\ifmap.txt"
