param([string]$Out, [int]$Seconds)
Add-Type -TypeDefinition (Get-Content -Raw (Join-Path $PSScriptRoot 'NetMon.cs'))
[NetMon]::Start($Out)
Start-Sleep -Seconds $Seconds
