#requires -Version 5.1
<#
.SYNOPSIS
    一键编译 Snort 中文控制面板。
.DESCRIPTION
    使用 Windows 自带的 .NET Framework C# 编译器编译 src\SnortChsPanel.cs，
    输出到 dist\SnortChsPanel.exe。无需安装 Visual Studio。
.EXAMPLE
    .\build.ps1
#>
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Definition
$src  = Join-Path $root 'src\SnortChsPanel.cs'
$sources = @(Get-ChildItem -LiteralPath (Join-Path $root 'src') -Filter *.cs | ForEach-Object { $_.FullName })
$distDir = Join-Path $root 'dist'
$out  = Join-Path $distDir 'SnortChsPanel.exe'

if (-not (Test-Path -LiteralPath $src)) { throw "找不到源码：$src" }
if (-not (Test-Path -LiteralPath $distDir)) { New-Item -ItemType Directory -Path $distDir | Out-Null }

$candidates = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe"
)
$csc = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $csc) { throw "未找到 csc.exe，请确认系统已启用 .NET Framework 4.x" }

Write-Host "编译器: $csc" -ForegroundColor DarkGray
Write-Host "源码  : $($sources.Count) 个文件（src\*.cs）" -ForegroundColor DarkGray

# 可选：把原版 Snort 包与 Npcap 安装程序内嵌进面板，实现「安装器 + 面板」单文件
$assetZip   = Join-Path $root 'assets\snort.zip'
$assetNpcap = Join-Path $root 'assets\npcap.exe'
if (-not (Test-Path -LiteralPath $assetZip)) {
    $alt = Join-Path (Split-Path -Parent $root) 'snort-setup\src\assets\snort.zip'
    if (Test-Path -LiteralPath $alt) { $assetZip = $alt }
}
if (-not (Test-Path -LiteralPath $assetNpcap)) {
    $alt = Join-Path (Split-Path -Parent $root) 'snort-setup\src\assets\npcap.exe'
    if (Test-Path -LiteralPath $alt) { $assetNpcap = $alt }
}

$resArgs = @()
if (Test-Path -LiteralPath $assetZip)   { $resArgs += "/resource:$assetZip,snort.zip";     Write-Host "内嵌: $assetZip"     -ForegroundColor DarkGray }
if (Test-Path -LiteralPath $assetNpcap) { $resArgs += "/resource:$assetNpcap,npcap.exe";   Write-Host "内嵌: $assetNpcap"   -ForegroundColor DarkGray }

& $csc /nologo /target:winexe /codepage:65001 /optimize+ /out:"$out" `
    /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Core.dll `
    /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll `
    $resArgs $sources

if ($LASTEXITCODE -ne 0) { throw "编译失败，退出码 $LASTEXITCODE" }
if (-not (Test-Path -LiteralPath $out)) { throw "编译未产出文件：$out" }

$f = Get-Item -LiteralPath $out
Write-Host ("编译成功：{0}（{1:N1} KB）" -f $f.FullName, ($f.Length / 1KB)) -ForegroundColor Green
