# 一键发布到 GitHub
#
# 用法：
#   1. 先在 https://git-scm.com/download/win 安装 Git
#   2. 在仓库根目录用 PowerShell 运行：.\一键发布.ps1 -Repo "你的用户名/SnortChsPanel"
#
# 脚本会：初始化仓库 → 首次提交 → 打 v1.8.3 标签 → 推送（含标签）
# 推送完成后到 GitHub 打 Release：选 tag v1.8.3，上传 release\v1.8.3\SnortChsPanel.exe，
# 说明文字直接复制 release\v1.8.3\发布说明.md

param(
    [Parameter(Mandatory = $true)]
    [string]$Repo,          # 例如 "yourname/SnortChsPanel"

    [string]$Branch = 'main',
    [string]$Tag = 'v1.8.3',
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

$git = Get-Command git -ErrorAction SilentlyContinue
if (-not $git) {
    Write-Host '未检测到 git。请先安装：https://git-scm.com/download/win' -ForegroundColor Red
    exit 1
}

Set-Location $PSScriptRoot

if (-not (Test-Path '.git')) {
    Write-Host '初始化仓库…' -ForegroundColor Cyan
    git init
    git branch -M $Branch
}
else {
    Write-Host '已存在 .git，跳过初始化' -ForegroundColor DarkGray
}

Write-Host '暂存文件…' -ForegroundColor Cyan
git add .

$hasCommit = $false
try { git rev-parse HEAD 2>$null | Out-Null; $hasCommit = ($LASTEXITCODE -eq 0) } catch { }

if (-not $hasCommit) {
    Write-Host '创建首次提交…' -ForegroundColor Cyan
    git commit -m "v1.8.3: 安装器与面板合并为单文件，新增一键部署、抓包链路自检、日志轮转"
}
else {
    Write-Host '已存在提交记录，如需追加请手动 git commit' -ForegroundColor DarkGray
}

$tagExists = $false
try { git rev-parse "$Tag" 2>$null | Out-Null; $tagExists = ($LASTEXITCODE -eq 0) } catch { }
if (-not $tagExists) {
    Write-Host "打标签 $Tag…" -ForegroundColor Cyan
    git tag -a $Tag -m "v1.8.3"
}
else {
    Write-Host "标签 $Tag 已存在" -ForegroundColor DarkGray
}

Write-Host '配置远程地址…' -ForegroundColor Cyan
$remoteUrl = "https://github.com/$Repo.git"
$existing = git remote 2>$null
if ($existing -contains 'origin') { git remote set-url origin $remoteUrl }
else { git remote add origin $remoteUrl }

Write-Host ''
Write-Host "即将推送到：$remoteUrl" -ForegroundColor Yellow
Write-Host '若尚未登录，Git 会弹出浏览器要求授权。' -ForegroundColor Yellow
$go = Read-Host '继续推送？(y/N)'
if ($go -ne 'y' -and $go -ne 'Y') {
    Write-Host '已取消。文件与提交都已完成，随时可手动 push。' -ForegroundColor DarkGray
    exit 0
}

git push -u origin $Branch
git push origin $Tag

Write-Host ''
Write-Host '推送完成。' -ForegroundColor Green
Write-Host '下一步：打开 https://github.com/' + $Repo + '/releases/new' -ForegroundColor Cyan
Write-Host '  1. 选择标签 v1.8.3' -ForegroundColor Cyan
Write-Host '  2. 标题填「SnortChsPanel v1.8.3」' -ForegroundColor Cyan
Write-Host '  3. 说明粘贴 release/v1.8.3/发布说明.md 的内容' -ForegroundColor Cyan
Write-Host '  4. 上传附件 release/v1.8.3/SnortChsPanel.exe' -ForegroundColor Cyan
