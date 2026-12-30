# 在 fork (Jackdong2018/esp32-usb-print-server) 上创建 Release 并上传产品版固件
# 用法：powershell -ExecutionPolicy Bypass -File scripts\publish_release_fork.ps1 -Token ghp_xxx
# Token 需 repo 权限；用完建议立即在 GitHub 设置里撤销。
param(
  [Parameter(Mandatory=$true)][string]$Token,
  [string]$Version = "v1.5.1-product",
  [string]$NotesFile = "release-notes-product.md",
  [string]$Repo = "Jackdong2018/esp32-usb-print-server"
)
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$H = @{ Authorization = "Bearer $Token"; "User-Agent" = "esp32-print-server"; Accept = "application/vnd.github+json" }
$notes = if (Test-Path $NotesFile) { Get-Content $NotesFile -Raw -Encoding UTF8 } else { "$Version 发布" }
$base = "https://api.github.com/repos/$Repo"

try {
  $rel = Invoke-RestMethod -Uri "$base/releases/tags/$Version" -Headers $H -TimeoutSec 20
  Write-Output "[i] Release $Version 已存在，复用 id=$($rel.id)"
} catch {
  $body = @{ tag_name = $Version; target_commitish = "feat/product-v2"; name = $Version; body = $notes; draft = $false; prerelease = $false } | ConvertTo-Json
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
  $rel = Invoke-RestMethod -Method Post -Uri "$base/releases" -Headers $H -Body $bytes -ContentType "application/json; charset=utf-8" -TimeoutSec 30
  Write-Output "[OK] Release 已创建：$($rel.html_url)"
}

$up = "https://uploads.github.com/repos/$Repo/releases/$($rel.id)/assets"
$files = @(
  "firmware/release/PrintSrvQuirks-v1.5.1-product.bin",
  "firmware/release/PrintSrvQuirks-v1.5.1-product.bootloader.bin",
  "firmware/release/PrintSrvQuirks-v1.5.1-product.partitions.bin",
  "firmware/release/SHA256SUMS-product.txt"
)
foreach ($f in $files) {
  if (-not (Test-Path $f)) { Write-Output "[WARN] 缺少 $f，跳过"; continue }
  $name = Split-Path $f -Leaf
  # 同名资产先删再传，避免重复发布报 422
  try {
    $assets = Invoke-RestMethod -Uri "$base/releases/$($rel.id)/assets" -Headers $H -TimeoutSec 20
    foreach ($a in $assets) { if ($a.name -eq $name) { Invoke-RestMethod -Method Delete -Uri "$base/releases/assets/$($a.id)" -Headers $H -TimeoutSec 20 | Out-Null } }
  } catch {}
  $a = Invoke-RestMethod -Method Post -Uri ($up + "?name=" + $name) -Headers $H -InFile $f -ContentType "application/octet-stream" -TimeoutSec 180
  Write-Output ("[OK] 上传 " + $a.name + "  " + $a.size + " B")
}
Write-Output ("[完成] " + $rel.html_url)
