<#
.SYNOPSIS
  把 Detect It Easy 的 APK / DEX 签名库解析成可审阅的 TSV，供 Packers.java 扩表。

.DESCRIPTION
  DIE（D:\The Tool\01-Disassembly-Debug\RE-Toolkit\DIE）的 db\APK\*.sg 与 db\DEX\*.sg 是
  QtScript 规则，判据极简：APK.isArchiveRecordPresent("lib/armeabi-v7a/libprotectClass.so")
  或 DEX.isDexStringPresent("/.jiagu")。前者与我们 Packers.java 的条目名匹配完全同构，
  因此可以机械地抽成「厂商 / 类型 / 判据」三列，人工审一遍再并进 Java 表。

  不做的事：不执行 .sg 脚本（QtScript，宿主是 die.exe），只做静态提取，
  所以 DIE 里更复杂的判据（读头字节、比对 EP 等）不会被搬过来 —— 那些需要 die.exe 本体。

.PARAMETER DieDir
  DIE 的 db 目录，默认取本机既有安装位置。

.PARAMETER OutTsv
  输出 TSV，默认 docs\die-signatures.tsv（入库，便于 review 与复现）。

.PARAMETER MinLen
  判据最短长度，默认 6 —— 太短的（如 "libapp.so"）误报率高，先过滤掉。

.EXAMPLE
  .\tools\die-import.ps1
  .\tools\die-import.ps1 -DieDir 'D:\The Tool\01-Disassembly-Debug\RE-Toolkit\DIE\db' -MinLen 8
#>
[CmdletBinding()]
param(
    [string]$DieDir = 'D:\The Tool\01-Disassembly-Debug\RE-Toolkit\DIE\db',
    [string]$OutTsv = '',
    [int]$MinLen = 6
)

$ErrorActionPreference = 'Stop'

$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $OutTsv) { $OutTsv = Join-Path (Split-Path -Parent $here) 'docs\die-signatures.tsv' }

if (-not (Test-Path $DieDir)) {
    throw "找不到 DIE 签名库：$DieDir`n  → 用 -DieDir 指定 Detect It Easy 的 db 目录"
}

$rows = New-Object System.Collections.Generic.List[object]
$seen = New-Object 'System.Collections.Generic.HashSet[string]'
$skipped = 0

foreach ($sub in @('APK', 'DEX')) {
    $dir = Join-Path $DieDir $sub
    if (-not (Test-Path $dir)) { continue }
    foreach ($f in Get-ChildItem -LiteralPath $dir -File -Filter *.sg) {
        if ($f.Name.StartsWith('_')) { $skipped++; continue }   # _DEX.0.sg 之类是格式定义，不是厂商特征
        $text = Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8

        $meta = [regex]::Match($text, 'meta\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)')
        $kind = if ($meta.Success) { $meta.Groups[1].Value } else { 'unknown' }
        $vendor = if ($meta.Success) { $meta.Groups[2].Value } else { $f.BaseName }

        $markers = @()
        foreach ($m in [regex]::Matches($text, 'isArchiveRecordPresent\(\s*"([^"]+)"\s*\)')) { $markers += $m.Groups[1].Value }
        foreach ($m in [regex]::Matches($text, 'isDex(?:Item)?StringPresent\(\s*"([^"]+)"\s*\)')) { $markers += $m.Groups[1].Value }

        foreach ($mk in $markers) {
            if ($mk.Length -lt $MinLen) { continue }
            $lower = $mk.ToLowerInvariant()
            if ($lower.StartsWith('lib/')) {
                $markerKind = 'Lib'
                $marker = $lower.Substring($lower.LastIndexOf('/') + 1)
            } elseif ($lower.StartsWith('assets/')) {
                $markerKind = 'Assets'
                $marker = $lower
            } elseif ($mk.StartsWith('L') -and $mk.EndsWith(';')) {
                $markerKind = 'DexString'      # 类描述符，需要读 DEX 字符串池才能用
                $marker = $mk
            } elseif ($sub -eq 'DEX') {
                $markerKind = 'DexString'
                $marker = $mk
            } else {
                continue                        # 其余（META-INF、res/ 等）与本工具判据无关
            }

            $key = $markerKind + '|' + $marker
            if (-not $seen.Add($key)) { continue }
            $rows.Add([pscustomobject]@{
                Kind   = $markerKind
                Vendor = $vendor
                VendorKind = $kind
                Marker = $marker
                Source = $f.Name
            })
        }
    }
}

$order = @{ 'Lib' = 0; 'Assets' = 1; 'DexString' = 2 }
$sorted = $rows | Sort-Object @{ Expression = { $order[$_.Kind] } }, Vendor, Marker

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('# 由 tools/die-import.ps1 从 Detect It Easy 签名库提取，勿手改')
[void]$sb.AppendLine("# 来源：$DieDir")
[void]$sb.AppendLine("# 生成：$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')   跳过格式定义文件 $skipped 个")
[void]$sb.AppendLine("# Kind: Lib=lib/ 下文件名（按后缀全等或前缀比对）; Assets=assets/ 全路径（全等）; DexString=需读 DEX 字符串池")
[void]$sb.AppendLine("Kind`tVendorKind`tVendor`tMarker`tSource")
foreach ($r in $sorted) {
    [void]$sb.AppendLine(("{0}`t{1}`t{2}`t{3}`t{4}" -f $r.Kind, $r.VendorKind, $r.Vendor, $r.Marker, $r.Source))
}

$dirOut = Split-Path -Parent $OutTsv
if (-not (Test-Path $dirOut)) { New-Item -ItemType Directory -Force -Path $dirOut | Out-Null }
[System.IO.File]::WriteAllText($OutTsv, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))

Write-Host ("提取完成：{0} 条判据 → {1}" -f $sorted.Count, $OutTsv) -ForegroundColor Green
foreach ($g in ($sorted | Group-Object Kind | Sort-Object Name)) {
    Write-Host ("  {0,-10} {1,4} 条 / {2} 个厂商" -f $g.Name, $g.Count, ($g.Group | Select-Object -ExpandProperty Vendor -Unique).Count)
}
