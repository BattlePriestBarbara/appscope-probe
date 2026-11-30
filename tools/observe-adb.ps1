<#
.SYNOPSIS
  桌面侧「某个应用做了什么」取证脚本：免 root，只读 dumpsys / logcat 事件缓冲。

.DESCRIPTION
  手机侧的 APK 只能看到「包里有什么」（静态）；「它运行时做了什么」在普通应用权限下拿不到，
  但 PC 上的 adb shell 身份可以读取系统服务暴露的 dump。本脚本把 12 份与本应用相关的
  系统视图抓下来，按「包名 / uid」过滤，并生成一份 summary.md 便于判读。

  做的是「取证」，不是「监控」：只读、只落盘在本机、不联网、不上传。

  抓取清单（全部通过 adb shell，不需要 root）：
    devices / package / usagestats / netstats / alarm / jobscheduler / ps / activity processes
    / activity services / media.camera / audio / power / logcat -b events

.PARAMETER Package
  目标包名，例如 com.tencent.mobileqq

.PARAMETER Adb
  adb 可执行文件，默认从 PATH 找；也可以在 PATH 里没有时给绝对路径。

.PARAMETER OutDir
  输出目录，默认 <脚本目录>\..\capture（已在 .gitignore 里排除）

.PARAMETER DryRun
  只打印将要执行的 adb 命令，不真正执行 —— 没有设备时也能验证参数构造。

.PARAMETER KeepRaw
  额外保留未过滤的原始输出（默认只保留按包名/uid 过滤后的行）。

.EXAMPLE
  .\tools\observe-adb.ps1 -Package com.tencent.mobileqq -DryRun
  .\tools\observe-adb.ps1 -Package com.tencent.mobileqq
  .\tools\observe-adb.ps1 -Package com.tencent.mobileqq -KeepRaw -OutDir D:\tmp\qq-probe

.NOTES
  判读边界写在 docs/observability.md 第 6 节：这些输出能支持"它注册了定时唤醒""它在后台有通信"
  这类结论，但不能证明"它读了通讯录"（那需要特权 AppOps 历史或 root）。
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Package,
    [string]$Adb = 'adb',
    [string]$OutDir = '',
    [switch]$DryRun,
    [switch]$KeepRaw
)

$ErrorActionPreference = 'Stop'

# adb 输出的 dumpsys 是 UTF-8；PS 5.1 默认按控制台代码页解码。这里只在调用 adb 的那一刻
# 临时切到 UTF-8 解码，避免把中文机型名读成乱码；脚本自己的中文提示仍走控制台默认编码
# （否则在 GBK 控制台上反而会把 Write-Host 的提示显示成乱码）。
function Invoke-Adb([string[]]$AdbArgs) {
    $prev = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
        & $Adb @AdbArgs 2>&1 | ForEach-Object { "$_" }
    } finally {
        [Console]::OutputEncoding = $prev
    }
}

$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $OutDir) { $OutDir = Join-Path (Split-Path -Parent $here) 'capture' }

function Write-Text([string]$Path, [string]$Text) {
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

Write-Host "目标包名 : $Package" -ForegroundColor Cyan
Write-Host "adb      : $Adb" -ForegroundColor Cyan
Write-Host "输出目录 : $OutDir" -ForegroundColor Cyan

# --- 0. 工具体检 ---
$adbOk = if (Test-Path $Adb) { $true } else { [bool](Get-Command $Adb -ErrorAction SilentlyContinue) }
if (-not $adbOk -and -not $DryRun) {
    throw "找不到 adb：$Adb`n  → 装 platform-tools 并加入 PATH，或用 -Adb 'D:\path\to\adb.exe' 指定"
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$runDir = Join-Path $OutDir ("{0}-{1}" -f ($Package -replace '[^\w\.-]', '_'), $stamp)
$filteredDir = Join-Path $runDir 'filtered'
$rawDir = Join-Path $runDir 'raw'
if (-not $DryRun) {
    New-Item -ItemType Directory -Force -Path $filteredDir | Out-Null
    if ($KeepRaw) { New-Item -ItemType Directory -Force -Path $rawDir | Out-Null }
}

# --- 1. 设备确认：没有设备就早失败，别让后面 11 条命令白报错 ---
if ($DryRun) {
    Write-Host "[DryRun] adb devices  ->  (跳过设备检查)" -ForegroundColor DarkGray
    $devices = @()
} else {
    $devices = @(Invoke-Adb @('devices') | Where-Object { $_ -match '\tdevice$' })
    if ($devices.Count -eq 0) {
        throw "没有检测到设备。`n  → 数据线连接手机，开发者选项打开「USB 调试」，手机上点『允许』；`n  → adb devices 应能看到一行 '<序列号>	device'"
    }
    Write-Host ("已连接设备：{0} 台" -f $devices.Count) -ForegroundColor Green
}

# --- 2. 取 uid：后续 netstats / alarm / jobs 里用 uid 过滤更准 ---
$uid = ''
$pkgDump = @()
if (-not $DryRun) {
    $pkgDump = @(Invoke-Adb @('shell', 'dumpsys', 'package', $Package))
    foreach ($line in $pkgDump) {
        if ($line -match 'userId=(\d+)') { $uid = $Matches[1]; break }
    }
    if ($uid) { Write-Host "uid      : $uid" -ForegroundColor Cyan }
    else { Write-Host "uid      : 未知（包名可能没装，后续只看包名匹配）" -ForegroundColor Yellow }
}

# --- 3. 抓取清单 ---------------------------------------------------------------
# 每一项都是只读 dumpsys；对普通应用拿不到的信息，shell 身份可以读到。
$captures = @(
    @{ Name = 'usagestats'; Args = @('shell', 'dumpsys', 'usagestats') },
    @{ Name = 'netstats'; Args = @('shell', 'dumpsys', 'netstats', 'detail') },
    @{ Name = 'alarm'; Args = @('shell', 'dumpsys', 'alarm') },
    @{ Name = 'jobscheduler'; Args = @('shell', 'dumpsys', 'jobscheduler') },
    @{ Name = 'ps'; Args = @('shell', 'ps', '-A') },
    @{ Name = 'activity-processes'; Args = @('shell', 'dumpsys', 'activity', 'processes') },
    @{ Name = 'activity-services'; Args = @('shell', 'dumpsys', 'activity', 'services') },
    @{ Name = 'camera'; Args = @('shell', 'dumpsys', 'media.camera') },
    @{ Name = 'audio'; Args = @('shell', 'dumpsys', 'audio') },
    @{ Name = 'power'; Args = @('shell', 'dumpsys', 'power') },
    @{ Name = 'logcat-events'; Args = @('shell', 'logcat', '-b', 'events', '-d', '-t', '3000') }
)

$pkgPattern = [regex]::Escape($Package)
function Test-Hit([string]$Line) {
    if ($Line -match $pkgPattern) { return $true }
    if ($uid -and ($Line -match ("uid[=:]?\s*" + $uid + "\b"))) { return $true }
    return $false
}

$rows = New-Object System.Collections.Generic.List[string]
$highlights = @{}

# package dump 已在上面取过，直接复用，避免 adb 白跑一遍
if (-not $DryRun) {
    $pkgHits = @($pkgDump | Where-Object { Test-Hit $_ })
    Write-Text (Join-Path $filteredDir 'package.txt') ($pkgHits -join "`r`n")
    if ($KeepRaw) { Write-Text (Join-Path $rawDir 'package.txt') ($pkgDump -join "`r`n") }
    $rows.Add(("| package | {0} | {1} |" -f $pkgDump.Count, $pkgHits.Count))
}

foreach ($c in $captures) {
    $name = $c.Name
    $a = $c.Args
    Write-Host ("[capture] {0,-20} adb {1}" -f $name, ($a -join ' ')) -ForegroundColor DarkGray

    if ($DryRun) {
        $rows.Add(("| {0} | - | - |" -f $name))
        continue
    }

    $lines = @(Invoke-Adb $a)
    if ($KeepRaw) { Write-Text (Join-Path $rawDir "$name.txt") ($lines -join "`r`n") }
    $hits = @($lines | Where-Object { Test-Hit $_ })
    Write-Text (Join-Path $filteredDir "$name.txt") ($hits -join "`r`n")
    $rows.Add(("| {0} | {1} | {2} |" -f $name, $lines.Count, $hits.Count))
    if ($hits.Count -gt 0) { $highlights[$name] = $hits }
    Write-Host ("           -> {0} 行输出，{1} 行与本应用相关" -f $lines.Count, $hits.Count) -ForegroundColor Green
}

if ($DryRun) {
    Write-Host ''
    Write-Host 'DryRun 结束：以上命令未执行。去掉 -DryRun 即可在真机上抓取。' -ForegroundColor Yellow
    exit 0
}

# --- 4. 汇总 -------------------------------------------------------------------
$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine("# 取证汇总：$Package")
[void]$sb.AppendLine('')
[void]$sb.AppendLine('- 时间：' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
[void]$sb.AppendLine('- uid：' + $(if ($uid) { $uid } else { '未知' }))
[void]$sb.AppendLine('- 设备：' + ($devices -join ' / '))
[void]$sb.AppendLine('- 过滤目录：' + $filteredDir)
[void]$sb.AppendLine('')
[void]$sb.AppendLine('| 数据源 | 输出行数 | 命中行数 |')
[void]$sb.AppendLine('| --- | --- | --- |')
foreach ($r in $rows) { [void]$sb.AppendLine($r) }
[void]$sb.AppendLine('')
[void]$sb.AppendLine('## 需要人工判读的地方')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('结论边界见 docs/observability.md 第 6 节：以下输出能支撑「它注册了定时任务」「它在后台有通信」这类判断，')
[void]$sb.AppendLine('但**不能**证明「它读了通讯录 / 用了相机」—— 那需要特权 AppOps 历史或 root。')
[void]$sb.AppendLine('')

$judgeOrder = @(
    @{ Name = 'alarm'; Tip = '定时唤醒：看 RTC_WAKEUP / ELAPSED_WAKEUP 的类型与周期' },
    @{ Name = 'jobscheduler'; Tip = '周期任务：看 job 的 interval 与最近一次 last run' },
    @{ Name = 'netstats'; Tip = '流量：看 rx/tx 字节数与是否发生在后台时段' },
    @{ Name = 'activity-services'; Tip = '前台服务：看是否有 STARTED 状态的服务常驻' },
    @{ Name = 'camera'; Tip = '相机：当前是否有 Client 占用' },
    @{ Name = 'audio'; Tip = '录音：当前是否有 Recording 活动' }
)
foreach ($j in $judgeOrder) {
    $name = $j.Name
    if (-not $highlights.ContainsKey($name)) { continue }
    [void]$sb.AppendLine(("### {0}（{1}）" -f $name, $j.Tip))
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('```')
    foreach ($l in @($highlights[$name] | Select-Object -First 15)) { [void]$sb.AppendLine($l) }
    [void]$sb.AppendLine('```')
    [void]$sb.AppendLine('')
}

$summaryPath = Join-Path $runDir 'summary.md'
Write-Text $summaryPath $sb.ToString()

Write-Host ''
Write-Host ("完成：{0}" -f $runDir) -ForegroundColor Green
Write-Host ("汇总：{0}" -f $summaryPath) -ForegroundColor Green
Write-Host '提示：dumpsys 含设备型号与包名，只留结论；原始文本别提交到 git（capture/ 已忽略）' -ForegroundColor Yellow
exit 0
