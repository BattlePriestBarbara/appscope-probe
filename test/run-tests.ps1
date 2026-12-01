<#
.SYNOPSIS
  Packers.detect 与 DexSurface 的纯 JVM 单元测试（不碰 Android SDK、不碰 Gradle）。

.DESCRIPTION
  只编译 app\src 里的 Packers.java / SurfaceRules.java / DexSurface.java 与 test 下的两个测试类，
  用 javac + java 直接跑。这几份代码只有字符串与字节处理、不引用任何 android.* 类，
  所以能在桌面上秒级验证判据与 DEX 解析，不用装模拟器、不用真机。

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\test\run-tests.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File .\test\run-tests.ps1 -Jdk 'C:\Program Files\Java\jdk-17'
#>
[CmdletBinding()]
param(
    [string]$Jdk = 'C:\Program Files\Java\jdk-16'
)

$ErrorActionPreference = 'Stop'

$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$proj = Split-Path -Parent $here
$javac = Join-Path $Jdk 'bin\javac.exe'
$java = Join-Path $Jdk 'bin\java.exe'
if (-not (Test-Path $javac)) { throw "找不到 javac：$javac`n  → 用 -Jdk 指定一个真实存在的 JDK 目录" }

$outDir = Join-Path $here 'out'
if (Test-Path $outDir) { Remove-Item -Recurse -Force $outDir }
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$sources = @(
    (Join-Path $proj 'app\src\com\appscope\probe\JsonUtil.java'),
    (Join-Path $proj 'app\src\com\appscope\probe\Packers.java'),
    (Join-Path $proj 'app\src\com\appscope\probe\SurfaceRules.java'),
    (Join-Path $proj 'app\src\com\appscope\probe\DexSurface.java'),
    # AppRecord 也不引用 android.*，拉进来才能测「导出 JSON 里 apps[] 的真实形状」
    (Join-Path $proj 'app\src\com\appscope\probe\AppRecord.java'),
    # 流量聚合与判定、后台活动时间线：同样是纯逻辑，阈值与状态机必须能在桌面上验
    (Join-Path $proj 'app\src\com\appscope\probe\Traffic.java'),
    (Join-Path $proj 'app\src\com\appscope\probe\Timeline.java'),
    (Join-Path $here 'com\appscope\probe\PackerTest.java'),
    (Join-Path $here 'com\appscope\probe\DexSurfaceTest.java'),
    (Join-Path $here 'com\appscope\probe\TrafficTest.java'),
    (Join-Path $here 'com\appscope\probe\TimelineTest.java')
)
foreach ($s in $sources) { if (-not (Test-Path $s)) { throw "缺少源文件：$s" } }

Write-Host "[1/5] javac" -ForegroundColor Yellow
& $javac -encoding UTF-8 -d $outDir $sources
if ($LASTEXITCODE -ne 0) { throw 'javac 失败' }

# 每个测试类各自是一个 main，任何一个非 0 都算失败
$mains = @('com.appscope.probe.PackerTest', 'com.appscope.probe.DexSurfaceTest',
    'com.appscope.probe.TrafficTest', 'com.appscope.probe.TimelineTest')
$step = 2
foreach ($m in $mains) {
    Write-Host "[$step/5] run $m" -ForegroundColor Yellow
    & $java '-cp' $outDir $m
    if ($LASTEXITCODE -ne 0) { throw "单元测试未全部通过（$m exit=$LASTEXITCODE）" }
    $step++
}
Write-Host '单元测试全部通过' -ForegroundColor Green
exit 0
