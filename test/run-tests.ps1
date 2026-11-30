<#
.SYNOPSIS
  Packers.detect 的纯 JVM 单元测试（不碰 Android SDK、不碰 Gradle）。

.DESCRIPTION
  只编译两个文件：app\src\...\Packers.java 与 test\com\appscope\probe\PackerTest.java，
  用 javac + java 直接跑。因为 Packers 只有 String 处理、不引用任何 android.* 类，
  所以能在桌面上秒级验证匹配规则，不用装模拟器。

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
    (Join-Path $proj 'app\src\com\appscope\probe\Packers.java'),
    (Join-Path $here 'com\appscope\probe\PackerTest.java')
)
foreach ($s in $sources) { if (-not (Test-Path $s)) { throw "缺少源文件：$s" } }

Write-Host "[1/2] javac" -ForegroundColor Yellow
& $javac -encoding UTF-8 -d $outDir $sources
if ($LASTEXITCODE -ne 0) { throw 'javac 失败' }

Write-Host "[2/2] run" -ForegroundColor Yellow
& $java '-cp' $outDir 'com.appscope.probe.PackerTest'
$rc = $LASTEXITCODE
if ($rc -ne 0) { throw "单元测试未全部通过（exit=$rc）" }
Write-Host '单元测试全部通过' -ForegroundColor Green
exit 0
