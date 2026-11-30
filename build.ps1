<#
.SYNOPSIS
  无 Gradle 构建本 APK（aapt2 + javac + d8 + zipalign + apksigner 手工流水线）。

.DESCRIPTION
  流水线：aapt2 compile/link → javac --release 11 → d8 → 手工把 classes.dex 塞进 APK
  → zipalign → apksigner。零第三方依赖、零联网、不需要 Gradle。

  为什么多了一层「ASCII 暂存目录」：
  aapt2 2.19 在含非 ASCII 字符的路径上会报 "Failed to stat file ... android.jar"
  （实测：用户名是中文时，SDK 默认就落在 C:\Users\<中文名>\AppData\Local\Android\Sdk）。
  所以脚本把源码整体复制进 -StageDir（默认 <系统盘>:\appscope-stage，纯 ASCII），
  SDK 若含非 ASCII 则用 junction 挂到暂存区，最终 APK 复制回 <脚本目录>\build\。

  踩过的坑（脚本里已处理）：
  * JAVA_HOME 可能指向已删除的 JDK，d8.bat / apksigner.bat 会直接报
    "JAVA_HOME is set to an invalid directory" —— 用 -Jdk 锁定可用 JDK；
  * javac 16 起不支持 -bootclasspath，正解是 `--release 11 -classpath android.jar`；
  * javac 的 @argfile 里反斜杠是转义字符，路径必须写成正斜杠；
  * PowerShell 5.1 会把原生工具写到 stderr 的每一行包成 NativeCommandError，
    所以调用前后临时把 $ErrorActionPreference 降为 Continue。

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1                  # debug 包
  powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Release         # 手机用的签名包
  powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Release -VersionName 1.1 -VersionCode 2
  powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Release -Keystore D:\keys\my.keystore -KeystorePass <你的口令>

.NOTES
  -Release 用固定密钥签名（alias 默认 appscope），密钥库默认在暂存区生成、
  再复制到 build\appscope-release.keystore。**这个文件请自己备份**：
  换了密钥，手机上就只能卸载重装（会连带清掉导出目录里的 JSON）。
  仓库里不放密钥（.gitignore 已排除），口令也不写死 —— 用 -KeystorePass 传入。
#>
[CmdletBinding()]
param(
    [string]$SdkRoot = '',
    [string]$BuildTools = '35.0.0',
    [string]$Platform = 'android-34',
    [int]$MinSdk = 24,
    [int]$TargetSdk = 34,
    [string]$Jdk = 'C:\Program Files\Java\jdk-16',
    [string]$StageDir = '',
    [string]$VersionName = '1.0',
    [int]$VersionCode = 1,
    [switch]$Release,
    [switch]$Debuggable,
    [string]$Keystore = '',
    [string]$KeystorePass = 'appscope-demo',
    [string]$KeyAlias = '',
    [switch]$KeepIntermediate
)

$ErrorActionPreference = 'Stop'

# PowerShell 5.1 用 -File 调用时，param 默认值里的 $PSScriptRoot 可能为空（实测），
# 所以路径一律在正文里解析。
$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $StageDir) {
    # 默认落在系统盘根目录：纯 ASCII；不用 %TEMP%，因为中文用户名下 TEMP 也是非 ASCII 路径
    $StageDir = "$($env:SystemDrive)\appscope-stage"
}
if (-not $SdkRoot) {
    $SdkRoot = if ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT }
               elseif (Test-Path "$env:LOCALAPPDATA\Android\Sdk") { "$env:LOCALAPPDATA\Android\Sdk" }
               else { 'D:\Android\Sdk' }
}

function Require-Path([string]$Path, [string]$Hint) {
    if (-not (Test-Path $Path)) {
        throw "缺少 $Path`n  → $Hint"
    }
}

# --- 0. 工具体检：早失败，并说清缺什么、怎么补 ---
$buildToolsDir = Join-Path $SdkRoot "build-tools\$BuildTools"
$androidJar    = Join-Path $SdkRoot "platforms\$Platform\android.jar"
foreach ($tool in 'aapt2.exe', 'd8.bat', 'zipalign.exe', 'apksigner.bat') {
    Require-Path (Join-Path $buildToolsDir $tool) "sdkmanager --install `"build-tools;$BuildTools`""
}
Require-Path $androidJar "sdkmanager --install `"platforms;$Platform`""
$javac    = Join-Path $Jdk 'bin\javac.exe'
$keytool  = Join-Path $Jdk 'bin\keytool.exe'
Require-Path $javac   "用 -Jdk 指定一个真实存在的 JDK 目录（当前给的是：$Jdk）"
Require-Path $keytool "JDK 里应当自带 keytool"

# d8.bat / apksigner.bat 读 JAVA_HOME；本机的可能指向已删除的 JDK，这里显式改正。
$env:JAVA_HOME = $Jdk
$env:PATH = "$(Join-Path $Jdk 'bin');$env:PATH"

# --- 1. ASCII 暂存区：源码复制进去，SDK 用目录联接挂进去 ---
if ($StageDir -match '[^\x00-\x7F]') {
    throw "暂存目录必须是纯 ASCII 路径（aapt2 在非 ASCII 路径上会读不到文件），当前：$StageDir"
}
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
$stageApp = Join-Path $StageDir 'app'
$outDir   = Join-Path $StageDir 'out'
if (Test-Path $stageApp) { Remove-Item -Recurse -Force $stageApp }
if (Test-Path $outDir)   { Remove-Item -Recurse -Force $outDir }
New-Item -ItemType Directory -Force -Path $stageApp, $outDir | Out-Null
Copy-Item -Recurse -Force (Join-Path $scriptRoot 'app\*') $stageApp

$sdkLink = Join-Path $StageDir 'sdk-link'
if ($SdkRoot -match '[^\x00-\x7F]') {
    if (Test-Path $sdkLink) { cmd /c rmdir "$sdkLink" | Out-Null }   # 只删联接，绝不递归进 SDK
    New-Item -ItemType Junction -Path $sdkLink -Target $SdkRoot | Out-Null
    Write-Host "SDK 含非 ASCII 字符，已联接：$sdkLink -> $SdkRoot" -ForegroundColor Yellow
    $sdkUse = $sdkLink
} else {
    $sdkUse = $SdkRoot
}
$buildToolsUse = Join-Path $sdkUse "build-tools\$BuildTools"
$androidJarUse = Join-Path $sdkUse "platforms\$Platform\android.jar"
$resZip        = Join-Path $outDir 'resources.zip'
$genDir        = Join-Path $outDir 'gen'
$classesDir    = Join-Path $outDir 'classes'
$dexDir        = Join-Path $outDir 'dex'
$unsignedApk   = Join-Path $outDir 'unsigned.apk'
$alignedApk    = Join-Path $outDir 'aligned.apk'
New-Item -ItemType Directory -Force -Path $genDir, $classesDir, $dexDir | Out-Null

Write-Host "SDK        : $sdkUse" -ForegroundColor Cyan
Write-Host "build-tools: $buildToolsUse" -ForegroundColor Cyan
Write-Host "JDK        : $Jdk" -ForegroundColor Cyan
Write-Host "暂存目录   : $StageDir" -ForegroundColor Cyan

# --- 2. 资源：编译 + 链接（link 同时生成 R.java） ---
Write-Host "[2/6] aapt2 compile + link" -ForegroundColor Yellow
& (Join-Path $buildToolsUse 'aapt2.exe') compile --dir (Join-Path $stageApp 'res') -o $resZip
if ($LASTEXITCODE -ne 0) { throw "aapt2 compile 失败" }

# -Debuggable 只用于自测（比如 run-as 进沙箱验证 ContentProvider），
# 正式包必须不带这个开关：可调试的应用任何人拿到手机都能附加调试器读内存。
$linkArgs = @(
    'link',
    '-o', $unsignedApk,
    '-I', $androidJarUse,
    '--manifest', (Join-Path $stageApp 'AndroidManifest.xml'),
    '-R', $resZip,
    '--java', $genDir,
    '--min-sdk-version', "$MinSdk",
    '--target-sdk-version', "$TargetSdk",
    '--version-code', "$VersionCode",
    '--version-name', $VersionName,
    '--auto-add-overlay'
)
if ($Debuggable) { $linkArgs += '--debug-mode' }

& (Join-Path $buildToolsUse 'aapt2.exe') @linkArgs
if ($LASTEXITCODE -ne 0) { throw "aapt2 link 失败" }

# --- 3. javac：编译 Java（含 aapt2 生成的 R.java） ---
Write-Host "[3/6] javac" -ForegroundColor Yellow
$sources = @(
    Get-ChildItem -Recurse -Path (Join-Path $stageApp 'src'), $genDir -Filter *.java |
        ForEach-Object { $_.FullName }
)
if ($sources.Count -eq 0) { throw "找不到任何 .java 源文件" }
$argFile = Join-Path $outDir 'sources.txt'
($sources | ForEach-Object { '"' + ($_ -replace '\\', '/') + '"' }) |
    Set-Content -Path $argFile -Encoding ASCII
# 只在调用 javac 时把 ErrorActionPreference 降到 Continue：
# PS 5.1 会把原生程序写到 stderr 的每一行包成 NativeCommandError，配合 Stop 策略
# 会让「编译成功但有 注: 过时的 API 提示」也被判成整脚本失败（实测踩过）。
$eap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& $javac --release 11 -encoding UTF-8 -classpath $androidJarUse -d $classesDir "@$argFile" 2>&1 |
    ForEach-Object { Write-Host $_ }
$javacRc = $LASTEXITCODE
$ErrorActionPreference = $eap
if ($javacRc -ne 0) { throw "javac 失败（源清单：$argFile）" }

# --- 4. d8：class → dex ---
Write-Host "[4/6] d8" -ForegroundColor Yellow
$classFiles = @(Get-ChildItem -Recurse -Path $classesDir -Filter *.class | ForEach-Object { $_.FullName })
if ($classFiles.Count -eq 0) { throw "没有产出 .class，javac 一定没成功" }
$ErrorActionPreference = 'Continue'
& (Join-Path $buildToolsUse 'd8.bat') --lib $androidJarUse --min-api $MinSdk --output $dexDir @classFiles 2>&1 |
    ForEach-Object { Write-Host $_ }
$d8Rc = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($d8Rc -ne 0) { throw "d8 失败" }

# --- 5. 把 classes.dex 塞进 APK（aapt2 link 的产物里只有资源和清单） ---
Write-Host "[5/6] 打包 dex" -ForegroundColor Yellow
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open($unsignedApk, 'Update')
try {
    $existing = $zip.GetEntry('classes.dex')
    if ($existing) { $existing.Delete() }
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
        $zip,
        (Join-Path $dexDir 'classes.dex'),
        'classes.dex',
        [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
} finally {
    $zip.Dispose()
}

# --- 6. 对齐 + 签名（keystore 首次自动生成，仅本机测试床用） ---
Write-Host "[6/6] zipalign + apksigner" -ForegroundColor Yellow
& (Join-Path $buildToolsUse 'zipalign.exe') -f -p 4 $unsignedApk $alignedApk
if ($LASTEXITCODE -ne 0) { throw "zipalign 失败" }

$isRelease = [bool]$Release
$finalApk = Join-Path $outDir $(if ($isRelease) { 'appscope-release.apk' } else { 'appscope-debug.apk' })

# keystore 放在暂存区（纯 ASCII）：apksigner 虽是 Java 程序，但少一个变量就少一个坑。
# 两种签名分开：debug 用一次性密钥（方便和别处的测试包区分），
# release 用固定密钥 —— 手机上的覆盖升级要求签名一致，丢了就只能卸载重装（会丢导出目录）。
if ($isRelease) {
    $keystore = if ($Keystore) { $Keystore } else { Join-Path $StageDir 'appscope-release.keystore' }
    $keyAlias = if ($KeyAlias) { $KeyAlias } else { 'appscope' }
    $keyPass  = $KeystorePass
    if (-not (Test-Path $keystore)) {
        Write-Host "  首次 release 构建：生成签名密钥（alias=$keyAlias，口令来自 -KeystorePass，当前为默认值）" -ForegroundColor DarkGray
        Write-Host "  ← 生成后请把 $keystore 单独备份；换 key 会导致手机端无法覆盖升级" -ForegroundColor DarkGray
        # keytool 把"正在为以下对象生成..."写到 stderr，同样会被 PS 5.1 包成 NativeCommandError
        $eap0 = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & $keytool -genkeypair -keystore $keystore -storepass $keyPass -keypass $keyPass `
            -alias $keyAlias -keyalg RSA -keysize 2048 -validity 10000 `
            -dname "CN=AppScope, O=Self-Signed, C=CN" 2>&1 | Out-Null
        $keyRc = $LASTEXITCODE
        $ErrorActionPreference = $eap0
        if ($keyRc -ne 0) { throw "keytool 生成 release keystore 失败" }
    }
} else {
    $keystore = Join-Path $StageDir 'debug.keystore'
    $keyAlias = 'androiddebugkey'
    $keyPass  = 'android'
    if (-not (Test-Path $keystore)) {
        Write-Host "  首次运行：生成 debug keystore（口令 android，仅本机使用）" -ForegroundColor DarkGray
        & $keytool -genkeypair -keystore $keystore -storepass android -keypass android `
            -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 `
            -dname "CN=AppScope Debug, O=Local Testbed" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "keytool 生成 keystore 失败" }
    }
}

& (Join-Path $buildToolsUse 'apksigner.bat') sign `
    --ks $keystore `
    --ks-key-alias $keyAlias `
    --ks-pass "pass:$keyPass" `
    --key-pass "pass:$keyPass" `
    --v1-signing-enabled true `
    --v2-signing-enabled true `
    --v3-signing-enabled true `
    --out $finalApk $alignedApk
if ($LASTEXITCODE -ne 0) { throw "apksigner 签名失败" }

$ErrorActionPreference = 'Continue'
& (Join-Path $buildToolsUse 'apksigner.bat') verify --print-certs $finalApk 2>&1 |
    Select-Object -First 4 | ForEach-Object { Write-Host $_ }
$ErrorActionPreference = 'Stop'

# --- 7. 产物复制回工程目录（中文路径对 Java 工具没问题，adb install 也吃得了） ---
$distDir = Join-Path $scriptRoot 'build'
New-Item -ItemType Directory -Force -Path $distDir | Out-Null
$distName = if ($isRelease) { "appscope-probe-v$VersionName.apk" } else { 'appscope-probe-debug.apk' }
if ($Debuggable) { $distName = $distName -replace '\.apk$', '-debuggable.apk' }
$distApk = Join-Path $distDir $distName
Copy-Item -Force $finalApk $distApk
if ($isRelease) {
    # 密钥必须和 APK 一起留住：换 key 之后手机上覆盖安装会失败，只能卸载重装
    Copy-Item -Force $keystore (Join-Path $distDir 'appscope-release.keystore')
}

if (-not $KeepIntermediate) {
    Remove-Item -Force $unsignedApk, $alignedApk, $resZip -ErrorAction SilentlyContinue
}

$size = [math]::Round((Get-Item $distApk).Length / 1KB, 1)
Write-Host ""
Write-Host "完成：$distApk（$size KB）" -ForegroundColor Green
Write-Host "签名：$keystore（alias=$keyAlias 口令=$keyPass）" -ForegroundColor DarkGray
if ($isRelease) {
    Write-Host "备份：$distDir\appscope-release.keystore ← 请连同 APK 一起保存，丢了就无法覆盖升级" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "装到华为手机（两种方式任选）：" -ForegroundColor Green
    Write-Host "  A. 数据线：adb install -r `"$distApk`""
    Write-Host "  B. 无线：APK 传到手机（微信文件传输助手 / 华为分享 / 云盘）→ 文件管理器点开安装"
    Write-Host "     · 首次提示「外部来源应用」→ 允许文件管理器安装"
    Write-Host "     · 若被「纯净模式」拦下：设置 → 系统和更新 → 纯净模式 → 退出"
    Write-Host "     · 装完打开 AppScope → 点「使用情况授权」→ 打开本应用开关（否则 7 天用量全为 0）"
} else {
    Write-Host "安装：adb install -r `"$distApk`"" -ForegroundColor Green
}
exit 0
