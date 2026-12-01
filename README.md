# AppScope 侦察器 · 加固 / 加壳识别版

**一个离线、只读、零依赖的 Android 应用清单侦察器。** 装到手机上，一次扫完全部已安装应用，
告诉你每个包**是谁签的、暴露了什么组件、被哪家加固壳包过**，结果可导出 JSON 离线分析。

> 为什么值得单独做一个：加固一上，静态审计基本失明 —— DEX 被抽取/加密，反编译器打开只剩一层壳。
> 所以做逆向分析的第一步往往不是反编译，而是**先认壳**。现成方案要么联网多引擎、要么把 APK 上传到云端；
> 这个工具把判断留在设备本机：不联网、不 root、不上传、不写系统设置。

| 项目 | 值 |
| --- | --- |
| 应用包名 | `com.appscope.probe` |
| 版本 | 1.1（versionCode 2） |
| 系统范围 | minSdk 24（Android 7.0）/ targetSdk 34 |
| 体积 | 约 69 KB（单 dex，零第三方依赖、无 AndroidX） |
| 权限 | `QUERY_ALL_PACKAGES`、`PACKAGE_USAGE_STATS`（**没有 INTERNET**） |
| 构建 | PowerShell + Android SDK build-tools，**不需要 Gradle** |

## 能力清单

| 能力 | 说明 | 在界面上 |
| --- | --- | --- |
| **加固 / 加壳识别** | 三类包结构特征（119 条判据）比对 20 家加固 / 加壳厂商，给出厂商名 + 具体命中条目 | 列表行 `壳:360加固`、详情页【加固 / 加壳】、**加固分布** 对话框、顶栏 `已加壳 N` |
| 全量枚举 | `QUERY_ALL_PACKAGES` + `<queries>` 兜底，覆盖部分 ROM 自建的包可见性白名单 | 顶栏 `应用 N 个（系统 x / 三方 y）` |
| 签名聚类 | 按签名证书 SHA-256 分组，一眼看出哪些包同源（同平台签名/二次打包） | `签名聚类` 按钮 |
| 风险标记 | **仅第三方**：可调试、允许备份、组件暴露、危险权限、侧载无安装器记录、已加壳 | 列表 `⚠N`、`只看有风险标记` |
| 7 天用量 | `UsageStatsManager` 前台时长 + 最近使用时间 | 详情页 |
| **流量与后台活动** | `NetworkStatsManager` 按 uid 聚合近 7 天字节（Wi-Fi / 移动网络、前台 / 后台分开），给出可辩护判定 `traffic_spike` / `background_upload` / `no_internet_permission`；同时扫一次 `UsageEvents` 数出**灭屏或锁屏期间进入前台**的次数 —— 这是「它在你不用的时候自己动过」的客观证据（[`docs/observability.md`](docs/observability.md)） | 列表行 `↑2.6 MB ↓10.4 MB/7d · 后台 81%`、`只看流量 / 后台活动异常`、**流量概览** 对话框、详情页【流量】【后台活动】、导出 `net` / `activity` |
| 导出 JSON | 写进应用外部目录（无存储权限），写完先自检通道再让用户点「分享」；导出时可选「快速」（只元数据，1~2 秒）或「含调用面」（逐包解 DEX，分钟级） | `导出 JSON` |
| 现算哈希 | 详情页按需现算该 APK 的 SHA-256，与宿主 `sha256sum` 逐位一致 | 详情页 |
| **DEX 调用面分析** | 详情页按需解 `classes*.dex` 的符号表（type/method/field ids + 字符串池），列出**引用了哪些敏感 API、集成哪些 SDK、连哪些域名/IP、命中哪些壳字符串**；纯 Java 零依赖、不联网（[`docs/call-surface.md`](docs/call-surface.md)） | 详情页「分析 DEX 调用面」；导出时选「含调用面」写进 `call_surface` |

## 先说清边界（别把它当判决书）

- **不脱壳、不执行目标代码**：加固识别只证明「这份 APK 带某厂商的已知特征」，**不证明壳真的生效**，更不证明恶意。
  要确认壳行为得脱壳后看 DEX —— 那是 L2/L3 的活（frida / root / 内存 dump），本工具刻意不碰。
- **调用面分析读的是「符号表」，不是「行为」**：它只解 `type_ids` / `method_ids` / `field_ids` 与字符串池，
  不解字节码、不还原控制流。所以「引用了 `getDeviceId`」≠「调用了 `getDeviceId`」，
  也给不出调用次数与顺序；加固包的业务 DEX 被加密抽取时，这里可能只剩壳自己的引用面。
- **黑名单式匹配**：厂商改特征名、自研壳、把壳 `.so` 再加密 → **漏报**；
  反之随便塞一个同名文件就能伪造特征 → **可能误报**。
- **命中 ≠ 恶意**：正规 App 为防逆向普遍加固。政务、银行、本地生活类 App 命中是常态。
- **系统应用只统计、不打风险标**：ROM 自家应用常带自家壳，全标会让「只看有风险」失去意义。
- **不联网**：没有云端样本库、没有在线壳版本库，判断完全依赖内置特征表（见 [`docs/detection.md`](docs/detection.md)）。

## 快速开始

> **不想构建？** 仓库里有一个预编译测试包：[`release/appscope-probe-v1.1.apk`](release/appscope-probe-v1.1.apk)
> （自签证书、非 debuggable、附 SHA-256 与脱敏核查，见 [`release/README.md`](release/README.md)）。
> 想确认它和你自己构建的等价，就按下面的步骤重建一次。

### 0. 前置条件

| 需要 | 说明 |
| --- | --- |
| Android SDK | `build-tools;35.0.0`（或 `-BuildTools` 指定别的版本）与 `platforms;android-34` |
| JDK | 11 及以上（实测 16；脚本用 `--release 11` 编译） |
| PowerShell | 5.1（Windows 自带）即可 |

### 1. 构建

```powershell
cd <本仓库目录>

# 手机用的签名包 → .\build\appscope-probe-v1.1.apk
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Release -KeystorePass <自己定一个口令>

# 本机模拟器自测的 debug 包
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1

# 排查用：manifest 打上 debuggable=true，可 run-as 进沙箱（别装到日常手机上）
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 -Release -Debuggable
```

流水线：`aapt2 compile/link → javac --release 11 → d8 → 把 classes.dex 手工塞进 APK → zipalign → apksigner`。
SDK / JDK 位置用参数覆盖：`-SdkRoot`、`-Jdk`、`-StageDir`、`-BuildTools`、`-Platform`。

三个硬约束（改脚本前先读）：

1. **暂存目录必须是纯 ASCII**。aapt2 2.19 遇到中文路径直接报 `Failed to stat file ... android.jar`；
   SDK 装在中文用户名下时脚本会自动用 junction 把它挂到暂存区。
2. **调用原生工具前后要临时降 `$ErrorActionPreference`**。PowerShell 5.1 会把 stderr 的「注: ...」当成
   `NativeCommandError` 抛出，让明明成功的构建被判失败。
3. **`.ps1` 必须存成 UTF-8 with BOM**。PowerShell 5.1 按 ANSI 读取无 BOM 的脚本，中文注释会变乱码并报语法错误。

### 2. 装到手机

```powershell
adb install -r .\build\appscope-probe-v1.1.apk
adb shell appops set com.appscope.probe GET_USAGE_STATS allow   # 可选，等价于界面上点「使用情况授权」
```

不用电脑也行：把 APK 传到手机（微信文件传输助手 / 系统分享 / 云盘）→ 文件管理器点开安装。
首次会问「是否允许来自此来源的应用」→ 允许；若被**纯净模式**拦下：设置 → 系统和更新 → 纯净模式 → 退出（装完可再开）。

> **HarmonyOS 5.x（NEXT，纯血鸿蒙）不能装**：它不执行 Android APK，只能用 .hap 重写。
> HarmonyOS 2/3/4 与 EMUI 9–13（底层 Android 9–12）可以。

### 3. 看结果（装好、扫描完约 1 秒）

1. 顶栏应出现 `· 已加壳 N`，N 与「加固分布」里的条目数一致；
2. 点 **「加固分布」** → 按厂商归类，看「哪家壳各挂几个包」；
3. 搜索框输入 `加固`、`壳` 或某厂商名（`360` / `乐固` / `梆梆` / `爱加密`）→ 实时筛出命中的包；
4. 点进详情页，最下面【加固 / 加壳】给出**识别结果 + 具体命中条目**；
5. 需要离线分析时点 `导出 JSON`，文件在 `/sdcard/Android/data/com.appscope.probe/files/`，可直接 `adb pull`。

## 加固识别是怎么做的

只看**包的目录结构**，三处判据，全都不需要 root、不需要网络、不需要解压数据：

| # | 判据 | 典型证据 | 说明 |
| --- | --- | --- | --- |
| 1 | `lib/<abi>/*.so` 的文件名 | `libjiagu.so`、`libDexHelper.so`、`libshella-2.10.6.so`、`libexec.so` | 命中率最高的一类；`.so` 名全等比对，其余按前缀比对（版本号后缀不固定） |
| 2 | `assets/` 下的条目名 | `assets/ijiami.dat`、`assets/ijiami.ajm`、`assets/libjiagu.so` | 原始 DEX 通常被加密塞在这里 |
| 3 | `<application android:name>` 类名 | `com.stub.StubApp`、`com.secneo.apkwrapper.ApplicationWrapper`、`com.tencent.StubShell.TxAppEntry`、`s.h.e.l.l.S` | `ApplicationInfo.className` 直接给，零成本 |

实现上有一处特意做的取舍：**一次 `ZipFile` 中央目录遍历同时产出 ABI 与壳特征**。
早期版本为了拿 ABI 就单独开过一次包，加壳识别如果另开一次，几百个包的扫描时间会翻倍；
现在条目名读完即弃（不把文件清单留在内存里），70 个包的明细阶段仍是同一量级。

```
for (entry : zip中央目录) {
    lower = entry.toLowerCase()
    if (lower.startsWith("lib/"))  命中 lib 特征表 → 厂商
    else                           命中 assets 特征表 → 厂商
}
if (applicationInfo.className != null) 命中类名特征表 → 厂商
同一厂商的多条证据合并（最多 3 条）：libjiagu.so × 5 个 ABI 只算一家
多厂商同时命中 → 厂商名用 "/" 拼接（如 360加固/爱加密），并保留各自证据
```

细节（完整特征表、判据可靠性、如何新增一家厂商、已知误报案例）见 **[`docs/detection.md`](docs/detection.md)**。

### 覆盖的厂商

**20 家**：360 加固 · 腾讯乐固 · 梆梆安全 · 爱加密 · 娜迦 · 阿里聚安全 · 百度加固 · 网易易盾 · 几维安全 ·
DexProtector · APKProtect(APKProtector) · AppGuard · DXShield · Kiro · NQShield · OLLVM-TTL · PangXie ·
TongfuShield · VDog · Gemalto，外加一个通用兜底特征 `com.shell.SuperApplication`（命中时标注为「未知壳(通用包装类)」）。

特征库有一半是从本机逆向工具库里的 **Detect It Easy 签名库**（`db\APK` 52 条 / `db\DEX` 29 条）机械导入的：
DIE 的判据 `APK.isArchiveRecordPresent("lib/armeabi-v7a/libprotectClass.so")` 与上面第 1、2 类判据完全同构，
所以搬的是**数据**而不是引擎（`die.exe` 是 6 MB 的 Windows Qt 程序，进不了 APK）。
抽取脚本 `tools\die-import.ps1` → 全量判据 `docs\die-signatures.tsv` → 人工筛选后并入 `Packers.java`。
选型理由、拒收了哪些判据、还能从这套工具里拿什么，见 **[`docs/tool-reuse.md`](docs/tool-reuse.md)**。

> 导入时**拒收**了 DIE 里 `assets/crash`、`assets/pk`、`assets/mode` 这类泛化名字（误报机器），
> 以及 `library_Unity` / `library_IL2CPP` 这类**框架**签名（混进来会把「用了 Unity」错报成「加了壳」）。
> 判据要能解释「为什么是这个壳」，而不是「这个名字长得可疑」。

> 表里的类名有坑，比如 `com.stub.StubApp` 是 **360 加固的老桩类**（与 `libjiagu.so` 成对出现），
> 不是腾讯乐固（乐固用 `com.tencent.StubShell.TxAppEntry`）。这类归属错误会把一个包判成「两家壳」，
> 所以新增/修改特征时**务必用真实样本回归一次**，别凭印象写。

## 界面说明

| 区域 | 内容 |
| --- | --- |
| 状态栏 | 设备型号 / API、应用总数（系统 / 三方）、带风险标记数、**已加壳数**、**流量/后台异常数**、共享签名组数、使用权限与网络统计状态、事件条数、分阶段耗时 |
| 搜索 | 应用名 / 包名 / 签名 SHA-256 前 8 位 / **加固厂商名**，实时过滤 |
| 只看有风险标记 | 勾选后只保留被打标的应用（仅第三方） |
| 只看流量 / 后台活动异常 | 勾选后只保留 `verdict != ok` 或「灭屏期间被拉起过」的应用 |
| 动作按钮 | 重新扫描 / 签名聚类 / **加固分布** / 导出 JSON / **流量概览** / 使用情况授权 |
| 列表行 | `标签 ⚠` + `包名 · 版本 · uid · 签名前缀 · 组件数(暴露数) · ↑上行 ↓下行/7d · 后台占比 · 灭屏拉起 N · 壳:厂商 · ⚠N` |
| 详情页 | 基本信息、风险标记、签名（SHA-256 / 主题 / 有效期）、共享签名数、**加固 / 加壳**、权限、组件与暴露清单、Authority、7 天前台时长、最近使用、**【流量】、【后台活动】**；可「复制全文」、可按需现算 APK SHA-256、可按需**分析 DEX 调用面**（结果追加到正文末尾） |

## 进一步：从「包里有什么」到「运行时做了什么」

很自然的下一个问题：能不能记录后台应用（比如 QQ）**调用了哪些信息、对手机做了什么**？
先把边界说清（完整分析见 [`docs/observability.md`](docs/observability.md)）：

| 想看的东西 | 免 root 的 APK 能做到吗 | 靠什么 |
| --- | --- | --- |
| 包结构 / 加壳 / 签名 / 组件 | ✅ **已实现** | 本仓库（L0） |
| 前台时长、最后使用时间 | ✅ 可做 | `UsageStatsManager`，需「使用情况访问」授权（L1） |
| 前台/后台切换、锁屏期间的活动、前台服务起停 | ✅ **已实现（聚合）** | `UsageEvents` 单遍聚合：`resumes_7d` / `background_resumes_7d` / `foreground_services_7d`（L1.5）；逐条时间线明细刻意不导出 |
| 按 uid 的流量字节（含前台/后台拆分） | ✅ **已实现** | `NetworkStatsManager`：`queryDetails` 拿总量、`queryDetailsForUidTagState` 拿前台，后台 = 总量 − 前台（L1.6） |
| 连了哪些域名 / IP | ⚠️ 需 VPN 授权 | `VpnService`（L2） |
| 通知内容 / 屏幕内容 | ⚠️ 需通知使用权 / 无障碍，极敏感 | L2，默认不做 |
| **引用了哪些敏感 API / SDK / 连哪些域名（静态）** | ✅ **已实现** | `DexSurface` 解 DEX 符号表（详情页按需，见 [`docs/call-surface.md`](docs/call-surface.md)） |
| **进程运行时调用了哪些 API、读了哪些文件、何时用了相机麦克风** | ❌ **做不到** | 只有 root / frida / eBPF 能看（L3） |

最后一行为什么做不到：`READ_LOGS`、`DUMP`、`GET_APP_OPS_STATS` 都是 `signature|privileged` 权限，
`/proc/<pid>` 有 hidepid + SELinux 隔离，`ptrace` 只允许同 uid —— **Android 的沙箱设计就是不让一个应用看见
另一个应用在干什么**。这不是"还没实现"，是权限模型层面关死的门。

可落地的部分做成了桌面侧只读脚本（不联网、结果只在本机）：

```powershell
# 抓 12 份系统视图（package/usagestats/netstats/alarm/jobscheduler/ps/activities/camera/audio/power/logcat），
# 按包名与 uid 过滤，生成 summary.md 并摘出「待判读」的行
.\tools\observe-adb.ps1 -Package com.tencent.mobileqq

# 没有设备也能验证命令构造
.\tools\observe-adb.ps1 -Package com.tencent.mobileqq -DryRun
```

它给的是**可辩护的事实**（它注册了定时唤醒 / 它在后台有流量 / 它此刻在录音），
而不是"它偷看了你的通讯录"这种只有特权层才能下的结论。输出目录 `capture/` 已进 `.gitignore`。

## 工程结构

```
AppScope-Packer/
├─ build.ps1                      无 Gradle 构建脚本（aapt2/javac/d8/zipalign/apksigner）
├─ app/
│  ├─ AndroidManifest.xml         权限只有 QUERY_ALL_PACKAGES + PACKAGE_USAGE_STATS
│  ├─ res/                        自适应图标 + strings/colors
│  └─ src/com/appscope/probe/
│     ├─ MainActivity.java        列表 / 搜索 / 风险筛选 / 加固分布 / 签名聚类 / 导出
│     ├─ DetailActivity.java      单应用详情（含【加固 / 加壳】段与现算哈希）
│     ├─ Scanner.java             枚举、风险规则、用量统计、一次 ZipFile 遍历（ABI + 壳）
│     ├─ Packers.java             ★ 加固 / 加壳特征表与匹配逻辑（纯 String，可单测）
│     ├─ SurfaceRules.java        ★ 调用面判据表：能力 / SDK / 壳字符串 / 反分析串（纯 String）
│     ├─ DexSurface.java          ★ DEX 符号表解析：能力、SDK、域名、IP、壳线索（纯 Java，可单测）
│     ├─ Traffic.java             ★ 流量聚合与判定：阈值、后台占比、突增、无网络权限（纯 Java，可单测）
│     ├─ TrafficProbe.java        NetworkStatsManager 采集：两次 queryDetails + 一次前台桶查询
│     ├─ Timeline.java            ★ 后台活动状态机：灭屏/锁屏 + 前台事件（纯 Java，可单测）
│     ├─ TimelineProbe.java       UsageEvents 采集：一次 queryEvents，单遍喂给聚合器
│     ├─ AppRecord.java           数据模型 + 详情文本 + JSON 序列化片段
│     ├─ JsonUtil.java            手写 JSON 转义（零依赖，别拼字符串手搓）
│     └─ ExportProvider.java      只读 ContentProvider，供「分享」交出导出文件
├─ test/
│  ├─ com/appscope/probe/PackerTest.java      21 条纯 JVM 用例
│  ├─ com/appscope/probe/DexSurfaceTest.java  47 条纯 JVM 用例（手搓最小 DEX）
│  ├─ com/appscope/probe/TrafficTest.java     57 条纯 JVM 用例（阈值边界 / 无 INTERNET 判定 / JSON）
│  ├─ com/appscope/probe/TimelineTest.java    38 条纯 JVM 用例（灭屏与锁屏状态机 / 接线）
│  └─ run-tests.ps1                           javac + java 直跑，不用模拟器
├─ tools/
│  ├─ observe-adb.ps1             桌面侧取证：抓 12 份系统视图，按包名/uid 过滤 + 生成汇总
│  └─ die-import.ps1              把 Detect It Easy 签名库解析成可审阅的 TSV（扩表用）
├─ samples/
│  └─ sample-export.desensitized.json      脱敏后的导出样例（包名全部虚构）
├─ release/
│  ├─ appscope-probe-v1.1.apk              预编译测试包（自签、非 debuggable、附 .sha256）
│  └─ README.md                            这个包是什么、怎么校验、脱敏核查结果
└─ docs/
   ├─ detection.md                判据与厂商特征全表、扩表流程、误报/漏报备忘
   ├─ call-surface.md              DEX 调用面分析：能答/不能答、解析流程、判据表、实测与校准记录
   ├─ tool-reuse.md               本机逆向工具库（D:\The Tool）哪些能搬进 APK、哪些只能留在 PC
   ├─ die-signatures.tsv          DIE 签名库抽出的 154 条判据（含 Source 溯源列）
   ├─ observability.md            从「包里有什么」到「运行时做了什么」：L0–L3 能力矩阵
   ├─ release-notes.md            变更记录：每个能力里程碑做了什么、验证到哪一步、推 GitHub 前还差什么
   └─ json-schema.md              导出 JSON 的字段说明
```

## 导出 JSON

顶层多了 `packer_groups`，每个 app 里多了 `packer` / `packer_evidence`：

```json
{
  "tool": "AppScope", "version": "1.1", "generated_at": "...",
  "device": { "model": "...", "sdk": 34 },
  "usage_access": true,
  "app_count": 3,
  "packer_groups": [
    { "packer": "360加固", "count": 1, "packages": ["com.example.packed.app"] }
  ],
  "apps": [
    { "package": "com.example.packed.app", "label": "示例加固应用",
      "version_name": "2.0.27", "version_code": 201, "uid": 10051,
      "packer": "360加固",
      "packer_evidence": "assets/libjiagu.so；application = com.stub.StubApp",
      "risks": ["已加壳(360加固)：DEX 被加密，静态审计需先脱壳", "..."]
    },
    { "package": "com.example.clean.app", "label": "示例普通应用",
      "packer": null, "packer_evidence": "" }
  ]
}
```

- `packer` 未命中时是 **`null`**（不是空串），便于 pandas 里 `df.packer.isna()` 直接过滤；
- `packer_evidence` 用「；」拼接多条证据，**最多 3 条**（同一个 `.so` 在 5 个 ABI 下不该算 5 条）；
- 多厂商同时命中时 `packer` 形如 `360加固/爱加密`；
- 完整字段表见 [`docs/json-schema.md`](docs/json-schema.md)，可直接运行的样例见
  [`samples/sample-export.desensitized.json`](samples/sample-export.desensitized.json)。

### 流量与后台活动（两种导出都会写）

这两块在**扫描时**就已经采集，所以「快速」和「含调用面」两种模式都会带上，导出本身不额外花时间：

```json
"net": {
  "window_days": 7, "available": true, "reason": "",
  "wifi": {"rx": 10485760, "tx": 2097152},
  "mobile": {"rx": 0, "tx": 0},
  "fg": {"rx": 8388608, "tx": 1048576},
  "bg": {"rx": 2097152, "tx": 1048576},
  "fg_bg_split": true, "bg_share": 0.200, "tx_share": 0.167,
  "daily_total": [1048576, 2097152, 1572864, 3145728, 2621440, 4194304, 4718592],
  "verdict": "ok",
  "evidence": ["后台上行 299.6 KB/天，占该包流量 20%", "上传占比 17%（下载是消费，大比例上传更像往外送）"]
},
"activity": {
  "window_days": 7, "available": true, "reason": "",
  "resumes_7d": 47, "background_resumes_7d": 6,
  "foreground_services_7d": 2, "background_foreground_services_7d": 1,
  "last_event_ts": 1767227564000,
  "last_event": "2026-01-01 03:12:44 ACTIVITY_RESUMED（灭屏/锁屏中）"
}
```

- `net.available: false` 时**必须读 `net.reason`**：那是「读不到」（未授权 / ROM 限制 / 移动网络 subscriberId 受限），不是「没有流量」；
- `activity: null` 表示该包 7 天内没有任何前台事件（从没用过），与「有记录但为 0」不是一回事；
- `verdict` 是枚举，阈值集中在 `Traffic.java` 顶部，改一行即可：

  | verdict | 触发条件（默认阈值） |
  | --- | --- |
  | `no_internet_permission` | 清单没请求 `INTERNET` 却有字节数 → 共享 uid / 系统代理 / 统计口径，三选一必须人工判 |
  | `background_upload` | 后台上行 ≥ 10 MB/天 **且** 后台占比 ≥ 70% **且** 上传占比 ≥ 50% |
  | `traffic_spike` | 今日 ≥ 20 MB **且** 今日 > 3 × 7 天日流量中位数（用中位数，单日暴涨不污染基线） |
  | `unavailable` | 查询失败；此时所有字节为 0，但 `available: false` |

- 顶层 `traffic_summary` / `usage_events_summary` 记录可用性、有流量的 uid 数、扫过的事件条数、耗时与边界说明；
- 同一个 `shared uid` 下的多个包会拿到**同一份数字** —— 系统的统计粒度就是 uid，这点没法在 APK 里拆开。

### 可选：把 DEX 调用面一起写进去

点「导出 JSON」先弹二选一（重活不默认开，与「哈希按需算」同一条原则）：

| 选择 | 成本 | JSON 里的 `call_surface` |
| --- | --- | --- |
| 快速 | 1~2 秒，与旧行为一致 | 每个 app 都是 `null` |
| 含调用面 | 逐包解 `classes*.dex`，150 包量级是分钟级 | 对象，下面这个形状 |

```json
"call_surface": {
  "parsed": true, "error": null, "elapsed_ms": 18,
  "dex_files": ["classes.dex"], "bytes": 86234,
  "types": 182, "methods": 467, "fields": 196,
  "capabilities": [
    { "label": "设备指纹", "count": 2,
      "symbols": ["Landroid/telephony/TelephonyManager;->getDeviceId",
                  "Landroid/provider/Settings$Secure;->getString"] }
  ],
  "sdks": ["友盟"], "domains": ["api.example.com"], "ips": [], "packer_strings": []
}
```

- 它是**符号引用面**：`capabilities[].count` 是「引用到几种符号」，不是运行时调用次数；
- `capabilities[].symbols` 最多 40 条，`count` 永远是完整条数；
- 读不到 APK 的包会写成 `{"parsed": false, "error": "读不到 APK：…"}`，不会静默消失；
- 顶层 `call_surface_included` / `call_surface_summary` 记录本次是否附带、成功与失败包数、总耗时；
- 详情页刚分析过的包导出时直接命中进程内缓存，不再重解。

## 测试

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\test\run-tests.ps1
```

`Packers`、`DexSurface`、`Traffic`、`Timeline`、`AppRecord` 都只处理 `String` / `byte[]` / 数字、不引用任何
`android.*` 类，所以判据、解析器、判定阈值与导出 JSON 片段都能在桌面上秒级回归，不需要模拟器。
当前 **163 条**用例（21 + 47 + 57 + 38）。

`PackerTest`（21 条）覆盖：三类判据、大小写不敏感、`.so` 版本号后缀、
多厂商合并、同厂商多证据不拆家、近似名不误报（`ijiami.dat.bak`、`libjiagu.so.txt`、`libjiagu.socks`）、空输入，
以及 9 条专门盯「从 DIE 导入的那批判据」——其中 2 条是**反向用例**：
DIE 里的泛化判据（`assets/crash`、`assets/pk`）必须不命中，`libil2cpp.so` / `libunity.so` 必须不算加固。

`DexSurfaceTest`（47 条）用手搓的最小 DEX（0x70 头 + 四张表 + `string_data_item`）覆盖：
五类能力、SDK、域名、IP（含 URL 里的 IP 与非 IPv4 噪声）、top 包榜、数组描述符、加固串、反分析串、
正文渲染，畸形输入（过短文件 / magic 不符 / 声明 2^30 条 `string_ids` / 坏 dex / `classes0.dex`）、
多 dex 按序号解析、跨 dex 计数累加与符号去重，以及**导出 JSON**（键名、`null` 语义、转义、
`symbols` 截断后 `count` 不减、与 `AppRecord` 拼接后的真实形状）和**缓存键语义**（同包复用、包一变就失效）。

**改特征表之后的固定动作**：先跑单测，再装到一台已有真实 App 的设备上看「加固分布」——
真实样本才能暴露归属错误（把 A 家的类名记成 B 家这种事，单测按你的错误预期写会一起错）。

`TrafficTest`（57 条）覆盖：Wi-Fi/移动与前台/后台的加法不串、ROM 只给合并桶时 `split=false`、
阈值边界（后台占比 / 上传占比 / 后台上行）、突增地板（3 KB → 12 KB 不报）、
「无 INTERNET 却有流量」优先级最高、`unavailable` 与「0 字节」必须可区分、中位数（含零与空数组）、
`verdict` 幂等、JSON 键名 / 三位小数 / 转义 / 括号配平、shared uid 下 `copy()` 的独立判定，以及它与 `AppRecord` 拼接后的真实形状。

`TimelineTest`（38 条）覆盖：亮屏 / 灭屏 / 锁屏 / 关机开机四种状态下的 `background_resumes_7d`、
前台服务计数、`OTHER` 与空包名不计入、多包互不影响、`last_event` 文案、`line()` 在无前台记录时为空、
JSON 字段与 `activity: null` 的语义。

端到端自测建议顺序：

1. `-Release` 构建 → `aapt2 dump badging` 确认无 `application-debuggable`；
2. `apksigner verify -v` 退出码 0（v2/v3 均通过）；
3. `adb install -r` → 启动 → 无 FATAL；
4. 顶栏 `已加壳 N` 与「加固分布」条目数一致；搜索厂商名能筛出同样的包；
5. 导出 JSON → `ConvertFrom-Json` 解析通过 → 核对 `packer` / `packer_evidence` / `packer_groups` 三类字段；
   （快速导出时还要确认 `call_surface_included: false` 且每个 app 的 `call_surface` 都是 `null`）
6. 详情页点「分析 DEX 调用面」：对**本工具自己**应报出「反射 ← `Field.get`」「读取已安装应用 ←
   `getInstalledPackages`」（这两个是本项目真在用的 API）；对加固包至少要能跑完不崩
   （业务 DEX 被加密时可能只剩壳的引用面，正文会写明「未命中不代表没有该能力」）。
7. 导出时选「含调用面」：状态栏应从 `调用面 1/N` 走到 `N/N`，期间 **不 ANR**、可返回；
   产物里 `call_surface_included: true`、`call_surface_summary.failed` 只统计真的读不到的包；
   刚在详情页分析过的那个包，`call_surface.elapsed_ms` 明显小于其他包（命中缓存）。
8. 流量自测：先用 `adb shell dumpsys netstats detail | Select-String 'uid=10'` 记一个真实数字，
   与应用里同一个 uid 的包的 `↑/↓` 对拍（数量级一致即可，注意 KB/MB 换算）；
   关掉移动数据再重扫，`traffic_summary.reason` 应说明移动网络不可读，而**不能**把蜂窝流量写成 0。
9. 后台活动自测：锁屏放置 10 分钟再解锁重扫 —— 期间被拉起过的包
   `background_resumes_7d > 0`，列表行出现 `灭屏拉起 N`，详情页【后台活动】的 `last_event` 带「灭屏/锁屏中」；
   同时确认 `usage_events_summary.events` 与 `dumpsys usagestats` 的量级相当（几十到几万条）。

## 常见问题

| 现象 | 原因 / 处理 |
| --- | --- |
| aapt2 报 `Failed to stat file ... android.jar` | 路径含中文（用户名是中文时 SDK 默认就在中文路径下）。脚本会把 SDK junction 到 ASCII 暂存区；自建目录时也保持纯 ASCII |
| d8/apksigner 报 `JAVA_HOME is set to an invalid directory` | `JAVA_HOME` 指向了已删除的 JDK。用 `-Jdk 'C:\Program Files\Java\jdk-16'` 指定 |
| 脚本报「字符串缺少终止符」等语法错 | `.ps1` 被存成了 UTF-8 无 BOM，PowerShell 5.1 按 ANSI 读中文注释。改存 UTF-8 with BOM |
| 手机上覆盖安装失败（`INSTALL_FAILED_UPDATE_INCOMPATIBLE`） | 两次构建用的签名密钥不同。用 `-Keystore` 复用同一个 keystore，或先卸载再装（会清掉导出目录） |
| 7 天用量全是 0 | 没授权。点「使用情况授权」跳到系统设置打开开关（华为：设置 → 应用 → 应用管理 → ⋮ 特殊访问权限 → 使用情况访问） |
| 应用列表比预期少 | 部分 ROM 对 `QUERY_ALL_PACKAGES` 另有白名单；manifest 里的 `<queries>` 兜底只能保住「带启动器入口」的应用 |
| 「加固分布」是空的 | 这台设备上装的 App 都没有命中内置特征（自研壳/改名壳会漏）—— 不是故障 |
| 首次扫描要好几秒 | 首次冷启动要做 JIT + 首次 `queryUsageStats`；之后同一台机器稳定在 1 秒内 |

## 脱敏声明

本仓库**刻意不含**下列内容，公开/分享前也请不要补进去：

- 真实设备的序列号、IMEI、机型标识、局域网地址；
- 任何用户目录绝对路径（`C:\Users\<用户名>\...`）、内网工程名；
- 真实设备的应用清单与导出 JSON 原件（`samples/` 里的包名、标签全部虚构，域名一律 `com.example.*`）；
- 签名密钥（`*.keystore` / `*.jks`）、口令、证书指纹 —— `.gitignore` 已排除，构建脚本也不再写死口令；
- 真实样本的包名与截图里的应用列表（文档中只保留「厂商 + 证据条目」这类公开特征）。

密钥自己保管：`-Release` 首次构建会生成 `appscope-release.keystore`（默认在暂存区，并复制到 `build\`）。
**换了密钥，手机上就只能卸载重装**，导出目录里的历史 JSON 也会一起没。

## 免责

仅供**自有设备**上的合规自查、以及加固/加壳技术的学习研究使用。
它不提供脱壳能力，也不绕过任何安全机制；因使用本工具产生的任何后果由使用者自行承担。
本仓库未声明开源许可证（保留所有权利），如需复用请先联系作者。
