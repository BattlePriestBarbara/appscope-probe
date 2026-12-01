# 变更记录（Release Notes）

本文件记录**值得写进 GitHub Release / CHANGELOG 的变更**，一句一条，不重复 README 的能力介绍。

> 仓库目前**没有配置 remote**（`git remote -v` 为空），所以下面最新的一条就是「**待推送**」状态。
> 想看清逐条实现，看 `git log`；想看能力边界与判据来源，看 [`README.md`](../README.md) 与 `docs/`。

约定：小标题里的 `v1.x` 是**能力里程碑**，与 `AndroidManifest.xml` 的版本号一致
（当前 `versionCode 2` / `versionName 1.1`，导出 JSON 顶层的 `"version": "1.1"` 也是这个值）。
二进制产物放 [`release/`](../release/README.md)，那里有哈希与脱敏核查结果。

---

## v1.1 · 流量与后台活动（待推送）

| 项目 | 值 |
| --- | --- |
| 提交 | `07f910e` feat(traffic): L1.6 按 uid 流量 + L1.5 后台活动（免新权限）；`06ae453` docs(observability) 勘误 |
| 日期 | 2026-12-01 |
| 新增权限 | **无**（复用已有的 `PACKAGE_USAGE_STATS`，仍然没有 `INTERNET`） |
| 新增源码 | `Traffic.java` 431 行 · `TrafficProbe.java` 225 行 · `Timeline.java` 256 行 · `TimelineProbe.java` 115 行 |
| 新增测试 | `TrafficTest` 57 条 · `TimelineTest` 38 条（全套 163 条，4 个套件全过） |
| 产物体积 | release APK **70,275 字节**（v1.0 为 41,603 字节） |
| 预编译测试包 | [`release/appscope-probe-v1.1.apk`](../release/appscope-probe-v1.1.apk)（`versionCode 2` / `versionName 1.1`，自签 `CN=AppScope`，非 debuggable，SHA-256 `76E42DAA…995B2F`） |

### 一句话

扫描时顺手把「**这个包 7 天用了多少流量、其中多少是你不用它时产生的、灭屏期间它有没有自己跳出来**」
一起算出来，并把结论写成可反驳的枚举 + 数字，而不是一个分数。

### 新增能力

| 能力 | 实现 | 落点 |
| --- | --- | --- |
| 按 uid 字节数（Wi-Fi / 移动分开，近 7 天按天落桶） | `NetworkStatsManager.queryDetails` | `net.wifi` / `net.mobile` / `net.daily_total` |
| 前台 / 后台拆分 | 总量 − `queryDetailsForUidTagState(..., STATE_FOREGROUND)` | `net.fg` / `net.bg` / `net.fg_bg_split` |
| 流量判定 | `Traffic.judge()`，阈值集中在文件顶部 | `net.verdict` + `net.evidence` |
| 后台活动 | 一次 `queryEvents` 单遍聚合（不落逐条事件） | `activity.background_resumes_7d` 等 |

### 判定规则（`Traffic.judge()`）

| verdict | 条件 | 说明 |
| --- | --- | --- |
| `no_internet_permission` | 清单没请求 `INTERNET` 却读到字节 | 共享 uid / 系统代理 / ROM 统计口径，声明面与观测面矛盾 |
| `background_upload` | 后台上行 ≥ 10 MB/天 **且** 后台占比 ≥ 70% **且** 上传占比 ≥ 50% | 不用它时在往外送 |
| `traffic_spike` | 今日 ≥ 20 MB **且** > 3 × 7 天日流量中位数 | 一次性大量拉取/上传；用中位数，单日暴涨不污染基线 |
| `ok` | 以上都不满足 | 总量大不报警：前台看视频的流量是正常消费 |
| `unavailable` | 查询失败，字节写 0 但 `available:false` + `reason` | **0 与「读不到」严格区分** |

### 导出 JSON 的变化（`docs/json-schema.md` 同步更新）

顶层新增：

- `traffic_summary`：`available` / `reason` / `uids` / `window_days` / `elapsed_ms` / `boundary`
- `usage_events_summary`：`available` / `reason` / `events` / `window_days` / `elapsed_ms` / `boundary`
- `timings_ms` 增加 `net` / `events`（现在共 6 段：`enumerate` / `usage` / `records` / `net` / `events` / `surface`）

每个 `apps[]` 元素新增：

- `internet_permission`（bool）：直接读 `PackageInfo.requestedPermissions`
- `net{...}`：`window_days` / `available` / `reason` / `wifi{rx,tx}` / `mobile{rx,tx}` / `fg{rx,tx}` / `bg{rx,tx}` /
  `fg_bg_split` / `bg_share` / `tx_share` / `daily_total[]` / `verdict` / `evidence[]`
- `activity{...}`：`window_days` / `available` / `reason` / `resumes_7d` / `background_resumes_7d` /
  `foreground_services_7d` / `background_foreground_services_7d` / `last_event_ts` / `last_event`

`activity: null` 表示**该包在 7 天窗口内没有任何前台事件**，与「有记录但计数为 0」刻意区分。

### 界面变化

- 列表行：`↑上行 ↓下行/7d · 后台 N% · 灭屏拉起 N`
- 新增勾选 `只看流量 / 后台活动异常`（筛 `verdict != ok` 或 `background_resumes_7d > 0`）
- 新增按钮 `流量概览`（Top 15 + 异常计数 + 可用性原因）
- 详情页新增【流量】与【后台活动】两段，都带边界说明
- 状态栏：`网络统计：可用 · 事件 N 条 · 总 … ms（枚举 / 用量 / 网络 / 事件 / 明细）`
- 风险列表只加两行：`流量：<判定文本>`、`灭屏/锁屏期间进入前台 N 次`（`ok` 的包不加，否则筛选失效）

### 这一版踩到的两个坑（已写进代码注释与 `observability.md`）

1. **公开 SDK 没有 `NetworkStats.Bucket.STATE_BACKGROUND`**：API 34 的 `android.jar` 只有
   `STATE_ALL` / `STATE_DEFAULT` / `STATE_FOREGROUND`（用 `javap` 逐个核过）。所以后台量只能用
   「总量 − 前台桶」反推，而不是猜一个私有常量。
2. **`NetworkStats` 是 `AutoCloseable`**：几百个包 × 多种网络类型不 `close()` 会耗尽 binder fd，
   采集器里每次查询都包了 `finally`。
   附带一条：移动网络 `subscriberId` 在 Android 10+ 拿不到 → 降级为「只统计 Wi-Fi」并写明原因。

### 边界（不要过度解读）

- **字节数里没有目的地**：`net` 只能证明「这个包发了/收了多少」，不能证明「发给了谁」。
  要域名/IP 得走 `VpnService`，那需要 `INTERNET` 权限，会破坏本仓库「不联网」的承诺 —— 见
  [`observability.md`](observability.md) §4.3 / §7。
- **`resumes_7d` ≠ 谁把它拉起来的**：只能证明「灭屏/锁屏期间它进过前台」，
  定位拉起义来源要看 L3（frida / eBPF / `dumpsys activity` 历史），本工具不碰。
- **共享 uid 是系统粒度**：同一 shared uid 下多个包会读到完全相同的字节数，这不是 bug；
  但判定按包各自做（`Traffic.Report.copy()`），否则后一个包的 `verdict` 会覆盖前一个。
- **前后台拆分不保证可用**：个别 ROM 只给合并桶，此时 `fg_bg_split:false`，
  后台 0 不等于「没有后台流量」。

### 验证情况（本机 2026-12-01）

| 检查 | 结果 |
| --- | --- |
| `.\test\run-tests.ps1` | 4 个套件全 `ALL PASS`，共 **163 条**（21 + 47 + 57 + 38） |
| `.\build.ps1 -Debuggable` | 成功，`build\appscope-probe-debug-debuggable.apk` **70,275 字节** |
| `.\build.ps1 -Release` | 成功，`build\appscope-probe-v1.1.apk` **70,275 字节**，证书 SHA-256 `cdce00d4…956567`（与 v1.0 同一把 key → 可覆盖升级） |
| 脱敏核查 | 逐条目扫 9 个 zip 条目（dex / arsc / 清单 / 签名块）：用户名、本机路径、邮箱、IPv4、设备型号全 0 命中；仅 DEX 字符串池里 `localhost` 2 处（`DexSurface` 域名过滤规则串）。明细见 [`release/README.md`](../release/README.md) |
| 产物一致性 | SHA-256 `45D14A973A8590AB094EB95CBDD6D84C920EFDEE8E4032E376274DDF4CB11448`，桌面副本与之逐位相同 |
| APK 内含新类 | 解 `classes.dex` 常量池确认 `TrafficProbe` / `TimelineProbe` / `Traffic` / `Timeline` 均在 |
| 样例 JSON | `samples/sample-export.desensitized.json` 三个包分别演示 `ok` / `background_upload` / `no_internet_permission`（第三个 `activity: null`），`ConvertFrom-Json` 通过 |
| 文档同步 | README（能力表 / UI 表 / 观测表 / 源码树 / 测试数 / 新增「流量与后台活动」JSON 节）、`json-schema.md`、`observability.md`（L1.5 / L1.6 标记为已实现、§3.4 换成真实 JSON、§8 已完成、§9 新增 `queryDetailsForUidTagState` 行） |

**尚未做真机验收**（见文末「发布前待办」第 2 项），所以上面只能算「编译 + 纯 JVM 逻辑 + 产物结构」三级验证。

### 已知问题

1. 「含调用面」导出仍**没有取消按钮**：几百个包是分钟级，期间只能等（见待办 3）。
2. `Timeline` 刻意只导出聚合计数：逐条事件会让文件大一两个数量级，而结论不需要它。

（原「导出 `version` 未随能力递增」已在本次一并解决：`versionCode 2` / `versionName 1.1`，
导出顶层 `"version": "1.1"`，样例 JSON 同步。）

---

## v1.0.x · 已提交、同样未推送

| 提交 | 一句话 | 影响面 |
| --- | --- | --- |
| `22064ce` | **v1.0 侦察器**：离线只读应用清单 + 加固/加壳识别 | 打底：枚举、签名聚类、风险标记、导出 JSON、`Packers` / `Scanner` |
| `7eca692` | 运行时观测能力分层 L0–L3 + 免 root 桌面取证脚本 | 新增 `docs/observability.md`、`tools/observe-adb.ps1` |
| `d95475c` | 从 Detect It Easy 签名库导入 75 条加固判据 + 「哪些工具能搬进 APK」选型 | `docs/die-signatures.tsv`（DIE 候选判据全表）、`Packers.java` 中标注来源的 75 条、`docs/detection.md`、`docs/tool-reuse.md`、`tools/die-import.ps1` |
| `f4bd4f6` | DEX 调用面分析（详情页按需解符号表） | 新增 `DexSurface.java` / `SurfaceRules.java`、`docs/call-surface.md`、`DexSurfaceTest` 47 条 |
| `07da67f` | 导出 JSON 可选附带 `call_surface` | `Scanner.exportJson(..., ExportProgress)`、UI 导出对话框、`call_surface_summary` |
| `06ae453` | 观测文档勘误：`querySummaryForUid` 不存在、`TYPE_*` 而非 `TRANSPORT_*`、补前后台拆分与 `AutoCloseable` 坑 | 仅 `docs/observability.md`（v1.1 的实现依据） |

## 推送到 GitHub 的操作清单

```powershell
cd D:\AppScope-Packer

# 1. 先确认工作区干净、没有把产物/密钥带进去
git status --porcelain
git ls-files | Select-String -Pattern '\.apk$|\.keystore$|\.jks$|local\.json$'   # 期望：无输出

# 2. 配 remote 并推（把 <你> 换成自己的账号）
git remote add origin https://github.com/<你>/AppScope-Packer.git
git push -u origin main
```

`.gitignore` 已经排除了 `build/`、`out/`、`*.apk`、`*.keystore`、`samples/local/`、`capture/`，
所以产物与签名材料不会入库；样例 JSON 用的是脱敏文件 `samples/sample-export.desensitized.json`。

## 发布前待办

| # | 事项 | 为什么现在必须决定 |
| --- | --- | --- |
| 1 | ~~是否递增版本号~~ **已完成**：`versionCode 1 → 2` / `versionName 1.0 → 1.1`，导出顶层 `"version": "1.1"`、README 版本行与样例 JSON 同步 | 原风险：下游按 `1.0` 解析会以为没有 `net` / `activity` |
| 2 | 真机三项验收：①`dumpsys netstats detail` 与本工具 `↑/↓` 数量级对拍；②关掉移动数据后 `traffic_summary.reason` 说明蜂窝不可读而**不是** 0；③锁屏 10 分钟后重扫，被拉起过的包 `background_resumes_7d > 0` 且 `last_event` 含灭屏/锁屏 | 纯 JVM 测试覆盖不到 ROM 差异，这三条是唯一能证伪「可用」的方式 |
| 3 | 给「含调用面」导出加取消（`AtomicBoolean` + `ExportProgress` 返回 `boolean`） | 分钟级无反馈且不可中断，是当前最大体验缺口 |
| 4 | 决定要不要补 `events_7d` 逐条明细 | 与「结论不需要它」的判断相反时才做；目前刻意不做 |
| 5 | 启用 GitHub Releases 后，把 `release/*.apk` 迁到 Releases、仓库只留最新一版 | 仓库放二进制会让 clone 变慢；现在 70 KB 可以接受，长期不行 |

