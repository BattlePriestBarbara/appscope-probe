# 从「包里有什么」到「运行时做了什么」

本文回答一个很自然、但必须先泼冷水的问题：

> 能不能进一步记录后台软件（比如 QQ）的进程**调用了哪些信息**、**对手机做了什么**？

## 0. 一句话结论

| 你想知道的 | 免 root 的普通 APK 能做到吗 | 说明 |
| --- | --- | --- |
| QQ 这个包**有没有加固、谁签的、开了哪些组件** | ✅ 已实现 | 本仓库当前能力（L0） |
| QQ **什么时候在前台、前台多久、几天没用过** | ✅ 可以（聚合） | `UsageStatsManager`，需「使用情况访问」授权 |
| QQ **走了多少流量** | ✅ 可以（按 uid 的字节数） | `NetworkStatsManager`，同样需要该授权 |
| QQ **什么时候被拉起、有没有开前台服务、锁屏期间有没有活动** | ⚠️ 只能**推断** | `UsageEvents` 的屏幕/锁屏/前台服务事件，精度到事件级，不等于"谁拉起了它" |
| QQ **往哪些域名/IP 连** | ⚠️ 需用户再授权（VPN 服务） | `VpnService` 本地抓 DNS/SNI/目的地址 |
| QQ **弹了什么通知、通知里写了什么** | ⚠️ 需用户再授权（通知使用权） | `NotificationListenerService` |
| QQ **屏幕上显示/点了什么** | ⚠️ 需用户再授权（无障碍），且极敏感 | `AccessibilityService` |
| QQ **进程调用了哪些系统 API、读了哪些文件、何时用了相机/麦克风** | ❌ **做不到** | 需要 root / frida / eBPF / 特权 AppOps 历史，见第 1 节 |

一句话：**Android 的沙箱设计就是为了让"别的应用看不见我干了什么"**。
第三方应用只能拿到系统主动公开的聚合事实；进程内部的调用序列只有 root 层能看。

## 1. 为什么「记录 QQ 调用了哪些 API」在普通 APK 上不可能

不是"没实现"，是权限模型与内核层面堵死了：

| 手段 | 挡在哪里 |
| --- | --- |
| 读 `logcat` 看别的应用日志 | `READ_LOGS` 是 `signature\|privileged\|development` 级权限；Android 4.1 起应用只能看自己的日志 |
| `AppOpsManager.getHistoricalOps()`（谁用过相机/定位的历史） | 需要 `GET_APP_OPS_STATS`（`signature\|privileged`），只给系统应用 |
| `dumpsys`（alarm / jobscheduler / batterystats / netstats 全量） | `dumpsys` 走 `DUMP` 权限（`signature\|privileged`），普通应用调不动 |
| 读 `/proc/<pid>/` 的 maps / fd / 内存 | Android 7 起 `/proc` 挂 `hidepid`，SELinux 又按域隔离，跨 uid 直接 `EACCES` |
| `ptrace` 附加别的进程 | 只允许同 uid 或 root；目标应用往往还有反调试 |
| hook 系统调用 | 需要 root（Xposed/LSPosed/frida-server/eBPF） |

所以「记录 QQ 进程调用了哪些信息」这件事，**只有 L3（root / 内核层）才成立**；
而且这类应用普遍有加固 + 反调试，工程量远超"装个 APK"。

## 2. 能力分层

| 层 | 需要什么 | 能观测到什么 | 典型用途 | 本仓库 |
| --- | --- | --- | --- | --- |
| **L0 静态** | 装个 APK | 包名、签名、组件、权限、APK 里有没有壳特征 | 判断"这是什么、可不可疑" | ✅ 已实现 |
| **L1 聚合用量** | L0 + 使用情况访问授权 | 前台时长、最后使用时间（按天聚合） | "谁在偷跑、谁很久没开" | ✅ 已实现（7 天前台时长 + 最近使用） |
| **L1.5 事件时间线** | 同上 | 前台/后台切换、屏幕亮灭、锁屏、前台服务起停、通知出现 | "锁屏期间被拉起"这类行为 | ✅ 已实现（**按包聚合**：进入前台 / 灭屏拉起 / 前台服务次数；不导出逐条明细） |
| **L1.6 网络字节** | 同上 | 按 uid 的收发字节数（Wi-Fi / 移动网络，按天，含前台/后台拆分） | "后台流量大户" | ✅ 已实现（`verdict` + `evidence`，见 §3.4） |
| **L2 授权增强** | 用户再单独授权 | 通知内容、屏幕内容、连接目标域名 | 深度取证 | 📋 设计（v1.2，默认关闭） |
| **L3 root / 内核** | root + frida / eBPF / ADB | syscall、文件访问、内存、完整 dumpsys、全量日志 | 真正的"它做了什么" | 仅桌面脚本（`tools/observe-adb.ps1`，需 ADB） |

## 3. L1.5 / L1.6：免 root 就能加的东西（可直接进本项目）

### 3.1 事件时间线：`UsageEvents`

```java
UsageStatsManager usm = (UsageStatsManager) ctx.getSystemService(Context.USAGE_STATS_SERVICE);
UsageEvents ev = usm.queryEvents(begin, end);   // 需要「使用情况访问」授权
while (ev.hasNextEvent()) {
    UsageEvents.Event e = new UsageEvents.Event();
    ev.getNextEvent(e);
    // e.getPackageName() / e.getEventType() / e.getTimeStamp()
}
```

能拿到的事件类型（随 API 级别递增，低版本只有前两种）：

| 事件 | 含义 | 备注 |
| --- | --- | --- |
| `ACTIVITY_RESUMED`（旧名 `MOVE_TO_FOREGROUND`） | 某应用进入前台 | 最主要的"它动了"信号 |
| `ACTIVITY_PAUSED` / `ACTIVITY_STOPPED` | 退到后台 / 停止 | 与上一条配对可算前台时长 |
| `SCREEN_INTERACTIVE` / `SCREEN_NON_INTERACTIVE` | 亮屏 / 灭屏 | 高版本才有；灭屏后的应用活动值得看 |
| `KEYGUARD_SHOWN` / `KEYGUARD_HIDDEN` | 上锁 / 解锁 | 同上 |
| `FOREGROUND_SERVICE_START` / `FOREGROUND_SERVICE_STOP` | 前台服务起停 | 高版本才有；常被用来"常驻" |
| `NOTIFICATION_SEEN` | 通知被展示 | 高版本才有；**不含通知内容** |
| `DEVICE_SHUTDOWN` / `DEVICE_STARTUP` / `USER_INTERACTION` | 关机 / 开机 / 用户交互 | 辅助定位 |

**能推断什么**：某个包在「灭屏 + 锁屏」期间出现 `ACTIVITY_RESUMED` 或 `FOREGROUND_SERVICE_START` → 它在后台主动活动过。
**不能推断什么**：是谁把它拉起来的（推送？自启动？另一个应用？）—— 那要看 `dumpsys alarm` / `jobscheduler`（L3）。

### 3.2 网络字节：`NetworkStatsManager`

```java
NetworkStatsManager nsm = (NetworkStatsManager) ctx.getSystemService(Context.NETWORK_STATS_SERVICE);
// 同样需要 PACKAGE_USAGE_STATS（就是"使用情况访问"授权）
// 第一个参数是 ConnectivityManager.TYPE_WIFI / TYPE_MOBILE —— 不是 NetworkCapabilities.TRANSPORT_*
// （android.jar API 34 实测：没有 querySummaryForUid 这个方法；按 uid 查只有 queryDetailsForUid）
NetworkStats s = nsm.queryDetailsForUid(ConnectivityManager.TYPE_WIFI, null, begin, end, uid);
try {
    NetworkStats.Bucket b = new NetworkStats.Bucket();
    while (s.hasNextBucket()) {
        s.getNextBucket(b);
        // b.getState() 区分 STATE_FOREGROUND / STATE_BACKGROUND —— 这才分得出"后台偷传"
        long rx = b.getRxBytes(), tx = b.getTxBytes();
    }
} finally {
    s.close();   // NetworkStats 是 AutoCloseable：几百个包逐个查还不 close，会把 binder fd 耗光
}
```

- 精度是**字节数聚合**，不是连接记录：只知道"今天走了 12 MB"，不知道"连了哪台服务器"；
- `Bucket.getState()` 能拆出**前台 / 后台**两段 —— 这是本层最有用的一个维度：「后台 24h 上行 80 MB」比「总流量 300 MB」可疑得多；
- 想一次拿全设备所有 uid 的桶，用 `queryDetails(TYPE_WIFI, null, begin, end)` 只调一两次、在内存里按 uid 聚合（几百个包逐个 `queryDetailsForUid` 就是几百次 binder 往返 + 几百个 `NetworkStats` 句柄）；
- 移动网络的 `subscriberId` 参数在 Android 10+ 普通应用拿不到（`getSubscriberId()` 返回 null），传 `null` 在部分 ROM 上抛 `SecurityException`：这类失败要显示"不可用"，不能显示 0；
- 移动网络与 Wi-Fi 要分开查（`TYPE_MOBILE` / `TYPE_WIFI`），合并成一个数就丢掉了"后台走蜂窝"这个关键信号；
- 要连接目标，得走 L2 的 `VpnService`；
- 部分 ROM（含部分华为/荣耀机型）对该接口有额外限制，可能返回空 —— UI 上要明确提示"不可用"，而不是显示 0。

### 3.3 硬件占用快照

「它此刻是不是在用相机/麦克风」，Android 12+ 有隐私指示器（系统 UI），**但没给第三方历史 API**。
应用内只能确认自己的使用；判断别人得靠桌面侧 `dumpsys`（`tools/observe-adb.ps1` 已包含）：

```powershell
adb shell dumpsys media.camera | Select-String 'Client|com.tencent.mobileqq'
adb shell dumpsys audio        | Select-String 'Recording|com.tencent.mobileqq'
```

### 3.4 已实现的数据形态（v1.1）

每个应用多了 `net` 与 `activity` 两段（字段说明见 [`json-schema.md`](json-schema.md) 的「v1.1 行为字段」），
判定结果由 `Traffic.verdict` 给出，**只有枚举 + 证据，没有评分**：

```json
{
  "package": "com.example.im.app",
  "fg_ms_7d": 1830000,
  "internet_permission": true,
  "net": {
    "window_days": 7, "available": true, "reason": "",
    "wifi": {"rx": 10485760, "tx": 2097152},
    "mobile": {"rx": 2097152, "tx": 524288},
    "fg": {"rx": 11534336, "tx": 1048576},
    "bg": {"rx": 1048576, "tx": 1572864},
    "fg_bg_split": true,
    "bg_share": 0.106, "tx_share": 0.179,
    "daily_total": [1048576, 2097152, 1572864, 3145728, 2621440, 4194304, 4718592],
    "verdict": "ok",
    "evidence": ["后台上行 219.4 KB/天，占该包流量 11%", "上传占比 18%", "今日 4.5 MB，日流量中位数 2.6 MB"]
  },
  "activity": {
    "window_days": 7, "available": true, "reason": "",
    "resumes_7d": 47, "background_resumes_7d": 6,
    "foreground_services_7d": 2, "background_foreground_services_7d": 1,
    "last_event_ts": 1767227564000,
    "last_event": "2026-01-01 03:12:44 ACTIVITY_RESUMED（灭屏/锁屏中）"
  }
}
```

`background_resumes_7d`（灭屏或锁屏期间的进入前台次数）是最有信息量的一个数：它把"7 天用了多久"
升级成"**它有没有在你不用它的时候自己动**"。

「流量过大 / 未知流量」怎么判，全在 `Traffic.judge()` 里，四条判据：

| 判据 | 默认阈值 | 想抓住什么 |
| --- | --- | --- |
| 无 INTERNET 权限却有字节 | `!internet_permission && total > 0` | 共享 uid / 系统代理 / ROM 统计口径 —— 声明面与观测面直接矛盾 |
| 后台持续上传 | 后台上行 ≥ 10 MB/天 且 后台占比 ≥ 70% 且 上传占比 ≥ 50% | 不用它时在往外送 |
| 单日突增 | 今日 ≥ 20 MB 且 > 3 × 7 天日流量中位数 | 一次性大量拉取/上传 |
| （不作为判据）总量大 | — | 前台看视频的大流量是正常消费，不该报警 |

**"传给谁"仍然不在这层**：字节数里没有目的地。要域名/IP 只能上 L2 的 `VpnService`，
而 VPN 需要 `INTERNET` 权限（转发流量），会破坏本仓库"不联网"的设计承诺 —— 见 §4.3 与 §7。

## 4. L2：三条需要用户单独授权的"重武器"

默认关闭，必须由用户在系统设置里手动开，且 UI 上要写清"这会看到什么"。

### 4.1 通知使用权（`NotificationListenerService`）

- **能看到**：所有应用通知的标题、正文、包名、时间（IM 类应用收到的消息原文就在里面）；
- **看不到**：应用内部行为、通知之外的数据；
- **代价**：等于把整台手机的通知流交给这个应用 —— 只在自己手机上用，别装来路不明的同类工具。

### 4.2 无障碍（`AccessibilityService`）

- **能看到**：屏幕上的文本、窗口切换、点击 —— 免 root 观察"它在界面上做了什么"的唯一途径；
- **代价极高**：能读密码框、能代点，属最高敏感权限；本仓库不打算内置常驻无障碍服务；
- 一次性取证用 `adb shell uiautomator dump` 更克制。

### 4.3 本地 VPN（`VpnService`）

- **能看到**：每个连接的**目的 IP:端口、DNS 查询、TLS SNI**（可做域名级统计）；
- **看不到**：HTTPS 正文（除非装自签 CA 做中间人 —— 那是另一类操作，会破坏目标应用的安全假设，不建议）；
- **代价**：接管全部流量，稳定性与耗电都要考虑；同样"只给自己用"。

## 5. L3：root / 内核层才有的事实

| 想确认 | 命令 / 工具 |
| --- | --- |
| 谁定时拉起它 | `adb shell dumpsys alarm`、`dumpsys jobscheduler` |
| 它是否在跑、pid/uid | `adb shell ps -A`、`dumpsys activity processes` |
| 它开过哪些前台服务 | `dumpsys activity services` |
| 唤醒锁、耗电归因 | `dumpsys power`、`dumpsys batterystats` |
| 全量日志（含别的应用） | `adb logcat -b all`（shell 身份可以，普通应用不行） |
| 系统调用序列 | `strace -f -p <pid>`、eBPF（bpftrace）、frida hook |
| 文件与内存 | `/proc/<pid>/maps`、`/proc/<pid>/fd`（root 下可读） |

注意：这类应用普遍带加固 + 反调试（frida 检测、ptrace 自保护），L3 也不是"一条命令就有答案"。
本项目只负责 L0 —— **先认出它有没有壳**，再决定要不要往 L3 投入。

## 6. 以 QQ 为例：一次"它做了什么"的取证剧本

目标不是"看聊天内容"（越界且危险），而是回答三个可辩护的问题：
**① 它是不是在我不用的时候自己活动？② 它联系了谁（域名级别）？③ 它占用了哪些硬件/资源？**

**第 1 步（手机侧，本 APK）**：L0 看壳与组件 → 目标：`packer` 不为 null 说明静态分析基本失明，
后续只能走动态路线。

**第 2 步（桌面侧，`tools/observe-adb.ps1`）**：

```powershell
# 一条命令抓 12 份系统视图，按包名/uid 过滤，生成 summary.md
.\tools\observe-adb.ps1 -Package com.tencent.mobileqq

# 只打印将执行的命令、不真跑（无设备时也能验证参数构造）
.\tools\observe-adb.ps1 -Package com.tencent.mobileqq -DryRun
```

**第 3 步（判读）**：

| 现象 | 能得出的结论 | 不能得出的结论 |
| --- | --- | --- |
| `dumpsys alarm` 里有它的 `RTC_WAKEUP` | 它注册了定时唤醒 | 是哪条业务触发的 |
| `jobscheduler` 里有它的 job 且 last run 很频繁 | 它用 JobScheduler 做周期任务 | 任务内容 |
| `usagestats` 里灭屏期间有前台事件 | **它在你不用时活动过** | 是被推送唤醒还是自启动 |
| `netstats` 显示后台仍有稳定上行 | 它有后台通信 | 通信内容、对端域名（要 VPN 层） |
| `dumpsys audio` 里 `Recording` + 它 | 它**正在**录音 | 历史录音记录（没有该 API） |

**第 4 步（脱敏）**：抓下来的 dumpsys 含设备型号、包名、账号相关行 —— **只留结论，不留原始文本**；
`capture/` 已进 `.gitignore`。

## 7. 合规与伦理红线

- **只用于自己名下的设备**。给别人的手机装这类工具、或做成"监控"产品，在很多司法辖区直接违法；
- 不采集他人通信内容；通知内容/屏幕内容只在自己是设备主人且不含第三方数据时才碰；
- 结果**默认只在本机**：本项目不加 `INTERNET` 权限，让"上传"在代码层面不存在；
- 抓包/中间人只对自己有授权的目标，不用于对抗第三方服务；
- 文档、截图、导出文件里不含真实账号、IMEI、手机号 —— 本仓库的脱敏原则。

## 8. 落地路线

| 版本 | 内容 | 主要成本 | 风险 |
| --- | --- | --- | --- |
| v1.1 | `UsageEvents` 时间线 + `NetworkStats` 字节数 + 「后台活动」列/筛选 + JSON 字段 | 中（1 个新页面 + 2 个采集器，仍是一次 `queryEvents`） | 低：都是公开 API |
| v1.2 | 通知使用权（可选开关） | 中 | 中：权限敏感，需强提示 |
| v1.3 | `VpnService` 连接目标统计（域名级） | 高（VPN 生命周期 + 耗电 + 必须加 `INTERNET`） | 中：接管全部流量，且破坏「不联网」承诺 |
| v2.0 | 桌面侧 ADB 取证套件 | 低 | 低：只读，跑在 PC |

已完成：
- v2.0 的第一步 `tools/observe-adb.ps1`（本仓库）；
- **v1.1**：`Traffic` / `TrafficProbe`（按 uid 字节 + 前后台 + 判定）与
  `Timeline` / `TimelineProbe`（灭屏/锁屏期间的进入前台次数），逐包聚合、无新增权限。
  逐条事件明细（`events_7d`）刻意不做：文件会大一两个数量级，而结论并不需要它。
  变更记录与推送状态见 [`release-notes.md`](release-notes.md)。

## 9. API / 权限速查

| 能力 | API | 权限 / 授权方式 | API level |
| --- | --- | --- | --- |
| 7 天聚合用量 | `UsageStatsManager.queryUsageStats` | `PACKAGE_USAGE_STATS`（用户手动开"使用情况访问"） | 21 |
| 事件时间线 | `UsageStatsManager.queryEvents` | 同上 | 21（细分事件 28/29+） |
| 按 uid 流量 | `NetworkStatsManager.queryDetailsForUid` / `queryDetails`（含 `Bucket.getState()` 的前台/后台拆分） | 同上 | 23 |
| 前台桶（用于「总量 − 前台」推后台） | `NetworkStatsManager.queryDetailsForUidTagState(..., UID_ALL, TAG_NONE, STATE_FOREGROUND)` | 同上 | 23 |
| 通知内容 | `NotificationListenerService` | 用户手动开"通知使用权" | 18 |
| 屏幕内容 | `AccessibilityService` | 用户手动开无障碍（高危） | 4 |
| 连接目标 | `VpnService` | 用户手动确认 VPN 授权 | 14 |
| AppOps 历史 | `AppOpsManager.getHistoricalOps` | `GET_APP_OPS_STATS`（特权，普通应用拿不到） | 30 |
| 全量日志 | `logcat` | `READ_LOGS`（特权）或 adb shell | — |
| dumpsys | `dumpsys` | `DUMP`（特权）或 adb shell | — |

**没有捷径**：想越过这张表去"看别人进程在干什么"，唯一的路是 root / 内核层 —— 那不是装一个 APK 能到的地方。

