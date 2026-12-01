# 导出 JSON 字段说明

导出落点：`getExternalFilesDir()` → `/sdcard/Android/data/<包名>/files/appscope-<yyyyMMdd-HHmmss>.json`。
这条路径属于应用自己的外置专属目录，**不需要任何存储权限**，`adb pull` 可直接取回。
文件名用紧凑时戳（避免冒号在 FAT/exFAT 上非法），时间字段统一用 `yyyy-MM-dd HH:mm:ss`，取不到时是 `"-"`。

可直接加载的样例：[`../samples/sample-export.desensitized.json`](../samples/sample-export.desensitized.json)
（包名、标签、哈希全部虚构，结构与真实导出一致）。

## 顶层

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `tool` | string | 固定 `"AppScope"` |
| `version` | string | 导出器版本，当前 `"1.1"`（与 `versionName` 一致） |
| `generated_at` | string | 扫描完成时间 |
| `device.model` / `device.sdk` | string / int | 设备型号与 API 级别（`Build.MODEL` / `Build.VERSION.SDK_INT`） |
| `usage_access` | bool | 是否拿到「使用情况访问」权限（false 时 `fg_ms_7d` 全为 0） |
| `app_count` | int | `apps` 数组长度 |
| `call_surface_included` | bool | 本次导出是否附带了 DEX 调用面（导出时选「快速」为 false） |
| `call_surface_summary` | object \| 缺失 | 仅 `call_surface_included=true` 时出现：`{ analyzed, failed, elapsed_ms, boundary }` |
| `timings_ms.enumerate` / `.usage` / `.records` | int | 三个阶段耗时（毫秒）：枚举包、查用量、整理明细（含 APK 遍历） |
| `timings_ms.surface` | int | 调用面阶段耗时（毫秒）；未附带调用面时为 0 |
| `notes` | string[] | 运行期提示（例如「usage 权限未授予」「部分包读取失败」） |
| `signature_groups` | object[] | 同签名聚类：`{ sha256, count, packages[] }`，按包数降序 |
| `packer_groups` | object[] | **加固聚类**：`{ packer, count, packages[] }`，按包数降序，未命中任何壳的包不出现 |
| `apps` | object[] | 每个已安装应用的快照 |

## `apps[]` 单个应用

### 基本信息

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `package` | string | 包名 |
| `label` | string | 应用名（`loadLabel`） |
| `version_name` / `version_code` | string / long | 版本 |
| `uid` | int | 应用 uid |
| `target_sdk` / `min_sdk` | int | targetSdkVersion / minSdkVersion |
| `system_app` | bool | 系统应用（平台签名或 `/system` 下） |
| `enabled` | bool | 是否启用 |
| `debuggable` | bool | manifest 里 `android:debuggable="true"` |
| `allow_backup` | bool | `android:allowBackup` |
| `installer` | string \| null | 安装器包名；`null` 表示无记录（侧载/系统预装） |
| `first_install` / `last_update` | string | 首次安装 / 最后更新时间 |

### APK 与签名

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `apk_path` | string | `ApplicationInfo.sourceDir`（base APK 的绝对路径） |
| `apk_size` | long | APK 字节数，读不到为 `-1` |
| `abi` | string | 主 ABI，来自 APK 里 `lib/<abi>/` 目录；无 native 库为 `"-"` |
| `signer_sha256` | string | 当前签名者证书 SHA-256（`getApkContentsSigners`，不是签名历史） |
| `signer_subject` / `signer_not_after` | string | 证书主题、有效期截止 |
| `same_signer_count` | int | 同签名包数（含自身） |

### 加固 / 加壳（本项目新增）

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `packer` | string \| **null** | 命中的壳厂商，如 `"360加固"`；多厂商为 `"360加固/爱加密"`；**未命中为 `null`** |
| `packer_evidence` | string | 命中依据，多条用「；」拼接、最多 3 条，如 `"assets/libjiagu.so；application = com.stub.StubApp"`；未命中为空串 |

判定逻辑与特征表见 [`detection.md`](detection.md)。

> 为什么未命中用 `null` 而不是空串：`null` 在 pandas 里是 `NaN`，`df[df.packer.isna()]` 一句就能筛出「全部裸包」；
> 空串会和「字段缺失」混在一起，容易被误当成没导出。

### 权限与组件

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `perm_requested` / `perm_granted` | int | 申请权限数 / 已授予数 |
| `danger_perms` | string[] | 危险权限（按系统 protectionLevel 判定） |
| `components` | object | `{ activity, service, receiver, provider, exported_activity, exported_service, exported_receiver, exported_provider }`，均为 int |
| `exported_list` | string[] | 暴露组件明细（`类型: 名称`），**上限 40 条** |
| `authorities` | string[] | ContentProvider authority，**上限 20 条** |

上限是为了避免单个包（例如组件上百个的电商 App）把文件撑爆；计数字段仍是全量。

### 调用面 `call_surface`（按需，可能为 null）

导出时选「快速」→ 每个 app 的 `call_surface` 都是 **`null`**；
选「含调用面」→ 逐包解 `classes*.dex`，填成下面这个对象（字段与详情页正文一一对应）。
详见 [`call-surface.md`](call-surface.md)。

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `parsed` | bool | 是否真的解出了符号表（壳 DEX 被裁剪 / 没有 dex 时为 false） |
| `error` | string \| null | 失败原因；`null` 表示正常 |
| `elapsed_ms` | int | 单包解析耗时（毫秒） |
| `dex_files` | string[] | 参与解析的 `classes*.dex`，按序号排 |
| `bytes` / `classes` / `types` / `methods` / `fields` | int | DEX 字节数、类定义数、类型 / 方法引用 / 字段引用条数 |
| `platform_types` / `other_types` | int | 类型归属：平台+JDK / 其他（第三方 + 自家） |
| `capabilities` | object[] | `{ label, count, symbols[] }`，按敏感度排序；`count` 是引用到**几种**符号 |
| `top_packages` | object[] | `{ name, types }`，被引用类型最多的包，**上限 12** |
| `sdks` | string[] | 命中的第三方 SDK 前缀（如 `友盟`、`OkHttp`） |
| `domains` / `ips` | string[] | 字符串池里的域名（**上限 24**）/ IPv4 直连（**上限 10**） |
| `packer_strings` | string[] | 命中 DEX 字符串判据的加固线索（`厂商 ← 证据串`），**需人工复核** |
| `risk_strings` | string[] | 反分析 / 危险串（`frida`、`ptrace` 等） |
| `notes` | string[] | 解析过程备注（超上限跳过、坏 dex 等） |

> `capabilities[].symbols` 在 JSON 里**最多 40 条**（正文只印 3 条），`count` 始终是完整条数。
> 边界：数的是**符号引用**，不是运行时调用次数；反射 / 字符串拼接 / 动态加载会让它显著低估。

### 用量与风险

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `fg_ms_7d` | long | 近 7 天前台时长（毫秒），未授权时为 0 |
| `last_used` | string | 最近使用时间 |
| `risks` | string[] | 风险标记文本；**只有第三方应用会被标记**，已加壳时会追加 `已加壳(<厂商>)：…` |

## 常见用法

```powershell
# 拉回来
adb pull /sdcard/Android/data/com.appscope.probe/files/appscope-20260101-120000.json .

# 只看加壳的
Get-Content .\appscope-*.json -Raw | ConvertFrom-Json |
    ForEach-Object { $_.apps } | Where-Object { $_.packer } |
    Select-Object package, packer, packer_evidence

# 按壳聚合（等价于界面上的「加固分布」）
Get-Content .\appscope-*.json -Raw | ConvertFrom-Json |
    ForEach-Object { $_.packer_groups } | Sort-Object count -Descending

# 有调用面的导出里：谁引用了「无障碍 / 短信 / 安装包查询」这类能力
Get-Content .\appscope-*.json -Raw | ConvertFrom-Json |
    ForEach-Object { $_.apps } | Where-Object { $_.call_surface -and $_.call_surface.parsed } |
    ForEach-Object {
        $pkg = $_.package
        $_.call_surface.capabilities | Where-Object { $_.label -match '无障碍|短信|安装包' } |
            Select-Object @{n='package';e={$pkg}}, label, count
    }
```

```python
import json, pandas as pd
d = json.load(open("appscope-20260101-120000.json", encoding="utf-8"))
df = pd.DataFrame(d["apps"])
packed = df[df["packer"].notna()][["package", "packer", "packer_evidence"]]
print(packed.to_string(index=False))
print(df["packer"].value_counts(dropna=False))

# 调用面：把 capabilities 摊平成 (package, label, count) 长表
if d.get("call_surface_included"):
    rows = [(a["package"], c["label"], c["count"])
            for a in d["apps"] if a.get("call_surface")
            for c in a["call_surface"]["capabilities"]]
    caps = pd.DataFrame(rows, columns=["package", "label", "count"])
    print(caps.pivot_table(index="package", columns="label", values="count").fillna(0).astype(int))
```

## v1.1 行为字段（已实现：流量 / 后台活动）

> 这一节对应 [`observability.md`](observability.md) 的 L1.5 / L1.6，回答的是
> 「它有没有在我不用的时候自己动」—— 静态信息永远给不出的那一类结论。
> 两块都在**扫描时**采集，与导出模式无关：「快速」和「含调用面」都会写。

### 顶层新增

| 字段 | 类型 | 含义 |
| --- | --- | --- |
| `traffic_summary.available` | bool | 本次是否读到网络统计。false 时各 app 的 `net` 字节为 0，且**不代表没流量** |
| `traffic_summary.reason` | string | 不可用 / 部分可用的原因（未授权、ROM 限制、移动网络 subscriberId 受限…） |
| `traffic_summary.uids` | int | 有流量桶的 uid 数 |
| `traffic_summary.window_days` | int | 回溯天数（默认 7） |
| `traffic_summary.elapsed_ms` | int | 采集耗时 |
| `traffic_summary.boundary` | string | 边界说明：不含连接目标；shared uid 共享同一份数字 |
| `usage_events_summary.available` / `reason` | bool / string | 同上，对应事件时间线 |
| `usage_events_summary.events` | int | 扫过的事件条数（含屏幕 / 锁屏事件） |
| `usage_events_summary.window_days` / `elapsed_ms` / `boundary` | int / int / string | 同上 |

`timings_ms` 相应增加 `net` 与 `events` 两段。

### `apps[]` 新增

| 字段 | 类型 | 含义 | 来源 |
| --- | --- | --- | --- |
| `internet_permission` | bool | 清单里是否请求了 `INTERNET`（判 `no_internet_permission` 用） | `PackageManager` |
| `net` | object \| null | 见下；`null` 只在本次完全没采集时出现 | `NetworkStatsManager` |
| `activity` | object \| null | 见下；`null` = 7 天内该包没有任何前台事件（从没用过） | `UsageEvents` |

#### `net`

| 字段 | 类型 | 含义 |
| --- | --- | --- |
| `window_days` | int | 回溯天数 |
| `available` | bool | false = 读不到；此时必须读 `reason`，**不能当 0** |
| `reason` | string | 不可用原因 |
| `wifi` / `mobile` | object | `{rx, tx}`，单位字节。分开记是因为「后台走蜂窝」比「后台走 Wi-Fi」严重 |
| `fg` / `bg` | object | `{rx, tx}`，前台 / 后台拆分；由「总量 − 前台桶」算出 |
| `fg_bg_split` | bool | ROM 是否真的提供了前台桶。false 时 `bg` 恒为 0，**不能**据此说「没有后台流量」 |
| `bg_share` / `tx_share` | number | 3 位小数：后台占比、上传占比 |
| `daily_total` | int[] | 逐日总流量（最后一位是今天），用于突增判定与画图 |
| `verdict` | string | `ok` \| `traffic_spike` \| `background_upload` \| `no_internet_permission` \| `unavailable` |
| `evidence` | string[] | 判定依据，含具体数字；**不输出评分**（分数无法反驳，结论可以） |

阈值全部是 `Traffic.java` 顶部的常量：后台占比 ≥ 0.70、上传占比 ≥ 0.50、后台上行 ≥ 10 MB/天、
突增 = 今日 ≥ 20 MB 且 > 3 × 7 天日流量中位数。

#### `activity`

| 字段 | 类型 | 含义 |
| --- | --- | --- |
| `window_days` | int | 回溯天数 |
| `available` / `reason` | bool / string | 同上 |
| `resumes_7d` | int | 进入前台次数（`ACTIVITY_RESUMED`） |
| `background_resumes_7d` | int | **灭屏或锁屏期间**进入前台的次数（本层最有信息量的一个数） |
| `foreground_services_7d` | int | 前台服务启动次数（`FOREGROUND_SERVICE_START`，API 29+ 才有该事件） |
| `background_foreground_services_7d` | int | 其中发生在灭屏/锁屏期间的次数 |
| `last_event_ts` | int | 最近一次相关事件的毫秒时间戳 |
| `last_event` | string | 如 `2026-01-01 03:12:44 ACTIVITY_RESUMED（灭屏/锁屏中）` |

### 设计约束（实现时守住）

1. **只按包聚合**：不记录通知内容、不记录屏幕内容、不导出逐条事件明细 —— 保持「元数据 + 事件计数」的定位；
2. **别逐包查询**：一次 `queryEvents` + 每种网络类型各两次 `queryDetails*`；几百个包逐个查是 binder 灾难；
3. 高版本才有的桥段（`FOREGROUND_SERVICE_*`、`SCREEN_*`、`KEYGUARD_*`）在低版本自然缺失，
   计数为 0 而 `available` 仍为 true —— 这是「没这个事件类型」，不是「没发生」；
4. 拿不到数据时一律 `available=false` + `reason`，**绝不静默当成「没有流量 / 没有活动」**。
