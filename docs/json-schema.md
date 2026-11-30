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
| `version` | string | 导出器版本，当前 `"1.0"` |
| `generated_at` | string | 扫描完成时间 |
| `device.model` / `device.sdk` | string / int | 设备型号与 API 级别（`Build.MODEL` / `Build.VERSION.SDK_INT`） |
| `usage_access` | bool | 是否拿到「使用情况访问」权限（false 时 `fg_ms_7d` 全为 0） |
| `app_count` | int | `apps` 数组长度 |
| `timings_ms.enumerate` / `.usage` / `.records` | int | 三个阶段耗时（毫秒）：枚举包、查用量、整理明细（含 APK 遍历） |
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
```

```python
import json, pandas as pd
d = json.load(open("appscope-20260101-120000.json", encoding="utf-8"))
df = pd.DataFrame(d["apps"])
packed = df[df["packer"].notna()][["package", "packer", "packer_evidence"]]
print(packed.to_string(index=False))
print(df["packer"].value_counts(dropna=False))
```

## v1.1 规划字段（尚未实现）

> 下面这些字段**当前导出的 JSON 里没有**。它们对应 [`observability.md`](observability.md) 的 L1.5 / L1.6，
> 目标是回答「它有没有在我不用的时候自己动」—— 这是静态信息永远给不出的那一类结论。

### 顶层新增

| 字段 | 类型 | 含义 |
| --- | --- | --- |
| `usage_events_window_days` | int | 事件时间线的回溯天数（默认 7） |
| `network_unavailable` | bool | 本机 `NetworkStatsManager` 不可用（部分 ROM 返回空），true 时下面的字节数一律为 0 且不代表没流量 |

### `apps[]` 新增

| 字段 | 类型 | 含义 | 来源 |
| --- | --- | --- | --- |
| `net_bytes_7d` | object | `{ wifi_rx, wifi_tx, mobile_rx, mobile_tx }`，单位字节 | `NetworkStatsManager` |
| `resumes_7d` | int | 7 天内进入前台次数 | `UsageEvents` 的 `ACTIVITY_RESUMED` |
| `background_resumes_7d` | int | **灭屏或锁屏期间**进入前台的次数（最有信息量的一个数） | `ACTIVITY_RESUMED` 与 `SCREEN_NON_INTERACTIVE`/`KEYGUARD_SHOWN` 状态配对 |
| `foreground_services_7d` | int | 前台服务启动次数 | `FOREGROUND_SERVICE_START`（高版本才有） |
| `last_event` | string | 最近一条相关事件，如 `2026-01-01 03:12:44 ACTIVITY_RESUMED (screen off, locked)` | `UsageEvents` |
| `events_7d` | object[] | 明细（可选，默认不导出，避免文件过大）：`{ ts, type, screen_off, locked }` | `UsageEvents` |

设计约束（实现时请守住）：

1. **事件只按包聚合**，不记录通知内容、不记录输入内容 —— 保持"元数据"定位，不做内容监控；
2. 时间线一次 `queryEvents` 扫完，和现有的一次 `ZipFile` 遍历同一思路：**别为每个包反复查询**；
3. 高版本才有的事件类型要按 `Build.VERSION.SDK_INT` 判断，低版本只出 `resumes_7d`；
4. 拿不到数据（未授权 / ROM 限制）时字段置 0 并置 `network_unavailable`/`notes`，**不要静默当成"没有活动"**。
