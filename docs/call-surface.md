# DEX 调用面分析（静态符号表）

一句话：把「这个 APK 引用了哪些敏感 API / 用了哪些第三方 SDK / 连了哪些域名」从 DEX 的**符号表**里读出来，
在详情页按需触发，纯 Java 零依赖，不联网、不写文件、不要 root。

对应实现：`app/src/com/appscope/probe/DexSurface.java`（解析与聚合）+ `SurfaceRules.java`（判据表）。

## 它回答什么、不回答什么

| 问题 | 能答吗 | 依据 |
| --- | --- | --- |
| 引用了短信 / 通讯录 / 定位 / 相机 / 无障碍 / 录屏 等敏感 API 吗 | ✅ | `method_ids` + `type_ids` + `field_ids` |
| 用了反射、动态加载 DEX、`Runtime.exec`、`System.loadLibrary` 吗 | ✅ | 同上 |
| 集成了哪些第三方 SDK（友盟 / 极光 / 高德 / OkHttp / 穿山甲 …） | ✅ | `type_ids` 前缀匹配 |
| 字符串池里有哪些域名、IP、加固串、反调试串 | ✅ | `string_ids` |
| 混淆度：自有类有多少、主要引用了哪些包 | ✅（近似） | `class_defs_size` + `type_ids` 包前缀 |
| 某个 API 被**调用了几次**、在哪个函数里、参数是什么 | ❌ | 需要解 `class_data_item` + 字节码 `invoke` 指令 |
| 运行时真的执行了哪条路径 | ❌ | 需要 root / frida / eBPF（L3，见 observability.md） |
| 加固包的真实业务代码 | ⚠️ 通常看不到 | 业务 DEX 被加密抽取，只有壳的引用面 |

## 为什么停在「引用」而不下钻到字节码

1. **召回率已经够用**：混淆器能改自有方法名，但改不了框架 API 的 descriptor 与方法名，
   所以 `method_ids` 里 `Landroid/telephony/TelephonyManager;->getDeviceId` 一定还在。
2. **代价差 4~5 倍**：`invoke-*` 指令必须按 Dalvik 的 length 表逐条解码（含 payload 伪指令），
   还得分 `invoke-virtual/interface/static/direct/custom`，代码量与踩坑面陡增。
3. **它多给的是「次数/顺序」**，而「次数」在加固包上本来就不可信（壳会改控制流）。

所以正文里固定写一句「数的是引用了几个符号，不是调用了几次」，避免把引用面当行为证据。

## 解析流程

```
ZipFile(只读) ─┬─ dexOrdinal() 过滤 classes.dex / classes2.dex / …（classes2 排在 classes10 前）
               │
               ├─ 头字段：string_ids(0x38/0x3C) type_ids(0x40/0x44)
               │          field_ids(0x50/0x54) method_ids(0x58/0x5C) class_defs(0x60/0x64)
               │
               ├─ Pool：惰性字符串池（uleb128 长度 + MUTF-8），只解被引用到的下标
               │
               ├─ type_ids  → descriptor：平台包统计 / SDK 前缀 / CAP_TYPE / top 包榜
               ├─ method_ids→ (类, 方法名)：CAP_METHOD（比 CAP_TYPE 优先）
               ├─ field_ids → (类, 字段名)：CAP_FIELD（常量字段，如 Intent.ACTION_CALL）
               │
               └─ string_ids→ 一条条扫完即弃：域名 / IP / 加固串 / 反分析串
```

三个刻意的实现选择：

- **惰性 + 缓存**：10 MB 的 dex 常有 6~8 万条字符串，全量 materialize 要几十 MB 堆；
  类型/方法/字段名实际只用到一部分，所以 `Pool.get(i)` 按需解码（上限 4096 字符，base64 blob 直接跳过）。
- **只扫一遍字符串池**：域名/IP/加固串在同一次遍历里做完，命中才入集合，扫完即弃。
- **畸形输入只记 note**：加固壳的 DEX 常被裁剪，任何越界（含「声明 2^30 条 string_ids 但文件只有 200 字节」
  这种构造样本）都必须被上限挡住并降级为一条备注，而不是抛异常或 OOM。

## 判据表结构（`SurfaceRules`）

| 表 | 粒度 | 例子 | 为什么要这一层 |
| --- | --- | --- | --- |
| `CAP_TYPE` | 类型级 | `Landroid/telephony/SmsManager;` → 短信发送 | 只要引用了这个类就算，召回率最高 |
| `CAP_METHOD` | 方法级 | `PackageManager;->getInstalledPackages` → 读取已安装应用 | 同类里 `getPackageInfo` 几乎人人用，不能算「读应用列表」 |
| `CAP_FIELD` | 字段级 | `Landroid/content/Intent;->ACTION_CALL` → 拨打电话 | 拨号是 `Intent` + 常量字段，类型级完全看不出来 |
| `SDKS` | 前缀 | `Lcom/tencent/mm/opensdk/` → 微信 SDK | 前缀一律带结尾 `/`，避免 `com/tencent/mm` 吞掉 `com/tencent/mmkv` |
| `DEX_PACKER` | 子串 | `Lcom/tencent/StubShell/TxAppEntry;` → 腾讯乐固 | 从 DIE `db\DEX` 导入，见下 |
| `RISK_STRINGS` | 子串 | `frida` / `magisk` / `system/xbin/su` | 反分析、root 探测的迹象 |

**优先级**：方法级先判，未命中再回落到类型级 —— 否则 `PackageManager` 会把「只查了个版本号」也算成读应用列表。

`CAP_ORDER` 单独维护一份「敏感度排序」（无障碍 > 通知监听 > 录屏 > 短信 > …），正文按它排，
用 `capRank()` 查；没登记的标签排到最后而不是丢弃（漏标签是静默错误，排序难看只是难看）。

### 为什么来自判据、不来自 DIE 引擎

和加固识别同一个结论：**能进 APK 的是判据，不是工具**。DIE 的 `.sg` 里
`DexString.protector_TencentProtection` 抽出来就是一行字符串 `Lcom/tencent/StubShell/TxAppEntry;`，
我们把它放进 `DEX_PACKER` 表；而 `die.exe` 本身是 6 MB 的 Qt Windows 可执行文件，搬不动也不该搬。
`docs/die-signatures.tsv` 里 26 条 `DexString` 判据中，收入了 18 条（含 `LIBRARY_DDOG`/`LIBRARY_FDOG` 这类
娜迦专用串），**拒收**了 `apkFilePath`、`nsecure`、`ALLATORIxDEMO`（混淆器）、`com.unicom.dcLoader`（SDK）
这类泛化或非加固判据 —— 判据要能解释「为什么是这个壳」。

## 硬上限（都在 `DexSurface` 顶部，改之前先想清楚内存）

| 常量 | 值 | 理由 |
| --- | --- | --- |
| `MAX_DEX_BYTES` | 24 MB | 真实 `classes.dex` 鲜有超过 20 MB |
| `MAX_TOTAL_BYTES` | 64 MB | 一个 APK 可能有 10+ 个 dex |
| `MAX_DEX_FILES` | 12 | 再多通常意味着异常构造（或 Unity/Flutter 的巨型包） |
| `MAX_STRINGS` | 400 000 | 挡「声明 2^30 条」的构造样本 |
| `MAX_TYPES` / `MAX_METHODS` / `MAX_FIELDS` | 200k / 400k / 200k | 同上 |
| `MAX_DOMAINS` / `MAX_IPS` | 24 / 10 | 正文可读性 |
| `MAX_EVIDENCE` | 3 | 每条能力只列 3 个符号 + `…` |

**实测**（桌面 JDK 16，NVMe）：
- 自家 APK：55.8 KB dex → **35 ms**（类定义 34 / 类型 168 / 方法引用 383）；
- `app-uiautomator.apk`：2.5 MB dex → **146 ms**（类定义 1714 / 类型 2645 / 方法引用 18959）。

按这个量级，真实 App（10~20 MB dex）在手机上大约 1~3 秒 —— 所以它必须是**详情页按需**，
不能挂在列表扫描里（那会让首屏从百毫秒级劣化到分钟级，和「现算哈希」是同一个理由）。

## 导出进 JSON：两个按钮，两种成本

详情页的按钮是「看一个包」，导出是「看所有包」，后者必须由用户显式选择：

| 导出方式 | 做什么 | 耗时（150 包量级） | JSON 里的 `call_surface` |
| --- | --- | --- | --- |
| 快速 | 只写元数据，完全不解 DEX | 1~2 秒 | 每个 app 都是 `null` |
| 含调用面 | 逐包解 `classes*.dex` | 分钟级 | 对象，字段见 [`json-schema.md`](json-schema.md) |

实现要点（都在 `Scanner.exportJson(ctx, result, progress)` 里）：

1. **不默认开**：与「APK SHA-256 按需算」同一条原则 —— 重活由用户点。导出对话框把两种成本的
   量级直接写在文案上，不让用户猜。
2. **先算完再写盘**：先把所有报告算进内存，再一次性拼 JSON，中途失败不会留下半成品文件。
3. **读不到也写进去**：split APK / 系统包读不到路径时写
   `{"parsed": false, "error": "读不到 APK：…"}`，下游才能区分「没分析」和「分析了但没权限」，
   不会把一整批包误当成「静态上很干净」。
4. **进程内 LRU 缓存（32 条）**：详情页刚分析过的包，导出时直接复用；键是
   `绝对路径|大小|mtime`，应用更新后自然失效。只在内存里，进程结束即消失。
5. **进度回主线程**：`Scanner.ExportProgress.onSurface` 在后台线程被调用，`MainActivity` 用
   `runOnUiThread` 改状态栏（直接改会抛 `CalledFromWrongThread`）。

体积参考：调用面对象通常 1~4 KB/包（`symbols` 截到 40 条），150 个包约 200~600 KB，
与纯元数据导出（几十 KB~几百 KB）是同一量级 —— 真正贵的是时间，不是文件大小。

## 真实样本校准记录（都是实测踩出来的）

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| 自家 APK 的 top 包榜出现 `Ljava.lang` / `android.content.pm` | 数组描述符 `[Ljava/lang/String;`、`[Landroid/...` 不以 `Landroid/` 开头，绕过了平台包过滤 | `bareType()` 去掉前导 `[` 后再判 |
| `127.0.0.1` 同时出现在「网络端点」和「IP 直连」 | URL 里抠出来的 host 本身就是 IP | URL 的 host 若是 IPv4 → 只进 IP 栏 |
| 自家 APK 报「Xposed 相关 ← xposed」 | 本工具的 `RISK_STRINGS` 表里就有 `xposed` 这个字面量 | 属预期（自命中），正文标签是「反分析串」而非「恶意」 |
| 自家 APK 报「`/.jiagu`」「`APKProtect`」两条加固线索 | 同上：`DEX_PACKER` 表里的字面量被自己的字符串池命中 | 标题改成「需人工复核」并加一行注意；单条字符串判据只当线索 |

第一条尤其值得记：**单测样本是我按自己的理解手搓的，它证明不了「真实 dex 也能过」**。
真实 APK 一跑就暴露了数组描述符这条漏网路径 —— 以后改解析器，先跑单测，再拿 2~3 个真实 APK 过一遍。

## 怎么扩表

1. 新能力：往 `CAP_TYPE` / `CAP_METHOD` / `CAP_FIELD` 加一行；标签同步进 `CAP_ORDER`（否则排最后）。
2. 新 SDK：往 `SDKS` 加前缀，**必须带结尾 `/`**。
3. 新壳判据：从 `docs/die-signatures.tsv` 的 `DexString` 行里挑，先问「这条串能不能解释是哪个壳」，
   泛化串（`apkFilePath`、`nsecure`）不收。
4. 改完跑 `.\test\run-tests.ps1`，再拿真实 APK 验证（见上）。

## 与另外两层的关系

| 层 | 内容 | 本仓库位置 |
| --- | --- | --- |
| 静态（本页） | 包结构 + 符号引用面 | 列表页扫描 + 详情页按需 |
| 半静态 | `assets/**` 里的 JS / 配置（WebView 远程代码） | 未实现（P2 规划） |
| 动态 | 前台时长、流量、传感器使用 | `UsageStatsManager` / `NetworkStatsManager`（L1，部分） |
| 特权 | 真实 API 调用、文件访问、内存 | root / frida（L3，`docs/observability.md`） |

## 测试

`test/com/appscope/probe/DexSurfaceTest.java`：47 条纯 JVM 用例（`.\test\run-tests.ps1` 一起跑，
当前总计 68 条 PASS）。样本是**手搓的最小 DEX**：0x70 头 + 四张表 + `string_data_item`，
字段偏移严格按格式规范，所以解析器无法区分它与真实 dex。

覆盖：能力 5 类、SDK、域名、IP（含「URL 里的 IP」与「非 IPv4 噪声」）、top 包榜、数组描述符、
加固串、反分析串、正文渲染、过短文件、magic 不符、超大 `string_ids`、多 dex 按序号解析、
坏 dex 只记备注、`classes0.dex`/`assets/*.dex` 不误收、跨 dex 计数累加与符号去重、
导出 JSON（键名、`null` 语义、转义、`symbols` 截断后 `count` 不减、与 `AppRecord` 拼好后的形状）、
缓存键语义（同包复用 / 包一变就失效）。

