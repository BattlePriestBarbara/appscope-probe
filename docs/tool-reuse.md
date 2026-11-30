# 借鉴 `D:\The Tool`：哪些能搬进手机端 APK

`D:\The Tool` 是本机的逆向工具库（14 个分类、几十个工具/框架）。本文逐个判定：
**能不能进 APK、以什么形式进、代价多大**，并记录本轮实际落地的那部分。

判定只用三个桶：

- **A 直接搬** —— 纯数据或纯 Java 逻辑，能编进 DEX，在手机上跑；
- **B 只借思路** —— 引擎是桌面程序（Qt/.NET/Node/Python/C++），但它的判据/方法论可以改写成 Java；
- **C 不能搬** —— 需要 root、需要完整桌面运行时、或对手机毫无意义。

## 0. 结论速览

| 工具 / 资产 | 桶 | 一句话 |
| --- | --- | --- |
| `01-Disassembly-Debug\RE-Toolkit\DIE\db\APK`（52 条）· `db\DEX`（29 条） | **A ✅ 已落地** | 判据就是「包内是否存在某条目」，与 `Packers.java` 同构，已导入 Lib 27 条 / Assets 48 条 |
| DIE `db\DEX` 里的 `isDexStringPresent`（26 条） | **A ✅ 已落地** | `DexSurface` 读 DEX 字符串池，收了 18 条到 `SurfaceRules.DEX_PACKER`（详情页按需，见 [`call-surface.md`](call-surface.md)） |
| DIE `db\ELF`（43 条） | **A（待做）** | 要解析 .so 的 section/字符串表，工作量大、收益中等 |
| `11-Web-JS-Analysis\rules\web_js.yar`（12 条组合规则）+ 能力分类 | **A（P2）** | APK 里 `assets/**.js` 可直接扫，规则改写成 Java 正则 |
| `07-Malware-Forensics\MVT`（Android 取证清单） | **A（借清单）** | 已体现在 `tools/observe-adb.ps1` 的 12 项抓取里 |
| `07-Malware-Forensics\capa`（1059 条规则） | B | 引擎要 vivisect/binja；**「多规则组合打分」**这个方法论值得抄 |
| `14-ML-Binary-Analysis\features\build_features.py` | B | 特征设计（熵/字节分布）可借鉴；模型需要 sklearn，不上手机 |
| `01-...\RE-Toolkit\DIE\die.exe`、`YARA\yara64.exe`、`FLOSS\floss.exe` | C | Windows 原生 exe，且 DIE 自带 6 MB exe + Qt 运行库 |
| `01-...\jadx`、`GDA`、`Ghidra`、`Cutter`、`Rizin`、`x64dbg`、`dnSpy`、`ILSpy`、`PE-bear`、`ImHex` | C | 桌面反编译/调试 GUI |
| `02-Dynamic-Instrumentation\frida`、`LSPosed`、`unidbg`、`ScyllaHide` | C | 需 root 或需完整桌面 JVM |
| `06-Android-Mobile-RE\Apktool`（`dexlib2` 纯 Java） | **A（P3）** | 想在手机上直接解析/反编译 DEX 时可参考其实现 |
| `04-Runtimes\jdk25`、`node` | 构建期 | 只用于 PC 上编译/运行，不进 APK |
| `12-WebShell-Analysis`、`13-Web-Dynamic-Lab`、`10-MCP-Servers`、`03-Automation-Agents` | C | 与「手机上的 APK 静态识别」无交集 |

## 1. A 类：DIE 签名库（本轮已落地）

### 1.1 它是什么

Detect It Easy 的 `db\APK\*.sg` / `db\DEX\*.sg` 是 QtScript 规则，形状极简：

```js
meta("protector", "Qihoo360Protection");
function detect() {
    bDetected = APK.isArchiveRecordPresent("lib/armeabi-v7a/libprotectClass.so");
    return result();
}
```

`APK.isArchiveRecordPresent(path)` 就是「APK 中央目录里有没有这个条目」——
这正是 `Packers.java` 的 `LIB_MARKERS` / `ASSET_MARKERS` 在做的事。所以**不用搬引擎，搬数据**：

| DIE 侧 | 我们这边 |
| --- | --- |
| `lib/armeabi-v7a/libprotectClass.so` | `{"libprotectclass.so", "360加固"}`（只看文件名） |
| `assets/dp.arm-v8.so.dat` | `{"assets/dp.arm-v8.so.dat", "DexProtector"}`（全路径，全等比对） |
| `DEX.isDexStringPresent("Lcom/tencent/StubShell/TxAppEntry;")` | `{"Lcom/tencent/StubShell/TxAppEntry;", "腾讯乐固"}`（`SurfaceRules.DEX_PACKER`，详情页按需扫字符串池） |

### 1.2 抽取 → 筛选 → 入库的流水线

```
.\tools\die-import.ps1                # 解析 DIE db\APK + db\DEX，154 条 → docs\die-signatures.tsv
（人工审阅 TSV：丢掉泛化名、丢掉非加固类）
→ 手工并入 Packers.java 的 LIB_MARKERS / ASSET_MARKERS
→ .\test\run-tests.ps1                 # 21 例（含 9 例专门覆盖导入条目）
```

`docs\die-signatures.tsv` 保留 `Source` 列（来自哪个 `.sg`），便于逐条溯源与复核。

### 1.3 筛选时拒收的东西（比收下的更重要）

| 拒收 | 原因 |
| --- | --- |
| `assets/crash`、`assets/pk`、`assets/mode`、`assets/virtual` | 泛化名字，任何 App 都可能撞上，进来就是误报机器 |
| `library_Unity`、`library_IL2CPP`、`library_SandHook`、`library_UnicomSDK` | 这是**框架/SDK**，不是加固；混进来会把「用了 Unity」错报成「加了壳」 |
| `obfuscator_ProGuard` | 混淆器而非壳，上架应用几乎全有，报出来等于噪音（混淆强度可在详情页用别的方式描述） |
| `assets/main.js`、`assets/da.js`、`assets/*_cert.cer`、`assets/info.y` 等 | 明显来自某个具体 App（DIE 误把该 App 的业务文件当壳特征） |
| `protector_AppSolid` 的 `assets/high_resolution.png` | 图名太泛，且与壳无因果关系 |

一句话：**判据要能解释「为什么是这个壳」，而不是「这个名字长得可疑」**。

### 1.4 本轮实际改动

| 项 | 数量 |
| --- | --- |
| 新增 `lib/` 文件名判据 | 27 条（360 的 `libprotectClass`、乐固 `libshell-super*`/`mix.dex`、梆梆 x86 变体、几维 5 条、DexProtector、APKProtect、AppGuard、DXShield、LIAPP 等） |
| 新增 `assets/` 全路径判据 | 48 条（爱加密 `ijm_lib/*`、DexProtector `dp.*.so.dat`、LIAPP `liappegg.sc`、VDog `main000/lib{h,v}dog.so`、APKProtector `ap.src/*` 等） |
| 新增单元测试 | 9 条（7 条正例 + 2 条「该拒收的必须不命中」） |

## 2. A 类：还能从这套工具里拿的（P1 已落地，P2/P3 待做）

### 2.1 DEX 字符串池判据（P1，✅ 已落地）

DIE 的 `db\DEX` 里有 26 条 `isDexStringPresent` 判据，例如：

```js
// protector_TencentProtection.2.sg
bDetected = DEX.isDexItemStringPresent("Lcom/tencent/StubShell/TxAppEntry;");
// protector_Jiagu.2.sg
bDetected = DEX.isDexStringPresent("/.jiagu");
```

**为什么值得做**：现在只能看 `ApplicationInfo.className`，一旦壳把 Application 桩类改名、`.so` 也改名，
三层判据全灭。而 DEX 字符串池里往往还留着壳的类描述符（`Lcom/tencent/StubShell/TxAppEntry;`）——
这是绕过「改名」的最低成本手段。

**怎么做（纯 Java，无依赖）**：

1. 从 APK 里流式读 `classes.dex`（**只读前 N MB，建议 4 MB 上限**，避免大包全量读盘）；
2. 解析 DEX 头：`string_ids_size`（偏移 0x38）、`string_ids_off`（0x3C）；
3. 逐条 `string_data_item`：uleb128 长度 + MUTF-8 字节，直接在其中搜特征串；
4. 命中即产出与现有 `Packers.Hit` 同构的证据（`dex string: Lcom/tencent/StubShell/TxAppEntry;`）。

**落地情况**（v1.0，实现在 `DexSurface` + `SurfaceRules.DEX_PACKER`）：

- 26 条里收 18 条，拒收 `apkFilePath`、`nsecure`、`ALLATORIxDEMO`（混淆器）、`com.unicom.dcLoader`（SDK）
  这类泛化或非加固判据；
- 上限比原计划宽（单个 dex 24 MB / 合计 64 MB / 最多 12 个 dex），因为顺手把调用面分析也做了，
  一次遍历同时出「能力 / SDK / 域名 / IP / 壳字符串」，不必为壳判据单开一条读盘路径；
- **放在详情页按需触发**，不进列表扫描（10 MB dex 约 1~3 秒，塞进首屏会毁掉体验）；
- 实测：55 KB dex 35 ms、2.5 MB dex 146 ms（桌面 JDK 16）。

**风险**：真加固的包 DEX 是加密的，字符串池本身也是乱的 → 命中率取决于「壳是否只加密了代码段」。
所以它是**补充判据**，不能替代包结构判据；拿不到就明说"未命中"，别当成"没有壳"。

### 2.2 `.so` 字符串表判据（P1.5）

DIE 的 `db\ELF`（43 条）判据类型包括读 ELF 头、比对 section 名、搜字符串。
在手机上解析 ELF 的 section 表是可行的（`e_shoff`/`e_shentsize` 结构固定），
但收益集中在"`.so` 改名了但内部字符串没改"这一种情况；工作量约为 2.1 的 3–4 倍。
建议放在 2.1 验证有效之后再做。

### 2.3 网页端规则搬到 `assets/**.js`（P2）

`11-Web-JS-Analysis\rules\web_js.yar` 有 12 条组合规则（混淆特征、反调试、钱包地址替换等），
它自己已经是「capa 思路用于 JS」的产物。APK 里大量应用把 H5 页面打进 `assets/`，
扫 `assets/**/*.js` 就能复用这批规则 —— 把 YARA 语法改写成 Java 正则 + 简单组合条件即可
（YARA 引擎本身不进 APK，理由见第 3 节）。

### 2.4 MVT 的检查清单（已借）

`07-Malware-Forensics\MVT` 是手机取证工具（Python + ADB），我们没搬代码，
但它的检查项启发了 `tools/observe-adb.ps1` 的抓取清单（包详情、用量、网络、alarm、jobscheduler、
前台服务、相机/音频占用、电源）。

## 3. B 类：只借思路，不搬代码

| 工具 | 它干什么 | 为什么进不了 APK | 能借什么 |
| --- | --- | --- | --- |
| `capa` + `capa-x`（1059 条规则） | 用「能力规则组合」给样本打分 | 引擎依赖 vivisect/binja，是桌面 Python/C++ | **组合打分**：现在我们是「命中一条即报一家」，可改成加权分 + 置信度 |
| `FLOSS` | 提取并还原混淆字符串（PE） | Windows exe + vivisect | 「字符串提取 + 还原」的流程，正是 2.1 要复刻的骨架 |
| `YARA` / `yarac64.exe` | 模式匹配引擎 | 2.3 MB Windows exe；Android 上要 NDK 交叉编译 + JNI，规则语法还得自己实现解释器 | 规则语法本身（可改写成 Java 正则表） |
| `frida` / `LSPosed` | 运行时 hook | 需 root（`frida-gadget` 嵌入也只能 hook 自己） | L3 阶段生成 hook 脚本的思路 |
| `unidbg` | 桌面 JVM 上模拟执行 `.so` | 依赖桌面 Unicorn + 完整 JVM 反射 | 「不跑真机也能验壳」的思路；手机端做不到 |
| `jadx` / `GDA` / `Ghidra` / `Cutter` / `Rizin` / `radare2` / `PE-bear` / `ImHex` / `dnSpy` / `ILSpy` / `x64dbg` | 反编译与调试 | 桌面 GUI/CLI，体积从几十 MB 到数百 MB，且依赖桌面运行时 | 判据与命名惯例；「脱壳后看 DEX」这条路径的终点就是它们（属 L3） |
| `Il2CppDumper` | Unity il2cpp 元数据还原 | .NET 桌面程序 | 「`libil2cpp.so` + `global-metadata.dat`」这一对判据（要做"框架识别"时用，别塞进加固表） |
| `angr` + `angr-mcp` | 符号执行 | Python + 桌面算力 | 「路径约束分析」属研究范畴，手机端不现实 |
| `webcrack` | JS 反混淆（Node） | Node 运行时 | 反混淆配方（对应 2.3） |
| `CyberChef` | 编解码「配方」 | Web 应用 | 详情页若要做"一键解码字符串"，思路可借 |
| `14-ML-Binary-Analysis` | 特征工程 + 分类实验 | sklearn 模型与训练流程在 PC | **特征设计**（熵、字节分布、节区统计）→ 可做 DEX/.so 熵值特征，帮判"是否被加密/加壳" |
| `03-Automation-Agents`（REA / AutoRev-Crypto / RevLab） | 编排桌面工具链的自动化 agent | 依赖桌面工具与模型调用 | 「规则编排 + 报告生成」的产品形态 |

## 4. C 类：明确不做

- **任何 Windows 原生 exe**（`die.exe`、`yara64.exe`、`floss.exe`、`GDA.exe`、`x64dbg`、`ImHex`、`PE-bear`）：
  APK 里只有 ART，没有 PE loader；交叉编译它们的代价远超收益。
- **需要 root 的动态方案**（frida、LSPosed、ScyllaHide、SystemInformer 的内核部分）：
  与"普通用户装个 APK 就能用"的产品定位冲突。
- **WebShell / Web 动态靶场 / MCP Servers**：与手机端 APK 静态识别无交集。
- **`04-Runtimes`（jdk25 / node）**：只在 PC 上用于编译与测试，不进 APK。

为什么不能把引擎塞进 APK，四条硬理由：

1. **运行时不对**：这些工具是 Qt(C++)、.NET、Node、Python、Windows PE，APK 里只有 ART + NDK；
2. **体积**：一个 YARA 引擎交叉编译后约 2–3 MB，DIE 带 Qt 是 6 MB exe + 20 MB 依赖，
   而现在整个 APK 才 40 KB 级；
3. **权限**：frida 类方案要 root，与本项目"零特权、只读"的前提矛盾；
4. **收益倒挂**：把 `isArchiveRecordPresent("...")` 这种判据搬过来是**一行 Java 字符串**，
   搬引擎是把 2 MB 的代码搬过来解释同一行字符串。

## 5. 许可与署名（这里不替你做法律结论）

- DIE 的签名库是第三方数据（作者 DosX-dev，`horsicq/Detect-It-Easy` 生态）。
  本仓库把来源留在两处：`docs\die-signatures.tsv` 的 `Source` 列、`Packers.java` 里
  「来自 Detect It Easy 签名库」那段注释 —— 便于逐条溯源与整块摘除。
- **若要公开发布或商用**：先核对 DIE 的许可条款。不想带这部分就整块删掉
  `docs\die-signatures.tsv` 以及 `Packers.java` 中标注来源的 75 条判据 ——
  工具仍可正常工作（退化为自建的 25 + 8 条 + 11 条类名判据）。
- `capa`（按公开声明为 Apache-2.0）与 `YARA`（BSD-3-Clause）我们只借了方法论，没有复制代码；
  真正要复制某条规则正文时，同样先核许可再入库。
- 判据里不含任何样本、密钥或用户数据；`docs\die-signatures.tsv` 全是「文件名/类描述符」级别的公开特征。

## 6. 复现与验证

```powershell
cd D:\AppScope-Packer

# 1) 从 DIE 库重新抽取判据（154 条：Lib 46 / Assets 82 / DexString 26）
.\tools\die-import.ps1

# 2) 单元测试（21 例，含 9 例覆盖导入条目与「该拒收的必须不命中」）
.\test\run-tests.ps1
```

当前判据规模：

| 表 | 条数 | 其中来自 DIE |
| --- | --- | --- |
| `LIB_MARKERS`（lib/ 下文件名） | 52 | 27 |
| `ASSET_MARKERS`（assets/ 全路径） | 56 | 48 |
| `CLASS_MARKERS`（application 类名） | 11 | 0（全部自建，DIE 这类判据走 DEX 字符串池） |

## 7. 借这批工具之后，优先级排序

| 优先级 | 事项 | 依据（本机已有素材） | 预估 |
| --- | --- | --- | --- |
| **P1** | `classes.dex` 字符串池判据 | DIE `db\DEX` 26 条 `isDexStringPresent` 已抽进 TSV | ✅ v1.0 完成（`DexSurface`，顺带出了调用面分析） |
| P1.5 | `.so` 字符串表判据 | DIE `db\ELF` 43 条 | 约 P1 的 3–4 倍 |
| P2 | `assets/**.js` 规则扫描 | `11-Web-JS-Analysis\rules\web_js.yar` 12 条 | YARA 语法改 Java 正则 |
| P2 | 组合打分替代「命中即报」 | capa 的规则组合方法论 | 改 `Packers.detect` 返回结构（要连带改 UI） |
| P3 | DEX 反编译（参考 `dexlib2`） | `06-Android-Mobile-RE\Apktool\apktool_3.0.3.jar` | 体积与收益不成比例，暂缓 |
| P3 | 框架识别（Unity / IL2CPP / Flutter）单独一列 | DIE `library_*` 签名 | 必须先与「加固」分开呈现，否则误导 |

## 8. 一句话

**能进 APK 的是判据，不是工具。** 154 条判据里 75 条已经进包（`lib` 27 + `assets` 48），
18 条 DEX 字符串判据也跟着 `DexSurface` 落地（详情页按需），其余按第 1.3 节的拒收清单丢掉；
而 `die.exe`、`yara64.exe`、`frida`、`jadx`、`Ghidra` 这些工具本体，正确答案是留在 PC 上。
