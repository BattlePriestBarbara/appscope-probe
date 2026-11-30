# 加固 / 加壳识别细则

本文是 [`Packers.java`](../app/src/com/appscope/probe/Packers.java) 的说明书：判据是什么、
为什么这么判、怎么加一家新厂商、怎么手工核对一条命中。

## 1. 为什么只看「包结构」

加固壳的目标是让静态分析失效：把真实 DEX 抽走或加密，运行时再由 native 层解密加载。
一旦加了壳：

- 反编译 `classes.dex` 只能看到壳的桩代码，业务代码一行都读不到；
- `strings`、`jadx`、`apktool` 的结果失真，误判风险极高。

所以分析顺序应该是：**先认壳 → 决定要不要脱壳 → 再谈 DEX 内容**。
而「认壳」这件事本身不需要读 DEX：壳要运行，就必须在包里留下自己的入口和载荷，
这些痕迹都在**文件清单**里 —— `lib/<abi>/*.so`、`assets/*`、`AndroidManifest.xml` 的 `application` 名。
读这三处只需要一个 `ZipFile` 的中央目录（不读数据），以及 `PackageManager` 已经解析好的 `ApplicationInfo`。

代价与收益：

| 做法 | 需要 | 能给出 | 不适用 |
| --- | --- | --- | --- |
| **包结构特征（本工具）** | 只读 APK 目录 + manifest | 壳厂商、具体证据 | 自研壳、改名壳 |
| 读 DEX 特征码 | 解压、解析 DEX，成本高 | 更细的壳版本信息 | 加固后的 DEX 已不是原始内容 |
| 运行时检测（frida / hook） | root、注入、动态跑 | 壳是否真生效 | 普通用户设备；风控场景 |

## 2. 三类判据的取舍

| 判据 | 命中率 | 误报风险 | 成本 | 说明 |
| --- | --- | --- | --- | --- |
| `lib/<abi>/*.so` 名字 | 高 | 低 | 一次 Zip 目录遍历 | 壳必须带 native 层，名字相对稳定 |
| `assets/` 条目名 | 中 | 低（整串等值比对） | 同上（同一趟遍历） | 加密后的原始 DEX、配置常放这里 |
| `application` 类名 | 中 | 低 | 0（`ApplicationInfo` 直接给） | 壳要接管进程启动，必须替换 Application |

三类合并成一次遍历，条目名用完即弃，不在内存里保留整包的文件清单 —— 几百个包也不会涨内存。

## 3. 匹配规则（实现细节）

```java
// lib：取 basename，统一转小写
lower = "lib/arm64-v8a/Libjiagu.SO" → "libjiagu.so"
特征名以 ".so" 结尾 → 全等比对；否则 → 前缀比对（适配 libshella-2.10.6.so 这种带版本号的名字）

// assets：整串等值比对（"assets/ijiami.dat"），刻意不用 contains
// 否则 assets/ijiami.dat.bak / assets/libjiagu.socks 这类备份、伪装文件就会误报

// application 类名：equals 或 startsWith
// 允许 "com.chaosvmp." 这样按包前缀命中，兼顾壳的版本演进
```

合并策略：

- 同一厂商的多条证据用「；」拼接，**最多 3 条**：`libjiagu.so` 在 5 个 ABI 下只算 1 家 1 条；
- 证据重复（新条目已包含在已有证据串里）直接丢弃；
- 多厂商同时命中时，厂商名按出现顺序用 `/` 拼接（`360加固/爱加密`），证据最多列 3 条，
  超出部分写 `（另有 N 条）` —— 让用户能自己回查，而不是给一个不可复核的结论。

## 4. 特征全表

> 这些是**公开的、静态的**特征名（各大壳厂商的 .so / assets / 桩类命名），
> 与「谁在用」「是否恶意」无关。表随样本演进，发现新版本请按第 6 节流程补。

### 4.1 native 壳 `lib/<abi>/*.so`

| 厂商 | 特征文件名 | 匹配方式 |
| --- | --- | --- |
| 360加固 | `libjiagu.so`、`libjiagu_art.so`、`libjiagu_x86.so`、`libjiagu_x64.so`、`libjiagu_a64.so` | 全等 |
| 梆梆安全 | `libsecexe.so`、`libsecmain.so`、`libsecshell.so`、`libdexhelper.so` | 全等 |
| 腾讯乐固 | `libshella-`、`libshellx-`、`libtosprotection.` | 前缀 |
| 爱加密 | `libexec.so`、`libexecmain.so` | 全等 |
| 娜迦 | `libchaosvmp.so`、`libddog.so`、`libfdog.so`、`libedog.so` | 全等 |
| 阿里聚安全 | `libmobisec.so` | 全等 |
| 百度加固 | `libbaiduprotect.so` | 全等 |
| 网易易盾 | `libnesec.so`、`libnemsvc.so` | 全等 |
| 几维安全 | `libkwscmm.so`、`libkwscrash.so` | 全等 |
| DexProtector | `libdexprotector.so` | 全等 |

乐固用前缀是因为它的库名带版本号（`libshella-2.10.6.so`）；同理 `libtosprotection.` 也是前缀。

> **表里只列自建部分。** 另有 **27 条**从 Detect It Easy 签名库导入的 `lib/` 判据
> （`libprotectClass.so`、`libshell-super*`、`lib/<abi>/mix.dex`、`libkwprotectsdk.so`、
> `libdexhelper-x86*.so`、`libkadp.so`、`libkiwi*.so`、`libegis.so` …），
> 全量清单见 [`docs/die-signatures.tsv`](die-signatures.tsv) 中 `Kind=Lib` 的行，
> 导入与筛选规则见 [`docs/tool-reuse.md`](tool-reuse.md)。

### 4.2 `assets/` 条目

| 厂商 | 条目名 |
| --- | --- |
| 爱加密 | `assets/ijiami.dat`、`assets/ijiami.ajm` |
| 360加固 | `assets/libjiagu.so`、`assets/libjiagu_a64.so` |
| 腾讯乐固 | `assets/0oo00l111l1l`（转小写后比对） |
| 梆梆安全 | `assets/libsecexe.so`、`assets/libdexhelper.so` |
| 阿里聚安全 | `assets/mobisec.dat` |

`assets/libjiagu.so` 的存在很能说明问题：壳把 lib 目录里的同名库又塞了一份到 assets，
用于运行时自解密或校验。

> 另有 **48 条**从 DIE 导入的 `assets/` 判据（爱加密 `ijm_lib/**`、DexProtector `dp.*.so.dat`、
> LIAPP `liappegg.sc`、VDog `main000/lib{h,v}dog.so`、APKProtector `ap.src/*`、网易易盾 `nedata.db` …），
> 见 `docs/die-signatures.tsv` 中 `Kind=Assets` 的行。
> **刻意不收** DIE 里的 `assets/crash`、`assets/pk`、`assets/mode`、`assets/virtual` —— 泛化名字只会制造误报。

### 4.3 `application` 包装类

| 厂商 | 类名（命中前缀） | 备注 |
| --- | --- | --- |
| 360加固 | `com.qihoo.util.StubApplication`、`com.qihoo.util.StubApp`、`com.stub.StubApp` | `com.stub.StubApp` 是**老版本桩类**，常与 `libjiagu.so` 同时出现 |
| 腾讯乐固 | `com.tencent.StubShell.TxAppEntry` | 注意别和上面的 `com.stub.*` 混为一谈 |
| 梆梆安全 | `com.secneo.apkwrapper.ApplicationWrapper` | |
| 爱加密 | `s.h.e.l.l.S` | 命名本身就是「shell」 |
| 娜迦 | `com.chaosvmp.` | 前缀 |
| 百度加固 | `com.baidu.protect.` | 前缀 |
| 网易易盾 | `com.netease.nis.wrapper.` | 前缀 |
| 阿里聚安全 | `com.ali.mobisecenhance.` | 前缀 |
| 未知 | `com.shell.SuperApplication` | 多家壳共用的通用包装类，命中时标为「未知壳(通用包装类)」 |

> ⚠️ **踩过的坑**：早期把 `com.stub.StubApp` 记成腾讯乐固，导致同一个包被判成「360加固/腾讯乐固」两家壳。
> 真实样本里它和 `libjiagu.so` 成对出现，属于 360 的老桩类；乐固用的是 `com.tencent.StubShell.TxAppEntry`。
> 结论：**特征归属必须用真实样本回归，不能凭名字猜。**

## 5. 怎么读「命中依据」

详情页和 JSON 里的 `packer_evidence` 长这样：

```
assets/libjiagu.so；application = com.stub.StubApp
lib/arm64-v8a/libDexHelper.so
assets/ijiami.ajm；assets/ijiami.dat；application = s.h.e.l.l.S
```

读法：

- 带 `lib/` 前缀的是**完整条目路径**，保留 ABI 目录，方便你判断壳是否只带了 arm64；
- 带 `assets/` 前缀的是 assets 条目；
- `application = X` 表示 `AndroidManifest.xml` 里 `<application android:name="X">`；
- 多条用「；」分隔，同厂商最多 3 条。

拿到证据后想复核，不写代码也能做（见下一节）。

## 6. 手工核对一条命中（不写代码）

```powershell
# 1) 找到设备的 APK 路径并拉回来
adb shell pm path com.example.packed.app
#   package:/data/app/~~xxx/com.example.packed.app-yyy/base.apk
adb pull /data/app/~~xxx/com.example.packed.app-yyy/base.apk .\base.apk

# 2) 看 application 类名
aapt2 dump xmltree --file AndroidManifest.xml .\base.apk | Select-String -Pattern 'application'
#   A: http://schemas.android.com/apk/res/android:name(0x01010003)="com.stub.StubApp"

# 3) 看 lib / assets 条目（只列目录，不解压）
tar -tf .\base.apk | Select-String -Pattern '^(lib|assets)/'
#   或：unzip -l .\base.apk | Select-String -Pattern 'libjiagu|ijiami'
```

三条证据能对上，恭喜：这条命中的判断链条完整可复核。

## 7. 新增一家厂商 / 修一条特征（流程）

1. **拿样本**：真实设备上找到目标 APK（`adb shell pm path <包名>`），或用同类 App 做对照；
2. **先看三处**：`aapt2 dump xmltree`（application 名）+ 解压清单里的 `lib/`、`assets/`；
3. **选判据**：优先 native `.so`（最稳），其次 assets（唯一性高的整串），最后才是类名；
   名字带版本号的用**前缀**，否则用**全等**（避免 `xxx.bak` 之类误伤）；
4. **加表**：在 `Packers.java` 对应的 `LIB_MARKERS` / `ASSET_MARKERS` / `CLASS_MARKERS` 里加一行，
   表内一律小写（代码会先 `toLowerCase(Locale.US)`）；
5. **加用例**：在 `test/com/appscope/probe/PackerTest.java` 里至少加一条正例和一条近似反例
   （如 `assets/ijiami.dat.bak` 不该命中）；
6. **回归**：`.\test\run-tests.ps1` → 装到有真实样本的设备上看「加固分布」是否只多出预期的那几家，
   特别注意别把 A 家的类名挂到 B 家（会表现为一个包同时命中两家）。

**要一次性补几十条时**，别凭记忆手打：运行 `tools\die-import.ps1` 会把 Detect It Easy 的签名库
解析成 `docs\die-signatures.tsv`（154 条，带来源列），再**按第 3 步的规则逐条筛**——
DIE 里混着 `assets/crash`、`assets/pk` 这类泛化判据和 `library_Unity` 这类框架签名，
整批倒进去等于把误报率一起进口。筛选标准与拒收清单见 [docs/tool-reuse.md](tool-reuse.md)。

## 8. 已知的漏报与误报

**漏报（能理解，不是 bug）**

- **自研壳**：大厂内部壳、游戏自研保护，特征名各不相同，黑名单覆盖不到；
- **改名壳**：厂商把自己的 `.so` 改成 `libxxx.so` 这类中性名，或每次版本换名；
- **混入式加固**：只加密少部分 DEX、不换 Application、不带明显 native 壳的轻量方案；
- **加壳后的二次保护**：壳的 `.so` 自身再被 VMP/加密，文件名仍可能保留，但有时会被抹掉。

**误报（可能发生，别当判决书）**

- 应用自己就有个 `libexec.so` 或 `assets/ijiami.dat` 之类的同名文件（极少，但可伪造）；
- 通用包装类 `com.shell.SuperApplication` 被多家壳复用，只能给出「未知壳」；
- 应用引用了某壳的 SDK（例如接了加固的统计/推送组件），但主体没加固 —— 命中的是「带特征」，不是「已加固到 DEX」。

**实践建议**：把「已加壳」当成一个**线索**，而不是结论。要下结论时，先复核证据，再考虑要不要脱壳。

## 9. 与其他方案的定位差异

| 方案 | 形态 | 需要 | 判断依据 | 适合 |
| --- | --- | --- | --- | --- |
| **本工具** | 手机上的 APK，离线 | 装一个 APK | 包结构特征表 | 自有设备批量自查、快速分流 |
| APKiD 类工具 | 桌面命令行 | Python、拉出 APK | DEX 特征码 + 大量规则 | 单个样本深度识别壳版本 |
| Detect It Easy | 桌面工具（Windows/Qt） | 拉出 APK、Windows | 包内条目名 + 文件头 | 单样本判壳/判打包器；**我们只借它的判据数据** |
| 在线多引擎 | 网页 | 上传 APK（联网） | 云端样本库 | 单样本多维报告（有隐私代价） |
| 动态分析框架 | 桌面 + 真机/模拟器 | root、脚本、时间 | 运行时行为 | 确认壳是否生效、脱壳 |

本工具刻意**不联网**，所以没有云端样本库；换来的是「结果不出设备」。
如果需要壳的精确版本，本工具的 `packer_evidence` 已经给出了 `.so` 完整路径（含 ABI），
桌面工具可以据此进一步判断。

## 10. 参考与致谢

- 特征名来自各家加固产品的公开资料、以及业界开源规则集（如 APKiD 的规则思路）在真实样本上的验证；
- 部分 `lib/`、`assets/` 判据从 **Detect It Easy** 的签名库（`db\APK`、`db\DEX`，作者 DosX-dev）
  机械导入，来源逐条记在 `docs\die-signatures.tsv` 的 `Source` 列，抽取脚本 `tools\die-import.ps1`；
  若要公开发布或商用，请先核对 DIE 的许可条款（这部分可整块摘除，工具仍能工作）；
- 类名归属（尤其 360 老桩类 vs 乐固）以**真实 APK 的清单与 lib 目录**为准，本文与代码同步维护；
- 若你发现某条特征在当前版本已经失效（厂商改名），欢迎按第 6 节流程修正 —— 并**附上证据条目**。
