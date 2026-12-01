# 预编译测试包（release/）

给**没有 Android SDK、只想拿手机试一下**的人准备的现成 APK。它由本仓库 `build.ps1 -Release` 直接构建，
不含任何用户数据；不想用它时，按 [`../README.md`](../README.md) 的「快速开始」自己构建即可得到同样功能的包。

| 项目 | 值 |
| --- | --- |
| 文件 | `appscope-probe-v1.1.apk` |
| 版本 | versionName `1.1` / versionCode `2`（可覆盖安装 v1.0） |
| 大小 | 70,275 字节（约 68.6 KB） |
| SHA-256 | `76E42DAA22F901C2CCB8F1693BFE19752F829FC6D503777AC3AB6D6A0B995B2F` |
| MD5 | `E532B748695EFC5808C703FF1DD35BF3` |
| 签名证书 SHA-256 | `cdce00d4c03f724332b552ddc9e78d1f5c958b98435125961a59f1ca27956567` |
| 签名证书 DN | `CN=AppScope, O=Self-Signed, C=CN`（自签，非公开发行证书） |
| debuggable | **false**（正式包；带 `--debug-mode` 的自测包绝不会放在这里） |
| 权限 | `QUERY_ALL_PACKAGES`、`PACKAGE_USAGE_STATS` —— **没有 `INTERNET`** |

## 装到手机

```powershell
# 数据线
adb install -r .\release\appscope-probe-v1.1.apk
```

```text
# 或者：把 APK 传到手机（微信文件传输 / 云盘）→ 文件管理器点开安装
· 首次提示「外部来源应用」→ 允许文件管理器安装
· 华为「纯净模式」拦下：设置 → 系统和更新 → 纯净模式 → 退出
· 打开 AppScope → 点「使用情况授权」→ 打开本应用开关
  （否则 7 天用量、流量、后台活动全部为 0 —— 那是权限没给，不是没数据）
```

## 自己校验

```powershell
# 1. 哈希是否与本文件一致（Windows）
(Get-FileHash .\release\appscope-probe-v1.1.apk -Algorithm SHA256).Hash
#    Linux / macOS：sha256sum -c appscope-probe-v1.1.apk.sha256

# 2. 签名证书是否符合上表（需要 Android build-tools）
apksigner verify --print-certs .\release\appscope-probe-v1.1.apk

# 3. 确认没有 INTERNET 权限（没有它就不可能把结果传出去）
aapt2 dump badging .\release\appscope-probe-v1.1.apk | Select-String 'uses-permission'
```

## 脱敏核查（发布前实际跑过）

做法：把 APK 内**每一个条目**按字节读出来（`classes.dex` / `resources.arsc` / 清单 / 签名块，共 9 个条目），
同时用 ISO-8859-1 与 UTF-8 两种解码搜索个人标识与本机痕迹。

| 检查项 | 命中 | 说明 |
| --- | --- | --- |
| 用户名 / 中文姓名 | 0 | 不含 `埃尔隆德` |
| 本机路径（`Users\`、`AppScope-Packer`、`appscope-stage`、`Desktop`） | 0 | 构建在 `C:\appscope-stage` 暂存区完成，路径未进包 |
| 邮箱 | 0 | — |
| IPv4 | 0 | — |
| 设备型号 / ROM（`ELS-AN`、`HUAWEI`、`HarmonyOS`） | 0 | 包里不含任何设备信息 |
| `localhost` | 2 | 仅 DEX 字符串池中 `DexSurface` 过滤域名用的规则串，非地址信息 |
| 签名私钥 | 不入库 | 仓库只有 APK 里的公钥证书；`*.keystore` 已被 `.gitignore` 排除 |
| 导出数据 / 应用清单 | 0 | 包里没有任何扫描结果，只有代码与资源 |

另：清单里没有 `adb` 调试钩子（非 debuggable），也没有 `INTERNET` 权限 —— 拿到包的人能验证
「它不联网」这条设计承诺，而不是只能相信文档。

## 这个包能证明什么、不能证明什么

- **能**：证明这版功能在你自己的 ROM 上跑得起来（尤其流量与后台活动这两项依赖 ROM 的统计口径）。
- **不能**：自签 + 口令写在 `build.ps1` 里（`appscope-demo`）意味着**任何人都能重签一个同功能的包**，
  所以它不适合当「官方发行版」分发；也不要拿它装到你不信任的设备上。
- APK 本身不含数据，但**运行后会读到你这台设备上已安装应用的公开元数据**（这正是它的用途）。
  想清空结果：卸载应用即可，导出文件在 `/sdcard/Android/data/com.appscope.probe/files/`。

## 更新策略

本目录**只保留最新一版**（避免二进制堆积）。历史版本与变更说明见
[`../docs/release-notes.md`](../docs/release-notes.md)；将来若启用 GitHub Releases，二进制改放到 Releases。
