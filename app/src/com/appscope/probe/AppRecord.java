package com.appscope.probe;

import java.util.ArrayList;
import java.util.List;

/**
 * 单个已安装应用的「公开元数据」快照。
 *
 * 字段全部来自 PackageManager / UsageStatsManager 的公开 API：
 * 没有任何一项需要 root，也没有任何一项能拿到应用内部数据（数据库、prefs、内存）。
 */
public class AppRecord {

    public String pkg = "";
    public String label = "";
    public String versionName = "-";
    public long versionCode = 0;
    public int uid = -1;
    public int targetSdk = 0;
    public int minSdk = 0;
    public boolean systemApp = false;
    public boolean enabled = true;
    public boolean debuggable = false;
    public boolean allowBackup = false;
    public String installer = null;
    public long firstInstall = 0;
    public long lastUpdate = 0;

    public String sourceDir = "";
    public long apkSize = -1;
    public String abi = "-";

    public String signerSha256 = "";
    public String signerSubject = "";
    public String signerNotAfter = "-";
    public int sameSignerCount = 1;

    /** 加固/加壳厂商（空串 = 未命中已知特征）。来源见 Packers。 */
    public String packer = "";
    /** 命中依据（具体条目名或 application 类名），用于回查。 */
    public String packerEvidence = "";

    public boolean packed() {
        return packer != null && !packer.isEmpty();
    }

    public int reqPerms = 0;
    public int grantedPerms = 0;
    public List<String> dangerPerms = new ArrayList<String>();

    public int acts = 0;
    public int services = 0;
    public int receivers = 0;
    public int providers = 0;
    public int expActs = 0;
    public int expServices = 0;
    public int expReceivers = 0;
    public int expProviders = 0;
    public List<String> exported = new ArrayList<String>();
    public List<String> authorities = new ArrayList<String>();

    public long fg7d = 0;
    public long lastUsed = 0;

    /** 清单里是否请求了 INTERNET。判「无网络权限却有流量」用。 */
    public boolean internetPerm = false;
    /** 近 N 天流量（NetworkStatsManager 按 uid 汇总）。null = 本次没采集（未授权/扫描不到该 uid）。 */
    public Traffic.Report net;
    /** 近 N 天后台活动（UsageEvents 事件级）。null = 本次没采集。 */
    public Timeline.Report timeline;

    public List<String> risks = new ArrayList<String>();

    public int exposedTotal() {
        return expActs + expServices + expReceivers + expProviders;
    }

    public int componentsTotal() {
        return acts + services + receivers + providers;
    }

    /** 列表第二行：包名 + 一眼能看懂的摘要。 */
    public String summary() {
        StringBuilder sb = new StringBuilder();
        sb.append(pkg).append(" · v").append(versionName).append(" · uid ").append(uid);
        sb.append(" · 签名 ").append(shortSigner());
        sb.append(" · 组件 ").append(componentsTotal());
        if (exposedTotal() > 0) {
            sb.append("(暴露 ").append(exposedTotal()).append(')');
        }
        if (net != null && net.available && net.total() > 0) {
            sb.append(" · ").append(net.line());
        }
        if (fg7d > 0) {
            sb.append(" · 7d ").append(JsonUtil.humanDuration(fg7d));
        }
        if (timeline != null && timeline.available && timeline.bgResumes > 0) {
            sb.append(" · 灭屏拉起 ").append(timeline.bgResumes);
        }
        if (packed()) {
            sb.append(" · 壳:").append(packer);
        }
        if (!risks.isEmpty()) {
            sb.append(" · ⚠").append(risks.size());
        }
        return sb.toString();
    }

    public String shortSigner() {
        if (signerSha256 == null || signerSha256.length() < 8) {
            return "-";
        }
        return signerSha256.substring(0, 8);
    }

    /** 详情页正文（纯文本，TextView + 等宽字体直接显示，也方便整段复制）。 */
    public String toDetailText() {
        StringBuilder sb = new StringBuilder();

        sb.append("【基本信息】\n");
        sb.append("名称      ").append(label).append('\n');
        sb.append("包名      ").append(pkg).append('\n');
        sb.append("版本      ").append(versionName).append("  (versionCode ").append(versionCode).append(")\n");
        sb.append("UID       ").append(uid).append(enabled ? "" : "   [已禁用]").append('\n');
        sb.append("类型      ").append(systemApp ? "系统应用" : "第三方应用").append('\n');
        sb.append("targetSdk ").append(targetSdk).append("   minSdk ").append(minSdk).append('\n');
        sb.append("ABI       ").append(abi).append('\n');
        sb.append("安装器    ").append(installer == null ? "(无 / 侧载或系统预装)" : installer).append('\n');
        sb.append("首次安装  ").append(JsonUtil.ts(firstInstall)).append('\n');
        sb.append("最后更新  ").append(JsonUtil.ts(lastUpdate)).append('\n');

        sb.append("\n【风险标记】\n");
        if (risks.isEmpty()) {
            sb.append("  无\n");
        } else {
            for (String r : risks) {
                sb.append("  ⚠ ").append(r).append('\n');
            }
        }

        sb.append("\n【签名】\n");
        sb.append("证书 SHA-256  ").append(signerSha256.isEmpty() ? "-" : signerSha256).append('\n');
        sb.append("证书主题      ").append(signerSubject.isEmpty() ? "-" : signerSubject).append('\n');
        sb.append("有效期至      ").append(signerNotAfter).append('\n');
        sb.append("同证书包数    ").append(sameSignerCount);
        if (sameSignerCount > 1) {
            sb.append("   ← 同签名多包，常见于同一开发者或同一套换皮模板");
        }
        sb.append('\n');

        sb.append("\n【加固 / 加壳】\n");
        if (!packed()) {
            sb.append("  未命中已知加固特征（这些厂商的 native 壳 .so / assets 加密数据 /\n")
                    .append("  Application 包装类都没出现）。注意：未命中不代表一定没加壳。\n");
        } else {
            sb.append("  识别结果  ").append(packer)
                    .append("   ← 静态特征命中，非运行时验证\n");
            sb.append("  命中依据  ").append(packerEvidence).append('\n');
            sb.append("  影响      DEX 业务逻辑被加密/抽取，静态反编译基本看不到真实代码；\n");
            sb.append("            要做静态审计得先脱壳（脱壳在 L2/L3 范畴，不在本工具内）\n");
            sb.append("  判定边界  黑名单式匹配：同名文件可伪造，改过特征名的新壳会漏报；\n");
            sb.append("            命中不代表恶意 —— 正规 App 也常为防逆向加固\n");
        }

        sb.append("\n【权限】\n");
        sb.append("请求 ").append(reqPerms).append(" 项，已授予 ").append(grantedPerms)
                .append(" 项，其中危险权限 ").append(dangerPerms.size()).append(" 项\n");
        for (String p : dangerPerms) {
            sb.append("  ● ").append(p).append('\n');
        }

        sb.append("\n【组件】\n");
        sb.append("Activity ").append(acts).append("（exported ").append(expActs).append("）\n");
        sb.append("Service  ").append(services).append("（exported ").append(expServices).append("）\n");
        sb.append("Receiver ").append(receivers).append("（exported ").append(expReceivers).append("）\n");
        sb.append("Provider ").append(providers).append("（exported ").append(expProviders).append("）\n");
        if (!exported.isEmpty()) {
            sb.append("  暴露清单（最多列 40 项）：\n");
            for (String e : exported) {
                sb.append("    ").append(e).append('\n');
            }
        }
        if (!authorities.isEmpty()) {
            sb.append("  Provider authorities：\n");
            for (String a : authorities) {
                sb.append("    ").append(a).append('\n');
            }
        }

        sb.append("\n【APK】\n");
        sb.append("路径  ").append(sourceDir).append('\n');
        sb.append("大小  ").append(JsonUtil.humanBytes(apkSize)).append('\n');
        sb.append("哈希  点下方按钮按需计算（全量算哈希会让扫描慢一个数量级）\n");
        sb.append("调用面  点「分析 DEX 调用面」按需解析 classes*.dex：\n");
        sb.append("        引用了哪些敏感 API / 集成哪些 SDK / 连哪些域名 —— 是「引用」不是「调用」\n");

        sb.append("\n【使用情况】\n");
        if (fg7d <= 0 && lastUsed <= 0) {
            sb.append("  未授权或近 7 天无记录（需要在首页开启「使用情况访问」）\n");
        } else {
            sb.append("近 7 天前台  ").append(JsonUtil.humanDuration(fg7d)).append('\n');
            sb.append("最后使用      ").append(JsonUtil.ts(lastUsed)).append('\n');
        }
        if (net != null) {
            sb.append(net.toText());
        }
        if (timeline != null) {
            sb.append(timeline.toText());
        }
        return sb.toString();
    }

    /** 导出用 JSON 对象（不含结尾逗号，由 Scanner 拼接）。本次没分析调用面。 */
    public String toJson() {
        return toJson(null);
    }

    /**
     * 导出用 JSON 对象。
     *
     * @param surface 本次算出的调用面；null 表示「快速导出」，即只写元数据。
     *                注意：symbols 记的是「引用了哪些符号」，不是运行时调用次数。
     */
    public String toJson(DexSurface.Report surface) {
        StringBuilder sb = new StringBuilder(512);
        sb.append('{');
        sb.append("\"package\":").append(JsonUtil.q(pkg)).append(',');
        sb.append("\"label\":").append(JsonUtil.q(label)).append(',');
        sb.append("\"version_name\":").append(JsonUtil.q(versionName)).append(',');
        sb.append("\"version_code\":").append(versionCode).append(',');
        sb.append("\"uid\":").append(uid).append(',');
        sb.append("\"target_sdk\":").append(targetSdk).append(',');
        sb.append("\"min_sdk\":").append(minSdk).append(',');
        sb.append("\"system_app\":").append(systemApp).append(',');
        sb.append("\"enabled\":").append(enabled).append(',');
        sb.append("\"debuggable\":").append(debuggable).append(',');
        sb.append("\"allow_backup\":").append(allowBackup).append(',');
        sb.append("\"installer\":").append(installer == null ? "null" : JsonUtil.q(installer)).append(',');
        sb.append("\"first_install\":").append(firstInstall).append(',');
        sb.append("\"last_update\":").append(lastUpdate).append(',');
        sb.append("\"apk_path\":").append(JsonUtil.q(sourceDir)).append(',');
        sb.append("\"apk_size\":").append(apkSize).append(',');
        sb.append("\"abi\":").append(JsonUtil.q(abi)).append(',');
        sb.append("\"signer_sha256\":").append(JsonUtil.q(signerSha256)).append(',');
        sb.append("\"signer_subject\":").append(JsonUtil.q(signerSubject)).append(',');
        sb.append("\"signer_not_after\":").append(JsonUtil.q(signerNotAfter)).append(',');
        sb.append("\"same_signer_count\":").append(sameSignerCount).append(',');
        sb.append("\"packer\":").append(packer == null || packer.isEmpty() ? "null" : JsonUtil.q(packer)).append(',');
        sb.append("\"packer_evidence\":").append(JsonUtil.q(packerEvidence)).append(',');
        sb.append("\"perm_requested\":").append(reqPerms).append(',');
        sb.append("\"perm_granted\":").append(grantedPerms).append(',');
        sb.append("\"danger_perms\":").append(strArray(dangerPerms)).append(',');
        sb.append("\"components\":{");
        sb.append("\"activity\":").append(acts).append(',');
        sb.append("\"service\":").append(services).append(',');
        sb.append("\"receiver\":").append(receivers).append(',');
        sb.append("\"provider\":").append(providers).append(',');
        sb.append("\"exported_activity\":").append(expActs).append(',');
        sb.append("\"exported_service\":").append(expServices).append(',');
        sb.append("\"exported_receiver\":").append(expReceivers).append(',');
        sb.append("\"exported_provider\":").append(expProviders);
        sb.append("},");
        sb.append("\"exported_list\":").append(strArray(exported)).append(',');
        sb.append("\"authorities\":").append(strArray(authorities)).append(',');
        sb.append("\"fg_ms_7d\":").append(fg7d).append(',');
        sb.append("\"last_used\":").append(lastUsed).append(',');
        sb.append("\"risks\":").append(strArray(risks)).append(',');
        sb.append("\"internet_permission\":").append(internetPerm).append(',');
        sb.append("\"net\":").append(net == null ? "null" : net.toJson()).append(',');
        sb.append("\"activity\":").append(timeline == null ? "null" : timeline.toJson()).append(',');
        sb.append("\"call_surface\":").append(surface == null ? "null" : surface.toJson());
        sb.append('}');
        return sb.toString();
    }

    private static String strArray(List<String> items) {
        StringBuilder sb = new StringBuilder();
        sb.append('[');
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(JsonUtil.q(items.get(i)));
        }
        sb.append(']');
        return sb.toString();
    }
}
