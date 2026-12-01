package com.appscope.probe;

import android.app.AppOpsManager;
import android.app.usage.UsageStats;
import android.app.usage.UsageStatsManager;
import android.content.Context;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.PermissionInfo;
import android.content.pm.ProviderInfo;
import android.content.pm.ServiceInfo;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Process;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.Collator;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 扫描器：只读地采集设备上已安装应用的公开元数据。
 *
 * 这里没有任何 root / 注入 / hook 路径 —— 全部是 PackageManager 与
 * UsageStatsManager 的公开方法。因此：
 *   * 拿不到任何应用私有目录（/data/data/<pkg> 由 UID 隔离 + SELinux 挡住）；
 *   * 拿不到其他应用的运行中进程与网络连接（Android 5.1 / 10 起已收口）。
 * 要越过这些线只能上 root/frida（L3），那是另一件事，不由本 APK 承担。
 */
public final class Scanner {

    /** 单个应用的暴露组件清单上限，避免把详情页与 JSON 撑爆。 */
    public static final int MAX_EXPORTED = 40;
    public static final int MAX_AUTH = 20;

    /**
     * 导出「含调用面」时的进度回调。
     *
     * 在后台线程里被调用（每个包一次），实现方自己 post 到主线程再动 UI。
     * 之所以要有它：几百个包解 DEX 是分钟级的活，不显示进度用户会以为卡死。
     */
    public interface ExportProgress {
        /**
         * @param done  已处理的应用数（含当前这个）
         * @param total 总应用数
         * @param label 当前应用名（定位「卡在哪个包」用）
         */
        void onSurface(int done, int total, String label);
    }

    private Scanner() {
    }

    public static class Result {
        public final List<AppRecord> apps = new ArrayList<AppRecord>();
        /** 证书 SHA-256 → 共享该证书的包名列表（只收录 >=2 个包的组）。 */
        public final Map<String, List<String>> signerGroups = new LinkedHashMap<String, List<String>>();
        /** 加固厂商 → 命中该特征的包名列表（按厂商归类，便于一次性看清「谁用了壳」）。 */
        public final Map<String, List<String>> packerGroups = new LinkedHashMap<String, List<String>>();
        public boolean usageGranted;
        /** 网络统计（NetworkStatsManager）这次能不能用；false 时 netReason 说明原因。 */
        public boolean netGranted;
        public String netReason = "";
        /** 事件时间线（UsageEvents）这次能不能用。 */
        public boolean timelineGranted;
        public String timelineReason = "";
        public String device = "";
        public int sdk;
        public final List<String> notes = new ArrayList<String>();
        /** 分阶段耗时（毫秒）：列出包 / 查用量 / 逐包取明细 / 网络统计 / 事件扫描。 */
        public long msEnum;
        public long msUsage;
        public long msRecords;
        public long msNet;
        public long msEvents;
        /** 有流量记录的 uid 数 / 扫过的事件条数（导出摘要用）。 */
        public int netUids;
        public long eventCount;
    }

    /**
     * 判断「使用情况访问」是否已被用户授予。
     *
     * 注意 PACKAGE_USAGE_STATS 是 signature|privileged|appop 权限：清单里声明它只代表
     * 「有资格申请」，真正放行是 AppOps 里的 OPSTR_GET_USAGE_STATS 被设成 ALLOWED
     * （用户在 设置 → 特殊权限 → 使用情况访问 里勾选）。MODE_DEFAULT 时需要再看
     * 权限本身是否被授予（部分定制 ROM 会直接给）。
     */
    public static boolean hasUsageAccess(Context ctx) {
        try {
            AppOpsManager ops = (AppOpsManager) ctx.getSystemService(Context.APP_OPS_SERVICE);
            if (ops == null) {
                return false;
            }
            int mode = ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS,
                    Process.myUid(), ctx.getPackageName());
            if (mode == AppOpsManager.MODE_DEFAULT) {
                return ctx.checkCallingOrSelfPermission(
                        "android.permission.PACKAGE_USAGE_STATS") == PackageManager.PERMISSION_GRANTED;
            }
            return mode == AppOpsManager.MODE_ALLOWED;
        } catch (Throwable t) {
            return false;
        }
    }

    public static Result scan(Context ctx) {
        Result res = new Result();
        res.sdk = Build.VERSION.SDK_INT;
        res.device = Build.MANUFACTURER + " " + Build.MODEL
                + " (Android " + Build.VERSION.RELEASE + ", API " + Build.VERSION.SDK_INT + ")";

        PackageManager pm = ctx.getPackageManager();
        int flags = PackageManager.GET_ACTIVITIES
                | PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS
                | PackageManager.GET_PROVIDERS
                | PackageManager.GET_PERMISSIONS;
        // GET_SIGNATURES 在 API 28 起被 GET_SIGNING_CERTIFICATES 取代（后者支持密钥轮换与多签名者）
        flags |= (Build.VERSION.SDK_INT >= 28)
                ? PackageManager.GET_SIGNING_CERTIFICATES
                : PackageManager.GET_SIGNATURES;

        List<PackageInfo> raw;
        long tEnum = System.currentTimeMillis();
        try {
            raw = pm.getInstalledPackages(flags);
        } catch (Throwable t) {
            raw = new ArrayList<PackageInfo>();
            res.notes.add("getInstalledPackages 失败：" + t);
        }
        res.msEnum = System.currentTimeMillis() - tEnum;

        long tUsage = System.currentTimeMillis();
        Map<String, long[]> usage = queryUsageStats(ctx);
        res.msUsage = System.currentTimeMillis() - tUsage;
        res.usageGranted = usage != null;

        // 网络字节：两次 queryDetails（Wi-Fi / 移动网络）在内存按 uid 聚合
        TrafficProbe.Snapshot net = TrafficProbe.collect(ctx, Traffic.DEFAULT_WINDOW_DAYS,
                System.currentTimeMillis());
        res.msNet = net.ms;
        res.netGranted = net.available;
        res.netReason = net.reason;
        res.netUids = net.byUid.size();

        // 事件时间线：一次 queryEvents，单遍聚合，不落地保存事件
        TimelineProbe.Snapshot tl = TimelineProbe.collect(ctx, Timeline.DEFAULT_WINDOW_DAYS,
                System.currentTimeMillis());
        res.msEvents = tl.ms;
        res.timelineGranted = tl.available;
        res.timelineReason = tl.reason;
        res.eventCount = tl.eventCount;

        long tRecords = System.currentTimeMillis();
        for (PackageInfo pi : raw) {
            ApplicationInfo ai = pi.applicationInfo;
            if (ai == null) {
                continue;
            }
            res.apps.add(toRecord(pm, pi, ai, usage, net, tl));
        }
        res.msRecords = System.currentTimeMillis() - tRecords;

        if (res.apps.size() < 40 && Build.VERSION.SDK_INT >= 30) {
            res.notes.add("只枚举到 " + res.apps.size() + " 个包：Android 11+ 若未生效 QUERY_ALL_PACKAGES，"
                    + "系统会把其他应用对本应用隐藏");
        }

        fillSignerGroups(res);
        fillPackerGroups(res);
        fillRisks(res);
        sortByLabel(res);

        if (!res.usageGranted) {
            res.notes.add("未获得「使用情况访问」，用量字段为空（首页可一键跳转授权）");
        }
        if (!res.netGranted) {
            res.notes.add("网络统计不可用：" + res.netReason + "（字节数为未知，不是 0）");
        } else if (res.netReason != null && !res.netReason.isEmpty()) {
            res.notes.add("网络统计部分可用：" + res.netReason);
        }
        if (!res.timelineGranted) {
            res.notes.add("事件时间线不可用：" + res.timelineReason);
        }
        return res;
    }

    // ------------------------------------------------------------------ 采集

    private static AppRecord toRecord(PackageManager pm, PackageInfo pi, ApplicationInfo ai,
                                     Map<String, long[]> usage,
                                     TrafficProbe.Snapshot net, TimelineProbe.Snapshot tl) {
        AppRecord r = new AppRecord();
        r.pkg = pi.packageName == null ? "" : pi.packageName;

        try {
            CharSequence cs = ai.loadLabel(pm);
            r.label = cs == null ? r.pkg : cs.toString();
        } catch (Throwable t) {
            r.label = r.pkg;
        }
        if (r.label == null || r.label.trim().isEmpty()) {
            r.label = r.pkg;
        }

        r.versionName = pi.versionName == null ? "-" : pi.versionName;
        r.versionCode = (Build.VERSION.SDK_INT >= 28) ? pi.getLongVersionCode() : pi.versionCode;
        r.uid = ai.uid;
        r.targetSdk = ai.targetSdkVersion;
        r.minSdk = ai.minSdkVersion;
        r.systemApp = (ai.flags & (ApplicationInfo.FLAG_SYSTEM
                | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
        r.enabled = ai.enabled;
        r.debuggable = (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        r.allowBackup = (ai.flags & ApplicationInfo.FLAG_ALLOW_BACKUP) != 0;
        r.sourceDir = ai.sourceDir == null ? "" : ai.sourceDir;
        if (!r.sourceDir.isEmpty()) {
            File f = new File(r.sourceDir);
            r.apkSize = f.isFile() ? f.length() : -1;
        }
        r.abi = "";
        readApk(ai, r);
        r.firstInstall = pi.firstInstallTime;
        r.lastUpdate = pi.lastUpdateTime;
        r.installer = installerOf(pm, r.pkg);

        fillSignature(pi, r);
        fillPermissions(pm, pi, r);
        fillComponents(pi, r);

        if (usage != null) {
            long[] u = usage.get(r.pkg);
            if (u != null) {
                r.fg7d = u[0];
                r.lastUsed = u[1];
            }
        }

        // 流量：按 uid 取（同一个 shared uid 的多个包会拿到同一份数字，这是系统的统计粒度）
        if (net != null) {
            if (net.available) {
                Traffic.Report base = net.byUid.get(r.uid);
                // 该 uid 本周期没有桶 ≠ 不可用：两者在统计上完全不是一回事
                if (base == null) {
                    r.net = new Traffic.Report();
                    r.net.windowDays = Traffic.DEFAULT_WINDOW_DAYS;
                    r.net.dailyTotal = new long[Traffic.DEFAULT_WINDOW_DAYS];
                } else {
                    // shared uid 的多个包共用同一份数字，但判定要各自独立 → 复制一份
                    r.net = base.copy();
                }
            } else {
                r.net = Traffic.unavailable(net.reason);
            }
        }
        // 事件：按包名取；没有事件（从未进入前台）留 null，UI 显示「无记录」而非 0 次
        if (tl != null) {
            r.timeline = tl.available ? tl.byPkg.get(r.pkg) : Timeline.unavailable(tl.reason);
        }
        // 判定必须在 fg7d / internetPerm 都填好之后做
        if (r.net != null) {
            Traffic.judge(r.net, r.internetPerm, r.fg7d);
        }
        return r;
    }

    /**
     * 读一次 APK 中央目录，同时得出「主 ABI」与「加固特征」。
     *
     * 原先 abiOf 每包开一次 ZipFile 只为数 lib/ 目录名；既然加固识别也要看条目名，
     * 就合并成一次遍历 —— 中央目录解析本身很便宜（实测 70 个包合计一两百毫秒），
     * 但条目名不落地保存，用完即弃，不会把几百个包的文件清单堆在内存里。
     */
    private static void readApk(ApplicationInfo ai, AppRecord r) {
        String dir = ai.sourceDir;
        List<String> entries = null;
        if (dir != null && !dir.isEmpty()) {
            java.util.zip.ZipFile zip = null;
            try {
                zip = new java.util.zip.ZipFile(dir);
                entries = new ArrayList<String>();
                java.util.Enumeration<? extends java.util.zip.ZipEntry> en = zip.entries();
                while (en.hasMoreElements()) {
                    entries.add(en.nextElement().getName());
                }
            } catch (Throwable t) {
                entries = null;
            } finally {
                if (zip != null) {
                    try {
                        zip.close();
                    } catch (Throwable ignored) {
                    }
                }
            }
        }

        r.abi = abiFrom(ai, entries);

        Packers.Hit hit = Packers.detect(ai.className, entries);
        if (hit != null) {
            r.packer = hit.vendor;
            r.packerEvidence = hit.evidence;
        }
    }

    /**
     * 主 ABI。
     *
     * ApplicationInfo.primaryCpuAbi 是 @hide 字段，公共 SDK 里没有，直接引用编译不过
     * （实测 javac 报「找不到符号」）；反射在 Android 9+ 又被隐藏 API 限制拦下，
     * 实测回落到空值。退路是读 APK 中央目录里的 lib/&lt;abi&gt;/ 目录名 —— 只读压缩包
     * 目录，不读数据，且给的是真实值。
     */
    private static String abiFrom(ApplicationInfo ai, List<String> entries) {
        try {
            java.lang.reflect.Field f = ApplicationInfo.class.getField("primaryCpuAbi");
            Object v = f.get(ai);
            if (v instanceof String && !((String) v).isEmpty()) {
                return (String) v;
            }
        } catch (Throwable ignored) {
        }
        if (entries == null) {
            return "-";
        }
        java.util.LinkedHashSet<String> abis = new java.util.LinkedHashSet<String>();
        for (int i = 0; i < entries.size() && abis.size() < 3; i++) {
            String name = entries.get(i);
            if (name == null || !name.startsWith("lib/")) {
                continue;
            }
            int slash = name.indexOf('/', 4);
            if (slash > 4) {
                abis.add(name.substring(4, slash));
            }
        }
        if (abis.isEmpty()) {
            return "java(纯 Dalvik/ART，无 native)";
        }
        StringBuilder sb = new StringBuilder();
        for (String a : abis) {
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(a);
        }
        return sb.toString();
    }

    /** 安装器包名。API 30 起旧接口被弃用，但仍保留兼容分支。 */
    private static String installerOf(PackageManager pm, String pkg) {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                return pm.getInstallSourceInfo(pkg).getInstallingPackageName();
            }
            return pm.getInstallerPackageName(pkg);
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * 签名证书。
     *
     * 相比「最外层签名」，这里取 APK 内容签名者（getApkContentsSigners）更贴近取证语义：
     * 轮换后的历史证书只说明「曾用同一密钥」，不足以证明当前这份包由谁签发。
     */
    private static void fillSignature(PackageInfo pi, AppRecord r) {
        Signature[] sigs = null;
        try {
            if (Build.VERSION.SDK_INT >= 28 && pi.signingInfo != null) {
                sigs = pi.signingInfo.hasMultipleSigners()
                        ? pi.signingInfo.getApkContentsSigners()
                        : pi.signingInfo.getSigningCertificateHistory();
            } else if (pi.signatures != null) {
                sigs = pi.signatures;
            }
        } catch (Throwable ignored) {
        }
        if (sigs == null || sigs.length == 0) {
            return;
        }
        byte[] der = sigs[0].toByteArray();
        r.signerSha256 = JsonUtil.sha256Hex(der);
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(
                    new java.io.ByteArrayInputStream(der));
            r.signerSubject = cert.getSubjectX500Principal().getName();
            r.signerNotAfter = JsonUtil.ts(cert.getNotAfter().getTime());
        } catch (Throwable t) {
            r.signerSubject = "(无法解析证书: " + t.getClass().getSimpleName() + ")";
        }
    }

    private static void fillPermissions(PackageManager pm, PackageInfo pi, AppRecord r) {
        String[] req = pi.requestedPermissions;
        if (req == null) {
            return;
        }
        int[] granted = pi.requestedPermissionsFlags;
        for (int i = 0; i < req.length; i++) {
            String name = req[i];
            if (name == null) {
                continue;
            }
            r.reqPerms++;
            if ("android.permission.INTERNET".equals(name)) {
                // 只是「声明了」；判「无网络权限却有流量」用的是这一条（声明面 vs 观测面）
                r.internetPerm = true;
            }
            if (granted != null && i < granted.length
                    && (granted[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) {
                r.grantedPerms++;
            }
            try {
                PermissionInfo pinfo = pm.getPermissionInfo(name, 0);
                // 危险权限位在 base 段；自定义权限可能把 base 置 0，故用按位与而非相等
                if ((pinfo.protectionLevel & PermissionInfo.PROTECTION_DANGEROUS) != 0) {
                    r.dangerPerms.add(name);
                }
            } catch (Throwable ignored) {
                // 权限表里查不到（第三方自定义权限未安装等）时静默跳过
            }
        }
    }

    /** 四大组件与 exported 统计 —— 这是后续用 jadx / apktool 深挖的入口清单。 */
    private static void fillComponents(PackageInfo pi, AppRecord r) {
        if (pi.activities != null) {
            for (ActivityInfo a : pi.activities) {
                r.acts++;
                if (a.exported) {
                    r.expActs++;
                    addExported(r, "A " + a.name);
                }
            }
        }
        if (pi.services != null) {
            for (ServiceInfo s : pi.services) {
                r.services++;
                if (s.exported) {
                    r.expServices++;
                    addExported(r, "S " + s.name);
                }
            }
        }
        if (pi.receivers != null) {
            for (ActivityInfo a : pi.receivers) {
                r.receivers++;
                if (a.exported) {
                    r.expReceivers++;
                    addExported(r, "R " + a.name);
                }
            }
        }
        if (pi.providers != null) {
            for (ProviderInfo p : pi.providers) {
                r.providers++;
                if (p.exported) {
                    r.expProviders++;
                    addExported(r, "P " + p.name);
                }
                if (p.authority != null && r.authorities.size() < MAX_AUTH) {
                    r.authorities.add(p.authority);
                }
            }
        }
    }

    private static void addExported(AppRecord r, String item) {
        if (r.exported.size() < MAX_EXPORTED) {
            r.exported.add(item);
        }
    }

    // ------------------------------------------------------- 使用情况 / 聚类

    /**
     * 近 7 天使用情况。未授权时返回 null（而不是空 Map，便于上层区分「没权限」和「真没数据」）。
     *
     * 这里按 package 聚合 queryUsageStats 的日桶：totalTimeInForeground 累加，
     * lastTimeUsed 取最大。queryUsageStats 本身需要 AppOps 的 GET_USAGE_STATS 被允许。
     */
    private static Map<String, long[]> queryUsageStats(Context ctx) {
        if (!hasUsageAccess(ctx)) {
            return null;
        }
        Map<String, long[]> out = new HashMap<String, long[]>();
        try {
            UsageStatsManager usm = (UsageStatsManager) ctx.getSystemService(Context.USAGE_STATS_SERVICE);
            if (usm == null) {
                return out;
            }
            long end = System.currentTimeMillis();
            long start = end - 7L * 24L * 3600L * 1000L;
            List<UsageStats> list = usm.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, start, end);
            if (list == null) {
                return out;
            }
            for (UsageStats s : list) {
                if (s == null || s.getPackageName() == null) {
                    continue;
                }
                long[] acc = out.get(s.getPackageName());
                if (acc == null) {
                    acc = new long[]{0L, 0L};
                    out.put(s.getPackageName(), acc);
                }
                acc[0] += s.getTotalTimeInForeground();
                if (s.getLastTimeUsed() > acc[1]) {
                    acc[1] = s.getLastTimeUsed();
                }
            }
        } catch (Throwable t) {
            // 某些 ROM 在未授权时直接抛 SecurityException，按「无数据」处理
            return out;
        }
        return out;
    }

    /** 按证书 SHA-256 聚类，并回填每个应用的「同证书包数」。 */
    private static void fillSignerGroups(Result res) {
        Map<String, List<String>> tmp = new LinkedHashMap<String, List<String>>();
        for (AppRecord r : res.apps) {
            if (r.signerSha256 == null || r.signerSha256.isEmpty()) {
                continue;
            }
            List<String> g = tmp.get(r.signerSha256);
            if (g == null) {
                g = new ArrayList<String>();
                tmp.put(r.signerSha256, g);
            }
            g.add(r.pkg);
        }
        for (AppRecord r : res.apps) {
            List<String> g = r.signerSha256 == null ? null : tmp.get(r.signerSha256);
            r.sameSignerCount = (g == null || g.isEmpty()) ? 1 : g.size();
        }
        for (Map.Entry<String, List<String>> e : tmp.entrySet()) {
            if (e.getValue().size() >= 2) {
                res.signerGroups.put(e.getKey(), e.getValue());
            }
        }
    }

    /**
     * 按加固厂商归类。
     *
     * 只做归类不做判定：把「谁可能加了壳」摊平成一屏，方便再拿 jadx / apktool 逐个深挖。
     * 这里系统应用与三方应用一起统计 —— 华为等 ROM 的自家应用也常带自家壳。
     */
    private static void fillPackerGroups(Result res) {
        for (AppRecord r : res.apps) {
            if (!r.packed()) {
                continue;
            }
            List<String> g = res.packerGroups.get(r.packer);
            if (g == null) {
                g = new ArrayList<String>();
                res.packerGroups.put(r.packer, g);
            }
            g.add(r.pkg);
        }
    }

    /**
     * 规则化的风险标记。
     *
     * 只在第三方应用上做判定：系统应用天生 allowBackup / 暴露组件 / 用平台签名共享同一证书，
     * 把这些也标成风险会让「风险筛选」全屏变红、失去意义（实测：未区分时 70/70 全被标记）。
     */
    private static void fillRisks(Result res) {
        for (AppRecord r : res.apps) {
            if (r.debuggable) {
                r.risks.add("可调试(debuggable)：任何人可用 jdwp 附加并读内存");
            }
            if (r.systemApp) {
                continue;
            }
            if (r.allowBackup) {
                r.risks.add("允许备份(allowBackup)：adb backup 可导出数据");
            }
            if (r.targetSdk > 0 && r.targetSdk < 28) {
                r.risks.add("targetSdk " + r.targetSdk + " < 28：不受 Android 9 起的明文/后台限制");
            }
            if (r.exposedTotal() > 0) {
                r.risks.add("暴露组件 " + r.exposedTotal() + " 个：可被其他应用直接拉起/绑定");
            }
            if (r.installer == null) {
                r.risks.add("无安装器记录：侧载安装，来源不可追溯");
            }
            if (r.sameSignerCount > 1) {
                r.risks.add("同签名 " + r.sameSignerCount + " 个包：同一密钥/同一套换皮模板");
            }
            if (r.packed()) {
                r.risks.add("已加壳(" + r.packer + ")：DEX 被加密，静态审计需先脱壳");
            }
            if (r.dangerPerms.size() >= 5) {
                r.risks.add("危险权限 " + r.dangerPerms.size() + " 项");
            }
            // 流量 / 后台活动：只有「判定不为 ok」或「灭屏期间动过」才进风险列表，
            // 否则正常应用的每一行都会挂一条说明，风险筛选就失去意义了。
            if (r.net != null && r.net.available && !Traffic.OK.equals(r.net.verdict)) {
                r.risks.add("流量：" + r.net.verdictText());
            }
            if (r.timeline != null && r.timeline.available && r.timeline.bgResumes > 0) {
                r.risks.add("灭屏/锁屏期间进入前台 " + r.timeline.bgResumes
                        + " 次：在你不使用时自己动过（谁拉起的要看 L3）");
            }
        }
    }

    private static void sortByLabel(Result res) {
        final Collator coll = Collator.getInstance(Locale.getDefault());
        Collections.sort(res.apps, new Comparator<AppRecord>() {
            @Override
            public int compare(AppRecord a, AppRecord b) {
                int c = coll.compare(a.label, b.label);
                return c != 0 ? c : a.pkg.compareTo(b.pkg);
            }
        });
    }

    // --------------------------------------------------------------- 导出

    /**
     * 导出全量结果为 JSON（只写元数据，百毫秒级）。
     *
     * 落点是 getExternalFilesDir()（即 /sdcard/Android/data/<本包>/files/），这条路径
     * 属于应用自己的外置专属目录，**不需要任何存储权限**，也能直接被
     * `adb pull` 取回 PC 做二次分析。没有 INTERNET 权限，因此不存在上传路径。
     */
    public static String exportJson(Context ctx, Result r) throws IOException {
        return exportJson(ctx, r, null);
    }

    /**
     * 导出全量结果为 JSON，可选附带 DEX 调用面。
     *
     * @param progress 非 null 时逐包解 classes*.dex，把结果写进每个应用的 call_surface；
     *                 null 时对应「快速导出」（默认，与旧行为一致）。
     *                 调用面是重活：单包几十毫秒到几秒，几百个包是分钟级 —— 所以必须由
     *                 用户显式选择，不能默认开。详情页刚看过的包会命中 DexSurface 的缓存。
     */
    public static String exportJson(Context ctx, Result r, ExportProgress progress) throws IOException {
        File dir = ctx.getExternalFilesDir(null);
        if (dir == null) {
            dir = ctx.getFilesDir();
        }
        if (dir != null && !dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
        }
        File out = new File(dir, "appscope-" + JsonUtil.stamp() + ".json");

        // 先算调用面（如果用户选了），再拼 JSON：这样写盘一次完成，不会出现半成品文件。
        Map<String, DexSurface.Report> surfaces = null;
        long msSurface = 0;
        int surfaceFailed = 0;
        if (progress != null) {
            surfaces = new HashMap<String, DexSurface.Report>();
            long t0 = System.currentTimeMillis();
            int total = r.apps.size();
            int done = 0;
            for (AppRecord a : r.apps) {
                done++;
                progress.onSurface(done, total, a.label == null || a.label.isEmpty() ? a.pkg : a.label);
                DexSurface.Report rep;
                File apk = (a.sourceDir == null || a.sourceDir.isEmpty()) ? null : new File(a.sourceDir);
                if (apk == null || !apk.isFile() || !apk.canRead()) {
                    // 读不到也写进 JSON：下游能区分「没分析」和「分析了但没权限」，
                    // 否则 split/系统包会静默消失，看起来像工具漏了一批包。
                    rep = new DexSurface.Report();
                    rep.error = "读不到 APK：" + a.sourceDir;
                } else {
                    try {
                        rep = DexSurface.analyzeApkCached(apk);
                    } catch (Throwable t) {
                        rep = new DexSurface.Report();
                        rep.error = t.getClass().getSimpleName() + ": " + t.getMessage();
                    }
                }
                if (rep.error != null) {
                    surfaceFailed++;
                }
                surfaces.put(a.pkg, rep);
            }
            msSurface = System.currentTimeMillis() - t0;
        }

        StringBuilder sb = new StringBuilder(64 * 1024);
        sb.append("{\n");
        sb.append("  \"tool\": \"AppScope\",\n");
        sb.append("  \"version\": \"1.0\",\n");
        sb.append("  \"generated_at\": ").append(JsonUtil.q(JsonUtil.now())).append(",\n");
        sb.append("  \"device\": {\"model\": ").append(JsonUtil.q(r.device))
                .append(", \"sdk\": ").append(r.sdk).append("},\n");
        sb.append("  \"usage_access\": ").append(r.usageGranted).append(",\n");
        sb.append("  \"app_count\": ").append(r.apps.size()).append(",\n");
        sb.append("  \"call_surface_included\": ").append(progress != null).append(",\n");
        if (progress != null) {
            sb.append("  \"call_surface_summary\": {\"analyzed\": ").append(surfaces.size())
                    .append(", \"failed\": ").append(surfaceFailed)
                    .append(", \"elapsed_ms\": ").append(msSurface)
                    .append(", \"boundary\": ")
                    .append(JsonUtil.q("数的是符号引用面，不是运行时调用次数"))
                    .append("},\n");
        }
        sb.append("  \"traffic_summary\": {\"available\": ").append(r.netGranted)
                .append(", \"reason\": ").append(JsonUtil.q(r.netReason == null ? "" : r.netReason))
                .append(", \"uids\": ").append(r.netUids)
                .append(", \"window_days\": ").append(Traffic.DEFAULT_WINDOW_DAYS)
                .append(", \"elapsed_ms\": ").append(r.msNet)
                .append(", \"boundary\": ")
                .append(JsonUtil.q("按 uid 聚合的字节数，不含连接目标（传给谁要 VPN 层）；"
                        + "同一 shared uid 的多个包共享同一份数字"))
                .append("},\n");
        sb.append("  \"usage_events_summary\": {\"available\": ").append(r.timelineGranted)
                .append(", \"reason\": ").append(JsonUtil.q(r.timelineReason == null ? "" : r.timelineReason))
                .append(", \"events\": ").append(r.eventCount)
                .append(", \"window_days\": ").append(Timeline.DEFAULT_WINDOW_DAYS)
                .append(", \"elapsed_ms\": ").append(r.msEvents)
                .append(", \"boundary\": ")
                .append(JsonUtil.q("事件级聚合，不含通知/屏幕内容；"
                        + "能证明它在灭屏时活动过，不能证明是谁把它拉起来的"))
                .append("},\n");
        sb.append("  \"timings_ms\": {\"enumerate\": ").append(r.msEnum)
                .append(", \"usage\": ").append(r.msUsage)
                .append(", \"records\": ").append(r.msRecords)
                .append(", \"net\": ").append(r.msNet)
                .append(", \"events\": ").append(r.msEvents)
                .append(", \"surface\": ").append(msSurface).append("},\n");

        sb.append("  \"notes\": [");
        for (int i = 0; i < r.notes.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(JsonUtil.q(r.notes.get(i)));
        }
        sb.append("],\n");

        sb.append("  \"signature_groups\": [");
        boolean firstGroup = true;
        for (Map.Entry<String, List<String>> e : r.signerGroups.entrySet()) {
            if (!firstGroup) {
                sb.append(", ");
            }
            firstGroup = false;
            sb.append("{\"sha256\": ").append(JsonUtil.q(e.getKey()))
                    .append(", \"count\": ").append(e.getValue().size())
                    .append(", \"packages\": [");
            List<String> pkgs = e.getValue();
            for (int i = 0; i < pkgs.size(); i++) {
                if (i > 0) {
                    sb.append(", ");
                }
                sb.append(JsonUtil.q(pkgs.get(i)));
            }
            sb.append("]}");
        }
        sb.append("],\n");

        sb.append("  \"packer_groups\": [");
        boolean firstPacker = true;
        for (Map.Entry<String, List<String>> e : r.packerGroups.entrySet()) {
            if (!firstPacker) {
                sb.append(", ");
            }
            firstPacker = false;
            sb.append("{\"packer\": ").append(JsonUtil.q(e.getKey()))
                    .append(", \"count\": ").append(e.getValue().size())
                    .append(", \"packages\": [");
            List<String> pkgs = e.getValue();
            for (int i = 0; i < pkgs.size(); i++) {
                if (i > 0) {
                    sb.append(", ");
                }
                sb.append(JsonUtil.q(pkgs.get(i)));
            }
            sb.append("]}");
        }
        sb.append("],\n");

        sb.append("  \"apps\": [\n");
        for (int i = 0; i < r.apps.size(); i++) {
            AppRecord a = r.apps.get(i);
            sb.append("    ").append(a.toJson(surfaces == null ? null : surfaces.get(a.pkg)));
            if (i < r.apps.size() - 1) {
                sb.append(',');
            }
            sb.append('\n');
        }
        sb.append("  ]\n}\n");

        FileOutputStream fos = new FileOutputStream(out);
        try {
            OutputStreamWriter w = new OutputStreamWriter(fos, "UTF-8");
            try {
                w.write(sb.toString());
                w.flush();
            } finally {
                w.close();
            }
        } finally {
            try {
                fos.close();
            } catch (IOException ignored) {
            }
        }
        return out.getAbsolutePath();
    }

    /**
     * 流量概览（首页「流量概览」对话框用）：按近 N 天总字节从多到少，最多列 15 行。
     *
     * 排序键是总量，但每行显示的是 ↑上行 ↓下行 + 后台占比 —— 因为
     * 「后台占比高的中等流量包」往往比「前台看视频的大流量包」更值得看。
     */
    public static String trafficText(final Result r) {
        StringBuilder sb = new StringBuilder();
        sb.append("近 ").append(Traffic.DEFAULT_WINDOW_DAYS).append(" 天流量（按 uid 聚合，含前后台）\n\n");
        if (!r.netGranted) {
            sb.append("不可用：").append(r.netReason).append('\n');
            sb.append("（这不是 0 流量，是本机/授权不允许读取网络统计）\n");
            return sb.toString();
        }
        List<AppRecord> list = new ArrayList<AppRecord>();
        for (AppRecord a : r.apps) {
            if (a.net != null && a.net.available && a.net.total() > 0) {
                list.add(a);
            }
        }
        Collections.sort(list, new Comparator<AppRecord>() {
            @Override
            public int compare(AppRecord a, AppRecord b) {
                long ta = a.net == null ? 0 : a.net.total();
                long tb = b.net == null ? 0 : b.net.total();
                if (tb != ta) {
                    return tb > ta ? 1 : -1;
                }
                return a.pkg.compareTo(b.pkg);
            }
        });
        int flagged = 0;
        for (AppRecord a : list) {
            if (!Traffic.OK.equals(a.net.verdict)) {
                flagged++;
            }
        }
        int rows = Math.min(15, list.size());
        for (int i = 0; i < rows; i++) {
            AppRecord a = list.get(i);
            sb.append(a.net.line()).append("  ").append(trimLabel(a.label));
            if (!Traffic.OK.equals(a.net.verdict)) {
                sb.append("  ⚠").append(a.net.verdict);
            }
            sb.append('\n');
        }
        if (list.isEmpty()) {
            sb.append("（近 7 天没有采集到任何流量桶）\n");
        } else if (list.size() > rows) {
            sb.append("… 另有 ").append(list.size() - rows).append(" 个包有小额流量\n");
        }
        sb.append("\n有流量记录 ").append(r.netUids).append(" 个 uid · 判定异常 ")
                .append(flagged).append(" 个\n");
        sb.append("边界：字节数不等于连接目标；域名/IP 要 VPN 层或 pcap（见 docs/observability.md）\n");
        return sb.toString();
    }

    private static String trimLabel(String label) {
        if (label == null) {
            return "";
        }
        return label.length() <= 16 ? label : label.substring(0, 15) + "…";
    }

    /** 签名聚类摘要（首页「签名聚类」对话框用），按包数从多到少。 */
    public static String signerGroupsText(Result r) {
        List<Map.Entry<String, List<String>>> list =
                new ArrayList<Map.Entry<String, List<String>>>(r.signerGroups.entrySet());
        Collections.sort(list, new Comparator<Map.Entry<String, List<String>>>() {
            @Override
            public int compare(Map.Entry<String, List<String>> a, Map.Entry<String, List<String>> b) {
                return b.getValue().size() - a.getValue().size();
            }
        });
        if (list.isEmpty()) {
            return "没有发现共享同一签名的应用。\n\n（这本身是好信号：每个包都是独立密钥，"
                    + "不存在换皮/同模板批量上架的特征）";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("共 ").append(list.size()).append(" 组共享签名：\n\n");
        for (Map.Entry<String, List<String>> e : list) {
            String sha = e.getKey();
            sb.append(sha.length() > 16 ? sha.substring(0, 16) + "…" : sha);
            sb.append("  (").append(e.getValue().size()).append(" 个包)\n");
            for (String p : e.getValue()) {
                sb.append("    ").append(p).append('\n');
            }
            sb.append('\n');
        }
        return sb.toString();
    }

    /** 加固分布摘要（首页「加固分布」对话框用），按命中包数从多到少。 */
    public static String packersText(Result r) {
        if (r.packerGroups.isEmpty()) {
            return "没有命中任何已知加固特征。\n\n（这不等于「都没加壳」：本工具是黑名单式特征匹配，"
                    + "厂商改名或自研壳都会漏掉）\n\n" + Packers.caveat();
        }
        List<Map.Entry<String, List<String>>> list =
                new ArrayList<Map.Entry<String, List<String>>>(r.packerGroups.entrySet());
        Collections.sort(list, new Comparator<Map.Entry<String, List<String>>>() {
            @Override
            public int compare(Map.Entry<String, List<String>> a, Map.Entry<String, List<String>> b) {
                return b.getValue().size() - a.getValue().size();
            }
        });
        int total = 0;
        for (Map.Entry<String, List<String>> e : list) {
            total += e.getValue().size();
        }
        StringBuilder sb = new StringBuilder();
        sb.append("命中 ").append(total).append(" 个包，分布在 ").append(list.size()).append(" 个壳：\n\n");
        for (Map.Entry<String, List<String>> e : list) {
            sb.append(e.getKey()).append("  (").append(e.getValue().size()).append(" 个包)\n");
            for (String p : e.getValue()) {
                sb.append("    ").append(p).append('\n');
            }
            sb.append('\n');
        }
        sb.append(Packers.caveat());
        return sb.toString();
    }
}

