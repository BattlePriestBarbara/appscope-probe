package com.appscope.probe;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * 加固 / 加壳（packer）静态特征识别。
 *
 * 判据只有三处，全部来自「包结构」，不需要读 DEX 内容、不需要 root、不需要网络：
 *   1. lib/&lt;abi&gt;/ 下出现某厂商的 native 壳 .so（命中率最高的一类）；
 *   2. assets/ 下出现某厂商的加密数据文件（原始 DEX 通常就藏在这里）；
 *   3. manifest 的 &lt;application android:name&gt; 指向某厂商的 Application 包装类
 *      （这条来自 ApplicationInfo.className，PackageManager 直接给出，零成本）。
 *
 * 边界必须讲清楚：
 *   · 命中只说明「这份 APK 带某厂商的已知特征」，不证明壳真的生效，更不证明是恶意软件；
 *   · 这是黑名单式匹配 —— 随便塞一个同名文件就能伪造特征（所以别把它当判决书）；
 *   · 厂商改了特征名（尤其是 native 壳改名 + 文件加壳）就会漏报。
 *
 * 特征库来源：
 *   · 自建部分来自实测样本（含「把 com.stub.StubApp 误记成乐固」这类踩坑修正）；
 *   · 另一部分是从 Detect It Easy 的签名库机械导入的 —— DIE 的判据是
 *     APK.isArchiveRecordPresent("lib/armeabi-v7a/libprotectClass.so")，与本表的文件名匹配同构，
 *     抽取脚本 tools/die-import.ps1，全量结果 docs/die-signatures.tsv，选型说明 docs/tool-reuse.md。
 *   · DIE 里更复杂的判据（读头字节、比对入口点）搬不过来，前者需要 die.exe 本体；
 *   · DEX 字符串池那一类判据不进本表：它要读 classes.dex，每个包都多付一次读盘 + 解析成本，
 *     所以放在 DexSurface 里按需触发（详情页按钮），收录在 SurfaceRules.DEX_PACKER。
 *   · DIE 的 library_* 签名（Unity / IL2CPP / SandHook / UnicomSDK）不是加固，是框架或 SDK，
 *     不入本表 —— 混进来只会把「用了 Unity」错报成「加了壳」。
 */
final class Packers {

    /**
     * lib/ 下的文件名（已转小写）→ 厂商。
     * 以 ".so" 结尾的按全等比对，其余按前缀比对（版本号后缀不固定，如 libshella-2.10.6.so）。
     */
    private static final String[][] LIB_MARKERS = {
            {"libjiagu.so", "360加固"},
            {"libjiagu_art.so", "360加固"},
            {"libjiagu_x86.so", "360加固"},
            {"libjiagu_x64.so", "360加固"},
            {"libjiagu_a64.so", "360加固"},
            {"libsecexe.so", "梆梆安全"},
            {"libsecmain.so", "梆梆安全"},
            {"libsecshell.so", "梆梆安全"},
            {"libdexhelper.so", "梆梆安全"},
            {"libshella-", "腾讯乐固"},
            {"libshellx-", "腾讯乐固"},
            {"libtosprotection.", "腾讯乐固"},
            {"libexec.so", "爱加密"},
            {"libexecmain.so", "爱加密"},
            {"libchaosvmp.so", "娜迦"},
            {"libddog.so", "娜迦"},
            {"libfdog.so", "娜迦"},
            {"libedog.so", "娜迦"},
            {"libmobisec.so", "阿里聚安全"},
            {"libbaiduprotect.so", "百度加固"},
            {"libnesec.so", "网易易盾"},
            {"libnemsvc.so", "网易易盾"},
            {"libdexprotector.so", "DexProtector"},
            {"libkwscmm.so", "几维安全"},
            {"libkwscrash.so", "几维安全"},
            // ---- 以下来自 Detect It Easy 签名库（tools/die-import.ps1 抽取，见 docs/tool-reuse.md）----
            // DIE 的原始判据是 APK.isArchiveRecordPresent()，与本表的文件名匹配同构，故可机械导入。
            {"libprotectclass.so", "360加固"},          // 360 的另一支壳（DIE: Qihoo360Protection）
            {"libshell-super", "腾讯乐固"},              // libshell-super.2019.so / libshell-superv*.so
            {"mix.dex", "腾讯乐固"},                     // lib/<abi>/mix.dex（DIE: MobileTencentProtect）
            {"libdexjni.so", "梆梆安全"},
            {"libdexhelper-x86.so", "梆梆安全"},
            {"libdexhelper-x86_64.so", "梆梆安全"},
            {"libsecshell-x86.so", "梆梆安全"},
            {"libnesec-x86.so", "网易易盾"},
            {"libnshelper.so", "网易易盾"},
            {"libijm-emulator.so", "爱加密"},
            {"libapkprotect.so", "APKProtect"},
            {"libappguard.so", "AppGuard"},
            {"libappguard-x86.so", "AppGuard"},
            {"libdxbase.so", "DXShield"},
            {"libkiroro.so", "Kiro"},
            {"libkadp.so", "几维安全"},
            {"libkwprotectsdk.so", "几维安全"},
            {"libkwsdataenc.so", "几维安全"},
            {"libkiwi_dumper.so", "几维安全"},
            {"libkiwicrash.so", "几维安全"},
            {"libnqshield.so", "NQShield"},
            {"libmtprotect.so", "OLLVM-TTL"},
            {"libnsecure.so", "PangXie"},
            {"libegis.so", "TongfuShield"},
            {"libhdus.so", "Hdus-Wjus"},
            {"libwjus.so", "Hdus-Wjus"},
            {"libmedl.so", "Gemalto"},
    };

    /** assets/ 下的条目全名（已转小写）→ 厂商。整串比对，避免 assets/libxxx 之类误伤。 */
    private static final String[][] ASSET_MARKERS = {
            {"assets/ijiami.dat", "爱加密"},
            {"assets/ijiami.ajm", "爱加密"},
            {"assets/libjiagu.so", "360加固"},
            {"assets/libjiagu_a64.so", "360加固"},
            {"assets/0oo00l111l1l", "腾讯乐固"},
            {"assets/libsecexe.so", "梆梆安全"},
            {"assets/libdexhelper.so", "梆梆安全"},
            {"assets/mobisec.dat", "阿里聚安全"},
            // ---- 以下来自 Detect It Easy 签名库（tools/die-import.ps1 抽取，见 docs/tool-reuse.md）----
            // 只收「名字足够独特」的条目；DIE 里 assets/crash、assets/pk、assets/mode、assets/virtual
            // 这类泛化名字一律不收 —— 那是误报机器。
            {"assets/libjiagu_ls.so", "360加固"},
            {"assets/libjiagu_x64.so", "360加固"},
            {"assets/libjiagu_x86.so", "360加固"},
            {"assets/ijm_lib/armeabi/libexec.so", "爱加密"},
            {"assets/ijm_lib/armeabi/libexecmain.so", "爱加密"},
            {"assets/ijm_lib/x86/libexec.so", "爱加密"},
            {"assets/ijm_lib/x86/libexecmain.so", "爱加密"},
            {"assets/ijmdal.data", "爱加密"},
            {"assets/libijmdataencryption.so", "爱加密"},
            {"assets/libijmdataencryption_arm64.so", "爱加密"},
            {"assets/libijmdataencryption_x86.so", "爱加密"},
            {"assets/classes.dex.dat", "DexProtector"},
            {"assets/dexprotect/classes.dex.dat", "DexProtector"},
            {"assets/dp.arm.so.dat", "DexProtector"},
            {"assets/dp.arm-v7.so.dat", "DexProtector"},
            {"assets/dp.arm-v8.so.dat", "DexProtector"},
            {"assets/dp.x86.so.dat", "DexProtector"},
            {"assets/dp.x86_64.so.dat", "DexProtector"},
            {"assets/dp.mp3", "DexProtector"},
            {"assets/baiduprotect.jar", "百度加固"},
            {"assets/libbaiduprotect_x86.so", "百度加固"},
            {"assets/nedata.db", "网易易盾"},
            {"assets/nedig.properties", "网易易盾"},
            {"assets/libnqshieldx86.so", "NQShield"},
            {"assets/nqdata", "NQShield"},
            {"assets/liappclient.sc", "LIAPP"},
            {"assets/liappclient_x86.sc", "LIAPP"},
            {"assets/liappegg.sc", "LIAPP"},
            {"assets/liappegg_x86.sc", "LIAPP"},
            {"assets/0oo00oo01l1l", "腾讯乐固"},
            {"assets/dexmethod_00oo1l1l.dat", "腾讯乐固"},
            {"assets/libshellx-super.2019.so", "腾讯乐固"},
            {"assets/o0ooooo0oooo.dat", "腾讯乐固"},
            {"assets/secdata0.jar", "梆梆安全"},
            {"assets/ap.others/apkprotect.bin", "APKProtector"},
            {"assets/ap.src/apkprotect-v1.bin", "APKProtector"},
            {"assets/ap.src/apkprotect-v2.bin", "APKProtector"},
            {"assets/ap.src/apkprotect-v3.bin", "APKProtector"},
            {"assets/appguard.dgc", "AppGuard"},
            {"assets/appguard0.jar", "AppGuard"},
            {"assets/main000/libhdog.so", "VDog"},
            {"assets/main000/libhdog-x86.so", "VDog"},
            {"assets/main000/libvdog.so", "VDog"},
            {"assets/main000/libvdog-x86.so", "VDog"},
            {"assets/qdbh", "QDBH"},
            {"assets/libegis.a", "TongfuShield"},
            {"assets/kwpt.lincense", "几维安全"},
            {"assets/ec_dt.lic", "几维安全"},
    };

    /** application 类名前缀（大小写敏感，按各家实际命名写）→ 厂商。 */
    private static final String[][] CLASS_MARKERS = {
            {"com.qihoo.util.StubApplication", "360加固"},
            {"com.qihoo.util.StubApp", "360加固"},
            // 360 加固老版本的桩类：实测与 libjiagu.so 同时出现（国家反诈中心 2.0.27 即如此），
            // 早期把它错记成腾讯乐固，导致同一个包被判成「360/乐固」两家 —— 乐固用的是下面 TxAppEntry
            {"com.stub.StubApp", "360加固"},
            {"com.secneo.apkwrapper.ApplicationWrapper", "梆梆安全"},
            {"com.tencent.StubShell.TxAppEntry", "腾讯乐固"},
            {"s.h.e.l.l.S", "爱加密"},
            {"com.chaosvmp.", "娜迦"},
            {"com.baidu.protect.", "百度加固"},
            {"com.netease.nis.wrapper.", "网易易盾"},
            {"com.ali.mobisecenhance.", "阿里聚安全"},
            {"com.shell.SuperApplication", "未知壳(通用包装类)"},
    };

    private Packers() {
    }

    /** 一次识别结果。evidence 是命中的具体条目名（同厂商多条用「；」拼接），用来给用户回查。 */
    static final class Hit {
        final String vendor;
        String evidence;

        Hit(String vendor, String evidence) {
            this.vendor = vendor;
            this.evidence = evidence;
        }
    }

    /**
     * 识别单个 APK。
     *
     * @param appClass manifest 里 application 的全名（可为 null）
     * @param entries  APK 中央目录的条目全名；为 null 表示包读不出来（仅剩类名判据）
     * @return 命中的壳；未命中返回 null
     */
    static Hit detect(String appClass, List<String> entries) {
        List<Hit> hits = new ArrayList<Hit>(2);

        if (entries != null) {
            for (int i = 0; i < entries.size(); i++) {
                String name = entries.get(i);
                if (name == null) {
                    continue;
                }
                String lower = name.toLowerCase(Locale.US);
                if (lower.startsWith("lib/")) {
                    int slash = lower.lastIndexOf('/');
                    String file = slash >= 0 ? lower.substring(slash + 1) : lower;
                    String v = matchLib(file);
                    if (v != null) {
                        add(hits, v, name);
                    }
                } else {
                    String v = matchAsset(lower);
                    if (v != null) {
                        add(hits, v, name);
                    }
                }
            }
        }
        if (appClass != null && !appClass.isEmpty()) {
            String v = matchClass(appClass);
            if (v != null) {
                add(hits, v, "application = " + appClass);
            }
        }

        if (hits.isEmpty()) {
            return null;
        }
        if (hits.size() == 1) {
            return hits.get(0);
        }
        // 多厂商同时命中：厂商名按出现顺序拼起来，依据最多列 3 条 —— 让用户能自己核对这些条目
        StringBuilder vendors = new StringBuilder();
        StringBuilder ev = new StringBuilder();
        for (int i = 0; i < hits.size(); i++) {
            if (i > 0) {
                vendors.append('/');
            }
            vendors.append(hits.get(i).vendor);
            if (i < 3) {
                if (ev.length() > 0) {
                    ev.append("；");
                }
                ev.append(hits.get(i).evidence);
            }
        }
        if (hits.size() > 3) {
            ev.append("（另有 ").append(hits.size() - 3).append(" 条）");
        }
        return new Hit(vendors.toString(), ev.toString());
    }

    /** 同一厂商的证据合并（最多 3 条）：一个包 5 个 ABI 的 libjiagu.so 不该算 5 条。 */
    private static void add(List<Hit> hits, String vendor, String evidence) {
        for (int i = 0; i < hits.size(); i++) {
            Hit h = hits.get(i);
            if (h.vendor.equals(vendor)) {
                if (h.evidence.contains(evidence) || countEvidence(h.evidence) >= 3) {
                    return;
                }
                h.evidence = h.evidence + "；" + evidence;
                return;
            }
        }
        hits.add(new Hit(vendor, evidence));
    }

    private static int countEvidence(String evidence) {
        int n = 1;
        for (int i = 0; i < evidence.length(); i++) {
            if (evidence.charAt(i) == '；') {
                n++;
            }
        }
        return n;
    }

    private static String matchLib(String file) {
        for (int i = 0; i < LIB_MARKERS.length; i++) {
            String m = LIB_MARKERS[i][0];
            boolean ok = m.endsWith(".so") ? file.equals(m) : file.startsWith(m);
            if (ok) {
                return LIB_MARKERS[i][1];
            }
        }
        return null;
    }

    private static String matchAsset(String lowerEntry) {
        for (int i = 0; i < ASSET_MARKERS.length; i++) {
            if (lowerEntry.equals(ASSET_MARKERS[i][0])) {
                return ASSET_MARKERS[i][1];
            }
        }
        return null;
    }

    private static String matchClass(String appClass) {
        for (int i = 0; i < CLASS_MARKERS.length; i++) {
            String m = CLASS_MARKERS[i][0];
            if (appClass.equals(m) || appClass.startsWith(m)) {
                return CLASS_MARKERS[i][1];
            }
        }
        return null;
    }

    /** 详情页 / 对话框底部统一贴的判定边界，避免把「命中」读成「已确认恶意」。 */
    static String caveat() {
        return "判定方式：比对已知加固厂商的包结构特征（native 壳 .so / assets 加密数据 / Application 包装类）。\n"
                + "命中 ≠ 恶意：正规 App 为防逆向也会加固；同名文件可伪造，改了特征名的新壳会漏报。\n"
                + "要确认「壳是否真生效」得脱壳后看 DEX（L2/L3 范畴，不在本工具内）。";
    }
}
