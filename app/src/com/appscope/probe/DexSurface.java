package com.appscope.probe;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 「调用面」静态分析：解 DEX 的符号表，回答「这个包装了哪些能力 / 用了哪些 SDK / 连哪些域名」。
 *
 * 只读四张表，不碰字节码：
 *   string_ids（0x38/0x3C）→ 全部字符串（只用来扫域名、IP、加固串，扫完即弃）
 *   type_ids  （0x40/0x44）→ 引用到的类 descriptor
 *   method_ids（0x58/0x5C）→ 类 + 方法名（"引用了哪个 API" 的主要来源）
 *   field_ids （0x50/0x54）→ 类 + 字段名（常量字段，如 Intent.ACTION_CALL）
 *
 * 为什么停在「引用」而不下钻到字节码的 invoke 指令：
 *   · invoke 指令要按 length 表逐条解码，代码量是现在的 4~5 倍；
 *   · 混淆器会重命名方法但**改不了框架 API 的 descriptor 与方法名**，所以方法引用表
 *     对「能力识别」的召回率已经够高，而 invoke 解码主要提升的是「调用次数/顺序」。
 *   因此本类一律输出「引用面」，并在正文里明确写出这个边界。
 *
 * 性能与安全边界：
 *   · 只在详情页按需调用（列表页不调用），单个 APK 上限 12 个 dex / 24 MB 每个 / 合计 64 MB；
 *   · 不写任何文件、不联网、不需要 root，全部在调用方线程里完成；
 *   · 对畸形 DEX 只记 note 不抛异常（加固包的壳 DEX 常常是被裁剪过的）。
 */
final class DexSurface {

    /** 单个 dex 上限。真实的 classes.dex 鲜有超过 20 MB，超过通常是异常构造。 */
    static final int MAX_DEX_BYTES = 24 * 1024 * 1024;
    /** 一个 APK 内所有 dex 的读取上限，防止超大包把手机内存吃满。 */
    static final int MAX_TOTAL_BYTES = 64 * 1024 * 1024;
    static final int MAX_DEX_FILES = 12;
    /** 字符串表条目上限（防构造样本：声明 2^31 条 string_ids 但文件只有 1 KB）。 */
    static final int MAX_STRINGS = 400000;
    static final int MAX_TYPES = 200000;
    static final int MAX_METHODS = 400000;
    static final int MAX_FIELDS = 200000;
    static final int MAX_DOMAINS = 24;
    static final int MAX_IPS = 10;
    static final int MAX_EVIDENCE = 3;
    /** JSON 里每条能力最多带多少条符号（正文只带 3 条；JSON 宽一些便于下游复核）。 */
    static final int MAX_JSON_SYMBOLS = 40;
    static final int MAX_TOP_PACKAGES = 12;

    private DexSurface() {
    }

    /** 一条能力：命中标签 + 去重后的引用符号（如 "Landroid/telephony/SmsManager;->getDeviceId"）。 */
    static final class Cap {
        final String label;
        final Set<String> symbols = new LinkedHashSet<String>();

        Cap(String label) {
            this.label = label;
        }

        int count() {
            return symbols.size();
        }

        /** 前几条符号，拼成一行给正文用。 */
        String evidence() {
            StringBuilder sb = new StringBuilder();
            int n = 0;
            for (String s : symbols) {
                if (n > 0) {
                    sb.append(", ");
                }
                sb.append(s);
                if (++n >= MAX_EVIDENCE) {
                    if (symbols.size() > n) {
                        sb.append(", …");
                    }
                    break;
                }
            }
            return sb.toString();
        }
    }

    /** 分析结果。字段全部可读，UI 只调用 toText()。 */
    static final class Report {
        public final List<String> dexFiles = new ArrayList<String>();
        public long bytes;
        public int typeCount;
        public int methodCount;
        public int fieldCount;
        public int classDefs;
        public int platformTypes;
        public int otherTypes;
        public final Map<String, Cap> caps = new LinkedHashMap<String, Cap>();
        public final Map<String, Integer> topPackages = new LinkedHashMap<String, Integer>();
        public final Set<String> sdks = new LinkedHashSet<String>();
        public final Set<String> domains = new LinkedHashSet<String>();
        public final Set<String> ips = new LinkedHashSet<String>();
        public final Set<String> packerHits = new LinkedHashSet<String>();
        public final Set<String> riskHits = new LinkedHashSet<String>();
        public final List<String> notes = new ArrayList<String>();
        public String error;
        public long ms;

        public boolean parsedAnything() {
            return error == null && !dexFiles.isEmpty() && (typeCount > 0 || methodCount > 0);
        }

        void addCap(String label, String symbol) {
            Cap c = caps.get(label);
            if (c == null) {
                c = new Cap(label);
                caps.put(label, c);
            }
            c.symbols.add(symbol);
        }

        /** 渲染成详情页正文段落（等宽字体直接显示）。 */
        public String toText() {
            StringBuilder sb = new StringBuilder(1200);
            sb.append("【DEX 调用面】按需静态分析 · 耗时 ").append(ms).append(" ms\n");
            if (error != null) {
                sb.append("  失败  ").append(error).append('\n');
                return sb.toString();
            }
            if (dexFiles.isEmpty()) {
                sb.append("  没有可解析的 DEX（split APK 或仅资源包）\n");
                return sb.toString();
            }
            sb.append("  DEX       ").append(join(dexFiles))
                    .append("（合计 ").append(JsonUtil.humanBytes(bytes)).append("）\n");
            sb.append("  结构      类定义 ").append(num(classDefs))
                    .append(" · 类型 ").append(num(typeCount))
                    .append(" · 方法引用 ").append(num(methodCount))
                    .append(" · 字段引用 ").append(num(fieldCount)).append('\n');
            sb.append("  类型归属  平台/JDK ").append(num(platformTypes))
                    .append(" · 其他（第三方 + 自家）").append(num(otherTypes)).append('\n');

            if (!caps.isEmpty()) {
                sb.append("\n【能力（按引用面排序）】\n");
                for (Cap c : sortedCaps()) {
                    sb.append("  ● ").append(c.label).append("  ").append(c.count()).append(" 条  ")
                            .append(c.evidence()).append('\n');
                }
                sb.append("  说明      数的是「引用了几个符号」，不是「调用了几次」。\n");
            } else {
                sb.append("\n【能力】未命中已知敏感 API 判据 —— 也可能是 DEX 已被壳加密/抽取。\n");
            }

            if (!topPackages.isEmpty()) {
                sb.append("\n【主要引用包（按类型数，最多 ").append(MAX_TOP_PACKAGES).append(" 个）】\n");
                for (Map.Entry<String, Integer> e : topPackages.entrySet()) {
                    sb.append("  ").append(e.getKey()).append("  ").append(e.getValue()).append('\n');
                }
            }
            if (!sdks.isEmpty()) {
                sb.append("\n【第三方 SDK】").append(join(sdks)).append('\n');
            }
            if (!domains.isEmpty()) {
                sb.append("\n【网络端点（字符串池，最多 ").append(MAX_DOMAINS).append(" 个）】\n");
                sb.append("  ").append(join(domains)).append('\n');
            }
            if (!ips.isEmpty()) {
                sb.append("\n【IP 直连】").append(join(ips)).append('\n');
            }
            if (!packerHits.isEmpty()) {
                sb.append("\n【DEX 字符串命中（加固线索，需人工复核）】\n");
                for (String h : packerHits) {
                    sb.append("  ").append(h).append('\n');
                }
                sb.append("  注意      只说明字符串存在于字符串池；安全/逆向工具自身会命中自己的规则串。\n");
            }
            if (!riskHits.isEmpty()) {
                sb.append("\n【风险 / 反分析串】").append(join(riskHits)).append('\n');
            }
            if (!notes.isEmpty()) {
                sb.append("\n【过程备注】\n");
                for (String s : notes) {
                    sb.append("  ").append(s).append('\n');
                }
            }
            sb.append("\n【结论边界】\n");
            sb.append("  · 依据是 DEX 的符号引用表，不是字节码执行流：「引用了 X」≠「调用了 X」，\n")
                    .append("    给不出调用次数与先后顺序；反射 / 字符串拼接 / 动态加载会让引用面显著低估。\n");
            sb.append("  · 加固包的业务 DEX 往往被加密抽取，这里可能只看到壳自身的引用面 ——\n")
                    .append("    未命中不代表没有该能力，命中也不代表恶意。\n");
            return sb.toString();
        }

        /** 能力按「敏感度 + 引用条数」排序 —— 正文与 JSON 共用同一套顺序。 */
        private List<Cap> sortedCaps() {
            List<Cap> list = new ArrayList<Cap>(caps.values());
            Collections.sort(list, new Comparator<Cap>() {
                @Override
                public int compare(Cap a, Cap b) {
                    int ra = SurfaceRules.capRank(a.label);
                    int rb = SurfaceRules.capRank(b.label);
                    if (ra != rb) {
                        return ra < rb ? -1 : 1;
                    }
                    return b.count() - a.count();
                }
            });
            return list;
        }

        /**
         * 导出用 JSON（单行对象，缩进由 Scanner 拼接）。
         *
         * 与正文同源同序，但「证据」从一行字符串改成数组，便于下游直接过滤：
         *   jq '.apps[] | select(.call_surface.capabilities[].label | test("无障碍"))'
         * capabilities[].symbols 最多留 MAX_JSON_SYMBOLS 条，count 仍是完整条数，
         * 所以截断不会让「命中很多」这个信号消失。
         */
        public String toJson() {
            StringBuilder sb = new StringBuilder(1024);
            sb.append('{');
            sb.append("\"parsed\":").append(parsedAnything()).append(',');
            sb.append("\"error\":").append(error == null ? "null" : JsonUtil.q(error)).append(',');
            sb.append("\"elapsed_ms\":").append(ms).append(',');
            sb.append("\"dex_files\":").append(arr(dexFiles)).append(',');
            sb.append("\"bytes\":").append(bytes).append(',');
            sb.append("\"classes\":").append(classDefs).append(',');
            sb.append("\"types\":").append(typeCount).append(',');
            sb.append("\"methods\":").append(methodCount).append(',');
            sb.append("\"fields\":").append(fieldCount).append(',');
            sb.append("\"platform_types\":").append(platformTypes).append(',');
            sb.append("\"other_types\":").append(otherTypes).append(',');

            sb.append("\"capabilities\":[");
            boolean first = true;
            for (Cap c : sortedCaps()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                sb.append("{\"label\":").append(JsonUtil.q(c.label))
                        .append(",\"count\":").append(c.count())
                        .append(",\"symbols\":").append(arr(c.symbols, MAX_JSON_SYMBOLS))
                        .append('}');
            }
            sb.append("],");

            sb.append("\"top_packages\":[");
            boolean firstPkg = true;
            for (Map.Entry<String, Integer> e : topPackages.entrySet()) {
                if (!firstPkg) {
                    sb.append(',');
                }
                firstPkg = false;
                sb.append("{\"name\":").append(JsonUtil.q(e.getKey()))
                        .append(",\"types\":").append(e.getValue()).append('}');
            }
            sb.append("],");

            sb.append("\"sdks\":").append(arr(sdks)).append(',');
            sb.append("\"domains\":").append(arr(domains)).append(',');
            sb.append("\"ips\":").append(arr(ips)).append(',');
            sb.append("\"packer_strings\":").append(arr(packerHits)).append(',');
            sb.append("\"risk_strings\":").append(arr(riskHits)).append(',');
            sb.append("\"notes\":").append(arr(notes));
            sb.append('}');
            return sb.toString();
        }

        /** 字符串数组字面量（内部已转义）。 */
        private static String arr(Iterable<String> items) {
            return arr(items, 0);
        }

        /** @param max 0 表示不限条数 */
        private static String arr(Iterable<String> items, int max) {
            StringBuilder sb = new StringBuilder();
            sb.append('[');
            int n = 0;
            for (String s : items) {
                if (max > 0 && n >= max) {
                    break;
                }
                if (n > 0) {
                    sb.append(',');
                }
                sb.append(JsonUtil.q(s));
                n++;
            }
            sb.append(']');
            return sb.toString();
        }
    }

    /**
     * 直接从内存里的单个 DEX 出报告。
     *
     * 给桌面单测留的入口：analyzeApk 走 zip → parseDex 同一条路径，
     * 这里只跳过 zip 这一层，保证被测代码就是要上手机的那份逻辑。
     */
    static Report analyzeBytes(byte[] data) {
        Report r = new Report();
        long t0 = System.currentTimeMillis();
        r.dexFiles.add("classes.dex");
        r.bytes = data.length;
        parseDex(data, "classes.dex", r);
        trimTopPackages(r);
        r.ms = System.currentTimeMillis() - t0;
        return r;
    }

    /**
     * 分析一个 APK 的 DEX 调用面。只读，不上传，不写文件。
     *
     * @param apk 源 APK（ApplicationInfo.sourceDir）
     */
    static Report analyzeApk(File apk) {
        Report r = new Report();
        long t0 = System.currentTimeMillis();
        ZipFile zf = null;
        try {
            zf = new ZipFile(apk);
            List<String> names = dexNames(zf);
            if (names.isEmpty()) {
                r.error = "APK 内没有 classes*.dex（split APK 或仅资源分包）";
            }
            for (String name : names) {
                if (r.dexFiles.size() >= MAX_DEX_FILES) {
                    r.notes.add("DEX 数量超过 " + MAX_DEX_FILES + "，其余跳过");
                    break;
                }
                ZipEntry e = zf.getEntry(name);
                if (e == null) {
                    continue;
                }
                long declared = e.getSize();
                if (declared > MAX_DEX_BYTES) {
                    r.notes.add(name + " 声明大小 " + JsonUtil.humanBytes(declared) + " 超过上限，跳过");
                    continue;
                }
                if (declared > 0 && r.bytes + declared > MAX_TOTAL_BYTES) {
                    r.notes.add("DEX 累计超过 " + JsonUtil.humanBytes(MAX_TOTAL_BYTES) + "，其余跳过");
                    break;
                }
                byte[] data = readCapped(zf.getInputStream(e), MAX_DEX_BYTES);
                if (data == null) {
                    r.notes.add(name + " 读取失败或解压后超过 " + JsonUtil.humanBytes(MAX_DEX_BYTES));
                    continue;
                }
                r.bytes += data.length;
                r.dexFiles.add(name);
                parseDex(data, name, r);
            }
        } catch (Throwable t) {
            r.error = "读取 APK 失败：" + t;
        } finally {
            if (zf != null) {
                try {
                    zf.close();
                } catch (Throwable ignored) {
                }
            }
        }
        trimTopPackages(r);
        r.ms = System.currentTimeMillis() - t0;
        return r;
    }

    // ------------------------------------------------------------ 导出用缓存

    /**
     * 进程内 LRU 缓存：详情页刚看过的包，导出「含调用面」时直接复用，不再解一遍。
     *
     * 键里带 length + lastModified —— 应用更新后键自然变化，不会读到旧报告。
     * 上限 32 条：遍历几百个包时不能把每份报告都留在内存里（每份含成千上万条符号）。
     * 所有访问都在 synchronized 里：导出在后台线程，详情页在另一个线程。
     */
    private static final int MAX_CACHE = 32;
    private static final LinkedHashMap<String, Report> CACHE =
            new LinkedHashMap<String, Report>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Report> eldest) {
                    return size() > MAX_CACHE;
                }
            };

    private static String cacheKey(File apk) {
        return apk.getAbsolutePath() + '|' + apk.length() + '|' + apk.lastModified();
    }

    /** 只查缓存，不触发分析。没有则返回 null。 */
    static Report cached(File apk) {
        if (apk == null) {
            return null;
        }
        String k = cacheKey(apk);
        synchronized (CACHE) {
            return CACHE.get(k);
        }
    }

    /** 分析并写入缓存（导出用；详情页算过的包会直接命中）。 */
    static Report analyzeApkCached(File apk) {
        Report r = cached(apk);
        if (r != null) {
            return r;
        }
        r = analyzeApk(apk);
        put(apk, r);
        return r;
    }

    /** 把已有报告放进缓存（详情页已经算过一次时调用，避免导出时再解一遍）。 */
    static void put(File apk, Report r) {
        if (apk == null || r == null) {
            return;
        }
        String k = cacheKey(apk);
        synchronized (CACHE) {
            CACHE.put(k, r);
        }
    }

    /** APK 里的 classes.dex / classes2.dex …，按序号排（classes2 要在 classes10 前面）。 */
    private static List<String> dexNames(ZipFile zf) {
        List<String> out = new ArrayList<String>();
        java.util.Enumeration<? extends ZipEntry> en = zf.entries();
        while (en.hasMoreElements()) {
            ZipEntry e = en.nextElement();
            String n = e == null ? null : e.getName();
            if (dexOrdinal(n) > 0) {
                out.add(n);
            }
        }
        Collections.sort(out, new Comparator<String>() {
            @Override
            public int compare(String a, String b) {
                return dexOrdinal(a) - dexOrdinal(b);
            }
        });
        return out;
    }

    /** "classes.dex" → 1，"classes12.dex" → 12，其他（含 classes0.dex）→ 0。不用正则。 */
    private static int dexOrdinal(String name) {
        if (name == null || !name.startsWith("classes") || !name.endsWith(".dex")) {
            return 0;
        }
        int mid = name.length() - 4;
        if (mid == 7) {
            return 1;
        }
        int v = 0;
        for (int i = 7; i < mid; i++) {
            char c = name.charAt(i);
            if (c < '0' || c > '9' || v > 1000) {
                return 0;
            }
            v = v * 10 + (c - '0');
        }
        return v > 0 ? v : 0;
    }

    /** 流式读并限长：超限直接返回 null（而不是把 2 GB 的构造样本读进内存）。 */
    private static byte[] readCapped(InputStream in, int max) {
        if (in == null) {
            return null;
        }
        ByteArrayOutputStream bos = new ByteArrayOutputStream(64 * 1024);
        byte[] buf = new byte[64 * 1024];
        try {
            int n;
            while ((n = in.read(buf)) > 0) {
                if (bos.size() + n > max) {
                    return null;
                }
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        } catch (Throwable t) {
            return null;
        } finally {
            try {
                in.close();
            } catch (Throwable ignored) {
            }
        }
    }

    /** 只留类型数最多的前 N 个包前缀，避免正文被上千个小包刷屏。 */
    private static void trimTopPackages(Report r) {
        if (r.topPackages.size() <= 1) {
            return;
        }
        List<Map.Entry<String, Integer>> list = new ArrayList<Map.Entry<String, Integer>>(r.topPackages.entrySet());
        Collections.sort(list, new Comparator<Map.Entry<String, Integer>>() {
            @Override
            public int compare(Map.Entry<String, Integer> a, Map.Entry<String, Integer> b) {
                return b.getValue() - a.getValue();
            }
        });
        r.topPackages.clear();
        for (int i = 0; i < list.size() && i < MAX_TOP_PACKAGES; i++) {
            r.topPackages.put(list.get(i).getKey(), list.get(i).getValue());
        }
    }

    static String join(Iterable<String> items) {
        StringBuilder sb = new StringBuilder();
        for (String s : items) {
            if (sb.length() > 0) {
                sb.append(" · ");
            }
            sb.append(s);
        }
        return sb.toString();
    }

    static String num(int v) {
        return String.valueOf(v);
    }

    /** 解一个 DEX 的符号表。任何越界都只记 note，绝不抛异常（加固壳的 DEX 常被裁剪过）。 */
    private static void parseDex(byte[] d, String name, Report r) {
        if (d.length < 0x70) {
            r.notes.add(name + "：仅 " + d.length + " 字节，不足 DEX 头长度，跳过");
            return;
        }
        if (d[0] != 'd' || d[1] != 'e' || d[2] != 'x' || d[3] != '\n' || d[7] != 0) {
            r.notes.add(name + "：magic 不是 dex 035/039，跳过");
            return;
        }
        int strSize = u4(d, 0x38);
        int strOff = u4(d, 0x3C);
        int typeSize = u4(d, 0x40);
        int typeOff = u4(d, 0x44);
        int fieldSize = u4(d, 0x50);
        int fieldOff = u4(d, 0x54);
        int methodSize = u4(d, 0x58);
        int methodOff = u4(d, 0x5C);
        int classSize = u4(d, 0x60);
        int classOff = u4(d, 0x64);

        if (!tableOk(strSize, strOff, 4, MAX_STRINGS, d.length)) {
            r.notes.add(name + "：string_ids 越界或超过上限（size=" + strSize
                    + ", off=" + strOff + "），跳过");
            return;
        }
        Pool pool = new Pool(d, strOff, strSize);

        // 1) type_ids：先把 descriptor 全部 materialize 出来，后面方法/字段表要靠它索引
        boolean typeOk = tableOk(typeSize, typeOff, 4, MAX_TYPES, d.length);
        String[] types = new String[typeOk ? typeSize : 0];
        for (int i = 0; i < types.length; i++) {
            String desc = pool.get(u4(d, typeOff + 4 * i));
            types[i] = desc;
            if (desc == null || desc.isEmpty()) {
                continue;
            }
            r.typeCount++;
            // 数组描述符（[Landroid/x/Y;）要去掉前导 '[' 再判平台包，否则
            // 「[Ljava/lang/String;」会被当成第三方包混进 top 榜（实测：自家 APK 出现 Ljava.lang）。
            String bare = bareType(desc);
            if (isPlatform(bare)) {
                r.platformTypes++;
            } else {
                r.otherTypes++;
                bumpPackage(r, bare);
                String sdk = SurfaceRules.sdkOf(bare);
                if (sdk != null) {
                    r.sdks.add(sdk);
                }
            }
            String cap = SurfaceRules.capOfType(bare);
            if (cap != null) {
                r.addCap(cap, desc);
            }
        }
        if (!typeOk && typeSize > 0) {
            r.notes.add(name + "：type_ids 越界，跳过类型级判据（size=" + typeSize + "）");
        }

        // 2) method_ids：class_idx / proto_idx / name_idx（proto 不看，能力判断用不到签名）
        if (tableOk(methodSize, methodOff, 8, MAX_METHODS, d.length)) {
            for (int i = 0; i < methodSize; i++) {
                int base = methodOff + 8 * i;
                int cls = u2(d, base);
                String desc = cls >= 0 && cls < types.length ? types[cls] : null;
                String nm = pool.get(u4(d, base + 4));
                if (desc == null || nm == null || nm.isEmpty()) {
                    continue;
                }
                r.methodCount++;
                String cap = SurfaceRules.capOfMethod(desc, nm);
                if (cap != null) {
                    r.addCap(cap, desc + "->" + nm);
                }
            }
        } else if (methodSize > 0) {
            r.notes.add(name + "：method_ids 越界，跳过方法级判据（size=" + methodSize + "）");
        }

        // 3) field_ids：常量字段是「拨打电话」「悬浮窗」这类判据的唯一来源
        if (tableOk(fieldSize, fieldOff, 8, MAX_FIELDS, d.length)) {
            for (int i = 0; i < fieldSize; i++) {
                int base = fieldOff + 8 * i;
                int cls = u2(d, base);
                String desc = cls >= 0 && cls < types.length ? types[cls] : null;
                String nm = pool.get(u4(d, base + 4));
                if (desc == null || nm == null || nm.isEmpty()) {
                    continue;
                }
                r.fieldCount++;
                String cap = SurfaceRules.capOfField(desc, nm);
                if (cap != null) {
                    r.addCap(cap, desc + "->" + nm);
                }
            }
        } else if (fieldSize > 0) {
            r.notes.add(name + "：field_ids 越界，跳过字段级判据（size=" + fieldSize + "）");
        }

        // 4) class_defs 只要个数（每个 32 字节）
        if (tableOk(classSize, classOff, 32, MAX_TYPES, d.length)) {
            r.classDefs += classSize;
        }

        // 5) 字符串池：域名 / IP / 加固串 / 反分析串（扫完即弃，不保留全表）
        harvestStrings(pool, strSize, r);
    }

    /** 表边界检查：size/off 必须落在文件内，且 size 不超过该类表的硬上限。 */
    private static boolean tableOk(int size, int off, int elem, int cap, int len) {
        if (size <= 0 || off <= 0 || size > cap) {
            return false;
        }
        long end = (long) off + (long) size * elem;
        return end <= (long) len;
    }

    /** 数组描述符去掉前导 '['（[Landroid/x/Y; → Landroid/x/Y;）；基本类型数组退化成 "B"/"I" 之类。 */
    private static String bareType(String desc) {
        int i = 0;
        while (i < desc.length() && desc.charAt(i) == '[') {
            i++;
        }
        return i == 0 ? desc : desc.substring(i);
    }

    /** 平台 / JDK / 语言运行时：这些类型数只用于算「第三方 + 自家」的规模，不进 top 包榜。 */
    private static boolean isPlatform(String desc) {
        return desc.startsWith("Landroid/") || desc.startsWith("Ljava/")
                || desc.startsWith("Ljavax/") || desc.startsWith("Ldalvik/")
                || desc.startsWith("Lkotlin/") || desc.startsWith("Lorg/xml/")
                || desc.startsWith("Lorg/json/") || desc.startsWith("Lorg/apache/")
                || desc.startsWith("Lorg/w3c/") || desc.startsWith("Lsun/");
    }

    /** 类型 descriptor → 取前 3 段包名计入 top 榜（如 Lcom/foo/bar/Baz; → com.foo.bar）。 */
    private static void bumpPackage(Report r, String desc) {
        if (desc.length() < 3) {
            return;
        }
        int lastSlash = desc.lastIndexOf('/');
        if (lastSlash <= 1) {
            return;
        }
        String pkg = desc.substring(1, lastSlash);
        int seg = 0;
        int cut = -1;
        for (int i = 0; i < pkg.length(); i++) {
            if (pkg.charAt(i) == '/' && ++seg == 3) {
                cut = i;
                break;
            }
        }
        if (cut > 0) {
            pkg = pkg.substring(0, cut);
        }
        pkg = pkg.replace('/', '.');
        Integer old = r.topPackages.get(pkg);
        r.topPackages.put(pkg, old == null ? 1 : old + 1);
    }

    /** 扫字符串池：域名、IP 字面量、加固串、反分析串。逐条处理完即丢，不保留全表。 */
    private static void harvestStrings(Pool pool, int strSize, Report r) {
        for (int i = 0; i < strSize; i++) {
            String s = pool.get(i);
            if (s == null || s.length() < 4) {
                continue;
            }
            if (r.domains.size() < MAX_DOMAINS) {
                harvestUrl(s, r);
            }
            if (r.ips.size() < MAX_IPS && isIpLiteral(s)) {
                r.ips.add(s);
            }
            harvestMarkers(s, SurfaceRules.DEX_PACKER, r.packerHits);
            harvestMarkers(s, SurfaceRules.RISK_STRINGS, r.riskHits);
        }
    }

    /**
     * 从任意字符串里抠 host。
     *
     * 只认 http/https/ws/wss 四种子串（出现在字符串中间也算，如 "base=http://a.b/c"），
     * 然后只保留 host 部分。不用 URL/URI 解析：畸形串上它们会抛异常，纯字符扫描更稳。
     */
    private static void harvestUrl(String s, Report r) {
        int at = s.indexOf("://");
        if (at < 1) {
            return;
        }
        String scheme = s.substring(Math.max(0, at - 5), at);
        if (!(scheme.endsWith("http") || scheme.endsWith("https")
                || scheme.endsWith("ws") || scheme.endsWith("wss"))) {
            return;
        }
        int start = at + 3;
        int end = start;
        while (end < s.length()) {
            char c = s.charAt(end);
            if (c == '/' || c == '?' || c == '#' || c == ':' || c == ' '
                    || c == '"' || c == '\'' || c == '\\' || c == ';' || c == ',') {
                break;
            }
            end++;
        }
        if (end - start < 4 || end - start > 80) {
            return;
        }
        String host = s.substring(start, end).toLowerCase();
        if (host.indexOf('.') < 0) {
            return;
        }
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '.' || c == '-' || c == '_';
            if (!ok) {
                return;
            }
        }
        if (isIpLiteral(host)) {
            // http://127.0.0.1:8080/ 这类：归到 IP 栏，别在域名栏重复出现
            if (r.ips.size() < MAX_IPS) {
                r.ips.add(host);
            }
            return;
        }
        if (host.equals("localhost") || host.equals("schemas.android.com")
                || host.equals("www.w3.org") || host.equals("xmlpull.org")
                || host.equals("apache.org")) {
            return;
        }
        r.domains.add(host);
    }

    /** 严格的 IPv4 点分十进制（排除 1.2.3 / 999.1.1.1 / 1.2.3.4.5 这类噪声）。 */
    private static boolean isIpLiteral(String s) {
        if (s.length() < 7 || s.length() > 15) {
            return false;
        }
        int dots = 0;
        int octet = -1;
        int digits = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '.') {
                if (digits == 0 || octet < 0 || octet > 255) {
                    return false;
                }
                dots++;
                octet = -1;
                digits = 0;
            } else if (c >= '0' && c <= '9') {
                if (digits == 0) {
                    octet = 0;
                }
                octet = octet * 10 + (c - '0');
                digits++;
                if (digits > 3) {
                    return false;
                }
            } else {
                return false;
            }
        }
        return dots == 3 && digits > 0 && octet >= 0 && octet <= 255;
    }

    private static void harvestMarkers(String s, String[][] table, Set<String> out) {
        for (String[] row : table) {
            String marker = row[0];
            if (s.length() >= marker.length() && s.indexOf(marker) >= 0) {
                out.add(row[1] + " ← " + marker);
            }
        }
    }

    /**
     * 惰性字符串池：只在真被引用到的下标上做 MUTF-8 解码。
     *
     * 一个 10 MB 的 DEX 常有 6~8 万条字符串，全量解码成 String[] 要几十 MB 堆；
     * 而类型表 + 方法/字段名实际只用到其中一部分，所以按需解码 + 数组缓存。
     */
    private static final class Pool {
        private final byte[] d;
        private final int off;
        private final int size;
        private final String[] cache;

        Pool(byte[] d, int off, int size) {
            this.d = d;
            this.off = off;
            this.size = size;
            this.cache = new String[size];
        }

        String get(int idx) {
            if (idx < 0 || idx >= size) {
                return null;
            }
            String hit = cache[idx];
            if (hit != null) {
                return hit;
            }
            int p = u4(d, off + 4 * idx);
            if (p <= 0 || p >= d.length) {
                return null;
            }
            // string_data_item = uleb128 utf16_size + MUTF-8 bytes + 0x00
            int q = p;
            int len = 0;
            int shift = 0;
            while (q < d.length) {
                int b = d[q++] & 0xff;
                len |= (b & 0x7f) << shift;
                if ((b & 0x80) == 0) {
                    break;
                }
                shift += 7;
                if (shift > 21) {
                    return null;
                }
            }
            if (len < 0 || len > 4096) {
                return null;   // base64 大 blob 之类，与判据无关，直接跳过
            }
            int avail = d.length - q;
            int bytes = len < avail ? len : avail;
            String s = decodeMutf8(d, q, bytes);
            cache[idx] = s;
            return s;
        }
    }

    /**
     * MUTF-8 解码：与 UTF-8 的差别是 '\0' 写成 C0 80、增补字符按 CESU-8 拆成两个 3 字节。
     *
     * 逐字节手写而不是 new String(bytes, "UTF-8")：后者会把 CESU-8 的代理项替换成 U+FFFD，
     * 虽说判据全在 ASCII 区间，但相邻内容被改乱后不利于人工回查。
     */
    private static String decodeMutf8(byte[] b, int off, int len) {
        StringBuilder sb = new StringBuilder(len);
        int i = off;
        int end = off + len;
        while (i < end) {
            int a = b[i++] & 0xff;
            if (a < 0x80) {
                sb.append((char) a);
            } else if ((a & 0xe0) == 0xc0 && i < end) {
                int c = b[i++] & 0xff;
                sb.append((char) (((a & 0x1f) << 6) | (c & 0x3f)));
            } else if ((a & 0xf0) == 0xe0 && i + 1 < end) {
                int c = b[i++] & 0xff;
                int e = b[i++] & 0xff;
                sb.append((char) (((a & 0x0f) << 12) | ((c & 0x3f) << 6) | (e & 0x3f)));
            } else {
                sb.append('?');
            }
        }
        return sb.toString();
    }

    private static int u2(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8);
    }

    private static int u4(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16) | ((b[off + 3] & 0xff) << 24);
    }
}
