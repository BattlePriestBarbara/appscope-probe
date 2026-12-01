package com.appscope.probe;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * DexSurface 的纯 JVM 单元测试（不碰 Android SDK、不需要真机）。
 *
 * 样本是这里手搓的最小 DEX：头 0x70 字节 + string_ids / type_ids / method_ids / field_ids
 * 四张表 + string_data_item 区，字段值与真实 DEX 规范一致，所以被测代码走的
 * 就是手机上那条路径（唯一的区别是 analyzeBytes 跳过了解 zip 这一层）。
 *
 * 用法：javac -encoding UTF-8 -d out ...\SurfaceRules.java ...\DexSurface.java DexSurfaceTest.java
 *       java -cp out com.appscope.probe.DexSurfaceTest
 */
public final class DexSurfaceTest {

    private static int failed = 0;

    public static void main(String[] args) throws Exception {
        DexSurface.Report r = DexSurface.analyzeBytes(sampleDex());

        check("类型数", r.typeCount == 9, "typeCount=" + r.typeCount);
        check("方法引用数", r.methodCount == 5, "methodCount=" + r.methodCount);
        check("字段引用数", r.fieldCount == 1, "fieldCount=" + r.fieldCount);
        check("数组描述符不污染平台包过滤",
                !r.topPackages.containsKey("android.content.pm"), r.topPackages.toString());

        expectCap(r, "短信发送", "sendTextMessage");
        expectCap(r, "动态加载 DEX/JAR", "DexClassLoader");
        expectCap(r, "加载 native 库", "loadLibrary");
        expectCap(r, "反射", "forName");
        expectCap(r, "拨打电话", "ACTION_CALL");

        check("SDK 识别：友盟", r.sdks.contains("友盟"), r.sdks.toString());
        check("域名提取", r.domains.contains("api.example.com"), r.domains.toString());
        check("噪声域名被过滤", !r.domains.contains("schemas.android.com"), r.domains.toString());
        check("IP 提取", r.ips.contains("8.8.8.8"), r.ips.toString());
        check("非 IPv4 被过滤",
                !r.ips.contains("10.0.0.256") && !r.ips.contains("1.2.3"), r.ips.toString());
        check("URL 里的 IP 归 IP 栏且不进域名栏",
                r.ips.contains("10.1.2.3") && !r.domains.contains("10.1.2.3"),
                r.ips + " / " + r.domains);
        check("DEX 字符串壳判据",
                r.packerHits.contains("腾讯乐固 ← Lcom/tencent/StubShell/TxAppEntry;"),
                r.packerHits.toString());
        check("风险串", r.riskHits.toString().contains("frida"), r.riskHits.toString());
        check("top 包榜收录第三方包", r.topPackages.containsKey("com.umeng.analytics"),
                r.topPackages.toString());
        check("top 包榜不含平台包", !r.topPackages.containsKey("android.telephony"),
                r.topPackages.toString());

        String text = r.toText();
        check("正文含标题", text.startsWith("【DEX 调用面】"), text.split("\n")[0]);
        check("正文含能力段与结论边界", text.contains("【能力") && text.contains("【结论边界】"),
                text.length() + " 字符");

        // ---- 导出 JSON：与正文同源、键名固定（下游 jq / Python 直接读）----
        String js = r.toJson();
        check("JSON 是单行对象", js.startsWith("{") && js.endsWith("}") && js.indexOf('\n') < 0,
                js.length() + " 字符");
        check("JSON 引号成对", countOf(js, "\"") % 2 == 0, countOf(js, "\"") + " 个引号");
        check("JSON 标记为已解析", js.contains("\"parsed\":true"), head(js, 80));
        check("JSON error 为 null", js.contains("\"error\":null"), head(js, 140));
        check("JSON 能力带 label/count/symbols",
                js.contains("{\"label\":\"") && js.contains("\"count\":") && js.contains("\"symbols\":[\""),
                head(js, 200));
        check("JSON 收录 SDK / 域名 / IP",
                js.contains("\"sdks\":[\"") && js.contains("友盟")
                        && js.contains("\"api.example.com\"")
                        && js.contains("\"8.8.8.8\""), head(js, 400));
        check("JSON 收录 top_packages 带类型数",
                js.contains("{\"name\":\"com.umeng.analytics\",\"types\":"), head(js, 400));

        DexSurface.Report empty = new DexSurface.Report();
        String emptyJs = empty.toJson();
        check("空报告 JSON 结构完整",
                emptyJs.contains("\"parsed\":false") && emptyJs.contains("\"capabilities\":[]")
                        && emptyJs.contains("\"domains\":[]"), emptyJs);

        DexSurface.Report esc = new DexSurface.Report();
        esc.error = "坏\"路径\"\\x";
        check("JSON 转义引号与反斜杠", esc.toJson().contains("坏\\\"路径\\\"\\\\x"), esc.toJson());

        // symbols 截断：count 仍是真实条数（40 条是 JSON 上限，见 MAX_JSON_SYMBOLS）
        DexSurface.Report many = new DexSurface.Report();
        for (int i = 0; i < 50; i++) {
            many.addCap("反射", "Ljava/lang/reflect/M;->m" + i);
        }
        String manyJs = many.toJson();
        check("JSON symbols 截到 40 条且 count 不减",
                manyJs.contains("\"count\":50")
                        && countOf(manyJs, "Ljava/lang/reflect/M;->m") == 40,
                "符号数=" + countOf(manyJs, "Ljava/lang/reflect/M;->m"));

        // ---- 与 AppRecord 拼接：导出文件里 apps[] 的真实形状 ----
        AppRecord app = new AppRecord();
        app.pkg = "com.demo.app";
        app.label = "演示 \"App\"";
        app.risks.add("可调试");
        String fastJs = app.toJson();
        check("快速导出：call_surface 为 null", fastJs.contains("\"call_surface\":null"),
                head(fastJs, 200));
        String fullJs = app.toJson(r);
        check("含调用面导出：call_surface 是对象",
                fullJs.contains("\"call_surface\":{\"parsed\":true"), head(fullJs, 260));
        check("含调用面导出：整段引号成对", countOf(fullJs, "\"") % 2 == 0,
                countOf(fullJs, "\"") + " 个引号");
        check("含调用面导出：原风险字段仍在", fullJs.contains("\"risks\":[\"可调试\"]"),
                head(fullJs, 260));

        // ---- 畸形输入：只许记 note，不许抛异常（加固壳的 DEX 常被裁剪）----
        DexSurface.Report shortDex = DexSurface.analyzeBytes(new byte[]{1, 2, 3});
        check("过短文件不抛异常", shortDex.error == null && !shortDex.notes.isEmpty(),
                shortDex.notes.toString());

        byte[] garbage = new byte[256];
        for (int i = 0; i < garbage.length; i++) {
            garbage[i] = (byte) (i * 37);
        }
        DexSurface.Report notDex = DexSurface.analyzeBytes(garbage);
        check("magic 不符只记备注",
                notDex.error == null && notDex.typeCount == 0 && !notDex.notes.isEmpty(),
                notDex.notes.toString());

        // 声明 2^30 条 string_ids、文件只有 200 字节 —— 必须被上限挡下而不是 OOM
        byte[] lie = new byte[200];
        lie[0] = 'd';
        lie[1] = 'e';
        lie[2] = 'x';
        lie[3] = '\n';
        putU4(lie, 0x38, 1 << 30);
        putU4(lie, 0x3C, 0x70);
        DexSurface.Report oversized = DexSurface.analyzeBytes(lie);
        check("超大 string_ids 被挡下",
                oversized.error == null && oversized.notes.toString().contains("string_ids"),
                oversized.notes.toString());

        // ---- 整包路径：多 dex 按序号解析、非 classes*.dex 不误收 ----
        File apk = File.createTempFile("appscope-dex", ".apk");
        try {
            writeZip(apk);
            DexSurface.Report z = DexSurface.analyzeApk(apk);
            check("多 dex 按序号解析",
                    z.dexFiles.toString().equals("[classes.dex, classes2.dex, classes10.dex]"),
                    z.dexFiles.toString());
            check("坏 dex 只记备注", z.notes.toString().contains("classes10.dex"), z.notes.toString());
            check("classes0.dex 与 assets/*.dex 不算 dex",
                    !z.dexFiles.toString().contains("classes0")
                            && !z.dexFiles.toString().contains("payload"), z.dexFiles.toString());
            check("整包分析仍能识别能力", z.caps.containsKey("短信发送"), z.caps.keySet().toString());
            check("整包分析计数跨 dex 累加", z.methodCount == 10, "methodCount=" + z.methodCount);
            check("跨 dex 的同一符号去重",
                    z.caps.get("反射").count() == 1, "反射 count=" + z.caps.get("反射").count());

            // ---- 缓存键语义：同包复用，包一变（mtime 变）就失效 ----
            DexSurface.put(apk, z);
            check("缓存命中同一个包", DexSurface.cached(apk) == z,
                    "cached=" + (DexSurface.cached(apk) != null));
            check("analyzeApkCached 命中时不重解", DexSurface.analyzeApkCached(apk) == z,
                    "返回了新报告");
            long mtime = apk.lastModified();
            if (apk.setLastModified(mtime + 5000L)) {
                check("APK 变更后缓存失效", DexSurface.cached(apk) == null,
                        "旧报告仍被返回（键没带 mtime？）");
            } else {
                System.out.println("  SKIP  缓存失效（文件系统不支持改 mtime）");
            }
        } finally {
            if (apk.exists() && !apk.delete()) {
                System.out.println("  (临时文件未删除: " + apk + ")");
            }
        }

        System.out.println(failed == 0 ? "ALL PASS" : ("FAILED " + failed));
        if (failed != 0) {
            System.exit(1);
        }
    }

    private static void expectCap(DexSurface.Report r, String label, String symbolPart) {
        DexSurface.Cap c = r.caps.get(label);
        boolean ok = c != null && c.evidence().contains(symbolPart);
        report(ok, "能力：" + label, c == null ? "(未命中)" : c.count() + " 条 " + c.evidence());
    }

    private static void check(String name, boolean ok, String detail) {
        report(ok, name, detail);
    }

    private static int countOf(String hay, String needle) {
        int n = 0;
        int i = hay.indexOf(needle);
        while (i >= 0) {
            n++;
            i = hay.indexOf(needle, i + needle.length());
        }
        return n;
    }

    private static String head(String s, int n) {
        return s.length() <= n ? s : s.substring(0, n) + "…";
    }

    private static void report(boolean ok, String name, String detail) {
        if (!ok) {
            failed++;
        }
        System.out.println((ok ? "  PASS  " : "  FAIL  ") + name + " -> " + detail);
    }

    /**
     * 手搓一个最小 DEX。
     *
     * 表布局：header(0x70) → string_ids → type_ids → method_ids → field_ids → string_data
     * 字段偏移严格按 DEX 格式规范（0x38/0x3C 起），因此解析器无法区分它与真实 DEX。
     */
    private static byte[] sampleDex() {
        String[] s = {
                "Landroid/telephony/SmsManager;",              // 0
                "sendTextMessage",                             // 1
                "Ldalvik/system/DexClassLoader;",              // 2
                "<init>",                                      // 3
                "Landroid/content/Intent;",                    // 4
                "ACTION_CALL",                                 // 5
                "Ljava/lang/System;",                          // 6
                "loadLibrary",                                 // 7
                "Lcom/umeng/analytics/MobclickAgent;",         // 8
                "Lcom/tencent/StubShell/TxAppEntry;",          // 9
                "Ljava/lang/Class;",                           // 10
                "forName",                                     // 11
                "https://api.example.com/v1/login",            // 12
                "https://schemas.android.com/apk/res/android", // 13
                "8.8.8.8",                                     // 14
                "10.0.0.256",                                  // 15
                "1.2.3",                                       // 16
                "frida",                                       // 17
                "Ljava/lang/String;",                          // 18
                "[Landroid/content/pm/PackageManager;",        // 19 数组描述符，用于验证平台包过滤
                "http://10.1.2.3:8080/gw"                      // 20 URL 里的 IP，应进 IP 栏而非域名栏
        };
        // type_ids: 类型下标 → 字符串下标
        int[] typeStr = {0, 2, 4, 6, 8, 9, 10, 18, 19};
        // method_ids: {类类型下标, 方法名字符串下标}
        int[][] methods = {{0, 1}, {1, 3}, {3, 7}, {3, 3}, {6, 11}};
        // field_ids: {类类型下标, 字段名字符串下标}
        int[][] fields = {{2, 5}};

        int n = s.length;
        int t = typeStr.length;
        int m = methods.length;
        int f = fields.length;

        int strIdsOff = 0x70;
        int typeIdsOff = strIdsOff + 4 * n;
        int methodIdsOff = typeIdsOff + 4 * t;
        int fieldIdsOff = methodIdsOff + 8 * m;
        int dataOff = fieldIdsOff + 8 * f;

        int dataLen = 0;
        int[] strDataOff = new int[n];
        for (int i = 0; i < n; i++) {
            strDataOff[i] = dataOff + dataLen;
            dataLen += ulebSize(s[i].length()) + s[i].getBytes(StandardCharsets.UTF_8).length + 1;
        }
        byte[] out = new byte[dataOff + dataLen];

        out[0] = 'd';
        out[1] = 'e';
        out[2] = 'x';
        out[3] = '\n';
        out[4] = '0';
        out[5] = '3';
        out[6] = '5';
        out[7] = 0;
        putU4(out, 0x20, out.length);
        putU4(out, 0x24, 0x70);
        putU4(out, 0x28, 0x12345678);
        putU4(out, 0x38, n);
        putU4(out, 0x3C, strIdsOff);
        putU4(out, 0x40, t);
        putU4(out, 0x44, typeIdsOff);
        putU4(out, 0x50, f);
        putU4(out, 0x54, fieldIdsOff);
        putU4(out, 0x58, m);
        putU4(out, 0x5C, methodIdsOff);
        putU4(out, 0x68, dataLen);
        putU4(out, 0x6C, dataOff);

        for (int i = 0; i < n; i++) {
            putU4(out, strIdsOff + 4 * i, strDataOff[i]);
        }
        for (int i = 0; i < t; i++) {
            putU4(out, typeIdsOff + 4 * i, typeStr[i]);
        }
        for (int i = 0; i < m; i++) {
            int base = methodIdsOff + 8 * i;
            putU2(out, base, methods[i][0]);
            putU2(out, base + 2, 0);       // proto_idx：本测试不含 proto 表，解析器不读它
            putU4(out, base + 4, methods[i][1]);
        }
        for (int i = 0; i < f; i++) {
            int base = fieldIdsOff + 8 * i;
            putU2(out, base, fields[i][0]);
            putU2(out, base + 2, 0);       // type_idx
            putU4(out, base + 4, fields[i][1]);
        }
        int p = dataOff;
        for (int i = 0; i < n; i++) {
            byte[] bytes = s[i].getBytes(StandardCharsets.UTF_8);
            p += writeUleb(out, p, s[i].length());
            System.arraycopy(bytes, 0, out, p, bytes.length);
            p += bytes.length;
            out[p++] = 0;
        }
        return out;
    }

    private static int ulebSize(int v) {
        int n = 1;
        while (v >= 0x80) {
            v >>>= 7;
            n++;
        }
        return n;
    }

    private static int writeUleb(byte[] out, int off, int v) {
        int n = 0;
        while (v >= 0x80) {
            out[off + n++] = (byte) ((v & 0x7f) | 0x80);
            v >>>= 7;
        }
        out[off + n++] = (byte) v;
        return n;
    }

    private static void writeZip(File target) throws IOException {
        ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(target));
        try {
            add(zos, "classes.dex", sampleDex());
            add(zos, "classes2.dex", sampleDex());
            add(zos, "classes10.dex", "this is not a dex".getBytes(StandardCharsets.UTF_8));
            add(zos, "classes0.dex", sampleDex());
            add(zos, "assets/payload.dex", sampleDex());
            add(zos, "AndroidManifest.xml", new byte[]{3, 0, 8, 0});
        } finally {
            zos.close();
        }
    }

    private static void add(ZipOutputStream zos, String name, byte[] data) throws IOException {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(data);
        zos.closeEntry();
    }

    private static void putU2(byte[] b, int off, int v) {
        b[off] = (byte) (v & 0xff);
        b[off + 1] = (byte) ((v >>> 8) & 0xff);
    }

    private static void putU4(byte[] b, int off, int v) {
        b[off] = (byte) (v & 0xff);
        b[off + 1] = (byte) ((v >>> 8) & 0xff);
        b[off + 2] = (byte) ((v >>> 16) & 0xff);
        b[off + 3] = (byte) ((v >>> 24) & 0xff);
    }
}
