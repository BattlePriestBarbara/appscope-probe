package com.appscope.probe;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Packers.detect 的纯 JVM 单元测试（不依赖 Android，用 javac + java 直接跑）。
 * 用法：javac -encoding UTF-8 -d out ...\Packers.java PackerTest.java   然后 java -cp out com.appscope.probe.PackerTest
 */
public final class PackerTest {

    private static int failed = 0;

    public static void main(String[] args) {
        expect("360 lib", null, entries("classes.dex", "lib/arm64-v8a/libjiagu.so"), "360加固");
        expect("腾讯乐固 版本后缀", null,
                entries("classes.dex", "lib/armeabi-v7a/libshella-2.10.6.so"), "腾讯乐固");
        expect("梆梆 大小写不敏感", null,
                entries("classes.dex", "lib/armeabi/LibSecExe.SO"), "梆梆安全");
        expect("爱加密 assets", null,
                entries("classes.dex", "assets/ijiami.dat"), "爱加密");
        expect("乐固 类名", "com.tencent.StubShell.TxAppEntry", null, "腾讯乐固");
        expect("360 类名", "com.qihoo.util.StubApplication", null, "360加固");
        expect("360 老桩类", "com.stub.StubApp", null, "360加固");
        expect("同厂商双特征不该拆成两家", "com.stub.StubApp",
                entries("assets/libjiagu.so"), "360加固");
        expect("多厂商合并", null,
                entries("lib/arm64-v8a/libjiagu.so", "assets/ijiami.dat"), "360加固/爱加密");
        expectNull("干净包", null, entries("classes.dex", "classes2.dex",
                "res/layout/a.xml", "lib/arm64-v8a/libappscope_jni.so"));
        expectNull("近似名不该命中", null, entries("assets/ijiami.dat.bak",
                "lib/arm64-v8a/libjiagu.so.txt", "assets/libjiagu.socks"));
        expectNull("空输入", null, new ArrayList<String>());

        System.out.println(failed == 0 ? "ALL PASS" : ("FAILED " + failed));
        if (failed != 0) {
            System.exit(1);
        }
    }

    private static List<String> entries(String... names) {
        return new ArrayList<String>(Arrays.asList(names));
    }

    private static void expect(String name, String appClass, List<String> entries, String vendor) {
        Packers.Hit h = Packers.detect(appClass, entries);
        String got = h == null ? "(none)" : h.vendor;
        boolean ok = vendor.equals(got) && h != null && !h.evidence.isEmpty();
        report(ok, name, got + (h == null ? "" : "  evidence=" + h.evidence));
    }

    private static void expectNull(String name, String appClass, List<String> entries) {
        Packers.Hit h = Packers.detect(appClass, entries);
        report(h == null, name, h == null ? "(none)" : ("误报 " + h.vendor + " @ " + h.evidence));
    }

    private static void report(boolean ok, String name, String detail) {
        if (!ok) {
            failed++;
        }
        System.out.println((ok ? "  PASS  " : "  FAIL  ") + name + " -> " + detail);
    }
}
