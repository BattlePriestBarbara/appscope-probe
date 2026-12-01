package com.appscope.probe;

import java.util.Map;

/**
 * Timeline 的纯 JVM 单元测试（不依赖 Android）。
 * 用法：java -cp out com.appscope.probe.TimelineTest
 *
 * 盯住的核心语义只有一条：**「灭屏或锁屏期间进入前台」要真的被数出来**。
 * 这条数错了，整个「它在你不用的时候动过」的结论就是错的。
 */
public final class TimelineTest {

    private static int failed = 0;
    private static final long T0 = 1700000000000L;

    public static void main(String[] args) {
        // ---- 1. 亮屏期间进前台：只计 resumes，不计 bgResumes ----
        Timeline.Aggregator a = new Timeline.Aggregator(7);
        a.accept(T0, Timeline.SCREEN_ON, null);
        a.accept(T0 + 1000, Timeline.RESUMED, "com.demo.chat");
        Map<String, Timeline.Report> m = a.byPkg();
        Timeline.Report r = m.get("com.demo.chat");
        ok("有报告", r != null);
        eq("resumes", 1, r.resumes);
        eq("bg_resumes", 0, r.bgResumes);

        // ---- 2. 灭屏期间进前台：bgResumes 必须 +1 ----
        a.accept(T0 + 2000, Timeline.SCREEN_OFF, null);
        a.accept(T0 + 3000, Timeline.RESUMED, "com.demo.chat");
        eq("resumes", 2, r.resumes);
        eq("bg_resumes", 1, r.bgResumes);

        // ---- 3. 亮屏但锁屏：同样算「你没在用」 ----
        a.accept(T0 + 4000, Timeline.SCREEN_ON, null);
        a.accept(T0 + 5000, Timeline.KEYGUARD_ON, null);
        a.accept(T0 + 6000, Timeline.RESUMED, "com.demo.chat");
        eq("resumes", 3, r.resumes);
        eq("bg_resumes(锁屏)", 2, r.bgResumes);
        a.accept(T0 + 7000, Timeline.KEYGUARD_OFF, null);
        a.accept(T0 + 8000, Timeline.RESUMED, "com.demo.chat");
        eq("解锁后不再算后台", 4, r.resumes);
        eq("bg_resumes 不变", 2, r.bgResumes);

        // ---- 4. 前台服务起停（API 29+ 事件） ----
        a.accept(T0 + 9000, Timeline.FG_SERVICE_START, "com.demo.chat");
        a.accept(T0 + 10000, Timeline.FG_SERVICE_STOP, "com.demo.chat");
        a.accept(T0 + 11000, Timeline.SCREEN_OFF, null);
        a.accept(T0 + 12000, Timeline.FG_SERVICE_START, "com.demo.chat");
        eq("fg_services", 2, r.fgServices);
        eq("bg_fg_services", 1, r.bgFgServices);

        // ---- 5. 关机 / 开机：关机期间的前台事件算后台，开机后复位 ----
        Timeline.Aggregator b = new Timeline.Aggregator(7);
        b.accept(T0, Timeline.DEVICE_SHUTDOWN, null);
        b.accept(T0 + 1000, Timeline.RESUMED, "com.demo.selfstart");
        b.accept(T0 + 2000, Timeline.DEVICE_STARTUP, null);
        b.accept(T0 + 3000, Timeline.RESUMED, "com.demo.selfstart");
        Timeline.Report s = b.byPkg().get("com.demo.selfstart");
        eq("selfstart resumes", 2, s.resumes);
        eq("selfstart bg", 1, s.bgResumes);

        // ---- 6. 多包互不影响；OTHER / 空包名不计入 ----
        Timeline.Aggregator c = new Timeline.Aggregator(7);
        c.accept(T0, Timeline.SCREEN_ON, null);
        c.accept(T0 + 1, Timeline.RESUMED, "a.app");
        c.accept(T0 + 2, Timeline.RESUMED, "b.app");
        c.accept(T0 + 3, Timeline.OTHER, "b.app");
        c.accept(T0 + 4, Timeline.RESUMED, null);
        eq("a resumes", 1, c.byPkg().get("a.app").resumes);
        eq("b resumes", 1, c.byPkg().get("b.app").resumes);
        eq("事件总数（OTHER 不计）", 4, c.eventCount());
        eq("没有空包名条目", 2, c.byPkg().size());

        // ---- 7. last_event 文案：时间 + 类型 + 是否后台 ----
        ok("last_event 含事件名", r.lastEvent.indexOf("FOREGROUND_SERVICE_START") > 0);
        ok("last_event 含灭屏标记", r.lastEvent.indexOf("灭屏/锁屏中") > 0);
        ok("last_event 含时间", r.lastEventTs == T0 + 12000);

        // ---- 8. line()：没有前台记录时返回空串（列表不加噪音） ----
        Timeline.Aggregator d = new Timeline.Aggregator(7);
        d.accept(T0, Timeline.PAUSED, "never.foreground");
        eq("无 RESUMED 时 line 为空", "", d.byPkg().get("never.foreground").line());
        ok("有 RESUMED 时 line 非空", r.line().indexOf("前台") >= 0);
        ok("line 含灭屏拉起", r.line().indexOf("灭屏拉起") > 0);

        // ---- 9. JSON 与不可用态 ----
        String js = r.toJson();
        ok("json resumes_7d", js.indexOf("\"resumes_7d\":4") > 0);
        ok("json background_resumes_7d", js.indexOf("\"background_resumes_7d\":2") > 0);
        ok("json foreground_services_7d", js.indexOf("\"foreground_services_7d\":2") > 0);
        ok("json 引号配平", count(js, '"') % 2 == 0);
        ok("json 花括号配平", count(js, '{') == count(js, '}'));

        Timeline.Report dead = Timeline.unavailable("未授权「使用情况访问」");
        ok("unavailable available:false", dead.toJson().indexOf("\"available\":false") >= 0);
        ok("unavailable 详情含原因", dead.toText().indexOf("未授权") > 0);
        eq("unavailable line 为空", "", dead.line());

        // ---- 10. 详情正文里的关键行仍然在 ----
        ok("详情含灭屏次数行", r.toText().indexOf("灭屏/锁屏期间进入前台") > 0);
        ok("详情含边界说明", r.toText().indexOf("不能证明") > 0);

        // ---- 11. 与 AppRecord 的接线：activity 必须进 JSON 与摘要 ----
        AppRecord ar = new AppRecord();
        ar.pkg = "com.demo.chat";
        ar.timeline = r;
        String aj = ar.toJson(null);
        ok("app json 含 activity", aj.indexOf("\"activity\":{\"window_days\":7") > 0);
        ok("app json 含 background_resumes_7d", aj.indexOf("\"background_resumes_7d\":2") > 0);
        ok("app json 无 net 时为 null", aj.indexOf("\"net\":null") > 0);
        ok("summary 带灭屏拉起", ar.summary().indexOf("灭屏拉起") > 0);
        ok("详情带后台活动段", ar.toDetailText().indexOf("【后台活动】") > 0);

        System.out.println(failed == 0 ? "ALL PASS" : ("FAILED " + failed));
        if (failed != 0) {
            System.exit(1);
        }
    }

    private static int count(String s, char c) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == c) {
                n++;
            }
        }
        return n;
    }

    private static void eq(String name, long want, long got) {
        if (want != got) {
            bad(name + "：want=" + want + " got=" + got);
        }
    }

    private static void eq(String name, String want, String got) {
        if (want == null ? got != null : !want.equals(got)) {
            bad(name + "：want=" + want + " got=" + got);
        }
    }

    private static void ok(String name, boolean cond) {
        if (!cond) {
            bad(name);
        }
    }

    private static void bad(String msg) {
        failed++;
        System.out.println("  FAIL " + msg);
    }
}
