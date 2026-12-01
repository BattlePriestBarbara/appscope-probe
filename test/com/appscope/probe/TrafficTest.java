package com.appscope.probe;

import java.util.ArrayList;
import java.util.List;

/**
 * Traffic 的纯 JVM 单元测试（不依赖 Android）。
 * 用法：java -cp out com.appscope.probe.TrafficTest
 *
 * 重点钉住三样东西：
 *   1. 加法（Wi-Fi/移动、前台/后台、按天）不能串；
 *   2. 判定优先级与阈值边界（ok / spike / background_upload / no_internet_permission / unavailable）；
 *   3. 导出的 JSON 片段合法且稳定（下游 Python 直接 json.load）。
 */
public final class TrafficTest {

    private static final long MB = 1024L * 1024L;
    private static int failed = 0;

    public static void main(String[] args) {
        // ---- 1. 聚合：Wi-Fi/移动 + 前台/后台 + 按天 ----
        List<Traffic.Sample> s = new ArrayList<Traffic.Sample>();
        s.add(new Traffic.Sample(true, true, 6, 10 * MB, 1 * MB));
        s.add(new Traffic.Sample(true, false, 6, 2 * MB, 3 * MB));
        s.add(new Traffic.Sample(false, true, 5, 1 * MB, 0));
        Traffic.Report r = Traffic.fromSamples(s, 7);
        eq("total", 17 * MB, r.total());
        eq("rx", 13 * MB, r.rx());
        eq("tx", 4 * MB, r.tx());
        eq("wifi_rx", 12 * MB, r.wifiRx);
        eq("wifi_tx", 4 * MB, r.wifiTx);
        eq("mobile_rx", 1 * MB, r.mobileRx);
        eq("fg", 12 * MB, r.fg());
        eq("bg", 5 * MB, r.bg());
        eq("today", 16 * MB, r.todayTotal());
        eq("daily_len", 7, r.dailyTotal.length);
        is("split=true", r.split, true);
        near("bg_share", 5.0 / 17.0, r.bgShare());
        near("tx_share", 4.0 / 17.0, r.txShare());

        // ---- 2. ROM 只给合并桶：split 必须为 false，不能假装「后台 0 字节」 ----
        List<Traffic.Sample> flat = new ArrayList<Traffic.Sample>();
        flat.add(new Traffic.Sample(true, true, 6, 3 * MB, 0));
        Traffic.Report f = Traffic.fromSamples(flat, 7);
        is("split=false", f.split, false);
        ok("合并桶时 line 不含后台占比", f.line().indexOf("后台") < 0);

        // ---- 3. 无流量：ok，且 verdictText 为空（不该进风险列表） ----
        Traffic.Report zero = Traffic.fromSamples(new ArrayList<Traffic.Sample>(), 7);
        Traffic.judge(zero, true, 0);
        eq("zero verdict", Traffic.OK, zero.verdict);
        eq("zero verdictText", "", zero.verdictText());
        eq("zero total", 0L, zero.total());

        // ---- 4. 正常流量：ok（前台为主、上传少） ----
        Traffic.Report normal = report(new long[]{2 * MB, 2 * MB, 1 * MB, 2 * MB, 2 * MB, 1 * MB, 2 * MB},
                10 * MB, 1 * MB, 1 * MB, 0);
        Traffic.judge(normal, true, 60 * 60 * 1000L);
        eq("normal verdict", Traffic.OK, normal.verdict);
        ok("normal 有证据", normal.evidence.size() >= 2);

        // ---- 5. 无 INTERNET 权限却有流量：最硬的判定，优先级最高 ----
        Traffic.Report noNet = report(new long[]{1 * MB, 0, 0, 0, 0, 0, 1 * MB},
                1 * MB, 1 * MB, 0, 0);
        Traffic.judge(noNet, false, 0);
        eq("no_internet verdict", Traffic.NO_INTERNET, noNet.verdict);
        ok("no_internet 文案含权限", noNet.verdictText().indexOf("INTERNET") > 0);

        // ---- 6. 后台持续上传：上行 >10MB/天 + 后台占比 ≥70% + 上传占比 ≥50% ----
        // 每天 12MB 后台上行，7 天共 84MB；前台约 10MB。当日 18MB 不构成突增。
        List<Traffic.Sample> bg = new ArrayList<Traffic.Sample>();
        for (int d = 0; d < 7; d++) {
            bg.add(new Traffic.Sample(true, false, d, 0, 12 * MB));
            bg.add(new Traffic.Sample(true, true, d, 10 * MB / 7, 0));
        }
        Traffic.Report up = Traffic.fromSamples(bg, 7);
        Traffic.judge(up, true, 2 * 60 * 60 * 1000L);
        eq("bg_upload verdict", Traffic.BG_UPLOAD, up.verdict);
        ok("bg_upload 文案含后台", up.verdictText().indexOf("后台上行") == 0);

        // ---- 7. 单日突增：中位数低、今天爆量（且没到后台上传阈值） ----
        Traffic.Report spike = report(new long[]{1 * MB, 1 * MB, 1 * MB, 1 * MB, 1 * MB, 1 * MB, 30 * MB},
                20 * MB, 0, 0, 8 * MB);
        Traffic.judge(spike, true, 10 * 60 * 1000L);
        eq("spike verdict", Traffic.SPIKE, spike.verdict);
        ok("spike 文案含今日", spike.verdictText().indexOf("今日") >= 0);
        eq("spike median", 1 * MB, spike.medianDaily());

        // ---- 8. 突增地板：日流量很小时不报（避免 3KB → 12KB 也报警） ----
        Traffic.Report tiny = report(new long[]{0, 0, 0, 0, 0, 0, 1024}, 1024, 0, 0, 0);
        Traffic.judge(tiny, true, 0);
        eq("tiny 不误报", Traffic.OK, tiny.verdict);

        // ---- 9. 不可用：绝不能用 0 冒充「没流量」 ----
        Traffic.Report dead = Traffic.unavailable("未授权「使用情况访问」");
        Traffic.judge(dead, true, 0);
        is("unavailable", dead.available, false);
        eq("unavailable verdict", Traffic.UNAVAILABLE, dead.verdict);
        ok("unavailable json 含 available:false", dead.toJson().indexOf("\"available\":false") >= 0);
        ok("unavailable 详情含原因", dead.toText().indexOf("未授权") > 0);

        // ---- 10. judge 可重复调用（evidence 先清空，不累积） ----
        int before = normal.evidence.size();
        Traffic.judge(normal, true, 60 * 60 * 1000L);
        eq("judge 幂等", before, normal.evidence.size());

        // ---- 11. 中位数 ----
        eq("median 奇数", 3L, Traffic.median(new long[]{5, 1, 3}));
        eq("median 偶数", 2L, Traffic.median(new long[]{1, 2, 3, 4}));
        eq("median 含零", 0L, Traffic.median(new long[]{0, 0, 0, 0, 0, 0, 94 * MB}));
        eq("median 空", 0L, Traffic.median(new long[0]));
        eq("median null", 0L, Traffic.median(null));

        // ---- 12. JSON：键名、数值格式、转义、括号配平 ----
        String js = up.toJson();
        ok("json 有 verdict", js.indexOf("\"verdict\":\"background_upload\"") > 0);
        ok("json 有 fg_bg_split", js.indexOf("\"fg_bg_split\":true") > 0);
        ok("json bg_share 三位小数", js.indexOf("\"bg_share\":0.") > 0);
        ok("json 有 daily_total", js.indexOf("\"daily_total\":[") > 0);
        ok("json 引号配平", count(js, '"') % 2 == 0);
        ok("json 花括号配平", count(js, '{') == count(js, '}'));
        ok("json 方括号配平", count(js, '[') == count(js, ']'));

        Traffic.Report esc = Traffic.fromSamples(flat, 7);
        esc.evidence.add("含\"引号\"与\\反斜杠");
        String es = esc.toJson();
        ok("json 转义引号", es.indexOf("\\\"引号\\\"") > 0);
        ok("json 转义反斜杠", es.indexOf("\\\\反斜杠") > 0);

        // ---- 13. 与 AppRecord 的接线：JSON 里必须有 net / activity 两个键 ----
        AppRecord ar = new AppRecord();
        ar.pkg = "com.demo.app";
        ar.net = up;
        String aj = ar.toJson(null);
        ok("app json 含 net", aj.indexOf("\"net\":{\"window_days\":7") > 0);
        ok("app json activity 为 null", aj.indexOf("\"activity\":null") > 0);
        ok("app json 含 internet_permission", aj.indexOf("\"internet_permission\":false") > 0);
        ok("app json 花括号配平", count(aj, '{') == count(aj, '}'));
        ok("summary 带流量片", ar.summary().indexOf("↑") > 0);
        ok("详情带流量段", ar.toDetailText().indexOf("【流量】") > 0);

        // ---- 14. shared uid：copy() 必须与源对象互不影响（否则后一个包的判定会覆盖前一个） ----
        Traffic.Report src = report(new long[]{1 * MB, 1 * MB, 1 * MB, 1 * MB, 1 * MB, 1 * MB, 1 * MB},
                2 * MB, 1 * MB, 1 * MB, 0);
        Traffic.Report a1 = src.copy();
        Traffic.Report a2 = src.copy();
        Traffic.judge(a1, false, 0);
        Traffic.judge(a2, true, 0);
        eq("copy 判定互不影响 1", Traffic.NO_INTERNET, a1.verdict);
        ok("copy 判定互不影响 2", !Traffic.NO_INTERNET.equals(a2.verdict));
        ok("copy daily_total 独立", a1.dailyTotal != a2.dailyTotal);
        eq("copy 总量一致", src.total(), a1.total());

        System.out.println(failed == 0 ? "ALL PASS" : ("FAILED " + failed));
        if (failed != 0) {
            System.exit(1);
        }
    }

    /** 造一份报告：daily 是逐日总量；字节按「前台/后台」两桶摊在今天。 */
    private static Traffic.Report report(long[] daily, long fgRx, long fgTx, long bgRx, long bgTx) {
        List<Traffic.Sample> s = new ArrayList<Traffic.Sample>();
        s.add(new Traffic.Sample(true, true, daily.length - 1, fgRx, fgTx));
        if (bgRx > 0 || bgTx > 0) {
            s.add(new Traffic.Sample(true, false, daily.length - 1, bgRx, bgTx));
        }
        Traffic.Report r = Traffic.fromSamples(s, daily.length);
        // 覆盖按天分布：这几个用例要的是「中位数」，不是真实分桶
        r.dailyTotal = daily;
        return r;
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

    private static void is(String name, boolean want, boolean got) {
        if (want != got) {
            bad(name + "：want=" + want + " got=" + got);
        }
    }

    private static void ok(String name, boolean cond) {
        if (!cond) {
            bad(name);
        }
    }

    private static void near(String name, double want, double got) {
        if (Math.abs(want - got) > 1e-9) {
            bad(name + "：want=" + want + " got=" + got);
        }
    }

    private static void bad(String msg) {
        failed++;
        System.out.println("  FAIL " + msg);
    }
}
