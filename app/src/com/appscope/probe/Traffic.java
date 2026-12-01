package com.appscope.probe;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * 按 uid 的流量聚合 + 「算不算异常」的判定。
 *
 * 纯 Java（不 import android.*）：真正读 NetworkStatsManager 的部分在 TrafficProbe，
 * 这里只做加法与阈值判断，所以能在桌面上用 test/TrafficTest.java 直接验证规则，
 * 不用装模拟器、不用连真机 —— 与 DexSurface / Packers 同一套办法。
 *
 * 一条边界写在最前面，免得被误读：这里是**字节数**，不是连接记录。
 * 「它传了多少、什么时候传（前台还是后台、Wi-Fi 还是蜂窝）」有答案；
 * 「传给谁」没有 —— 那需要 VpnService 接管全机流量（见 docs/observability.md）。
 */
public final class Traffic {

    // ---------------------------------------------------------------- 阈值
    //
    // 全部集中在这里，不散落在判定逻辑里：改阈值只改一行，单测也能把行为钉住。
    // 这些数不是「科学常数」，是让「可疑」有个可讨论的起点，宁可漏报也不要把正常应用全标红。

    /** 后台字节占该包总流量的比例，超过它才算「后台为主」。 */
    public static final double BG_SHARE_SUSPECT = 0.70;
    /** 上传占「上传+下载」的比例：下载是消费，大比例上传才像「往外送」。 */
    public static final double TX_SHARE_SUSPECT = 0.50;
    /** 后台上行速度（按天摊），超过它算「后台在持续上传」。 */
    public static final long BG_TX_PER_DAY_SUSPECT = 10L * 1024 * 1024;
    /** 今日流量超过「7 天日流量中位数 × 倍数」才算突增。 */
    public static final double SPIKE_FACTOR = 3.0;
    /** 突增的绝对地板：日流量不到这个数就不值得报，避免「从 3 KB 涨到 12 KB」也报警。 */
    public static final long SPIKE_FLOOR = 20L * 1024 * 1024;

    public static final int DEFAULT_WINDOW_DAYS = 7;

    /** 判定结果：只用枚举，不给「风险分」—— 分数无法反驳，结论可以。 */
    public static final String OK = "ok";
    public static final String SPIKE = "traffic_spike";
    public static final String BG_UPLOAD = "background_upload";
    public static final String NO_INTERNET = "no_internet_permission";
    public static final String UNAVAILABLE = "unavailable";

    private Traffic() {
    }

    /**
     * 一个网络统计桶。TrafficProbe 从 NetworkStats.Bucket 搬过来，本类只认这 5 个字段，
     * 所以单测可以随便造假数据。
     */
    public static class Sample {
        /** true = Wi-Fi；false = 移动网络。分开记是因为「后台走蜂窝」比「后台走 Wi-Fi」严重得多。 */
        public final boolean wifi;
        /** true = 应用在前台时产生的字节；false = 后台。来源 Bucket.getState()。 */
        public final boolean foreground;
        /** 0 = 窗口最早一天，windowDays-1 = 今天。用于算日流量中位数。 */
        public final int dayIndex;
        public final long rx;
        public final long tx;

        public Sample(boolean wifi, boolean foreground, int dayIndex, long rx, long tx) {
            this.wifi = wifi;
            this.foreground = foreground;
            this.dayIndex = dayIndex;
            this.rx = rx;
            this.tx = tx;
        }
    }

    /** 单个 uid 的流量报告（也是导出 JSON 里的 net 对象）。 */
    public static class Report {
        public boolean available = true;
        /** available=false 时说明原因：未授权 / ROM 不给 / 查询抛异常。绝不写 0 冒充「没流量」。 */
        public String reason = "";
        public int windowDays = DEFAULT_WINDOW_DAYS;

        public long wifiRx;
        public long wifiTx;
        public long mobileRx;
        public long mobileTx;

        /** 前台 / 后台拆分（只在 ROM 提供分状态桶时才可信，见 split）。 */
        public long fgRx;
        public long fgTx;
        public long bgRx;
        public long bgTx;
        /** ROM 是否给出了 STATE_FOREGROUND / STATE_BACKGROUND 拆分。false 时 fg 记全部、bg 记 0。 */
        public boolean split = true;

        /** 按天的总流量（双向），长度 = windowDays，最后一位是今天。 */
        public long[] dailyTotal = new long[0];

        public String verdict = OK;
        /** 判定依据：写具体数字，方便人工复核（也方便下游直接引用）。 */
        public final List<String> evidence = new ArrayList<String>();

        public long rx() {
            return wifiRx + mobileRx;
        }

        public long tx() {
            return wifiTx + mobileTx;
        }

        public long total() {
            return rx() + tx();
        }

        public long fg() {
            return fgRx + fgTx;
        }

        public long bg() {
            return bgRx + bgTx;
        }

        public double bgShare() {
            long t = total();
            return t <= 0 ? 0.0 : (double) bg() / t;
        }

        public double txShare() {
            long t = total();
            return t <= 0 ? 0.0 : (double) tx() / t;
        }

        /** 今日总流量（dailyTotal 的最后一位）。 */
        public long todayTotal() {
            return dailyTotal.length == 0 ? 0 : dailyTotal[dailyTotal.length - 1];
        }

        /** 日流量中位数：用中位数而不是均值，单日暴涨不会污染基线。 */
        public long medianDaily() {
            return median(dailyTotal);
        }

        /** 列表/详情用的一行摘要。 */
        public String line() {
            if (!available) {
                return "流量不可用";
            }
            if (total() <= 0) {
                return windowDays + "d 无流量";
            }
            StringBuilder sb = new StringBuilder();
            sb.append('↑').append(JsonUtil.humanBytes(tx()));
            sb.append(" ↓").append(JsonUtil.humanBytes(rx()));
            sb.append('/').append(windowDays).append('d');
            if (split) {
                sb.append(" · 后台 ").append(pct(bgShare()));
            }
            return sb.toString();
        }

        /** 一句话结论（进 risks 用）。ok 返回空串，调用方据此决定要不要加风险行。 */
        public String verdictText() {
            if (!available) {
                return "流量不可用：" + reason;
            }
            if (NO_INTERNET.equals(verdict)) {
                return "无 INTERNET 权限却观测到 " + JsonUtil.humanBytes(total())
                        + " 流量：共享 uid / 系统代理 / 统计口径，三者之一";
            }
            if (BG_UPLOAD.equals(verdict)) {
                return "后台上行 " + JsonUtil.humanBytes(bgTx / Math.max(1, windowDays)) + "/天（占 "
                        + pct(bgShare()) + "，上传占比 " + pct(txShare()) + "）";
            }
            if (SPIKE.equals(verdict)) {
                return "今日 " + JsonUtil.humanBytes(todayTotal()) + "，7d 日流量中位数仅 "
                        + JsonUtil.humanBytes(medianDaily());
            }
            return "";
        }

        /** 详情页正文的一段（纯文本，等宽字体直接显示）。 */
        public String toText() {
            StringBuilder sb = new StringBuilder();
            sb.append("\n【流量】近 ").append(windowDays).append(" 天（NetworkStatsManager）\n");
            if (!available) {
                sb.append("  不可用：").append(reason).append('\n');
                sb.append("  注意：这不是「没流量」，是本机/授权不允许读取\n");
                return sb.toString();
            }
            if (total() <= 0) {
                sb.append("  未观测到流量（也可能该 uid 不产生流量统计）\n");
                return sb.toString();
            }
            sb.append("  Wi-Fi  ↓").append(JsonUtil.humanBytes(wifiRx))
                    .append("  ↑").append(JsonUtil.humanBytes(wifiTx)).append('\n');
            sb.append("  移动   ↓").append(JsonUtil.humanBytes(mobileRx))
                    .append("  ↑").append(JsonUtil.humanBytes(mobileTx)).append('\n');
            if (split) {
                sb.append("  前台   ↓").append(JsonUtil.humanBytes(fgRx))
                        .append("  ↑").append(JsonUtil.humanBytes(fgTx)).append('\n');
                sb.append("  后台   ↓").append(JsonUtil.humanBytes(bgRx))
                        .append("  ↑").append(JsonUtil.humanBytes(bgTx))
                        .append("   （占 ").append(pct(bgShare())).append("）\n");
            } else {
                sb.append("  本机未提供前台/后台拆分（ROM 只给合并桶）\n");
            }
            sb.append("  判定   ").append(verdict).append('\n');
            for (String e : evidence) {
                sb.append("  · ").append(e).append('\n');
            }
            sb.append("  边界   数的是字节，不是连接；不知道它连了哪台服务器（那要 VPN 层）\n");
            return sb.toString();
        }

        /**
         * 复制一份（含 daily_total 数组）。
         *
         * 为什么要复制：同一个 shared uid 下的多个包会命中同一份统计数字，
         * 但 {@link Traffic#judge} 的 verdict/evidence 与「该包是否请求 INTERNET」有关。
         * 各自持有一份，才不会出现「后一个包把前一个包的判定覆盖掉」。
         */
        public Report copy() {
            Report r = new Report();
            r.available = available;
            r.reason = reason;
            r.windowDays = windowDays;
            r.wifiRx = wifiRx;
            r.wifiTx = wifiTx;
            r.mobileRx = mobileRx;
            r.mobileTx = mobileTx;
            r.fgRx = fgRx;
            r.fgTx = fgTx;
            r.bgRx = bgRx;
            r.bgTx = bgTx;
            r.split = split;
            r.dailyTotal = dailyTotal == null ? new long[0]
                    : Arrays.copyOf(dailyTotal, dailyTotal.length);
            r.verdict = verdict;
            r.evidence.addAll(evidence);
            return r;
        }

        /** 单行 JSON 对象（与 call_surface 同一风格，不含换行）。 */
        public String toJson() {
            StringBuilder sb = new StringBuilder(512);
            sb.append('{');
            sb.append("\"window_days\":").append(windowDays).append(',');
            sb.append("\"available\":").append(available).append(',');
            sb.append("\"reason\":").append(JsonUtil.q(reason == null ? "" : reason)).append(',');
            sb.append("\"wifi\":{\"rx\":").append(wifiRx).append(",\"tx\":").append(wifiTx).append("},");
            sb.append("\"mobile\":{\"rx\":").append(mobileRx).append(",\"tx\":").append(mobileTx).append("},");
            sb.append("\"fg\":{\"rx\":").append(fgRx).append(",\"tx\":").append(fgTx).append("},");
            sb.append("\"bg\":{\"rx\":").append(bgRx).append(",\"tx\":").append(bgTx).append("},");
            sb.append("\"fg_bg_split\":").append(split).append(',');
            sb.append("\"bg_share\":").append(ratio(bgShare())).append(',');
            sb.append("\"tx_share\":").append(ratio(txShare())).append(',');
            sb.append("\"daily_total\":[");
            for (int i = 0; i < dailyTotal.length; i++) {
                if (i > 0) {
                    sb.append(',');
                }
                sb.append(dailyTotal[i]);
            }
            sb.append("],");
            sb.append("\"verdict\":").append(JsonUtil.q(verdict)).append(',');
            sb.append("\"evidence\":[").append(joinQ(evidence)).append("]}");
            return sb.toString();
        }

    }

    /** 构造一个「不可用」报告：所有字节为 0，但 available=false，UI 必须显示原因而不是 0。 */
    public static Report unavailable(String why) {
        Report r = new Report();
        r.available = false;
        r.reason = why == null ? "" : why;
        r.verdict = UNAVAILABLE;
        return r;
    }

    /** 把桶按 uid 汇总成一份报告（纯加法）。等价于 splitCapable=false。 */
    public static Report fromSamples(List<Sample> samples, int windowDays) {
        return fromSamples(samples, windowDays, false);
    }

    /**
     * 把桶按 uid 汇总成一份报告（纯加法）。
     *
     * @param splitCapable 调用方是否真的读到了「前台桶」。true 时即使后台量为 0，也认为
     *                     「前后台拆分可用」—— 后台 0 是结论，不是缺数据。
     */
    public static Report fromSamples(List<Sample> samples, int windowDays, boolean splitCapable) {
        int days = Math.max(1, windowDays);
        Report r = new Report();
        r.windowDays = days;
        r.dailyTotal = new long[days];
        r.split = splitCapable;
        if (samples == null) {
            return r;
        }
        for (Sample s : samples) {
            if (s == null) {
                continue;
            }
            if (s.wifi) {
                r.wifiRx += s.rx;
                r.wifiTx += s.tx;
            } else {
                r.mobileRx += s.rx;
                r.mobileTx += s.tx;
            }
            if (s.foreground) {
                r.fgRx += s.rx;
                r.fgTx += s.tx;
            } else {
                r.bgRx += s.rx;
                r.bgTx += s.tx;
                r.split = true;
            }
            if (s.dayIndex >= 0 && s.dayIndex < days) {
                r.dailyTotal[s.dayIndex] += s.rx + s.tx;
            }
        }
        // 只有真的出现过「后台桶」才算有拆分能力：全零流量时保持 split=false，
        // 免得「前台 0 / 后台 0」被读成「从不在前台用网」。
        return r;
    }

    /**
     * 判定：把数字翻译成一句可辩护的话。
     *
     * @param r            该 uid 的报告（就地写入 verdict / evidence）
     * @param internetPerm 该包是否在清单里请求了 INTERNET
     * @param fgMs7d       近 7 天前台时长，用来算「后台每分钟字节」这种密度指标
     */
    public static void judge(Report r, boolean internetPerm, long fgMs7d) {
        if (r == null) {
            return;
        }
        r.evidence.clear();
        if (!r.available) {
            r.verdict = UNAVAILABLE;
            return;
        }
        long total = r.total();
        if (total <= 0) {
            r.verdict = OK;
            return;
        }

        // 1) 最硬的一条：清单里没有 INTERNET，却有字节数。三者必居其一，必须人工判。
        if (!internetPerm) {
            r.verdict = NO_INTERNET;
            r.evidence.add("清单未请求 INTERNET 却有 " + JsonUtil.humanBytes(total) + " 流量");
            r.evidence.add("可能来源：与其他包共享 uid / 系统代理由他人转发 / ROM 统计口径");
            return;
        }

        long days = Math.max(1, r.windowDays);
        long bgTxPerDay = r.bgTx / days;
        double bgShare = r.bgShare();
        double txShare = r.txShare();
        long median = r.medianDaily();
        long today = r.todayTotal();
        long fgMin = Math.max(1, fgMs7d / 60000L);
        long bgPerFgMin = r.bg() / fgMin;

        boolean bgUpload = bgTxPerDay >= BG_TX_PER_DAY_SUSPECT
                && bgShare >= BG_SHARE_SUSPECT
                && txShare >= TX_SHARE_SUSPECT;
        boolean spike = today >= SPIKE_FLOOR && today > (long) (SPIKE_FACTOR * Math.max(median, 1L));

        // 2) 优先级：后台持续上传 > 单日突增 > 正常。多条命中时证据全列，结论取最严重的那条。
        if (bgUpload) {
            r.verdict = BG_UPLOAD;
        } else if (spike) {
            r.verdict = SPIKE;
        } else {
            r.verdict = OK;
        }

        if (r.split) {
            r.evidence.add("后台上行 " + JsonUtil.humanBytes(bgTxPerDay) + "/天，占该包流量 " + pct(bgShare));
            r.evidence.add("上传占比 " + pct(txShare) + "（下载是消费，大比例上传更像往外送）");
            if (bgPerFgMin > 0) {
                r.evidence.add("后台密度 " + JsonUtil.humanBytes(bgPerFgMin) + "/分钟前台时长");
            }
        } else {
            r.evidence.add("本机未提供前台/后台拆分，只做了突增判定");
        }
        r.evidence.add("今日 " + JsonUtil.humanBytes(today) + "，日流量中位数 " + JsonUtil.humanBytes(median));
        if (spike && !bgUpload) {
            r.evidence.add("突增：" + JsonUtil.humanBytes(today) + " > "
                    + String.format(Locale.US, "%.1f", SPIKE_FACTOR) + " × 中位数");
        }
        if (r.split && r.bgTx > 0 && (r.mobileRx + r.mobileTx) > 0) {
            r.evidence.add("移动网络合计 " + JsonUtil.humanBytes(r.mobileRx + r.mobileTx)
                    + "：蜂窝上的后台流量比 Wi-Fi 更值得看");
        }
    }

    /** 中位数：空数组返回 0；偶数长度取中间两个的平均。 */
    public static long median(long[] v) {
        if (v == null || v.length == 0) {
            return 0;
        }
        long[] copy = Arrays.copyOf(v, v.length);
        Arrays.sort(copy);
        int n = copy.length;
        if (n % 2 == 1) {
            return copy[n / 2];
        }
        return (copy[n / 2 - 1] + copy[n / 2]) / 2;
    }

    private static String pct(double v) {
        return Math.round(v * 100) + "%";
    }

    /** 比率固定 3 位小数：JSON 里别出现 0.6999999999999998 这种数。 */
    private static String ratio(double v) {
        return String.format(Locale.US, "%.3f", v);
    }

    private static String joinQ(List<String> items) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(JsonUtil.q(items.get(i)));
        }
        return sb.toString();
    }
}
