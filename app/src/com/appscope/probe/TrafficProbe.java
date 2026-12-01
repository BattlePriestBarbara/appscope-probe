package com.appscope.probe;

import android.app.usage.NetworkStats;
import android.app.usage.NetworkStatsManager;
import android.content.Context;
import android.net.ConnectivityManager;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 读 NetworkStatsManager，把近 N 天的字节桶按 uid 汇总成 {@link Traffic.Report}。
 *
 * 唯一碰 android.app.usage 的地方（Traffic 本身不依赖 Android，方便桌面单测）。
 *
 * 四个刻意的取舍：
 *   1. 每种网络类型只调两次：queryDetails 拿「总量」，queryDetailsForUidTagState 拿
 *      「前台量」，后台 = 总量 - 前台量。在内存里按 uid 分组，而不是逐包查
 *      （逐包查是几百次 binder 往返，还会同时持有几百个句柄）。
 *   2. 为什么不用 Bucket.STATE_BACKGROUND：它**不在公开 SDK 里**（android.jar API 34
 *      只有 STATE_ALL/STATE_DEFAULT/STATE_FOREGROUND）。所以只依赖公开常量，
 *      宁可多做一次查询，也不写一个私有常量值去猜。
 *   3. 每个 NetworkStats 都必须 close()：它是 AutoCloseable，不关会把 binder fd 耗尽，
 *      表现为「扫两次之后查询全失败」。
 *   4. 移动网络在 Android 10+ 常常拿不到 subscriberId（getSubscriberId 对普通应用返回
 *      null），部分 ROM 会抛 SecurityException —— 这时降级成「只统计 Wi-Fi」并写明原因，
 *      绝不用 0 冒充「没流量」。
 */
public final class TrafficProbe {

    private static final long DAY_MS = 24L * 3600L * 1000L;

    /** 一次采集的结果：按 uid 的报告 + 这次到底能不能用。 */
    public static class Snapshot {
        public boolean available;
        public String reason = "";
        /** 移动网络是否读到（false = 只统计了 Wi-Fi，UI 要说明）。 */
        public boolean mobileReadable = true;
        /** 是否成功读到前台桶（false = 只有总量，前后台拆分不可用）。 */
        public boolean fgSplitReadable;
        public long ms;
        public long startMs;
        public long endMs;
        public final Map<Integer, Traffic.Report> byUid = new HashMap<Integer, Traffic.Report>();
    }

    /** 每个 (uid, 天) 的累计器。 */
    private static final class DayAcc {
        long rx;
        long tx;
        long fgRx;
        long fgTx;
    }

    private TrafficProbe() {
    }

    public static Snapshot collect(Context ctx, int windowDays, long endMs) {
        Snapshot snap = new Snapshot();
        long t0 = System.currentTimeMillis();
        int days = Math.max(1, windowDays);
        snap.endMs = endMs;
        snap.startMs = endMs - days * DAY_MS;
        try {
            if (!Scanner.hasUsageAccess(ctx)) {
                snap.reason = "未授权「使用情况访问」";
                snap.ms = System.currentTimeMillis() - t0;
                return snap;
            }
            NetworkStatsManager nsm =
                    (NetworkStatsManager) ctx.getSystemService(Context.NETWORK_STATS_SERVICE);
            if (nsm == null) {
                snap.reason = "本机没有 NETWORK_STATS_SERVICE";
                snap.ms = System.currentTimeMillis() - t0;
                return snap;
            }
            Map<Integer, DayAcc[]> wifi = new HashMap<Integer, DayAcc[]>();
            Map<Integer, DayAcc[]> mobile = new HashMap<Integer, DayAcc[]>();

            boolean wifiTotal = read(nsm, ConnectivityManager.TYPE_WIFI, days, snap, wifi, false);
            boolean wifiFg = wifiTotal && read(nsm, ConnectivityManager.TYPE_WIFI, days, snap, wifi, true);
            boolean mobileTotal = read(nsm, ConnectivityManager.TYPE_MOBILE, days, snap, mobile, false);
            boolean mobileFg = mobileTotal && read(nsm, ConnectivityManager.TYPE_MOBILE, days, snap, mobile, true);
            snap.mobileReadable = mobileTotal;
            snap.fgSplitReadable = wifiFg || mobileFg;

            if (!wifiTotal && !mobileTotal) {
                snap.reason = "查询被系统拒绝（常见于定制 ROM 的网络统计限制）";
                snap.ms = System.currentTimeMillis() - t0;
                return snap;
            }
            Map<Integer, List<Traffic.Sample>> samples = new HashMap<Integer, List<Traffic.Sample>>();
            flatten(wifi, true, days, snap.fgSplitReadable, samples);
            flatten(mobile, false, days, snap.fgSplitReadable, samples);
            for (Map.Entry<Integer, List<Traffic.Sample>> e : samples.entrySet()) {
                snap.byUid.put(e.getKey(),
                        Traffic.fromSamples(e.getValue(), days, snap.fgSplitReadable));
            }
            snap.available = true;
            if (!mobileTotal) {
                snap.reason = "移动网络统计不可读（subscriberId 受限），只统计了 Wi-Fi";
            } else if (!wifiTotal) {
                snap.reason = "Wi-Fi 统计不可读，只统计了移动网络";
            } else if (!snap.fgSplitReadable) {
                snap.reason = "未读到前台桶，只有总量（前后台拆分不可用）";
            }
        } catch (Throwable t) {
            snap.available = false;
            snap.reason = t.getClass().getSimpleName() + ": " + t.getMessage();
        }
        snap.ms = System.currentTimeMillis() - t0;
        return snap;
    }

    /**
     * 把 (uid, 天) 累计器摊成 Traffic.Sample 列表。
     *
     * 后台量 = 总量 − 前台量。读不到前台桶时（splitReadable=false）全部按前台记：
     * 这样「总量」永远正确，只是不声称自己知道后台占比 —— 宁可少说，不要说错。
     */
    private static void flatten(Map<Integer, DayAcc[]> acc, boolean wifi, int days,
                                boolean splitReadable, Map<Integer, List<Traffic.Sample>> out) {
        for (Map.Entry<Integer, DayAcc[]> e : acc.entrySet()) {
            List<Traffic.Sample> list = out.get(e.getKey());
            if (list == null) {
                list = new ArrayList<Traffic.Sample>();
                out.put(e.getKey(), list);
            }
            DayAcc[] arr = e.getValue();
            for (int d = 0; d < arr.length && d < days; d++) {
                DayAcc a = arr[d];
                if (a == null) {
                    continue;
                }
                if (!splitReadable) {
                    if (a.rx > 0 || a.tx > 0) {
                        list.add(new Traffic.Sample(wifi, true, d, a.rx, a.tx));
                    }
                    continue;
                }
                if (a.fgRx > 0 || a.fgTx > 0) {
                    list.add(new Traffic.Sample(wifi, true, d, a.fgRx, a.fgTx));
                }
                long bgRx = Math.max(0, a.rx - a.fgRx);
                long bgTx = Math.max(0, a.tx - a.fgTx);
                if (bgRx > 0 || bgTx > 0) {
                    list.add(new Traffic.Sample(wifi, false, d, bgRx, bgTx));
                }
            }
        }
    }

    /**
     * 读一种网络类型的一份桶。返回 false = 这次查询抛异常（调用方据此降级）。
     *
     * @param foregroundOnly true 时只读前台桶（STATE_FOREGROUND），用于「总量 − 前台 = 后台」
     */
    private static boolean read(NetworkStatsManager nsm, int netType, int days, Snapshot snap,
                                Map<Integer, DayAcc[]> acc, boolean foregroundOnly) {
        NetworkStats stats = null;
        try {
            if (foregroundOnly) {
                stats = nsm.queryDetailsForUidTagState(netType, null, snap.startMs, snap.endMs,
                        NetworkStats.Bucket.UID_ALL, NetworkStats.Bucket.TAG_NONE,
                        NetworkStats.Bucket.STATE_FOREGROUND);
            } else {
                stats = nsm.queryDetails(netType, null, snap.startMs, snap.endMs);
            }
            if (stats == null) {
                return true;
            }
            NetworkStats.Bucket b = new NetworkStats.Bucket();
            while (stats.hasNextBucket()) {
                if (!stats.getNextBucket(b)) {
                    break;
                }
                int uid = b.getUid();
                // UID_ALL / UID_REMOVED / UID_TETHERING 是负数常量，不是真实应用
                if (uid < 0) {
                    continue;
                }
                long rx = b.getRxBytes();
                long tx = b.getTxBytes();
                if (rx <= 0 && tx <= 0) {
                    continue;
                }
                int day = (int) ((b.getStartTimeStamp() - snap.startMs) / DAY_MS);
                if (day < 0) {
                    day = 0;
                } else if (day >= days) {
                    day = days - 1;
                }
                DayAcc[] arr = acc.get(uid);
                if (arr == null) {
                    arr = new DayAcc[days];
                    acc.put(uid, arr);
                }
                DayAcc a = arr[day];
                if (a == null) {
                    a = new DayAcc();
                    arr[day] = a;
                }
                if (foregroundOnly) {
                    a.fgRx += rx;
                    a.fgTx += tx;
                } else {
                    a.rx += rx;
                    a.tx += tx;
                }
            }
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            if (stats != null) {
                try {
                    stats.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }
}
