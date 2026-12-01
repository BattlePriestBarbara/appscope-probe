package com.appscope.probe;

import android.app.usage.UsageEvents;
import android.app.usage.UsageStatsManager;
import android.content.Context;

import java.util.HashMap;
import java.util.Map;

/**
 * 扫一次 UsageEvents，交给 {@link Timeline.Aggregator} 做单遍聚合。
 *
 * 唯一碰 UsageEvents 的地方（Timeline 本身不依赖 Android，方便桌面单测）。
 *
 * 两个要点：
 *   1. 只调**一次** queryEvents（7 天窗口），不逐包查 —— 和「一次 ZipFile 遍历」同一思路；
 *   2. 事件不落地保存：几十万条事件只喂给聚合器，内存只跟「有活动的包数」成正比。
 */
public final class TimelineProbe {

    private static final long DAY_MS = 24L * 3600L * 1000L;

    /** 一次采集的结果。 */
    public static class Snapshot {
        public boolean available;
        public String reason = "";
        public long ms;
        /** 扫过的事件条数（含屏幕/锁屏事件），导出摘要里用。 */
        public long eventCount;
        public final Map<String, Timeline.Report> byPkg = new HashMap<String, Timeline.Report>();
    }

    private TimelineProbe() {
    }

    public static Snapshot collect(Context ctx, int windowDays, long endMs) {
        Snapshot snap = new Snapshot();
        long t0 = System.currentTimeMillis();
        int days = Math.max(1, windowDays);
        long start = endMs - days * DAY_MS;
        try {
            if (!Scanner.hasUsageAccess(ctx)) {
                snap.reason = "未授权「使用情况访问」";
                snap.ms = System.currentTimeMillis() - t0;
                return snap;
            }
            UsageStatsManager usm = (UsageStatsManager) ctx.getSystemService(Context.USAGE_STATS_SERVICE);
            if (usm == null) {
                snap.reason = "本机没有 USAGE_STATS_SERVICE";
                snap.ms = System.currentTimeMillis() - t0;
                return snap;
            }
            UsageEvents events = usm.queryEvents(start, endMs);
            if (events == null) {
                snap.reason = "queryEvents 返回 null（ROM 限制）";
                snap.ms = System.currentTimeMillis() - t0;
                return snap;
            }
            Timeline.Aggregator agg = new Timeline.Aggregator(days);
            // 复用同一个 Event 对象：getNextEvent 每次都覆盖它，不会累积内存
            UsageEvents.Event e = new UsageEvents.Event();
            while (events.hasNextEvent()) {
                if (!events.getNextEvent(e)) {
                    break;
                }
                agg.accept(e.getTimeStamp(), map(e.getEventType()), e.getPackageName());
            }
            snap.byPkg.putAll(agg.byPkg());
            snap.eventCount = agg.eventCount();
            snap.available = true;
        } catch (Throwable t) {
            snap.available = false;
            snap.reason = t.getClass().getSimpleName() + ": " + t.getMessage();
        }
        snap.ms = System.currentTimeMillis() - t0;
        return snap;
    }

    /**
     * 框架事件常量 → Timeline 自己的常量。
     *
     * 注意 ACTIVITY_RESUMED 与已废弃的 MOVE_TO_FOREGROUND 是同一个值（1），
     * 所以 switch 里只能出现其中一个，否则 javac 报「重复的 case 标签」。
     */
    private static int map(int fw) {
        switch (fw) {
            case UsageEvents.Event.ACTIVITY_RESUMED:
                return Timeline.RESUMED;
            case UsageEvents.Event.ACTIVITY_PAUSED:
                return Timeline.PAUSED;
            case UsageEvents.Event.ACTIVITY_STOPPED:
                return Timeline.STOPPED;
            case UsageEvents.Event.SCREEN_INTERACTIVE:
                return Timeline.SCREEN_ON;
            case UsageEvents.Event.SCREEN_NON_INTERACTIVE:
                return Timeline.SCREEN_OFF;
            case UsageEvents.Event.KEYGUARD_SHOWN:
                return Timeline.KEYGUARD_ON;
            case UsageEvents.Event.KEYGUARD_HIDDEN:
                return Timeline.KEYGUARD_OFF;
            case UsageEvents.Event.FOREGROUND_SERVICE_START:
                return Timeline.FG_SERVICE_START;
            case UsageEvents.Event.FOREGROUND_SERVICE_STOP:
                return Timeline.FG_SERVICE_STOP;
            case UsageEvents.Event.DEVICE_STARTUP:
                return Timeline.DEVICE_STARTUP;
            case UsageEvents.Event.DEVICE_SHUTDOWN:
                return Timeline.DEVICE_SHUTDOWN;
            case UsageEvents.Event.USER_INTERACTION:
                return Timeline.USER_INTERACTION;
            default:
                return Timeline.OTHER;
        }
    }
}
