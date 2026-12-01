package com.appscope.probe;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 后台活动时间线：从 UsageEvents 里数出「它有没有在你不用它的时候动过」。
 *
 * 纯 Java（不 import android.*）：真正扫 UsageEvents 的部分在 TimelineProbe，
 * 这里只做状态机与计数，所以能在桌面上单测（test/TimelineTest.java）。
 *
 * 为什么这个数比「7 天前台时长」有用：
 *   fg_ms_7d 只说「用了多久」，说不了「你没用的时候它自己起来了没有」；
 *   background_resumes_7d 才是「灭屏或锁屏期间进入前台」的次数。
 *
 * 能证明什么 / 不能证明什么：
 *   能 —— 它在灭屏/锁屏期间进入过前台（这是系统记录的客观事件）；
 *   不能 —— 是谁把它拉起来的（推送？自启动？另一个应用？）。那要看 dumpsys alarm /
 *           jobscheduler，属于 L3（adb / root），不在本 APK 范围里。
 */
public final class Timeline {

    // 事件类型。故意用自己的一套常量，而不是直接暴露 UsageEvents.Event 的 int：
    // 这样本类不依赖 Android，框架那边新增/改名只影响 TimelineProbe 的映射函数。
    public static final int OTHER = 0;
    public static final int RESUMED = 1;
    public static final int PAUSED = 2;
    public static final int STOPPED = 3;
    public static final int SCREEN_ON = 4;
    public static final int SCREEN_OFF = 5;
    public static final int KEYGUARD_ON = 6;
    public static final int KEYGUARD_OFF = 7;
    public static final int FG_SERVICE_START = 8;
    public static final int FG_SERVICE_STOP = 9;
    public static final int DEVICE_STARTUP = 10;
    public static final int DEVICE_SHUTDOWN = 11;
    public static final int USER_INTERACTION = 12;

    public static final int DEFAULT_WINDOW_DAYS = 7;

    private Timeline() {
    }

    /** 单个包的事件聚合结果（也是导出 JSON 里的 activity 对象）。 */
    public static class Report {
        public boolean available = true;
        /** available=false 时说明原因（未授权 / ROM 不给 / 查询抛异常）。 */
        public String reason = "";
        public int windowDays = DEFAULT_WINDOW_DAYS;

        /** 7 天内进入前台次数（ACTIVITY_RESUMED）。 */
        public long resumes;
        /** 其中发生在灭屏或锁屏期间的次数 —— 本层最有信息量的一个数。 */
        public long bgResumes;
        /** 前台服务启动次数（FOREGROUND_SERVICE_START，API 29+ 才有该事件）。 */
        public long fgServices;
        /** 其中发生在灭屏/锁屏期间的次数。 */
        public long bgFgServices;

        public long lastEventTs;
        /** 如 "2026-01-01 03:12:44 ACTIVITY_RESUMED（灭屏/锁屏中）"。 */
        public String lastEvent = "";

        /** 列表用的一行摘要；没有可说的返回空串。 */
        public String line() {
            if (!available || resumes <= 0) {
                return "";
            }
            StringBuilder sb = new StringBuilder();
            sb.append("前台 ").append(resumes).append(" 次");
            if (bgResumes > 0) {
                sb.append(" · 灭屏拉起 ").append(bgResumes);
            }
            return sb.toString();
        }

        /** 详情页正文的一段。 */
        public String toText() {
            StringBuilder sb = new StringBuilder();
            sb.append("\n【后台活动】近 ").append(windowDays).append(" 天（UsageEvents，事件级）\n");
            if (!available) {
                sb.append("  不可用：").append(reason).append('\n');
                return sb.toString();
            }
            sb.append("  进入前台            ").append(resumes).append(" 次\n");
            sb.append("  灭屏/锁屏期间进入前台 ").append(bgResumes).append(" 次");
            if (bgResumes > 0) {
                sb.append("   ← 你不用它的时候它自己动过");
            }
            sb.append('\n');
            if (fgServices > 0) {
                sb.append("  前台服务启动        ").append(fgServices).append(" 次");
                if (bgFgServices > 0) {
                    sb.append("（其中灭屏期间 ").append(bgFgServices).append(" 次）");
                }
                sb.append('\n');
            }
            if (!lastEvent.isEmpty()) {
                sb.append("  最近事件            ").append(lastEvent).append('\n');
            }
            sb.append("  边界   能证明「它在你不用的时候动过」，不能证明「谁把它拉起来」\n");
            sb.append("         （后者要看 dumpsys alarm / jobscheduler，属 L3）\n");
            return sb.toString();
        }

        /** 单行 JSON 对象。 */
        public String toJson() {
            StringBuilder sb = new StringBuilder(256);
            sb.append('{');
            sb.append("\"window_days\":").append(windowDays).append(',');
            sb.append("\"available\":").append(available).append(',');
            sb.append("\"reason\":").append(JsonUtil.q(reason == null ? "" : reason)).append(',');
            sb.append("\"resumes_7d\":").append(resumes).append(',');
            sb.append("\"background_resumes_7d\":").append(bgResumes).append(',');
            sb.append("\"foreground_services_7d\":").append(fgServices).append(',');
            sb.append("\"background_foreground_services_7d\":").append(bgFgServices).append(',');
            sb.append("\"last_event_ts\":").append(lastEventTs).append(',');
            sb.append("\"last_event\":").append(JsonUtil.q(lastEvent)).append('}');
            return sb.toString();
        }

    }

    /** 构造「不可用」报告：resumes=0 但 available=false，UI 不显示成「从没活动」。 */
    public static Report unavailable(String why) {
        Report r = new Report();
        r.available = false;
        r.reason = why == null ? "" : why;
        return r;
    }

    /**
     * 单遍聚合器：喂事件、出结果。
     *
     * 刻意不保存事件列表 —— 7 天事件在重度使用的手机上是几万到十几万条，
     * 存下来要几 MB 且没有任何用途（导出的 schema 默认也不含逐条明细）。
     * 这里只维护「屏幕亮灭 / 锁屏」两个全局状态，逐个事件累加到对应包的计数器，
     * 内存只跟「有活动的包数」成正比。
     *
     * 要求：事件必须**按时间升序**喂进来（UsageEvents 天然如此），否则灭屏与
     * 前台事件的先后关系会算错。
     */
    public static class Aggregator {
        private final int days;
        private final Map<String, Report> byPkg = new LinkedHashMap<String, Report>();
        private boolean screenOff;
        private boolean locked;
        private long events;

        public Aggregator(int windowDays) {
            this.days = Math.max(1, windowDays);
        }

        /** 已扫过的事件条数（含屏幕/锁屏事件），写进导出的摘要里。 */
        public long eventCount() {
            return events;
        }

        public void accept(long ts, int type, String pkg) {
            if (type == OTHER) {
                return;
            }
            events++;

            // 1) 先更新全局状态：屏幕与锁屏是「背景条件」，不属于任何包。
            switch (type) {
                case SCREEN_OFF:
                    screenOff = true;
                    return;
                case SCREEN_ON:
                    screenOff = false;
                    return;
                case KEYGUARD_ON:
                    locked = true;
                    return;
                case KEYGUARD_OFF:
                    locked = false;
                    return;
                case DEVICE_SHUTDOWN:
                    // 关机到开机之间：等同于全黑 + 锁屏，避免把这段时间的前台事件算成「用户在用」
                    screenOff = true;
                    locked = true;
                    return;
                case DEVICE_STARTUP:
                    screenOff = false;
                    locked = false;
                    return;
                default:
                    break;
            }

            if (pkg == null || pkg.isEmpty()) {
                return;
            }
            Report rep = byPkg.get(pkg);
            if (rep == null) {
                rep = new Report();
                rep.windowDays = days;
                byPkg.put(pkg, rep);
            }
            boolean background = screenOff || locked;
            if (type == RESUMED) {
                rep.resumes++;
                if (background) {
                    rep.bgResumes++;
                }
            } else if (type == FG_SERVICE_START) {
                rep.fgServices++;
                if (background) {
                    rep.bgFgServices++;
                }
            }
            if (ts >= rep.lastEventTs) {
                rep.lastEventTs = ts;
                rep.lastEvent = JsonUtil.ts(ts) + " " + typeName(type)
                        + (background ? "（灭屏/锁屏中）" : "");
            }
        }

        public Map<String, Report> byPkg() {
            return byPkg;
        }
    }

    /** 事件类型名，写进 last_event / 详情页，便于人工对照 AOSP 文档。 */
    public static String typeName(int type) {
        switch (type) {
            case RESUMED:
                return "ACTIVITY_RESUMED";
            case PAUSED:
                return "ACTIVITY_PAUSED";
            case STOPPED:
                return "ACTIVITY_STOPPED";
            case SCREEN_ON:
                return "SCREEN_INTERACTIVE";
            case SCREEN_OFF:
                return "SCREEN_NON_INTERACTIVE";
            case KEYGUARD_ON:
                return "KEYGUARD_SHOWN";
            case KEYGUARD_OFF:
                return "KEYGUARD_HIDDEN";
            case FG_SERVICE_START:
                return "FOREGROUND_SERVICE_START";
            case FG_SERVICE_STOP:
                return "FOREGROUND_SERVICE_STOP";
            case DEVICE_STARTUP:
                return "DEVICE_STARTUP";
            case DEVICE_SHUTDOWN:
                return "DEVICE_SHUTDOWN";
            case USER_INTERACTION:
                return "USER_INTERACTION";
            default:
                return "OTHER";
        }
    }
}
