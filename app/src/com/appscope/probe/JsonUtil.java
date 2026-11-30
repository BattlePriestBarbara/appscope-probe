package com.appscope.probe;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * 小工具：JSON 转义、SHA-256、字节数与时戳格式化。
 *
 * 不引第三方库（org.json 虽然系统自带，但手写一个 escaper 只有十几行，
 * 且能保证输出稳定、可控，方便 host 侧 Python 直接 json.load）。
 */
public final class JsonUtil {

    private JsonUtil() {
    }

    /**
     * JSON 字符串转义。控制字符一律写成 U+00XX 形式的转义序列，
     * 避免下游解析器分歧。
     *
     * 注意：本行注释里不能出现「反斜杠 + u」的字面组合 —— Java 会把注释里的
     * 这种组合也当 Unicode 转义解析，直接编译失败（javac: 非法的 Unicode 转义）。
     */
    public static String esc(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format(Locale.US, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    /** JSON 值：自动加引号并转义。 */
    public static String q(String s) {
        return '"' + esc(s) + '"';
    }

    public static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return hex(md.digest(data));
        } catch (Exception e) {
            return "?";
        }
    }

    /**
     * 流式计算文件 SHA-256。
     *
     * 注意：只在用户显式请求时调用（详情页按钮）。全量扫描时对几百个 base.apk
     * 做哈希会让首屏等待从百毫秒级涨到分钟级，得不偿失。
     */
    public static String sha256Hex(File file) throws IOException {
        MessageDigest md;
        try {
            md = MessageDigest.getInstance("SHA-256");
        } catch (Exception e) {
            throw new IOException("SHA-256 不可用: " + e);
        }
        byte[] buf = new byte[64 * 1024];
        FileInputStream in = new FileInputStream(file);
        try {
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
            }
        } finally {
            try {
                in.close();
            } catch (IOException ignored) {
            }
        }
        return hex(md.digest());
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        }
        return sb.toString();
    }

    public static String humanBytes(long n) {
        if (n < 0) {
            return "-";
        }
        if (n < 1024) {
            return n + " B";
        }
        double kb = n / 1024.0;
        if (kb < 1024) {
            return String.format(Locale.US, "%.1f KB", kb);
        }
        double mb = kb / 1024.0;
        if (mb < 1024) {
            return String.format(Locale.US, "%.1f MB", mb);
        }
        return String.format(Locale.US, "%.2f GB", mb / 1024.0);
    }

    /** 时长（毫秒）→ 人类可读，用于「7 天前台时长」。 */
    public static String humanDuration(long ms) {
        if (ms <= 0) {
            return "0m";
        }
        long min = ms / 60000L;
        if (min < 60) {
            return min + "m";
        }
        return (min / 60) + "h" + (min % 60) + "m";
    }

    public static String ts(long ms) {
        if (ms <= 0) {
            return "-";
        }
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date(ms));
    }

    public static String now() {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
    }

    /** 文件名用的紧凑时戳（避免冒号在 FAT/exFAT 上非法）。 */
    public static String stamp() {
        return new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date());
    }
}
