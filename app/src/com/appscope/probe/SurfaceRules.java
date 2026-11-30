package com.appscope.probe;

/**
 * 「调用面」判据表：把 DEX 里的符号引用翻译成人能看懂的能力标签。
 *
 * 三张表的分工（全部只做字符串比对，不读字节码、不做数据流）：
 *   · CAP_TYPE   类型级：只要引用了这个类就算（如 SmsManager）；
 *   · CAP_METHOD 方法级：同一个类不同方法差别很大时用（如 PackageManager 的
 *                getInstalledPackages 才算「读取已安装应用」，getPackageInfo 不算）；
 *   · CAP_FIELD  字段级：靠常量字段判断（如 Intent.ACTION_CALL、LayoutParams.TYPE_APPLICATION_OVERLAY）。
 *
 * 判据只描述「引用了哪个 API」，不描述「是否真的执行、执行了几次、参数是什么」——
 * 那需要扫 class_data_item 与字节码，属于下一阶段（含 invoke 指令解码）。
 * 所以这里给的结论一律写成「引用面」，不写成「行为」。
 */
final class SurfaceRules {

    private SurfaceRules() {
    }

    /**
     * 能力标签的敏感度排序（越靠前越值得先看）。
     *
     * 该数组同时充当白名单：没列在这里的标签排到最后（不会被丢弃，因为
     * 漏掉一个标签是安静的错误，排序错只是难看）。
     */
    static final String[] CAP_ORDER = {
            "无障碍服务", "通知监听", "屏幕录制/截屏", "短信发送", "短信读取",
            "通讯录", "通话记录", "拨打电话", "录音", "相机", "定位",
            "剪贴板", "读取已安装应用", "安装其他应用", "悬浮窗",
            "设备标识/运营商", "设备指纹", "WiFi 与 MAC",
            "反射", "动态加载 DEX/JAR", "热修复/插件化", "加载 native 库",
            "执行系统命令", "反调试", "脚本引擎", "加密 API",
            "原始网络连接", "外部存储", "媒体库（相册/音视频）", "WebView JS 桥",
            "进程/应用管理", "蓝牙", "传感器", "输入法服务", "VPN 服务",
            "应用包信息"
    };

    /** 类型级判据。descriptor 以 "/" 结尾 = 前缀匹配（整个包），否则全等匹配。 */
    static final String[][] CAP_TYPE = {
            {"Landroid/accessibilityservice/AccessibilityService;", "无障碍服务"},
            {"Landroid/service/notification/NotificationListenerService;", "通知监听"},
            {"Landroid/media/projection/MediaProjectionManager;", "屏幕录制/截屏"},
            {"Landroid/media/projection/MediaProjection;", "屏幕录制/截屏"},
            {"Landroid/telephony/SmsManager;", "短信发送"},
            {"Landroid/provider/Telephony$Sms;", "短信读取"},
            {"Landroid/telephony/SmsMessage;", "短信读取"},
            {"Landroid/provider/ContactsContract/", "通讯录"},
            {"Landroid/provider/CallLog$Calls;", "通话记录"},
            {"Landroid/content/pm/PackageInstaller;", "安装其他应用"},
            {"Landroid/telephony/TelephonyManager;", "设备标识/运营商"},
            {"Landroid/net/wifi/WifiInfo;", "WiFi 与 MAC"},
            {"Landroid/net/wifi/WifiManager;", "WiFi 与 MAC"},
            {"Landroid/net/wifi/scan/", "WiFi 与 MAC"},
            {"Landroid/provider/Settings$Secure;", "设备指纹"},
            {"Landroid/os/Build;", "设备指纹"},
            {"Landroid/location/LocationManager;", "定位"},
            {"Landroid/location/", "定位"},
            {"Lcom/amap/api/location/", "定位"},
            {"Lcom/baidu/location/", "定位"},
            {"Lcom/google/android/gms/location/", "定位"},
            {"Landroid/hardware/Camera;", "相机"},
            {"Landroid/hardware/camera2/", "相机"},
            {"Landroid/media/MediaRecorder;", "录音"},
            {"Landroid/media/AudioRecord;", "录音"},
            {"Landroid/content/ClipboardManager;", "剪贴板"},
            {"Landroid/text/ClipboardManager;", "剪贴板"},
            {"Ldalvik/system/DexClassLoader;", "动态加载 DEX/JAR"},
            {"Ldalvik/system/InMemoryDexClassLoader;", "动态加载 DEX/JAR"},
            {"Ldalvik/system/PathClassLoader;", "动态加载 DEX/JAR"},
            {"Ldalvik/system/BaseDexClassLoader;", "动态加载 DEX/JAR"},
            {"Lcom/tencent/tinker/", "热修复/插件化"},
            {"Lme/ele/", "热修复/插件化"},
            {"Ljava/net/Socket;", "原始网络连接"},
            {"Ljava/net/ServerSocket;", "原始网络连接"},
            {"Landroid/webkit/WebView;", "WebView JS 桥"},
            {"Landroid/os/Environment;", "外部存储"},
            {"Ljava/lang/ProcessBuilder;", "执行系统命令"},
            {"Landroid/app/ActivityManager;", "进程/应用管理"},
            {"Landroid/provider/MediaStore;", "媒体库（相册/音视频）"},
            {"Landroid/bluetooth/BluetoothAdapter;", "蓝牙"},
            {"Landroid/hardware/SensorManager;", "传感器"},
            {"Landroid/inputmethodservice/InputMethodService;", "输入法服务"},
            {"Landroid/net/VpnService;", "VPN 服务"},
            {"Ljava/script/", "脚本引擎"},
            {"Lorg/mozilla/javascript/", "脚本引擎"},
            {"Lorg/luaj/", "脚本引擎"},
            {"Ljavax/crypto/Cipher;", "加密 API"}
    };

    /**
     * 方法级判据：{类 descriptor, "方法名|方法名", 能力}。优先级高于 CAP_TYPE ——
     * 同一个类里有敏感方法也有无害方法时（如 PackageManager），只有敏感方法算数。
     */
    static final String[][] CAP_METHOD = {
            {"Ljava/lang/reflect/Method;", "invoke", "反射"},
            {"Ljava/lang/Class;", "forName", "反射"},
            {"Ljava/lang/Class;", "getDeclaredMethod|getDeclaredField|getMethod|getDeclaredConstructor", "反射"},
            {"Ljava/lang/reflect/Field;", "get|set", "反射"},
            {"Ljava/lang/System;", "load|loadLibrary", "加载 native 库"},
            {"Ljava/lang/Runtime;", "exec", "执行系统命令"},
            {"Landroid/os/Debug;", "isDebuggerConnected|waitForDebugger", "反调试"},
            {"Landroid/content/pm/PackageManager;",
                    "getInstalledPackages|getInstalledApplications|queryIntentActivities", "读取已安装应用"},
            {"Landroid/content/pm/PackageManager;", "getPackageInfo", "应用包信息"},
            {"Landroid/telephony/TelephonyManager;",
                    "getDeviceId|getImei|getMeid|getSubscriberId|getSimSerialNumber|getLine1Number",
                    "设备标识/运营商"},
            {"Landroid/net/wifi/WifiInfo;", "getMacAddress|getSSID|getBSSID", "WiFi 与 MAC"},
            {"Landroid/provider/Settings$Secure;", "getString", "设备指纹"},
            {"Landroid/webkit/WebView;", "addJavascriptInterface|evaluateJavascript|loadUrl", "WebView JS 桥"},
            {"Landroid/telephony/SmsManager;", "sendTextMessage|sendMultipartTextMessage|sendDataMessage", "短信发送"},
            {"Landroid/location/LocationManager;", "requestLocationUpdates|getLastKnownLocation", "定位"},
            {"Landroid/hardware/Camera;", "open", "相机"},
            {"Landroid/media/MediaRecorder;", "start", "录音"},
            {"Ljavax/crypto/Cipher;", "getInstance", "加密 API"},
            {"Landroid/app/NotificationManager;", "notify", "通知推送"}
    };

    /** 字段级判据：{类 descriptor, "字段名|字段名", 能力}。 */
    static final String[][] CAP_FIELD = {
            {"Landroid/content/Intent;", "ACTION_CALL", "拨打电话"},
            {"Landroid/view/WindowManager$LayoutParams;",
                    "TYPE_APPLICATION_OVERLAY|TYPE_SYSTEM_ALERT|TYPE_PHONE|TYPE_SYSTEM_OVERLAY", "悬浮窗"},
            {"Landroid/os/Build;", "SERIAL|SERIALNO", "设备指纹"},
            {"Landroid/provider/Settings$Secure;", "ANDROID_ID", "设备指纹"}
    };

    /** 第三方 SDK：descriptor 前缀 → 名字。前缀一律带结尾 "/"，避免 com/tencent/mm 误吞 com/tencent/mmkv。 */
    static final String[][] SDKS = {
            {"Lcom/tencent/mm/opensdk/", "微信 SDK"},
            {"Lcom/tencent/mmkv/", "MMKV"},
            {"Lcom/tencent/bugly/", "腾讯 Bugly"},
            {"Lcom/tencent/smtt/", "腾讯 X5 WebView"},
            {"Lcom/tencent/tauth/", "QQ 互联"},
            {"Lcom/tencent/tinker/", "Tinker 热修复"},
            {"Lcom/umeng/", "友盟"},
            {"Lcom/alipay/", "支付宝 SDK"},
            {"Lcom/alibaba/sdk/android/", "阿里云 SDK"},
            {"Lcom/amap/api/", "高德地图"},
            {"Lcom/baidu/location/", "百度定位"},
            {"Lcom/baidu/mapapi/", "百度地图"},
            {"Lcom/bytedance/sdk/openadsdk/", "穿山甲广告"},
            {"Lcom/qq/e/", "广点通广告"},
            {"Lcom/kwad/", "快手广告"},
            {"Lcom/facebook/", "Facebook SDK"},
            {"Lcom/google/firebase/", "Firebase"},
            {"Lcom/google/gson/", "Gson"},
            {"Lcom/huawei/hms/", "HMS Core"},
            {"Lcom/huawei/agconnect/", "华为 AGC"},
            {"Lcn/jpush/", "极光推送"},
            {"Lcom/igexin/", "个推"},
            {"Lcom/xiaomi/mipush/", "小米推送"},
            {"Lcn/sharesdk/", "ShareSDK"},
            {"Lcom/squareup/okhttp3/", "OkHttp"},
            {"Lokhttp3/", "OkHttp"},
            {"Lretrofit2/", "Retrofit"},
            {"Lokio/", "Okio"},
            {"Lio/reactivex/", "RxJava"},
            {"Lorg/greenrobot/", "greenrobot(EventBus/greenDAO)"},
            {"Lcom/google/android/material/", "Material Components"},
            {"Lcom/airbnb/lottie/", "Lottie"},
            {"Lcom/bumptech/glide/", "Glide"},
            {"Lcom/squareup/picasso/", "Picasso"},
            {"Lio/flutter/", "Flutter"},
            {"Lorg/chromium/", "Chromium WebView"}
    };

    /**
     * DEX 字符串池里的加固判据（来自 DIE db\DEX，见 docs/die-signatures.tsv 的 DexString 行）。
     *
     * 只收 protector 类、且串本身足够特殊的条目：DIE 里的 "apkFilePath"、"nsecure"、
     * "ALLATORIxDEMO"（混淆器）这类泛化或非加固判据一律不收 —— 泛化判据只会把详情页变成误报墙。
     */
    static final String[][] DEX_PACKER = {
            {"Lcom/tencent/StubShell/TxAppEntry;", "腾讯乐固"},
            {"Lcom/ali/mobisecenhance/StubApplication;", "阿里聚安全"},
            {"Lcom/baidu/protect/StubApplication;", "百度加固"},
            {"Lcom/nqshield/Common;", "NQShield"},
            {"Lcom/secneo/apkwrapper/ApplicationWrapper;", "SecNeo"},
            {"Lcom/lockincomp/liapp/LiappClassLoader;", "LIAPP"},
            {"Lcom/seworks/medusah/MedusahDex;", "Medusah"},
            {"Lcn/beingyi/sub/utils/Native;", "APKEncryptor"},
            {"Lweb/apache/sax/app;", "AppSolid"},
            {"Lcom/vdog/Common;", "VDog"},
            {"com.easyprotector.android", "EasyProtector"},
            {"ModGuard - Protect Your Piracy", "ModGuard"},
            {"LIBRARY_DDOG", "娜迦"},
            {"LIBRARY_FDOG", "娜迦"},
            {"PangXie", "梆梆安全"},
            {"/.jiagu", "加固壳（路径特征）"},
            {"APKProtect", "APKProtect"}
    };

    /** 运行时/反分析相关串：出现在字符串池里通常意味着检测或 hook 逻辑。 */
    static final String[][] RISK_STRINGS = {
            {"frida", "Frida 相关"},
            {"xposed", "Xposed 相关"},
            {"magisk", "Magisk 相关"},
            {"system/xbin/su", "root 路径探测"},
            {"Superuser.apk", "root 检测"},
            {"isDebuggerConnected", "反调试"},
            {"ptrace", "ptrace 反调试"}
    };

    static boolean classMatches(String pattern, String descriptor) {
        if (pattern == null || descriptor == null) {
            return false;
        }
        return pattern.endsWith("/") ? descriptor.startsWith(pattern) : pattern.equals(descriptor);
    }

    static boolean nameMatches(String pattern, String name) {
        if (pattern == null || name == null) {
            return false;
        }
        if (pattern.indexOf('|') < 0) {
            return pattern.equals(name);
        }
        int from = 0;
        while (true) {
            int bar = pattern.indexOf('|', from);
            String one = bar < 0 ? pattern.substring(from) : pattern.substring(from, bar);
            if (one.equals(name)) {
                return true;
            }
            if (bar < 0) {
                return false;
            }
            from = bar + 1;
        }
    }

    /** 类型级命中；未命中返回 null。 */
    static String capOfType(String descriptor) {
        for (String[] row : CAP_TYPE) {
            if (classMatches(row[0], descriptor)) {
                return row[1];
            }
        }
        return null;
    }

    /** 方法级命中；未命中返回 null（调用方再回落到 capOfType）。 */
    static String capOfMethod(String descriptor, String name) {
        for (String[] row : CAP_METHOD) {
            if (classMatches(row[0], descriptor) && nameMatches(row[1], name)) {
                return row[2];
            }
        }
        return null;
    }

    /** 字段级命中；未命中返回 null。 */
    static String capOfField(String descriptor, String name) {
        for (String[] row : CAP_FIELD) {
            if (classMatches(row[0], descriptor) && nameMatches(row[1], name)) {
                return row[2];
            }
        }
        return null;
    }

    static String sdkOf(String descriptor) {
        for (String[] row : SDKS) {
            if (descriptor != null && descriptor.startsWith(row[0])) {
                return row[1];
            }
        }
        return null;
    }

    /** 敏感度序号；未在 CAP_ORDER 里登记的排到最后。 */
    static int capRank(String label) {
        for (int i = 0; i < CAP_ORDER.length; i++) {
            if (CAP_ORDER[i].equals(label)) {
                return i;
            }
        }
        return 999;
    }
}
