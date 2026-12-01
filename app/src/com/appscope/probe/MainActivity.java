package com.appscope.probe;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.SimpleAdapter;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 首屏：全量应用清单 + 搜索 + 风险过滤 + 导出。
 *
 * 扫描放在后台线程（300 个包 + 组件枚举在低端机上要几百毫秒到两秒），
 * 结果通过 runOnUiThread 回主线程刷新 —— 不引协程/AndroidX，保持零依赖。
 */
public class MainActivity extends Activity {

    private Scanner.Result result;
    private final List<AppRecord> shown = new ArrayList<AppRecord>();
    private final List<Map<String, String>> rows = new ArrayList<Map<String, String>>();
    private SimpleAdapter adapter;
    private EditText search;
    private CheckBox onlyRisky;
    private CheckBox onlyTraffic;
    private TextView status;
    private int pad;
    private boolean scanning;
    private long elapsedMs;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        pad = (int) (16 * getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, 0);

        root.addView(heading("AppScope · 应用侦察"));

        status = body("");
        status.setTextSize(12f);
        root.addView(status);

        search = new EditText(this);
        search.setSingleLine(true);
        search.setHint("搜索：应用名 / 包名 / 签名前 8 位");
        search.setTextSize(14f);
        search.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int a, int b, int c) {
            }

            @Override
            public void onTextChanged(CharSequence s, int a, int b, int c) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                applyFilter();
            }
        });
        root.addView(search);

        onlyRisky = new CheckBox(this);
        onlyRisky.setText("只看有风险标记的应用");
        onlyRisky.setTextSize(13f);
        onlyRisky.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applyFilter();
            }
        });
        root.addView(onlyRisky);

        onlyTraffic = new CheckBox(this);
        onlyTraffic.setText("只看流量 / 后台活动异常");
        onlyTraffic.setTextSize(13f);
        onlyTraffic.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applyFilter();
            }
        });
        root.addView(onlyTraffic);

        root.addView(buttonRow(
                button("重新扫描", new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        startScan();
                    }
                }),
                button("签名聚类", new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        showSignerGroups();
                    }
                })));

        root.addView(buttonRow(
                button("加固分布", new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        showPackers();
                    }
                }),
                button("导出 JSON", new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        doExport();
                    }
                })));

        root.addView(buttonRow(
                button("流量概览", new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        showTraffic();
                    }
                }),
                button("使用情况授权", new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        openUsageSettings();
                    }
                })));

        adapter = new SimpleAdapter(this, rows,
                android.R.layout.simple_list_item_2,
                new String[]{"name", "desc"},
                new int[]{android.R.id.text1, android.R.id.text2});
        ListView list = new ListView(this);
        list.setAdapter(adapter);
        list.setOnItemClickListener(new android.widget.AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(android.widget.AdapterView<?> parent, View view, int position, long id) {
                if (position >= 0 && position < shown.size()) {
                    openDetail(shown.get(position));
                }
            }
        });
        root.addView(list, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);
        startScan();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (result != null) {
            updateStatus();
        }
    }

    // ------------------------------------------------------------- 扫描与刷新

    /** 后台扫描；同一时刻只跑一个（按钮连点会重复触发，用一个 flag 挡掉）。 */
    private void startScan() {
        if (scanning) {
            return;
        }
        scanning = true;
        status.setText("扫描中…（枚举包 / 组件 / 签名 / 用量 / 流量 / 事件）");
        final long t0 = System.currentTimeMillis();
        new Thread(new Runnable() {
            @Override
            public void run() {
                Scanner.Result r = null;
                String err = null;
                try {
                    r = Scanner.scan(MainActivity.this);
                } catch (Throwable t) {
                    err = t.getClass().getSimpleName() + ": " + t.getMessage();
                }
                final Scanner.Result fr = r;
                final String ferr = err;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        scanning = false;
                        if (fr == null) {
                            status.setText("扫描失败：" + ferr);
                            return;
                        }
                        result = fr;
                        elapsedMs = System.currentTimeMillis() - t0;
                        applyFilter();
                        updateStatus();
                    }
                });
            }
        }, "appscope-scan").start();
    }

    private void updateStatus() {
        if (result == null) {
            return;
        }
        int sys = 0;
        int risky = 0;
        int packed = 0;
        int netBad = 0;
        for (AppRecord r : result.apps) {
            if (r.systemApp) {
                sys++;
            }
            if (!r.risks.isEmpty()) {
                risky++;
            }
            if (r.packed()) {
                packed++;
            }
            if (trafficAnomaly(r)) {
                netBad++;
            }
        }
        String usage = result.usageGranted ? "已授权" : "未授权";
        StringBuilder sb = new StringBuilder();
        sb.append(result.device).append(" · AppScope v").append(versionName()).append('\n');
        sb.append("应用 ").append(result.apps.size())
                .append(" 个（系统 ").append(sys)
                .append(" / 三方 ").append(result.apps.size() - sys)
                .append("）· 带风险标记 ").append(risky);
        if (packed > 0) {
            sb.append(" · 已加壳 ").append(packed);
        }
        if (netBad > 0) {
            sb.append(" · 流量/后台异常 ").append(netBad);
        }
        if (!result.signerGroups.isEmpty()) {
            sb.append(" · 共享签名组 ").append(result.signerGroups.size());
        }
        sb.append('\n');
        sb.append("使用情况访问：").append(usage)
                .append(" · 网络统计：").append(result.netGranted ? "可用" : "不可用");
        if (result.timelineGranted) {
            sb.append(" · 事件 ").append(result.eventCount).append(" 条");
        }
        sb.append(" · 总 ").append(elapsedMs).append(" ms");
        sb.append("（枚举 ").append(result.msEnum)
                .append(" / 用量 ").append(result.msUsage)
                .append(" / 网络 ").append(result.msNet)
                .append(" / 事件 ").append(result.msEvents)
                .append(" / 明细 ").append(result.msRecords).append("）");
        for (String n : result.notes) {
            sb.append('\n').append("※ ").append(n);
        }
        status.setText(sb.toString());
    }

    /** 状态栏里的版本号：装了新旧两个包时，一眼能看出跑的是哪个。 */
    private String versionName() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (PackageManager.NameNotFoundException e) {
            return "?";
        }
    }

    /** 搜索 + 风险开关 → 重建列表行。 */
    private void applyFilter() {
        if (result == null) {
            return;
        }
        String q = search.getText().toString().trim().toLowerCase(Locale.getDefault());
        boolean riskyOnly = onlyRisky.isChecked();
        boolean trafficOnly = onlyTraffic != null && onlyTraffic.isChecked();

        shown.clear();
        rows.clear();
        for (AppRecord r : result.apps) {
            if (riskyOnly && r.risks.isEmpty()) {
                continue;
            }
            if (trafficOnly && !trafficAnomaly(r)) {
                continue;
            }
            if (!q.isEmpty()) {
                // 加固厂商也进检索词：直接搜「加固」「360」「乐固」就能筛出疑似加壳的包
                String hay = (r.label + " " + r.pkg + " " + r.shortSigner()
                        + " " + r.packer + (r.packed() ? " 加固 壳" : ""))
                        .toLowerCase(Locale.getDefault());
                if (!hay.contains(q)) {
                    continue;
                }
            }
            shown.add(r);
            Map<String, String> row = new HashMap<String, String>();
            row.put("name", r.label + (r.risks.isEmpty() ? "" : "  ⚠"));
            row.put("desc", r.summary());
            rows.add(row);
        }
        adapter.notifyDataSetChanged();
    }

    // ------------------------------------------------------------- 动作

    private void openDetail(AppRecord r) {
        Intent i = new Intent(this, DetailActivity.class);
        i.putExtra(DetailActivity.EXTRA_TEXT, r.toDetailText());
        i.putExtra(DetailActivity.EXTRA_TITLE, r.label);
        i.putExtra(DetailActivity.EXTRA_APK, r.sourceDir);
        startActivity(i);
    }

    /**
     * 导出前先问一句：要不要顺带写入 DEX 调用面。
     *
     * 不默认开是有理由的：调用面要对**每个包**解一遍 classes*.dex，几百个包是分钟级；
     * 而纯元数据导出是百毫秒级。把两种成本摆在两个按钮上，比让用户猜更诚实
     * （与「哈希按需算」同一条原则：重活永远由用户显式触发）。
     */
    private void doExport() {
        if (result == null) {
            Toast.makeText(this, "还没扫描完成", Toast.LENGTH_SHORT).show();
            return;
        }
        final int n = result.apps.size();
        // 0.3~1 秒/包是桌面与中端机的实测区间，这里只给量级，不假装精确
        String eta = n <= 20 ? "半分钟左右"
                : (n <= 80 ? "1~2 分钟" : (n <= 200 ? "2~4 分钟" : "5 分钟以上"));
        new AlertDialog.Builder(this)
                .setTitle("导出 JSON（" + n + " 个包）")
                .setMessage("要不要顺带写入 DEX 调用面（敏感 API / SDK / 域名）？\n\n"
                        + "· 快速：只写元数据，1~2 秒；\n"
                        + "· 含调用面：逐个解 classes*.dex，" + eta + "（让屏幕亮着）；\n\n"
                        + "流量（按 uid 的字节数 + 前后台）与后台活动（灭屏期间是否被拉起）"
                        + "已经在扫描时采集，两种导出都会写入。\n\n"
                        + "调用面记的是「引用了哪些符号」，不是运行时调用次数；\n"
                        + "详情页已经分析过的包会直接命中缓存，不再重解。")
                .setPositiveButton("含调用面", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        startExport(true);
                    }
                })
                .setNeutralButton("快速", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        startExport(false);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** 导出放到后台：几百个包拼 JSON 有 MB 级，主线程写盘会卡一帧以上。 */
    private void startExport(final boolean withSurface) {
        final Scanner.Result snap = result;
        // 进度回调：解 DEX 在后台线程跑，状态栏文案回主线程改（直接改会抛 CalledFromWrongThread）
        final Scanner.ExportProgress prog = withSurface ? new Scanner.ExportProgress() {
            @Override
            public void onSurface(final int done, final int total, final String label) {
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        status.setText("调用面 " + done + "/" + total + " · " + label);
                    }
                });
            }
        } : null;
        status.setText(withSurface ? "正在分析调用面…" : "正在导出 JSON…");
        new Thread(new Runnable() {
            @Override
            public void run() {
                String path = null;
                String err = null;
                try {
                    path = Scanner.exportJson(MainActivity.this, snap, prog);
                } catch (Throwable t) {
                    err = t.getClass().getSimpleName() + ": " + t.getMessage();
                }
                // 分享前先自检一次 content:// 通道：真正点「分享」之前就知道 Provider 能不能用，
                // 否则失败会发生在对方应用里，用户只看到「分享失败」却不知道原因。
                final String probe = path == null ? null : providerSelfTest(path);
                final String fpath = path;
                final String ferr = err;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        updateStatus();
                        if (fpath == null) {
                            status.setText("导出失败：" + ferr);
                            return;
                        }
                        boolean shareOk = probe == null;
                        String msg = (withSurface
                                ? "含调用面：每个 app 的 call_surface 已写入（读不到 APK 的包会带 error）。\n\n"
                                : "快速模式：未解 DEX，每个 app 的 call_surface 都是 null。\n\n")
                                + fpath
                                + "\n\n取回 PC（有数据线时）：\nadb pull " + fpath
                                + "\n\n没有数据线：点「分享」发到微信/邮件即可";
                        if (!shareOk) {
                            msg += "\n\n※ 分享通道自检未通过：" + probe
                                    + "\n（文件本身是好的，仍可用 adb pull 取回）";
                        }
                        new AlertDialog.Builder(MainActivity.this)
                                .setTitle(shareOk ? "已导出" : "已导出（分享通道异常）")
                                .setMessage(msg)
                                .setPositiveButton("好", null)
                                .setNeutralButton("分享", new android.content.DialogInterface.OnClickListener() {
                                    @Override
                                    public void onClick(android.content.DialogInterface d, int which) {
                                        shareJson(fpath);
                                    }
                                })
                                .show();
                    }
                });
            }
        }, "appscope-export").start();
    }

    /**
     * 自检 content:// 通道：用 Provider 打开刚导出的文件并读一个字节。
     *
     * 返回 null 表示通道正常，否则返回失败原因。之所以要这么试一次，是因为
     * 分享失败发生在「对方应用」里，日志和提示都不归我们管；提前自检能把
     * authority 拼错、文件不可读、openFile 抛异常这类问题当场暴露出来。
     */
    private String providerSelfTest(String path) {
        java.io.InputStream in = null;
        try {
            Uri u = ExportProvider.uriFor(new File(path).getName());
            in = getContentResolver().openInputStream(u);
            if (in == null) {
                return "openInputStream 返回 null";
            }
            return in.read() < 0 ? "文件为空" : null;
        } catch (Throwable t) {
            return t.getClass().getSimpleName() + ": " + t.getMessage();
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /** 「异常」= 流量判定不为 ok，或灭屏/锁屏期间被拉起过。两者都属于「行为」，不属于「元数据」。 */
    private static boolean trafficAnomaly(AppRecord r) {
        if (r.net != null && r.net.available && !Traffic.OK.equals(r.net.verdict)) {
            return true;
        }
        return r.timeline != null && r.timeline.available && r.timeline.bgResumes > 0;
    }

    private void showTraffic() {
        if (result == null) {
            Toast.makeText(this, "还没扫描完成", Toast.LENGTH_SHORT).show();
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("流量 / 后台活动概览")
                .setMessage(Scanner.trafficText(result))
                .setPositiveButton("关闭", null)
                .show();
    }

    private void showPackers() {
        if (result == null) {
            Toast.makeText(this, "还没扫描完成", Toast.LENGTH_SHORT).show();
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("加固 / 加壳分布")
                .setMessage(Scanner.packersText(result))
                .setPositiveButton("关闭", null)
                .show();
    }

    private void showSignerGroups() {
        if (result == null) {
            Toast.makeText(this, "还没扫描完成", Toast.LENGTH_SHORT).show();
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("签名聚类")
                .setMessage(Scanner.signerGroupsText(result))
                .setPositiveButton("关闭", null)
                .show();
    }

    /**
     * 把导出的 JSON 通过系统分享面板交出去（微信文件传输助手、邮件、备忘录…），
     * 让「没有电脑/没有 adb」的纯手机场景也能把结果取出来。
     */
    private void shareJson(String path) {
        File f = new File(path);
        Uri uri = ExportProvider.uriFor(f.getName());
        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType("application/json");
        send.putExtra(Intent.EXTRA_STREAM, uri);
        send.putExtra(Intent.EXTRA_SUBJECT, "AppScope 导出：" + f.getName());
        // EXTRA_STREAM 的临时读权限在 Android 4.1+ 靠 ClipData 传递最可靠，
        // 只加 FLAG_GRANT_READ_URI_PERMISSION 在部分 ROM 上会被 Chooser 丢掉。
        send.setClipData(new android.content.ClipData("appscope", new String[]{"application/json"}, new android.content.ClipData.Item(uri)));
        send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        Intent chooser = Intent.createChooser(send, "分享 JSON 到…");
        chooser.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            startActivity(chooser);
        } catch (ActivityNotFoundException e) {
            // 部分纯净版 ROM 没有分享目标；退回「用其他应用打开」
            Toast.makeText(this, "本机没有可接收文件的应用，可用数据线 adb pull", Toast.LENGTH_LONG).show();
        }
    }

    /**
     * 跳系统「使用情况访问」授权页。
     *
     * 这条路径必须由用户手动勾选（AppOps 不允许应用自己给自己发），
     * 所以本应用只负责把用户送到对的页面，不尝试任何绕过。
     *
     * 华为/EMUI/HarmonyOS 上这个页面的入口名与位置随版本变化，个别机型还会
     * 拦截直接跳转，因此这里做三级回退：使用情况访问 → 本应用详情页 → 设置首页。
     */
    private void openUsageSettings() {
        if (tryStart(new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))) {
            Toast.makeText(this, "在列表里找到「AppScope 侦察器」并打开开关", Toast.LENGTH_LONG).show();
            return;
        }
        Intent details = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
        details.setData(Uri.fromParts("package", getPackageName(), null));
        if (tryStart(details)) {
            Toast.makeText(this, "本机没有直接的「使用情况访问」页，请在这个页面里找「权限」相关项", Toast.LENGTH_LONG).show();
            return;
        }
        if (!tryStart(new Intent(Settings.ACTION_SETTINGS))) {
            Toast.makeText(this, "打不开系统设置，请手动进入：设置 → 应用 → 特殊访问权限 → 使用情况访问",
                    Toast.LENGTH_LONG).show();
        }
    }

    private boolean tryStart(Intent i) {
        try {
            startActivity(i);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    // ------------------------------------------------------------- 视图小工具

    private TextView heading(String s) {
        TextView tv = new TextView(this);
        tv.setText(s);
        tv.setTextSize(18f);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        return tv;
    }

    private TextView body(String s) {
        TextView tv = new TextView(this);
        tv.setText(s);
        tv.setTextSize(12f);
        return tv;
    }

    private Button button(String text, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextSize(13f);
        b.setAllCaps(false);
        b.setOnClickListener(l);
        return b;
    }

    /** 视图行：给定 1~2 个按钮，等宽排一行。 */
    private LinearLayout buttonRow(Button... btns) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        for (Button b : btns) {
            row.addView(b, new LinearLayout.LayoutParams(lp));
        }
        return row;
    }

}
