package com.appscope.probe;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.method.ScrollingMovementMethod;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;

/**
 * 详情页：一个等宽 TextView 直接显示 AppRecord.toDetailText()。
 *
 * 两个重活都按需触发，因为它们在主界面全量扫描时会带来数量级的劣化：
 *   · 计算 APK SHA-256（整包读取，几十 MB 级 IO）；
 *   · 分析 DEX 调用面（解 classes*.dex 的符号表，见 DexSurface）。
 * 取证时真正需要深挖的通常只有少数几个包，所以在详情页给按钮比在列表页预计算合理。
 */
public class DetailActivity extends Activity {

    public static final String EXTRA_TEXT = "text";
    public static final String EXTRA_TITLE = "title";
    public static final String EXTRA_APK = "apk";

    private TextView bodyView;
    private Button hashButton;
    private Button surfaceButton;
    private String apkPath;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private boolean hashing;
    private boolean analyzing;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        Intent in = getIntent();
        String text = in == null ? null : in.getStringExtra(EXTRA_TEXT);
        String title = in == null ? null : in.getStringExtra(EXTRA_TITLE);
        apkPath = in == null ? null : in.getStringExtra(EXTRA_APK);
        if (text == null) {
            text = "(无内容)";
        }
        setTitle(title == null ? "详情" : title);

        int pad = (int) (12 * getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, 0);

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);

        hashButton = new Button(this);
        hashButton.setText("计算 APK SHA-256");
        hashButton.setTextSize(12f);
        hashButton.setAllCaps(false);
        hashButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                computeHash();
            }
        });
        bar.addView(hashButton, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button copy = new Button(this);
        copy.setText("复制全文");
        copy.setTextSize(12f);
        copy.setAllCaps(false);
        copy.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                ClipboardManager cm = (ClipboardManager)
                        getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("AppScope",
                            bodyView.getText().toString()));
                    Toast.makeText(DetailActivity.this, "已复制", Toast.LENGTH_SHORT).show();
                }
            }
        });
        bar.addView(copy, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(bar);

        surfaceButton = new Button(this);
        surfaceButton.setText("分析 DEX 调用面（API / SDK / 域名）");
        surfaceButton.setTextSize(12f);
        surfaceButton.setAllCaps(false);
        surfaceButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                analyzeSurface();
            }
        });
        root.addView(surfaceButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        bodyView = new TextView(this);
        bodyView.setText(text);
        bodyView.setTextSize(11f);
        bodyView.setTypeface(Typeface.MONOSPACE);
        bodyView.setTextIsSelectable(true);
        bodyView.setHorizontallyScrolling(true);
        bodyView.setMovementMethod(new ScrollingMovementMethod());
        bodyView.setPadding(0, pad / 2, 0, pad);

        ScrollView scroll = new ScrollView(this);
        scroll.addView(bodyView, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);
    }

    private void computeHash() {
        if (hashing) {
            return;
        }
        if (apkPath == null || apkPath.isEmpty()) {
            Toast.makeText(this, "没有 APK 路径（可能是 split / 系统包）", Toast.LENGTH_SHORT).show();
            return;
        }
        final File f = new File(apkPath);
        if (!f.isFile() || !f.canRead()) {
            Toast.makeText(this, "读不到 APK 文件：" + apkPath, Toast.LENGTH_LONG).show();
            return;
        }
        hashing = true;
        hashButton.setEnabled(false);
        hashButton.setText("计算中…");
        new Thread(new Runnable() {
            @Override
            public void run() {
                String sha = null;
                Throwable bad = null;
                try {
                    sha = JsonUtil.sha256Hex(f);
                } catch (Throwable t) {
                    bad = t;
                }
                final String fsha = sha;
                final Throwable fbad = bad;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        hashing = false;
                        hashButton.setEnabled(true);
                        hashButton.setText("计算 APK SHA-256");
                        if (fbad != null || fsha == null) {
                            Toast.makeText(DetailActivity.this,
                                    "计算失败：" + fbad, Toast.LENGTH_LONG).show();
                            return;
                        }
                        bodyView.append("\nAPK SHA-256  " + fsha + "\n");
                        Toast.makeText(DetailActivity.this, "已追加到正文末尾",
                                Toast.LENGTH_SHORT).show();
                    }
                });
            }
        }, "appscope-sha256").start();
    }

    /**
     * 按需分析 DEX 调用面。
     *
     * 放在后台线程：一个 10 MB 的 classes.dex 解完四张表 + 扫 6~8 万条字符串大约
     * 几百毫秒到两秒（视机型和 dex 大小），放主线程会触发 ANR 阈值。
     * 重复点按钮不会起第二个线程（analyzing 挡住），分析完按钮文案改成「重新分析」。
     */
    private void analyzeSurface() {
        if (analyzing) {
            return;
        }
        if (apkPath == null || apkPath.isEmpty()) {
            Toast.makeText(this, "没有 APK 路径（可能是 split / 系统包）", Toast.LENGTH_SHORT).show();
            return;
        }
        final File f = new File(apkPath);
        if (!f.isFile() || !f.canRead()) {
            Toast.makeText(this, "读不到 APK 文件：" + apkPath, Toast.LENGTH_LONG).show();
            return;
        }
        analyzing = true;
        surfaceButton.setEnabled(false);
        surfaceButton.setText("分析中…（大包可能要几秒）");
        new Thread(new Runnable() {
            @Override
            public void run() {
                DexSurface.Report report = null;
                Throwable bad = null;
                try {
                    report = DexSurface.analyzeApk(f);
                    // 存一份到缓存：导出「含调用面」时这个包直接复用，不再重解一遍
                    DexSurface.put(f, report);
                } catch (Throwable t) {
                    bad = t;
                }
                final DexSurface.Report frep = report;
                final Throwable fbad = bad;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        analyzing = false;
                        surfaceButton.setEnabled(true);
                        surfaceButton.setText("重新分析 DEX 调用面");
                        if (fbad != null || frep == null) {
                            Toast.makeText(DetailActivity.this,
                                    "分析失败：" + fbad, Toast.LENGTH_LONG).show();
                            return;
                        }
                        bodyView.append("\n" + frep.toText());
                        Toast.makeText(DetailActivity.this,
                                "已追加到正文末尾（" + frep.ms + " ms）", Toast.LENGTH_SHORT).show();
                    }
                });
            }
        }, "appscope-dex").start();
    }

}
