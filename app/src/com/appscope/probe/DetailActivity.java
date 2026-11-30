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
 * APK 哈希按需计算 —— 主界面全量扫描时刻意不算，否则首屏会从百毫秒级劣化到分钟级；
 * 取证时真正需要完整性的通常只有少数几个包，所以在详情页给一个按钮更合理。
 */
public class DetailActivity extends Activity {

    public static final String EXTRA_TEXT = "text";
    public static final String EXTRA_TITLE = "title";
    public static final String EXTRA_APK = "apk";

    private TextView bodyView;
    private Button hashButton;
    private String apkPath;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private boolean hashing;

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

}
