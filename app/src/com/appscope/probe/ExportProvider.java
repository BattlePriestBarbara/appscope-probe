package com.appscope.probe;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * 导出文件的只读出口：让「分享」菜单能把 JSON 交出去（发到微信文件传输助手、邮件、
 * 备忘录等），这样即便手边没有电脑、没有 adb，也能把结果从手机里取出来。
 *
 * 为什么要自己写一个 Provider 而不是用 androidx 的 FileProvider：
 *   1. Android 7 (API 24) 起 ACTION_SEND 拒绝 file:// URI（FileUriExposedException），
 *      必须给 content:// —— 这是硬性约束，不是洁癖；
 *   2. 本工程刻意零第三方依赖（不用 Gradle、不引 AndroidX），为了一个分享功能
 *      拉进 androidx.core 不划算，而这里需要的只是 openFile() 和 getType()。
 *
 * 安全边界：只暴露 <external-files>/ 目录下的单层普通文件，且名字里不允许出现
 * 路径分隔符或 ".."，因此拿不到本应用私有目录之外的任何东西。
 */
public class ExportProvider extends ContentProvider {

    public static final String AUTHORITY = "com.appscope.probe.files";

    /** 由导出文件名构造 content:// URI（供 ACTION_SEND 使用）。 */
    public static Uri uriFor(String fileName) {
        return Uri.parse("content://" + AUTHORITY + "/" + Uri.encode(fileName));
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (mode != null && mode.contains("w")) {
            throw new FileNotFoundException("只读 Provider，拒绝写入：" + mode);
        }
        File f = resolve(uri);
        if (f == null || !f.isFile()) {
            throw new FileNotFoundException(String.valueOf(uri));
        }
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    /** 把 URI 的最后一段解析成 <external-files> 下的文件；越界一律返回 null。 */
    private File resolve(Uri uri) {
        String name = uri.getLastPathSegment();
        if (name == null || name.isEmpty()) {
            return null;
        }
        if (name.contains("/") || name.contains("\\") || name.contains("..")) {
            return null;
        }
        File dir = getContext() == null ? null : getContext().getExternalFilesDir(null);
        if (dir == null) {
            return null;
        }
        return new File(dir, name);
    }

    /** 让接收方（微信/邮件）能显示文件名与大小，否则附件名会退化成一串数字。 */
    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        File f = resolve(uri);
        if (f == null || !f.isFile()) {
            return null;
        }
        String[] cols = projection != null ? projection
                : new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
        MatrixCursor c = new MatrixCursor(cols, 1);
        Object[] row = new Object[cols.length];
        for (int i = 0; i < cols.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) {
                row[i] = f.getName();
            } else if (OpenableColumns.SIZE.equals(cols[i])) {
                row[i] = f.length();
            } else {
                row[i] = null;
            }
        }
        c.addRow(row);
        return c;
    }

    @Override
    public String getType(Uri uri) {
        return "application/json";
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}
