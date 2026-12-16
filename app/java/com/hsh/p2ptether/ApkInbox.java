package com.hsh.p2ptether;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.database.Cursor;
import android.media.MediaScannerConnection;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;

/**
 * USB 로 받은 APK 의 **임시 보관함**과 그 처리(검증·Download 저장).
 *
 * <p>받는 흐름은 세 단계다.</p>
 * <ol>
 *   <li>Rust 코어가 앱 캐시의 {@code updates/PhoneToPhoneTether-update.apk} 에 바이트를 쏟아 붓는다
 *       ({@link UsbNetService} 가 연 fd 를 넘긴다).</li>
 *   <li>다 받으면({@code APK_RECEIVED}) {@link #verify(Context)} 로 **패키지 이름과 서명 인증서
 *       SHA-256** 이 지금 실행 중인 내 앱과 똑같은지 확인한다. 다르면 임시 파일을 지우고 아무 것도
 *       묻지 않는다.</li>
 *   <li>통과하면 {@link #saveToDownloads} 로 {@code Download/폰투폰테더링-vX.X.X.apk} 에 저장한다.
 *       설치 화면은 열지 않는다 — 사용자가 파일 관리자에서 직접 실행해 설치한다.</li>
 * </ol>
 *
 * <p>그래서 이 앱은 이제 {@code REQUEST_INSTALL_PACKAGES} 권한도, 설치 프로그램에 파일을 넘겨 줄
 * {@code ContentProvider} 도 쓰지 않는다.</p>
 */
final class ApkInbox {

    /** 받은 APK 를 두는 폴더(앱 캐시 안). 다음 연결을 시작할 때 비운다. */
    static final String DIR = "updates";

    /** 수신 중인 파일 이름 — Rust 코어가 이 파일의 fd 에 바이트를 쓴다. */
    static final String INCOMING = "PhoneToPhoneTether-update.apk";

    static final String APK_MIME = "application/vnd.android.package-archive";

    private ApkInbox() {}

    static File dir(Context ctx) {
        return new File(ctx.getCacheDir(), DIR);
    }

    /** 받은 APK 파일(아직 없을 수도 있다). */
    static File incoming(Context ctx) {
        return new File(dir(ctx), INCOMING);
    }

    // --- 검증 ---------------------------------------------------------------

    /**
     * 받은 APK 가 **내 앱과 같은 앱**인지 확인한다.
     *
     * <p>패키지 이름이 {@code com.hsh.p2ptether} 인지, 서명 인증서의 SHA-256 지문이 지금 실행 중인
     * 내 앱과 같은지를 본다. 같은 키로 서명하지 않은 APK 는 덮어 설치도 되지 않으므로, 여기서
     * 걸러 두면 사용자를 헛수고시키지 않고 의심스러운 파일도 남기지 않는다.</p>
     *
     * @return 통과하면 {@code null}, 아니면 화면·로그에 보여 줄 이유
     */
    static String verify(Context ctx) {
        File f = incoming(ctx);
        if (!f.isFile()) {
            return "받은 파일이 없습니다";
        }
        if (f.length() == 0L) {
            return "받은 파일이 비어 있습니다";
        }
        PackageManager pm = ctx.getPackageManager();
        PackageInfo mine;
        PackageInfo got;
        try {
            mine = pm.getPackageInfo(ctx.getPackageName(), certFlags());
            got = pm.getPackageArchiveInfo(f.getAbsolutePath(), certFlags());
        } catch (Exception e) {
            return "패키지 정보를 읽지 못했습니다 — " + e;
        }
        if (mine == null) {
            return "내 앱의 서명 정보를 읽지 못했습니다";
        }
        if (got == null) {
            return "APK 로 읽히지 않는 파일입니다";
        }
        if (!ctx.getPackageName().equals(got.packageName)) {
            return "패키지 이름이 다릅니다 (" + got.packageName + ")";
        }
        String a = sha256(mine);
        String b = sha256(got);
        if (a == null || b == null) {
            return "서명 인증서를 읽지 못했습니다";
        }
        if (!a.equals(b)) {
            return "서명이 다릅니다 (내 " + shortDigest(a) + " / 받은 " + shortDigest(b) + ")";
        }
        return null;
    }

    /** 받은 APK 의 서명 지문(통과한 뒤 로그에 남길 값). 읽지 못하면 {@code null}. */
    static String receivedDigest(Context ctx) {
        try {
            PackageInfo got = ctx.getPackageManager()
                    .getPackageArchiveInfo(incoming(ctx).getAbsolutePath(), certFlags());
            return got != null ? sha256(got) : null;
        } catch (Exception e) {
            return null;
        }
    }

    /** 받은 APK 안에 적힌 {@code versionName}(예: {@code 2.0.7}). 읽지 못하면 빈 문자열. */
    static String receivedVersion(Context ctx) {
        try {
            PackageInfo got = ctx.getPackageManager()
                    .getPackageArchiveInfo(incoming(ctx).getAbsolutePath(), 0);
            if (got != null && got.versionName != null) {
                return got.versionName;
            }
        } catch (Exception ignored) {
            // 아래에서 빈 문자열로 물러선다.
        }
        return "";
    }

    @SuppressWarnings("deprecation") // API 28 미만에는 GET_SIGNING_CERTIFICATES 가 없다.
    private static int certFlags() {
        return Build.VERSION.SDK_INT >= 28
                ? PackageManager.GET_SIGNING_CERTIFICATES
                : PackageManager.GET_SIGNATURES;
    }

    /**
     * 패키지의 서명 인증서 SHA-256 지문을 {@code AA:BB:…} 형태로.
     *
     * <p>지금 깔린 APK 와 방금 받은 APK 의 **APK 서명자**({@code getApkContentsSigners})를 그대로
     * 비교한다 — 키 교체(rotation) 이력이 아니라 파일에 실제로 찍힌 서명이다.</p>
     */
    @SuppressWarnings("deprecation") // API 28 미만에는 PackageInfo.signatures 뿐이다.
    private static String sha256(PackageInfo info) {
        Signature[] sigs = null;
        if (Build.VERSION.SDK_INT >= 28) {
            SigningInfo si = info.signingInfo;
            if (si != null) {
                // files 에 실제로 찍힌 APK 서명자 — 깔린 앱과 받은 APK 를 1:1 로 견준다.
                sigs = si.getApkContentsSigners();
                if (sigs == null || sigs.length == 0) {
                    sigs = si.getSigningCertificateHistory();
                }
            }
        } else {
            sigs = info.signatures;
        }
        if (sigs == null || sigs.length == 0) {
            return null;
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return hex(md.digest(sigs[0].toByteArray()));
        } catch (Exception e) {
            return null;
        }
    }

    private static String hex(byte[] d) {
        StringBuilder sb = new StringBuilder(d.length * 3);
        for (int i = 0; i < d.length; i++) {
            if (i > 0) {
                sb.append(':');
            }
            int v = d[i] & 0xFF;
            if (v < 0x10) {
                sb.append('0');
            }
            sb.append(Integer.toHexString(v).toUpperCase(java.util.Locale.US));
        }
        return sb.toString();
    }

    /** 지문 앞부분만 — 로그·토스트에서 읽기 좋게. */
    static String shortDigest(String digest) {
        if (digest == null || digest.isEmpty()) {
            return "?";
        }
        String flat = digest.replace(":", "");
        return (flat.length() > 16 ? flat.substring(0, 16) + "…" : flat);
    }

    // --- Download 폴더 저장 -------------------------------------------------

    /**
     * 받은 APK 를 공용 **Download 폴더**에 {@code name} 으로 저장한다.
     *
     * <ul>
     *   <li>Android 10(API 29)+ — {@link MediaStore.Downloads} 에 {@code RELATIVE_PATH=Download} 로
     *       넣는다(저장 중에는 {@code IS_PENDING=1} 로 숨겨 두었다가 끝나면 내린다).
     *       저장소 권한이 필요 없다.</li>
     *   <li>Android 8~9(API 26~28) — {@code Environment.getExternalStoragePublicDirectory} 에 직접
     *       쓰고 {@link MediaScannerConnection} 으로 파일 관리자에 알린다.
     *       {@code WRITE_EXTERNAL_STORAGE} 권한이 필요하다(매니페스트에서 API 28 까지만 요청).</li>
     * </ul>
     *
     * <p>같은 이름의 파일이 있으면 지우고 덮어쓴다. 지울 수 없으면(다른 앱·다른 설치가 만든 파일)
     * MediaStore 가 {@code (1)} 을 붙인 고유한 이름으로 저장하고, 실제로 저장된 이름을 돌려준다.</p>
     *
     * @return 실제 저장된 위치 — {@code Download/폰투폰테더링-v2.0.7.apk}
     */
    static String saveToDownloads(Context ctx, String name) throws IOException {
        File src = incoming(ctx);
        if (!src.isFile() || src.length() == 0L) {
            throw new IOException("받은 파일이 없습니다");
        }
        return Build.VERSION.SDK_INT >= 29
                ? saveViaMediaStore(ctx, src, name)
                : saveToPublicDir(ctx, src, name);
    }

    private static String saveViaMediaStore(Context ctx, File src, String name) throws IOException {
        ContentResolver cr = ctx.getContentResolver();
        Uri collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI;
        Uri old = findInDownloads(cr, collection, name);
        if (old != null) {
            try {
                cr.delete(old, null, null);
            } catch (Exception ignored) {
                // 지울 수 없으면 그대로 두고 새 이름으로 저장한다(아래에서 실제 이름을 다시 읽는다).
            }
        }
        ContentValues cv = new ContentValues();
        cv.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
        cv.put(MediaStore.MediaColumns.MIME_TYPE, APK_MIME);
        cv.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/");
        cv.put(MediaStore.MediaColumns.IS_PENDING, 1);
        Uri uri = cr.insert(collection, cv);
        if (uri == null) {
            throw new IOException("Download 폴더에 자리를 만들지 못했습니다");
        }
        try {
            OutputStream out = cr.openOutputStream(uri);
            if (out == null) {
                throw new IOException("Download 폴더에 쓰지 못했습니다");
            }
            copy(src, out);
            ContentValues done = new ContentValues();
            done.put(MediaStore.MediaColumns.IS_PENDING, 0);
            cr.update(uri, done, null, null);
        } catch (IOException e) {
            try {
                cr.delete(uri, null, null);
            } catch (Exception ignored) {
                // 남은 껍데기는 다음 저장 때 정리된다.
            }
            throw e;
        }
        String shown = displayName(cr, uri);
        return Environment.DIRECTORY_DOWNLOADS + "/" + (shown != null ? shown : name);
    }

    /** Download 폴더 안에서 같은 이름의 항목을 찾는다(없으면 {@code null}). */
    private static Uri findInDownloads(ContentResolver cr, Uri collection, String name) {
        Cursor c = null;
        try {
            c = cr.query(collection,
                    new String[] {MediaStore.MediaColumns._ID, MediaStore.MediaColumns.DISPLAY_NAME,
                        MediaStore.MediaColumns.RELATIVE_PATH},
                    MediaStore.MediaColumns.DISPLAY_NAME + "=?", new String[] {name}, null);
            if (c == null) {
                return null;
            }
            while (c.moveToNext()) {
                String path = c.getString(2);
                // RELATIVE_PATH 는 `Download/` 또는 `Download/하위/` — Download 폴더 것만 덮어쓴다.
                if (path == null || path.startsWith(Environment.DIRECTORY_DOWNLOADS)) {
                    return Uri.withAppendedPath(collection, c.getString(0));
                }
            }
        } catch (Exception ignored) {
            // 못 찾으면 그냥 새로 넣는다.
        } finally {
            if (c != null) {
                c.close();
            }
        }
        return null;
    }

    /** MediaStore 가 정한 실제 표시 이름(같은 이름이 있어 바뀌었을 수 있다). */
    private static String displayName(ContentResolver cr, Uri uri) {
        Cursor c = null;
        try {
            c = cr.query(uri, new String[] {MediaStore.MediaColumns.DISPLAY_NAME}, null, null, null);
            if (c != null && c.moveToFirst()) {
                return c.getString(0);
            }
        } catch (Exception ignored) {
            // 이름을 못 읽으면 부른 쪽이 요청한 이름을 그대로 쓴다.
        } finally {
            if (c != null) {
                c.close();
            }
        }
        return null;
    }

    @SuppressWarnings("deprecation") // API 29 부터는 MediaStore 를 쓴다(위 경로).
    private static String saveToPublicDir(Context ctx, File src, String name) throws IOException {
        File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
        if (dir == null) {
            throw new IOException("Download 폴더를 찾지 못했습니다");
        }
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IOException("Download 폴더를 만들지 못했습니다");
        }
        File target = new File(dir, name);
        OutputStream out = new FileOutputStream(target, false);
        try {
            copy(src, out);
        } finally {
            try {
                out.close();
            } catch (Exception ignored) {
                // 이미 닫혔다.
            }
        }
        MediaScannerConnection.scanFile(ctx, new String[] {target.getAbsolutePath()}, null, null);
        return Environment.DIRECTORY_DOWNLOADS + "/" + target.getName();
    }

    private static void copy(File src, OutputStream out) throws IOException {
        InputStream in = new FileInputStream(src);
        try {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
            out.flush();
        } finally {
            try {
                in.close();
            } catch (Exception ignored) {
                // 이미 닫혔다.
            }
            try {
                out.close();
            } catch (Exception ignored) {
                // 이미 닫혔다.
            }
        }
    }
}
