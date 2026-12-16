package com.hsh.p2ptether;

import android.app.AppOpsManager;
import android.app.usage.NetworkStats;
import android.app.usage.NetworkStatsManager;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.TrafficStats;
import android.os.Process;
import android.provider.Settings;

import java.util.Calendar;

/**
 * 모바일 데이터 사용량 — 오늘 또는 이번 달.
 *
 * <p>1순위 `NetworkStatsManager`(기준 구간 0시·1일 00:00 ~ 지금, 기기 전체).
 * `PACKAGE_USAGE_STATS` 권한이 없으면 SecurityException 이 나므로 2순위 `TrafficStats`
 * (부팅 후 누적)로 물러선다. 어느 쪽이든 권한이 없어도 앱이 죽지 않는다 — 화면이
 * [사용량 접근 권한 열기] 로 안내하고, 권한이 없을 때는 자동 차단을 켜지 않는다.</p>
 */
final class Usage {

    private Usage() {}

    /** 사용량 접근 권한(AppOps GET_USAGE_STATS)이 있는가. */
    // checkOpNoThrow 는 API 29 에서 unsafeCheckOpNoThrow 로 대체 표시가 붙었다. minSdk 26
    // 까지 같은 코드로 확인하려면 이 호출을 쓴다(동작은 같다).
    @SuppressWarnings("deprecation")
    static boolean hasAccess(Context ctx) {
        AppOpsManager ops = (AppOpsManager) ctx.getSystemService(Context.APP_OPS_SERVICE);
        if (ops == null) {
            return false;
        }
        try {
            int mode = ops.checkOpNoThrow(
                    AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.getPackageName());
            return mode == AppOpsManager.MODE_ALLOWED;
        } catch (Exception e) {
            return false;
        }
    }

    /** 오늘 0시부터 지금까지 모바일 rx+tx. 권한이 없으면 부팅 후 누적값(정확하지 않음). */
    static long todayMobileBytes(Context ctx) {
        return mobileBytes(ctx, Guard.PERIOD_DAILY);
    }

    /** 이번 달 1일 00:00 부터 지금까지 모바일 rx+tx. */
    static long monthMobileBytes(Context ctx) {
        return mobileBytes(ctx, Guard.PERIOD_MONTHLY);
    }

    /**
     * 한도 기준에 맞는 사용량 — {@link Guard#PERIOD_MONTHLY} 면 이번 달,
     * {@link Guard#PERIOD_DAILY} 면 오늘.
     */
    @SuppressWarnings("deprecation") // TYPE_MOBILE 로 거르는 오버로드는 API 30 에서 대체됐지만 그대로 동작한다.
    static long mobileBytes(Context ctx, int period) {
        boolean monthly = period != Guard.PERIOD_DAILY;
        long start = monthly ? startOfMonth() : startOfToday();
        long now = System.currentTimeMillis();
        try {
            NetworkStatsManager mgr =
                    (NetworkStatsManager) ctx.getSystemService(Context.NETWORK_STATS_SERVICE);
            if (mgr != null) {
                NetworkStats.Bucket b =
                        mgr.querySummaryForDevice(ConnectivityManager.TYPE_MOBILE, null, start, now);
                if (b != null) {
                    long v = b.getRxBytes() + b.getTxBytes();
                    if (v > 0) {
                        return v;
                    }
                }
            }
        } catch (Exception ignored) {
            // 권한 없음·기기 미지원 — 아래 TrafficStats 로.
        }
        long rx = TrafficStats.getMobileRxBytes();
        long tx = TrafficStats.getMobileTxBytes();
        if (rx < 0 || tx < 0) {
            return 0;
        }
        return rx + tx;
    }

    private static long startOfToday() {
        Calendar c = Calendar.getInstance();
        c.set(Calendar.HOUR_OF_DAY, 0);
        c.set(Calendar.MINUTE, 0);
        c.set(Calendar.SECOND, 0);
        c.set(Calendar.MILLISECOND, 0);
        return c.getTimeInMillis();
    }

    private static long startOfMonth() {
        Calendar c = Calendar.getInstance();
        c.set(Calendar.DAY_OF_MONTH, 1);
        c.set(Calendar.HOUR_OF_DAY, 0);
        c.set(Calendar.MINUTE, 0);
        c.set(Calendar.SECOND, 0);
        c.set(Calendar.MILLISECOND, 0);
        return c.getTimeInMillis();
    }

    /** 설정 → 사용량 접근 화면. */
    static Intent accessIntent(Context ctx) {
        return new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }
}
