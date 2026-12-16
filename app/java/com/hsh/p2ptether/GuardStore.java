package com.hsh.p2ptether;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 데이터 차단 설정(SharedPreferences). 화면과 서비스가 같은 파일을 본다.
 *
 * <p>허용 목록은 정렬된 CSV 로 저장한다 — 패키지 이름이 섞이면 허용한 앱이 막히는
 * 사고가 나므로(이름표가 아니라 패키지 이름만) 저장·복원에서 정렬과 공백 제거를 지킨다.</p>
 */
final class GuardStore {

    private static final String PREFS = "guard";
    private static final String KEY_ENABLED = "enabled";
    private static final String KEY_ALLOWLIST = "allowlist_csv";
    private static final String KEY_CAP_BYTES = "cap_bytes";
    private static final String KEY_CAP_MONTHLY = "cap_monthly";
    private static final String KEY_PAUSE_WIFI = "pause_on_wifi";
    private static final String KEY_AUTO_ALLOW_SYSTEM = "auto_allow_system";

    private final SharedPreferences prefs;

    GuardStore(Context ctx) {
        prefs = ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    boolean enabled() {
        return prefs.getBoolean(KEY_ENABLED, false);
    }

    void setEnabled(boolean on) {
        prefs.edit().putBoolean(KEY_ENABLED, on).apply();
    }

    /** 사용자가 고른 허용 앱(패키지 이름). */
    List<String> allowList() {
        String csv = prefs.getString(KEY_ALLOWLIST, "");
        List<String> out = new ArrayList<>();
        if (csv == null) {
            return out;
        }
        for (String part : csv.split(",")) {
            String t = part.trim();
            if (!t.isEmpty() && !out.contains(t)) {
                out.add(t);
            }
        }
        Collections.sort(out);
        return out;
    }

    boolean isAllowed(String pkg) {
        return allowList().contains(pkg);
    }

    /** 앱 하나를 허용/해제하고 지금 상태를 돌려준다. */
    boolean toggle(String pkg) {
        if (pkg == null) {
            return false;
        }
        Set<String> set = new LinkedHashSet<>(allowList());
        boolean now;
        if (set.contains(pkg)) {
            set.remove(pkg);
            now = false;
        } else {
            set.add(pkg);
            now = true;
        }
        save(set);
        return now;
    }

    void setAllowed(String pkg, boolean allowed) {
        Set<String> set = new LinkedHashSet<>(allowList());
        boolean changed = allowed ? set.add(pkg) : set.remove(pkg);
        if (changed) {
            save(set);
        }
    }

    private void save(Set<String> set) {
        List<String> sorted = new ArrayList<>(set);
        Collections.sort(sorted);
        prefs.edit().putString(KEY_ALLOWLIST, join(sorted)).apply();
    }

    private static String join(List<String> list) {
        StringBuilder sb = new StringBuilder();
        for (String p : list) {
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(p);
        }
        return sb.toString();
    }

    /** 오늘 일일 한도(바이트). 0 = 한도 없음. */
    long capBytes() {
        return prefs.getLong(KEY_CAP_BYTES, 0L);
    }

    void setCapBytes(long bytes) {
        prefs.edit().putLong(KEY_CAP_BYTES, Math.max(0L, bytes)).apply();
    }

    /**
     * 한도 기준 — {@link Guard#PERIOD_MONTHLY}(기본) 또는 {@link Guard#PERIOD_DAILY}.
     *
     * <p>저장된 값이 없으면 **한 달 기준**이다. 이동통신 요금제는 보통 한 달 단위라
     * 그쪽이 기본값이 자연스럽고, 사용자가 [하루 기준]을 고를 때만 그 값이 저장된다.</p>
     */
    int capPeriod() {
        return prefs.getBoolean(KEY_CAP_MONTHLY, true)
                ? Guard.PERIOD_MONTHLY
                : Guard.PERIOD_DAILY;
    }

    void setCapPeriod(int period) {
        prefs.edit().putBoolean(KEY_CAP_MONTHLY, period != Guard.PERIOD_DAILY).apply();
    }

    /**
     * `와이파이에서는 멈추기` — 기본값 **켜짐**.
     *
     * <p>켜져 있으면 와이파이에 붙어 있는 동안 차단 VPN 을 내리고, 끄면 와이파이에서도
     * 모바일과 똑같이 막는다(한앱 데이터 v2.0.2 와 같은 기본값·이름).</p>
     */
    boolean pauseOnWifi() {
        return prefs.getBoolean(KEY_PAUSE_WIFI, true);
    }

    void setPauseOnWifi(boolean on) {
        prefs.edit().putBoolean(KEY_PAUSE_WIFI, on).apply();
    }

    /**
     * `인터넷 유지용 최소 시스템 서비스 자동 허용` — 기본값 **켜짐**.
     *
     * <p>Google Play 서비스·NetworkStack 같은 연결 서비스를 자동으로 VPN 예외에 넣는다.
     * 설치된 것만 넣는다({@link EssentialServices#installed}).</p>
     */
    boolean autoAllowSystem() {
        return prefs.getBoolean(KEY_AUTO_ALLOW_SYSTEM, true);
    }

    void setAutoAllowSystem(boolean on) {
        prefs.edit().putBoolean(KEY_AUTO_ALLOW_SYSTEM, on).apply();
    }
}
