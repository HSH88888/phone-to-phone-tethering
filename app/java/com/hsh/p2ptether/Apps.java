package com.hsh.p2ptether;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 설치된 앱 목록.
 *
 * <p>VPN 의 `addDisallowedApplication` 에 넘기는 값이 **패키지 이름**이므로 여기서 이름표와
 * 섞이면 허용한 앱이 막히는 사고가 난다. 화면에는 이름표를 보여 주되 저장은 패키지 이름으로만
 * 한다.</p>
 */
final class Apps {

    private Apps() {}

    /** 목록 한 줄. */
    static final class Entry {
        final String pkg;
        final String label;
        final boolean system;
        /** 런처에 뜨는 앱인가(`시스템 앱까지 보기` 를 끄면 이 앱만 보여 준다). */
        final boolean launcher;

        Entry(String pkg, String label, boolean system, boolean launcher) {
            this.pkg = pkg;
            this.label = label;
            this.system = system;
            this.launcher = launcher;
        }
    }

    /** 런처에 뜨는 앱(사용자가 실제로 쓰는 앱) — 시스템 앱은 빼고 준다. */
    static List<Entry> launchable(Context ctx) {
        List<Entry> out = new ArrayList<>();
        for (Entry e : all(ctx)) {
            if (e.launcher) {
                out.add(e);
            }
        }
        return out;
    }

    /**
     * 설치된 앱 전체(시스템 앱 포함) — `시스템 앱까지 보기` 목록.
     *
     * <p>정렬은 한앱 데이터와 같다: 일반 앱 먼저(이름 순), 그 뒤 시스템 앱(이름 순).</p>
     */
    static List<Entry> all(Context ctx) {
        PackageManager pm = ctx.getPackageManager();
        Map<String, Entry> map = new LinkedHashMap<>();
        java.util.Set<String> launching = new java.util.HashSet<>();
        Intent intent = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        try {
            for (ResolveInfo ri : pm.queryIntentActivities(intent, 0)) {
                if (ri.activityInfo != null && ri.activityInfo.packageName != null) {
                    launching.add(ri.activityInfo.packageName);
                }
            }
        } catch (Exception ignored) {
            // 런처 목록을 못 읽어도 설치 목록으로 계속한다.
        }
        try {
            for (ApplicationInfo info : pm.getInstalledApplications(0)) {
                if (info.packageName.equals(ctx.getPackageName())) {
                    continue;
                }
                boolean system = (info.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
                CharSequence label = pm.getApplicationLabel(info);
                map.put(info.packageName, new Entry(info.packageName,
                        label == null ? info.packageName : label.toString(),
                        system, launching.contains(info.packageName)));
            }
        } catch (Exception ignored) {
            // 목록이 비어도 앱은 동작한다.
        }
        ArrayList<Entry> out = new ArrayList<>(map.values());
        Collections.sort(out, new Comparator<Entry>() {
            @Override
            public int compare(Entry a, Entry b) {
                if (a.system != b.system) {
                    return a.system ? 1 : -1;
                }
                return a.label.compareToIgnoreCase(b.label);
            }
        });
        return out;
    }

    /** 앱 아이콘(없으면 null). 허용 앱 목록 줄에 보여 준다. */
    static android.graphics.drawable.Drawable icon(Context ctx, String pkg) {
        try {
            return ctx.getPackageManager().getApplicationIcon(pkg);
        } catch (Exception e) {
            return null;
        }
    }

    static final Comparator<Entry> BY_LABEL = new Comparator<Entry>() {
        @Override
        public int compare(Entry a, Entry b) {
            return a.label.compareToIgnoreCase(b.label);
        }
    };

    /** 패키지 하나의 정보. 없으면 null. */
    static Entry entry(Context ctx, String pkg) {
        if (pkg == null || pkg.isEmpty()) {
            return null;
        }
        PackageManager pm = ctx.getPackageManager();
        try {
            ApplicationInfo info = pm.getApplicationInfo(pkg, 0);
            CharSequence label = pm.getApplicationLabel(info);
            boolean system = (info.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
            return new Entry(pkg, label == null ? pkg : label.toString(), system, false);
        } catch (Exception e) {
            return null;
        }
    }

    static boolean isInstalled(Context ctx, String pkg) {
        try {
            ctx.getPackageManager().getApplicationInfo(pkg, 0);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    static String labelOf(Context ctx, String pkg) {
        Entry e = entry(ctx, pkg);
        return e == null ? pkg : e.label;
    }
}
