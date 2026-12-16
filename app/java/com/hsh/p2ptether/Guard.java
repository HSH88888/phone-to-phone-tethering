package com.hsh.p2ptether;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * 데이터 차단 규칙·표기 도우미.
 *
 * <p>판단 규칙의 **정본은 Rust 코어**(`rust/usbnet-core/src/firewall.rs`)다. 값은 JNI 로
 * 한 정수에 담겨 오고(터널 | 사유 &lt;&lt; 8), 여기서는 그 값을 풀어 화면 문구로 바꾸는 일만 한다.
 * 네이티브 라이브러리를 못 쓸 때만 {@link #decide} 의 자바 판을 쓴다 — 규칙은 같다.</p>
 */
final class Guard {

    private Guard() {}

    // --- JNI 로 오가는 값(정본: firewall.rs) -------------------------------

    static final int TUNNEL_NONE = 0;
    static final int TUNNEL_USB = 1;
    static final int TUNNEL_BLACKHOLE = 2;

    static final int REASON_IDLE = 0;
    static final int REASON_USB_CLIENT = 1;
    static final int REASON_DISABLED = 2;
    static final int REASON_NO_ALLOWLIST = 3;
    static final int REASON_NO_NETWORK = 4;
    static final int REASON_WIFI = 5;
    static final int REASON_BLOCK_CELLULAR = 6;
    static final int REASON_BLOCK_CAP = 7;
    static final int REASON_BLOCK_OTHER = 8;
    /** USB 인터넷 주는 중 — 차단 VPN 을 USB 가 끝날 때까지 미룬다. */
    static final int REASON_USB_SERVER = 9;
    /** 와이파이까지 차단 — `와이파이에서는 멈추기` 가 꺼져 있을 때. */
    static final int REASON_BLOCK_WIFI = 10;

    static final int LEVEL_UNSET = 0;
    static final int LEVEL_OK = 1;
    static final int LEVEL_WARNING = 2;
    static final int LEVEL_CRITICAL = 3;
    static final int LEVEL_EXCEEDED = 4;

    // --- 한도 기준 ---------------------------------------------------------

    /** 한 달 기준(기본) — 이번 달 1일 00:00 부터 지금까지를 한도와 비교한다. */
    static final int PERIOD_MONTHLY = 0;
    /** 하루 기준 — 오늘 0시 부터 지금까지를 비교한다. */
    static final int PERIOD_DAILY = 1;

    static String periodName(int period) {
        return period == PERIOD_DAILY ? "하루" : "한 달";
    }

    /** 토글 버튼 글자. */
    static String periodButton(int period) {
        return periodName(period) + " 기준";
    }

    /** 상단 카드의 사용량 행 이름 — 기준에 맞춰 바뀐다. */
    static String usageLabel(int period) {
        return period == PERIOD_DAILY ? "오늘 모바일" : "이번 달 모바일";
    }

    /** 상단 카드의 한도 행 이름 — 기준에 맞춰 바뀐다. */
    static String limitLabel(int period) {
        return period == PERIOD_DAILY ? "일일 한도" : "월간 한도";
    }

    static int tunnel(int packed) {
        return packed & 0xFF;
    }

    static int reason(int packed) {
        return (packed >> 8) & 0xFF;
    }

    /** 네이티브를 못 쓸 때 쓰는 자바 판 — `firewall.rs::decide` 와 같은 규칙. */
    static int decide(int session, int kind, boolean enabled, boolean capExceeded, int allowCount,
            boolean pauseOnWifi) {
        if (session == UsbNetService.SESSION_USB_CLIENT) {
            return REASON_USB_CLIENT << 8 | TUNNEL_USB;
        }
        if (!enabled) {
            return REASON_DISABLED << 8 | TUNNEL_NONE;
        }
        if (allowCount <= 0) {
            return REASON_NO_ALLOWLIST << 8 | TUNNEL_NONE;
        }
        if (session == UsbNetService.SESSION_USB_SERVER) {
            // 주는 폰은 이 VPN 을 쓰지 않는다 — 차단 VPN 이 남아 있으면 공유에 간섭한다.
            return REASON_USB_SERVER << 8 | TUNNEL_NONE;
        }
        if (kind == Networks.KIND_NONE) {
            return REASON_NO_NETWORK << 8 | TUNNEL_NONE;
        }
        if (kind == Networks.KIND_WIFI) {
            // 와이파이에서는 멈추기(기본) — 끄면 와이파이에서도 막는다, 사유만 다르게.
            return pauseOnWifi
                    ? REASON_WIFI << 8 | TUNNEL_NONE
                    : REASON_BLOCK_WIFI << 8 | TUNNEL_BLACKHOLE;
        }
        if (kind == Networks.KIND_CELLULAR) {
            return (capExceeded ? REASON_BLOCK_CAP : REASON_BLOCK_CELLULAR) << 8 | TUNNEL_BLACKHOLE;
        }
        return REASON_BLOCK_OTHER << 8 | TUNNEL_BLACKHOLE;
    }

    /** 화면에 보여 줄 상태 문장. */
    static String reasonLabel(int reason, int allowCount) {
        return reasonLabel(reason, allowCount, PERIOD_MONTHLY);
    }

    /** 화면에 보여 줄 상태 문장(한도 기준을 반영). */
    static String reasonLabel(int reason, int allowCount, int period) {
        switch (reason) {
            case REASON_USB_CLIENT:
                return "USB 터널로 인터넷 받는 중 — 차단은 USB 뒤로 미룹니다";
            case REASON_USB_SERVER:
                return "USB 인터넷 주는 중 — 차단은 USB 뒤로 미룹니다";
            case REASON_DISABLED:
                return "차단 꺼짐";
            case REASON_NO_ALLOWLIST:
                return "허용할 앱을 하나 이상 골라 주세요";
            case REASON_NO_NETWORK:
                return "인터넷 연결 없음";
            case REASON_WIFI:
                return "와이파이 연결 — 차단을 잠시 풀었습니다";
            case REASON_BLOCK_CELLULAR:
                return "모바일 데이터 차단 중 · 허용 " + allowCount + "개";
            case REASON_BLOCK_CAP:
                // 한도 초과면 허용 앱까지 전부 막히므로 "허용 N개"를 붙이지 않는다.
                return (period == PERIOD_DAILY ? "오늘" : "이번 달")
                        + " 한도 초과로 전체 차단 중";
            case REASON_BLOCK_OTHER:
                return "모바일 데이터 차단 중 · 허용 " + allowCount + "개";
            case REASON_BLOCK_WIFI:
                return "와이파이까지 차단 중 · 허용 " + allowCount + "개";
            default:
                return "대기 중";
        }
    }

    // --- 허용 목록 ---------------------------------------------------------

    /** VPN 에 넘길 정렬된 패키지 목록(사용자가 고른 앱 + 자동 허용 시스템 서비스). */
    static List<String> effective(Collection<String> user, Collection<String> system) {
        List<String> out = new ArrayList<>();
        addClean(out, user);
        addClean(out, system);
        Collections.sort(out);
        return out;
    }

    private static void addClean(List<String> out, Collection<String> from) {
        if (from == null) {
            return;
        }
        for (String p : from) {
            if (p == null) {
                continue;
            }
            String t = p.trim();
            if (!t.isEmpty() && !out.contains(t)) {
                out.add(t);
            }
        }
    }

    /** 터널을 "무엇을 빼고 만들었는지" 비교하는 열쇠. */
    static String key(List<String> packages) {
        StringBuilder sb = new StringBuilder();
        for (String p : packages) {
            sb.append(p).append('\n');
        }
        return sb.toString();
    }

    // --- 한도 --------------------------------------------------------------

    /** "1.5" 와 단위 → 바이트. 한도 없음은 0, 잘못된 입력은 -1. */
    static long parseCapBytes(String text, boolean unitGb) {
        if (text == null) {
            return 0;
        }
        String t = text.trim().toLowerCase(Locale.US).replace(",", "").replace(" ", "");
        t = t.replace("바이트", "");
        if (t.isEmpty()) {
            return 0;
        }
        boolean gb = unitGb;
        if (t.endsWith("gb")) {
            gb = true;
            t = t.substring(0, t.length() - 2);
        } else if (t.endsWith("mb")) {
            gb = false;
            t = t.substring(0, t.length() - 2);
        }
        double v;
        try {
            v = Double.parseDouble(t);
        } catch (NumberFormatException e) {
            return -1;
        }
        if (Double.isNaN(v) || Double.isInfinite(v)) {
            return -1;
        }
        if (v == 0) {
            return 0;
        }
        if (v < 0) {
            return -1;
        }
        double bytes = v * (gb ? 1_000_000_000d : 1_000_000d);
        if (bytes > 1_000_000_000_000_000d) {
            return -1;
        }
        return Math.round(bytes);
    }

    /** 바이트 → "182 MB"(10진 단위, 통신사 요금 표기와 같게). */
    static String bytes(long bytes) {
        if (bytes < 1000) {
            return bytes + " B";
        }
        String[] units = {"KB", "MB", "GB", "TB"};
        double v = bytes;
        int i = -1;
        while (v >= 1000.0 && i < units.length - 1) {
            v /= 1000.0;
            i++;
        }
        if (v >= 100.0) {
            return String.format(Locale.US, "%.0f %s", v, units[i]);
        }
        return String.format(Locale.US, "%.1f %s", v, units[i]);
    }

    /** 사용률(%). 한도가 없으면 0. */
    static double percent(long used, long limit) {
        if (limit <= 0) {
            return 0;
        }
        return used * 100.0 / limit;
    }

    /** 한도 단계 — 네이티브를 못 쓸 때의 자바 판(`firewall.rs::cap_level`). */
    static int capLevel(long used, long limit) {
        if (limit <= 0) {
            return LEVEL_UNSET;
        }
        double p = percent(used, limit);
        if (p >= 100.0) {
            return LEVEL_EXCEEDED;
        }
        if (p >= 90.0) {
            return LEVEL_CRITICAL;
        }
        if (p >= 70.0) {
            return LEVEL_WARNING;
        }
        return LEVEL_OK;
    }

    static boolean capExceeded(long used, long limit) {
        return limit > 0 && used >= limit;
    }
}
