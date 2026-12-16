package com.hsh.p2ptether;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;

/**
 * 지금 인터넷이 어느 회선으로 들어오는지. 값은 Rust `firewall::NetworkKind` 와 같다.
 *
 * <p>우리가 연 VPN 회선은 건너뛰고 **실제 회선**(와이파이·모바일)을 본다. VPN 이 켜져 있으면
 * 기본 회선이 VPN 으로 바뀌므로 이 구분이 없으면 자기 자신을 보고 "기타 회선"으로 오판한다.</p>
 */
final class Networks {

    private Networks() {}

    static final int KIND_NONE = 0;
    static final int KIND_WIFI = 1;
    static final int KIND_CELLULAR = 2;
    static final int KIND_OTHER = 3;

    // getAllNetworks() 는 API 31 에서 대체 표시가 붙었지만, VPN 회선을 빼고 실제 회선을
    // 고르려면 지금도 이 방법뿐이다(비루팅 앱이 쓸 수 있는 다른 공개 API 가 없다).
    @SuppressWarnings("deprecation")
    static int currentKind(Context ctx) {
        ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            return KIND_NONE;
        }
        int fallback = KIND_NONE;
        try {
            Network[] all = cm.getAllNetworks();
            for (Network n : all) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                if (caps == null
                        || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    continue;
                }
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                    return KIND_WIFI;
                }
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                    fallback = KIND_CELLULAR;
                } else if (fallback == KIND_NONE) {
                    fallback = KIND_OTHER;
                }
            }
        } catch (Exception ignored) {
            return KIND_NONE;
        }
        return fallback;
    }

    static String label(int kind) {
        switch (kind) {
            case KIND_WIFI:
                return "와이파이";
            case KIND_CELLULAR:
                return "모바일 데이터";
            case KIND_OTHER:
                return "기타 회선";
            default:
                return "연결 없음";
        }
    }
}
