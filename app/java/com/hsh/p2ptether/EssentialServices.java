package com.hsh.p2ptether;

import android.content.Context;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * "인터넷 유지용 최소 시스템 서비스" 목록(설치된 것만 자동 제외).
 *
 * <p>허용하지 않은 앱의 패킷을 TUN 으로 받아 전부 버리는 방식이라, 허용한 앱 하나만
 * 인터넷을 쓰게 해도 그 앱이 **인터넷을 쓰려면** 구글 플레이 서비스·NetworkStack·WebView·
 * 다운로드 관리자 같은 시스템 연결 서비스가 같이 통신할 수 있어야 한다. 이들이 TUN 으로
 * 들어와 버려지면 허용한 앱까지 "인터넷 없음"처럼 보이거나 로그인·푸시·다운로드가 실패한다
 * (삼성 One UI 에서 특히).</p>
 *
 * <p>그래서 이 목록 중 **기기에 설치된 것만** VPN 예외에 자동으로 넣는다. 설치되지 않은 것은
 * 조용히 건너뛴다. 절대 자동으로 넣지 않는 것: `com.android.vending`(Play 스토어)과 그 밖의
 * 모든 사용자 앱 — 사용자가 직접 고르지 않으면 계속 막는다.</p>
 */
final class EssentialServices {

    private EssentialServices() {}

    /** 패키지 이름 9종(순서 고정). */
    static final String[] PACKAGES = {
        "com.google.android.gms",
        "com.google.android.gsf",
        "com.android.networkstack",
        "com.google.android.networkstack",
        "com.android.captiveportallogin",
        "com.google.android.captiveportallogin",
        "com.android.providers.downloads",
        "com.google.android.webview",
        "com.android.webview",
    };

    /** 기기에 설치된 것만 정렬해 돌려준다. */
    static List<String> installed(Context ctx) {
        List<String> out = new ArrayList<>();
        for (String pkg : PACKAGES) {
            if (Apps.isInstalled(ctx, pkg)) {
                out.add(pkg);
            }
        }
        Collections.sort(out);
        return out;
    }
}
