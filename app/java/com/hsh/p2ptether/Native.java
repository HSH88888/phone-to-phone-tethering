package com.hsh.p2ptether;

/** Rust 코어(`libusbnet.so`)와 자바 사이의 다리. fd 와 숫자·패킷 목록만 주고받는다. */
public final class Native {
    static {
        System.loadLibrary("usbnet");
    }

    private Native() {}

    /** USB 파이프(자바→네이티브), USB 파이프(네이티브→자바), TUN, 로그 파이프 fd 로 엔진을 시작한다. 0 = 성공. */
    public static native int start(int usbIn, int usbOut, int tun, int log, int role);

    /** 엔진과 그 스레드를 멈춘다. */
    public static native int stop();

    public static native long rxBytes();

    public static native long txBytes();

    public static native int conns();

    public static native int rttMs();

    /** 상대 폰 역할: 0 = 인터넷 주기(서버), 1 = 인터넷 받기(클라이언트), 255 = 모름. */
    public static native int peerRole();

    /** 링크 상태: 0 = 끊김, 1 = 살아 있음, 2 = 오류. */
    public static native int linkState();

    public static native long tcpOpen();

    public static native long udpOpen();

    /** 코어 버전(2.0.3 → 20003). */
    public static native int version();

    /** 상대 폰 앱 버전(HELLO 로 받은 20002 같은 값). 0 = 구버전/모름. */
    public static native int peerAppVer();

    // --- 앱(APK) USB 전송 --------------------------------------------------
    //
    // 파일 경로 문자열은 JNI 로 넘기지 않는다 — 자바가 자기 파일을 열어 fd 만 넘기고
    // 네이티브가 복제(dup)해 쓴다(이 클래스의 원칙: fd 와 숫자만 오간다).

    /** 받은 APK 를 저장할 파일을 열어 그 fd 를 등록한다. 엔진 시작 전에 불러도 된다. 0 = 성공. */
    public static native int setApkRecvFd(int fd);

    /** 내 APK 파일을 연 fd 를 넘겨 상대 폰으로 보낸다. 0 = 시작함, 음수 = 실패. */
    public static native int sendApkFd(int fd);

    /** APK 전송 상태 — 상태 상수는 아래와 같다. */
    public static native int apkState();

    /** 마지막 실패 이유(ERR_*). */
    public static native int apkError();

    /** 지금까지 옮긴 바이트 수. */
    public static native long apkProgress();

    /** 이번(또는 마지막) 전송의 전체 바이트 수. */
    public static native long apkTotal();

    /** 이번(또는 마지막) 전송의 앱 버전 — 받을 때는 상대가 알려 준 버전. */
    public static native int apkAppVer();

    /** 끝난 전송 상태를 IDLE 로 되돌린다(설치 안내를 처리한 뒤). */
    public static native int apkReset();

    // APK 전송 상태 — Rust `apk::STATE_*` 와 값이 같다.
    public static final int APK_IDLE = 0;
    public static final int APK_SENDING = 1;
    public static final int APK_RECEIVING = 2;
    public static final int APK_SENT = 3;
    public static final int APK_RECEIVED = 4;
    public static final int APK_FAILED = 5;

    // APK 실패 이유 — Rust `apk::ERR_*` 와 값이 같다.
    public static final int APK_ERR_NONE = 0;
    public static final int APK_ERR_NO_FILE = 1;
    public static final int APK_ERR_IO = 2;
    public static final int APK_ERR_LINK = 3;
    public static final int APK_ERR_SIZE = 4;
    public static final int APK_ERR_CRC = 5;
    public static final int APK_ERR_BUSY = 6;

    // --- 데이터 차단 -------------------------------------------------------

    /** 차단 VPN 의 TUN fd 로 블랙홀 드레인을 시작한다. 0 = 성공. */
    public static native int startBlackhole(int tun);

    /** 드레인을 멈춘다(fd 는 네이티브가 닫는다). */
    public static native int stopBlackhole();

    /** 지금까지 버린 패킷 수. */
    public static native long blackholePackets();

    /** 지금까지 버린 바이트 수. */
    public static native long blackholeBytes();

    /**
     * VPN 모드를 판단한다 — (터널 | 사유 &lt;&lt; 8).
     *
     * @param session   0 = 없음, 1 = USB 주기, 2 = USB 받기
     * @param kind      0 = 연결 없음, 1 = 와이파이, 2 = 모바일, 3 = 기타
     * @param pauseOnWifi 와이파이에서 차단을 내릴지(기본 true)
     */
    public static native int decide(int session, int kind, boolean enabled, boolean capExceeded,
            int allowlist, boolean pauseOnWifi);

    /** 오늘 사용량·일일 한도 단계(0 없음, 1 여유, 2 주의, 3 거의 다 씀, 4 초과). */
    public static native int capLevel(long used, long limit);
}
