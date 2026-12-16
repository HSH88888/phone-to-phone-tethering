package com.hsh.p2ptether;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.hardware.usb.UsbManager;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;

import java.io.File;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Collections;
import java.util.List;

/**
 * USB 인터넷 터널과 데이터 차단을 **하나의 서비스, 하나의 VPN 상태머신**으로 유지한다.
 *
 * <p>안드로이드는 VPN 을 한 번에 하나만 허용하므로 두 기능이 각자 VpnService 를 열면 서로
 * 빼앗는다. 그래서 이 서비스가 지금 VPN 을 무엇으로 열어야 하는지 스스로 정한다.</p>
 *
 * <ul>
 *   <li><b>USB 인터넷 받기(클라이언트)</b>: VPN 은 USB-C 터널(`0.0.0.0/0` → Rust 코어).
 *       이때 회선 변화 콜백은 절대 이 VPN 을 건드리지 않는다(가드).
 *       **VPN 은 USB 핸드셰이크가 끝난 뒤에만 연다** — 버튼을 누르고 케이블을 기다리는
 *       동안에는 이 폰의 와이파이/LTE 가 그대로 동작한다(v2.0.5).
 *       폰에 IPv6 주소가 있으면 `::/0` 도 TUN 안으로 들여 IPv6 소량 누수를 막는다(v2.0.11 —
 *       코어는 IPv4 만 중계하므로 그 패킷은 TUN 안에서 버려진다).</li>
 *   <li><b>데이터 차단</b>: VPN 은 블랙홀. 허용 앱은 `addDisallowedApplication` 으로 VPN 밖에서
 *       통신하고, 나머지 앱의 패킷은 TUN 으로 들어와 Rust 드레인이 그대로 버린다.
 *       다시 구성할 때는 **새 인터페이스를 먼저 열고** 이전 서술자를 나중에 닫는다(v2.0.11 —
 *       닫았다 여는 순서에서 생기던 누수 틈을 없앴다).</li>
 *   <li><b>USB 인터넷 주기(서버)</b>: 주는 폰은 VPN 을 쓰지 않는다(중계는 `std::net`). 차단
 *       VPN 이 켜져 있으면(특히 한도 초과) USB 공유에 간섭하므로 주는 동안은 내리고,
 *       주기를 멈추면 `reapply` 가 스스로 다시 켠다.</li>
 *   <li><b>USB 중지·케이블 끊김</b>: USB VPN 을 즉시 닫아 폰을 원래 와이파이/LTE 로 돌려준다.
 *       차단 스위치가 켜져 있으면 데이터 차단 규칙대로 다시 판단한다.</li>
 *   <li><b>와이파이</b>: 차단 VPN 을 자동으로 풀고, 모바일로 돌아오면 다시 켠다.</li>
 * </ul>
 *
 * <p>판단 자체는 Rust 코어(`Native.decide`)가 한다 — 화면·로그·테스트가 같은 규칙을 본다.</p>
 */
public class UsbNetService extends VpnService implements UsbLink.Listener {

    /** 사용자에게 보이는 앱 이름 — 알림 제목·알림 채널·VPN 세션 이름에 쓴다(한 곳에서 관리). */
    private static final String APP_NAME = MainActivity.APP_NAME;

    public static final String ACTION_START = "com.hsh.p2ptether.START";
    public static final String ACTION_STOP = "com.hsh.p2ptether.STOP";
    /** 설정(차단 스위치·허용 앱·한도)이 바뀌었을 때 즉시 반영. */
    public static final String ACTION_GUARD = "com.hsh.p2ptether.GUARD";
    public static final String EXTRA_ROLE = "role";

    public static final int ROLE_SERVER = 0;
    public static final int ROLE_CLIENT = 1;

    /** 판단 입력으로 넘기는 세션 상태 — Rust `Session` 과 값이 같다. */
    public static final int SESSION_IDLE = 0;
    public static final int SESSION_USB_SERVER = 1;
    public static final int SESSION_USB_CLIENT = 2;

    // VPN 이 지금 무엇으로 열려 있는지(서비스 내부).
    private static final int VPN_NONE = 0;
    private static final int VPN_USB = 1;
    private static final int VPN_BLOCK = 2;

    private static final String CHANNEL = "usbnet";
    private static final int NOTIF_ID = 4661;

    /**
     * USB 터널 VPN 안에서 IPv6 를 받아 두는(그리고 버리는) 주소.
     *
     * <p>USB 터널 코어는 IPv4 만 중계한다. 그런데 VPN 에 IPv6 주소·기본 경로를 넣지 않으면
     * IPv6 를 쓰는 앱·시스템의 작은 패킷이 VPN 밖(와이파이/LTE)으로 새어 나가 모바일 데이터를
     * 조금씩 먹는다. `::/0` 을 TUN 으로 끌어오면 그 패킷은 TUN 에서 읽혀 그대로 버려진다 —
     * 새는 것보다 IPv6 가 안 되는 편이 낫다(사용자가 원한 "누수 차단").</p>
     */
    private static final String V6_SINK_ADDRESS = "fd00:10::2";

    /** 한도 확인 주기. */
    private static final long CAP_TICK_MS = 20_000L;

    // --- 화면이 읽는 상태(같은 프로세스) ------------------------------------

    public static volatile boolean running = false;
    public static volatile int mode = -1;
    public static volatile String usbStatus = "미연결";
    public static volatile String lastError = "";

    /** 차단 스위치(사용자가 켜 둔 값) — 서비스가 다시 읽어 갱신한다. */
    public static volatile boolean guardOn = false;
    /** 차단 VPN 이 실제로 살아 있는가. */
    public static volatile boolean guardActive = false;
    /** 판단 사유(Guard.REASON_*). */
    public static volatile int guardReason = Guard.REASON_IDLE;
    public static volatile String guardStatus = "차단 꺼짐";
    public static volatile int allowCount = 0;
    public static volatile int systemAllowCount = 0;
    public static volatile String networkLabel = "연결 없음";
    public static volatile long capBytes = 0;
    /** 한도 기준에 맞춘 사용량 — 월간이면 이번 달, 일간이면 오늘(바이트). */
    public static volatile long capUsedBytes = 0;
    /** 한도 기준(Guard.PERIOD_*) — 화면 표기에도 쓴다. */
    public static volatile int capPeriod = Guard.PERIOD_MONTHLY;
    public static volatile int capLevel = Guard.LEVEL_UNSET;
    public static volatile boolean usagePermission = false;
    /** 케이블이 다시 붙으면 인터넷 받기를 자동으로 다시 시작할지. */
    public static volatile boolean restoreClient = false;

    private static volatile UsbNetService instance;

    private UsbLink link;
    private ParcelFileDescriptor vpn;
    private int vpnKind = VPN_NONE;
    /** 이 VPN 을 무엇을 빼고 만들었는지(정렬된 패키지 목록). */
    private String establishedFor = "";
    private int role = ROLE_SERVER;
    /** USB VPN 을 잠시 내려 차단 VPN 이 대신하고 있는가. */
    private boolean usbVpnSuspended = false;
    /** USB VPN 에 IPv6 검은구멍 주소·경로를 넣었는가(로그 표시용). */
    private boolean usbVpnV6 = false;

    private Handler main;
    private ConnectivityManager.NetworkCallback netCallback;
    /** 마지막으로 로그에 남긴 차단 상태 — 같은 상태를 20초마다 다시 찍지 않으려고. */
    private String lastLoggedStatus = null;
    /** applyUnderlyingNetworks 가 마지막으로 고른 회선과 그때의 VPN 종류 — 같은 값을 되풀이해 넣지 않으려고. */
    private int lastAppliedKind = -1;
    private Network lastUnderlying = null;
    /** 로그에 쓰는 "지금 VPN 이 어느 회선 위에 있는지" 한 줄. */
    private String underlyingNote = "";
    private String lastUnderlyingNote = "";
    /** 한도 초과를 이미 로그에 남겼는가 — 넘는 순간 한 번만. */
    private boolean capOverLogged = false;
    private boolean capTicking;

    /** 화면이 USB 액세서리 연결을 알릴 때 쓰는 통로. */
    public static void connectUsb() {
        UsbNetService s = instance;
        if (s != null && s.link != null) {
            s.link.connect();
        }
    }

    /** 액티비티가 설정을 바꾼 뒤 서비스를 깨워 반영시킨다. */
    static void poke(Context ctx) {
        Intent i = new Intent(ctx, UsbNetService.class);
        i.setAction(ACTION_GUARD);
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                ctx.startForegroundService(i);
            } else {
                ctx.startService(i);
            }
        } catch (Exception e) {
            AppLog.add("데이터 차단 반영 요청 실패: " + e);
        }
    }

    // --- 생명주기 ----------------------------------------------------------

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        main = new Handler(Looper.getMainLooper());
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null && Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL, APP_NAME + " · 데이터 차단", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("USB-C 로 인터넷을 주고받거나 데이터를 막는 동안 표시됩니다");
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }
        startForeground(NOTIF_ID, buildNotification("대기 중"));
        registerNetworkCallback();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        AppLog.add("서비스 요청: " + (action == null ? "(시스템 재시작)" : action));

        if (ACTION_STOP.equals(action)) {
            stopUsb("사용자가 중지했습니다");
            // 차단 스위치는 사용자가 켜 둔 값을 존중한다 — 중지 뒤에도 켜져 있으면 계속 막는다.
            reapply("USB 중지");
            maybeStop();
            return START_STICKY;
        }
        if (ACTION_START.equals(action)) {
            int r = intent.getIntExtra(EXTRA_ROLE, ROLE_SERVER);
            if (r == ROLE_CLIENT) {
                restoreClient = false;
            }
            AppLog.clear();
            AppLog.add(r == ROLE_CLIENT ? "인터넷 받기 모드를 시작합니다" : "인터넷 주기 모드를 시작합니다");
            beginUsb(r);
            return START_STICKY;
        }
        if (ACTION_GUARD.equals(action)) {
            reapply("설정 변경");
            maybeStop();
            return START_STICKY;
        }
        if (UsbManager.ACTION_USB_ACCESSORY_ATTACHED.equals(action)) {
            AppLog.add("USB 액세서리 연결 — 터널을 엽니다");
            if (link != null) {
                link.connect();
            } else if (!running && restoreClient) {
                // 케이블이 끊겨 차단 모드로 내려갔던 상태 — 다시 받기로 돌아간다.
                AppLog.add("케이블이 다시 붙었습니다 — 인터넷 받기를 다시 시작합니다");
                restoreClient = false;
                beginUsb(ROLE_CLIENT);
            } else if (!running) {
                AppLog.add("모드를 고르면 이 USB-C 연결로 바로 시작합니다");
            }
            return START_STICKY;
        }
        // 시스템이 서비스를 다시 깨운 경우: 저장된 설정으로 차단 상태를 복원한다.
        if (!running) {
            AppLog.add("서비스가 다시 시작되었습니다 — 저장된 설정으로 복원합니다");
        }
        reapply("설정 복원");
        maybeStop();
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        AppLog.add("다른 앱이 VPN 을 가져갔습니다 — 터널과 차단을 닫습니다");
        lastError = "다른 VPN 앱";
        vpn = null;
        vpnKind = VPN_NONE;
        establishedFor = "";
        guardActive = false;
        if (link != null) {
            link.stop();
            link = null;
        }
        try {
            Native.stop();
            Native.stopBlackhole();
        } catch (Throwable ignored) {
            // 네이티브가 없어도 조용히 정리한다.
        }
        running = false;
        mode = -1;
        usbStatus = "미연결";
        guardStatus = "다른 VPN 앱이 켜져 중지됨";
        updateNotification();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        main.removeCallbacksAndMessages(null);
        capTicking = false;
        stopUsb(null);
        closeVpn(null);
        unregisterNetworkCallback();
        instance = null;
        super.onDestroy();
    }

    // --- USB 터널 ----------------------------------------------------------

    private void beginUsb(int newRole) {
        stopUsb(null);
        role = newRole;
        mode = newRole;
        usbVpnSuspended = false;

        int tunFd = -1;
        if (newRole == ROLE_CLIENT) {
            // **지연 오픈**: 여기서 VPN 을 열지 않는다. 케이블을 기다리는 동안 0.0.0.0/0 을
            // 가로채면 폰의 와이파이·인터넷이 통째로 먹통이 된다. USB 핸드셰이크가 끝나
            // UsbLink 가 onUsbLinkReady 를 부르는 순간에만 establishUsbVpn() 으로 연다.
            usbVpnSuspended = true;
            AppLog.add("인터넷 받기 준비 — 케이블이 이어지는 순간에만 USB VPN 을 엽니다 "
                    + "(그 전까지 이 폰은 와이파이/LTE 를 그대로 씁니다)");
        } else if (vpnKind == VPN_USB) {
            // 받기 → 주기 로 바꾼 경우에만 USB 터널 VPN 을 닫는다.
            // 차단 VPN 은 그대로 두고 reapply 가 판단하게 한다(껐다 켜면 잠깐 뚫린다).
            closeVpn("주기 모드");
        }

        link = new UsbLink(this, this);
        running = true;
        prepareApkTarget();
        link.begin(newRole, tunFd);
        AppLog.add("연결 순서 — " + UsbLink.ORDER_STEP1 + " → " + UsbLink.ORDER_STEP2);
        updateNotification();

        reapply(newRole == ROLE_SERVER ? "주기 시작" : "USB 터널 대기");
    }

    /**
     * 상대가 보내 줄 APK 를 받을 파일을 열어 **fd 만** 네이티브에 넘긴다.
     *
     * <p>Rust 코어는 경로를 다루지 않는다 — 자바가 연 파일을 `dup` 해서 그 fd 에 바이트를 쓴다.
     * 자바 쪽 서술자는 곧바로 닫아도 된다(복제본이 살아 있다). 다음 모드를 시작할 때마다
     * 새로 열어 앞서 받다 만 내용을 지운다.</p>
     */
    private void prepareApkTarget() {
        ParcelFileDescriptor pfd = null;
        try {
            File dir = ApkInbox.dir(this);
            if (!dir.isDirectory() && !dir.mkdirs()) {
                AppLog.add("APK 받을 폴더를 만들지 못했습니다");
                return;
            }
            File target = new File(dir, ApkInbox.INCOMING);
            pfd = ParcelFileDescriptor.open(target, ParcelFileDescriptor.MODE_CREATE
                    | ParcelFileDescriptor.MODE_WRITE_ONLY | ParcelFileDescriptor.MODE_TRUNCATE);
            int rc = Native.setApkRecvFd(pfd.getFd());
            if (rc != 0) {
                AppLog.add("APK 받을 파일을 네이티브에 넘기지 못했습니다 (code " + rc + ")");
            }
        } catch (Throwable t) {
            // 네이티브를 불러오지 못한 경우도 있다 — 터널은 그대로 돈다.
            AppLog.add("APK 받을 파일을 열지 못했습니다: " + t);
        } finally {
            if (pfd != null) {
                try {
                    pfd.close();
                } catch (Exception ignored) {
                    // 이미 닫혔다.
                }
            }
        }
    }

    private ParcelFileDescriptor establishUsbVpn() {
        try {
            Builder b = new Builder();
            b.setSession(APP_NAME + " USB 터널");
            b.addAddress("10.66.0.2", 24);
            b.addDnsServer("8.8.8.8");
            b.addDnsServer("1.1.1.1");
            b.addRoute("0.0.0.0", 0);
            b.setMtu(1500);
            // IPv6 소량 누수 차단 — 폰이 IPv6 주소를 가졌으면 `::/0` 도 TUN 안으로 들인다.
            // 여기서 실패한 기기는 IPv4 만으로 그대로 연다(터널은 IPv4 로 동작한다).
            usbVpnV6 = false;
            if (ipv6Upstream()) {
                try {
                    b.addAddress(V6_SINK_ADDRESS, 128);
                    b.addRoute("::", 0);
                    usbVpnV6 = true;
                } catch (Exception e) {
                    AppLog.add("IPv6 블랙홀 주소·경로를 넣지 못했습니다 — IPv4 만으로 엽니다: " + e);
                    usbVpnV6 = false;
                }
            }
            b.setBlocking(false);
            if (Build.VERSION.SDK_INT >= 29) {
                // **무제한(unmetered) 회선**으로 알린다. 이 표시가 없으면 안드로이드·유튜브·플레이스토어가
                // 이 VPN 을 "데이터를 아껴야 하는 회선"으로 보고 저화질로 떨어뜨리거나 내려받기를 미루고,
                // 오프라인으로 취급하는 앱도 있다(USB 케이블로 넘겨받은 회선은 한도가 없다).
                b.setMetered(false);
            }
            try {
                b.addDisallowedApplication(getPackageName());
            } catch (Exception e) {
                AppLog.add("이 앱 자신은 VPN 에서 제외하지 못했습니다");
            }
            return b.establish();
        } catch (Exception e) {
            AppLog.add("VPN 설정 실패: " + e);
            return null;
        }
    }

    /**
     * 이 폰이 **지금 인터넷으로 내보낼 수 있는 IPv6 주소**를 가졌는가.
     *
     * <p>우리 VPN 이 아닌 실제 회선(와이파이·모바일)의 링크 주소를 먼저 보고, 못 찾으면
     * 네트워크 인터페이스를 직접 본다. 링크 로컬(`fe80::`)만 있는 경우는 인터넷으로 나가는
     * IPv6 가 아니므로 "없음"으로 본다 — 그런 기기에 경로를 넣어 봐야 새지 않는다.</p>
     */
    @SuppressWarnings("deprecation")
    private boolean ipv6Upstream() {
        ConnectivityManager cm =
                (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm != null) {
            try {
                for (Network n : cm.getAllNetworks()) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                    if (caps == null
                            || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                            || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                        continue;
                    }
                    LinkProperties lp = cm.getLinkProperties(n);
                    if (lp == null) {
                        continue;
                    }
                    for (LinkAddress la : lp.getLinkAddresses()) {
                        if (isGlobalV6(la.getAddress())) {
                            return true;
                        }
                    }
                }
            } catch (Exception ignored) {
                // 권한·플랫폼 차이 — 아래 인터페이스 확인으로 넘어간다.
            }
        }
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp()) {
                    continue;
                }
                for (InetAddress a : Collections.list(ni.getInetAddresses())) {
                    if (isGlobalV6(a)) {
                        return true;
                    }
                }
            }
        } catch (Exception ignored) {
            // 인터페이스를 볼 수 없으면 IPv6 없음으로 본다(IPv4 만 연다).
        }
        return false;
    }

    private static boolean isGlobalV6(InetAddress a) {
        return a instanceof Inet6Address
                && !a.isLoopbackAddress()
                && !a.isLinkLocalAddress()
                && !a.isAnyLocalAddress()
                && !a.isMulticastAddress();
    }

    /** USB 터널을 멈춘다. VPN 이 USB 것이면 함께 닫는다(차단 VPN 은 reapply 가 정한다). */
    private void stopUsb(String why) {
        usbVpnSuspended = false;
        if (link != null) {
            link.stop();
            link = null;
        }
        try {
            Native.stop();
        } catch (Throwable ignored) {
            // 네이티브 라이브러리가 없어도 조용히 정리한다.
        }
        boolean wasRunning = running;
        running = false;
        mode = -1;
        usbStatus = "미연결";
        if (vpnKind == VPN_USB) {
            closeVpn(why);
        }
        if (wasRunning && why != null) {
            AppLog.add("중지: " + why);
        }
        updateNotification();
    }

    // --- 데이터 차단 --------------------------------------------------------

    /**
     * 지금 열려 있어야 할 VPN 을 정하고 맞춘다.
     *
     * <p>회선 콜백·설정 변경·한도 확인·USB 상태 변화가 모두 이 한 곳으로 모인다.</p>
     */
    private void reapply(String why) {
        GuardStore store = new GuardStore(this);
        List<String> user = store.allowList();
        // `인터넷 유지용 최소 시스템 서비스 자동 허용` 을 끄면 시스템 서비스도 예외에서 뺀다.
        boolean autoSystem = store.autoAllowSystem();
        List<String> system = autoSystem
                ? EssentialServices.installed(this)
                : Collections.<String>emptyList();
        List<String> effective = Guard.effective(user, system);
        boolean pauseOnWifi = store.pauseOnWifi();

        int kind = Networks.currentKind(this);
        networkLabel = Networks.label(kind);
        usagePermission = Usage.hasAccess(this);
        capBytes = store.capBytes();
        capPeriod = store.capPeriod();
        boolean capOver = false;
        if (capBytes > 0) {
            capUsedBytes = Usage.mobileBytes(this, capPeriod);
            if (usagePermission) {
                capLevel = level(capUsedBytes, capBytes);
                capOver = capLevel == Guard.LEVEL_EXCEEDED;
            } else {
                // 권한이 없으면 기준 구간이 아니라 부팅 후 누적값이라 한도 판정에 쓸 수 없다.
                // 엉뚱하게 막아 버리지 않도록 자동 차단은 켜지 않고 숫자만 보여 준다.
                capLevel = Guard.LEVEL_UNSET;
            }
        } else {
            capUsedBytes = 0;
            capLevel = Guard.LEVEL_UNSET;
        }
        if (capBytes > 0 && usagePermission && capOver) {
            // 한도 초과로 막는 순간을 로그에 남긴다(나중에 왜 막혔는지 알 수 있게).
            // 20초짜리 한도 확인(reapply)마다 계속 넣으면 로그가 도배되므로 넘는 순간 한 번만.
            if (!capOverLogged) {
                capOverLogged = true;
                AppLog.add((capPeriod == Guard.PERIOD_DAILY ? "오늘" : "이번 달") + " 사용량 "
                        + Guard.bytes(capUsedBytes) + " — " + Guard.limitLabel(capPeriod) + " "
                        + Guard.bytes(capBytes) + " 초과, 자동 차단");
            }
        } else {
            // 한도 아래로 돌아왔거나(기준 변경·한도 해제) 다시 넘을 수 있게 초기화.
            capOverLogged = false;
        }

        boolean enabled = store.enabled();
        int packed = decide(session(), kind, enabled, capOver, effective.size(), pauseOnWifi);
        int tunnel = Guard.tunnel(packed);
        int reason = Guard.reason(packed);

        guardOn = enabled;
        guardReason = reason;
        allowCount = user.size();
        systemAllowCount = system.size();
        guardStatus = Guard.reasonLabel(reason, user.size(), capPeriod);

        if (tunnel == Guard.TUNNEL_USB) {
            // USB 터널이 VPN 을 쓰는 중 — 차단 VPN 이 끼어들면 인터넷이 끊긴다.
            guardActive = false;
            startCapTicker(enabled && capBytes > 0);
            updateNotification();
            logStatus(why);
            return;
        }

        if (tunnel == Guard.TUNNEL_BLACKHOLE) {
            // 한도 초과일 때는 사용자가 고른 허용 앱도 VPN 안(블랙홀)으로 빨아들인다.
            // 허용 앱을 예외로 빼 두면 "한도 초과"라고 하면서 그 앱만 계속 인터넷이 되어
            // 한도 차단이 실제로는 작동하지 않는다. OS 오작동을 막는 시스템 서비스만 예외로 남긴다.
            List<String> vpnExcept = capOver
                    ? Guard.effective(Collections.<String>emptyList(), system)
                    : effective;
            boolean ok = startBlockVpn(vpnExcept, user.size(), system.size(), capOver);
            guardActive = ok;
            if (!ok) {
                guardStatus = "차단 VPN 을 열지 못했습니다";
            }
        } else {
            if (vpnKind == VPN_BLOCK) {
                closeVpn("차단 해제 — " + guardStatus);
            }
            guardActive = false;
        }
        startCapTicker(enabled && capBytes > 0);
        updateNotification();
        logStatus(why);
    }

    /**
     * 차단 상태가 **바뀔 때만** 로그를 남긴다.
     *
     * <p>`reapply` 는 20초 한도 확인·회선 변화마다 불리는데, 매번 같은 줄을 넣으면
     * 300줄 로그창이 같은 문장으로 가득 차 정작 문제가 보이지 않는다.</p>
     */
    private void logStatus(String why) {
        if (guardStatus != null && guardStatus.equals(lastLoggedStatus)) {
            return;
        }
        lastLoggedStatus = guardStatus;
        AppLog.add("차단 상태(" + why + "): " + guardStatus);
    }

    private boolean startBlockVpn(List<String> effective, int userCount, int systemCount,
                                  boolean capBlocked) {
        String key = Guard.key(effective);
        if (vpnKind == VPN_BLOCK && key.equals(establishedFor)) {
            applyUnderlyingNetworks();
            return true;
        }
        // **이전 VPN 을 먼저 닫지 않는다.** 새 Builder 로 새 인터페이스를 먼저 세우면 안드로이드가
        // 기존 인터페이스를 원자적으로 교체하므로, 둘 사이에 트래픽이 VPN 밖으로 새는 틈이 없다.
        // (예전에는 closeVpn() → establish() 순서라 그 사이 0.1초 남짓 패킷이 원래 회선으로 나갔다.)
        Builder b = new Builder();
        b.setSession(APP_NAME + " 데이터 차단");
        b.setMtu(1500);
        b.setBlocking(false);
        b.addAddress("10.111.222.1", 32);
        b.addRoute("0.0.0.0", 0);
        b.addAddress("fd00:1:fd00:1:fd00:1:fd00:1", 128);
        b.addRoute("::", 0);
        b.addDnsServer("1.1.1.1");
        b.addDnsServer("8.8.8.8");
        b.addDnsServer("2606:4700:4700::1111");
        b.allowFamily(OsConstants.AF_INET);
        b.allowFamily(OsConstants.AF_INET6);
        if (Build.VERSION.SDK_INT >= 29) {
            b.setMetered(false);
        }

        int ok = 0;
        int failed = 0;
        for (String pkg : effective) {
            if (!Apps.isInstalled(this, pkg)) {
                continue;
            }
            try {
                b.addDisallowedApplication(pkg);
                ok++;
            } catch (Exception e) {
                failed++;
            }
        }
        // 이 앱 자신은 언제나 VPN 밖 — 중계·화면 트래픽이 TUN 으로 들어오면 안 된다.
        try {
            b.addDisallowedApplication(getPackageName());
        } catch (Exception ignored) {
            // 이미 들어 있으면 실패해도 그만이다.
        }

        ParcelFileDescriptor fd;
        try {
            fd = b.establish();
        } catch (Exception e) {
            AppLog.add("차단 VPN 설정 실패: " + e);
            return false;
        }
        if (fd == null) {
            AppLog.add("차단 VPN 을 열지 못했습니다 — 다른 VPN 앱이 켜져 있으면 끄고 다시 시도하세요");
            return false;
        }

        // 이 시점부터 새 인터페이스가 트래픽을 가져간다 — 이전 서술자는 안드로이드가 이미 대체했다.
        ParcelFileDescriptor prev = vpn;
        int prevKind = vpnKind;
        vpn = fd;
        vpnKind = VPN_BLOCK;
        establishedFor = key;

        int rc;
        try {
            // Native 가 이전 드레인을 멈추고(최대 200ms) 새 fd 로 시작한다. 그 사이 패킷은
            // TUN 대기줄에 쌓이다 가득 차면 커널이 버리므로 밖으로 새지 않는다.
            rc = Native.startBlackhole(fd.getFd());
        } catch (Throwable t) {
            AppLog.add("차단 엔진(.so)을 불러오지 못했습니다: " + t);
            rc = -1;
        }
        if (rc != 0) {
            AppLog.add("차단 엔진 시작 실패 (code " + rc + ")");
            closeVpn("엔진 실패");
            closeFd(prev);
            return false;
        }
        closeFd(prev);
        if (prevKind != VPN_BLOCK) {
            // 다른 종류(USB 터널 등)에서 넘어왔거나 처음 연 경우 — underlying 을 다시 계산한다.
            lastAppliedKind = -1;
            lastUnderlying = null;
        } else {
            AppLog.add("차단 VPN 재구성 — 새 인터페이스를 먼저 열어 틈 없이 교체");
        }
        applyUnderlyingNetworks();
        guardActive = true;
        if (capBlocked) {
            AppLog.add("데이터 차단 VPN 열림 — 한도 초과로 전체 차단(허용 앱 예외 없음), 시스템 "
                    + systemCount + "개 제외 (실제로 뺀 것 " + ok + "개"
                    + (failed > 0 ? ", 실패 " + failed + "개" : "") + ")");
        } else {
            AppLog.add("데이터 차단 VPN 열림 — 허용 앱 " + userCount + "개, 시스템 " + systemCount
                    + "개 제외 (실제로 뺀 것 " + ok + "개"
                    + (failed > 0 ? ", 실패 " + failed + "개" : "") + ")");
        }
        return true;
    }

    private void closeVpn(String why) {
        try {
            Native.stopBlackhole();
        } catch (Throwable ignored) {
            // 네이티브가 없어도 그냥 닫는다.
        }
        closeFd(vpn);
        vpn = null;
        vpnKind = VPN_NONE;
        establishedFor = "";
        guardActive = false;
        // 다음에 VPN 을 열 때는 underlying 을 다시 계산해 알린다.
        lastAppliedKind = -1;
        lastUnderlying = null;
        if (why != null) {
            AppLog.add("VPN 닫기: " + why);
        }
    }

    /** 서술자만 조용히 닫는다(엔진은 건드리지 않는다) — 새 인터페이스로 교체된 이전 서술자 정리. */
    private static void closeFd(ParcelFileDescriptor fd) {
        if (fd == null) {
            return;
        }
        try {
            fd.close();
        } catch (Exception ignored) {
            // 이미 닫혔다(새 인터페이스로 바뀌면 이전 서술자는 무효가 된다).
        }
    }

    /**
     * 이 폰을 실제로 인터넷에 내보내는 회선을 VPN 에 알려 준다(삼성 One UI 에서 중요).
     *
     * <ul>
     *   <li><b>물리 회선(와이파이·모바일·이더넷)이 살아 있으면</b> — USB 터널이든 차단이든
     *       그 회선을 그대로 {@code underlying} 으로 알린다. USB 로 인터넷을 받는 폰이라도
     *       와이파이/LTE 를 켜 두면 안드로이드가 이 VPN 을 *실제 회선 위에 얹힌* 것으로 보고
     *       {@code NET_CAPABILITY_VALIDATED} 를 유지한다(실제 트래픽은 여전히 0.0.0.0/0 → USB
     *       터널로 나간다 — underlying 은 "밑에 회선이 있다"는 표시일 뿐).</li>
     *   <li><b>물리 회선이 없을 때</b> — USB 터널은 {@code new Network[0]}("이 VPN 이 스스로
     *       회선이다": 안드로이드가 USB 터널로 직접 generate_204 검증을 돌려 VALIDATED 를 붙인다),
     *       차단 VPN 은 {@code null}("시스템이 알아서 정한다").</li>
     * </ul>
     */
    @SuppressWarnings("deprecation")
    private void applyUnderlyingNetworks() {
        Network underlying = findPhysicalNetwork();
        if (vpnKind == lastAppliedKind && sameNetwork(underlying, lastUnderlying)) {
            // 이미 같은 회선으로 알려 두었다 — 회선 콜백마다 되풀이하면 VPN 설정이 계속 흔들린다.
            return;
        }
        try {
            if (underlying != null) {
                setUnderlyingNetworks(new Network[] {underlying});
                underlyingNote = "물리 회선 위(" + physicalLabel(underlying) + ")";
            } else if (vpnKind == VPN_USB) {
                setUnderlyingNetworks(new Network[0]);
                underlyingNote = "독자 회선(물리 회선 없음)";
            } else {
                setUnderlyingNetworks(null);
                underlyingNote = "시스템 자동";
            }
        } catch (Exception e) {
            AppLog.add("setUnderlyingNetworks 실패: " + e);
            return;
        }
        lastAppliedKind = vpnKind;
        lastUnderlying = underlying;
        if (!underlyingNote.equals(lastUnderlyingNote)) {
            lastUnderlyingNote = underlyingNote;
            AppLog.add("VPN 회선(underlying): " + underlyingNote);
        }
    }

    /**
     * VPN 이 아닌 실제 인터넷 회선 하나를 고른다. 여러 개면 **인터넷 검증을 이미 통과한**
     * 회선(VALIDATED, 보통 실제로 트래픽이 나가는 쪽)을 먼저 쓰고, 없으면 첫 회선을 쓴다.
     */
    // getAllNetworks() 는 API 31 에서 대체 표시가 붙었지만, VPN 회선을 빼고 실제 회선을
    // 고르려면 지금도 이 방법뿐이다.
    @SuppressWarnings("deprecation")
    private Network findPhysicalNetwork() {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            return null;
        }
        Network first = null;
        try {
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                if (caps == null
                        || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    continue;
                }
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                    return n;
                }
                if (first == null) {
                    first = n;
                }
            }
        } catch (Exception e) {
            return null;
        }
        return first;
    }

    private static boolean sameNetwork(Network a, Network b) {
        return a == null ? b == null : a.equals(b);
    }

    /** 로그용 회선 이름 — 실기기 로그만 보고 어느 회선을 잡았는지 확인할 수 있게. */
    @SuppressWarnings("deprecation")
    private String physicalLabel(Network n) {
        try {
            ConnectivityManager cm =
                    (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            NetworkCapabilities caps = cm == null ? null : cm.getNetworkCapabilities(n);
            if (caps == null) {
                return "회선";
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                return "와이파이";
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                return "모바일 데이터";
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                return "이더넷";
            }
            return "회선";
        } catch (Exception e) {
            return "회선";
        }
    }

    private int session() {
        if (!running) {
            return SESSION_IDLE;
        }
        if (mode == ROLE_CLIENT) {
            return usbVpnSuspended ? SESSION_IDLE : SESSION_USB_CLIENT;
        }
        return SESSION_USB_SERVER;
    }

    /** Rust 코어의 판단(없으면 같은 규칙의 자바 판). */
    private int decide(int session, int kind, boolean enabled, boolean capOver, int allow,
            boolean pauseOnWifi) {
        try {
            return Native.decide(session, kind, enabled, capOver, allow, pauseOnWifi);
        } catch (Throwable t) {
            return Guard.decide(session, kind, enabled, capOver, allow, pauseOnWifi);
        }
    }

    private int level(long used, long limit) {
        try {
            return Native.capLevel(used, limit);
        } catch (Throwable t) {
            return Guard.capLevel(used, limit);
        }
    }

    // --- 한도 확인 ---------------------------------------------------------

    private void startCapTicker(boolean need) {
        if (need && !capTicking) {
            capTicking = true;
            main.postDelayed(capTick, CAP_TICK_MS);
        } else if (!need) {
            capTicking = false;
            main.removeCallbacks(capTick);
        }
    }

    private final Runnable capTick = new Runnable() {
        @Override
        public void run() {
            GuardStore store = new GuardStore(UsbNetService.this);
            if (!store.enabled() || store.capBytes() <= 0) {
                capTicking = false;
                return;
            }
            if (!(running && mode == ROLE_CLIENT)) {
                reapply("한도 확인");
            }
            main.postDelayed(this, CAP_TICK_MS);
        }
    };

    // --- 회선 감시 ---------------------------------------------------------

    private void registerNetworkCallback() {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            return;
        }
        netCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                onNetworkChanged();
            }

            @Override
            public void onLost(Network network) {
                onNetworkChanged();
            }

            @Override
            public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                onNetworkChanged();
            }
        };
        try {
            cm.registerDefaultNetworkCallback(netCallback);
        } catch (Exception e) {
            AppLog.add("회선 감시 등록 실패: " + e);
        }
    }

    private void unregisterNetworkCallback() {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null || netCallback == null) {
            return;
        }
        try {
            cm.unregisterNetworkCallback(netCallback);
        } catch (Exception ignored) {
            // 이미 해제됐다.
        }
        netCallback = null;
    }

    private void onNetworkChanged() {
        if (main == null) {
            return;
        }
        main.post(new Runnable() {
            @Override
            public void run() {
                // 가드: USB 터널이 VPN 을 쓰는 중이면 회선 변화가 절대 그 VPN 을 빼앗지 않는다.
                if (running && mode == ROLE_CLIENT && !usbVpnSuspended) {
                    networkLabel = Networks.label(Networks.currentKind(UsbNetService.this));
                    // 다만 와이파이/LTE 가 켜지고 꺼진 것은 VPN 의 underlying 에 바로 반영한다
                    // (reapply 는 부르지 않는다 — VPN 을 빼앗지 않기 위한 가드).
                    applyUnderlyingNetworks();
                    return;
                }
                reapply("회선 변화");
            }
        });
    }

    // --- UsbLink.Listener -------------------------------------------------

    /**
     * USB 장치·액세서리의 핸드셰이크가 끝나 데이터를 주고받을 수 있게 됐다 — **이때** USB VPN 을 연다.
     *
     * <p>받기 버튼을 누르자마자 `0.0.0.0/0` 을 가로채면 케이블을 기다리는 동안 폰의 와이파이·
     * 인터넷이 먹통이 됐다(v2.0.4 까지). 이제 VPN 은 이 순간에만 열고, 그 TUN fd 를 Rust 코어에
     * 넘겨 데이터 터널을 가동한다. 차단 VPN 이 켜져 있었으면 자리를 비켜 준다(VPN 은 하나만).</p>
     */
    @Override
    public int onUsbLinkReady(String how) {
        if (role != ROLE_CLIENT) {
            return -1;
        }
        if (vpnKind != VPN_NONE) {
            closeVpn("USB 터널 준비");
        }
        vpn = establishUsbVpn();
        if (vpn == null) {
            AppLog.add("USB VPN 을 열지 못했습니다 — VPN 동의를 다시 확인하세요");
            lastError = "VPN 열기 실패";
            usbVpnSuspended = true;
            return -1;
        }
        vpnKind = VPN_USB;
        establishedFor = "";
        usbVpnSuspended = false;
        // 이 VPN 은 USB 터널로 트래픽을 내보낸다. 와이파이/모바일이 살아 있으면 그 회선을
        // underlying 으로 알려 안드로이드가 VALIDATED(온라인) 상태를 유지하게 하고, 둘 다
        // 꺼져 있으면 빈 배열(독자 회선)로 알려 USB 터널로 직접 검증을 돌게 한다(v2.0.10).
        applyUnderlyingNetworks();
        AppLog.add("USB 연결 확인 — VPN TUN 열림 (10.66.0.2/24, DNS 8.8.8.8·1.1.1.1, "
                + (Build.VERSION.SDK_INT >= 29 ? "무제한 회선" : "미터드 기본값")
                + ", " + (usbVpnV6 ? "IPv6 블랙홀" : "IPv6 경로 없음")
                + ", " + underlyingNote + ")");
        return vpn.getFd();
    }

    @Override
    public void onUsbUp(String how) {
        usbStatus = how;
        reapply("USB 연결됨");
        updateNotification();
    }

    @Override
    public void onUsbDown(String reason) {
        usbStatus = "미연결";
        lastError = reason;
        // 케이블이 빠졌거나 스트림이 끊겼다 — USB VPN 을 **즉시** 닫아 폰이 원래 와이파이/LTE 로
        // 바로 돌아가게 한다. 링크는 살아 있어 다시 꼽으면 그때 새로 연다(1초 뒤 자동 재연결).
        if (running && mode == ROLE_CLIENT) {
            if (vpnKind == VPN_USB) {
                closeVpn("USB 연결 끊김 — 원래 회선으로 복귀");
            }
            usbVpnSuspended = true;
            reapply("USB 연결 끊김");
        }
        updateNotification();
    }

    @Override
    public void onNote(String line) {
        // AppLog 는 UsbLink 가 직접 채운다.
    }

    private boolean idle() {
        return !running && !new GuardStore(this).enabled() && vpnKind == VPN_NONE;
    }

    private void maybeStop() {
        if (idle()) {
            AppLog.add("할 일이 없어 서비스를 닫습니다");
            stopSelf();
        }
    }

    // --- 알림 --------------------------------------------------------------

    private Notification buildNotification(String text) {
        Intent open = new Intent(this, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= 31) {
            flags |= PendingIntent.FLAG_IMMUTABLE;
        }
        PendingIntent pi = PendingIntent.getActivity(this, 0, open, flags);
        Notification.Builder b = new Notification.Builder(this, CHANNEL);
        b.setContentTitle(APP_NAME)
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setContentIntent(pi)
                .setOngoing(true)
                .setShowWhen(false);
        return b.build();
    }

    private void updateNotification() {
        String text;
        if (running) {
            String what = mode == ROLE_CLIENT ? "인터넷 받는 중" : "인터넷 주는 중";
            if (mode == ROLE_CLIENT && usbVpnSuspended) {
                what = "인터넷 받기 대기";
            }
            text = what + " · " + usbStatus
                    + (guardActive ? " · 데이터 차단" : "");
        } else if (guardActive) {
            text = guardStatus;
        } else if (guardOn) {
            text = guardStatus;
        } else {
            text = "대기 중";
        }
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.notify(NOTIF_ID, buildNotification(text));
        }
    }
}
