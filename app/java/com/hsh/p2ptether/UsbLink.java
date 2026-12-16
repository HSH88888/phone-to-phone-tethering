package com.hsh.p2ptether;

import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.usb.UsbAccessory;
import android.hardware.usb.UsbConstants;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * USB-C 물리 계층. 어느 폰이 USB Host 가 되든 상관없이 같은 양방향 바이트 스트림을
 * 만들어 Rust 코어(파이프 fd)에 연결한다.
 *
 * <ul>
 *   <li><b>Host 인 폰</b>: 붙은 기기를 AOA 2.0 액세서리로 전환(51/52/53 컨트롤 전송)한 뒤
 *       재열거된 액세서리의 BULK IN/OUT 으로 읽고 쓴다.</li>
 *   <li><b>Device 인 폰</b>: {@code ACTION_USB_ACCESSORY_ATTACHED} 로 앱이 뜨면
 *       {@code openAccessory()} 의 파일 스트림으로 읽고 쓴다.</li>
 * </ul>
 */
public final class UsbLink {

    public interface Listener {
        void onUsbUp(String how);

        void onUsbDown(String reason);

        void onNote(String line);

        /**
         * USB 장치·액세서리 연결과 핸드셰이크가 끝나 데이터를 주고받을 수 있게 된 순간.
         *
         * <p>받는 폰(클라이언트)은 이때 USB VPN 을 열고 그 TUN fd 를 돌려준다 — 누르자마자
         * `0.0.0.0/0` 을 가로채면 케이블을 기다리는 동안 와이파이가 먹통이 되므로,
         * 실제로 이어지기 전에는 VPN 을 열지 않는다. 실패하면 -1.</p>
         */
        int onUsbLinkReady(String how);
    }

    // AOA
    private static final int AOA_GET_PROTOCOL = 51;
    private static final int AOA_SEND_STRING = 52;
    private static final int AOA_START_ACCESSORY = 53;
    private static final int VID_GOOGLE = 0x18D1;
    /** AOA 액세서리로 재열거된 구글 VID 제품 ID 대역: 2D00(액세서리) ~ 2D05. */
    private static final int PID_AOA = 0x2D00;
    /** 2D01 은 ADB 가 붙은 AOA 액세서리다(갤럭시가 이 값으로 붙는다). */
    private static final int PID_AOA_ADB = 0x2D01;
    private static final int PID_AOA_MAX = 0x2D05;
    private static final String MANUFACTURER = "HSH";
    private static final String MODEL = "PhoneToPhoneTether";
    private static final String DESCRIPTION = "Pure Rust USB Internet";
    private static final String AOA_VERSION = "1.0";

    private static final String ACTION_PERMISSION = "com.hsh.p2ptether.USB_PERMISSION";

    private final Context ctx;
    private final UsbManager usb;
    private final Listener listener;
    private final Handler main = new Handler(Looper.getMainLooper());

    private int role;
    private volatile boolean running;
    private boolean registered;
    private boolean nativeStarted;
    /**
     * 받는 폰(클라이언트)인데 엔진을 아직 열지 않은 상태 — USB 가 실제로 붙었을 때 연다.
     *
     * <p>예전에는 `[인터넷 받기]` 를 누르는 순간 VPN 을 열어 케이블을 기다리는 동안
     * 폰의 와이파이·인터넷이 먹통이 됐다. 이제는 엔진과 TUN 은 핸드셰이크가 끝난 뒤에 연다.</p>
     */
    private boolean deferredEngine;

    /** 역할 값 — `UsbNetService.ROLE_*` 와 같다. */
    private static final int ROLE_SERVER = 0;
    private static final int ROLE_CLIENT = 1;

    private ParcelFileDescriptor[] up;
    private ParcelFileDescriptor[] down;
    private ParcelFileDescriptor[] logp;
    private OutputStream toNative;
    private InputStream fromNative;
    private InputStream logIn;

    private volatile UsbChan chan;
    private Thread pumpIn;
    private Thread pumpOut;
    private String linkName = "";
    private int aoaTries;

    // 연결 시도 가드 (아래 "중복 연결 방지" 절)
    private static final int ST_IDLE = 0;
    private static final int ST_CONNECTING = 1;
    private static final int ST_UP = 2;
    /** 로그 한 줄 최대 길이 — 줄바꿈 없이 흘러오는 출력에서 화면이 멈추지 않게 한다. */
    private static final int LOG_LINE_MAX = 500;

    /**
     * USB 한 번에 넘길 수 있는 최대 바이트 — 안드로이드 USBFS/AOA 커널 버퍼 상한 16KB.
     *
     * <p>이보다 크게 한 번에 넘기면 커널이 요청을 **16KB 로 잘라** 처리한다. 그때 드라이버에 따라
     * 남은 바이트를 조용히 버리거나(짧은 쓰기) 카운터를 잘못 돌려주는데, 자바 스트림은 그 사실을
     * 알려 주지 않아 **바이트가 유실된 채로 다음 프레임을 읽게 된다.** 그러면 프레임 경계가
     * 한 칸씩 어긋나 `frame length 45435 out of range` 같은 값이 나오고, Rust 코어가 그 링크를
     * 끊어 VPN 이 재연결된다(2026-12-16 실기기 로그).
     *
     * <p>그래서 읽기·쓰기 모두 **한 번에 16KB 를 넘지 않게** 쪼갠다. 쪼개도 스트림은 그대로라
     * 속도는 USB 대역폭이 정한다(16KB × 요청 수).
     */
    private static final int USB_CHUNK = 16384;

    /**
     * USB 송수신 버퍼.
     *
     * <p>예전에는 65536 이었다 — Rust 코어가 32KB 프레임을 쓰니 한 번에 크게 옮기자는 뜻이었지만,
     * 정작 USB 쪽 커널 버퍼는 16KB 라 그 위로는 어차피 잘렸다. 지금은 버퍼 자체를 16KB 로 두어
     * 펌프가 읽는 양·파이프에 쓰는 양·USB 로 넘기는 양이 모두 상한 안에 들어오게 한다
     * ({@link #USB_CHUNK}).
     */
    private static final int PUMP_BUF = USB_CHUNK;

    /** 끊김 뒤 자동 재연결 간격과 횟수(1초 × 30 = 약 30초까지 다시 찾는다). */
    private static final long RECONNECT_DELAY_MS = 1000L;
    private static final int RECONNECT_MAX_TRIES = 30;

    /** 사용자가 순서를 헷갈리지 않게 항상 같은 문장으로 보여 준다. */
    static final String ORDER_STEP1 = "① 양쪽 폰에서 [인터넷 주기] / [인터넷 받기] 선택";
    static final String ORDER_STEP2 = "② USB-C 케이블 연결";

    /**
     * 권한 허용 직후 자동 재탐색 간격·횟수(300ms × 10 = 3초).
     *
     * <p>AOA 전환·재열거가 끝나기 전에 권한 응답이 먼저 오면 기기 목록이 비어 있어
     * 연결이 한 번에 안 된다 — 그때 "미연결"로 멈추지 않도록 잠깐씩 다시 찾는다.</p>
     */
    private static final long RESCAN_DELAY_MS = 300L;
    private static final int RESCAN_MAX_TRIES = 10;

    private final Object stateLock = new Object();
    private int state = ST_IDLE;
    /** 권한 응답을 기다리는 대상 키(같은 대상에 두 번 요청하지 않는다). */
    private String permKey;

    /** 자동 재연결 진행 상태. */
    private int reconnectTries;
    private boolean reconnectScheduled;

    /** 권한 허용 직후 재탐색 진행 상태(300ms × 10). */
    private int rescanTries;
    private boolean rescanScheduled;
    /**
     * 케이블이 물리적으로 뽑힌 상태.
     *
     * <p>이때는 1초마다 connect() 를 다시 부르지 않는다 — 꽂을 때 오는 연결 이벤트가
     * 곧바로 시작하므로, 케이블을 다시 꽂으면 자동으로 이어진다.</p>
     */
    private volatile boolean physicallyDetached;

    /** 끊김 뒤 스스로 다시 붙는 재시도(1초 간격). */
    private final Runnable reconnectTask = new Runnable() {
        @Override
        public void run() {
            reconnectScheduled = false;
            if (!running || chan != null) {
                reconnectTries = 0;
                return;
            }
            if (physicallyDetached) {
                reconnectTries = 0;
                return; // 연결 이벤트를 기다린다.
            }
            if (reconnectTries >= RECONNECT_MAX_TRIES) {
                reconnectTries = 0;
                setStatus("자동 재연결을 멈췄습니다 — " + ORDER_STEP1 + " → " + ORDER_STEP2);
                return;
            }
            reconnectTries++;
            connect(true); // 조용히 시도(같은 대기 안내를 1초마다 로그에 쌓지 않는다)
            if (running && chan == null) {
                scheduleReconnect(null);
            }
        }
    };

    private final BroadcastReceiver receiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent.getAction();
            if (action == null) {
                return;
            }
            switch (action) {
                case ACTION_PERMISSION:
                    onPermissionResult(intent);
                    break;
                case UsbManager.ACTION_USB_DEVICE_ATTACHED: {
                    UsbDevice dev = deviceOf(intent);
                    onNote("USB 기기 연결됨: " + describe(dev));
                    physicallyDetached = false;
                    if (dev != null) {
                        tryAttachDevice(dev);
                    }
                    break;
                }
                case UsbManager.ACTION_USB_DEVICE_DETACHED: {
                    UsbDevice dev = deviceOf(intent);
                    onNote("USB 기기 분리됨");
                    if (chan != null) {
                        // 쓰고 있던 링크가 빠졌다 — 자동 재시도 대신 다시 꽂히기를 기다린다.
                        physicallyDetached = true;
                        down("USB 기기가 분리되었습니다");
                    } else if (dev != null) {
                        connect();
                    }
                    break;
                }
                case UsbManager.ACTION_USB_ACCESSORY_ATTACHED: {
                    UsbAccessory acc = accessoryOf(intent);
                    onNote("USB 액세서리 연결됨");
                    physicallyDetached = false;
                    if (acc != null) {
                        tryOpenAccessory(acc);
                    } else {
                        // 인텐트에 액세서리가 실려 오지 않는 기기 — 목록에서 다시 찾는다.
                        connect();
                    }
                    break;
                }
                case UsbManager.ACTION_USB_ACCESSORY_DETACHED:
                    onNote("USB 액세서리 분리됨");
                    physicallyDetached = true;
                    down("USB 액세서리가 분리되었습니다");
                    break;
                default:
                    break;
            }
        }
    };

    public UsbLink(Context ctx, Listener listener) {
        this.ctx = ctx.getApplicationContext();
        this.listener = listener;
        this.usb = (UsbManager) ctx.getSystemService(Context.USB_SERVICE);
    }

    public String describeLink() {
        return linkName;
    }

    public boolean isConnected() {
        return chan != null;
    }

    // --- 세션 -------------------------------------------------------------

    /**
     * USB 를 찾기 시작한다. role: 0 = 주기(서버), 1 = 받기(클라이언트).
     *
     * <p>받는 폰에 `tunFd < 0` 을 넘치면 **지연 오픈** — 엔진과 TUN 을 지금 열지 않고
     * USB 가 실제로 붙었을 때({@link Listener#onUsbLinkReady}) 연다. 그동안 이 폰의
     * 와이파이/LTE 는 정상으로 남는다.</p>
     */
    public void begin(int role, int tunFd) {
        this.role = role;
        if (usb == null) {
            onNote("이 기기에는 USB 서비스가 없습니다");
            return;
        }
        if (role == ROLE_CLIENT && tunFd < 0) {
            deferredEngine = true;
            running = true;
            onNote("케이블을 기다리는 중 — USB 가 이어지는 순간에만 VPN 을 엽니다 "
                    + "(그 전까지 와이파이/LTE 는 그대로)");
        } else {
            deferredEngine = false;
            if (!startEngine(tunFd)) {
                return;
            }
        }
        physicallyDetached = false;
        registerReceivers();
        onNote("연결 순서 — " + ORDER_STEP1 + " → " + ORDER_STEP2);
        connect();
    }

    private boolean startEngine(int tunFd) {
        try {
            up = ParcelFileDescriptor.createPipe();
            down = ParcelFileDescriptor.createPipe();
            logp = ParcelFileDescriptor.createPipe();

            int rc = Native.start(up[0].getFd(), down[1].getFd(), tunFd, logp[1].getFd(), role);
            if (rc != 0) {
                onNote("터널 엔진 시작 실패 (code " + rc + ")");
                return false;
            }
            nativeStarted = true;

            toNative = new ParcelFileDescriptor.AutoCloseOutputStream(up[1]);
            fromNative = new ParcelFileDescriptor.AutoCloseInputStream(down[0]);
            logIn = new ParcelFileDescriptor.AutoCloseInputStream(logp[0]);
            // 네이티브가 dup 했으므로 자바가 쓰지 않는 끝은 닫는다.
            closeQuietly(up[0]);
            closeQuietly(down[1]);
            closeQuietly(logp[1]);
            up[0] = null;
            down[1] = null;
            logp[1] = null;

            readLog(logIn);
            running = true;
            onNote("터널 엔진 준비 완료 (순수 Rust 코어 v" + versionText() + ")");
            return true;
        } catch (IOException e) {
            onNote("파이프 생성 실패: " + e);
            return false;
        }
    }

    public void stop() {
        running = false;
        deferredEngine = false;
        main.removeCallbacks(reconnectTask);
        reconnectScheduled = false;
        reconnectTries = 0;
        cancelRescan();
        physicallyDetached = false;
        unregisterReceivers();
        if (chan != null) {
            chan.close();
            chan = null;
        }
        resetAttempt();
        stopEngine();
        linkName = "";
        onNote("터널 중지");
    }

    /**
     * 엔진만 멈추고 파이프를 닫는다 — USB 가 끊겼을 때 터널이 차지한 TUN fd 를 놓아 준다.
     *
     * <p>USB 링크는 그대로 살아 있어 다시 꽂히면 {@link #startPumps} 가 새 VPN·새 엔진으로
     * 이어 붙인다. 네이티브가 복제해 둔 TUN fd 도 이때 함께 닫힌다.</p>
     */
    private void stopEngine() {
        if (nativeStarted) {
            try {
                Native.stop();
            } catch (Throwable ignored) {
                // 네이티브가 없어도 조용히 정리한다.
            }
            nativeStarted = false;
        }
        closeQuietly(toNative);
        closeQuietly(fromNative);
        closeQuietly(logIn);
        toNative = null;
        fromNative = null;
        logIn = null;
    }

    // --- USB 찾기 ---------------------------------------------------------

    private void registerReceivers() {
        if (registered) {
            return;
        }
        IntentFilter f = new IntentFilter();
        f.addAction(ACTION_PERMISSION);
        f.addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED);
        f.addAction(UsbManager.ACTION_USB_DEVICE_DETACHED);
        f.addAction(UsbManager.ACTION_USB_ACCESSORY_ATTACHED);
        f.addAction(UsbManager.ACTION_USB_ACCESSORY_DETACHED);
        if (Build.VERSION.SDK_INT >= 33) {
            ctx.registerReceiver(receiver, f, Context.RECEIVER_EXPORTED);
        } else {
            ctx.registerReceiver(receiver, f);
        }
        registered = true;
    }

    private void unregisterReceivers() {
        if (!registered) {
            return;
        }
        try {
            ctx.unregisterReceiver(receiver);
        } catch (IllegalArgumentException ignored) {
        }
        registered = false;
    }

    // --- 중복 연결 방지 ---------------------------------------------------
    //
    // 같은 순간에 여러 경로로 연결 요청이 들어온다: 시스템 브로드캐스트
    // (ACTION_USB_DEVICE_ATTACHED·ACTION_USB_ACCESSORY_ATTACHED), 액티비티의 connectUsb(),
    // 서비스의 인텐트 전달, 그리고 AOA 전환 뒤 액세서리를 찾는 재시도 루프. 그대로 두면
    // openAccessory()/openDevice() 가 두 번 열리고 AOA 전환이 두 번 요청되어
    // 로그가 겹치고 바이트 펌프도 두 벌이 붙는다.
    //
    // 그래서 연결 시도는 beginAttempt() 하나를 통해서만 시작한다. 열기에 성공하면
    // startPumps() 가 markUp(), 실패·포기·권한 대기면 endAttempt() 로 풀어 준다.

    /** 연결 시도를 하나만 진행시킨다. 실행 중이 아니거나 이미 연결됐거나 시도 중이면 false. */
    private boolean beginAttempt() {
        synchronized (stateLock) {
            if (!running || chan != null || state == ST_CONNECTING) {
                return false;
            }
            state = ST_CONNECTING;
            return true;
        }
    }

    /** 바이트 펌프가 붙어 실제로 연결된 상태로 올린다. */
    private void markUp() {
        synchronized (stateLock) {
            state = chan != null ? ST_UP : ST_IDLE;
        }
    }

    /** 시도를 접는다 — 열기 실패·포기·권한 대기. 이미 연결됐으면 건드리지 않는다. */
    private void endAttempt() {
        synchronized (stateLock) {
            if (chan == null) {
                state = ST_IDLE;
            }
        }
    }

    /** 끊김·중지에서 상태와 권한 요청 기록을 함께 지운다. */
    private void resetAttempt() {
        synchronized (stateLock) {
            state = ST_IDLE;
            permKey = null;
        }
    }

    /** 권한 응답을 기다리던 대상 기록을 지운다(다음 요청을 다시 보낼 수 있게). */
    private void clearPermissionRequest() {
        synchronized (stateLock) {
            permKey = null;
        }
    }

    /** 기기 인텐트로 들어온 연결 시도 — 이미 연결됐거나 다른 경로가 진행 중이면 무시한다. */
    private void tryAttachDevice(UsbDevice dev) {
        if (!beginAttempt()) {
            return;
        }
        attachDevice(dev);
    }

    /** 액세서리 인텐트로 들어온 연결 시도 — 위와 같은 가드를 쓴다. */
    private void tryOpenAccessory(UsbAccessory acc) {
        if (!beginAttempt()) {
            return;
        }
        openAccessory(acc);
    }

    /** 지금 붙어 있는 USB 를 찾아 연결을 시도한다. */
    public void connect() {
        connect(false);
    }

    /**
     * @param quiet 자동 재연결처럼, 같은 대기 안내를 1초마다 로그에 쌓지 않을 때 true
     */
    private void connect(boolean quiet) {
        if (!beginAttempt()) {
            return; // 이미 연결됐거나 다른 경로가 연결을 진행 중이다.
        }
        try {
            // 1) 이 폰이 Device(액세서리)로 붙은 경우
            UsbAccessory[] accs = null;
            try {
                accs = usb.getAccessoryList();
            } catch (Exception e) {
                onNote("액세서리 목록 조회 실패: " + e);
            }
            if (accs != null && accs.length > 0) {
                openAccessory(accs[0]);
                return;
            }
            // 2) 이 폰이 Host 인 경우
            Map<String, UsbDevice> devices = usb.getDeviceList();
            UsbDevice plain = null;
            for (UsbDevice dev : devices.values()) {
                if (isAoaAccessory(dev)) {
                    openBulk(dev);
                    return;
                }
                if (plain == null) {
                    plain = dev;
                }
            }
            if (plain != null) {
                attachDevice(plain);
                return;
            }
        } catch (RuntimeException e) {
            onNote("USB 목록 조회 실패: " + e);
        }
        endAttempt();
        if (!quiet) {
            setStatus("USB-C 케이블을 기다리는 중 — " + ORDER_STEP1 + " → " + ORDER_STEP2);
        }
    }

    /** 끊김 뒤 1초 있다가 다시 붙어 본다(중복 시도는 beginAttempt 가드가 막는다). */
    private void scheduleReconnect(String why) {
        if (!running || chan != null || reconnectScheduled) {
            return;
        }
        reconnectScheduled = true;
        if (why != null) {
            onNote(why);
        }
        main.postDelayed(reconnectTask, RECONNECT_DELAY_MS);
    }

    /** beginAttempt() 를 이미 잡은 상태에서 기기 종류에 맞는 열기를 고른다. */
    private void attachDevice(UsbDevice dev) {
        if (isAoaAccessory(dev)) {
            openBulk(dev);
        } else {
            startAccessory(dev);
        }
    }

    private static boolean isAoaAccessory(UsbDevice dev) {
        if (dev == null) {
            return false;
        }
        int vid = dev.getVendorId();
        int pid = dev.getProductId();
        // 갤럭시 등은 AOA 로 바뀌면 2D00 이 아니라 2D01(ADB)·2D02~2D05 로 붙기도 한다.
        return vid == VID_GOOGLE && pid >= PID_AOA && pid <= PID_AOA_MAX;
    }

    /** 권한 응답 인텐트를 확인하고, 허용된 경우에만 다시 연결한다. */
    private void onPermissionResult(Intent intent) {
        clearPermissionRequest();
        boolean hasFlag = intent.hasExtra(UsbManager.EXTRA_PERMISSION_GRANTED);
        boolean granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false);
        if (!hasFlag) {
            // 결과 플래그를 싣지 않는 기기도 있다 — 실제 권한 상태로 판단한다.
            granted = anyPermissionGranted();
        }
        onNote((intent.hasExtra(UsbManager.EXTRA_PERMISSION_GRANTED)
                ? "USB 권한 응답: "
                : "USB 권한 응답(플래그 없음): ") + (granted ? "허용" : "거부"));
        if (granted) {
            // 권한 창이 닫히는 찰나에는 AOA 재열거로 기기 목록이 비어 있을 수 있다.
            // 한 번 실패하고 "미연결"로 멈추지 않도록 잠깐씩 다시 찾는다.
            startPermissionRescan();
        } else {
            setStatus("USB 권한이 거부되었습니다 — 케이블을 다시 꽂아 주세요");
        }
    }

    /**
     * 권한을 허용받은 직후의 재탐색 — 급하게 한 번, 이어서 300ms 간격으로 최대 10회(3초).
     *
     * <p>실기기 로그에서 `USB 권한을 요청합니다` 직후 `USB 기기 분리됨` 이 먼저 뜨고 이어
     * `USB 권한 응답: 허용` 이 들어오면, 그 찰나의 기기 목록이 비어 있어 connect() 가
     * 기기를 못 찾고 그대로 "미연결" 로 멈췄다. 이제는 아직 연결되지 않았을 때(chan == null)
     * 만 다시 찾고, 붙으면(startPumps) · 중지하면(stop) 예약을 지운다.</p>
     */
    private void startPermissionRescan() {
        cancelRescan();
        connect(); // 급하게 먼저 한 번(연결되면 아래 예약은 걸지 않는다)
        if (running && chan == null) {
            scheduleRescan();
        }
    }

    private void scheduleRescan() {
        if (!running || chan != null || rescanScheduled) {
            return;
        }
        rescanScheduled = true;
        main.postDelayed(rescanTask, RESCAN_DELAY_MS);
    }

    private void cancelRescan() {
        main.removeCallbacks(rescanTask);
        rescanScheduled = false;
        rescanTries = 0;
    }

    /**
     * 권한 허용 뒤 기기를 다시 찾는다. 이미 다른 경로가 연결을 진행 중이면
     * {@link #beginAttempt()} 가 막으므로 중복 연결이 생기지 않는다.
     */
    private final Runnable rescanTask = new Runnable() {
        @Override
        public void run() {
            rescanScheduled = false;
            if (!running || chan != null) {
                rescanTries = 0;
                return; // 붙었거나 사용자가 중지했다.
            }
            if (rescanTries >= RESCAN_MAX_TRIES) {
                rescanTries = 0;
                setStatus("USB 권한은 허용됐지만 기기를 찾지 못했습니다 — " + ORDER_STEP2 + " 를 해 보세요");
                return;
            }
            rescanTries++;
            connect(true); // 조용히 — 같은 안내를 300ms 마다 로그에 쌓지 않는다.
            if (running && chan == null) {
                scheduleRescan();
            }
        }
    };

    /**
     * 권한 응답·AOA 재열거·재탐색을 아직 기다리는 중인가.
     *
     * <p>화면·로그가 "아직 첫 연결 전"임을 알아보는 데 쓴다. 서비스는 이제 USB VPN 을
     * 실제 연결 시점에만 열기 때문에 섣부른 차단 전환이 없다.</p>
     */
    public boolean isSearching() {
        synchronized (stateLock) {
            return permKey != null || state == ST_CONNECTING || rescanScheduled;
        }
    }

    private boolean anyPermissionGranted() {
        try {
            UsbAccessory[] accs = usb.getAccessoryList();
            if (accs != null) {
                for (UsbAccessory a : accs) {
                    if (usb.hasPermission(a)) {
                        return true;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        try {
            for (UsbDevice d : usb.getDeviceList().values()) {
                if (usb.hasPermission(d)) {
                    return true;
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    /** 상대 폰을 AOA 액세서리로 전환한다. */
    private void startAccessory(UsbDevice dev) {
        if (!usb.hasPermission(dev)) {
            requestPermission(dev, null);
            endAttempt(); // 권한 응답이 오면 connect() 가 다시 시작한다.
            return;
        }
        UsbDeviceConnection conn = usb.openDevice(dev);
        if (conn == null) {
            onNote("USB 기기를 열 수 없습니다");
            endAttempt();
            return;
        }
        try {
            int proto = getProtocol(conn);
            onNote("상대 기기 AOA 프로토콜 " + proto + " (" + describe(dev) + ")");
            if (proto < 1) {
                onNote("상대 기기가 AOA(액세서리) 모드를 지원하지 않습니다");
                endAttempt();
                return;
            }
            if (proto >= 2) {
                sendString(conn, 0, MANUFACTURER);
                sendString(conn, 1, MODEL);
                sendString(conn, 2, DESCRIPTION);
                sendString(conn, 3, AOA_VERSION);
            }
            int r = conn.controlTransfer(0x40, AOA_START_ACCESSORY, 0, 0, null, 0, 2000);
            onNote("액세서리 전환 요청 " + (r >= 0 ? "성공" : "실패"));
        } finally {
            conn.close();
        }
        setStatus("상대 폰을 액세서리로 전환하는 중");
        scanForAccessory(0);
    }

    private int getProtocol(UsbDeviceConnection conn) {
        byte[] buf = new byte[2];
        int r = conn.controlTransfer(0xC0, AOA_GET_PROTOCOL, 0, 0, buf, 2, 2000);
        if (r == 2) {
            return (buf[0] & 0xFF) | ((buf[1] & 0xFF) << 8);
        }
        return -1;
    }

    /**
     * AOA 52(SEND_STRING). 규격은 UTF-8 + NUL 종료다.
     *
     * <p>예전 UTF-16LE 로 보내면 {@code "HSH\0"} 이 {@code 48 00 53 00 48 00 00 00} 이 되어,
     * 상대 커널이 첫 NUL 에서 끊어 {@code "H"} 한 글자만 받는다. 그러면 액세서리 설명자가
     * {@code accessory_filter.xml} 의 {@code manufacturer="HSH"} 와 맞지 않아, 상대 폰이
     * "이 액세서리와 함께 쓸 앱이 없다(다른 앱을 연결하라)" 고 띄운다.</p>
     */
    private void sendString(UsbDeviceConnection conn, int index, String value) {
        byte[] data = (value + "\u0000").getBytes(StandardCharsets.UTF_8);
        int r = conn.controlTransfer(0x40, AOA_SEND_STRING, 0, index, data, data.length, 2000);
        if (r < 0) {
            onNote("AOA 문자열[" + index + "] \"" + value + "\" 전송 실패");
        } else {
            onNote("AOA 문자열[" + index + "] \"" + value + "\" 전송 (" + data.length + "바이트)");
        }
    }

    private void scanForAccessory(int attempt) {
        if (!running) {
            endAttempt();
            return;
        }
        aoaTries = attempt;
        try {
            for (UsbDevice dev : usb.getDeviceList().values()) {
                if (isAoaAccessory(dev)) {
                    onNote("액세서리로 재열거됨: " + describe(dev));
                    openBulk(dev);
                    return;
                }
            }
        } catch (RuntimeException e) {
            onNote("USB 목록 조회 실패: " + e);
        }
        if (attempt >= 20) {
            setStatus("상대 폰이 액세서리로 바뀌지 않았습니다 — " + ORDER_STEP1 + " → " + ORDER_STEP2);
            endAttempt();
            return;
        }
        main.postDelayed(() -> scanForAccessory(attempt + 1), 250);
    }

    private void openBulk(UsbDevice dev) {
        if (!usb.hasPermission(dev)) {
            requestPermission(dev, null);
            endAttempt(); // 권한 응답이 오면 connect() 가 다시 시작한다.
            return;
        }
        UsbDeviceConnection conn = usb.openDevice(dev);
        if (conn == null) {
            onNote("액세서리 기기를 열 수 없습니다");
            endAttempt();
            return;
        }
        for (int i = 0; i < dev.getInterfaceCount(); i++) {
            UsbInterface intf = dev.getInterface(i);
            UsbEndpoint in = null;
            UsbEndpoint out = null;
            for (int j = 0; j < intf.getEndpointCount(); j++) {
                UsbEndpoint ep = intf.getEndpoint(j);
                if (ep.getType() != UsbConstants.USB_ENDPOINT_XFER_BULK) {
                    continue;
                }
                if (ep.getDirection() == UsbConstants.USB_DIR_IN) {
                    in = ep;
                } else {
                    out = ep;
                }
            }
            if (in != null && out != null) {
                if (!conn.claimInterface(intf, true)) {
                    onNote("USB 인터페이스를 점유하지 못했습니다");
                    conn.close();
                    endAttempt();
                    return;
                }
                startPumps(new BulkChan(conn, in, out), "USB Host 로 연결됨");
                return;
            }
        }
        conn.close();
        onNote("BULK IN/OUT 엔드포인트를 찾지 못했습니다");
        endAttempt();
    }

    private void openAccessory(UsbAccessory acc) {
        if (chan != null) {
            endAttempt();
            return;
        }
        if (!usb.hasPermission(acc)) {
            requestPermission(null, acc);
            endAttempt(); // 권한 응답이 오면 connect() 가 다시 시작한다.
            return;
        }
        ParcelFileDescriptor pfd;
        try {
            pfd = usb.openAccessory(acc);
        } catch (Exception e) {
            onNote("액세서리 열기 실패: " + e);
            endAttempt();
            return;
        }
        if (pfd == null) {
            onNote("액세서리를 열 수 없습니다");
            endAttempt();
            return;
        }
        try {
            FileInputStream fis = new FileInputStream(pfd.getFileDescriptor());
            FileOutputStream fos = new FileOutputStream(pfd.getFileDescriptor());
            String name = acc.getModel() != null ? acc.getModel() : MODEL;
            startPumps(new AccChan(pfd, fis, fos), "USB 장치(액세서리)로 연결됨 (" + name + ")");
        } catch (Exception e) {
            onNote("액세서리 스트림 열기 실패: " + e);
            closeQuietly(pfd);
            endAttempt();
        }
    }

    /**
     * USB 권한을 요청한다. 같은 대상에 대해 이미 요청해 두고 응답을 기다리는 중이면
     * 다시 보내지 않는다 — 액티비티·서비스·인텐트가 동시에 들어올 때 안내 로그와
     * 시스템 권한 창이 두 번 뜨던 문제를 막는다.
     */
    private void requestPermission(UsbDevice dev, UsbAccessory acc) {
        String key = dev != null ? "D:" + describe(dev)
                : acc != null ? "A:" + acc.getManufacturer() + "/" + acc.getModel() : null;
        synchronized (stateLock) {
            if (key != null && key.equals(permKey)) {
                return; // 이미 응답을 기다리는 중 — 중복 요청하지 않는다.
            }
            permKey = key;
        }
        onNote(dev != null ? "USB 권한을 요청합니다" : "액세서리 권한을 요청합니다");
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= 31) {
            flags |= PendingIntent.FLAG_MUTABLE;
        }
        Intent i = new Intent(ACTION_PERMISSION);
        i.setPackage(ctx.getPackageName());
        PendingIntent pi = PendingIntent.getBroadcast(ctx, 0, i, flags);
        try {
            if (dev != null) {
                usb.requestPermission(dev, pi);
            } else if (acc != null) {
                usb.requestPermission(acc, pi);
            }
        } catch (Exception e) {
            onNote("권한 요청 실패: " + e);
        }
    }

    // --- 바이트 펌프 -------------------------------------------------------

    private void startPumps(UsbChan c, String how) {
        chan = c;
        markUp();
        // 붙었으니 재연결·재탐색 예약과 횟수를 지운다.
        main.removeCallbacks(reconnectTask);
        reconnectScheduled = false;
        reconnectTries = 0;
        cancelRescan();
        physicallyDetached = false;
        linkName = how;
        // 지연 오픈(클라이언트): **USB 핸드셰이크가 끝난 이 순간** 서비스가 USB VPN 을 열고
        // TUN fd 를 준다. 그 전까지 이 폰의 와이파이/LTE 는 정상이었다.
        if (!nativeStarted) {
            int tunFd = -1;
            if (role == ROLE_CLIENT) {
                tunFd = listener.onUsbLinkReady(how);
                if (tunFd < 0) {
                    setStatus("USB VPN 을 열지 못해 데이터 통신을 시작하지 못했습니다");
                    closeChannel();
                    endAttempt();
                    listener.onUsbDown("USB VPN 열기 실패");
                    scheduleReconnect(null);
                    return;
                }
            }
            if (!startEngine(tunFd)) {
                setStatus("터널 엔진을 시작하지 못했습니다");
                closeChannel();
                endAttempt();
                listener.onUsbDown("터널 엔진 시작 실패");
                scheduleReconnect(null);
                return;
            }
        }
        onNote(how);
        listener.onUsbUp(how);

        Thread in = new Thread(() -> {
            byte[] buf = new byte[PUMP_BUF];
            try {
                while (running && chan == c) {
                    int n = c.read(buf, buf.length);
                    if (n < 0) {
                        continue; // 타임아웃·zero-length packet: 계속 기다린다
                    }
                    if (n == 0) {
                        break; // 닫힌 경우에만 0 이 온다
                    }
                    OutputStream out = toNative;
                    if (out == null) {
                        break;
                    }
                    out.write(buf, 0, n);
                    out.flush();
                }
                if (running && chan == c) {
                    down("USB 수신 스트림이 닫혔습니다");
                }
            } catch (IOException e) {
                if (running && chan == c) {
                    down("USB 수신 중단: " + e.getMessage());
                }
            }
        }, "usbnet-usb-in");

        Thread out = new Thread(() -> {
            byte[] buf = new byte[PUMP_BUF];
            try {
                while (running && chan == c) {
                    InputStream src = fromNative;
                    if (src == null) {
                        break;
                    }
                    int n = src.read(buf);
                    if (n <= 0) {
                        break;
                    }
                    c.write(buf, 0, n);
                }
            } catch (IOException e) {
                if (running && chan == c) {
                    down("USB 송신 중단: " + e.getMessage());
                }
            }
        }, "usbnet-usb-out");

        pumpIn = in;
        pumpOut = out;
        in.start();
        out.start();
        setStatus(how);
    }

    private void down(String reason) {
        closeChannel();
        // USB 가 끊기면 엔진도 멈춰 TUN fd 를 늘어놓는다 — 폰은 골끔 와이파이/LTE 로 돌아간다.
        if (deferredEngine) {
            stopEngine();
        }
        resetAttempt(); // 다음에 케이블을 다시 꽂으면 새로 연결한다.
        linkName = "";
        onNote(reason);
        listener.onUsbDown(reason);
        if (!running) {
            return; // 사용자가 중지했다 — 다시 붙이지 않는다.
        }
        if (physicallyDetached) {
            setStatus("케이블이 뽑혔습니다 — " + ORDER_STEP2 + " 하면 자동으로 이어집니다");
        } else {
            // 케이블은 그대로인데 스트림만 끊긴 경우(0바이트·일시 오류) — 스스로 다시 붙는다.
            scheduleReconnect("연결이 끊겨 1초 뒤 자동으로 다시 연결합니다");
        }
    }

    private void onNote(String line) {
        AppLog.add(line);
        listener.onNote(line);
    }

    /** USB 채널만 닫는다(엔진·파이프는 그대로). */
    private void closeChannel() {
        UsbChan c = chan;
        chan = null;
        if (c != null) {
            c.close();
        }
    }

    private void setStatus(String text) {
        AppLog.add(text);
        listener.onNote(text);
    }

    /**
     * Rust 코어의 로그 파이프를 읽어 화면 로그에 붙인다.
     *
     * <p>예전에는 바이트를 하나씩 {@code (char) (buf[i] & 0xFF)} 로 올려 1바이트 문자로
     * 취급했다. Rust 는 {@code println!} 으로 UTF-8 을 보내므로 한글 로그가 3바이트씩
     * 깨져 나왔다. 지금은 파이프를 UTF-8 스트림으로 감싸 디코딩한다(멀티바이트 문자가
     * 버퍼 경계에서 잘려도 InputStreamReader 가 이어 붙인다).</p>
     */
    private void readLog(InputStream in) {
        Thread t = new Thread(() -> {
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(in, StandardCharsets.UTF_8), 8192);
            try {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.isEmpty()) {
                        continue;
                    }
                    if (line.length() > LOG_LINE_MAX) {
                        line = line.substring(0, LOG_LINE_MAX);
                    }
                    AppLog.add(line);
                }
            } catch (IOException ignored) {
            }
        }, "usbnet-log");
        t.setDaemon(true);
        t.start();
    }

    @SuppressWarnings("deprecation")
    private static UsbDevice deviceOf(Intent intent) {
        return intent.getParcelableExtra(UsbManager.EXTRA_DEVICE);
    }

    @SuppressWarnings("deprecation")
    private static UsbAccessory accessoryOf(Intent intent) {
        return intent.getParcelableExtra(UsbManager.EXTRA_ACCESSORY);
    }

    private static String describe(UsbDevice dev) {
        if (dev == null) {
            return "없음";
        }
        return String.format("%04X:%04X", dev.getVendorId(), dev.getProductId());
    }

    private static String versionText() {
        try {
            int v = Native.version();
            return (v / 10000) + "." + ((v / 100) % 100) + "." + (v % 100);
        } catch (Throwable t) {
            return "?";
        }
    }

    private static void closeQuietly(java.io.Closeable c) {
        if (c == null) {
            return;
        }
        try {
            c.close();
        } catch (IOException ignored) {
        }
    }

    // --- 채널 구현 ---------------------------------------------------------

    private abstract static class UsbChan {
        /** 데이터가 있을 때만 돌아온다(타임아웃이면 -1). */
        abstract int read(byte[] buf, int len) throws IOException;

        abstract void write(byte[] buf, int off, int len) throws IOException;

        abstract void close();
    }

    /** Host 쪽: BULK 엔드포인트로 읽고 쓴다. */
    private static final class BulkChan extends UsbChan {
        private final UsbDeviceConnection conn;
        private final UsbEndpoint in;
        private final UsbEndpoint out;
        private volatile boolean closed;

        BulkChan(UsbDeviceConnection conn, UsbEndpoint in, UsbEndpoint out) {
            this.conn = conn;
            this.in = in;
            this.out = out;
        }

        @Override
        int read(byte[] buf, int len) {
            if (closed) {
                return 0; // 닫힘 = 끊김. 이것만 0 이다.
            }
            int n = conn.bulkTransfer(in, buf, 0, Math.min(len, USB_CHUNK), 500);
            // bulkTransfer 는 타임아웃에 -1, zero-length packet(ZLP)에 0 을 준다.
            //
            // 예전에는 0 을 그대로 넘겨 pumpIn 이 "스트림이 닫혔다"고 오해해 연결을 닫아 버렸다.
            // ZLP 는 케이블이 살아 있다는 신호일 뿐이므로 -1(기다림)로 돌려준다.
            return n <= 0 ? -1 : n;
        }

        @Override
        void write(byte[] buf, int off, int len) throws IOException {
            int sent = 0;
            int idle = 0;
            while (sent < len) {
                if (closed) {
                    throw new IOException("USB 채널이 닫혔습니다");
                }
                // USBFS 는 요청을 16KB 넘게 받지 않는다 — 넘겨 보내면 나머지가 잘린다.
                int want = Math.min(len - sent, USB_CHUNK);
                int n = conn.bulkTransfer(out, buf, off + sent, want, 2000);
                if (n > 0) {
                    // 짧게 갔다면(드라이버가 일부만 옮겼다) 남은 바이트를 이어 보낸다.
                    sent += Math.min(n, want);
                    idle = 0;
                    continue;
                }
                // 일시적인 -1(타임아웃)·0(ZLP) — 잠깐 쉬었다 다시 보낸다.
                // 바로 포기하면 화면이 "송신 중단"으로 끊긴 것처럼 보인다.
                idle++;
                if (idle > 10) {
                    throw new IOException("bulk 전송 실패");
                }
                try {
                    Thread.sleep(2L * idle);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException("USB 송신 중단됨", e);
                }
            }
        }

        @Override
        void close() {
            closed = true;
            try {
                conn.close();
            } catch (Exception ignored) {
            }
        }
    }

    /** Device(액세서리) 쪽: openAccessory 의 파일 스트림. */
    private static final class AccChan extends UsbChan {
        private final ParcelFileDescriptor pfd;
        private final FileInputStream fis;
        private final FileOutputStream fos;
        /**
         * 쓰기용 채널 — `FileOutputStream.write()` 는 **몇 바이트가 실제로 들어갔는지 알려 주지
         * 않는다.** 액세서리(f_accessory) 드라이버는 16KB 를 넘는 쓰기를 잘라서 받고 남은 양을
         * 돌려주지 않으므로, 그대로 쓰면 조용히 바이트가 사라진다(프레임 경계 어긋남 → 끊김).
         * 채널의 `write` 는 실제로 쓴 바이트 수를 돌려주므로 남은 몫을 이어 쓸 수 있다.
         */
        private final FileChannel out;

        AccChan(ParcelFileDescriptor pfd, FileInputStream fis, FileOutputStream fos) {
            this.pfd = pfd;
            this.fis = fis;
            this.fos = fos;
            this.out = fos.getChannel();
        }

        @Override
        int read(byte[] buf, int len) throws IOException {
            int n = fis.read(buf, 0, Math.min(len, USB_CHUNK));
            // 파일 스트림은 EOF 에서 -1 을 준다. 우리 규약(0 = 끊김, -1 = 기다림)에 맞춘다.
            return n < 0 ? 0 : n;
        }

        @Override
        void write(byte[] buf, int off, int len) throws IOException {
            final int end = off + len;
            int pos = off;
            int stalls = 0;
            while (pos < end) {
                // 한 번에 16KB 까지만 — 커널 버퍼 상한을 넘기지 않는다.
                ByteBuffer bb = ByteBuffer.wrap(buf, pos, Math.min(end - pos, USB_CHUNK));
                int n = out.write(bb);
                if (n > 0) {
                    pos += n; // 짧게 갔다면 남은 몫을 이어 쓴다.
                    stalls = 0;
                    continue;
                }
                // 0 바이트 — 드라이버 큐가 잠깐 찼다. 조금 쉬었다 다시 쓴다.
                if (++stalls > 100) {
                    throw new IOException("액세서리 쓰기 실패(진행 없음)");
                }
                try {
                    Thread.sleep(2L * stalls);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException("USB 송신 중단됨", e);
                }
            }
        }

        @Override
        void close() {
            closeQuietly(fis);
            closeQuietly(fos);
            closeQuietly(pfd);
        }
    }
}
