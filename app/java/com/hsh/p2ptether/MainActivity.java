package com.hsh.p2ptether;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.res.ColorStateList;
import android.graphics.Rect;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.hardware.usb.UsbManager;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewParent;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * 화면 두 개 — **[USB 인터넷]** 과 **[데이터 차단]**.
 *
 * <p>레이아웃 XML 없이 코드로 그린다. 위쪽 탭으로 화면을 바꾸고, 두 화면은 같은
 * {@link UsbNetService} 의 상태(정적 필드)를 0.5초마다 읽어 보여 준다.</p>
 */
public class MainActivity extends Activity {

    /**
     * 사용자에게 보이는 앱 이름(제목줄·알림·VPN 세션 이름·저장 파일 이름).
     *
     * <p>매니페스트 `android:label` 은 `@string/app_name` 을 쓰지만, 자바는 aapt2 가 만든
     * `R` 을 컴파일하지 않으므로(build.sh 는 앱 소스만 javac 한다) 여기에도 같은 값을 둔다.
     * 패키지명(`com.hsh.p2ptether`)·USB 액세서리 모델명(`UsbLink.MODEL = "PhoneToPhoneTether"`)
     * 은 데이터 차단 앱(`com.hsh.usbnet`)과 **나란히 설치**되도록 이 앱 몫으로 따로 잡은 값이다.
     * 두 폰 모두 이 앱을 쓰므로 HELLO 프로토콜은 예전 그대로다.</p>
     */
    static final String APP_NAME = "폰투폰테더링";

    private static final int REQ_VPN = 1001;
    private static final int REQ_GUARD_VPN = 1002;
    /** Download 폴더에 APK 를 쓰기 위한 저장소 권한(Android 8~9 에서만). */
    private static final int REQ_WRITE_DOWNLOAD = 1003;

    /** 릴리스 페이지 — 받은 APK 를 저장하지 않았을 때 같은 버전을 손으로 받을 곳. */
    private static final String RELEASES_PAGE =
            "https://github.com/HSH88888/phone-to-phone-tethering/releases";

    /**
     * 새 버전 목록(여러 앱이 한 파일에 있다). `[업데이트]` 가 여기서 {@link #UPDATE_ID} 항목을 읽는다.
     *
     * <p>저장소가 공개라 인증 없이 `raw.githubusercontent.com` 에서 받는다. 같은 목록을 쓰는
     * MDIR·MyTape 등과 형식이 같다 — `apps[]` 에서 `id` 로 찾고 `version_code` 를 비교한다.</p>
     */
    private static final String UPDATE_URL =
            "https://raw.githubusercontent.com/HSH88888/update-list/main/versions.json";
    /**
     * 확인에 실패했을 때 대신 열어 줄 사람이 보는 목록 페이지.
     *
     * <p>`versions.json` 에 아직 이 앱(`p2ptether`) 항목이 없을 수 있으므로, 그때는 이 앱의
     * 릴리스 목록을 연다 — 상대 폰과 주고받는 APK 도 여기 있다.</p>
     */
    private static final String UPDATE_LIST_PAGE = RELEASES_PAGE;
    /** `versions.json` 의 `apps[]` 에서 이 앱을 가리키는 id. */
    private static final String UPDATE_ID = "p2ptether";

    private static final int TAB_USB = 0;
    private static final int TAB_BLOCK = 1;

    /** `데이터 차단` 탭 안의 서브탭. */
    private static final int TAB_APPS = 0;
    private static final int TAB_CAP = 1;
    private static final int TAB_DIAG = 2;

    /** USB 화면의 안내 문구(받기 중에는 와이파이 대신 USB 로 통신). */
    private static final String USB_NOTE =
            "인터넷 받기 중에는 와이파이 대신 USB 케이블로 통신합니다. "
            + "케이블을 연결하기 전까지는 이 폰의 와이파이/LTE 가 그대로 동작합니다.";

    /**
     * `USB 인터넷` 화면의 로그 상자 높이(dp) — 남은 높이를 받아 찌그러지던 자리를 대신한다.
     *
     * <p>11sp 모노 글꼴로 대략 14~16줄이 들어가고, 위쪽 카드를 다 내리지 않아도 로그를 읽을 수 있는
     * 크기다. 화면이 아주 작으면 바깥 페이지 스크롤로 나머지를 본다.</p>
     */
    private static final int LOG_HEIGHT_DP = 232;

    private static final int BG = 0xFF0B0F14;
    private static final int CARD = 0xFF141C24;
    private static final int LINE = 0xFF223040;
    /** `[업데이트]` 버튼 바탕·테두리 — 배지보다 한 톤 밝게 해 눌러도 되는 것임을 보인다. */
    private static final int BADGE = 0xFF16283C;
    private static final int BLUE_LINE = 0xFF2C4A6B;
    private static final int TEXT = 0xFFE6F0F6;
    private static final int DIM = 0xFF8FA3B0;
    private static final int GREEN = 0xFF4ADE80;
    private static final int BLUE = 0xFF60A5FA;
    private static final int AMBER = 0xFFFBBF24;
    private static final int RED = 0xFFF87171;

    private int tab = TAB_USB;
    private TextView tabUsb;
    private TextView tabBlock;
    private View usbPage;
    private View blockPage;

    // USB 화면
    private TextView usbValue;
    private TextView modeValue;
    private TextView peerValue;
    private TextView rxValue;
    private TextView txValue;
    private TextView connValue;
    private TextView rttValue;
    private TextView apkValue;
    /** 제목줄의 `[업데이트]` — 누르면 새 버전을 확인한다. */
    private TextView updateButton;
    /** 업데이트 확인이 도는 중인가(두 번 눌러 요청이 겹치지 않게). */
    private boolean updateChecking = false;
    private TextView statusPill;
    private TextView usbNote;
    private TextView orderStep1;
    private TextView orderStep2;
    private TextView logView;
    private ScrollView logScroll;
    /** `USB 인터넷` 화면 전체를 감싸는 스크롤 — 작은 화면에서도 로그까지 내려 볼 수 있다. */
    private ScrollView usbScroll;

    // 차단 화면
    /** `데이터 차단` 화면 전체를 감싸는 스크롤 — 키보드가 올라와도 같이 밀린다. */
    private ScrollView blockScroll;
    private TextView blockTitle;
    private TextView blockSummary;
    private TextView blockDropped;
    private TextView btApps;
    private TextView btCap;
    private TextView btDiag;
    private View appsPage;
    private View capPage;
    private View diagPage;
    private Switch guardSwitch;
    private Switch pauseSwitch;
    private Switch systemSwitch;
    /** 스위치 세 개의 긴 설명을 담는 상자 — 기본은 접혀 있다. */
    private LinearLayout detailBox;
    private TextView detailToggle;
    private boolean detailOpen = false;

    // 차단 — 진단
    private TextView netValue;
    private TextView guardValue;
    private TextView allowValue;
    private TextView sysValue;
    private TextView dropValue;
    private TextView diagExcluded;
    private TextView diagAuto;
    private TextView diagEngine;
    private TextView blockLog;
    private ScrollView blockLogScroll;

    // 차단 — 허용 앱
    private TextView appCount;
    private EditText searchInput;
    private CheckBox showSystemBox;
    private LinearLayout appList;

    // 차단 — 데이터 한도
    private Button usageButton;
    private EditText capInput;
    private Button unitMb;
    private Button unitGb;
    private Button periodMonthly;
    private Button periodDaily;
    private LinearLayout presetRow;
    private TextView capCurrent;
    private TextView capPeriodHint;
    private TextView capHint;
    private TextView usageLine;
    private TextView usagePct;
    private TextView usageLevel;
    private TextView usageToday;
    private TextView usageMonth;
    private TextView usageRemaining;
    private TextView usageSource;
    private TextView usageWarn;
    private ProgressBar usageBar;

    private boolean nativeOk = true;

    private long lastRx = -1;
    private long lastTx = -1;
    private long lastAt = 0;
    private int lastLog = -1;
    private double rxSpeed = 0;
    private double txSpeed = 0;

    private boolean unitIsGb = true;
    private int capPeriod = Guard.PERIOD_MONTHLY;
    /** 지금 보이는 서브탭(TAB_APPS/TAB_CAP/TAB_DIAG). */
    private int blockTab = TAB_APPS;
    /** `시스템 앱까지 보기` 체크. */
    private boolean showSystem = false;
    /** 마지막으로 물어본 상대 앱 버전 — 같은 상대에게 업데이트를 반복해 권하지 않으려고. */
    private int askedPeerVer = -1;
    /** 앱 업데이트 대화상자가 떠 있는가. */
    private boolean apkDialogShowing = false;
    /** 지난 화면 주기의 APK 전송 상태(받음 완료 순간을 한 번만 잡으려고). */
    private int lastApkState = -1;
    /** 저장소 권한을 물어 둔 동안 기억하는 저장 파일 이름(Android 8~9). */
    private String pendingDownloadName = null;
    private boolean usageOk = false;
    private long todayBytes = 0;
    private long monthBytes = 0;
    private long todayAt = 0;
    /** 스위치를 코드로 맞추는 중 — 리스너가 사용자 조작으로 오해하지 않게. */
    private boolean syncingSwitches = false;
    private boolean awaitingGuard = false;
    private String filter = "";
    private List<Apps.Entry> allApps = new ArrayList<>();
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            // 글자를 치고 있는 동안에는 0.5초 갱신을 멈춘다 — 갱신이 글자·커서·스크롤을 건드려
            // 키보드로 친 글자가 씹히는 일을 막는다. 포커스를 잃으면 바로 다시 돈다.
            if (!editingText()) {
                refreshUsb();
                refreshBlock();
                long now = System.currentTimeMillis();
                if (now - todayAt > 5_000L) {
                    todayAt = now;
                    io.execute(new Runnable() {
                        @Override
                        public void run() {
                            final long today = Usage.mobileBytes(
                                    getApplicationContext(), Guard.PERIOD_DAILY);
                            final long month = Usage.mobileBytes(
                                    getApplicationContext(), Guard.PERIOD_MONTHLY);
                            final boolean ok = Usage.hasAccess(getApplicationContext());
                            runOnUiThread(new Runnable() {
                                @Override
                                public void run() {
                                    todayBytes = today;
                                    monthBytes = month;
                                    usageOk = ok;
                                    refreshBlockNumbers();
                                }
                            });
                        }
                    });
                }
            }
            handler.postDelayed(this, 500);
        }
    };

    /** 지금 글자를 치고 있는 칸이 있는가(앱 검색·데이터 한도 직접 입력). */
    private boolean editingText() {
        return (searchInput != null && searchInput.hasFocus())
                || (capInput != null && capInput.hasFocus());
    }

    /** 탭을 옮길 때 입력칸의 포커스와 키보드를 닫는다(안 그러면 0.5초 갱신이 계속 쉬어 버린다). */
    private void dropInputFocus() {
        if (searchInput != null && searchInput.hasFocus()) {
            hideKeyboard(searchInput);
            searchInput.clearFocus();
        }
        if (capInput != null && capInput.hasFocus()) {
            hideKeyboard(capInput);
            capInput.clearFocus();
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // 화면을 만들기 전에 저장된 한도 기준을 읽는다(기본값 = 한 달 기준).
        capPeriod = new GuardStore(this).capPeriod();
        setContentView(buildUi());
        try {
            Native.version();
        } catch (Throwable t) {
            nativeOk = false;
            AppLog.add("네이티브 라이브러리를 불러오지 못했습니다: " + t);
        }
        usageOk = Usage.hasAccess(this);
        loadAppsAsync();
        showTab(TAB_USB);
        handleIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleIntent(intent);
    }

    @Override
    protected void onResume() {
        super.onResume();
        usageOk = Usage.hasAccess(this);
        capPeriod = new GuardStore(this).capPeriod();
        syncCapInput();
        applyPeriodUi();
        handler.removeCallbacks(tick);
        handler.post(tick);
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacks(tick);
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        io.shutdownNow();
        super.onDestroy();
    }

    /** 액세서리로 연결되면 시스템이 이 화면을 띄운다 — 실행 중인 터널에 알려 준다. */
    private void handleIntent(Intent intent) {
        if (intent == null) {
            return;
        }
        if (UsbManager.ACTION_USB_ACCESSORY_ATTACHED.equals(intent.getAction())) {
            AppLog.add("USB-C 액세서리로 이 폰이 연결되었습니다");
            if (UsbNetService.running) {
                try {
                    Intent fwd = new Intent(this, UsbNetService.class);
                    fwd.setAction(UsbManager.ACTION_USB_ACCESSORY_ATTACHED);
                    startService(fwd);
                } catch (Exception e) {
                    AppLog.add("서비스에 액세서리 연결을 전달하지 못했습니다: " + e);
                }
                UsbNetService.connectUsb();
            } else if (UsbNetService.restoreClient) {
                // 케이블이 끊겨 차단 모드로 내려갔던 상태 — 받기를 다시 시작한다.
                startMode(UsbNetService.ROLE_CLIENT);
            } else {
                AppLog.add("모드를 고르면 이 연결로 바로 시작합니다");
            }
        }
    }

    // --- 화면 뼈대 ---------------------------------------------------------

    private View buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        root.setPadding(dp(16), dp(16), dp(16), dp(8));

        // 제목 옆에 앱 버전 배지 — versionName 을 그때그때 읽으므로 버전을 올리면 자동으로 따라간다.
        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = textView(APP_NAME, 24, TEXT, true);
        // 제목은 남는 폭을 모두 차지한다 — 글꼴을 크게 키워도 배지·버튼이 화면 밖으로 밀리지 않는다.
        titleRow.addView(title, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView versionBadge = textView(versionLabel(), 11, DIM, true);
        versionBadge.setPadding(dp(7), dp(3), dp(7), dp(3));
        versionBadge.setBackground(roundRect(CARD, dp(20), LINE));
        LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        badgeLp.setMargins(dp(8), dp(2), 0, 0);
        titleRow.addView(versionBadge, badgeLp);

        // 버전 배지 옆의 `[업데이트]` — update-list 의 versions.json 을 읽어 새 판을 알려 준다.
        updateButton = textView("업데이트", 11, BLUE, true);
        updateButton.setPadding(dp(9), dp(3), dp(9), dp(3));
        updateButton.setBackground(roundRect(BADGE, dp(20), BLUE_LINE));
        LinearLayout.LayoutParams updLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        updLp.setMargins(dp(6), dp(2), 0, 0);
        updateButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                checkOnlineUpdate();
            }
        });
        titleRow.addView(updateButton, updLp);
        root.addView(titleRow);

        TextView sub = textView("USB-C 인터넷 공유 + 고른 앱만 모바일 데이터", 12, DIM, false);
        sub.setPadding(0, dp(2), 0, dp(10));
        root.addView(sub);

        LinearLayout tabs = new LinearLayout(this);
        tabs.setOrientation(LinearLayout.HORIZONTAL);
        tabUsb = tabView("USB 인터넷");
        tabBlock = tabView("데이터 차단");
        tabUsb.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showTab(TAB_USB);
            }
        });
        tabBlock.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showTab(TAB_BLOCK);
            }
        });
        tabs.addView(tabUsb, weight(1f));
        tabs.addView(tabBlock, weight(1f));
        root.addView(tabs, matchWidth(0, 0, 0, dp(8)));

        FrameLayout content = new FrameLayout(this);
        usbPage = buildUsbPage();
        blockPage = buildBlockPage();
        content.addView(usbPage, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        content.addView(blockPage, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        root.addView(content, lp);
        return root;
    }

    private TextView tabView(String label) {
        TextView t = textView(label, 14, DIM, true);
        t.setGravity(Gravity.CENTER);
        t.setPadding(0, dp(11), 0, dp(11));
        t.setBackground(roundRect(CARD, dp(10), LINE));
        return t;
    }

    private void showTab(int which) {
        dropInputFocus();
        tab = which;
        usbPage.setVisibility(which == TAB_USB ? View.VISIBLE : View.GONE);
        blockPage.setVisibility(which == TAB_BLOCK ? View.VISIBLE : View.GONE);
        tabUsb.setTextColor(which == TAB_USB ? GREEN : DIM);
        tabBlock.setTextColor(which == TAB_BLOCK ? BLUE : DIM);
        if (which == TAB_BLOCK) {
            syncCapInput();
            refreshBlock();
        }
    }

    // --- USB 인터넷 화면 ---------------------------------------------------

    /**
     * `USB 인터넷` 화면 — <b>전체를 하나의 ScrollView 로 감싼다</b>(v2.0.15).
     *
     * <p>예전에는 페이지가 화면 높이에 맞춰지고 `상태 로그` 상자가 남은 높이(`weight 1`)를
     * 받았는데, 위쪽 카드(상태 · 연결 순서 · 값 8줄)가 작은 화면을 거의 다 먹어 로그가 몇 dp 로
     * 찌그러져 글자가 보이지 않았다. 이제 페이지 전체가 스크롤되고({@link #buildBlockPage()} 와
     * 같은 방식), 로그 상자는 {@link #LOG_HEIGHT_DP} 높이를 스스로 갖는다. 손가락이 로그 위에
     * 있을 때는 바깥 스크롤이 가로채지 않도록 {@link InnerScroll} 을 쓴다.</p>
     */
    private View buildUsbPage() {
        usbScroll = new ScrollView(this);
        usbScroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        statusPill = textView("●  대기 중", 15, GREEN, true);
        statusPill.setGravity(Gravity.CENTER);
        statusPill.setPadding(dp(12), dp(9), dp(12), dp(9));
        statusPill.setBackground(roundRect(CARD, dp(10), LINE));
        root.addView(statusPill, matchWidth(0, 0, 0, dp(8)));

        // 연결 순서 — 지금 해야 할 단계를 색으로 보여 준다(① 모드 선택 → ② 케이블).
        LinearLayout order = new LinearLayout(this);
        order.setOrientation(LinearLayout.VERTICAL);
        order.setBackground(roundRect(CARD, dp(10), LINE));
        order.setPadding(dp(12), dp(8), dp(12), dp(8));
        order.addView(textView("연결 순서", 11, DIM, true));
        orderStep1 = textView(UsbLink.ORDER_STEP1, 13, AMBER, true);
        orderStep1.setPadding(0, dp(3), 0, dp(2));
        orderStep2 = textView(UsbLink.ORDER_STEP2, 13, DIM, true);
        order.addView(orderStep1);
        order.addView(orderStep2);
        root.addView(order, matchWidth(0, 0, 0, dp(2)));

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundRect(CARD, dp(12), LINE));
        card.setPadding(dp(14), dp(8), dp(14), dp(8));
        usbValue = addRow(card, "USB 연결");
        modeValue = addRow(card, "현재 모드");
        peerValue = addRow(card, "상대 폰");
        rxValue = addRow(card, "받은 양");
        txValue = addRow(card, "보낸 양");
        connValue = addRow(card, "활성 연결");
        rttValue = addRow(card, "왕복 지연");
        apkValue = addRow(card, "앱 업데이트");
        root.addView(card, matchWidth(0, dp(2), 0, dp(2)));

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        buttons.setPadding(0, dp(8), 0, dp(6));

        Button give = button("인터넷 주기", GREEN, 0xFF07240F);
        give.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startMode(UsbNetService.ROLE_SERVER);
            }
        });
        Button take = button("인터넷 받기", BLUE, 0xFF071C33);
        take.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startMode(UsbNetService.ROLE_CLIENT);
            }
        });
        Button stop = button("중지", 0xFF2A3542, TEXT);
        stop.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                stopTunnel();
            }
        });
        buttons.addView(give, weight(1f));
        buttons.addView(take, weight(1f));
        buttons.addView(stop, weight(1f));
        root.addView(buttons);

        // 인터넷 받기의 동작 안내 — VPN 은 케이블이 실제로 이어진 뒤에만 열린다.
        usbNote = textView(USB_NOTE, 11, DIM, false);
        usbNote.setPadding(0, dp(2), 0, 0);
        root.addView(usbNote);

        addLogHeader(root, 8);

        logView = textView("", 11, 0xFFB6C7D3, false);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextIsSelectable(true);
        logScroll = new InnerScroll(this);
        logScroll.setBackground(roundRect(CARD, dp(10), LINE));
        logScroll.setPadding(dp(10), dp(8), dp(10), dp(8));
        // 폭을 꽉 채운다 — 긴 줄이 가로로 잘리지 않고 로그 상자 안에서 줄바꿈된다.
        logScroll.addView(logView, new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));
        // 남은 높이(`weight 1`) 대신 고정 높이 — 위쪽 카드가 커도 로그가 찌그러지지 않는다.
        root.addView(logScroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(LOG_HEIGHT_DP)));

        usbScroll.addView(root, new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));
        return usbScroll;
    }

    /**
     * 로그 상자 전용 스크롤 — 바깥 페이지 스크롤이 손가락을 가로채지 않게 한다.
     *
     * <p>안드로이드 터치는 <b>바깥 ViewGroup 이 먼저</b> 가로챌 기회를 갖는다. 그래서 세로로 겹친
     * 두 스크롤(바깥 페이지 + 안쪽 로그)에서는 로그를 넘기려는 손가락을 바깥이 먼저 잡아 버려
     * 로그를 위아래로 넘길 수 없다. 누른 순간에는 안쪽이 잡고, 로그가 그 방향으로 더 넘어갈 수
     * 없을 때만 바깥에 넘겨 준다 — 로그 끝에서는 자연스럽게 페이지가 넘어간다.</p>
     */
    private static final class InnerScroll extends ScrollView {
        private float downY;

        InnerScroll(Context c) {
            super(c);
        }

        @Override
        public boolean onTouchEvent(MotionEvent ev) {
            ViewParent parent = getParent();
            switch (ev.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    downY = ev.getY();
                    if (parent != null) {
                        parent.requestDisallowInterceptTouchEvent(true);
                    }
                    break;
                case MotionEvent.ACTION_MOVE:
                    if (parent != null) {
                        // 손가락이 위로 가면 로그를 아래로 내리는 중 — 그 방향으로 더 넘어갈 때만 계속 잡는다.
                        boolean fingerUp = ev.getY() < downY;
                        boolean more = fingerUp ? canScrollVertically(1) : canScrollVertically(-1);
                        parent.requestDisallowInterceptTouchEvent(more);
                    }
                    break;
                case MotionEvent.ACTION_UP:
                case MotionEvent.ACTION_CANCEL:
                    if (parent != null) {
                        parent.requestDisallowInterceptTouchEvent(false);
                    }
                    break;
                default:
                    break;
            }
            return super.onTouchEvent(ev);
        }
    }

    // --- 데이터 차단 화면 (한앱 데이터 구성 그대로) -------------------------

    /**
     * `데이터 차단` 화면 — 한앱 데이터(phone-internet-only v2.0.2)와 같은 구성.
     *
     * <p>위쪽 상태 카드에 스위치 세 개(차단 · 와이파이에서는 멈추기 · 시스템 서비스 자동 허용)를
     * 두고, 그 아래 서브탭 **[허용 앱] · [데이터 한도] · [진단]** 으로 나눈다.</p>
     *
     * <p><b>전체를 하나의 ScrollView 로 감싼다</b>(v2.0.12). 예전에는 서브탭마다 자기 스크롤을 갖고
     * 아래 영역이 `weight 1` 로 남은 높이를 받았는데, 위쪽 카드가 화면의 절반을 먹는 데다
     * **키보드가 올라오면 창이 줄어들어 입력 영역이 0dp 로 찌그러졌다** — 글자를 쳐도 칸이 보이지
     * 않아 “입력이 안 되는” 것처럼 느껴졌다. 이제 화면 전체가 스크롤되므로 키보드가 올라와도
     * 입력칸까지 스크롤해서 볼 수 있고, 한도를 저장해도 화면이 맨 밑으로 튀지 않는다.</p>
     */
    private View buildBlockPage() {
        blockScroll = new ScrollView(this);
        blockScroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        // `● 모바일 데이터 차단 중 · 허용 1개` 배너는 아래 상태 카드 첫 줄과 같은 말이었다 — 지웠다.
        root.addView(buildStatusCard(), matchWidth(0, 0, 0, dp(6)));

        LinearLayout tabs = new LinearLayout(this);
        tabs.setOrientation(LinearLayout.HORIZONTAL);
        btApps = subTabView("허용 앱");
        btCap = subTabView("데이터 한도");
        btDiag = subTabView("진단");
        btApps.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showBlockTab(TAB_APPS);
            }
        });
        btCap.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showBlockTab(TAB_CAP);
            }
        });
        btDiag.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showBlockTab(TAB_DIAG);
            }
        });
        tabs.addView(btApps, weight(1f));
        tabs.addView(btCap, weight(1f));
        tabs.addView(btDiag, weight(1f));
        root.addView(tabs, matchWidth(0, 0, 0, dp(6)));

        // 페이지를 겹쳐 두지 않는다 — 한 번에 하나만 보이므로 LinearLayout 이면 높이도 그 페이지 높이가 된다.
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        appsPage = buildAppsPage();
        capPage = buildCapPage();
        diagPage = buildDiagPage();
        content.addView(appsPage, matchWidth(0, 0, 0, 0));
        content.addView(capPage, matchWidth(0, 0, 0, 0));
        content.addView(diagPage, matchWidth(0, 0, 0, 0));
        root.addView(content, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        blockScroll.addView(root, new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));

        showBlockTab(TAB_APPS);
        return blockScroll;
    }

    /** 상단 카드 — 상태 문장 + 스위치 세 개. 긴 설명은 `설명 더 보기` 로 접어 둔다. */
    private View buildStatusCard() {
        LinearLayout card = card();
        // 위쪽이 화면을 다 먹지 않게 카드 안쪽 여백을 조금 줄인다.
        card.setPadding(dp(14), dp(10), dp(14), dp(8));

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        blockTitle = textView("●  차단 꺼짐", 17, DIM, true);
        blockTitle.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        top.addView(blockTitle);
        guardSwitch = new Switch(this);
        guardSwitch.setChecked(false);
        guardSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton b, boolean checked) {
                if (syncingSwitches) {
                    return;
                }
                if (checked) {
                    requestGuardOn();
                } else {
                    applyGuard(false);
                }
            }
        });
        top.addView(guardSwitch);
        card.addView(top);

        blockSummary = textView("나머지 앱은 모바일 데이터 차단", 12, DIM, false);
        blockSummary.setPadding(0, dp(2), 0, 0);
        card.addView(blockSummary);

        blockDropped = textView("", 12, DIM, false);
        blockDropped.setPadding(0, dp(2), 0, 0);
        card.addView(blockDropped);

        card.addView(divider());

        pauseSwitch = new Switch(this);
        pauseSwitch.setChecked(true);
        pauseSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton b, boolean checked) {
                if (syncingSwitches) {
                    return;
                }
                new GuardStore(MainActivity.this).setPauseOnWifi(checked);
                UsbNetService.poke(MainActivity.this);
                refreshBlock();
            }
        });
        card.addView(switchRow("와이파이에서는 멈추기", pauseSwitch));

        card.addView(divider());

        systemSwitch = new Switch(this);
        systemSwitch.setChecked(true);
        systemSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton b, boolean checked) {
                if (syncingSwitches) {
                    return;
                }
                new GuardStore(MainActivity.this).setAutoAllowSystem(checked);
                UsbNetService.poke(MainActivity.this);
                refreshBlock();
            }
        });
        card.addView(switchRow("인터넷 유지용 시스템 서비스 자동 허용", systemSwitch));

        // 긴 설명 — 기본은 접어 두고 `설명 더 보기` 로 편다(위 카드가 화면을 다 먹지 않게).
        detailBox = new LinearLayout(this);
        detailBox.setOrientation(LinearLayout.VERTICAL);
        detailBox.setPadding(0, dp(2), 0, dp(2));
        detailBox.setVisibility(View.GONE);
        detailBox.addView(detailLine("와이파이에서는 멈추기 — 와이파이에 연결되면 차단을 잠시 꺼요."));
        detailBox.addView(detailLine("시스템 서비스 자동 허용 — Google Play 서비스·NetworkStack 등 "
                + "기본 연결 서비스가 같이 통과해야 고른 앱도 인터넷이 돼요. 설치된 것만 자동으로 넣어요."));
        card.addView(detailBox);

        detailToggle = textView("설명 더 보기 ▾", 12, BLUE, true);
        detailToggle.setPadding(0, dp(6), 0, 0);
        detailToggle.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                detailOpen = !detailOpen;
                detailBox.setVisibility(detailOpen ? View.VISIBLE : View.GONE);
                detailToggle.setText(detailOpen ? "설명 접기 ▴" : "설명 더 보기 ▾");
            }
        });
        card.addView(detailToggle);
        return card;
    }

    /** 접힌 설명 한 줄. */
    private TextView detailLine(String text) {
        TextView t = textView("· " + text, 12, DIM, false);
        t.setPadding(0, dp(2), 0, 0);
        return t;
    }

    /** 왼쪽에 제목 한 줄, 오른쪽에 스위치 — 설명은 위 `설명 더 보기` 로 빼두었기에 한 줄로 압축한다. */
    private View switchRow(String title, Switch sw) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(2), 0, dp(2));
        TextView t = textView(title, 14, TEXT, false);
        t.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(t);
        row.addView(sw);
        return row;
    }

    // --- 서브탭: 허용 앱 --------------------------------------------------

    private View buildAppsPage() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        searchInput = new EditText(this);
        searchInput.setHint("앱 검색");
        searchInput.setHintTextColor(DIM);
        searchInput.setTextColor(TEXT);
        searchInput.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        searchInput.setSingleLine(true);
        searchInput.setInputType(InputType.TYPE_CLASS_TEXT);
        searchInput.setImeOptions(EditorInfo.IME_ACTION_SEARCH);
        searchInput.setBackground(roundRect(0xFF0E151C, dp(8), LINE));
        searchInput.setPadding(dp(10), dp(8), dp(10), dp(8));
        searchInput.setOnEditorActionListener(new TextView.OnEditorActionListener() {
            @Override
            public boolean onEditorAction(TextView v, int actionId, android.view.KeyEvent e) {
                if (actionId == EditorInfo.IME_ACTION_SEARCH) {
                    hideKeyboard(v);
                    return true;
                }
                return false;
            }
        });
        searchInput.setOnFocusChangeListener(new View.OnFocusChangeListener() {
            @Override
            public void onFocusChange(View v, boolean hasFocus) {
                if (hasFocus) {
                    revealInPage(v);
                } else {
                    refreshBlock();
                }
            }
        });
        searchInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
                // 쓰지 않는다.
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
                filter = s == null ? "" : s.toString();
                rebuildAppList();
            }

            @Override
            public void afterTextChanged(Editable s) {
                // 쓰지 않는다.
            }
        });
        root.addView(searchInput, matchWidth(0, 0, 0, dp(4)));

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(0, dp(2), 0, dp(2));
        showSystemBox = new CheckBox(this);
        showSystemBox.setText("시스템 앱까지 보기");
        showSystemBox.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        showSystemBox.setTextColor(TEXT);
        showSystemBox.setChecked(false);
        showSystemBox.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton b, boolean checked) {
                showSystem = checked;
                rebuildAppList();
            }
        });
        showSystemBox.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        bar.addView(showSystemBox);
        appCount = textView("허용 0개", 13, BLUE, true);
        bar.addView(appCount);
        root.addView(bar);

        appList = new LinearLayout(this);
        appList.setOrientation(LinearLayout.VERTICAL);
        // 목록은 바깥 스크롤에 그대로 이어 붙인다 — 안쪽 스크롤이 높이를 0 으로 잡아
        // 목록이 키보드 아래로 사라지던 문제를 없앤다.
        root.addView(appList, matchWidth(0, 0, 0, dp(2)));
        return root;
    }

    // --- 서브탭: 데이터 한도 ----------------------------------------------

    private View buildCapPage() {
        // 바깥 `데이터 차단` 스크롤이 이미 있다 — 여기에 또 스크롤을 두면 키보드가 올라올 때
        // 페이지가 찌그러져 입력칸이 화면 밖으로 밀려난다.
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        LinearLayout capCard = card();
        capCard.addView(textView("한도 기준", 14, TEXT, true));
        LinearLayout periodRow = new LinearLayout(this);
        periodRow.setOrientation(LinearLayout.HORIZONTAL);
        periodRow.setPadding(0, dp(8), 0, 0);
        periodMonthly = toggle("한 달 기준");
        periodDaily = toggle("하루 기준");
        periodMonthly.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                selectCapPeriod(Guard.PERIOD_MONTHLY);
            }
        });
        periodDaily.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                selectCapPeriod(Guard.PERIOD_DAILY);
            }
        });
        periodRow.addView(periodMonthly);
        periodRow.addView(periodDaily);
        capCard.addView(periodRow);
        capPeriodHint = textView("이번 달 사용량과 비교해요", 12, DIM, false);
        capPeriodHint.setPadding(0, dp(4), 0, 0);
        capCard.addView(capPeriodHint);

        capCard.addView(spacer(14));
        capCard.addView(textView("용량 단위", 14, TEXT, true));
        LinearLayout unitRow = new LinearLayout(this);
        unitRow.setOrientation(LinearLayout.HORIZONTAL);
        unitRow.setPadding(0, dp(8), 0, 0);
        unitMb = toggle("MB");
        unitGb = toggle("GB");
        unitMb.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                unitIsGb = false;
                paintUnits();
            }
        });
        unitGb.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                unitIsGb = true;
                paintUnits();
            }
        });
        unitRow.addView(unitMb);
        unitRow.addView(unitGb);
        capCard.addView(unitRow);

        presetRow = new LinearLayout(this);
        presetRow.setOrientation(LinearLayout.HORIZONTAL);
        presetRow.setPadding(0, dp(10), 0, 0);
        capCard.addView(presetRow);

        LinearLayout inputRow = new LinearLayout(this);
        inputRow.setOrientation(LinearLayout.HORIZONTAL);
        inputRow.setGravity(Gravity.CENTER_VERTICAL);
        inputRow.setPadding(0, dp(10), 0, 0);
        capInput = new EditText(this);
        capInput.setHint("직접 입력");
        capInput.setHintTextColor(DIM);
        capInput.setTextColor(TEXT);
        capInput.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        capInput.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL);
        capInput.setSingleLine(true);
        // 키보드의 [완료] 를 누르면 바로 저장하고 키보드를 내린다.
        capInput.setImeOptions(EditorInfo.IME_ACTION_DONE);
        capInput.setOnEditorActionListener(new TextView.OnEditorActionListener() {
            @Override
            public boolean onEditorAction(TextView v, int actionId, android.view.KeyEvent e) {
                if (actionId == EditorInfo.IME_ACTION_DONE) {
                    applyCap();
                    hideKeyboard(v);
                    v.clearFocus();
                    return true;
                }
                return false;
            }
        });
        capInput.setOnFocusChangeListener(new View.OnFocusChangeListener() {
            @Override
            public void onFocusChange(View v, boolean hasFocus) {
                if (hasFocus) {
                    // 키보드가 올라온 뒤에 입력칸이 보이도록 한 번 더 스크롤한다.
                    revealInPage(v);
                } else {
                    refreshBlock();
                }
            }
        });
        capInput.setBackground(roundRect(0xFF0E151C, dp(8), LINE));
        capInput.setPadding(dp(10), dp(8), dp(10), dp(8));
        capInput.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        inputRow.addView(capInput);
        Button save = button("저장", BLUE, 0xFF071C33);
        save.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        save.setPadding(dp(18), dp(10), dp(18), dp(10));
        save.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                applyCap();
            }
        });
        inputRow.addView(save);
        capCard.addView(inputRow);

        LinearLayout currentRow = new LinearLayout(this);
        currentRow.setOrientation(LinearLayout.HORIZONTAL);
        currentRow.setGravity(Gravity.CENTER_VERTICAL);
        currentRow.setPadding(0, dp(10), 0, 0);
        capCurrent = textView("현재 한도: 없음", 13, DIM, false);
        capCurrent.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        currentRow.addView(capCurrent);
        Button clear = textButton("한도 없애기", BLUE);
        clear.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                clearCap();
            }
        });
        currentRow.addView(clear);
        capCard.addView(currentRow);

        capHint = textView("", 11, DIM, false);
        capHint.setPadding(0, dp(6), 0, 0);
        capCard.addView(capHint);
        root.addView(capCard, matchWidth(0, 0, 0, dp(8)));

        // 사용량 카드
        LinearLayout usageCard = card();
        usageCard.addView(textView("사용량", 14, TEXT, true));
        usageLine = textView("-", 15, TEXT, false);
        usageLine.setPadding(0, dp(8), 0, 0);
        usageCard.addView(usageLine);
        usageBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        usageBar.setMax(100);
        usageBar.setProgress(0);
        LinearLayout.LayoutParams barLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(10));
        barLp.setMargins(0, dp(8), 0, 0);
        usageCard.addView(usageBar, barLp);

        LinearLayout pctRow = new LinearLayout(this);
        pctRow.setOrientation(LinearLayout.HORIZONTAL);
        pctRow.setPadding(0, dp(6), 0, dp(2));
        usagePct = textView("0.0%", 13, TEXT, true);
        usagePct.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        pctRow.addView(usagePct);
        usageLevel = textView("한도 없음", 13, DIM, true);
        pctRow.addView(usageLevel);
        usageCard.addView(pctRow);

        usageToday = addRow(usageCard, "오늘 사용");
        usageMonth = addRow(usageCard, "이번 달 사용");
        usageRemaining = addRow(usageCard, "남은 양");

        usageSource = textView("", 11, DIM, false);
        usageSource.setPadding(0, dp(6), 0, 0);
        usageCard.addView(usageSource);

        usageWarn = textView("정확한 사용량을 보려면 사용 정보 접근을 허용해 주세요.", 12, AMBER, false);
        usageWarn.setPadding(0, dp(8), 0, dp(4));
        usageCard.addView(usageWarn);

        usageButton = button("사용 정보 접근 켜기", AMBER, 0xFF2A2005);
        usageButton.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        usageButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    startActivity(Usage.accessIntent(MainActivity.this));
                } catch (Exception e) {
                    AppLog.add("사용량 설정 화면을 열지 못했습니다: " + e);
                }
            }
        });
        usageCard.addView(usageButton);
        root.addView(usageCard, matchWidth(0, 0, 0, dp(8)));

        paintUnits();
        paintPeriods();
        buildPresets();
        return root;
    }

    // --- 서브탭: 진단 ----------------------------------------------------

    private View buildDiagPage() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        LinearLayout card = card();
        card.addView(textView("VPN 제외 결과", 14, TEXT, true));
        card.addView(textView("허용한 앱은 VPN 밖에서 통신해야 정상이에요.", 12, DIM, false));
        diagExcluded = textView("-", 12, TEXT, false);
        diagExcluded.setPadding(0, dp(6), 0, 0);
        card.addView(diagExcluded);

        card.addView(spacer(10));
        card.addView(textView("자동 허용된 시스템 서비스", 13, TEXT, true));
        diagAuto = textView("-", 12, TEXT, false);
        diagAuto.setPadding(0, dp(4), 0, 0);
        card.addView(diagAuto);

        card.addView(spacer(10));
        netValue = addRow(card, "현재 회선");
        guardValue = addRow(card, "차단 상태");
        allowValue = addRow(card, "허용 / 차단");
        sysValue = addRow(card, "자동 제외 서비스");
        dropValue = addRow(card, "버린 패킷");
        diagEngine = textView("-", 11, DIM, false);
        diagEngine.setPadding(0, dp(6), 0, 0);
        card.addView(diagEngine);
        root.addView(card, matchWidth(0, 0, 0, dp(6)));

        addLogHeader(root, 4);
        blockLog = textView("", 11, 0xFFB6C7D3, false);
        blockLog.setTypeface(Typeface.MONOSPACE);
        blockLog.setTextIsSelectable(true);
        blockLogScroll = new ScrollView(this);
        blockLogScroll.setBackground(roundRect(CARD, dp(10), LINE));
        blockLogScroll.setPadding(dp(10), dp(8), dp(10), dp(8));
        blockLogScroll.addView(blockLog);
        // 로그 상자는 바깥 스크롤 안에 들어갔으므로 높이를 정해 준다(그냥 두면 끝없이 길어진다).
        blockLogScroll.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(220)));
        root.addView(blockLogScroll);
        return root;
    }

    // --- 서브탭 전환 ------------------------------------------------------

    private void showBlockTab(int which) {
        dropInputFocus();
        blockTab = which;
        appsPage.setVisibility(which == TAB_APPS ? View.VISIBLE : View.GONE);
        capPage.setVisibility(which == TAB_CAP ? View.VISIBLE : View.GONE);
        diagPage.setVisibility(which == TAB_DIAG ? View.VISIBLE : View.GONE);
        paintSubTabs();
        if (which == TAB_CAP) {
            syncCapInput();
            refreshBlockNumbers();
        } else if (which == TAB_APPS) {
            updateAppCount();
        } else {
            refreshBlockNumbers();
        }
        // 서브탭을 바꿔도 이전 페이지의 스크롤 위치가 남아 있으면 혼란스럽다 — 위로 올린다.
        if (blockScroll != null) {
            blockScroll.post(new Runnable() {
                @Override
                public void run() {
                    blockScroll.scrollTo(0, 0);
                }
            });
        }
    }

    private void paintSubTabs() {
        paintSubTab(btApps, blockTab == TAB_APPS);
        paintSubTab(btCap, blockTab == TAB_CAP);
        paintSubTab(btDiag, blockTab == TAB_DIAG);
    }

    private void paintSubTab(TextView t, boolean on) {
        if (t == null) {
            return;
        }
        t.setBackground(roundRect(on ? 0xFF12293F : CARD, dp(10), on ? BLUE : LINE));
        t.setTextColor(on ? BLUE : DIM);
    }

    private TextView subTabView(String label) {
        TextView t = textView(label, 13, DIM, true);
        t.setGravity(Gravity.CENTER);
        t.setPadding(0, dp(9), 0, dp(9));
        t.setBackground(roundRect(CARD, dp(10), LINE));
        return t;
    }

    // --- 한도 조작 --------------------------------------------------------

    /** 한도 기준을 바꿔 저장하고 화면·서비스에 반영한다. */
    private void selectCapPeriod(int period) {
        capPeriod = period;
        new GuardStore(this).setCapPeriod(period);
        paintPeriods();
        applyPeriodUi();
        UsbNetService.poke(this);
        refreshBlock();
    }

    private void paintPeriods() {
        if (periodMonthly == null || periodDaily == null) {
            return;
        }
        boolean monthly = capPeriod == Guard.PERIOD_MONTHLY;
        paintToggle(periodMonthly, monthly);
        paintToggle(periodDaily, !monthly);
    }

    /** 기준이 바뀌었을 때 안내 문구·현재 한도 표기를 맞춘다(스크롤·포커스는 건드리지 않는다). */
    private void applyPeriodUi() {
        if (capPeriodHint != null) {
            capPeriodHint.setText(capPeriod == Guard.PERIOD_DAILY
                    ? "오늘 사용량과 비교해요"
                    : "이번 달 사용량과 비교해요");
        }
        paintPeriods();
        refreshBlockNumbers();
    }

    private void paintUnits() {
        if (unitMb == null || unitGb == null) {
            return;
        }
        paintToggle(unitMb, !unitIsGb);
        paintToggle(unitGb, unitIsGb);
        if (capInput != null) {
            capInput.setHint(unitIsGb ? "직접 입력 (GB)" : "직접 입력 (MB)");
        }
        buildPresets();
    }

    private void paintToggle(Button b, boolean on) {
        b.setBackground(roundRect(on ? GREEN : 0xFF2A3542, dp(10),
                on ? GREEN : 0xFF2A3542));
        b.setTextColor(on ? 0xFF07240F : TEXT);
    }

    /** 지금 단위에 맞는 프리셋 칩 — MB 면 100/300/500 MB, GB 면 1/3/5 GB. */
    private void buildPresets() {
        if (presetRow == null) {
            return;
        }
        presetRow.removeAllViews();
        double[] amounts = unitIsGb
                ? new double[] {1, 3, 5}
                : new double[] {100, 300, 500};
        for (int i = 0; i < amounts.length; i++) {
            final double amount = amounts[i];
            Button b = chip(amountText(amount) + (unitIsGb ? " GB" : " MB"));
            b.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    capInput.setText(amountText(amount));
                    applyCap();
                }
            });
            presetRow.addView(b);
        }
    }

    private static String amountText(double v) {
        if (v == Math.rint(v)) {
            return String.valueOf((long) v);
        }
        return String.valueOf(v);
    }

    /** [한도 없애기] — 한도를 지운다. */
    private void clearCap() {
        new GuardStore(this).setCapBytes(0);
        if (capInput != null) {
            capInput.setText("");
        }
        if (capHint != null) {
            capHint.setText(Guard.limitLabel(capPeriod) + " 없음");
            capHint.setTextColor(DIM);
        }
        UsbNetService.poke(this);
        refreshBlock();
    }

    private void applyCap() {
        if (capInput == null) {
            return;
        }
        String text = capInput.getText().toString();
        long bytes = Guard.parseCapBytes(text, unitIsGb);
        if (bytes < 0) {
            capHint.setText("숫자로 입력해 주세요 (예: 500 또는 1.5)");
            capHint.setTextColor(RED);
            return;
        }
        new GuardStore(this).setCapBytes(bytes);
        if (bytes == 0) {
            capHint.setText(Guard.limitLabel(capPeriod) + " 없음");
        } else {
            capHint.setText(Guard.limitLabel(capPeriod) + " " + Guard.bytes(bytes)
                    + " — 넘으면 자동으로 차단합니다");
        }
        capHint.setTextColor(DIM);
        UsbNetService.poke(this);
        refreshBlock();
    }

    // --- 작은 부품 --------------------------------------------------------

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(roundRect(CARD, dp(12), LINE));
        c.setPadding(dp(14), dp(12), dp(14), dp(12));
        return c;
    }

    private View divider() {
        View v = new View(this);
        v.setBackgroundColor(LINE);
        v.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.max(1, dp(1))));
        return v;
    }

    private View spacer(int h) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(h)));
        return v;
    }

    private Button toggle(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setPadding(dp(4), dp(9), dp(4), dp(9));
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(2), 0, dp(2), 0);
        b.setLayoutParams(lp);
        return b;
    }

    private Button chip(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        b.setTextColor(TEXT);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setBackground(roundRect(0xFF2A3542, dp(18), LINE));
        b.setPadding(dp(8), dp(7), dp(8), dp(7));
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(2), 0, dp(2), 0);
        b.setLayoutParams(lp);
        return b;
    }

    private Button textButton(String label, int color) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        b.setTextColor(color);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setBackground(roundRect(CARD, dp(8), CARD));
        b.setPadding(dp(12), dp(7), dp(12), dp(7));
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));
        return b;
    }

    // --- 동작 -------------------------------------------------------------

    private void startMode(int role) {
        if (role == UsbNetService.ROLE_CLIENT) {
            Intent prepare = VpnService.prepare(this);
            if (prepare != null) {
                try {
                    startActivityForResult(prepare, REQ_VPN);
                    return;
                } catch (Exception e) {
                    AppLog.add("VPN 동의 화면을 열지 못했습니다: " + e);
                    return;
                }
            }
        }
        launch(role);
    }

    private void launch(int role) {
        if (android.os.Build.VERSION.SDK_INT >= 33
                && checkSelfPermission("android.permission.POST_NOTIFICATIONS")
                        != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {"android.permission.POST_NOTIFICATIONS"}, 77);
        }
        Intent i = new Intent(this, UsbNetService.class);
        i.setAction(UsbNetService.ACTION_START);
        i.putExtra(UsbNetService.EXTRA_ROLE, role);
        try {
            if (android.os.Build.VERSION.SDK_INT >= 26) {
                startForegroundService(i);
            } else {
                startService(i);
            }
        } catch (Exception e) {
            AppLog.add("서비스를 시작하지 못했습니다: " + e);
        }
    }

    private void stopTunnel() {
        Intent i = new Intent(this, UsbNetService.class);
        i.setAction(UsbNetService.ACTION_STOP);
        try {
            startService(i);
        } catch (Exception e) {
            AppLog.add("중지 요청 실패: " + e);
        }
    }

    /** 차단 스위치를 켜려 한다 — VPN 동의가 없으면 먼저 받는다. */
    private void requestGuardOn() {
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            awaitingGuard = true;
            try {
                startActivityForResult(prepare, REQ_GUARD_VPN);
            } catch (Exception e) {
                awaitingGuard = false;
                AppLog.add("VPN 동의 화면을 열지 못했습니다: " + e);
                revertSwitch();
            }
            return;
        }
        applyGuard(true);
    }

    private void applyGuard(boolean on) {
        new GuardStore(this).setEnabled(on);
        if (on && new GuardStore(this).allowList().isEmpty()) {
            Toast.makeText(this, "허용할 앱을 하나 이상 체크해 주세요 (지금은 막지 않습니다)",
                    Toast.LENGTH_LONG).show();
        }
        UsbNetService.poke(this);
        refreshBlock();
    }

    private void revertSwitch() {
        syncingSwitches = true;
        guardSwitch.setChecked(false);
        syncingSwitches = false;
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) {
                launch(UsbNetService.ROLE_CLIENT);
            } else {
                AppLog.add("VPN 동의가 취소되었습니다");
            }
        } else if (requestCode == REQ_GUARD_VPN) {
            awaitingGuard = false;
            if (resultCode == RESULT_OK) {
                applyGuard(true);
            } else {
                AppLog.add("VPN 동의가 취소되어 차단을 켜지 못했습니다");
                revertSwitch();
            }
        }
    }

    // --- 앱 목록 -----------------------------------------------------------

    private void loadAppsAsync() {
        io.execute(new Runnable() {
            @Override
            public void run() {
                // 시스템 앱까지 한 번에 받아 두고, `시스템 앱까지 보기` 로 걸러 보여 준다.
                final List<Apps.Entry> list = Apps.all(getApplicationContext());
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        allApps = list;
                        rebuildAppList();
                    }
                });
            }
        });
    }

    private void rebuildAppList() {
        if (appList == null) {
            return;
        }
        final GuardStore store = new GuardStore(this);
        final List<String> allowed = store.allowList();
        String q = filter.trim().toLowerCase(Locale.US);
        List<Apps.Entry> shown = new ArrayList<>();
        for (Apps.Entry e : allApps) {
            if (!showSystem && (e.system || !e.launcher)) {
                // 기본 목록은 러처에 뜨는 일반 앱만(한앱 데이터와 같음).
                // 허용해 둔 앱은 시스템 앱이어도 보여 준다(해제할 수 있어야 함).
                if (!allowed.contains(e.pkg)) {
                    continue;
                }
            }
            if (q.isEmpty()
                    || e.label.toLowerCase(Locale.US).contains(q)
                    || e.pkg.toLowerCase(Locale.US).contains(q)) {
                shown.add(e);
            }
        }
        Collections.sort(shown, new Comparator<Apps.Entry>() {
            @Override
            public int compare(Apps.Entry a, Apps.Entry b) {
                boolean aa = allowed.contains(a.pkg);
                boolean bb = allowed.contains(b.pkg);
                if (aa != bb) {
                    return aa ? -1 : 1;
                }
                return a.label.compareToIgnoreCase(b.label);
            }
        });
        appList.removeAllViews();
        int rows = 0;
        for (Apps.Entry e : shown) {
            if (rows >= 400) {
                break;
            }
            rows++;
            appList.addView(appRow(e, allowed.contains(e.pkg)));
        }
        if (shown.isEmpty()) {
            appList.addView(textView("해당하는 앱이 없습니다", 12, DIM, false));
        }
        updateAppCount();
    }

    /** 한 줄 — 아이콘 · 이름 + 패키지명 · 체크박스. 줄 전체를 눌러도 토글된다. */
    private View appRow(final Apps.Entry e, boolean checked) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(6), 0, dp(6));

        ImageView icon = new ImageView(this);
        Drawable d = Apps.icon(this, e.pkg);
        if (d != null) {
            icon.setImageDrawable(d);
        }
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(34), dp(34));
        iconLp.setMargins(0, 0, dp(12), 0);
        row.addView(icon, iconLp);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView label = textView(e.label, 15, TEXT, false);
        label.setSingleLine(true);
        label.setEllipsize(android.text.TextUtils.TruncateAt.END);
        col.addView(label);
        TextView pkg = textView(e.pkg, 11, DIM, false);
        pkg.setSingleLine(true);
        pkg.setEllipsize(android.text.TextUtils.TruncateAt.END);
        col.addView(pkg);
        row.addView(col);

        final CheckBox cb = new CheckBox(this);
        cb.setChecked(checked);
        cb.setPadding(0, 0, 0, 0);
        cb.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));
        cb.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton b, boolean now) {
                new GuardStore(MainActivity.this).setAllowed(e.pkg, now);
                updateAppCount();
                UsbNetService.poke(MainActivity.this);
                refreshBlock();
            }
        });
        row.addView(cb);

        row.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                cb.setChecked(!cb.isChecked());
            }
        });
        return row;
    }

    private void updateAppCount() {
        int allowed = new GuardStore(this).allowList().size();
        if (appCount == null) {
            return;
        }
        appCount.setText("허용 " + allowed + "개"
                + (allApps.isEmpty() ? "" : " · 목록 " + allApps.size() + "개"));
    }

    // --- 갱신 -------------------------------------------------------------

    private void refreshUsb() {
        boolean running = UsbNetService.running;
        int mode = UsbNetService.mode;
        boolean linked = running && !"미연결".equals(UsbNetService.usbStatus);

        if (!running) {
            orderStep1.setTextColor(AMBER);
            orderStep2.setTextColor(DIM);
        } else if (!linked) {
            orderStep1.setTextColor(GREEN);
            orderStep2.setTextColor(AMBER);
        } else {
            orderStep1.setTextColor(GREEN);
            orderStep2.setTextColor(GREEN);
        }

        if (!running) {
            statusPill.setText("●  대기 중 — " + UsbLink.ORDER_STEP1);
            statusPill.setTextColor(DIM);
            usbNote.setTextColor(DIM);
            usbNote.setText(USB_NOTE);
        } else if (linked) {
            statusPill.setText("●  " + UsbNetService.usbStatus);
            statusPill.setTextColor(GREEN);
            usbNote.setTextColor(DIM);
            usbNote.setText(USB_NOTE);
        } else if (mode == UsbNetService.ROLE_CLIENT) {
            statusPill.setText("●  인터넷 받기 대기 · " + UsbLink.ORDER_STEP2 + " 하세요");
            statusPill.setTextColor(AMBER);
            usbNote.setTextColor(AMBER);
            usbNote.setText("케이블이 이어지기 전까지는 이 폰의 와이파이/LTE 가 그대로 동작합니다. "
                    + "연결되면 그때부터 와이파이 대신 USB 케이블로 통신합니다.");
        } else {
            statusPill.setText("●  인터넷 주는 중 · " + UsbLink.ORDER_STEP2 + " 하세요");
            statusPill.setTextColor(AMBER);
            usbNote.setTextColor(DIM);
            usbNote.setText(USB_NOTE);
        }

        usbValue.setText(running ? UsbNetService.usbStatus : "미연결");
        modeValue.setText(mode == UsbNetService.ROLE_CLIENT
                ? "인터넷 받기 (VPN)"
                : mode == UsbNetService.ROLE_SERVER ? "인터넷 주기 (중계)" : "없음");

        int peer = nativeOk ? Native.peerRole() : 255;
        int peerVer = nativeOk ? Native.peerAppVer() : 0;
        String verText = peerVer > 0 ? " · v" + ver(peerVer) : "";
        peerValue.setText(peer == 0 ? "주는 폰과 연결됨" + verText
                : peer == 1 ? "받는 폰과 연결됨" + verText : "확인 안 됨");

        long rx = running && nativeOk ? Native.rxBytes() : 0;
        long tx = running && nativeOk ? Native.txBytes() : 0;
        long now = System.currentTimeMillis();
        if (lastRx >= 0 && now > lastAt) {
            double dt = (now - lastAt) / 1000.0;
            double nrx = Math.max(0, rx - lastRx) / dt;
            double ntx = Math.max(0, tx - lastTx) / dt;
            rxSpeed = rxSpeed * 0.5 + nrx * 0.5;
            txSpeed = txSpeed * 0.5 + ntx * 0.5;
        }
        lastRx = rx;
        lastTx = tx;
        lastAt = now;

        rxValue.setText(size(rx) + "   " + speed(rxSpeed));
        txValue.setText(size(tx) + "   " + speed(txSpeed));
        connValue.setText(running && nativeOk ? String.valueOf(Native.conns()) : "0");
        int rtt = nativeOk ? Native.rttMs() : 0;
        rttValue.setText(running && rtt > 0 ? rtt + " ms" : "-");

        refreshApk(running, peerVer);

        int added = AppLog.added();
        if (added != lastLog) {
            lastLog = added;
            String text = tailLog(150);
            logView.setText(text);
            blockLog.setText(text);
            // 로그 상자는 자기 스크롤 안에서만 내린다 — 화면 포커스를 옮기지 않으므로
            // 한도를 저장해도 페이지가 맨 밑으로 튀지 않는다(`fullScroll` 을 쓰지 않는다).
            logScroll.post(new Runnable() {
                @Override
                public void run() {
                    logScroll.scrollTo(0, Math.max(0, logView.getBottom() - logScroll.getHeight()));
                }
            });
            if (blockTab == TAB_DIAG) {
                blockLogScroll.post(new Runnable() {
                    @Override
                    public void run() {
                        blockLogScroll.scrollTo(0,
                                Math.max(0, blockLog.getBottom() - blockLogScroll.getHeight()));
                    }
                });
            }
        }
    }

    private String tailLog(int max) {
        String[] lines = AppLog.snapshot();
        StringBuilder sb = new StringBuilder();
        int from = Math.max(0, lines.length - max);
        for (int i = from; i < lines.length; i++) {
            sb.append(lines[i]).append('\n');
        }
        return sb.toString();
    }

    // --- 앱(APK) 업데이트 --------------------------------------------------

    /**
     * 앱 업데이트 행과 대화상자를 그린다.
     *
     * <ul>
     *   <li>상대 앱이 **내 앱보다 구버전**이면 "지금 내 앱을 USB로 보낼까요?" 를 묻고,
     *       [보내기]를 누르면 내 설치 파일(`sourceDir`)의 fd 를 네이티브에 넘긴다.</li>
     *   <li>상대가 보내 준 APK 를 받아 크기·CRC32 검증을 마치면(RECEIVED) {@link #askSaveReceived()} 가
     *       **패키지명·서명**을 한 번 더 확인하고 `Download 폴더에 저장할까요?` 를 묻는다.</li>
     * </ul>
     */
    private void refreshApk(boolean running, int peerVer) {
        if (apkValue == null) {
            return;
        }
        int state = nativeOk ? Native.apkState() : Native.APK_IDLE;
        boolean justReceived = state == Native.APK_RECEIVED && lastApkState != Native.APK_RECEIVED;
        lastApkState = state;

        if (state == Native.APK_SENDING || state == Native.APK_RECEIVING) {
            long done = Native.apkProgress();
            long total = Native.apkTotal();
            int pct = total > 0 ? (int) Math.min(100L, done * 100L / total) : 0;
            apkValue.setText((state == Native.APK_SENDING ? "보내는 중 " : "받는 중 ")
                    + size(done) + " / " + size(total) + " (" + pct + "%)");
            apkValue.setTextColor(BLUE);
        } else if (state == Native.APK_SENT) {
            apkValue.setText("보냄 완료 — v" + ver(Native.apkAppVer()));
            apkValue.setTextColor(GREEN);
        } else if (state == Native.APK_RECEIVED) {
            apkValue.setText("받음 완료 — v" + ver(Native.apkAppVer()) + " (저장 대기)");
            apkValue.setTextColor(GREEN);
            if (justReceived) {
                askSaveReceived();
            }
        } else if (state == Native.APK_FAILED) {
            apkValue.setText("실패 — " + apkErrorText(Native.apkError()));
            apkValue.setTextColor(RED);
        } else {
            apkValue.setText(running && peerVer > 0
                    ? "내 v" + ver(Native.version()) + " · 상대 v" + ver(peerVer)
                    : "-");
            apkValue.setTextColor(DIM);
        }

        if (running && peerVer > 0 && peerVer < Native.version()
                && state != Native.APK_SENDING && state != Native.APK_RECEIVING) {
            askSendApk(peerVer);
        }
    }

    /** 상대 앱이 구버전이면 내 APK 를 보낼지 묻는다(상대 버전마다 한 번). */
    private void askSendApk(final int peerVer) {
        if (apkDialogShowing || askedPeerVer == peerVer || isFinishing()) {
            return;
        }
        askedPeerVer = peerVer;
        apkDialogShowing = true;
        new AlertDialog.Builder(this)
                .setTitle("상대 폰 앱 업데이트")
                .setMessage("상대 폰 앱(v" + ver(peerVer) + ")이 내 앱(v"
                        + ver(Native.version()) + ")보다 구버전입니다. 내 앱을 USB로 보내거나 "
                        + "GitHub 릴리스에서 받아 상대 폰에 설치할 수 있습니다.")
                .setPositiveButton("보내기", new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        sendMyApk();
                    }
                })
                .setNeutralButton("GitHub 열기", new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        openReleases(ver(Native.version()));
                    }
                })
                .setNegativeButton("나중에", null)
                .setOnDismissListener(new android.content.DialogInterface.OnDismissListener() {
                    @Override
                    public void onDismiss(android.content.DialogInterface d) {
                        apkDialogShowing = false;
                    }
                })
                .show();
    }

    /** 내 설치 파일(`sourceDir`)을 열어 fd 만 네이티브에 넘긴다(Rust 가 복제해 쓴다). */
    private void sendMyApk() {
        ParcelFileDescriptor pfd = null;
        try {
            File apk = new File(getApplicationInfo().sourceDir);
            pfd = ParcelFileDescriptor.open(apk, ParcelFileDescriptor.MODE_READ_ONLY);
            int rc = Native.sendApkFd(pfd.getFd());
            if (rc == 0) {
                AppLog.add("내 앱 APK(" + apk.getName() + ", " + size(apk.length())
                        + ")를 상대 폰으로 보냅니다");
            } else {
                AppLog.add("APK 전송을 시작하지 못했습니다 (code " + rc + ")");
                Toast.makeText(this, "APK 전송을 시작하지 못했습니다", Toast.LENGTH_SHORT).show();
            }
        } catch (Exception e) {
            AppLog.add("내 APK 파일을 열지 못했습니다: " + e);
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

    /**
     * 상대가 보내 준 새 버전을 받았으면 — **서명·패키지명을 먼저 검증**하고, 통과했을 때만
     * `Download 폴더에 저장하거나 GitHub에서 내려받을 수 있습니다` 를 세 버튼과 함께 묻는다.
     *
     * <p>검증이 실패하면(패키지 이름이 다르거나, 서명 인증서 SHA-256 이 내 앱과 다르거나,
     * APK 로 읽히지 않으면) 임시 파일을 곧바로 지우고 **아무 것도 묻지 않는다** — 로그에만
     * 경고를 남긴다. 그런 파일은 같은 키가 아니라 어차피 덮어 설치되지 않고, 사용자를 헛수고시킬
     * 뿐이다.</p>
     */
    private void askSaveReceived() {
        if (apkDialogShowing || isFinishing()) {
            return;
        }
        final File incoming = ApkInbox.incoming(this);
        String bad = ApkInbox.verify(this);
        if (bad != null) {
            boolean gone = incoming.delete();
            AppLog.add("[경고] 받은 APK 검증 실패 — " + bad + " · 임시 파일을 지웠습니다"
                    + (gone ? "" : " (지우지 못했습니다)"));
            Toast.makeText(this, "받은 파일이 이 앱과 서명이 달라 저장하지 않았습니다", Toast.LENGTH_LONG).show();
            resetApkState();
            return;
        }
        String got = ApkInbox.receivedVersion(this);
        if (got == null || got.isEmpty()) {
            got = ver(Native.apkAppVer());
        }
        final String v = got;
        final String fileName = APP_NAME + "-v" + v + ".apk";
        AppLog.add("받은 APK 검증 통과 — 패키지 " + getPackageName() + " · 서명 SHA-256 "
                + ApkInbox.shortDigest(ApkInbox.receivedDigest(this)) + " 일치 · " + size(incoming.length()));
        apkDialogShowing = true;
        new AlertDialog.Builder(this)
                .setTitle("앱 버전 다름")
                .setMessage("상대 폰과 버전이 다릅니다(v" + v + "). Download 폴더에 저장하거나 "
                        + "GitHub에서 내려받을 수 있습니다.")
                .setPositiveButton("Download 저장", new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        saveApk(fileName);
                    }
                })
                .setNeutralButton("GitHub 열기", new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        openReleases(v);
                    }
                })
                .setNegativeButton("나중에", null)
                .setOnDismissListener(new android.content.DialogInterface.OnDismissListener() {
                    @Override
                    public void onDismiss(android.content.DialogInterface d) {
                        apkDialogShowing = false;
                        resetApkState();
                    }
                })
                .show();
    }

    /** 전송이 끝난 상태를 IDLE 로 되돌린다 — 같은 상대에게 다시 물을 수 있게. */
    private void resetApkState() {
        if (nativeOk) {
            Native.apkReset();
        }
        lastApkState = -1;
    }

    /** `폰투폰테더링-v2.0.7.apk` → `2.0.7`. */
    static String versionPart(String fileName) {
        int a = fileName.indexOf("-v");
        int b = fileName.lastIndexOf('.');
        if (a < 0 || b <= a || b >= fileName.length()) {
            return "";
        }
        return fileName.substring(a + 2, b);
    }

    /**
     * GitHub 릴리스 페이지를 브라우저로 연다 — 태그가 있으면 그 버전, 없으면 릴리스 목록.
     *
     * <p>USB 로 못 받았거나 저장을 건너뛴 경우에도 같은 버전을 손으로 받을 수 있게.</p>
     */
    private void openReleases(String version) {
        String tag = RELEASES_PAGE + "/tag/v" + version;
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(
                    version == null || version.isEmpty() ? RELEASES_PAGE : tag)));
            AppLog.add("GitHub 릴리스 페이지를 엽니다 — "
                    + (version == null || version.isEmpty() ? RELEASES_PAGE : tag));
        } catch (Exception e) {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(RELEASES_PAGE)));
                AppLog.add("GitHub 릴리스 목록을 엽니다 — " + RELEASES_PAGE);
            } catch (Exception e2) {
                AppLog.add("브라우저를 열지 못했습니다: " + e2);
                Toast.makeText(this, "브라우저를 열지 못했습니다", Toast.LENGTH_SHORT).show();
            }
        }
    }

    /**
     * 받은 APK 를 Download 폴더에 저장한다(검증은 이미 통과한 상태).
     *
     * <p>Android 8~9 에서는 공용 폴더 쓰기 권한이 필요해 먼저 권한을 묻고, 허용되면 이어서 저장한다.
     * 파일 복사는 IO 스레드에서 하고 결과만 화면 스레드로 되돌린다.</p>
     */
    private void saveApk(final String fileName) {
        if (Build.VERSION.SDK_INT < 29
                && checkSelfPermission("android.permission.WRITE_EXTERNAL_STORAGE")
                        != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            pendingDownloadName = fileName;
            AppLog.add("Download 폴더에 쓰려면 저장소 권한이 필요합니다 — 권한을 묻습니다");
            requestPermissions(new String[] {"android.permission.WRITE_EXTERNAL_STORAGE"},
                    REQ_WRITE_DOWNLOAD);
            return;
        }
        AppLog.add("받은 APK 를 Download 폴더에 저장합니다 — " + fileName);
        io.execute(new Runnable() {
            @Override
            public void run() {
                String saved = null;
                String err = null;
                try {
                    saved = ApkInbox.saveToDownloads(MainActivity.this, fileName);
                } catch (Exception e) {
                    err = String.valueOf(e);
                }
                final String ok = saved;
                final String no = err;
                handler.post(new Runnable() {
                    @Override
                    public void run() {
                        if (ok != null) {
                            String note = ok + " 저장 완료 — 파일 관리자에서 실행해 설치하세요";
                            AppLog.add(note);
                            Toast.makeText(MainActivity.this, note, Toast.LENGTH_LONG).show();
                        } else {
                            AppLog.add("Download 폴더에 저장하지 못했습니다 — " + no
                                    + " · GitHub 릴리스에서 내려받으세요");
                            Toast.makeText(MainActivity.this,
                                    "저장하지 못했습니다 — GitHub에서 내려받으세요", Toast.LENGTH_LONG).show();
                        }
                    }
                });
            }
        });
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions,
            int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode != REQ_WRITE_DOWNLOAD) {
            return;
        }
        String name = pendingDownloadName;
        pendingDownloadName = null;
        if (grantResults.length > 0
                && grantResults[0] == android.content.pm.PackageManager.PERMISSION_GRANTED) {
            if (name != null) {
                saveApk(name);
            }
        } else if (name != null) {
            AppLog.add("저장소 권한이 거부되어 Download 폴더에 저장하지 못했습니다 — "
                    + "GitHub 릴리스에서 내려받으세요");
            Toast.makeText(this, "저장 권한이 없어 저장하지 못했습니다", Toast.LENGTH_LONG).show();
        }
    }

    /** `20003` 같은 숫자를 `2.0.3` 으로. */
    private static String ver(int v) {
        if (v <= 0) {
            return "?";
        }
        return (v / 10000) + "." + ((v / 100) % 100) + "." + (v % 100);
    }

    /** APK 전송 실패 이유를 화면 문구로. */
    private static String apkErrorText(int code) {
        switch (code) {
            case Native.APK_ERR_NO_FILE:
                return "보낼 파일/받을 파일 없음";
            case Native.APK_ERR_IO:
                return "파일을 읽거나 쓰지 못함";
            case Native.APK_ERR_LINK:
                return "USB 링크 끊김";
            case Native.APK_ERR_SIZE:
                return "받은 크기가 다름";
            case Native.APK_ERR_CRC:
                return "내용 검증(CRC32) 실패";
            case Native.APK_ERR_BUSY:
                return "이미 전송 중";
            default:
                return "알 수 없음";
        }
    }

    private void refreshBlock() {
        GuardStore store = new GuardStore(this);
        syncingSwitches = true;
        if (!awaitingGuard) {
            guardSwitch.setChecked(store.enabled());
        }
        pauseSwitch.setChecked(store.pauseOnWifi());
        systemSwitch.setChecked(store.autoAllowSystem());
        syncingSwitches = false;
        refreshBlockNumbers();
        updateAppCount();
    }

    private void refreshBlockNumbers() {
        if (blockTitle == null) {
            return;
        }
        int reason = UsbNetService.guardReason;
        String status = UsbNetService.guardStatus;
        boolean active = UsbNetService.guardActive;

        int color;
        if (active) {
            color = BLUE;
        } else if (reason == Guard.REASON_USB_CLIENT || reason == Guard.REASON_USB_SERVER
                || reason == Guard.REASON_WIFI) {
            color = AMBER;
        } else if (reason == Guard.REASON_BLOCK_CAP) {
            color = RED;
        } else {
            color = DIM;
        }
        blockTitle.setText("●  " + status);
        blockTitle.setTextColor(color);

        GuardStore store = new GuardStore(this);
        List<String> user = store.allowList();
        int allowed = user.size();
        int total = allApps.size();
        boolean autoSystem = store.autoAllowSystem();

        blockSummary.setText("나머지 앱은 모바일 데이터 차단"
                + (autoSystem ? " · 시스템 연결 서비스 자동 허용" : ""));

        netValue.setText(UsbNetService.networkLabel);
        guardValue.setText(status);
        allowValue.setText(total > 0
                ? allowed + " / " + Math.max(0, total - allowed)
                : allowed + " / -");
        sysValue.setText(UsbNetService.systemAllowCount + "개");
        if (active && nativeOk) {
            blockDropped.setText("지금까지 막은 패킷 " + Native.blackholePackets() + "개 · "
                    + size(Native.blackholeBytes()));
            dropValue.setText(size(Native.blackholeBytes()) + "  ("
                    + Native.blackholePackets() + "개)");
        } else {
            blockDropped.setText("지금 막고 있는 패킷 없음");
            dropValue.setText("-");
        }

        // 진단 — [진단] 탭을 보고 있을 때만 만든다(패키지 조회를 0.5초마다 하지 않게).
        if (blockTab == TAB_DIAG) {
            List<String> sys = autoSystem
                    ? EssentialServices.installed(this)
                    : Collections.<String>emptyList();
            List<String> eff = Guard.effective(user, sys);
            diagExcluded.setText(eff.isEmpty()
                    ? "제외된 앱 없음 — 허용할 앱을 하나 이상 골라 주세요"
                    : "제외됨 " + eff.size() + "개\n" + packageLines(eff, 8));
            if (!autoSystem) {
                diagAuto.setText("꺼 두었어요 — 시스템 연결 서비스를 자동으로 넣지 않습니다");
            } else if (sys.isEmpty()) {
                diagAuto.setText("설치된 필수 연결 서비스가 없습니다");
            } else {
                diagAuto.setText("제외됨 " + sys.size() + "개 · 설치된 것만 자동으로 넣었어요\n"
                        + packageLines(sys, 9));
            }
            diagEngine.setText("엔진 v" + ver(nativeOk ? Native.version() : 0)
                    + " · 외부 크레이트 0개");
        }

        // 데이터 한도 · 사용량
        long cap = store.capBytes();
        long used = capPeriod == Guard.PERIOD_DAILY ? todayBytes : monthBytes;
        // 한도가 있으면 서비스가 기준에 맞춰 읽은 값을 우선 쓴다(차단 판정과 같은 수).
        if (cap > 0 && UsbNetService.capBytes == cap
                && UsbNetService.capPeriod == capPeriod) {
            used = UsbNetService.capUsedBytes;
        }
        String usedText = Guard.bytes(used) + (usageOk ? "" : " (부팅 후 누적)");
        usageLine.setText((capPeriod == Guard.PERIOD_DAILY ? "오늘 " : "이번 달 ")
                + usedText + " / " + (cap > 0 ? Guard.bytes(cap) : "한도 없음"));
        usageToday.setText(Guard.bytes(todayBytes) + (usageOk ? "" : " (부팅 후 누적)"));
        usageMonth.setText(Guard.bytes(monthBytes) + (usageOk ? "" : " (부팅 후 누적)"));
        if (cap > 0) {
            usageRemaining.setText(Guard.bytes(Math.max(0L, cap - used)));
            if (!usageOk) {
                // 권한이 없으면 기준 구간이 아니라 부팅 후 누적값 — 사용률을 믿을 수 없다.
                usagePct.setText("권한 필요");
                usagePct.setTextColor(AMBER);
                usageLevel.setText("자동 차단은 켜지 않습니다");
                usageLevel.setTextColor(AMBER);
                usageBar.setProgress(0);
                usageBar.setProgressTintList(ColorStateList.valueOf(AMBER));
            } else {
                double pct = Guard.percent(used, cap);
                int level = Guard.capLevel(used, cap);
                usagePct.setText(String.format(Locale.US, "%.1f%%", pct));
                usagePct.setTextColor(levelColor(level));
                usageLevel.setText(levelLabel(level));
                usageLevel.setTextColor(levelColor(level));
                usageBar.setProgress((int) Math.min(100d, Math.max(0d, pct)));
                usageBar.setProgressTintList(ColorStateList.valueOf(levelColor(level)));
            }
        } else {
            usageRemaining.setText("-");
            usagePct.setText("한도 없음");
            usagePct.setTextColor(DIM);
            usageLevel.setText("한도 없음");
            usageLevel.setTextColor(DIM);
            usageBar.setProgress(0);
            usageBar.setProgressTintList(ColorStateList.valueOf(DIM));
        }
        usageSource.setText(usageOk
                ? "자료: NetworkStatsManager (기기 전체 모바일)"
                : "자료: 부팅 후 누적값 (정확도 낮음)");
        usageWarn.setVisibility(usageOk ? View.GONE : View.VISIBLE);
        usageButton.setVisibility(usageOk ? View.GONE : View.VISIBLE);

        capCurrent.setText(cap > 0
                ? "현재 한도: " + Guard.periodName(capPeriod) + " " + Guard.bytes(cap)
                : "현재 한도: 없음");
        capCurrent.setTextColor(cap > 0 ? TEXT : DIM);
    }

    private int levelColor(int level) {
        if (level == Guard.LEVEL_EXCEEDED) {
            return RED;
        }
        if (level == Guard.LEVEL_CRITICAL || level == Guard.LEVEL_WARNING) {
            return AMBER;
        }
        if (level == Guard.LEVEL_OK) {
            return GREEN;
        }
        return DIM;
    }

    private static String levelLabel(int level) {
        switch (level) {
            case Guard.LEVEL_EXCEEDED:
                return "한도 초과";
            case Guard.LEVEL_CRITICAL:
                return "거의 다 씀";
            case Guard.LEVEL_WARNING:
                return "주의";
            case Guard.LEVEL_OK:
                return "여유";
            default:
                return "한도 없음";
        }
    }

    /** 진단 카드에 넣을 "· 이름 (패키지)" 줄 — 너무 길어지지 않게 max 개까지만. */
    private String packageLines(List<String> pkgs, int max) {
        StringBuilder sb = new StringBuilder();
        int n = 0;
        for (String p : pkgs) {
            if (n >= max) {
                sb.append("\n… 외 ").append(pkgs.size() - max).append("개");
                break;
            }
            if (n > 0) {
                sb.append('\n');
            }
            sb.append("· ").append(Apps.labelOf(this, p)).append(" (").append(p).append(')');
            n++;
        }
        return sb.toString();
    }

    private void syncCapInput() {
        if (capInput == null || capHint == null) {
            return;
        }
        if (capInput.hasFocus()) {
            // 사용자가 지금 치고 있는 글자는 건드리지 않는다 — 저장된 값으로 되돌리면
            // 키보드로 친 숫자가 사라져 “입력이 안 되는” 것처럼 보인다.
            return;
        }
        long cap = new GuardStore(this).capBytes();
        if (cap <= 0) {
            capInput.setText("");
            capHint.setText("");
            capHint.setTextColor(DIM);
            return;
        }
        if (cap % 1_000_000_000L == 0) {
            unitIsGb = true;
            capInput.setText(String.valueOf(cap / 1_000_000_000L));
        } else {
            unitIsGb = false;
            capInput.setText(String.valueOf(cap / 1_000_000L));
        }
        paintUnits();
        capHint.setText(Guard.limitLabel(capPeriod) + " " + Guard.bytes(cap)
                + " — 넘으면 자동으로 차단합니다");
        capHint.setTextColor(DIM);
    }

    // --- 상태 로그 복사 ----------------------------------------------------

    /** `상태 로그` 제목과 그 오른쪽 `[로그 복사]` 버튼을 한 줄로 붙인다. */
    private void addLogHeader(LinearLayout parent, int topPad) {
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(0, dp(topPad), 0, dp(4));

        TextView title = textView("상태 로그", 12, DIM, true);
        title.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(title);

        Button copy = new Button(this);
        copy.setText("로그 복사");
        copy.setAllCaps(false);
        copy.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        copy.setTextColor(TEXT);
        copy.setTypeface(Typeface.DEFAULT_BOLD);
        copy.setBackground(roundRect(0xFF223040, dp(8), LINE));
        copy.setPadding(dp(12), dp(7), dp(12), dp(7));
        copy.setMinWidth(0);
        copy.setMinimumWidth(0);
        copy.setMinHeight(0);
        copy.setMinimumHeight(0);
        copy.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyLog();
            }
        });
        header.addView(copy, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));
        parent.addView(header);
    }

    /** 지금까지 쌓인 상태 로그 전체(최근 300줄)를 클립보드로 복사한다. */
    private void copyLog() {
        String[] lines = AppLog.snapshot();
        if (lines.length == 0) {
            Toast.makeText(this, "복사할 로그가 없습니다", Toast.LENGTH_SHORT).show();
            return;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.length; i++) {
            if (i > 0) {
                sb.append('\n');
            }
            sb.append(lines[i]);
        }
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null) {
                Toast.makeText(this, "로그를 복사하지 못했습니다", Toast.LENGTH_SHORT).show();
                return;
            }
            cm.setPrimaryClip(ClipData.newPlainText(APP_NAME + " 로그", sb.toString()));
            Toast.makeText(this, "로그 " + lines.length + "줄이 복사되었습니다",
                    Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            AppLog.add("로그를 복사하지 못했습니다: " + e);
            Toast.makeText(this, "로그를 복사하지 못했습니다", Toast.LENGTH_SHORT).show();
        }
    }

    // --- 작은 도우미 -------------------------------------------------------

    private TextView addRow(LinearLayout parent, String label) {
        return addRow(parent, label, null);
    }

    /** 행을 만들고, `labelOut` 이 있으면 왼쪽 이름표 TextView 를 담아 준다(기준에 따라 이름이 바뀌는 행). */
    private TextView addRow(LinearLayout parent, String label, TextView[] labelOut) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(4), 0, dp(4));
        TextView l = textView(label, 13, DIM, false);
        l.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView v = textView("-", 13, TEXT, true);
        v.setTypeface(Typeface.MONOSPACE);
        v.setGravity(Gravity.END);
        v.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1.6f));
        row.addView(l);
        row.addView(v);
        parent.addView(row);
        if (labelOut != null && labelOut.length > 0) {
            labelOut[0] = l;
        }
        return v;
    }

    private Button button(String label, int fill, int ink) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        b.setTextColor(ink);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setBackground(roundRect(fill, dp(10), fill));
        b.setPadding(dp(6), dp(12), dp(6), dp(12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(3), 0, dp(3), 0);
        b.setLayoutParams(lp);
        return b;
    }

    private LinearLayout.LayoutParams weight(float w) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, w);
        lp.setMargins(dp(3), 0, dp(3), 0);
        return lp;
    }

    private LinearLayout.LayoutParams smallWeight() {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 0.5f);
        lp.setMargins(dp(4), 0, 0, 0);
        return lp;
    }

    private LinearLayout.LayoutParams matchWidth(int l, int t, int r, int b) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(l, t, r, b);
        return lp;
    }

    // --- 새 버전 확인(update-list) -----------------------------------------

    /**
     * `[업데이트]` — 새 판이 있는지 확인한다.
     *
     * <p>메인 스레드에서는 네트워크를 만지지 않는다. {@link #io} 로 넘겨
     * `versions.json` 을 받고, 대화상자는 **반드시 `runOnUiThread(...)` 로** 띄운다.
     * 안드로이드는 백그라운드 스레드에서 화면을 건드리면 예외로 죽는다.</p>
     */
    private void checkOnlineUpdate() {
        if (updateChecking) {
            Toast.makeText(this, "이미 확인 중입니다", Toast.LENGTH_SHORT).show();
            return;
        }
        updateChecking = true;
        if (updateButton != null) {
            updateButton.setText("확인 중…");
            updateButton.setTextColor(DIM);
            updateButton.setEnabled(false);
        }
        AppLog.add("업데이트 확인 — " + UPDATE_URL + " (" + UPDATE_ID + ")");
        io.execute(new Runnable() {
            @Override
            public void run() {
                UpdateInfo info = null;
                String error = null;
                try {
                    info = parseUpdate(fetchText(UPDATE_URL));
                } catch (Exception e) {
                    error = updateErrorText(e);
                }
                final UpdateInfo got = info;
                final String bad = error;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        finishUpdateCheck(got, bad);
                    }
                });
            }
        });
    }

    /** 확인이 끝난 뒤 — 버튼을 되돌리고 결과를 대화상자로 보여 준다(UI 스레드). */
    private void finishUpdateCheck(UpdateInfo info, String error) {
        updateChecking = false;
        if (updateButton != null) {
            updateButton.setText("업데이트");
            updateButton.setTextColor(BLUE);
            updateButton.setEnabled(true);
        }
        if (isFinishing()) {
            return;
        }
        String current = versionLabel();
        if (info == null) {
            AppLog.add("업데이트 확인 실패 — " + error);
            new AlertDialog.Builder(this)
                    .setTitle("업데이트를 확인하지 못했습니다")
                    .setMessage(error + "\n\n" + UPDATE_URL
                            + "\n\n목록 페이지를 열어 새 판이 있는지 직접 볼 수 있습니다.")
                    .setPositiveButton("업데이트 목록 열기",
                            new android.content.DialogInterface.OnClickListener() {
                                @Override
                                public void onClick(android.content.DialogInterface d, int which) {
                                    openLink(UPDATE_LIST_PAGE, "업데이트 목록");
                                }
                            })
                    .setNegativeButton("닫기", null)
                    .show();
            return;
        }

        int installed = installedVersionCode();
        boolean newer = installed > 0
                ? info.code > installed
                : compareVersion(info.version, current) > 0;
        if (!newer) {
            AppLog.add("업데이트 확인 — 최신 버전입니다 (" + current + ", version_code "
                    + installed + ")");
            new AlertDialog.Builder(this)
                    .setTitle("업데이트 확인")
                    .setMessage("최신 버전입니다 (" + current + ")")
                    .setPositiveButton("닫기", null)
                    .show();
            return;
        }

        String apkUrl = info.apkUrl == null ? "" : info.apkUrl.trim();
        final String target = apkUrl.isEmpty() ? UPDATE_LIST_PAGE : apkUrl;
        StringBuilder msg = new StringBuilder();
        msg.append("지금 ").append(current).append(" → 최신 v").append(textOr(info.version, "?"));
        if (info.size > 0) {
            msg.append("\nAPK ").append(size(info.size));
        }
        if (info.code > 0) {
            msg.append(" · version_code ").append(info.code);
        }
        if (info.notes != null && info.notes.trim().length() > 0) {
            msg.append("\n\n· ").append(info.notes.trim());
        }
        msg.append("\n\n[APK 받기] 로 브라우저에서 내려받아 그대로 덮어 설치하세요"
                + "(같은 키로 서명되어 기존 앱과 데이터가 유지됩니다).");
        AppLog.add("새 버전 있음 — " + current + " → v" + info.version + " (" + target + ")");
        new AlertDialog.Builder(this)
                .setTitle("새 버전 v" + textOr(info.version, "?"))
                .setMessage(msg.toString())
                .setPositiveButton("APK 받기", new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        openLink(target, "APK 받기");
                    }
                })
                .setNegativeButton("닫기", null)
                .show();
    }

    /** `versions.json` 본문에서 이 앱 항목을 찾는다. 없거나 형식이 틀리면 예외. */
    private static UpdateInfo parseUpdate(String body) throws Exception {
        if (body == null || body.trim().isEmpty()) {
            throw new IllegalStateException("서버가 빈 응답을 보냈습니다");
        }
        JSONObject root = new JSONObject(body);
        JSONArray apps = root.optJSONArray("apps");
        if (apps == null) {
            throw new IllegalStateException("versions.json 에 apps 목록이 없습니다");
        }
        for (int i = 0; i < apps.length(); i++) {
            JSONObject a = apps.optJSONObject(i);
            if (a == null || !UPDATE_ID.equals(a.optString("id"))) {
                continue;
            }
            UpdateInfo u = new UpdateInfo();
            u.version = a.optString("latest_version");
            u.code = a.optInt("version_code", 0);
            u.apkUrl = a.optString("apk_url");
            u.notes = a.optString("notes");
            u.size = a.optLong("apk_size", 0);
            return u;
        }
        throw new IllegalStateException("versions.json 에 \"" + UPDATE_ID + "\" 항목이 없습니다");
    }

    /** `versions.json` 을 그대로 받아 온다(20KB 남짓, 8초 제한). */
    private static String fetchText(String url) throws Exception {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(8000);
            c.setReadTimeout(8000);
            c.setRequestProperty("Accept", "application/json");
            c.setRequestProperty("User-Agent", "PhoneToPhoneTether-Android");
            c.setRequestProperty("Cache-Control", "no-cache");
            int code = c.getResponseCode();
            if (code != HttpURLConnection.HTTP_OK) {
                throw new IllegalStateException("HTTP " + code);
            }
            InputStream in = c.getInputStream();
            try {
                ByteArrayOutputStream out = new ByteArrayOutputStream(20 * 1024);
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
                return new String(out.toByteArray(), StandardCharsets.UTF_8);
            } finally {
                try {
                    in.close();
                } catch (Exception ignored) {
                    // 이미 닫혔다.
                }
            }
        } finally {
            if (c != null) {
                c.disconnect();
            }
        }
    }

    /** 확인 실패 사유를 사람이 읽는 한 줄로. */
    private static String updateErrorText(Exception e) {
        String name = e.getClass().getSimpleName();
        if (name.contains("UnknownHost")) {
            return "인터넷에 연결하지 못했습니다(주소를 찾을 수 없음)";
        }
        if (name.contains("Timeout")) {
            return "서버 응답이 없습니다(시간 초과)";
        }
        if (name.contains("SSL") || name.contains("Cert")) {
            return "보안 연결을 맺지 못했습니다: " + e.getMessage();
        }
        String m = e.getMessage();
        return m == null || m.isEmpty() ? name : m;
    }

    /** 브라우저로 링크를 연다(실패하면 앱 로그에 남긴다). */
    private void openLink(String url, String what) {
        if (url == null || url.isEmpty()) {
            Toast.makeText(this, "열 주소가 없습니다", Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
            AppLog.add(what + " — " + url);
        } catch (Exception e) {
            AppLog.add(what + " 를 열지 못했습니다: " + e);
            Toast.makeText(this, "브라우저를 열지 못했습니다", Toast.LENGTH_SHORT).show();
        }
    }

    /** 지금 깔려 있는 앱의 `versionCode`(0 = 읽지 못함). */
    @SuppressWarnings("deprecation")
    private int installedVersionCode() {
        try {
            PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), 0);
            return info == null ? 0 : info.versionCode;
        } catch (Exception e) {
            return 0;
        }
    }

    /** `2.0.11` 같은 버전 문자열 비교 — 왼쪽이 크면 양수. 숫자가 아닌 부분은 0으로 본다. */
    private static int compareVersion(String a, String b) {
        String[] x = textOr(a, "").replace("v", "").split("\\.");
        String[] y = textOr(b, "").replace("v", "").split("\\.");
        int n = Math.max(x.length, y.length);
        for (int i = 0; i < n; i++) {
            int xi = i < x.length ? parseNum(x[i]) : 0;
            int yi = i < y.length ? parseNum(y[i]) : 0;
            if (xi != yi) {
                return xi > yi ? 1 : -1;
            }
        }
        return 0;
    }

    private static int parseNum(String s) {
        int dot = s == null ? -1 : s.indexOf('-');
        String head = dot >= 0 ? s.substring(0, dot) : s;
        try {
            return (int) Long.parseLong(head.trim());
        } catch (Exception e) {
            return 0;
        }
    }

    private static String textOr(String s, String fallback) {
        return s == null || s.trim().isEmpty() ? fallback : s.trim();
    }

    /** versions.json 의 `rustusbnet` 항목 하나. */
    private static final class UpdateInfo {
        String version = "";
        int code = 0;
        String apkUrl = "";
        String notes = "";
        long size = 0;
    }

    /** 화면에 붙일 앱 버전 — `PackageManager` 의 `versionName` 을 읽어 `v2.0.7` 형태로 만든다. */
    private String versionLabel() {
        try {
            PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), 0);
            if (info != null && info.versionName != null && info.versionName.length() > 0) {
                String name = info.versionName.trim();
                return name.startsWith("v") ? name : "v" + name;
            }
        } catch (Exception e) {
            // 패키지 정보를 못 읽으면 아래 대체 경로로 넘어간다.
        }
        // 마지막 대체 — 코어 버전(Native.version())에서 만든다. 2_00_07 → v2.0.7.
        try {
            return "v" + crate_version_text(Native.version());
        } catch (Throwable t) {
            return "v?";
        }
    }

    /** 코어 숫자 버전(20007)을 `2.0.7` 으로. */
    private static String crate_version_text(int v) {
        if (v <= 0) {
            return "?";
        }
        return (v / 10_000) + "." + ((v / 100) % 100) + "." + (v % 100);
    }

    /** 키보드를 내린다(입력칸 포커스는 그대로). */
    private void hideKeyboard(View v) {
        if (v == null) {
            return;
        }
        try {
            InputMethodManager im = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
            if (im != null) {
                im.hideSoftInputFromWindow(v.getWindowToken(), 0);
            }
        } catch (Exception e) {
            // 키보드를 내리지 못해도 입력에는 지장이 없다.
        }
    }

    /**
     * 키보드가 올라온 뒤 입력칸이 가리지 않게 스크롤 영역에 보이도록 부탁한다.
     *
     * <p>`adjustResize` 로 창이 줄어들면 안드로이드가 한 번 맞춰 주지만, 키보드 애니메이션이
     * 끝난 다음(220ms) 에 한 번 더 맞춰 준다 — 높은 카드 밑에 있는 칸이 화면 밖에 남는 일을 막는다.</p>
     */
    private void revealInPage(final View field) {
        if (field == null) {
            return;
        }
        field.postDelayed(new Runnable() {
            @Override
            public void run() {
                field.requestRectangleOnScreen(new Rect(0, -dp(56), field.getWidth(),
                        field.getHeight() + dp(72)), true);
            }
        }, 220);
    }

    private TextView textView(String s, float size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, size);
        t.setTextColor(color);
        if (bold) {
            t.setTypeface(Typeface.DEFAULT_BOLD);
        }
        return t;
    }

    private GradientDrawable roundRect(int fill, int radius, int stroke) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(radius);
        d.setStroke(Math.max(1, dp(1)), stroke);
        return d;
    }

    private int dp(int v) {
        return Math.round(getResources().getDisplayMetrics().density * v);
    }

    private static String size(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        if (bytes < 1024 * 1024) {
            return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
        }
        return String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0));
    }

    private static String speed(double bps) {
        if (bps < 1) {
            return "0 B/s";
        }
        if (bps < 1024) {
            return String.format(Locale.US, "%.0f B/s", bps);
        }
        if (bps < 1024 * 1024) {
            return String.format(Locale.US, "%.1f KB/s", bps / 1024.0);
        }
        return String.format(Locale.US, "%.2f MB/s", bps / (1024.0 * 1024.0));
    }
}
