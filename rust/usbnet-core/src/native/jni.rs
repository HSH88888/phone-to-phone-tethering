//! 자바(`com.hsh.p2ptether.Native`) ↔ Rust. fd 와 숫자만 주고받는다.

use std::fs::File;
use std::os::raw::c_void;
use std::sync::{Arc, Mutex};

use crate::apk::{self, ApkXfer};
use crate::blackhole::Drain;
use crate::firewall::{self, Input, NetworkKind, Session};
use crate::stats::{Snapshot, LINK_DOWN};

use super::engine::{Engine, EngineConfig};
use super::fds::{dup_fd, file_from_fd};

static ENGINE: Mutex<Option<Arc<Engine>>> = Mutex::new(None);

/// 블랙홀 드레인(데이터 차단 VPN) — 한 번에 하나만 돈다.
static BLACKHOLE: Mutex<Option<Arc<Drain>>> = Mutex::new(None);

/// 엔진이 시작되기 전에 자바가 넘긴 APK 수신 파일 — 시작할 때 엔진이 가져간다.
static PENDING_RECV: Mutex<Option<File>> = Mutex::new(None);

fn current() -> Option<Arc<Engine>> {
    ENGINE.lock().ok().and_then(|g| g.as_ref().cloned())
}

fn snapshot() -> Snapshot {
    current()
        .map(|e| e.snapshot())
        .unwrap_or_else(|| {
            let mut s = Snapshot::default();
            s.link = LINK_DOWN;
            s.peer_role = 255;
            s
        })
}

/// fd 를 넘겨 터널 엔진을 시작한다. 0 = 성공, -1 = 실패.
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_start(
    _env: *mut c_void,
    _class: *mut c_void,
    usb_in: i32,
    usb_out: i32,
    tun: i32,
    log: i32,
    role: i32,
) -> i32 {
    if let Ok(mut g) = ENGINE.lock() {
        if let Some(old) = g.take() {
            old.stop();
        }
    }
    let cfg = EngineConfig {
        usb_in,
        usb_out,
        tun,
        log,
        role,
        // 자바가 미리 넘겨 둔 APK 수신 파일(없으면 None).
        apk_recv: PENDING_RECV.lock().ok().and_then(|mut g| g.take()),
    };
    match Engine::start(cfg) {
        Ok(e) => {
            if let Ok(mut g) = ENGINE.lock() {
                *g = Some(e);
            }
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_stop(_env: *mut c_void, _class: *mut c_void) -> i32 {
    let engine = ENGINE.lock().ok().and_then(|mut g| g.take());
    match engine {
        Some(e) => {
            e.stop();
            0
        }
        None => 0,
    }
}

#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_rxBytes(_env: *mut c_void, _class: *mut c_void) -> i64 {
    snapshot().link_rx as i64
}

#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_txBytes(_env: *mut c_void, _class: *mut c_void) -> i64 {
    snapshot().link_tx as i64
}

#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_conns(_env: *mut c_void, _class: *mut c_void) -> i32 {
    snapshot().conns
}

#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_rttMs(_env: *mut c_void, _class: *mut c_void) -> i32 {
    snapshot().rtt_ms as i32
}

#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_peerRole(_env: *mut c_void, _class: *mut c_void) -> i32 {
    snapshot().peer_role as i32
}

#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_linkState(_env: *mut c_void, _class: *mut c_void) -> i32 {
    snapshot().link as i32
}

/// 터널을 지나간 TCP/UDP 흐름 수(연결 수 표시용 보조).
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_tcpOpen(_env: *mut c_void, _class: *mut c_void) -> i64 {
    snapshot().tcp_open as i64
}

#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_udpOpen(_env: *mut c_void, _class: *mut c_void) -> i64 {
    snapshot().udp_open as i64
}

#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_version(_env: *mut c_void, _class: *mut c_void) -> i32 {
    crate::VERSION as i32
}

/// 상대 폰 앱 버전(HELLO 로 받은 `2_00_02` 같은 값, 0 = 구버전/모름).
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_peerAppVer(_env: *mut c_void, _class: *mut c_void) -> i32 {
    snapshot().peer_app_ver as i32
}

// --- 앱(APK) USB 전송 ---------------------------------------------------
//
// 파일 경로 문자열은 JNI 로 넘기지 않는다 — 자바가 자기 파일을 열어 fd 만 주고,
// 여기서 `dup` 해 쓴다(이 모듈의 원칙: fd 와 숫자만 오간다).

/// 자바가 넘긴 fd 를 복제해 `File` 로 감싼다(자바 쪽 사본은 자바가 바로 닫아도 된다).
fn take_file(fd: i32) -> Option<File> {
    let d = dup_fd(fd).ok()?;
    Some(file_from_fd(d))
}

fn apk_xfer() -> Option<Arc<ApkXfer>> {
    current().map(|e| e.apk())
}

/// 받은 APK 를 저장할 파일을 등록한다(자바가 연 파일의 fd). 0 = 성공, -1 = 실패/로드 안 됨.
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_setApkRecvFd(
    _env: *mut c_void,
    _class: *mut c_void,
    fd: i32,
) -> i32 {
    let Some(file) = take_file(fd) else { return -1 };
    match apk_xfer() {
        Some(apk) => {
            apk.set_recv_file(file);
            0
        }
        // 엔진이 아직 없다 — 다음 시작 때 가져가게 둔다.
        None => {
            if let Ok(mut g) = PENDING_RECV.lock() {
                *g = Some(file);
            }
            0
        }
    }
}

/// 내 APK 파일(fd)을 상대 폰으로 보낸다. 0 = 시작함, 음수 = 시작 못 함(-`apk::ERR_*`).
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_sendApkFd(
    _env: *mut c_void,
    _class: *mut c_void,
    fd: i32,
) -> i32 {
    let Some(apk) = apk_xfer() else { return -1 };
    let Some(file) = take_file(fd) else { return -1 };
    apk.send(file)
}

/// APK 전송 상태(`apk::STATE_*`).
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_apkState(_env: *mut c_void, _class: *mut c_void) -> i32 {
    apk_xfer().map(|a| a.state() as i32).unwrap_or(apk::STATE_IDLE as i32)
}

/// 마지막 실패 이유(`apk::ERR_*`).
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_apkError(_env: *mut c_void, _class: *mut c_void) -> i32 {
    apk_xfer().map(|a| a.error() as i32).unwrap_or(0)
}

/// 지금까지 옮긴 바이트 수(보내는 중이면 보낸 만큼, 받는 중이면 받은 만큼).
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_apkProgress(_env: *mut c_void, _class: *mut c_void) -> i64 {
    apk_xfer().map(|a| a.progress() as i64).unwrap_or(0)
}

/// 이번(또는 마지막) 전송의 전체 바이트 수.
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_apkTotal(_env: *mut c_void, _class: *mut c_void) -> i64 {
    apk_xfer().map(|a| a.total() as i64).unwrap_or(0)
}

/// 이번(또는 마지막) 전송의 앱 버전 — 보낼 때는 내 버전, 받을 때는 상대가 알려 준 버전.
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_apkAppVer(_env: *mut c_void, _class: *mut c_void) -> i32 {
    apk_xfer().map(|a| a.app_ver() as i32).unwrap_or(0)
}

/// 끝난 전송 상태를 IDLE 로 돌린다(자바가 설치 안내를 처리한 뒤). 0 = 성공.
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_apkReset(_env: *mut c_void, _class: *mut c_void) -> i32 {
    if let Some(apk) = apk_xfer() {
        apk.reset();
    }
    0
}

// --- 데이터 차단(블랙홀) ------------------------------------------------

/// 차단 VPN 의 TUN fd 로 블랙홀 드레인을 시작한다. 0 = 성공, -1 = 실패.
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_startBlackhole(
    _env: *mut c_void,
    _class: *mut c_void,
    tun: i32,
) -> i32 {
    stop_blackhole();
    match Drain::start_fd(tun) {
        Ok(d) => {
            if let Ok(mut g) = BLACKHOLE.lock() {
                *g = Some(d);
            }
            0
        }
        Err(_) => -1,
    }
}

/// 드레인을 멈춘다. fd 는 드레인 스레드가 닫는다.
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_stopBlackhole(
    _env: *mut c_void,
    _class: *mut c_void,
) -> i32 {
    stop_blackhole();
    0
}

fn stop_blackhole() {
    let drain = BLACKHOLE.lock().ok().and_then(|mut g| g.take());
    if let Some(d) = drain {
        d.stop();
        d.join();
    }
}

fn blackhole() -> Option<Arc<Drain>> {
    BLACKHOLE.lock().ok().and_then(|g| g.as_ref().cloned())
}

#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_blackholePackets(
    _env: *mut c_void,
    _class: *mut c_void,
) -> i64 {
    blackhole().map(|d| d.packets() as i64).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_blackholeBytes(
    _env: *mut c_void,
    _class: *mut c_void,
) -> i64 {
    blackhole().map(|d| d.bytes() as i64).unwrap_or(0)
}

/// VPN 모드 결정 — (터널 | 사유 << 8) 로 묶어 돌려준다.
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_decide(
    _env: *mut c_void,
    _class: *mut c_void,
    session: i32,
    kind: i32,
    // jboolean 은 C 의 unsigned char 다 — Java 의 boolean 과 폭을 맞춘다.
    enabled: u8,
    cap_exceeded: u8,
    allowlist: i32,
    // `와이파이에서는 멈추기`(기본 켜짐) — jboolean 도 unsigned char 다.
    pause_on_wifi: u8,
) -> i32 {
    let input = Input {
        session: Session::from_i32(session),
        kind: NetworkKind::from_i32(kind),
        enabled: enabled != 0,
        cap_exceeded: cap_exceeded != 0,
        allowlist: allowlist.max(0) as usize,
        pause_on_wifi: pause_on_wifi != 0,
    };
    let (tunnel, reason) = firewall::decide(&input);
    firewall::pack(tunnel, reason)
}

/// 오늘 사용량·일일 한도 단계(0 없음, 1 여유, 2 주의, 3 거의 다 씀, 4 초과).
#[no_mangle]
pub extern "C" fn Java_com_hsh_p2ptether_Native_capLevel(
    _env: *mut c_void,
    _class: *mut c_void,
    used: i64,
    limit: i64,
) -> i32 {
    firewall::cap_level(used.max(0) as u64, limit.max(0) as u64)
}
