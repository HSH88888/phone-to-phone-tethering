//! USB-C 링크로 앱(APK)을 주고받아 상대 폰의 앱을 새 버전으로 올린다.
//!
//! ```text
//! [상위 버전 폰]                                          [하위 버전 폰]
//! APK_OFFER(app_ver, total) ──► USB 프레임 ──►  파일 준비(자바가 연 fd)
//! APK_CHUNK(32KB) …          ──► USB 프레임 ──►  파일에 차례로 씀 + CRC32 누적
//! APK_DONE(total, crc32)     ──► USB 프레임 ──►  크기·CRC32 검증 → RECEIVED
//! ```
//!
//! 어느 쪽이 상위 버전이든 보낼 수 있다. 보내는 쪽도 받는 쪽도 **파일 경로를 다루지 않는다** —
//! 자바가 자기 파일을 열어 fd 만 넘기고(Rust 가 `dup` 해서 쓴다), 이 모듈은 바이트만 옮긴다.
//! JNI 로 문자열을 주고받지 않는다는 이 앱의 원칙(`native` 모듈)을 그대로 따른다.
//!
//! 받는 쪽은 크기와 CRC32 가 모두 맞아야 [`STATE_RECEIVED`] 가 된다. 하나라도 어긋나면
//! [`STATE_FAILED`] 로 두고 **받은 파일을 비워** 설치 화면에 깨진 APK 가 올라가지 않게 한다.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::crc::{crc32_final, crc32_update, CRC32_INIT};
use crate::frame::{self, msg, Frame};
use crate::linkio::LinkWriter;
use crate::log::Log;

// --- 자바가 읽는 상태 ------------------------------------------------------

/// 아직 아무것도 하지 않았다.
pub const STATE_IDLE: u8 = 0;
/// 내 APK 를 보내는 중.
pub const STATE_SENDING: u8 = 1;
/// 상대 APK 를 받는 중.
pub const STATE_RECEIVING: u8 = 2;
/// 보내기 끝.
pub const STATE_SENT: u8 = 3;
/// 받기 끝 — 크기·CRC32 검증까지 통과(설치를 권해도 되는 상태).
pub const STATE_RECEIVED: u8 = 4;
/// 실패(이유는 [`ApkXfer::error`]).
pub const STATE_FAILED: u8 = 5;

pub const ERR_NONE: u8 = 0;
/// 보낼 파일이 없거나 비어 있다.
pub const ERR_NO_FILE: u8 = 1;
/// 파일을 쓰거나 읽지 못했다.
pub const ERR_IO: u8 = 2;
/// USB 링크 쓰기가 실패했다.
pub const ERR_LINK: u8 = 3;
/// 받은 바이트 수가 제안과 다르다.
pub const ERR_SIZE: u8 = 4;
/// CRC32 가 다르다 — 내용이 깨졌다.
pub const ERR_CRC: u8 = 5;
/// 이미 전송 중이다.
pub const ERR_BUSY: u8 = 6;

/// 한 조각의 크기 — 한 프레임에 담기는 32KB 를 그대로 쓴다.
pub const CHUNK: usize = 32 * 1024;

/// 받는 쪽 파일 상태와 이번 전송 상태를 한 잠금으로 묶는다.
#[derive(Default)]
struct RecvSide {
    /// 자바가 열어 넘겨 준 수신 파일(다음 전송에도 다시 쓴다).
    file: Option<File>,
    incoming: Option<Incoming>,
}

struct Incoming {
    session: u32,
    app_ver: u32,
    total: u64,
    got: u64,
    crc: u32,
}

pub struct ApkXfer {
    link: Arc<LinkWriter>,
    log: Arc<dyn Log>,
    stop: Arc<AtomicBool>,
    recv: Mutex<RecvSide>,
    state: AtomicU8,
    error: AtomicU8,
    total: AtomicU64,
    progress: AtomicU64,
    app_ver: AtomicU32,
    next_session: AtomicU32,
    sending: AtomicBool,
}

impl ApkXfer {
    /// `recv` 는 자바가 열어 준 수신 파일(fd 복제본). 없으면 받기만 못 한다.
    pub fn new(link: Arc<LinkWriter>, log: Arc<dyn Log>, stop: Arc<AtomicBool>, recv: Option<File>) -> ApkXfer {
        ApkXfer {
            link,
            log,
            stop,
            recv: Mutex::new(RecvSide {
                file: recv,
                incoming: None,
            }),
            state: AtomicU8::new(STATE_IDLE),
            error: AtomicU8::new(ERR_NONE),
            total: AtomicU64::new(0),
            progress: AtomicU64::new(0),
            app_ver: AtomicU32::new(0),
            next_session: AtomicU32::new(1),
            sending: AtomicBool::new(false),
        }
    }

    /// 받은 APK 를 저장할 파일을 바꾼다(엔진을 새로 시작할 때 자바가 다시 넘긴다).
    /// 전송 중이면 지금 쓰는 파일을 그대로 두고 무시한다.
    pub fn set_recv_file(&self, file: File) {
        if let Ok(mut side) = self.recv.lock() {
            if side.incoming.is_none() {
                side.file = Some(file);
            }
        }
    }

    pub fn state(&self) -> u8 {
        self.state.load(Ordering::Relaxed)
    }

    pub fn error(&self) -> u8 {
        self.error.load(Ordering::Relaxed)
    }

    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    pub fn progress(&self) -> u64 {
        self.progress.load(Ordering::Relaxed)
    }

    /// 이번(또는 마지막) 전송의 앱 버전 — 보낼 때는 내 버전, 받을 때는 상대가 알려 준 버전.
    pub fn app_ver(&self) -> u32 {
        self.app_ver.load(Ordering::Relaxed)
    }

    /// 끝난 상태(보냄/받음/실패)를 다시 IDLE 로 되돌린다. 자바가 설치 안내를 처리한 뒤 부른다.
    /// 전송 중이면 아무것도 하지 않는다.
    pub fn reset(&self) {
        match self.state() {
            STATE_SENDING | STATE_RECEIVING => {}
            _ => {
                self.state.store(STATE_IDLE, Ordering::Relaxed);
                self.error.store(ERR_NONE, Ordering::Relaxed);
                self.progress.store(0, Ordering::Relaxed);
                self.total.store(0, Ordering::Relaxed);
                self.app_ver.store(0, Ordering::Relaxed);
            }
        }
    }

    /// 내 APK 파일을 상대에게 보낸다. 0 = 시작함, 음수 = 시작 못 함(-ERR_*).
    ///
    /// 실제 전송은 스레드가 한다 — JNI 호출(화면)이 5MB 전송을 기다리지 않게.
    pub fn send(self: &Arc<Self>, file: File) -> i32 {
        if self.sending.swap(true, Ordering::SeqCst) {
            return -(ERR_BUSY as i32);
        }
        let total = match file.metadata() {
            Ok(m) if m.len() > 0 => m.len(),
            _ => {
                self.sending.store(false, Ordering::SeqCst);
                self.log.line("APK 전송을 시작하지 못했습니다 — 보낼 파일이 비어 있습니다");
                return -(ERR_NO_FILE as i32);
            }
        };
        let session = self.next_session.fetch_add(1, Ordering::Relaxed).max(1);
        self.error.store(ERR_NONE, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
        self.progress.store(0, Ordering::Relaxed);
        self.app_ver.store(crate::VERSION, Ordering::Relaxed);
        self.state.store(STATE_SENDING, Ordering::Relaxed);
        let me = self.clone();
        let spawned = thread::Builder::new()
            .name("usbnet-apk-send".to_string())
            .spawn(move || me.send_loop(session, file, total));
        if spawned.is_err() {
            self.sending.store(false, Ordering::SeqCst);
            self.fail(ERR_LINK, "APK 전송 스레드를 만들지 못했습니다");
            return -(ERR_LINK as i32);
        }
        0
    }

    /// USB 에서 받은 프레임이 APK 전송 것이면 처리하고 true.
    pub fn on_frame(&self, f: &Frame) -> bool {
        match f.typ {
            msg::APK_OFFER => {
                self.on_offer(f.session, &f.payload);
                true
            }
            msg::APK_CHUNK => {
                self.on_chunk(f.session, &f.payload);
                true
            }
            msg::APK_DONE => {
                self.on_done(f.session, &f.payload);
                true
            }
            _ => false,
        }
    }

    // -- 보내기 ------------------------------------------------------------

    fn send_loop(&self, session: u32, mut file: File, total: u64) {
        let ver = crate::VERSION;
        self.log.line(&format!(
            "새 앱 v{} ({}) 를 상대 폰으로 보냅니다",
            crate::version_text(ver),
            size_text(total)
        ));
        if let Err(e) = self
            .link
            .send(msg::APK_OFFER, session, &frame::apk_offer_payload(ver, total))
        {
            self.fail(ERR_LINK, &format!("APK 전송 시작 실패 — {e}"));
            return;
        }

        let mut buf = vec![0u8; CHUNK];
        let mut crc = CRC32_INIT;
        let mut sent = 0u64;
        loop {
            if self.stop.load(Ordering::Relaxed) {
                self.state.store(STATE_IDLE, Ordering::Relaxed);
                self.sending.store(false, Ordering::SeqCst);
                self.log.line("APK 전송을 멈췄습니다(터널 중지)");
                return;
            }
            let n = match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    self.fail(ERR_IO, &format!("APK 파일을 읽지 못했습니다 — {e}"));
                    return;
                }
            };
            crc = crc32_update(crc, &buf[..n]);
            if let Err(e) = self.link.send(msg::APK_CHUNK, session, &buf[..n]) {
                self.fail(ERR_LINK, &format!("APK 전송이 끊겼습니다 — {e}"));
                return;
            }
            sent += n as u64;
            self.progress.store(sent, Ordering::Relaxed);
        }

        if sent != total {
            self.fail(
                ERR_SIZE,
                &format!("보낸 양이 파일 크기와 다릅니다 ({sent} / {total}바이트)"),
            );
            return;
        }
        let sum = crc32_final(crc);
        if let Err(e) = self.link.send(msg::APK_DONE, session, &frame::apk_done_payload(total, sum)) {
            self.fail(ERR_LINK, &format!("APK 마무리 신호를 보내지 못했습니다 — {e}"));
            return;
        }
        self.state.store(STATE_SENT, Ordering::Relaxed);
        self.sending.store(false, Ordering::SeqCst);
        self.log.line(&format!(
            "앱 APK 전송 완료 — {} (CRC32 {:08X})",
            size_text(total),
            sum
        ));
    }

    // -- 받기 --------------------------------------------------------------

    fn on_offer(&self, session: u32, payload: &[u8]) {
        let Some((ver, total)) = frame::parse_apk_offer(payload) else {
            return;
        };
        if self.state() == STATE_SENDING {
            self.log.line("APK 를 보내는 중이라 상대의 전송 제안을 받지 않습니다");
            return;
        }
        let mut side = match self.recv.lock() {
            Ok(s) => s,
            Err(_) => return,
        };
        let Some(file) = side.file.as_mut() else {
            drop(side);
            self.fail(ERR_NO_FILE, "받은 APK 를 저장할 파일이 준비되지 않았습니다");
            return;
        };
        // 지난 전송의 내용을 지우고 처음부터 받는다.
        if file.set_len(0).is_err() || file.seek(SeekFrom::Start(0)).is_err() {
            drop(side);
            self.fail(ERR_IO, "받을 파일을 비우지 못했습니다");
            return;
        }
        side.incoming = Some(Incoming {
            session,
            app_ver: ver,
            total,
            got: 0,
            crc: CRC32_INIT,
        });
        drop(side);

        self.error.store(ERR_NONE, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
        self.progress.store(0, Ordering::Relaxed);
        self.app_ver.store(ver, Ordering::Relaxed);
        self.state.store(STATE_RECEIVING, Ordering::Relaxed);
        self.log.line(&format!(
            "상대 폰이 새 앱 v{} ({}) 를 보냅니다 — 받는 중",
            crate::version_text(ver),
            size_text(total)
        ));
    }

    fn on_chunk(&self, session: u32, data: &[u8]) {
        if self.state() != STATE_RECEIVING {
            return;
        }
        let mut side = match self.recv.lock() {
            Ok(s) => s,
            Err(_) => return,
        };
        if side.file.is_none() || side.incoming.is_none() {
            return;
        }
        let session_now = side.incoming.as_ref().map(|i| i.session);
        if session_now != Some(session) {
            return;
        }
        let RecvSide { file, incoming } = &mut *side;
        let (Some(file), Some(inc)) = (file.as_mut(), incoming.as_mut()) else {
            return;
        };
        if let Err(e) = file.write_all(data) {
            drop(side);
            self.fail(ERR_IO, &format!("받은 APK 를 저장하지 못했습니다 — {e}"));
            return;
        }
        inc.got += data.len() as u64;
        inc.crc = crc32_update(inc.crc, data);
        let got = inc.got;
        drop(side);
        self.progress.store(got, Ordering::Relaxed);
    }

    fn on_done(&self, session: u32, payload: &[u8]) {
        let Some((total, want_crc)) = frame::parse_apk_done(payload) else {
            return;
        };
        if self.state() != STATE_RECEIVING {
            return;
        }
        let mut side = match self.recv.lock() {
            Ok(s) => s,
            Err(_) => return,
        };
        let Some(inc) = side.incoming.take() else {
            return;
        };
        if inc.session != session {
            // 다른 전송의 마무리 신호 — 이번 것을 계속 받는다.
            side.incoming = Some(inc);
            return;
        }
        if let Some(file) = side.file.as_mut() {
            let _ = file.flush();
        }
        // 실패하면 받은 파일을 비운다 — 깨진 APK 가 설치 화면에 올라가지 않게.
        if inc.got != total || inc.got != inc.total {
            if let Some(file) = side.file.as_mut() {
                let _ = file.set_len(0);
            }
            drop(side);
            self.fail(
                ERR_SIZE,
                &format!(
                    "받은 양이 다릅니다 ({} / {} / 제안 {}바이트)",
                    inc.got, total, inc.total
                ),
            );
            return;
        }
        let sum = crc32_final(inc.crc);
        if sum != want_crc {
            if let Some(file) = side.file.as_mut() {
                let _ = file.set_len(0);
            }
            drop(side);
            self.fail(
                ERR_CRC,
                &format!("받은 파일의 CRC32 가 다릅니다 ({sum:08X} / {want_crc:08X})"),
            );
            return;
        }
        drop(side);
        self.state.store(STATE_RECEIVED, Ordering::Relaxed);
        self.log.line(&format!(
            "새 앱 v{} 수신 완료 — {} (CRC32 {:08X} 일치)",
            crate::version_text(inc.app_ver),
            size_text(inc.got),
            sum
        ));
    }

    fn fail(&self, err: u8, why: &str) {
        self.error.store(err, Ordering::Relaxed);
        self.state.store(STATE_FAILED, Ordering::Relaxed);
        self.sending.store(false, Ordering::SeqCst);
        self.log.line(&format!("APK 교환 실패 — {why}"));
    }
}

/// 로그·화면용 크기 문구(예: `5.1MB`).
pub fn size_text(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.0}KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes}바이트")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::MemoryLog;

    /// 파일 하나를 임시 폴더에 만들고 `File` 을 돌려준다(쓰기 끝을 닫고 읽기로 다시 연다).
    fn temp_files(tag: &str, data: &[u8]) -> (std::path::PathBuf, std::path::PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir();
        let src = dir.join(format!("usbnet-apk-src-{tag}-{}-{nanos}.apk", std::process::id()));
        let dst = dir.join(format!("usbnet-apk-dst-{tag}-{}-{nanos}.apk", std::process::id()));
        let mut f = File::create(&src).expect("src");
        f.write_all(data).expect("write");
        File::create(&dst).expect("dst");
        (src, dst)
    }

    /// 쓰는 바이트를 버리는 링크(전송 스레드가 실패 없이 끝나는지만 볼 때).
    struct Sink;

    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// 자바가 넘기는 수신 파일처럼 읽고 쓸 수 있게 연다.
    fn open_rw(path: &std::path::Path) -> File {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .expect("recv file")
    }

    fn xfer(recv: Option<File>, log: &Arc<MemoryLog>) -> ApkXfer {
        let stats = Arc::new(crate::stats::Stats::new());
        let link = Arc::new(LinkWriter::new(Box::new(Sink), stats));
        ApkXfer::new(link, log.clone(), Arc::new(AtomicBool::new(false)), recv)
    }

    #[test]
    fn offer_then_matching_chunks_are_verified_and_received() {
        let data: Vec<u8> = (0..90_000u32).map(|i| (i % 251) as u8).collect();
        let (_src, dst) = temp_files("ok", b"");
        let log = Arc::new(MemoryLog::new());
        let x = xfer(Some(open_rw(&dst)), &log);

        let sum = crate::crc::crc32(&data);
        let mut crc = CRC32_INIT;
        x.on_frame(&Frame::new(
            msg::APK_OFFER,
            3,
            &frame::apk_offer_payload(2_00_04, data.len() as u64),
        ));
        assert_eq!(x.state(), STATE_RECEIVING);
        assert_eq!(x.app_ver(), 2_00_04);
        for chunk in data.chunks(CHUNK) {
            crc = crc32_update(crc, chunk);
            x.on_frame(&Frame::new(msg::APK_CHUNK, 3, chunk));
        }
        assert_eq!(x.progress(), data.len() as u64);
        x.on_frame(&Frame::new(
            msg::APK_DONE,
            3,
            &frame::apk_done_payload(data.len() as u64, crate::crc::crc32_final(crc)),
        ));
        assert_eq!(x.state(), STATE_RECEIVED, "log: {}", log.joined());
        assert_eq!(x.error(), ERR_NONE);
        assert_eq!(sum, crate::crc::crc32(&data));

        let mut back = Vec::new();
        File::open(&dst).expect("reopen").read_to_end(&mut back).expect("read");
        assert_eq!(back, data, "받은 파일이 원본과 같아야 한다");
        assert!(log.joined().contains("수신 완료"), "log: {}", log.joined());
    }

    #[test]
    fn wrong_crc_fails_and_empties_the_file() {
        let data = vec![0x41u8; 50_000];
        let (_src, dst) = temp_files("crc", b"");
        let log = Arc::new(MemoryLog::new());
        let x = xfer(Some(open_rw(&dst)), &log);
        x.on_frame(&Frame::new(
            msg::APK_OFFER,
            1,
            &frame::apk_offer_payload(2_00_04, data.len() as u64),
        ));
        for chunk in data.chunks(CHUNK) {
            x.on_frame(&Frame::new(msg::APK_CHUNK, 1, chunk));
        }
        // 일부러 틀린 CRC32 — 깨진 전송.
        x.on_frame(&Frame::new(
            msg::APK_DONE,
            1,
            &frame::apk_done_payload(data.len() as u64, 0x1234_5678),
        ));
        assert_eq!(x.state(), STATE_FAILED);
        assert_eq!(x.error(), ERR_CRC);
        assert_eq!(
            std::fs::metadata(&dst).expect("meta").len(),
            0,
            "검증에 실패한 파일은 비워야 한다(설치 화면에 깨진 APK 금지)"
        );
        assert!(log.joined().contains("CRC32"), "log: {}", log.joined());
    }

    #[test]
    fn short_transfer_fails_on_size() {
        let data = vec![7u8; 10_000];
        let (_src, dst) = temp_files("size", b"");
        let log = Arc::new(MemoryLog::new());
        let x = xfer(Some(open_rw(&dst)), &log);
        x.on_frame(&Frame::new(
            msg::APK_OFFER,
            9,
            &frame::apk_offer_payload(2_00_04, data.len() as u64),
        ));
        x.on_frame(&Frame::new(msg::APK_CHUNK, 9, &data[..4_000]));
        x.on_frame(&Frame::new(
            msg::APK_DONE,
            9,
            &frame::apk_done_payload(data.len() as u64, crate::crc::crc32(&data[..4_000])),
        ));
        assert_eq!(x.state(), STATE_FAILED);
        assert_eq!(x.error(), ERR_SIZE);
    }

    #[test]
    fn missing_recv_file_is_reported() {
        let log = Arc::new(MemoryLog::new());
        let x = xfer(None, &log);
        x.on_frame(&Frame::new(
            msg::APK_OFFER,
            1,
            &frame::apk_offer_payload(2_00_04, 100),
        ));
        assert_eq!(x.state(), STATE_FAILED);
        assert_eq!(x.error(), ERR_NO_FILE);
    }

    #[test]
    fn stale_chunks_from_another_session_are_ignored() {
        let data = vec![3u8; 6_000];
        let (_src, dst) = temp_files("stale", b"");
        let log = Arc::new(MemoryLog::new());
        let x = xfer(Some(open_rw(&dst)), &log);
        x.on_frame(&Frame::new(
            msg::APK_OFFER,
            5,
            &frame::apk_offer_payload(2_00_04, data.len() as u64),
        ));
        // 지난 전송(세션 4)의 조각은 이번 파일에 섞이면 안 된다.
        x.on_frame(&Frame::new(msg::APK_CHUNK, 4, &data[..1_000]));
        assert_eq!(x.progress(), 0);
        x.on_frame(&Frame::new(msg::APK_CHUNK, 5, &data[..1_000]));
        assert_eq!(x.progress(), 1_000);
    }

    #[test]
    fn empty_send_is_refused() {
        let (_src, dst) = temp_files("empty", b"");
        let log = Arc::new(MemoryLog::new());
        let x = Arc::new(xfer(Some(File::open(&dst).expect("dst")), &log));
        let rc = x.send(File::open(&dst).expect("dst"));
        assert_eq!(rc, -(ERR_NO_FILE as i32));
        assert_eq!(x.state(), STATE_IDLE);
    }

    #[test]
    fn reset_clears_finished_states_only() {
        let log = Arc::new(MemoryLog::new());
        let x = xfer(None, &log);
        x.state.store(STATE_RECEIVED, Ordering::Relaxed);
        x.app_ver.store(2_00_04, Ordering::Relaxed);
        x.reset();
        assert_eq!(x.state(), STATE_IDLE);
        assert_eq!(x.app_ver(), 0);

        x.state.store(STATE_RECEIVING, Ordering::Relaxed);
        x.reset();
        assert_eq!(x.state(), STATE_RECEIVING, "받는 중에는 되돌리지 않는다");
    }

    #[test]
    fn size_text_is_readable() {
        assert_eq!(size_text(512), "512바이트");
        assert_eq!(size_text(5 * 1024), "5KB");
        assert_eq!(size_text(5 * 1024 * 1024), "5.0MB");
    }
}
