//! 안드로이드 경로 그대로 — **JNI 진입점 + fd** 로 엔진을 세우고 APK 를 주고받는다.
//!
//! 자바(`UsbNetService`·`MainActivity`)는 파일을 열어 fd 만 넘기고 문자열은 넘기지 않는다.
//! 그 약속이 실제로 동작하는지(복제된 fd 로 읽고 쓰기, 엔진 링크로 프레임 스트리밍,
//! 수신 검증)를 호스트에서 그대로 확인한다. USB 파이프 자리에는 파이프 두 개를 끼운다.
//!
//! ```text
//! [테스트] ──usb_in 파이프──► [Engine(서버 역할)] ──usb_out 파이프──► [테스트]
//!   자바가 하는 일(프레임 읽기/쓰기)을 테스트가 대신한다.
//! ```

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use usbnet::apk::{self, STATE_FAILED, STATE_RECEIVED, STATE_SENT};
use usbnet::frame::{self, msg, Frame, FrameReader};
use usbnet::native::jni::{
    Java_com_hsh_p2ptether_Native_apkAppVer, Java_com_hsh_p2ptether_Native_apkError,
    Java_com_hsh_p2ptether_Native_apkProgress, Java_com_hsh_p2ptether_Native_apkReset,
    Java_com_hsh_p2ptether_Native_apkState,
    Java_com_hsh_p2ptether_Native_sendApkFd, Java_com_hsh_p2ptether_Native_setApkRecvFd,
    Java_com_hsh_p2ptether_Native_start, Java_com_hsh_p2ptether_Native_stop,
    Java_com_hsh_p2ptether_Native_version,
};

/// JNI 의 `env`·`class` 자리는 이 함수들이 쓰지 않는다(정수 fd 만 오간다).
const NULL: *mut std::os::raw::c_void = std::ptr::null_mut();

fn temp_file(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("usbnet-jni-{tag}-{}-{nanos}.apk", std::process::id()))
}

fn open_rw(path: &PathBuf) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .expect("recv file")
}

#[test]
fn jni_apk_transfer_works_with_file_descriptors_only() {
    // 1) 엔진을 세운다 — 자바가 하는 것처럼 파이프 fd 네 개(여기선 USB 파이프 두 개)만 넘긴다.
    let (usb_in_r, usb_in_w) = std::io::pipe().expect("pipe in"); // 자바→네이티브
    let (usb_out_r, usb_out_w) = std::io::pipe().expect("pipe out"); // 네이티브→자바
    let rc = Java_com_hsh_p2ptether_Native_start(
        NULL,
        NULL,
        usb_in_r.as_raw_fd(),
        usb_out_w.as_raw_fd(),
        -1, // 서버 역할은 TUN 이 없다
        -1, // 로그 파이프 없음
        0,  // ROLE_SERVER
    );
    assert_eq!(rc, 0, "엔진이 시작되어야 한다");
    assert_eq!(
        Java_com_hsh_p2ptether_Native_version(NULL, NULL),
        usbnet::VERSION as i32
    );

    let mut out = FrameReader::new(usb_out_r);
    // 엔진이 먼저 HELLO 를 보낸다(앱 버전이 실려 있다).
    let hello = out.read_frame().expect("read").expect("hello");
    assert_eq!(hello.typ, msg::HELLO);
    assert_eq!(frame::parse_app_ver(&hello.payload), usbnet::VERSION);

    // 2) 보내기 — 내 APK 파일을 열어 fd 만 넘긴다.
    let data: Vec<u8> = (0..200_000u32).map(|i| ((i * 13 + 5) % 251) as u8).collect();
    let src = temp_file("src");
    std::fs::write(&src, &data).expect("write src");
    let src_file = File::open(&src).expect("src");
    assert_eq!(
        Java_com_hsh_p2ptether_Native_sendApkFd(NULL, NULL, src_file.as_raw_fd()),
        0,
        "fd 만으로 전송이 시작되어야 한다"
    );
    drop(src_file);

    // 3) 자바가 하는 일 — usb_out 파이프에서 프레임을 읽어 파일을 되맞춘다.
    let mut got = Vec::new();
    let want_crc;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(Instant::now() < deadline, "APK 프레임이 끝까지 오지 않았습니다");
        let f = out.read_frame().expect("read").expect("frame");
        match f.typ {
            msg::APK_OFFER => {
                let (ver, total) = frame::parse_apk_offer(&f.payload).expect("offer");
                assert_eq!(ver, usbnet::VERSION);
                assert_eq!(total, data.len() as u64);
            }
            msg::APK_CHUNK => got.extend_from_slice(&f.payload),
            msg::APK_DONE => {
                let (total, crc) = frame::parse_apk_done(&f.payload).expect("done");
                want_crc = crc;
                assert_eq!(total, data.len() as u64);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(got, data, "USB 링크로 나간 조각이 원본과 같아야 한다");
    assert_eq!(want_crc, usbnet::crc::crc32(&data));
    // 전송이 끝나면 상태가 SENT 로 바뀌어 있어야 한다(화면이 이 값을 폴링한다).
    let mut sent = false;
    for _ in 0..100 {
        if Java_com_hsh_p2ptether_Native_apkState(NULL, NULL) == STATE_SENT as i32 {
            sent = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(sent, "전송 완료 상태(SENT)가 되어야 한다");
    assert_eq!(
        Java_com_hsh_p2ptether_Native_apkProgress(NULL, NULL) as u64,
        data.len() as u64
    );
    assert_eq!(Java_com_hsh_p2ptether_Native_apkError(NULL, NULL), 0);

    // 4) 받기 — 받은 APK 를 저장할 파일을 열어 fd 만 넘기고, 상대가 보내는 프레임을 흘려 넣는다.
    let recv = temp_file("recv");
    let recv_file = open_rw(&recv);
    assert_eq!(
        Java_com_hsh_p2ptether_Native_setApkRecvFd(NULL, NULL, recv_file.as_raw_fd()),
        0
    );
    drop(recv_file);

    let incoming: Vec<u8> = (0..150_000u32).map(|i| ((i * 29 + 1) % 249) as u8).collect();
    let mut writer = usb_in_w;
    let mut push = |f: Frame| {
        let mut buf = Vec::new();
        f.encode(&mut buf);
        writer.write_all(&buf).expect("write usb in");
    };
    push(Frame::new(
        msg::APK_OFFER,
        77,
        &frame::apk_offer_payload(2_00_04, incoming.len() as u64),
    ));
    for chunk in incoming.chunks(apk::CHUNK) {
        push(Frame::new(msg::APK_CHUNK, 77, chunk));
    }
    push(Frame::new(
        msg::APK_DONE,
        77,
        &frame::apk_done_payload(incoming.len() as u64, usbnet::crc::crc32(&incoming)),
    ));

    let mut done = false;
    for _ in 0..200 {
        let st = Java_com_hsh_p2ptether_Native_apkState(NULL, NULL);
        if st == STATE_RECEIVED as i32 || st == STATE_FAILED as i32 {
            assert_eq!(st, STATE_RECEIVED as i32, "수신·검증이 통과해야 한다");
            done = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(done, "수신 완료 상태가 되어야 한다");
    assert_eq!(
        Java_com_hsh_p2ptether_Native_apkAppVer(NULL, NULL),
        2_00_04,
        "상대가 알려 준 새 버전을 화면에 넘겨야 한다"
    );
    let mut back = Vec::new();
    File::open(&recv).expect("reopen").read_to_end(&mut back).expect("read");
    assert_eq!(back, incoming, "받은 APK 가 원본과 같아야 한다");

    // 5) 자바가 하는 정리 — 상태를 되돌리고 엔진을 멈춘다.
    Java_com_hsh_p2ptether_Native_apkReset(NULL, NULL);
    assert_eq!(Java_com_hsh_p2ptether_Native_apkState(NULL, NULL), 0);
    Java_com_hsh_p2ptether_Native_stop(NULL, NULL);
}
