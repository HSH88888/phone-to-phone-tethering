//! USB 바이트 스트림 위의 프레이밍.
//!
//! ```text
//! +------+-------+--------+---------+---------+---------+-------+-------+
//! | type | flags | length | session | payload ...       | crc16         |
//! | 1B   | 1B    | 2B BE  | 4B BE   | length 바이트     | 2B BE         |
//! +------+-------+--------+---------+---------+---------+-------+-------+
//! ```
//!
//! CRC-16 은 헤더 8바이트와 페이로드 전체에 걸쳐 계산한다.

use std::io::{self, Read};

use crate::crc::crc16;
use crate::ipv4::{PROTO_TCP, PROTO_UDP};

pub const HEADER_LEN: usize = 8;
pub const TRAILER_LEN: usize = 2;
/// 한 프레임 페이로드의 최대 크기 — 32KB.
///
/// 예전에는 MTU 1500 을 담는 1600 이었다. 그러면 중계 스레드가 1400바이트마다
/// 프레임을 하나씩 만들고 `Mutex` 잠금 + `flush()` 를 그만큼 반복해야 해서
/// 속도가 USB 대역폭이 아니라 잠금 횟수에 묶였다. 길이 필드는 `u16`(최대 65535)이라
/// 32768 은 그대로 들어간다.
pub const MAX_PAYLOAD: usize = 32 * 1024;

/// 프레임 형식 판(HELLO 페이로드 첫 바이트).
///
/// * 1 — 1600바이트 프레임까지(≤ v1.0.2)
/// * 2 — 32768바이트 프레임까지(v1.0.3~)
/// * 3 — TCP 흐름 제어(`TCP_WINDOW` 크레딧) 사용(v2.0.2~)
/// * 4 — 앱(APK) USB 전송(`APK_OFFER`/`APK_CHUNK`/`APK_DONE`) 사용(v2.0.3~)
///
/// 판이 올라갈 때마다 "그 판부터 되는 것"이 하나씩 늘어나므로, 각 기능은 자기 판과
/// 비교해 켠다. 상대가 어느 판인지 모르면 0 으로 두고 가장 옛 동작(1600·흐름 제어 없음)을
/// 쓴다 — 그래야 구버전 폰과 이어도 프레임이 잘리지 않고 프로토콜이 어긋나지 않는다.
pub const PROTO_VER: u8 = 4;

/// 앱(APK) 전송을 할 수 있는 판. 이 판 이상인 상대하고만 APK 프레임을 주고받는다
/// (그 아래 상대는 `APK_*` 메시지를 모르므로 보내 봐야 버려진다).
pub const APK_VER: u8 = 4;

/// TCP 흐름 제어(`TCP_WINDOW` 크레딧)를 쓰는 판(v2.0.2~).
///
/// **`PROTO_VER` 로 판단하면 안 된다**: 판이 4 로 올라간 뒤에도 판 3 상대(v2.0.2)는
/// 크레딧을 주고받으므로, 기능마다 자기 판과 비교해 켜야 한다.
pub const FLOW_VER: u8 = 3;

/// 32KB 프레임을 보내는 판. 이 판 이상인 상대에게만 32KB 프레임을 보낸다
/// (`PROTO_VER` 를 4 로 올렸다고 32KB 를 못 받는 v1 상대에게 큰 프레임을 보내면 안 된다).
pub const FRAME_VER_32K: u8 = 2;

/// 구버전(프로토콜 1) 상대에게 보낼 때의 프레임 페이로드 상한.
pub const LEGACY_PAYLOAD: usize = 1600;

pub mod msg {
    /// 링크 인사: payload = [ver, role]
    pub const HELLO: u8 = 0x01;
    pub const HELLO_ACK: u8 = 0x02;
    /// TCP 새 연결: payload = dst_ip(4) dst_port(2)
    pub const TCP_OPEN: u8 = 0x10;
    pub const TCP_OPEN_OK: u8 = 0x11;
    /// payload = 실패 코드 1바이트
    pub const TCP_OPEN_FAIL: u8 = 0x12;
    pub const TCP_DATA: u8 = 0x13;
    /// payload = 닫힘 사유 1바이트
    pub const TCP_CLOSE: u8 = 0x14;
    /// 흐름 제어 크레딧(프로토콜 3~): payload = u32 BE 소비한 바이트 수(증분)
    ///
    /// 받는 폰이 로컬 앱에 실제로 넘겨준(앱이 ACK 한) 바이트만큼 크레딧을 돌려준다.
    /// 주는 폰은 이 크레딧만큼만 `TCP_DATA` 를 보낼 수 있다.
    pub const TCP_WINDOW: u8 = 0x15;
    /// UDP 흐름 생성: payload = dst_ip(4) dst_port(2)
    pub const UDP_OPEN: u8 = 0x20;
    /// payload = 데이터그램 본문
    pub const UDP_DGRAM: u8 = 0x21;
    /// payload = 송신 시각(ms, u64 BE)
    pub const PING: u8 = 0x30;
    pub const PONG: u8 = 0x31;
    /// 앱(APK) 전송 시작(판 4~): payload = app_ver(4, BE) + total_bytes(8, BE)
    ///
    /// session 은 이번 전송의 번호다 — 받는 쪽은 이 번호가 맞는 조각만 파일에 쓴다
    /// (끊겼다 다시 붙은 뒤에 늦게 도착한 지난 전송의 조각을 섞지 않는다).
    pub const APK_OFFER: u8 = 0x40;
    /// APK 파일 조각: payload = 파일 바이트(최대 [`crate::apk::CHUNK`])
    pub const APK_CHUNK: u8 = 0x41;
    /// APK 전송 끝: payload = total_bytes(8, BE) + crc32(4, BE)
    ///
    /// 받는 쪽은 이 두 값으로 크기와 내용을 확인한 뒤에만 설치를 권한다.
    pub const APK_DONE: u8 = 0x42;
}

pub const CLOSE_FIN: u8 = 0;
pub const CLOSE_RST: u8 = 1;
pub const CLOSE_TIMEOUT: u8 = 2;
pub const CLOSE_ERROR: u8 = 3;

pub const FAIL_REFUSED: u8 = 1;
pub const FAIL_TIMEOUT: u8 = 2;
pub const FAIL_ERROR: u8 = 3;

pub const ROLE_SERVER: u8 = 0;
pub const ROLE_CLIENT: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub typ: u8,
    pub flags: u8,
    pub session: u32,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(typ: u8, session: u32, payload: &[u8]) -> Frame {
        Frame {
            typ,
            flags: 0,
            session,
            payload: payload.to_vec(),
        }
    }

    /// 인코딩한다. `payload` 가 [`MAX_PAYLOAD`] 를 넘으면 호출자가 나눠야 한다
    /// (여기서는 안전하게 자르고 넘어간다 — 보내는 쪽에서 chunk 로 나누는 것이 정상 경로).
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.clear();
        out.reserve(HEADER_LEN + self.payload.len() + TRAILER_LEN);
        let len = self.payload.len().min(MAX_PAYLOAD) as u16;
        out.push(self.typ);
        out.push(self.flags);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.session.to_be_bytes());
        out.extend_from_slice(&self.payload[..len as usize]);
        let sum = crc16(out);
        out.extend_from_slice(&sum.to_be_bytes());
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    BadLength,
    BadCrc,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::BadLength => write!(f, "frame length out of range"),
            FrameError::BadCrc => write!(f, "frame crc mismatch"),
        }
    }
}

/// 헤더 + 페이로드 + CRC 로부터 프레임을 복원한다.
pub fn decode(buf: &[u8]) -> Result<Frame, FrameError> {
    if buf.len() < HEADER_LEN + TRAILER_LEN {
        return Err(FrameError::BadLength);
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(FrameError::BadLength);
    }
    let end = HEADER_LEN + len;
    if buf.len() < end + TRAILER_LEN {
        return Err(FrameError::BadLength);
    }
    let want = u16::from_be_bytes([buf[end], buf[end + 1]]);
    if crc16(&buf[..end]) != want {
        return Err(FrameError::BadCrc);
    }
    Ok(Frame {
        typ: buf[0],
        flags: buf[1],
        session: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        payload: buf[HEADER_LEN..end].to_vec(),
    })
}

/// 스트림에서 프레임을 하나씩 꺼낸다. EOF 는 `Ok(None)`.
///
/// <p>엔진이 새로 붙는 순간 스트림은 프레임 경계에 있지 않을 수 있다 — 상대는 그 전부터
/// 프레임을 보내고 있었기 때문이다. 예전에는 그 첫 바이트들을 헤더로 믿고
/// `frame length ... out of range` 로 링크를 끊었다. 그래서 USB 가 한 번 끊겨 다시 붙으면
/// **다시 붙자마자 또 끊기는** 재연결 고리에 빠졌다(2026-12-16 실기기 로그:
/// 03:16:38·03:16:51·03:16:53 연속). 이제는 **첫 프레임만** 한 바이트씩 밀어 가며
/// 길이·CRC 가 맞는 자리를 찾아낸다([`FrameReader::read_frame_aligned`]).
///
/// <p>자리를 잡은 뒤에 경계가 어긋나면(길이·CRC) 예전처럼 오류로 링크를 끊는다 —
/// 한가운데서 잘못 짚은 프레임을 터널에 넣는 것보다 1초 재연결이 안전하다.
pub struct FrameReader<R: Read> {
    inner: R,
    /// 스트림에서 읽었지만 아직 프레임으로 잘라 내지 않은 바이트.
    pending: Vec<u8>,
    bad_crc: u64,
    /// 첫 프레임 자리를 아직 못 찾았다.
    aligning: bool,
    /// 자리를 찾느라 건너뛴 바이트 수(진단 로그·시험용).
    skipped: u64,
}

/// 첫 프레임 자리를 찾을 때 한 번에 읽는 양.
const ALIGN_READ: usize = 4096;
/// 확인이 끝난 앞부분을 이만큼 쌓이면 버린다(탐색 중 메모리 상한).
const ALIGN_DRAIN_AT: usize = 8192;
/// 자리를 찾느라 최대 이만큼까지 밀어 본다 — 넘으면 포기하고 링크를 끊는다.
const ALIGN_LIMIT: u64 = 256 * 1024;

impl<R: Read> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        FrameReader {
            inner,
            pending: Vec::with_capacity(2048),
            bad_crc: 0,
            aligning: true,
            skipped: 0,
        }
    }

    pub fn bad_crc(&self) -> u64 {
        self.bad_crc
    }

    /// 첫 프레임 자리를 찾느라 건너뛴 바이트 수(0 이면 스트림이 곧바로 맞았다).
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    pub fn read_frame(&mut self) -> io::Result<Option<Frame>> {
        if self.aligning {
            return self.read_frame_aligned();
        }
        loop {
            if !self.fill(HEADER_LEN + TRAILER_LEN)? {
                return Ok(None);
            }
            let len = u16::from_be_bytes([self.pending[2], self.pending[3]]) as usize;
            if len > MAX_PAYLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("frame length {len} out of range"),
                ));
            }
            let need = HEADER_LEN + len + TRAILER_LEN;
            if !self.fill(need)? {
                return Ok(None);
            }
            match decode(&self.pending[..need]) {
                Ok(f) => {
                    self.pending.drain(..need);
                    return Ok(Some(f));
                }
                Err(FrameError::BadCrc) => {
                    self.bad_crc += 1;
                    // 깨진 프레임 하나는 버리고 계속 읽는다.
                    self.pending.drain(..need);
                    continue;
                }
                Err(e) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
                }
            }
        }
    }

    /// 첫 프레임의 시작 자리를 찾아 그 프레임을 돌려준다.
    ///
    /// 후보 자리를 한 바이트씩 밀며 **길이가 말이 되고, 메시지 종류가 우리가 아는 것이고,
    /// 끝까지 CRC 가 맞는** 프레임을 찾는다. CRC 가 2바이트라 쓰레기가 우연히 통과할 확률은
    /// 1/65536 이고, 그 위에 종류 검사를 한 번 더 둔다.
    fn read_frame_aligned(&mut self) -> io::Result<Option<Frame>> {
        let mut off = 0usize;
        loop {
            // 지금 가진 바이트로 판단할 수 있는 데까지 오프셋을 민다.
            while off + HEADER_LEN + TRAILER_LEN <= self.pending.len() {
                let len =
                    u16::from_be_bytes([self.pending[off + 2], self.pending[off + 3]]) as usize;
                if len > MAX_PAYLOAD || !is_msg_type(self.pending[off]) {
                    off += 1;
                    continue;
                }
                let need = HEADER_LEN + len + TRAILER_LEN;
                if self.pending.len() < off + need {
                    break; // 프레임 하나가 다 들어올 때까지 더 읽는다
                }
                if let Ok(f) = decode(&self.pending[off..off + need]) {
                    self.skipped += off as u64;
                    self.aligning = false;
                    self.pending.drain(..off + need);
                    return Ok(Some(f));
                }
                off += 1; // CRC 가 틀렸다 — 한 바이트 더 밀어 본다
            }
            // 확인이 끝난 앞부분은 버려 메모리를 묶어 둔다(후보 자리는 남긴다).
            if off >= ALIGN_DRAIN_AT {
                self.skipped += off as u64;
                self.pending.drain(..off);
                off = 0;
            }
            let seen = self.skipped + off as u64;
            if seen > ALIGN_LIMIT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("USB 스트림에서 프레임 시작을 찾지 못했습니다 ({seen}바이트 확인)"),
                ));
            }
            if !self.fill(self.pending.len() + 1)? {
                return Ok(None); // 더 읽을 것이 없다 — 상대가 닫았다
            }
        }
    }

    /// `pending` 을 `n` 바이트 이상으로 채운다. 도중에 EOF 면 false.
    fn fill(&mut self, n: usize) -> io::Result<bool> {
        while self.pending.len() < n {
            let mut chunk = [0u8; ALIGN_READ];
            match self.inner.read(&mut chunk) {
                Ok(0) => return Ok(false),
                Ok(k) => self.pending.extend_from_slice(&chunk[..k]),
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }
}

/// 이 바이트가 우리가 아는 프레임 종류인가 — 정렬 탐색에서만 본다.
///
/// **새 메시지 종류를 추가하면 여기에도 넣어야 한다**(`every_msg_type_is_known` 시험이 잡는다).
fn is_msg_type(t: u8) -> bool {
    matches!(
        t,
        msg::HELLO
            | msg::HELLO_ACK
            | msg::TCP_OPEN
            | msg::TCP_OPEN_OK
            | msg::TCP_OPEN_FAIL
            | msg::TCP_DATA
            | msg::TCP_CLOSE
            | msg::TCP_WINDOW
            | msg::UDP_OPEN
            | msg::UDP_DGRAM
            | msg::PING
            | msg::PONG
            | msg::APK_OFFER
            | msg::APK_CHUNK
            | msg::APK_DONE
    )
}

// --- 메시지별 페이로드 도우미 -------------------------------------------

/// 링크 인사 — `[프로토콜 판, 역할, 앱 버전(4, BE)]` 6바이트.
///
/// 앞 두 바이트는 v1.0.x 부터 그대로라 **구버전 폰과 그대로 맞물린다**(그쪽은 첫 바이트만
/// 읽고 나머지는 무시한다). 세 번째부터의 앱 버전은 v2.0.3 부터라, 없으면 [`parse_app_ver`]
/// 가 0(모름)을 돌려준다.
pub fn hello_payload(role: u8) -> [u8; 6] {
    let mut p = [0u8; 6];
    p[0] = PROTO_VER;
    p[1] = role;
    p[2..6].copy_from_slice(&crate::VERSION.to_be_bytes());
    p
}

/// HELLO/HELLO_ACK 페이로드에서 상대 앱 버전을 읽는다 — 4바이트가 없으면(구버전) 0.
pub fn parse_app_ver(payload: &[u8]) -> u32 {
    if payload.len() < 6 {
        return 0;
    }
    u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]])
}

/// `APK_OFFER` 페이로드 — 앱 버전(4) + 전체 바이트 수(8).
pub fn apk_offer_payload(app_ver: u32, total: u64) -> [u8; 12] {
    let mut p = [0u8; 12];
    p[..4].copy_from_slice(&app_ver.to_be_bytes());
    p[4..12].copy_from_slice(&total.to_be_bytes());
    p
}

pub fn parse_apk_offer(payload: &[u8]) -> Option<(u32, u64)> {
    if payload.len() < 12 {
        return None;
    }
    Some((
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]),
        u64::from_be_bytes([
            payload[4], payload[5], payload[6], payload[7], payload[8], payload[9], payload[10],
            payload[11],
        ]),
    ))
}

/// `APK_DONE` 페이로드 — 전체 바이트 수(8) + CRC32(4).
pub fn apk_done_payload(total: u64, crc32: u32) -> [u8; 12] {
    let mut p = [0u8; 12];
    p[..8].copy_from_slice(&total.to_be_bytes());
    p[8..12].copy_from_slice(&crc32.to_be_bytes());
    p
}

pub fn parse_apk_done(payload: &[u8]) -> Option<(u64, u32)> {
    if payload.len() < 12 {
        return None;
    }
    Some((
        u64::from_be_bytes([
            payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
            payload[7],
        ]),
        u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
    ))
}

pub fn open_payload(dst: [u8; 4], port: u16) -> [u8; 6] {
    let mut p = [0u8; 6];
    p[..4].copy_from_slice(&dst);
    p[4..6].copy_from_slice(&port.to_be_bytes());
    p
}

pub fn parse_open(payload: &[u8]) -> Option<([u8; 4], u16)> {
    if payload.len() < 6 {
        return None;
    }
    Some((
        [payload[0], payload[1], payload[2], payload[3]],
        u16::from_be_bytes([payload[4], payload[5]]),
    ))
}

/// `TCP_WINDOW` 페이로드 — 소비한 바이트 수(증분, u32 BE).
pub fn window_payload(consumed: u32) -> [u8; 4] {
    consumed.to_be_bytes()
}

pub fn parse_window(payload: &[u8]) -> Option<u32> {
    if payload.len() < 4 {
        return None;
    }
    Some(u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]))
}

pub fn ping_payload(sent_ms: u64) -> [u8; 8] {
    sent_ms.to_be_bytes()
}

pub fn parse_ping(payload: &[u8]) -> Option<u64> {
    if payload.len() < 8 {
        return None;
    }
    Some(u64::from_be_bytes([
        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6], payload[7],
    ]))
}

/// 세그먼트/데이터그램 체크섬 검증(수신 패킷을 버릴지 판단).
pub fn segment_checksum_ok(proto: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> bool {
    match proto {
        PROTO_TCP => crate::tcpseg::verify(src, dst, payload),
        PROTO_UDP => crate::udpseg::verify(src, dst, payload),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let f = Frame::new(msg::TCP_DATA, 0xDEADBEEF, b"hello world");
        let mut buf = Vec::new();
        f.encode(&mut buf);
        assert_eq!(buf.len(), HEADER_LEN + 11 + TRAILER_LEN);
        assert_eq!(decode(&buf).unwrap(), f);
    }

    #[test]
    fn empty_payload_frame() {
        let f = Frame::new(msg::TCP_OPEN_OK, 7, &[]);
        let mut buf = Vec::new();
        f.encode(&mut buf);
        assert_eq!(buf.len(), HEADER_LEN + TRAILER_LEN);
        assert_eq!(decode(&buf).unwrap(), f);
    }

    #[test]
    fn corrupted_payload_detected() {
        let mut buf = Vec::new();
        Frame::new(msg::UDP_DGRAM, 3, b"datagram").encode(&mut buf);
        buf[10] ^= 0x01;
        assert_eq!(decode(&buf), Err(FrameError::BadCrc));
    }

    #[test]
    fn truncated_frame_rejected() {
        let mut buf = Vec::new();
        Frame::new(msg::PING, 0, &[0; 8]).encode(&mut buf);
        assert_eq!(decode(&buf[..buf.len() - 1]), Err(FrameError::BadLength));
        assert_eq!(decode(&[0u8; 3]), Err(FrameError::BadLength));
    }

    /// `encode` 는 버퍼를 비우고 쓰므로, 이어 붙이려면 따로 인코딩한다.
    fn push(stream: &mut Vec<u8>, frame: Frame) {
        let mut tmp = Vec::new();
        frame.encode(&mut tmp);
        stream.extend_from_slice(&tmp);
    }

    #[test]
    fn reader_yields_frames_then_eof() {
        let mut stream = Vec::new();
        push(&mut stream, Frame::new(msg::HELLO, 0, &hello_payload(ROLE_CLIENT)));
        push(&mut stream, Frame::new(msg::TCP_OPEN, 5, &open_payload([1, 2, 3, 4], 443)));
        let mut r = FrameReader::new(&stream[..]);
        let a = r.read_frame().unwrap().unwrap();
        assert_eq!(a.typ, msg::HELLO);
        let b = r.read_frame().unwrap().unwrap();
        assert_eq!(b.session, 5);
        assert_eq!(parse_open(&b.payload), Some(([1, 2, 3, 4], 443)));
        assert!(r.read_frame().unwrap().is_none());
    }

    #[test]
    fn reader_skips_bad_crc_frame() {
        let mut stream = Vec::new();
        push(
            &mut stream,
            Frame::new(msg::HELLO, 0, &hello_payload(ROLE_CLIENT)),
        );
        push(&mut stream, Frame::new(msg::PING, 1, &ping_payload(10)));
        push(&mut stream, Frame::new(msg::PONG, 1, &ping_payload(10)));
        stream[28] ^= 0xFF; // 두 번째 프레임(PING) 페이로드 훼손
        let mut r = FrameReader::new(&stream[..]);
        let a = r.read_frame().unwrap().unwrap();
        assert_eq!(a.typ, msg::HELLO);
        let f = r.read_frame().unwrap().unwrap();
        assert_eq!(f.typ, msg::PONG);
        assert_eq!(r.bad_crc(), 1);
        assert_eq!(r.skipped(), 0, "자리가 잡힌 뒤에는 한 바이트도 밀지 않는다");
    }

    /// 2026-12-16 실기기 로그의 `frame length 45435 out of range` — 엔진이 프레임 중간에서
    /// 시작해도 다음 프레임 자리를 찾아 이어 읽는다(예전에는 그 자리에서 링크를 끊었다).
    #[test]
    fn oversize_length_at_start_aligns_to_next_frame() {
        let mut stream = vec![0xFFu8; 8]; // 길이 필드가 0xFFFF 인 쓰레기
        push(&mut stream, Frame::new(msg::PING, 1, &ping_payload(10)));
        let mut r = FrameReader::new(&stream[..]);
        let f = r.read_frame().unwrap().unwrap();
        assert_eq!(f.typ, msg::PING);
        assert_eq!(r.skipped(), 8);
        assert!(r.read_frame().unwrap().is_none());
    }

    #[test]
    fn mid_frame_start_aligns_to_next_frame() {
        let mut stream = Vec::new();
        let first = Frame::new(msg::TCP_DATA, 7, &[0xAB; 40]);
        push(&mut stream, first.clone());
        push(&mut stream, Frame::new(msg::PONG, 8, &ping_payload(99)));
        let first_len = HEADER_LEN + 40 + TRAILER_LEN;
        // 첫 프레임의 페이로드 한가운데부터 읽기 시작한다.
        let mut r = FrameReader::new(&stream[5..]);
        let f = r.read_frame().unwrap().unwrap();
        assert_eq!(f.typ, msg::PONG);
        assert_eq!(f.session, 8);
        assert_eq!(r.skipped(), (first_len - 5) as u64);
    }

    #[test]
    fn aligning_gives_up_on_pure_garbage() {
        // 프레임이 하나도 없는 쓰레기 — 영원히 돌지 않고 오류로 끝난다.
        let garbage = vec![0u8; 300 * 1024];
        let mut r = FrameReader::new(&garbage[..]);
        assert!(r.read_frame().is_err());
    }

    #[test]
    fn every_msg_type_is_known() {
        // 정렬 탐색이 새 메시지 종류를 걸러 버리지 않도록 전부 등록돼 있어야 한다.
        for t in [
            msg::HELLO,
            msg::HELLO_ACK,
            msg::TCP_OPEN,
            msg::TCP_OPEN_OK,
            msg::TCP_OPEN_FAIL,
            msg::TCP_DATA,
            msg::TCP_CLOSE,
            msg::TCP_WINDOW,
            msg::UDP_OPEN,
            msg::UDP_DGRAM,
            msg::PING,
            msg::PONG,
            msg::APK_OFFER,
            msg::APK_CHUNK,
            msg::APK_DONE,
        ] {
            assert!(is_msg_type(t), "메시지 종류 {t:#04x} 가 정렬 탐색에 없습니다");
        }
    }

    #[test]
    fn max_payload_frame_roundtrip() {
        // 32KB 한 프레임이 그대로 인코딩·디코딩된다(u16 길이 필드 범위 안).
        let payload: Vec<u8> = (0..MAX_PAYLOAD).map(|i| (i % 251) as u8).collect();
        let f = Frame::new(msg::TCP_DATA, 42, &payload);
        let mut buf = Vec::new();
        f.encode(&mut buf);
        assert_eq!(buf.len(), HEADER_LEN + MAX_PAYLOAD + TRAILER_LEN);
        let back = decode(&buf).unwrap();
        assert_eq!(back.payload, payload);

        // 스트림 리더로도 같은 크기가 온전히 나온다.
        let mut r = FrameReader::new(&buf[..]);
        let g = r.read_frame().unwrap().unwrap();
        assert_eq!(g.payload.len(), MAX_PAYLOAD);
        assert_eq!(g.payload, payload);
    }

    #[test]
    fn length_just_over_max_is_rejected() {
        // MAX_PAYLOAD + 1 은 프레임 경계를 믿을 수 없으므로 거부한다.
        let mut buf = vec![msg::TCP_DATA, 0];
        buf.extend_from_slice(&((MAX_PAYLOAD + 1) as u16).to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.resize(HEADER_LEN + MAX_PAYLOAD + 1 + TRAILER_LEN, 0);
        assert_eq!(decode(&buf), Err(FrameError::BadLength));
    }

    #[test]
    fn hello_payload_carries_proto_version() {
        let p = hello_payload(ROLE_CLIENT);
        assert_eq!(p[0], PROTO_VER);
        assert_eq!(p[1], ROLE_CLIENT);
    }

    #[test]
    fn hello_payload_carries_app_version_for_new_peers() {
        let p = hello_payload(ROLE_SERVER);
        // 앞 2바이트는 v1.0.x 와 같은 자리 — 구버전 폰이 그대로 읽는다.
        assert_eq!(&p[..2], &[PROTO_VER, ROLE_SERVER]);
        assert_eq!(parse_app_ver(&p), crate::VERSION);
        // 앱 버전이 없는 구버전(2바이트) HELLO 는 0(모름).
        assert_eq!(parse_app_ver(&[PROTO_VER, ROLE_SERVER]), 0);
        assert_eq!(parse_app_ver(&[]), 0);
    }

    #[test]
    fn apk_payloads_roundtrip() {
        let total = 5_234_567u64;
        let offer = apk_offer_payload(2_00_04, total);
        assert_eq!(offer.len(), 12);
        assert_eq!(parse_apk_offer(&offer), Some((2_00_04, total)));
        assert_eq!(parse_apk_offer(&offer[..11]), None);

        let done = apk_done_payload(total, 0xDEAD_BEEF);
        assert_eq!(done.len(), 12);
        assert_eq!(parse_apk_done(&done), Some((total, 0xDEAD_BEEF)));
        assert_eq!(parse_apk_done(&[0u8; 8]), None);

        // 프레임으로 실어도 그대로다(세션 = 전송 번호).
        let f = Frame::new(msg::APK_OFFER, 7, &offer);
        let mut buf = Vec::new();
        f.encode(&mut buf);
        let back = decode(&buf).unwrap();
        assert_eq!(back.typ, msg::APK_OFFER);
        assert_eq!(back.session, 7);
        assert_eq!(parse_apk_offer(&back.payload), Some((2_00_04, total)));
    }

    #[test]
    fn window_payload_roundtrip() {
        let f = Frame::new(msg::TCP_WINDOW, 12, &window_payload(32 * 1024));
        let mut buf = Vec::new();
        f.encode(&mut buf);
        let back = decode(&buf).unwrap();
        assert_eq!(back.typ, msg::TCP_WINDOW);
        assert_eq!(parse_window(&back.payload), Some(32 * 1024));
        assert_eq!(parse_window(&[]), None);
        assert_eq!(parse_window(&[0, 0, 1]), None);
        assert_eq!(parse_window(&u32::MAX.to_be_bytes()), Some(u32::MAX));
    }

    #[test]
    fn protocol_versions_are_ordered() {
        // 각 기능은 자기 판과 비교해 켠다 — 판이 올라가도 옛 상대가 그 기능을 잃지 않는다.
        assert!(PROTO_VER > FRAME_VER_32K);
        assert!(PROTO_VER > FLOW_VER);
        assert_eq!(FRAME_VER_32K, 2);
        assert_eq!(FLOW_VER, 3, "v2.0.2 상대도 흐름 제어를 쓴다");
        // v2.0.3: 앱(APK) 전송 판.
        assert_eq!(PROTO_VER, 4);
        assert_eq!(APK_VER, 4);
    }
}
