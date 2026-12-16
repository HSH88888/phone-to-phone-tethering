//! ICMP Echo 요청에 로컬에서 Echo 응답을 만든다.
//!
//! 인터넷을 받는 폰은 실제 인터넷으로 ICMP 를 내보낼 수 없으므로(비루팅 앱은
//! raw 소켓을 열 수 없다) `ping` 같은 도구에는 터널 자체가 살아 있다는 것만
//! 알려 주도록 즉시 응답한다.

use crate::ipv4::checksum;

pub const TYPE_ECHO_REPLY: u8 = 0;
pub const TYPE_ECHO_REQUEST: u8 = 8;
pub const TYPE_DEST_UNREACH: u8 = 3;
/// 목적지에 그 포트를 쓰는 프로세스가 없음(포트 도달 불가).
pub const CODE_PORT_UNREACH: u8 = 3;

pub fn is_echo_request(payload: &[u8]) -> bool {
    payload.len() >= 8 && payload[0] == TYPE_ECHO_REQUEST && payload[1] == 0
}

/// Echo 요청을 Echo 응답으로 바꾼다(타입 0, 체크섬 재계산).
pub fn echo_reply(request: &[u8]) -> Vec<u8> {
    let mut reply = request.to_vec();
    reply[0] = TYPE_ECHO_REPLY;
    reply[1] = 0;
    reply[2] = 0;
    reply[3] = 0;
    let sum = checksum(&reply);
    reply[2] = (sum >> 8) as u8;
    reply[3] = sum as u8;
    reply
}

/// Destination Unreachable / Port Unreachable (Type 3, Code 3) 메시지를 만든다.
///
/// `original` 은 **원래 IP 패킷 전체**다. 규격(RFC 792)대로 원래 IP 헤더 + 데이터 8바이트만
/// 싣는다. 앱은 이 응답을 받으면 그 주소·포트로의 UDP(QUIC) 를 포기하고 TCP 로 폴백한다.
pub fn port_unreachable(original: &[u8]) -> Vec<u8> {
    // 원래 헤더 길이(IHL)를 지켜 자른다 — 옵션이 붙은 헤더(20바이트 초과)도 깨지지 않게.
    let ihl = if original.is_empty() {
        20
    } else {
        (((original[0] & 0x0f) as usize) * 4).max(20)
    };
    let keep = original.len().min(ihl + 8);
    let mut msg = Vec::with_capacity(8 + keep);
    // type, code, checksum(0), unused(4바이트)
    msg.extend_from_slice(&[TYPE_DEST_UNREACH, CODE_PORT_UNREACH, 0, 0, 0, 0, 0, 0]);
    msg.extend_from_slice(&original[..keep]);
    let sum = checksum(&msg);
    msg[2] = (sum >> 8) as u8;
    msg[3] = sum as u8;
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn echo_request(id: u16, seq: u16) -> Vec<u8> {
        let mut p = vec![TYPE_ECHO_REQUEST, 0, 0, 0];
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(b"abcdefgh");
        let sum = checksum(&p);
        p[2] = (sum >> 8) as u8;
        p[3] = sum as u8;
        p
    }

    #[test]
    fn request_is_detected_and_answered() {
        let req = echo_request(0x1234, 1);
        assert!(is_echo_request(&req));
        let rep = echo_reply(&req);
        assert_eq!(rep[0], TYPE_ECHO_REPLY);
        assert_eq!(&rep[4..], &req[4..]);
        // 체크섬이 유효하다: 합이 0.
        assert_eq!(checksum(&rep), 0);
    }

    #[test]
    fn other_icmp_is_ignored() {
        assert!(!is_echo_request(&[0, 0, 0, 0, 0, 0, 0, 0]));
        assert!(!is_echo_request(&[8, 1, 0, 0, 0, 0, 0, 0]));
    }

    #[test]
    fn port_unreachable_carries_original_header_and_checksum() {
        // 원래 패킷: IPv4 20바이트 + UDP 헤더 8바이트 + 본문 — 앞 28바이트가 ICMP 에 실린다.
        let mut original = vec![0x45, 0, 0, 40, 0, 1, 0, 0, 64, 17, 0, 0, 10, 66, 0, 2, 142, 250, 221, 1];
        original.extend_from_slice(&[0xC3, 0x50, 0x01, 0xBB, 0, 12, 0, 0]);
        original.extend_from_slice(b"quic-initial");
        let m = port_unreachable(&original);
        assert_eq!(m[0], TYPE_DEST_UNREACH);
        assert_eq!(m[1], CODE_PORT_UNREACH);
        assert_eq!(&m[8..], &original[..28], "IP 헤더 + 8바이트만 실어야 한다");
        assert_eq!(checksum(&m), 0, "체크섬이 유효해야 한다");
    }

    #[test]
    fn port_unreachable_handles_short_and_empty_input() {
        assert_eq!(port_unreachable(&[0x45]).len(), 9);
        assert_eq!(port_unreachable(&[]).len(), 8);
        assert_eq!(checksum(&port_unreachable(&[])), 0);
        // 옵션이 붙은 헤더(IHL 6 = 24바이트)는 24+8=32바이트까지 싣는다.
        let mut original = vec![0x46; 24];
        original.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(port_unreachable(&original).len(), 8 + 32);
    }
}
