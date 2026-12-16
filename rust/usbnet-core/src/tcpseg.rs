//! TCP 세그먼트 헤더 파싱/생성과 의사 헤더(pseudo header) 체크섬.

use crate::ipv4::checksum_parts;

pub const HDR_LEN: usize = 20;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;
pub const URG: u8 = 0x20;

#[derive(Clone, Copy, Debug)]
pub struct Segment<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub payload: &'a [u8],
}

pub fn parse(payload: &[u8]) -> Option<Segment<'_>> {
    if payload.len() < HDR_LEN {
        return None;
    }
    let data_off = ((payload[12] >> 4) as usize) * 4;
    if data_off < HDR_LEN || payload.len() < data_off {
        return None;
    }
    Some(Segment {
        src_port: u16::from_be_bytes([payload[0], payload[1]]),
        dst_port: u16::from_be_bytes([payload[2], payload[3]]),
        seq: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        ack: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
        flags: payload[13],
        window: u16::from_be_bytes([payload[14], payload[15]]),
        payload: &payload[data_off..],
    })
}

fn pseudo_header(src: [u8; 4], dst: [u8; 4], len: usize) -> [u8; 12] {
    let mut p = [0u8; 12];
    p[0..4].copy_from_slice(&src);
    p[4..8].copy_from_slice(&dst);
    p[8] = 0;
    p[9] = crate::ipv4::PROTO_TCP;
    p[10..12].copy_from_slice(&(len as u16).to_be_bytes());
    p
}

pub fn checksum(src: [u8; 4], dst: [u8; 4], segment: &[u8]) -> u16 {
    let pseudo = pseudo_header(src, dst, segment.len());
    checksum_parts(&[&pseudo, segment])
}

/// 수신 세그먼트의 체크섬을 검증한다.
pub fn verify(src: [u8; 4], dst: [u8; 4], segment: &[u8]) -> bool {
    if segment.len() < HDR_LEN {
        return false;
    }
    checksum(src, dst, segment) == 0
}

#[allow(clippy::too_many_arguments)]
pub fn build(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
    out: &mut Vec<u8>,
) {
    out.clear();
    out.reserve(HDR_LEN + payload.len());
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ack.to_be_bytes());
    out.push(0x50); // data offset 5 (20바이트), 예약 0
    out.push(flags);
    out.extend_from_slice(&window.to_be_bytes());
    out.extend_from_slice(&[0, 0]); // 체크섬 자리
    out.extend_from_slice(&[0, 0]); // urgent pointer
    out.extend_from_slice(payload);
    let sum = checksum(src, dst, &out[..]);
    out[16] = (sum >> 8) as u8;
    out[17] = sum as u8;
}

/// SYN+ACK 처럼 TCP 옵션(MSS)이 붙은 24바이트 헤더 세그먼트를 만든다.
#[allow(clippy::too_many_arguments)]
pub fn build_syn_mss(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: u16,
    out: &mut Vec<u8>,
) {
    out.clear();
    out.reserve(HDR_LEN + 4);
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ack.to_be_bytes());
    out.push(0x60); // data offset 6 (24바이트)
    out.push(flags);
    out.extend_from_slice(&window.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&[0, 0]);
    // MSS 옵션: kind=2, len=4, mss
    out.push(2);
    out.push(4);
    out.extend_from_slice(&mss.to_be_bytes());
    let sum = checksum(src, dst, &out[..]);
    out[16] = (sum >> 8) as u8;
    out[17] = sum as u8;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_parse_and_checksum() {
        let src = [10u8, 66, 0, 2];
        let dst = [93u8, 184, 216, 34];
        let mut seg = Vec::new();
        build(src, dst, 40000, 443, 0x11223344, 0x55667788, PSH | ACK, 65535, b"GET / HTTP/1.1", &mut seg);
        assert!(verify(src, dst, &seg));
        let s = parse(&seg).expect("parse");
        assert_eq!(s.src_port, 40000);
        assert_eq!(s.dst_port, 443);
        assert_eq!(s.seq, 0x11223344);
        assert_eq!(s.ack, 0x55667788);
        assert_eq!(s.flags, PSH | ACK);
        assert_eq!(s.payload, b"GET / HTTP/1.1");
    }

    #[test]
    fn syn_with_mss_option_is_parsed() {
        let mut seg = Vec::new();
        build_syn_mss([1, 2, 3, 4], [5, 6, 7, 8], 80, 5000, 100, 200, SYN | ACK, 65535, 1460, &mut seg);
        assert_eq!(seg.len(), 24);
        assert_eq!(seg[12] >> 4, 6);
        assert!(verify([1, 2, 3, 4], [5, 6, 7, 8], &seg));
        let s = parse(&seg).expect("parse");
        assert_eq!(s.flags, SYN | ACK);
        assert_eq!(s.seq, 100);
        assert_eq!(s.ack, 200);
        assert!(s.payload.is_empty());
        assert_eq!(&seg[20..24], &[2, 4, 0x05, 0xB4]);
    }

    #[test]
    fn odd_payload_checksum_is_valid() {
        let mut seg = Vec::new();
        build([1, 2, 3, 4], [5, 6, 7, 8], 1, 2, 3, 4, ACK, 1000, b"odd", &mut seg);
        assert!(verify([1, 2, 3, 4], [5, 6, 7, 8], &seg));
        assert!(!verify([1, 2, 3, 4], [5, 6, 7, 9], &seg));
    }

    #[test]
    fn empty_payload_syn() {
        let mut seg = Vec::new();
        build([1, 1, 1, 1], [2, 2, 2, 2], 1234, 80, 77, 0, SYN, 64240, &[], &mut seg);
        assert_eq!(seg.len(), HDR_LEN);
        assert_eq!(parse(&seg).unwrap().flags, SYN);
        assert!(verify([1, 1, 1, 1], [2, 2, 2, 2], &seg));
    }
}
