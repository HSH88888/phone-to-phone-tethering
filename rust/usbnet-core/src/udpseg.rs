//! UDP 데이터그램 파싱/생성과 의사 헤더 체크섬.

use crate::ipv4::checksum_parts;

pub const HDR_LEN: usize = 8;

#[derive(Clone, Copy, Debug)]
pub struct Datagram<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

pub fn parse(payload: &[u8]) -> Option<Datagram<'_>> {
    if payload.len() < HDR_LEN {
        return None;
    }
    let len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    if len < HDR_LEN || len > payload.len() {
        return None;
    }
    Some(Datagram {
        src_port: u16::from_be_bytes([payload[0], payload[1]]),
        dst_port: u16::from_be_bytes([payload[2], payload[3]]),
        payload: &payload[HDR_LEN..len],
    })
}

fn pseudo_header(src: [u8; 4], dst: [u8; 4], len: usize) -> [u8; 12] {
    let mut p = [0u8; 12];
    p[0..4].copy_from_slice(&src);
    p[4..8].copy_from_slice(&dst);
    p[8] = 0;
    p[9] = crate::ipv4::PROTO_UDP;
    p[10..12].copy_from_slice(&(len as u16).to_be_bytes());
    p
}

/// IPv4 에서 계산 결과가 0 이면 0xFFFF 로 보낸다(0 은 "체크섬 없음"을 뜻한다).
pub fn checksum(src: [u8; 4], dst: [u8; 4], datagram: &[u8]) -> u16 {
    let pseudo = pseudo_header(src, dst, datagram.len());
    let sum = checksum_parts(&[&pseudo, datagram]);
    if sum == 0 {
        0xFFFF
    } else {
        sum
    }
}

pub fn verify(src: [u8; 4], dst: [u8; 4], datagram: &[u8]) -> bool {
    if datagram.len() < HDR_LEN {
        return false;
    }
    let field = u16::from_be_bytes([datagram[6], datagram[7]]);
    if field == 0 {
        return true; // IPv4 에서 UDP 체크섬은 선택 사항
    }
    let pseudo = pseudo_header(src, dst, datagram.len());
    checksum_parts(&[&pseudo, datagram]) == 0
}

pub fn build(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut Vec<u8>,
) {
    out.clear();
    out.reserve(HDR_LEN + payload.len());
    let len = (HDR_LEN + payload.len()) as u16;
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(payload);
    let sum = checksum(src, dst, &out[..]);
    out[6] = (sum >> 8) as u8;
    out[7] = sum as u8;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_dns_like() {
        let src = [10u8, 66, 0, 2];
        let dst = [8u8, 8, 8, 8];
        let mut d = Vec::new();
        build(src, dst, 5353, 53, &[0x12, 0x34, 0x01, 0x00], &mut d);
        assert!(verify(src, dst, &d));
        let parsed = parse(&d).expect("parse");
        assert_eq!(parsed.src_port, 5353);
        assert_eq!(parsed.dst_port, 53);
        assert_eq!(parsed.payload, &[0x12, 0x34, 0x01, 0x00]);
    }

    #[test]
    fn checksum_is_nonzero_and_corruption_detected() {
        let mut d = Vec::new();
        build([1, 1, 1, 1], [2, 2, 2, 2], 7, 9, b"abc", &mut d);
        let field = u16::from_be_bytes([d[6], d[7]]);
        assert_ne!(field, 0);
        assert!(verify([1, 1, 1, 1], [2, 2, 2, 2], &d));
        d[8] ^= 0x20;
        assert!(!verify([1, 1, 1, 1], [2, 2, 2, 2], &d));
    }

    #[test]
    fn zero_checksum_accepted() {
        let mut d = vec![0u8; 8 + 3];
        d[4] = 0;
        d[5] = 11;
        assert!(verify([1, 1, 1, 1], [2, 2, 2, 2], &d));
    }
}
