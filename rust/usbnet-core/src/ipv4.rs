//! IPv4 헤더 파싱/생성과 16비트 1의 보수 체크섬.

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const HDR_LEN: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub tos: u8,
    pub id: u16,
    pub ttl: u8,
    pub proto: u8,
    pub src: [u8; 4],
    pub dst: [u8; 4],
}

#[derive(Clone, Copy, Debug)]
pub struct Packet<'a> {
    pub hdr: Header,
    pub payload: &'a [u8],
}

/// 16비트 1의 보수 합. 홀수 길이는 마지막 바이트를 상위 바이트로 본다.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// 헤더 + 페이로드를 조각으로 받아 체크섬을 계산한다(복사 없이).
pub fn checksum_parts(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd: Option<u8> = None;
    for part in parts {
        let mut i = 0;
        if let Some(hi) = odd.take() {
            if !part.is_empty() {
                sum += u16::from_be_bytes([hi, part[0]]) as u32;
                i = 1;
            } else {
                odd = Some(hi);
                continue;
            }
        }
        while i + 1 < part.len() {
            sum += u16::from_be_bytes([part[i], part[i + 1]]) as u32;
            i += 2;
        }
        if i < part.len() {
            odd = Some(part[i]);
        }
    }
    if let Some(hi) = odd {
        sum += (hi as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// 헤더 체크섬 검증. 체크섬 필드까지 포함해 합이 0이면 정상이다.
pub fn verify_header_checksum(hdr: &[u8]) -> bool {
    if hdr.len() < HDR_LEN {
        return false;
    }
    let ihl = ((hdr[0] & 0x0F) as usize) * 4;
    if ihl < HDR_LEN || hdr.len() < ihl {
        return false;
    }
    // 체크섬 필드(10..12)를 포함한 상태로 합이 0xFFFF 여야 한다.
    checksum(&hdr[..ihl]) == 0
}

pub fn parse(buf: &[u8]) -> Option<Packet<'_>> {
    if buf.len() < HDR_LEN || buf[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((buf[0] & 0x0F) as usize) * 4;
    if ihl < HDR_LEN || buf.len() < ihl {
        return None;
    }
    let total = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let end = if total == 0 || total > buf.len() {
        buf.len()
    } else {
        total
    };
    if end < ihl {
        return None;
    }
    // 단편화된 패킷은 다루지 않는다(첫 단편만 payload 가 온전하다).
    let frag = u16::from_be_bytes([buf[6], buf[7]]);
    if frag & 0x1FFF != 0 {
        return None;
    }
    Some(Packet {
        hdr: Header {
            tos: buf[1],
            id: u16::from_be_bytes([buf[4], buf[5]]),
            ttl: buf[8],
            proto: buf[9],
            src: [buf[12], buf[13], buf[14], buf[15]],
            dst: [buf[16], buf[17], buf[18], buf[19]],
        },
        payload: &buf[ihl..end],
    })
}

/// IPv4 + 프로토콜 페이로드를 만든다. DF 플래그를 세운다.
pub fn build(src: [u8; 4], dst: [u8; 4], proto: u8, ttl: u8, id: u16, payload: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(HDR_LEN + payload.len());
    let total = (HDR_LEN + payload.len()) as u16;
    out.push(0x45);
    out.push(0);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    out.push(ttl);
    out.push(proto);
    out.extend_from_slice(&[0, 0]); // 체크섬 자리
    out.extend_from_slice(&src);
    out.extend_from_slice(&dst);
    let sum = checksum(&out[..HDR_LEN]);
    out[10] = (sum >> 8) as u8;
    out[11] = sum as u8;
    out.extend_from_slice(payload);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_known_vector() {
        // RFC 1071 예제: 00 01 f2 03 f4 f5 f6 f7 -> 합 0xddf2, 체크섬 0x220d
        let data = [0x00u8, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), 0x220d);
    }

    #[test]
    fn odd_length_padding() {
        assert_eq!(checksum(&[0x01, 0x02, 0x03]), checksum(&[0x01, 0x02, 0x03, 0x00]));
        assert_eq!(checksum_parts(&[&[0x01], &[0x02, 0x03]]), checksum(&[0x01, 0x02, 0x03]));
        assert_eq!(checksum_parts(&[&[0x11, 0x22], &[], &[0x33]]), checksum(&[0x11, 0x22, 0x33]));
    }

    #[test]
    fn build_then_parse_roundtrip() {
        let mut buf = Vec::new();
        build([10, 66, 0, 2], [8, 8, 8, 8], PROTO_UDP, 64, 7, b"payload!", &mut buf);
        assert_eq!(buf.len(), HDR_LEN + 8);
        assert!(verify_header_checksum(&buf));
        let p = parse(&buf).expect("parse");
        assert_eq!(p.hdr.src, [10, 66, 0, 2]);
        assert_eq!(p.hdr.dst, [8, 8, 8, 8]);
        assert_eq!(p.hdr.proto, PROTO_UDP);
        assert_eq!(p.payload, b"payload!");
    }

    #[test]
    fn corrupted_header_fails_checksum() {
        let mut buf = Vec::new();
        build([10, 66, 0, 2], [1, 1, 1, 1], PROTO_TCP, 64, 1, b"x", &mut buf);
        assert!(verify_header_checksum(&buf));
        buf[8] ^= 0x40;
        assert!(!verify_header_checksum(&buf));
    }

    #[test]
    fn rejects_non_ipv4_and_short() {
        assert!(parse(&[0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(parse(&[0x45, 0]).is_none());
    }
}
