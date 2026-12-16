//! CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, 반사 없음, xorout 없음) — 프레임 검출용.
//! CRC-32 (IEEE 802.3, 반사, poly 0xEDB88320) — 앱(APK) 전송이 끝난 뒤 파일 전체 확인용.
//!
//! USB 파이프에서 바이트가 깨지면 프레임 전체를 버리도록 검출에만 쓴다.

const fn make_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = (i as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static TABLE: [u16; 256] = make_table();

pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc = (crc << 8) ^ TABLE[(((crc >> 8) as u8) ^ b) as usize];
    }
    crc
}

/// 여러 조각을 이어 붙인 것처럼 계산한다(프레임 헤더 + 페이로드).
pub fn crc16_parts(parts: &[&[u8]]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for part in parts {
        for &b in *part {
            crc = (crc << 8) ^ TABLE[(((crc >> 8) as u8) ^ b) as usize];
        }
    }
    crc
}

// --- CRC-32 (APK 전송 확인) ---------------------------------------------

const fn make_table32() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static TABLE32: [u32; 256] = make_table32();

/// 조각조각 이어서 계산할 때의 시작값.
pub const CRC32_INIT: u32 = 0xFFFF_FFFF;

/// 이어 붙여 계산한다(파일을 32KB 씩 읽으며 넘겨도 된다). 끝은 [`crc32_final`].
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = crc;
    for &b in data {
        c = (c >> 8) ^ TABLE32[((c ^ b as u32) & 0xFF) as usize];
    }
    c
}

/// 이어서 계산한 값을 표준 CRC-32 값으로 마무리한다.
pub fn crc32_final(crc: u32) -> u32 {
    !crc
}

/// 한 덩어리의 CRC-32.
pub fn crc32(data: &[u8]) -> u32 {
    crc32_final(crc32_update(CRC32_INIT, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_value() {
        // CRC-16/CCITT-FALSE 표준 검사값.
        assert_eq!(crc16(b"123456789"), 0x29B1);
    }

    #[test]
    fn empty_and_single() {
        assert_eq!(crc16(b""), 0xFFFF);
        assert_eq!(crc16(b"\x00"), 0xE1F0);
    }

    #[test]
    fn parts_match_joined() {
        let joined = b"RustUsbNet-pure-rust-tunnel";
        let (a, b) = joined.split_at(9);
        assert_eq!(crc16(joined), crc16_parts(&[a, b]));
    }

    #[test]
    fn detects_single_bit_flip() {
        let mut data = b"hello usb tunnel".to_vec();
        let before = crc16(&data);
        data[3] ^= 0x01;
        assert_ne!(before, crc16(&data));
    }

    #[test]
    fn crc32_check_value() {
        // CRC-32(IEEE) 표준 검사값.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0x0000_0000);
    }

    #[test]
    fn crc32_matches_when_fed_in_pieces() {
        // APK 를 32KB 씩 나눠 보내며 계산하므로, 조각 계산이 한 번에 계산한 값과 같아야 한다.
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let whole = crc32(&data);
        let mut crc = CRC32_INIT;
        for chunk in data.chunks(32 * 1024) {
            crc = crc32_update(crc, chunk);
        }
        assert_eq!(crc32_final(crc), whole);

        let mut flipped = data.clone();
        flipped[70_000] ^= 0x80;
        assert_ne!(crc32(&flipped), whole, "1비트가 바뀌면 CRC32 가 달라져야 한다");
    }
}
