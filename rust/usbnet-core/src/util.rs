//! 시각/주소/난수 같은 작은 도구들. 외부 크레이트 없이 `std` 만 쓴다.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn fmt_ip(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

/// 로그용 `HH:MM:SS` (UTC 기준 경과가 아니라 현지 벽시계는 아니지만 순서를 보여 준다).
pub fn stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let t = secs % 86_400;
    format!("{:02}:{:02}:{:02}", t / 3_600, (t % 3_600) / 60, t % 60)
}

/// xorshift32 — 시퀀스 번호/세션 번호에만 쓰는 가벼운 난수.
pub struct Rng(u32);

impl Rng {
    pub fn new(seed: u32) -> Self {
        Rng(if seed == 0 { 0x9E37_79B9 } else { seed })
    }

    pub fn seeded() -> Self {
        let t = now_ms() as u32;
        Rng::new(t ^ 0x5F37_1A9D)
    }

    pub fn next_u32(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        x
    }

    pub fn next_u16(&mut self) -> u16 {
        (self.next_u32() >> 16) as u16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rng_is_deterministic_and_varies() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(42);
        let mut seen = Vec::new();
        for _ in 0..16 {
            let v = a.next_u32();
            assert_eq!(v, b.next_u32());
            seen.push(v);
        }
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 16);
    }

    #[test]
    fn fmt_ip_dotted() {
        assert_eq!(fmt_ip([10, 66, 0, 2]), "10.66.0.2");
    }
}
