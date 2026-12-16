//! UI 가 폴링하는 실시간 수치(RX/TX 바이트, 활성 연결 수, RTT, 링크 상태).

use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};

pub const LINK_DOWN: u8 = 0;
pub const LINK_UP: u8 = 1;
pub const LINK_ERROR: u8 = 2;

#[derive(Default)]
pub struct Stats {
    /// USB 파이프에서 받은 바이트(프레임 포함)
    pub link_rx: AtomicU64,
    /// USB 파이프로 보낸 바이트
    pub link_tx: AtomicU64,
    /// TUN 에서 올라온 IP 패킷 수
    pub tun_rx_pkts: AtomicU64,
    /// TUN 으로 내려간 IP 패킷 수
    pub tun_tx_pkts: AtomicU64,
    /// 열려 있는 TCP/UDP 흐름 수
    pub conns: AtomicI32,
    /// 마지막 PING/PONG 왕복 시간(ms)
    pub rtt_ms: AtomicU32,
    pub link: AtomicU8,
    /// 상대 폰의 역할(0=서버, 1=클라이언트, 255=모름)
    pub peer_role: AtomicU8,
    /// 상대가 알려 준 프레임 형식 판(HELLO 첫 바이트, 0 = 아직 모름)
    pub peer_ver: AtomicU8,
    /// 상대 폰의 앱 버전(HELLO 로 받은 `2_00_02` 같은 값, 0 = 구버전/모름)
    pub peer_app_ver: AtomicU32,
    pub tcp_open: AtomicU64,
    pub udp_open: AtomicU64,
    /// 열지 못한 연결
    pub failed: AtomicU64,
    /// TCP 흐름 제어로 송신을 잠시 멈춘 횟수(크레딧 소진 → 재개)
    pub flow_stalls: AtomicU64,
    /// QUIC(UDP 443) 으로 와서 막은 데이터그램 수
    pub udp_blocked: AtomicU64,
    /// MTU 를 넘어 버린 UDP 데이터그램 수
    pub udp_oversized: AtomicU64,
}

impl Stats {
    pub fn new() -> Self {
        let s = Stats::default();
        s.peer_role.store(255, Ordering::Relaxed);
        s
    }

    pub fn add_link_rx(&self, n: usize) {
        self.link_rx.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn add_link_tx(&self, n: usize) {
        self.link_tx.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            link_rx: self.link_rx.load(Ordering::Relaxed),
            link_tx: self.link_tx.load(Ordering::Relaxed),
            tun_rx_pkts: self.tun_rx_pkts.load(Ordering::Relaxed),
            tun_tx_pkts: self.tun_tx_pkts.load(Ordering::Relaxed),
            conns: self.conns.load(Ordering::Relaxed),
            rtt_ms: self.rtt_ms.load(Ordering::Relaxed),
            link: self.link.load(Ordering::Relaxed),
            peer_role: self.peer_role.load(Ordering::Relaxed),
            peer_ver: self.peer_ver.load(Ordering::Relaxed),
            peer_app_ver: self.peer_app_ver.load(Ordering::Relaxed),
            tcp_open: self.tcp_open.load(Ordering::Relaxed),
            udp_open: self.udp_open.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            flow_stalls: self.flow_stalls.load(Ordering::Relaxed),
            udp_blocked: self.udp_blocked.load(Ordering::Relaxed),
            udp_oversized: self.udp_oversized.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub link_rx: u64,
    pub link_tx: u64,
    pub tun_rx_pkts: u64,
    pub tun_tx_pkts: u64,
    pub conns: i32,
    pub rtt_ms: u32,
    pub link: u8,
    pub peer_role: u8,
    pub peer_ver: u8,
    pub peer_app_ver: u32,
    pub tcp_open: u64,
    pub udp_open: u64,
    pub failed: u64,
    pub flow_stalls: u64,
    pub udp_blocked: u64,
    pub udp_oversized: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate() {
        let s = Stats::new();
        s.add_link_rx(100);
        s.add_link_rx(23);
        s.add_link_tx(7);
        s.conns.store(3, Ordering::Relaxed);
        let snap = s.snapshot();
        assert_eq!(snap.link_rx, 123);
        assert_eq!(snap.link_tx, 7);
        assert_eq!(snap.conns, 3);
        assert_eq!(snap.peer_role, 255);
        assert_eq!(snap.peer_ver, 0);
        assert_eq!(snap.peer_app_ver, 0, "모르면 0 — 구버전/미확인");
        assert_eq!(snap.flow_stalls, 0);
        assert_eq!(snap.udp_blocked, 0);
        assert_eq!(snap.udp_oversized, 0);
    }

    #[test]
    fn peer_app_version_is_recorded_and_cleared() {
        let s = Stats::new();
        s.peer_app_ver.store(crate::VERSION, Ordering::Relaxed);
        assert_eq!(s.snapshot().peer_app_ver, crate::VERSION);
        // 구버전 상대가 이으면 0 으로 되돌아간다(HELLO 마다 갱신).
        s.peer_app_ver.store(0, Ordering::Relaxed);
        assert_eq!(s.snapshot().peer_app_ver, 0);
    }
}
