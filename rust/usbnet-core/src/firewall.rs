//! 데이터 차단 판단 규칙과 일일 한도 계산 — 순수 로직.
//!
//! 안드로이드 쪽(`UsbNetService`)이 이 규칙을 JNI 로 불러 VPN 모드를 정하고, 화면은
//! 그 결과만 보여 준다. 규칙이 한 곳에만 있으므로 테스트로 고정할 수 있다.
//!
//! 판단 순서(위가 먼저):
//! 1. **USB 인터넷 받기(클라이언트) 중**이면 무조건 USB 터널 — 차단 VPN 이 USB 터널을
//!    빼앗으면 인터넷이 끊긴다.
//! 2. 차단 스위치가 꺼져 있으면 터널 없음.
//! 3. 허용 앱이 하나도 없으면 터널 없음 — 아무것도 허용하지 않은 채 0.0.0.0/0 을
//!    블랙홀로 덮으면 전화가 먹통이 된다.
//! 4. **USB 인터넷 주기(서버) 중**이면 차단 VPN 을 내린다 — 주는 폰은 중계를 `std::net`
//!    으로 하므로 VPN 이 필요 없고, 차단 VPN(특히 한도 초과로 0.0.0.0/0 을 덮은 것)이
//!    켜진 채 남아 있으면 USB 인터넷 공유와 간섭한다. 사유는 `USB 주는 중` 으로 남기고,
//!    `stopUsb` 뒤 `reapply` 가 부르면 5번 규칙으로 자동 복원된다.
//! 5. 회선별: 연결 없음 → 없음, 와이파이 → 없음(자동 해제, `와이파이에서는 멈추기` 가
//!    꺼져 있으면 블랙홀), 모바일(또는 기타) → 블랙홀.
//!    모바일에서 오늘 한도를 넘었으면 사유만 `한도 초과` 로 남긴다(결과는 같은 블랙홀).

/// 현재 인터넷 회선 종류. 값은 Java `Networks.KIND_*` 와 같아야 한다.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkKind {
    None = 0,
    Wifi = 1,
    Cellular = 2,
    Other = 3,
}

impl NetworkKind {
    pub fn from_i32(v: i32) -> NetworkKind {
        match v {
            1 => NetworkKind::Wifi,
            2 => NetworkKind::Cellular,
            3 => NetworkKind::Other,
            _ => NetworkKind::None,
        }
    }
}

/// USB 인터넷 세션 상태. 값은 Java `UsbNetService.SESSION_*` 와 같다.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Session {
    Idle = 0,
    UsbServer = 1,
    UsbClient = 2,
}

impl Session {
    pub fn from_i32(v: i32) -> Session {
        match v {
            1 => Session::UsbServer,
            2 => Session::UsbClient,
            _ => Session::Idle,
        }
    }
}

/// VPN 이 지금 무엇으로 열려 있어야 하는가.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tunnel {
    None = 0,
    /// USB-C 터널(인터넷 받기) — TUN 패킷이 Rust TCP/UDP 스택으로 간다.
    Usb = 1,
    /// 블랙홀 차단 — 허용 앱만 VPN 밖에서 통신하고 나머지 패킷은 버려진다.
    Blackhole = 2,
}

impl Tunnel {
    pub fn from_i32(v: i32) -> Tunnel {
        match v {
            1 => Tunnel::Usb,
            2 => Tunnel::Blackhole,
            _ => Tunnel::None,
        }
    }
}

/// 판단 사유 — 화면 문구와 로그에 쓴다. 값은 Java `Guard.Reason` 과 같다.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Idle = 0,
    UsbClient = 1,
    Disabled = 2,
    NoAllowlist = 3,
    NoNetwork = 4,
    Wifi = 5,
    BlockCellular = 6,
    BlockCap = 7,
    BlockOther = 8,
    /// USB 인터넷 주는 중 — 차단 VPN 을 USB 가 끝날 때까지 미룬다.
    UsbServer = 9,
    /// 와이파이까지 차단 — 사용자가 `와이파이에서는 멈추기` 를 꺼 두었을 때.
    BlockWifi = 10,
}

impl Reason {
    pub fn from_i32(v: i32) -> Reason {
        match v {
            1 => Reason::UsbClient,
            2 => Reason::Disabled,
            3 => Reason::NoAllowlist,
            4 => Reason::NoNetwork,
            5 => Reason::Wifi,
            6 => Reason::BlockCellular,
            7 => Reason::BlockCap,
            8 => Reason::BlockOther,
            9 => Reason::UsbServer,
            10 => Reason::BlockWifi,
            _ => Reason::Idle,
        }
    }
}

/// 판단에 필요한 입력 한 벌.
#[derive(Clone, Copy, Debug)]
pub struct Input {
    pub session: Session,
    pub kind: NetworkKind,
    pub enabled: bool,
    pub cap_exceeded: bool,
    /// VPN 에서 빼 줄 패키지 수(사용자가 고른 앱 + 설치된 필수 시스템 서비스).
    pub allowlist: usize,
    /// `와이파이에서는 멈추기`(기본 켜짐). 켜져 있으면 와이파이에서 차단 VPN 을 내린다.
    pub pause_on_wifi: bool,
}

impl Default for Input {
    fn default() -> Input {
        Input {
            session: Session::Idle,
            kind: NetworkKind::None,
            enabled: false,
            cap_exceeded: false,
            allowlist: 0,
            pause_on_wifi: true,
        }
    }
}

/// 지금 열려 있어야 할 VPN 과 그 사유.
pub fn decide(input: &Input) -> (Tunnel, Reason) {
    if input.session == Session::UsbClient {
        return (Tunnel::Usb, Reason::UsbClient);
    }
    if !input.enabled {
        return (Tunnel::None, Reason::Disabled);
    }
    if input.allowlist == 0 {
        return (Tunnel::None, Reason::NoAllowlist);
    }
    if input.session == Session::UsbServer {
        // 주는 폰은 이 VPN 을 쓰지 않는다 — 차단 VPN 이 남아 있으면 공유에 간섭한다.
        return (Tunnel::None, Reason::UsbServer);
    }
    match input.kind {
        NetworkKind::None => (Tunnel::None, Reason::NoNetwork),
        // 와이파이에서는 멈추기가 켜져 있으면 차단 VPN 을 내린다(기본). 꺼 두었으면
        // 와이파이에서도 모바일과 같이 막는다 — 사유만 `와이파이까지 차단` 으로 남긴다.
        NetworkKind::Wifi => {
            if input.pause_on_wifi {
                (Tunnel::None, Reason::Wifi)
            } else {
                (Tunnel::Blackhole, Reason::BlockWifi)
            }
        }
        NetworkKind::Cellular => {
            if input.cap_exceeded {
                (Tunnel::Blackhole, Reason::BlockCap)
            } else {
                (Tunnel::Blackhole, Reason::BlockCellular)
            }
        }
        NetworkKind::Other => (Tunnel::Blackhole, Reason::BlockOther),
    }
}

/// JNI 한 번에 돌려주려고 터널(하위 8비트)과 사유(그 위 8비트)를 한 정수로 묶는다.
pub fn pack(tunnel: Tunnel, reason: Reason) -> i32 {
    ((tunnel as i32) & 0xFF) | (((reason as i32) & 0xFF) << 8)
}

/// [`pack`] 의 반대.
pub fn unpack(v: i32) -> (Tunnel, Reason) {
    (Tunnel::from_i32(v & 0xFF), Reason::from_i32((v >> 8) & 0xFF))
}

// --- 한도 -----------------------------------------------------------------

/// 한도 단계. 값은 Java `Guard.LEVEL_*` 와 같다.
pub const LEVEL_UNSET: i32 = 0;
pub const LEVEL_OK: i32 = 1;
pub const LEVEL_WARNING: i32 = 2;
pub const LEVEL_CRITICAL: i32 = 3;
pub const LEVEL_EXCEEDED: i32 = 4;

/// 한도 기준 — 한 달(기본) 또는 하루. 값은 Java `Guard.PERIOD_*` 와 같다.
///
/// 기준은 **어느 구간의 사용량을 한도와 비교하는가**만 정한다(한 달이면 이번 달 1일부터,
/// 하루면 오늘 0시부터). 비교·차단 규칙(`cap_level`, `cap_exceeded`, `decide`)은 같다.
/// 구간 사용량을 읽는 일은 안드로이드 `NetworkStatsManager` 몫이라 자바가 맡고,
/// 코어는 넘어온 값으로 판단한다.
pub const CAP_PERIOD_MONTHLY: u8 = 0;
pub const CAP_PERIOD_DAILY: u8 = 1;

/// 정수 하나(자바에서 온 값)를 한도 기준으로 — 1 이 아니면 한 달 기준(기본값).
pub fn cap_period(v: i32) -> u8 {
    if v == CAP_PERIOD_DAILY as i32 {
        CAP_PERIOD_DAILY
    } else {
        CAP_PERIOD_MONTHLY
    }
}

/// 사용량과 한도로 단계를 정한다. 한도 0 은 "한도 없음"이다.
///
/// 경계는 화면 안내와 같다 — 70% 주의, 90% 거의 다 씀, 100% 초과.
pub fn cap_level(used: u64, limit: u64) -> i32 {
    if limit == 0 {
        return LEVEL_UNSET;
    }
    let p = percent_x100(used, limit);
    if p >= 10_000 {
        LEVEL_EXCEEDED
    } else if p >= 9_000 {
        LEVEL_CRITICAL
    } else if p >= 7_000 {
        LEVEL_WARNING
    } else {
        LEVEL_OK
    }
}

/// 사용률(%). 소수 첫째 자리까지 정수로 — 100 = 10.0%.
fn percent_x100(used: u64, limit: u64) -> u128 {
    if limit == 0 {
        return 0;
    }
    (used as u128) * 10_000 / (limit as u128)
}

/// 사용률을 사람이 보는 %(소수 한 자리)로. 한도 0 이면 0.0.
pub fn cap_percent(used: u64, limit: u64) -> f64 {
    percent_x100(used, limit) as f64 / 100.0
}

/// 남은 양(한도를 넘었으면 0).
pub fn cap_remaining(used: u64, limit: u64) -> u64 {
    limit.saturating_sub(used)
}

/// 한도를 넘었는가. 한도 0(한도 없음)은 절대 넘지 않은 것으로 본다.
pub fn cap_exceeded(used: u64, limit: u64) -> bool {
    limit > 0 && used >= limit
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(kind: NetworkKind, enabled: bool, allowlist: usize) -> Input {
        Input {
            session: Session::Idle,
            kind,
            enabled,
            cap_exceeded: false,
            allowlist,
            pause_on_wifi: true,
        }
    }

    #[test]
    fn usb_client_tunnel_wins_over_everything() {
        let mut i = input(NetworkKind::Cellular, true, 3);
        i.session = Session::UsbClient;
        i.cap_exceeded = true;
        assert_eq!(decide(&i), (Tunnel::Usb, Reason::UsbClient));
    }

    #[test]
    fn disabled_means_no_tunnel() {
        assert_eq!(
            decide(&input(NetworkKind::Cellular, false, 3)),
            (Tunnel::None, Reason::Disabled)
        );
    }

    #[test]
    fn empty_allowlist_never_blocks() {
        // 허용 앱 0개로 0.0.0.0/0 을 덮으면 전화가 먹통이 된다.
        assert_eq!(
            decide(&input(NetworkKind::Cellular, true, 0)),
            (Tunnel::None, Reason::NoAllowlist)
        );
    }

    #[test]
    fn wifi_releases_the_tunnel() {
        assert_eq!(
            decide(&input(NetworkKind::Wifi, true, 2)),
            (Tunnel::None, Reason::Wifi)
        );
    }

    #[test]
    fn wifi_blocks_too_when_pause_on_wifi_is_off() {
        // `와이파이에서는 멈추기` 를 끄면 와이파이에서도 막는다(사유는 따로).
        let mut i = input(NetworkKind::Wifi, true, 2);
        i.pause_on_wifi = false;
        assert_eq!(decide(&i), (Tunnel::Blackhole, Reason::BlockWifi));
        // 기본값(켜짐)은 그대로 와이파이에서 내린다.
        assert_eq!(
            decide(&input(NetworkKind::Wifi, true, 2)),
            (Tunnel::None, Reason::Wifi)
        );
    }

    #[test]
    fn cellular_blocks_and_cap_is_a_reason_not_a_mode_change() {
        assert_eq!(
            decide(&input(NetworkKind::Cellular, true, 2)),
            (Tunnel::Blackhole, Reason::BlockCellular)
        );
        let mut i = input(NetworkKind::Cellular, true, 2);
        i.cap_exceeded = true;
        assert_eq!(decide(&i), (Tunnel::Blackhole, Reason::BlockCap));
    }

    #[test]
    fn other_transport_blocks_and_no_network_does_nothing() {
        assert_eq!(
            decide(&input(NetworkKind::Other, true, 1)),
            (Tunnel::Blackhole, Reason::BlockOther)
        );
        assert_eq!(
            decide(&input(NetworkKind::None, true, 1)),
            (Tunnel::None, Reason::NoNetwork)
        );
    }

    #[test]
    fn usb_server_suspends_the_block_vpn() {
        // 주는 폰은 VPN 을 쓰지 않는다(중계는 std::net) — 차단 VPN 을 켜 둔 채로 두면
        // USB 인터넷 공유에 간섭하므로 자동으로 내리고 사유만 남긴다.
        let mut i = input(NetworkKind::Cellular, true, 2);
        i.session = Session::UsbServer;
        assert_eq!(decide(&i), (Tunnel::None, Reason::UsbServer));
    }

    #[test]
    fn usb_server_suspends_even_when_the_cap_is_exceeded() {
        // 한도 초과로 0.0.0.0/0 을 덮은 상태여도 주는 동안은 내린다.
        let mut i = input(NetworkKind::Cellular, true, 3);
        i.session = Session::UsbServer;
        i.cap_exceeded = true;
        assert_eq!(decide(&i), (Tunnel::None, Reason::UsbServer));
    }

    #[test]
    fn usb_server_does_not_hide_a_switch_that_is_off_or_an_empty_allowlist() {
        // 스위치가 꺼졌거나 허용 앱이 없으면 그 안내를 그대로 보여 준다(둘 다 터널 없음).
        let mut off = input(NetworkKind::Cellular, false, 3);
        off.session = Session::UsbServer;
        assert_eq!(decide(&off), (Tunnel::None, Reason::Disabled));
        let mut empty = input(NetworkKind::Cellular, true, 0);
        empty.session = Session::UsbServer;
        assert_eq!(decide(&empty), (Tunnel::None, Reason::NoAllowlist));
    }

    #[test]
    fn stopping_the_usb_server_restores_the_block_again() {
        // startUsb → decide → stopUsb → reapply 순서에서 차단이 스스로 돌아와야 한다.
        let mut while_serving = input(NetworkKind::Cellular, true, 2);
        while_serving.session = Session::UsbServer;
        assert_eq!(decide(&while_serving), (Tunnel::None, Reason::UsbServer));
        while_serving.session = Session::Idle;
        assert_eq!(
            decide(&while_serving),
            (Tunnel::Blackhole, Reason::BlockCellular)
        );
    }

    #[test]
    fn decision_packs_into_one_integer() {
        let packed = pack(Tunnel::Blackhole, Reason::BlockCap);
        assert_eq!(packed & 0xFF, 2);
        assert_eq!((packed >> 8) & 0xFF, 7);
        assert_eq!(unpack(packed), (Tunnel::Blackhole, Reason::BlockCap));
        // 모든 조합이 왕복한다.
        for t in [Tunnel::None, Tunnel::Usb, Tunnel::Blackhole] {
            for r in [
                Reason::Idle,
                Reason::UsbClient,
                Reason::Disabled,
                Reason::NoAllowlist,
                Reason::NoNetwork,
                Reason::Wifi,
                Reason::BlockCellular,
                Reason::BlockCap,
                Reason::BlockOther,
                Reason::UsbServer,
                Reason::BlockWifi,
            ] {
                assert_eq!(unpack(pack(t, r)), (t, r));
            }
        }
    }

    #[test]
    fn unknown_codes_fall_back_to_safe_values() {
        assert_eq!(Tunnel::from_i32(99), Tunnel::None);
        assert_eq!(Reason::from_i32(-1), Reason::Idle);
        assert_eq!(NetworkKind::from_i32(42), NetworkKind::None);
        assert_eq!(Session::from_i32(42), Session::Idle);
    }

    #[test]
    fn cap_without_limit_is_unset() {
        assert_eq!(cap_level(12_345, 0), LEVEL_UNSET);
        assert!(!cap_exceeded(12_345, 0));
        assert_eq!(cap_percent(12_345, 0), 0.0);
        assert_eq!(cap_remaining(12_345, 0), 0);
    }

    #[test]
    fn cap_period_defaults_to_monthly() {
        // 저장된 기준이 없거나 이상한 값이면 한 달 기준이다.
        assert_eq!(cap_period(0), CAP_PERIOD_MONTHLY);
        assert_eq!(cap_period(-1), CAP_PERIOD_MONTHLY);
        assert_eq!(cap_period(7), CAP_PERIOD_MONTHLY);
        assert_eq!(cap_period(1), CAP_PERIOD_DAILY);
    }

    #[test]
    fn monthly_cap_is_judged_with_the_same_rule() {
        // 한 달 한도(예: 5GB)도 하루 한도와 똑같은 규칙으로 판단한다.
        let limit = 5_000_000_000u64;
        assert_eq!(cap_level(0, limit), LEVEL_OK);
        assert_eq!(cap_level(3_600_000_000, limit), LEVEL_WARNING);
        assert_eq!(cap_level(4_800_000_000, limit), LEVEL_CRITICAL);
        assert_eq!(cap_level(5_000_000_000, limit), LEVEL_EXCEEDED);
        assert!(cap_exceeded(5_200_000_000, limit));
        assert!(!cap_exceeded(4_999_999_999, limit));
    }

    #[test]
    fn cap_levels_follow_the_thresholds() {
        let limit = 1_000_000u64;
        assert_eq!(cap_level(0, limit), LEVEL_OK);
        assert_eq!(cap_level(699_999, limit), LEVEL_OK);
        assert_eq!(cap_level(700_000, limit), LEVEL_WARNING);
        assert_eq!(cap_level(899_999, limit), LEVEL_WARNING);
        assert_eq!(cap_level(900_000, limit), LEVEL_CRITICAL);
        assert_eq!(cap_level(999_999, limit), LEVEL_CRITICAL);
        assert_eq!(cap_level(1_000_000, limit), LEVEL_EXCEEDED);
        assert_eq!(cap_level(2_500_000, limit), LEVEL_EXCEEDED);
    }

    #[test]
    fn cap_huge_numbers_do_not_overflow() {
        // u64 전체를 곱해도 u128 로 계산하므로 넘치지 않는다.
        let limit = u64::MAX;
        assert_eq!(cap_level(limit / 2, limit), LEVEL_OK);
        assert_eq!(cap_level(limit, limit), LEVEL_EXCEEDED);
        assert!(cap_percent(limit, limit) >= 100.0);
    }

    #[test]
    fn cap_remaining_saturates_and_percent_rounds() {
        assert_eq!(cap_remaining(400, 1_000), 600);
        assert_eq!(cap_remaining(1_400, 1_000), 0);
        assert_eq!(cap_percent(1, 3), 33.33);
        assert_eq!(cap_percent(2, 3), 66.66);
        assert!(cap_exceeded(1_000, 1_000));
        assert!(!cap_exceeded(999, 1_000));
    }
}
