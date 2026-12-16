//! 폰투폰테더링(p2ptether) — 순수 Rust USB-C 인터넷 공유 터널.
//!
//! 두 안드로이드 폰을 USB-C 케이블로 이어 만든 **양방향 바이트 파이프** 위에서
//! 동작하는 인터넷 공유 터널이다. 외부 크레이트 없이 `std` 만 쓴다
//! (`[dependencies]` 는 비어 있고, 안드로이드에서는 bionic 의 `dup`/`poll`/`shutdown`
//! 심볼만 직접 가져다 쓴다).
//!
//! * [`frame`] — USB 바이트 스트림 위의 길이/타입/세션/CRC 프레이밍
//! * [`ipv4`] [`tcpseg`] [`udpseg`] [`icmpv4`] — 체크섬을 직접 다루는 패킷 계층
//! * [`client`] — 인터넷을 받는 폰: TUN 패킷 ↔ 경량 사용자 공간 TCP/UDP 스택 ↔ 프레임
//! * [`blackhole`] — 데이터 차단 VPN 의 TUN 패킷을 그대로 버리는 드레인
//! * [`firewall`] — 차단/해제 판단 규칙과 일일 한도 계산(순수 로직)
//! * [`server`] — 인터넷을 주는 폰: 프레임 ↔ 실제 `std::net` 소켓 중계
//! * [`apk`] — USB-C 로 앱(APK)을 주고받아 상대 폰 앱을 새 버전으로 올린다
//! * [`native`] — 안드로이드 접착제(JNI 진입점 + fd 읽기/쓰기 스레드)

pub mod apk;
pub mod blackhole;
pub mod client;
pub mod crc;
pub mod firewall;
pub mod frame;
pub mod icmpv4;
pub mod ipv4;
pub mod linkio;
pub mod log;
pub mod native;
pub mod server;
pub mod stats;
pub mod tcpseg;
pub mod udpseg;
pub mod util;

/// 인터넷을 받는 폰의 VPN TUN MTU. USB 프레임 한 개가 이 크기를 넘지 않는다.
pub const MTU: usize = 1500;

/// 코어 버전(숫자만) — 자바 화면·JNI `Native.version()` 이 읽는다. 예: `2_00_14` = 2.0.14.
///
/// HELLO 로 상대에게도 이 값이 그대로 실려 간다(`frame::hello_payload`) — 상대 폰 앱이
/// 구버전이면 화면이 "내 앱을 USB 로 보낼까요" 를 물을 수 있다.
pub const VERSION: u32 = 2_00_14;

/// `2_00_14` 같은 숫자 버전을 `"2.0.14"` 으로 쓴다(로그·화면·릴리스 문구).
pub fn version_text(v: u32) -> String {
    format!("{}.{}.{}", v / 10_000, (v / 100) % 100, v % 100)
}

/// TUN MTU 안에 들어가는 UDP 페이로드 상한 — MTU(1500) − IPv4(20) − UDP(8) = 1472바이트.
///
/// 이보다 큰 데이터그램은 받는 폰의 TUN 에 넣는 순간 커널이 버리므로(IP 조각화 없음)
/// 주는 폰이 아예 중계하지 않고 센다.
pub const UDP_MAX_PAYLOAD: usize = MTU - 20 - 8;

/// VPN 안쪽 주소. `VpnService.Builder` 와 반드시 같아야 한다.
pub const TUN_IP: [u8; 4] = [10, 66, 0, 2];
pub const TUN_PREFIX: u8 = 24;
pub const TUN_DNS: [[u8; 4]; 2] = [[8, 8, 8, 8], [1, 1, 1, 1]];
pub const TUN_GATEWAY: [u8; 4] = [10, 66, 0, 1];
