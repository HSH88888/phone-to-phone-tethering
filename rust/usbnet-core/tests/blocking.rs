//! 통합 테스트 — 데이터 차단 상태머신 전체 흐름.
//!
//! `UsbNetService` 가 실제로 밟는 순서를 그대로 따라간다:
//! 켜기 → 와이파이/모바일 전환 → USB 인터넷 받기 → 중지 → 한도 초과.
//! USB 인터넷 주기(서버) 중에는 차단 VPN 을 내리고 정지하면 되돌리는지도 함께 본다.
//! 각 단계에서 VPN 이 무엇으로 열려야 하는지(USB 터널 / 블랙홀 / 없음)와
//! 그 사유를 확인하고, 블랙홀 드레인이 패킷을 실제로 버리는지도 함께 본다.

use std::io::Write;
use std::thread;
use std::time::{Duration, Instant};

use usbnet::blackhole::Drain;
use usbnet::firewall::{self, cap_level, Input, NetworkKind, Reason, Session, Tunnel};

const MB: u64 = 1_000_000;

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

fn mode(i: &Input) -> (Tunnel, Reason) {
    firewall::decide(i)
}

#[test]
fn service_walkthrough_matches_the_intended_states() {
    // 1) 차단을 켠 직후: 와이파이에 붙어 있으면 VPN 을 열지 않는다.
    assert_eq!(
        mode(&input(NetworkKind::Wifi, true, 4)),
        (Tunnel::None, Reason::Wifi)
    );

    // 2) 와이파이가 끊기고 모바일로 돌아오면 즉시 블랙홀.
    assert_eq!(
        mode(&input(NetworkKind::Cellular, true, 4)),
        (Tunnel::Blackhole, Reason::BlockCellular)
    );

    // 2-1) `와이파이에서는 멈추기` 를 꺼 두었으면 와이파이에서도 블랙홀(사유만 다름).
    let mut no_pause = input(NetworkKind::Wifi, true, 4);
    no_pause.pause_on_wifi = false;
    assert_eq!(mode(&no_pause), (Tunnel::Blackhole, Reason::BlockWifi));

    // 3) 그 상태에서 USB 인터넷 받기를 켜면 USB 터널이 차단을 대신한다.
    let mut usb_client = input(NetworkKind::Cellular, true, 4);
    usb_client.session = Session::UsbClient;
    assert_eq!(mode(&usb_client), (Tunnel::Usb, Reason::UsbClient));

    // 3-1) 인터넷을 **주는** 중에는 차단 VPN 을 내린다 — 남아 있으면 공유에 간섭한다.
    let mut usb_server = input(NetworkKind::Cellular, true, 4);
    usb_server.session = Session::UsbServer;
    assert_eq!(mode(&usb_server), (Tunnel::None, Reason::UsbServer));
    // 정지하면(stopUsb → reapply) 세션이 Idle 로 돌아가 차단이 스스로 다시 켜진다.
    usb_server.session = Session::Idle;
    assert_eq!(
        mode(&usb_server),
        (Tunnel::Blackhole, Reason::BlockCellular)
    );

    // 4) USB 를 중지하면(세션 없음) 곧바로 블랙홀로 돌아온다 — 데이터 누수 없음.
    assert_eq!(
        mode(&input(NetworkKind::Cellular, true, 4)),
        (Tunnel::Blackhole, Reason::BlockCellular)
    );

    // 5) 차단 스위치를 끄면 VPN 을 닫는다.
    assert_eq!(
        mode(&input(NetworkKind::Cellular, false, 4)),
        (Tunnel::None, Reason::Disabled)
    );

    // 6) 허용 앱을 모두 풀면 차단하지 않는다(전화가 먹통이 되지 않게).
    assert_eq!(
        mode(&input(NetworkKind::Cellular, true, 0)),
        (Tunnel::None, Reason::NoAllowlist)
    );

    // 7) 인터넷 연결이 없으면 막을 것도 없다.
    assert_eq!(
        mode(&input(NetworkKind::None, true, 4)),
        (Tunnel::None, Reason::NoNetwork)
    );
}

#[test]
fn daily_cap_escalates_then_blocks_more_traffic() {
    let limit = 500 * MB;
    // 하루 동안 쓰는 모습을 따라간다.
    let steps = [0u64, 100 * MB, 350 * MB, 450 * MB, 500 * MB, 700 * MB];
    let expected = [
        firewall::LEVEL_OK,
        firewall::LEVEL_OK,
        firewall::LEVEL_WARNING,
        firewall::LEVEL_CRITICAL,
        firewall::LEVEL_EXCEEDED,
        firewall::LEVEL_EXCEEDED,
    ];
    for (i, used) in steps.iter().enumerate() {
        assert_eq!(cap_level(*used, limit), expected[i], "단계 {i} ({used} B)");
    }

    // 한도 전: 모바일 데이터 차단 사유. 한도 뒤: 한도 초과 사유(같은 블랙홀).
    let before = Input {
        cap_exceeded: firewall::cap_exceeded(limit - 1, limit),
        ..input(NetworkKind::Cellular, true, 3)
    };
    assert_eq!(mode(&before), (Tunnel::Blackhole, Reason::BlockCellular));
    let after = Input {
        cap_exceeded: firewall::cap_exceeded(limit, limit),
        ..input(NetworkKind::Cellular, true, 3)
    };
    assert_eq!(mode(&after), (Tunnel::Blackhole, Reason::BlockCap));

    // 한도가 없으면(0) 절대 초과가 아니고 단계도 "없음".
    assert!(!firewall::cap_exceeded(u64::MAX, 0));
    assert_eq!(cap_level(u64::MAX, 0), firewall::LEVEL_UNSET);
}

#[test]
fn blackhole_drain_swallows_packets_and_stops_cleanly() {
    // 차단 VPN 이 켜진 동안 TUN 으로 들어온 패킷은 전부 버려지고 수만 세어진다.
    let (reader, mut writer) = std::io::pipe().expect("pipe");
    let drain = Drain::start_reader(reader).expect("drain start");
    let total: u64 = 3 * 24;
    for _ in 0..3 {
        writer.write_all(&[0u8; 24]).expect("write");
    }
    writer.flush().expect("flush");

    let deadline = Instant::now() + Duration::from_secs(2);
    while drain.bytes() < total && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(drain.bytes(), total, "버린 바이트가 정확해야 한다");
    assert!(drain.packets() >= 1);

    // 차단을 끄면 드레인이 멈추고 수치가 고정된다.
    drain.stop();
    drop(writer);
    drain.join();
    let frozen = drain.bytes();
    thread::sleep(Duration::from_millis(30));
    assert_eq!(drain.bytes(), frozen);
    assert_eq!(frozen, total);
}
