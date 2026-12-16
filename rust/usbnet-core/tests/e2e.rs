//! 실제 루프백 서버–클라이언트 중계 테스트.
//!
//! ```text
//!  [테스트의 앱] --IP패킷--> [Client(TUN 스택)] --프레임--> [Server(중계)] --> [진짜 TCP/UDP 서버]
//! ```
//!
//! USB 케이블 자리에 `UnixStream` 한 쌍을 넣어 바이트 스트림만 바꿔 끼운다.

use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use usbnet::apk::{self, ApkXfer};
use usbnet::client::{Client, ClientConfig, TunSink};
use usbnet::frame::{msg, Frame, FrameReader};
use usbnet::ipv4::{self, PROTO_ICMP, PROTO_TCP, PROTO_UDP};
use usbnet::linkio::LinkWriter;
use usbnet::log::MemoryLog;
use usbnet::server::{Server, ServerConfig};
use usbnet::stats::Stats;
use usbnet::{tcpseg, udpseg};

const TUN_IP: [u8; 4] = [10, 66, 0, 2];

struct ChannelTun {
    tx: Sender<Vec<u8>>,
}

impl TunSink for ChannelTun {
    fn write_packet(&self, pkt: &[u8]) -> std::io::Result<()> {
        self.tx
            .send(pkt.to_vec())
            .map(|_| ())
            .map_err(|_| std::io::Error::other("tun channel closed"))
    }
}

struct Harness {
    client: Arc<Client>,
    #[allow(dead_code)]
    server: Arc<Server>,
    /// 양쪽의 APK 전송 관리자 — 어느 쪽이든 상위 버전이면 보낼 수 있다.
    client_apk: Arc<ApkXfer>,
    server_apk: Arc<ApkXfer>,
    /// 각 폰이 "받은 APK 를 저장하는 파일"(자바가 열어 fd 를 넘기는 자리).
    client_recv: PathBuf,
    server_recv: PathBuf,
    tun_in: Sender<Vec<u8>>,
    tun_out: Receiver<Vec<u8>>,
    log: Arc<MemoryLog>,
    client_stats: Arc<Stats>,
    server_stats: Arc<Stats>,
    stop: Arc<AtomicBool>,
    client_end: UnixStream,
    server_end: UnixStream,
}

/// 테스트용 임시 파일 이름(프로세스·시각으로 겹치지 않게).
fn temp_apk(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("usbnet-e2e-{tag}-{}-{nanos}.apk", std::process::id()))
}

/// 자바가 넘기는 수신 파일처럼 읽고 쓸 수 있게 연다.
fn open_rw(path: &PathBuf) -> std::fs::File {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .expect("recv file")
}

impl Harness {
    fn new() -> Harness {
        let (client_end, server_end) = UnixStream::pair().expect("socketpair");
        let stats_c = Arc::new(Stats::new());
        let stats_s = Arc::new(Stats::new());
        let log = Arc::new(MemoryLog::new());

        let client_writer = Arc::new(LinkWriter::new(
            Box::new(client_end.try_clone().expect("clone")),
            stats_c.clone(),
        ));
        let server_writer = Arc::new(LinkWriter::new(
            Box::new(server_end.try_clone().expect("clone")),
            stats_s.clone(),
        ));

        let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>();
        let (tun_out_tx, tun_out_rx) = mpsc::channel::<Vec<u8>>();

        let stop = Arc::new(AtomicBool::new(false));
        // 받은 APK 를 저장할 파일 — 실제 앱에서는 자바가 열어 fd 만 넘긴다.
        let client_recv = temp_apk("client-recv");
        let server_recv = temp_apk("server-recv");
        let apk_client = Arc::new(ApkXfer::new(
            client_writer.clone(),
            log.clone(),
            stop.clone(),
            Some(open_rw(&client_recv)),
        ));
        let apk_server = Arc::new(ApkXfer::new(
            server_writer.clone(),
            log.clone(),
            stop.clone(),
            Some(open_rw(&server_recv)),
        ));

        let client = Arc::new(Client::with_apk(
            ClientConfig::default(),
            Arc::new(ChannelTun { tx: tun_out_tx }),
            client_writer,
            stats_c.clone(),
            log.clone(),
            Some(apk_client.clone()),
        ));
        let server = Arc::new(Server::with_apk(
            server_writer,
            stats_s.clone(),
            log.clone(),
            ServerConfig {
                connect_timeout: Duration::from_secs(3),
                udp_idle: Duration::from_secs(5),
            },
            stop.clone(),
            Some(apk_server.clone()),
        ));

        // 링크 수신 스레드
        {
            let c = client.clone();
            let mut reader = FrameReader::new(client_end.try_clone().expect("clone"));
            let stop = stop.clone();
            thread::spawn(move || loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                match reader.read_frame() {
                    Ok(Some(f)) => c.on_frame(&f),
                    Ok(None) => return,
                    Err(_) => return,
                }
            });
        }
        {
            let s = server.clone();
            let mut reader = FrameReader::new(server_end.try_clone().expect("clone"));
            let stop = stop.clone();
            thread::spawn(move || loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                match reader.read_frame() {
                    Ok(Some(f)) => s.on_frame(&f),
                    Ok(None) => return,
                    Err(_) => return,
                }
            });
        }
        // TUN 입력 스레드
        {
            let c = client.clone();
            thread::spawn(move || {
                for pkt in tun_in_rx {
                    c.on_tun_packet(&pkt);
                }
            });
        }
        // 주기 작업
        {
            let c = client.clone();
            let s = server.clone();
            let stop = stop.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(100));
                    c.tick();
                    s.tick();
                }
            });
        }

        client.hello();
        server.hello();

        Harness {
            client,
            server,
            client_apk: apk_client,
            server_apk: apk_server,
            client_recv,
            server_recv,
            tun_in: tun_in_tx,
            tun_out: tun_out_rx,
            log,
            client_stats: stats_c,
            server_stats: stats_s,
            stop,
            client_end,
            server_end,
        }
    }

    fn flow_count(&self) -> usize {
        self.client.flow_count()
    }

    fn send_packet(&self, pkt: Vec<u8>) {
        self.tun_in.send(pkt).expect("tun send");
    }

    /// 앱 방향으로 내려온 TCP 세그먼트를 기다린다.
    fn wait_tcp(&self, local_port: u16, remote_port: u16) -> Seg {
        let deadline = Duration::from_secs(8);
        loop {
            let pkt = self
                .tun_out
                .recv_timeout(deadline)
                .unwrap_or_else(|_| panic!("no packet (log: {})", self.log.joined()));
            let Some(ip) = ipv4::parse(&pkt) else { continue };
            if ip.hdr.proto != PROTO_TCP {
                continue;
            }
            let Some(seg) = tcpseg::parse(ip.payload) else { continue };
            if seg.dst_port == local_port && seg.src_port == remote_port {
                assert!(tcpseg::verify(ip.hdr.src, ip.hdr.dst, ip.payload), "bad tcp checksum");
                return Seg {
                    seq: seg.seq,
                    ack: seg.ack,
                    flags: seg.flags,
                    payload: seg.payload.to_vec(),
                };
            }
        }
    }

    fn wait_udp(&self, local_port: u16) -> Vec<u8> {
        let deadline = Duration::from_secs(8);
        loop {
            let pkt = self.tun_out.recv_timeout(deadline).expect("no udp reply");
            let Some(ip) = ipv4::parse(&pkt) else { continue };
            if ip.hdr.proto != PROTO_UDP {
                continue;
            }
            let Some(dg) = udpseg::parse(ip.payload) else { continue };
            if dg.dst_port == local_port {
                assert!(udpseg::verify(ip.hdr.src, ip.hdr.dst, ip.payload), "bad udp checksum");
                return dg.payload.to_vec();
            }
        }
    }

    fn wait_icmp(&self) -> Vec<u8> {
        let deadline = Duration::from_secs(8);
        loop {
            let pkt = self.tun_out.recv_timeout(deadline).expect("no icmp reply");
            let Some(ip) = ipv4::parse(&pkt) else { continue };
            if ip.hdr.proto == PROTO_ICMP {
                return ip.payload.to_vec();
            }
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.client_end.shutdown(std::net::Shutdown::Both);
        let _ = self.server_end.shutdown(std::net::Shutdown::Both);
    }
}

#[derive(Debug)]
struct Seg {
    seq: u32,
    ack: u32,
    flags: u8,
    payload: Vec<u8>,
}

/// 테스트 쪽의 아주 작은 TCP 클라이언트(앱이 보내는 패킷을 손으로 만든다).
struct AppTcp {
    local_port: u16,
    remote: [u8; 4],
    remote_port: u16,
    seq: u32,
    ack: u32,
    ip_id: u16,
}

impl AppTcp {
    fn new(local_port: u16, remote: [u8; 4], remote_port: u16) -> Self {
        AppTcp {
            local_port,
            remote,
            remote_port,
            seq: 1000,
            ack: 0,
            ip_id: 1,
        }
    }

    fn packet(&mut self, flags: u8, payload: &[u8]) -> Vec<u8> {
        self.ip_id = self.ip_id.wrapping_add(1);
        let mut seg = Vec::new();
        tcpseg::build(
            TUN_IP,
            self.remote,
            self.local_port,
            self.remote_port,
            self.seq,
            self.ack,
            flags,
            65535,
            payload,
            &mut seg,
        );
        let mut pkt = Vec::new();
        ipv4::build(TUN_IP, self.remote, PROTO_TCP, 64, self.ip_id, &seg, &mut pkt);
        pkt
    }
}

fn tcp_echo_server() -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = thread::spawn(move || {
        for conn in listener.incoming() {
            let mut stream = match conn {
                Ok(s) => s,
                Err(_) => continue,
            };
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    (port, handle)
}

#[test]
fn tcp_through_tunnel_echoes() {
    let (port, _srv) = tcp_echo_server();
    let h = Harness::new();
    let mut app = AppTcp::new(41000, [127, 0, 0, 1], port);
    app.seq = 5000;

    // SYN
    h.send_packet(app.packet(tcpseg::SYN, &[]));
    let synack = h.wait_tcp(app.local_port, app.remote_port);
    assert_eq!(synack.flags & (tcpseg::SYN | tcpseg::ACK), tcpseg::SYN | tcpseg::ACK);
    assert_eq!(synack.ack, app.seq + 1, "SYN-ACK 은 앱의 SYN 을 확인해야 한다");
    app.ack = synack.seq.wrapping_add(1);

    // ACK
    app.seq = app.seq.wrapping_add(1);
    h.send_packet(app.packet(tcpseg::ACK, &[]));

    // 데이터
    let payload = b"hello usb tunnel";
    h.send_packet(app.packet(tcpseg::ACK | tcpseg::PSH, payload));
    app.seq = app.seq.wrapping_add(payload.len() as u32);

    let mut got = Vec::new();
    while got.len() < payload.len() {
        let seg = h.wait_tcp(app.local_port, app.remote_port);
        got.extend_from_slice(&seg.payload);
        app.ack = seg.seq.wrapping_add(seg.payload.len() as u32);
    }
    assert_eq!(&got, payload, "에코 데이터가 그대로 돌아와야 한다");

    // FIN — 앱이 닫으면 상대 쪽 FIN 도 앱으로 와야 한다(그 전에 순수 ACK 이 올 수 있다).
    h.send_packet(app.packet(tcpseg::FIN | tcpseg::ACK, &[]));
    let mut saw_fin = false;
    for _ in 0..4 {
        let seg = h.wait_tcp(app.local_port, app.remote_port);
        if seg.flags & tcpseg::FIN != 0 {
            saw_fin = true;
            break;
        }
    }
    assert!(saw_fin, "상대 FIN 이 앱으로 전달되어야 한다 (log: {})", h.log.joined());
    assert!(h.flow_count() <= 1);
}

#[test]
fn tcp_bulk_transfer_is_not_truncated() {
    // 서버 중계가 한 번에 16KB 씩 읽어도 프레임 상한에 잘리지 않아야 한다.
    let (port, _srv) = tcp_echo_server();
    let h = Harness::new();
    let mut app = AppTcp::new(41002, [127, 0, 0, 1], port);
    app.seq = 70_000;

    h.send_packet(app.packet(tcpseg::SYN, &[]));
    let synack = h.wait_tcp(app.local_port, app.remote_port);
    app.ack = synack.seq.wrapping_add(1);
    app.seq = app.seq.wrapping_add(1);
    h.send_packet(app.packet(tcpseg::ACK, &[]));

    // 40KB 를 MSS(1460) 이하로 나눠 보낸다.
    let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    for chunk in payload.chunks(1400) {
        h.send_packet(app.packet(tcpseg::ACK | tcpseg::PSH, chunk));
        app.seq = app.seq.wrapping_add(chunk.len() as u32);
    }

    let mut got = Vec::new();
    let mut guard = 0;
    while got.len() < payload.len() && guard < 500 {
        guard += 1;
        let seg = h.wait_tcp(app.local_port, app.remote_port);
        got.extend_from_slice(&seg.payload);
        app.ack = seg.seq.wrapping_add(seg.payload.len() as u32);
    }
    assert_eq!(got.len(), payload.len(), "40KB 가 그대로 돌아와야 한다 (log: {})", h.log.joined());
    assert_eq!(got, payload);
}

/// 연결 직후 대량 전송이 **순서대로** 도착해야 한다.
///
/// 예전 구조에서는 앱 데이터(TUN 쪽 스레드)와 `TCP_OPEN_OK`(USB 쪽 스레드)가 각자
/// 상태 잠금을 풀고 나서 내보내서 순서가 뒤집혔고, 40KB 중 일부가 뒤섞였다(재현율 약 12%).
/// 이제는 상태를 바꾼 잠금 안에서 순서대로 쌓고 그대로 내보내므로 뒤집히지 않는다.
/// 한 번이 아니라 여러 번 돌려 그 경합을 잡는다.
#[test]
fn tcp_burst_at_connect_keeps_order() {
    for round in 0..16u16 {
        let (port, _srv) = tcp_echo_server();
        let h = Harness::new();
        let mut app = AppTcp::new(42_000 + round, [127, 0, 0, 1], port);
        app.seq = 90_000;

        h.send_packet(app.packet(tcpseg::SYN, &[]));
        let synack = h.wait_tcp(app.local_port, app.remote_port);
        app.ack = synack.seq.wrapping_add(1);
        app.seq = app.seq.wrapping_add(1);
        h.send_packet(app.packet(tcpseg::ACK, &[]));

        let payload: Vec<u8> = (0..24_000u32).map(|i| (i % 251) as u8).collect();
        for chunk in payload.chunks(1_200) {
            h.send_packet(app.packet(tcpseg::ACK | tcpseg::PSH, chunk));
            app.seq = app.seq.wrapping_add(chunk.len() as u32);
        }

        let mut got = Vec::new();
        let mut guard = 0;
        while got.len() < payload.len() && guard < 400 {
            guard += 1;
            let seg = h.wait_tcp(app.local_port, app.remote_port);
            got.extend_from_slice(&seg.payload);
            app.ack = seg.seq.wrapping_add(seg.payload.len() as u32);
        }
        assert_eq!(
            got, payload,
            "round {round}: 연결 직후 데이터가 순서대로 와야 한다 (log: {})",
            h.log.joined()
        );
    }
}

#[test]
fn tcp_connect_failure_sends_rst() {
    // 아무도 듣지 않는 포트
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);

    let h = Harness::new();
    let mut app = AppTcp::new(41001, [127, 0, 0, 1], port);
    h.send_packet(app.packet(tcpseg::SYN, &[]));
    let synack = h.wait_tcp(app.local_port, app.remote_port);
    app.ack = synack.seq.wrapping_add(1);

    let rst = h.wait_tcp(app.local_port, app.remote_port);
    assert!(rst.flags & tcpseg::RST != 0, "연결 실패는 RST 로 앱에 알린다 (log: {})", h.log.joined());
}

#[test]
fn udp_through_tunnel_roundtrip() {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
    let port = sock.local_addr().expect("addr").port();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf) else { return };
            let _ = sock.send_to(&buf[..n], from);
        }
    });

    let h = Harness::new();
    let local_port = 5353u16;
    let mut dg = Vec::new();
    udpseg::build(TUN_IP, [127, 0, 0, 1], local_port, port, b"dns-ish-question", &mut dg);
    let mut pkt = Vec::new();
    ipv4::build(TUN_IP, [127, 0, 0, 1], PROTO_UDP, 64, 9, &dg, &mut pkt);
    h.send_packet(pkt);

    assert_eq!(h.wait_udp(local_port), b"dns-ish-question");
}

#[test]
fn icmp_echo_is_answered_locally() {
    let h = Harness::new();
    // 앱이 gateway 로 ping 을 보낸 상황.
    let mut icmp = vec![8, 0, 0, 0, 0x12, 0x34, 0, 1];
    icmp.extend_from_slice(b"ping-data");
    let sum = ipv4::checksum(&icmp);
    icmp[2] = (sum >> 8) as u8;
    icmp[3] = sum as u8;
    let mut pkt = Vec::new();
    ipv4::build(TUN_IP, [8, 8, 8, 8], PROTO_ICMP, 64, 3, &icmp, &mut pkt);
    h.send_packet(pkt);

    let reply = h.wait_icmp();
    assert_eq!(reply[0], 0, "Echo Reply 여야 한다");
    assert_eq!(&reply[8..], b"ping-data");
    assert_eq!(ipv4::checksum(&reply), 0);
}

#[test]
fn hello_sets_peer_role_on_both_sides() {
    let h = Harness::new();
    let mut ok = false;
    for _ in 0..100 {
        thread::sleep(Duration::from_millis(20));
        let c = h.client_stats.snapshot();
        let s = h.server_stats.snapshot();
        if c.peer_role == usbnet::frame::ROLE_SERVER
            && s.peer_role == usbnet::frame::ROLE_CLIENT
        {
            ok = true;
            break;
        }
    }
    assert!(ok, "서로의 역할을 알아야 한다 (log: {})", h.log.joined());
}

#[test]
fn hello_agrees_on_frame_protocol() {
    // 양쪽이 프레임 형식 판을 주고받아야 서버가 32KB 프레임을 쓸지 정할 수 있다.
    let h = Harness::new();
    let want = usbnet::frame::PROTO_VER;
    let mut ok = false;
    for _ in 0..100 {
        thread::sleep(Duration::from_millis(20));
        if h.client_stats.snapshot().peer_ver == want
            && h.server_stats.snapshot().peer_ver == want
        {
            ok = true;
            break;
        }
    }
    assert!(
        ok,
        "서로의 프로토콜 판(v{want})을 알아야 한다 (log: {})",
        h.log.joined()
    );
}

#[test]
fn frames_survive_byte_stream() {
    // 프레이밍이 실제 스트림에서 여러 프레임을 순서대로 복원하는지.
    let (mut w, b) = UnixStream::pair().expect("pair");
    let mut r = FrameReader::new(b.try_clone().expect("clone"));
    let mut bytes = Vec::new();
    for i in 0..5u32 {
        let mut f = Frame::new(msg::TCP_DATA, i, format!("payload-{i}").as_bytes());
        f.flags = i as u8;
        let mut one = Vec::new();
        f.encode(&mut one);
        bytes.extend_from_slice(&one);
    }
    // 한 번에 다 쓰기 + 조각내어 쓰기를 섞는다.
    w.write_all(&bytes[..10]).expect("write");
    w.write_all(&bytes[10..]).expect("write");
    for i in 0..5u32 {
        let f = r.read_frame().expect("read").expect("frame");
        assert_eq!(f.session, i);
        assert_eq!(f.payload, format!("payload-{i}").into_bytes());
    }
    drop(w);
    assert!(r.read_frame().expect("eof").is_none());
}

// --- v2.0.2: QUIC 차단 · MTU 초과 UDP · TCP 흐름 제어 -----------------------

/// 앱 쪽에서 TUN 으로 내려온 TCP 세그먼트를 `wait` 안에서 하나 읽는다. 없으면 None.
fn try_tcp(h: &Harness, local_port: u16, remote_port: u16, wait: Duration) -> Option<Seg> {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        let pkt = h.tun_out.recv_timeout(left).ok()?;
        let Some(ip) = ipv4::parse(&pkt) else { continue };
        if ip.hdr.proto != PROTO_TCP {
            continue;
        }
        let Some(seg) = tcpseg::parse(ip.payload) else { continue };
        if seg.dst_port == local_port && seg.src_port == remote_port {
            return Some(Seg {
                seq: seg.seq,
                ack: seg.ack,
                flags: seg.flags,
                payload: seg.payload.to_vec(),
            });
        }
    }
}

/// QUIC(UDP 443) 은 USB 로 중계하지 않고 ICMP Port Unreachable 로 돌려보낸다 —
/// 앱이 곧바로 TCP 로 폴백하도록.
#[test]
fn quic_udp_443_is_blocked_with_port_unreachable() {
    let h = Harness::new();
    let local_port = 5555u16;
    let dst = [142u8, 250, 221, 1];
    let mut dg = Vec::new();
    udpseg::build(TUN_IP, dst, local_port, 443, b"quic-initial-packet", &mut dg);
    let mut pkt = Vec::new();
    ipv4::build(TUN_IP, dst, PROTO_UDP, 64, 11, &dg, &mut pkt);
    h.send_packet(pkt);

    let reply = h.wait_icmp();
    assert_eq!(reply[0], 3, "ICMP Destination Unreachable 이어야 한다");
    assert_eq!(reply[1], 3, "Code 3 = Port Unreachable 이어야 한다");
    assert_eq!(ipv4::checksum(&reply), 0, "체크섬이 유효해야 한다");
    assert!(reply.len() >= 8 + 28, "원래 IP 헤더 + 8바이트를 실어야 한다");

    // 중계 세션이 아예 만들어지지 않아야 한다(주는 폰이 QUIC 을 보내지 않음).
    thread::sleep(Duration::from_millis(300));
    assert_eq!(h.server.session_count(), 0, "UDP 흐름이 열리면 안 된다");
    assert_eq!(h.client_stats.snapshot().udp_blocked, 1);
}

/// 다른 포트(예: DNS 53)의 UDP 는 그대로 중계된다 — 443 만 막는다.
#[test]
fn udp_443_block_does_not_touch_other_ports() {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
    let port = sock.local_addr().expect("addr").port();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf) else { return };
            let _ = sock.send_to(&buf[..n], from);
        }
    });
    let h = Harness::new();
    let local_port = 5355u16;
    let mut dg = Vec::new();
    udpseg::build(TUN_IP, [127, 0, 0, 1], local_port, port, b"still-relayed", &mut dg);
    let mut pkt = Vec::new();
    ipv4::build(TUN_IP, [127, 0, 0, 1], PROTO_UDP, 64, 12, &dg, &mut pkt);
    h.send_packet(pkt);

    assert_eq!(h.wait_udp(local_port), b"still-relayed");
    assert_eq!(h.client_stats.snapshot().udp_blocked, 0);
}

/// TUN MTU(1500) 를 넘는 UDP 데이터그램은 주는 폰에서 버려져 앱으로 오지 않는다.
#[test]
fn oversized_udp_datagram_is_not_delivered() {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
    let port = sock.local_addr().expect("addr").port();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((_n, from)) = sock.recv_from(&mut buf) else { return };
            // 1472바이트(MTU 1500 − IP 20 − UDP 8)를 넘는 응답.
            let _ = sock.send_to(&vec![7u8; 2000], from);
        }
    });
    let h = Harness::new();
    let local_port = 5356u16;
    let mut dg = Vec::new();
    udpseg::build(TUN_IP, [127, 0, 0, 1], local_port, port, b"ask", &mut dg);
    let mut pkt = Vec::new();
    ipv4::build(TUN_IP, [127, 0, 0, 1], PROTO_UDP, 64, 13, &dg, &mut pkt);
    h.send_packet(pkt);

    // 2초 동안 이 흐름으로 앱에 내려온 UDP 패킷이 없어야 한다.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(pkt) = h.tun_out.recv_timeout(left.min(Duration::from_millis(200))) else {
            continue;
        };
        let Some(ip) = ipv4::parse(&pkt) else { continue };
        if ip.hdr.proto != PROTO_UDP {
            continue;
        }
        let Some(dg) = udpseg::parse(ip.payload) else { continue };
        if dg.dst_port == local_port {
            panic!("MTU 초과 데이터그램이 앱으로 내려왔습니다 ({}바이트)", dg.payload.len());
        }
    }
}

fn tcp_sink_server(bytes: usize) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { continue };
            thread::spawn(move || {
                let chunk = vec![0x5Au8; 16 * 1024];
                let mut left = bytes;
                while left > 0 {
                    let n = left.min(chunk.len());
                    if stream.write_all(&chunk[..n]).is_err() {
                        return;
                    }
                    left -= n;
                }
                thread::sleep(Duration::from_secs(5));
            });
        }
    });
    (port, handle)
}

/// 앱이 ACK 을 보내지 않으면 받는 폰은 256KB(초기 크레딧)까지만 받고,
/// ACK(=크레딧)을 주면 다시 이어 받는다 — 서버가 버퍼를 넘치게 밀어 넣지 않는다.
#[test]
fn tcp_flow_control_stalls_without_app_ack_and_resumes() {
    // 크레딧(2MB)보다 큰 양을 보내야 실제로 크레딧이 바닥나 기다리는지 볼 수 있다.
    const TOTAL: usize = 6 * 1024 * 1024;
    /// 앱이 광고한 수신 창 — 창 확장(WS) 협상을 하지 않으므로 64KB 가 상한이다.
    const APP_WINDOW: usize = 65_535;
    let (port, _srv) = tcp_sink_server(TOTAL);
    let h = Harness::new();
    let mut app = AppTcp::new(41_100, [127, 0, 0, 1], port);
    app.seq = 300_000;

    h.send_packet(app.packet(tcpseg::SYN, &[]));
    let synack = h.wait_tcp(app.local_port, app.remote_port);
    app.ack = synack.seq.wrapping_add(1);
    app.seq = app.seq.wrapping_add(1);
    h.send_packet(app.packet(tcpseg::ACK, &[]));

    // 1) 앱이 ACK 을 보내지 않는 동안 — 앱이 광고한 창(64KB)까지만 와야 한다.
    //    창보다 앞서 밀어 넣은 세그먼트는 앱 커널이 버리고(재전송 없음) 그 흐름이 영영 멈추므로,
    //    넘는 몫은 받는 폰이 받아 두었다가 앱의 ACK 마다 이어서 내보낸다.
    let mut got = 0usize;
    let mut last_end = app.ack;
    let quiet = Instant::now() + Duration::from_millis(1_200);
    while Instant::now() < quiet {
        let left = quiet.saturating_duration_since(Instant::now());
        match try_tcp(&h, app.local_port, app.remote_port, left.min(Duration::from_millis(150))) {
            Some(seg) if !seg.payload.is_empty() => {
                got += seg.payload.len();
                last_end = seg.seq.wrapping_add(seg.payload.len() as u32);
            }
            Some(_) => {}
            None => break,
        }
    }
    assert!(
        got >= APP_WINDOW - 32 * 1024,
        "앱 창만큼은 와야 한다 (got {got}, log: {})",
        h.log.joined()
    );
    assert!(
        got <= APP_WINDOW,
        "ACK 없이는 앱 창(64KB)을 넘어 오면 안 된다 (got {got})"
    );

    // 2) 받은 만큼 ACK — 크레딧이 돌아가 서버가 다시 보낸다.
    let mut acked = app.ack;
    let mut guard = 0;
    while got < TOTAL && guard < 20_000 {
        guard += 1;
        let unacked = last_end.wrapping_sub(acked) as usize;
        if unacked >= 48 * 1024 {
            app.ack = last_end;
            acked = last_end;
            h.send_packet(app.packet(tcpseg::ACK, &[]));
        }
        match try_tcp(&h, app.local_port, app.remote_port, Duration::from_millis(500)) {
            Some(seg) if !seg.payload.is_empty() => {
                got += seg.payload.len();
                last_end = seg.seq.wrapping_add(seg.payload.len() as u32);
            }
            Some(_) => {}
            None => {
                if got >= TOTAL {
                    break;
                }
                // 마지막 자투리를 ACK 하고 한 번 더 기다린다.
                if last_end != acked {
                    app.ack = last_end;
                    acked = last_end;
                    h.send_packet(app.packet(tcpseg::ACK, &[]));
                    continue;
                }
                break;
            }
        }
    }
    assert_eq!(
        got,
        TOTAL,
        "ACK 을 주면 끝까지 와야 한다 (log: {})",
        h.log.joined()
    );
    assert!(
        h.server_stats.snapshot().flow_stalls > 0,
        "크레딧이 바닥나 실제로 기다린 적이 있어야 한다"
    );
}

// --- v2.0.3: 앱 버전 교환 · USB-C APK 전송 --------------------------------

/// HELLO 로 서로의 **앱 버전**까지 알아야 화면이 "내 앱을 보낼까요" 를 물을 수 있다.
#[test]
fn hello_shares_app_version() {
    let h = Harness::new();
    let mut ok = false;
    for _ in 0..100 {
        thread::sleep(Duration::from_millis(20));
        if h.client_stats.snapshot().peer_app_ver == usbnet::VERSION
            && h.server_stats.snapshot().peer_app_ver == usbnet::VERSION
        {
            ok = true;
            break;
        }
    }
    assert!(
        ok,
        "서로의 앱 버전(v{})을 알아야 한다 (log: {})",
        usbnet::version_text(usbnet::VERSION),
        h.log.joined()
    );
}

/// 구버전(v2.0.2 이하) HELLO 에는 앱 버전이 없다 — 0(모름)으로 두어야 화면이
/// 엉뚱하게 업데이트를 권하지 않는다.
#[test]
fn legacy_hello_without_app_version_reads_zero() {
    // 상대 없는 조용한 소켓 한 쌍 — 구버전 폰이 보내는 2바이트 HELLO 만 흘려보낸다.
    let (mut peer, server_end) = UnixStream::pair().expect("pair");
    let stats = Arc::new(Stats::new());
    let log = Arc::new(MemoryLog::new());
    let writer = Arc::new(LinkWriter::new(
        Box::new(server_end.try_clone().expect("clone")),
        stats.clone(),
    ));
    let server = Server::new(
        writer,
        stats.clone(),
        log.clone(),
        ServerConfig::default(),
        Arc::new(AtomicBool::new(false)),
    );
    let mut reader = FrameReader::new(server_end.try_clone().expect("clone"));

    let mut buf = Vec::new();
    Frame::new(msg::HELLO, 0, &[3u8, usbnet::frame::ROLE_CLIENT]).encode(&mut buf);
    peer.write_all(&buf).expect("write");

    let f = reader.read_frame().expect("read").expect("frame");
    server.on_frame(&f);
    assert_eq!(stats.snapshot().peer_ver, 3);
    assert_eq!(
        stats.snapshot().peer_app_ver,
        0,
        "구버전 HELLO 는 앱 버전 0(모름) (log: {})",
        log.joined()
    );

    // 우리가 돌려주는 HELLO_ACK 에는 앱 버전이 실려 있어도 구버전 폰은 앞 2바이트만 읽는다.
    let mut peer_reader = FrameReader::new(peer.try_clone().expect("clone"));
    let ack = peer_reader.read_frame().expect("read").expect("frame");
    assert_eq!(ack.typ, msg::HELLO_ACK);
    assert_eq!(ack.payload[1], usbnet::frame::ROLE_SERVER);
}

/// 받는 쪽이 검증(RECEIVED/FAILED)까지 마칠 때까지 기다린다.
fn wait_apk(x: &ApkXfer) -> u8 {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        match x.state() {
            apk::STATE_RECEIVED | apk::STATE_FAILED => return x.state(),
            _ => thread::sleep(Duration::from_millis(20)),
        }
    }
    x.state()
}

/// 상위 버전 폰(서버 역할)이 USB-C 링크로 자기 APK 를 보내면, 하위 버전 폰이 그대로 받아
/// 파일이 원본과 같아야 한다(크기·CRC32 검증까지 통과).
#[test]
fn apk_is_sent_over_the_usb_link_to_the_other_phone() {
    let h = Harness::new();
    let data: Vec<u8> = (0..300_000u32).map(|i| ((i * 37 + 11) % 251) as u8).collect();
    let src = temp_apk("send");
    std::fs::write(&src, &data).expect("write src");

    assert_eq!(
        h.server_apk.send(std::fs::File::open(&src).expect("src")),
        0,
        "전송을 시작해야 한다 (log: {})",
        h.log.joined()
    );
    assert_eq!(wait_apk(&h.client_apk), apk::STATE_RECEIVED, "log: {}", h.log.joined());
    assert_eq!(h.client_apk.error(), apk::ERR_NONE);
    assert_eq!(h.client_apk.app_ver(), usbnet::VERSION);
    assert_eq!(h.client_apk.total(), data.len() as u64);
    assert_eq!(h.client_apk.progress(), data.len() as u64);
    assert_eq!(h.server_apk.state(), apk::STATE_SENT);
    assert_eq!(
        std::fs::read(&h.client_recv).expect("read recv"),
        data,
        "받은 APK 가 원본과 같아야 한다"
    );
}

/// 반대 방향도 된다 — 받는 폰(클라이언트 역할)이 상위 버전이면 보내는 쪽이 된다.
#[test]
fn apk_can_be_sent_from_the_client_side_too() {
    let h = Harness::new();
    let data: Vec<u8> = (0..120_000u32).map(|i| ((i * 7 + 3) % 253) as u8).collect();
    let src = temp_apk("send-client");
    std::fs::write(&src, &data).expect("write src");

    assert_eq!(
        h.client_apk.send(std::fs::File::open(&src).expect("src")),
        0,
        "클라이언트 쪽에서도 전송을 시작할 수 있어야 한다"
    );
    assert_eq!(wait_apk(&h.server_apk), apk::STATE_RECEIVED, "log: {}", h.log.joined());
    assert_eq!(h.server_apk.error(), apk::ERR_NONE);
    assert_eq!(
        std::fs::read(&h.server_recv).expect("read recv"),
        data,
        "반대 방향도 그대로 받아야 한다"
    );
}

/// APK 전송은 TCP 중계와 같은 링크를 나눠 쓴다 — 전송 중에도 터널이 계속 돌아야 한다.
#[test]
fn apk_transfer_does_not_break_the_tunnel() {
    let (port, _srv) = tcp_echo_server();
    let h = Harness::new();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 241) as u8).collect();
    let src = temp_apk("send-busy");
    std::fs::write(&src, &data).expect("write src");
    assert_eq!(h.server_apk.send(std::fs::File::open(&src).expect("src")), 0);

    // 전송이 흐르는 동안 TCP 연결도 그대로 열리고 데이터가 왕복해야 한다.
    let mut app = AppTcp::new(41_300, [127, 0, 0, 1], port);
    app.seq = 500_000;
    h.send_packet(app.packet(tcpseg::SYN, &[]));
    let synack = h.wait_tcp(app.local_port, app.remote_port);
    app.ack = synack.seq.wrapping_add(1);
    app.seq = app.seq.wrapping_add(1);
    h.send_packet(app.packet(tcpseg::ACK, &[]));
    let payload = b"apk-while-tunnel";
    h.send_packet(app.packet(tcpseg::ACK | tcpseg::PSH, payload));
    app.seq = app.seq.wrapping_add(payload.len() as u32);

    let mut got = Vec::new();
    while got.len() < payload.len() {
        let seg = h.wait_tcp(app.local_port, app.remote_port);
        got.extend_from_slice(&seg.payload);
    }
    assert_eq!(&got, payload);
    assert_eq!(wait_apk(&h.client_apk), apk::STATE_RECEIVED, "log: {}", h.log.joined());
}
