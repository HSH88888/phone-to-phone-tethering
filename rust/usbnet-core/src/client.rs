//! 인터넷을 **받는** 폰: `VpnService` 의 TUN 패킷 ↔ 경량 사용자 공간 TCP/UDP 스택 ↔ USB 프레임.
//!
//! 앱들이 TUN 으로 내보내는 IP 패킷을 받아
//!
//! * TCP: SYN 에 SYN+ACK 로 직접 답하고(폰 입장에서 상대 서버인 척), 앱이 보낸 데이터를
//!   `MSG_TCP_DATA` 로 USB 너머 서버에 넘긴다. 서버가 돌려준 데이터는 알맞은 순번으로
//!   다시 TCP 세그먼트로 만들어 TUN 에 써 준다.
//! * UDP: 로컬 포트+목적지 단위로 NAT 표를 만들어 `MSG_UDP_OPEN`/`MSG_UDP_DGRAM` 으로 중계한다.
//! * ICMP Echo 요청: 터널이 살아 있음을 알리도록 로컬에서 Echo 응답을 만든다.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::apk::ApkXfer;
use crate::frame::{self, msg, Frame};
use crate::icmpv4;
use crate::ipv4::{self, PROTO_ICMP, PROTO_TCP, PROTO_UDP};
use crate::linkio::LinkWriter;
use crate::log::Log;
use crate::stats::{Stats, LINK_ERROR};
use crate::tcpseg;
use crate::udpseg;
use crate::util::{fmt_ip, Rng};

/// TUN 으로 IP 패킷을 내려보내는 쪽(안드로이드에서는 fd 쓰기).
pub trait TunSink: Send + Sync {
    fn write_packet(&self, pkt: &[u8]) -> std::io::Result<()>;
}

#[derive(Clone, Copy, Debug)]
pub struct ClientConfig {
    pub tun_ip: [u8; 4],
    pub mtu: usize,
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig {
            tun_ip: crate::TUN_IP,
            mtu: crate::MTU,
        }
    }
}

impl ClientConfig {
    fn mss(&self) -> usize {
        self.mtu.saturating_sub(40).max(536)
    }
}

const PENDING_LIMIT: usize = 128 * 1024;

/// 앱 몫으로 미리 받아 둘 수 있는 최대 바이트 — 주는 폰이 앞서 보낼 수 있는 크레딧
/// ([`crate::server::INITIAL_CREDIT`], 2MB)에 프레임 하나만큼 여유를 둔 값이다.
///
/// 이 스택은 창 확장(WS) 협상을 하지 않으므로 앱이 광고하는 창은 최대 64KB 다. 그보다 앞서
/// 세그먼트를 밀어 넣으면 앱 커널이 그 세그먼트를 버리고(재전송이 없는 이 스택에서는 그 흐름이
/// 영영 멈춘다), 그래서 2MB 크레딧을 그대로 쓸 수 있도록 넘치는 몫은 여기 받아 두었다가
/// 앱의 ACK(창 갱신)마다 이어서 내보낸다. 크레딧은 앱이 ACK 한 만큼만 돌아가므로 이 버퍼는
/// 크레딧보다 커질 수 없다 — 한도는 안전장치다.
const TO_APP_LIMIT: usize = crate::server::INITIAL_CREDIT + 64 * 1024;

const OPEN_TIMEOUT: Duration = Duration::from_secs(8);
const UDP_IDLE: Duration = Duration::from_secs(180);
const CLOSE_LINGER: Duration = Duration::from_secs(5);

/// QUIC(HTTP/3) 포트 — 이 포트로 가는 UDP 는 중계하지 않는다.
///
/// 유튜브·크롬은 영상을 QUIC(UDP 443)으로 받으려 한다. 이 터널의 UDP 중계는 재전송도
/// 순서 보장도 없어 조금만 손실이 나도 화면이 멈춘다. UDP 443 을 막고 ICMP Port Unreachable
/// 을 돌려주면 앱이 곧바로 TCP(HTTPS 443)로 폴백해 끊김 없이 재생된다.
const QUIC_PORT: u16 = 443;

/// 앱이 ACK 한 바이트를 이만큼 모으면 서버에 크레딧을 돌려준다(프로토콜 3~).
const WINDOW_REPORT: usize = 32 * 1024;

pub struct TcpFlow {
    session: u32,
    local: [u8; 4],
    local_port: u16,
    remote: [u8; 4],
    remote_port: u16,
    rcv_nxt: u32,
    snd_nxt: u32,
    /// 앱이 마지막으로 확인(ACK)한 순번 — 앱 소켓까지 간 바이트의 경계.
    snd_una: u32,
    /// 앱이 ACK 했지만 아직 서버에 크레딧으로 알리지 않은 바이트.
    acked: usize,
    /// 앱이 마지막으로 광고한 수신 창(바이트). 창 확장 협상을 하지 않으므로 그대로 쓴다.
    /// 이보다 앞서 내보내면 앱 커널이 버리므로, 남은 창만큼만 새 데이터를 내보낸다.
    app_wnd: u32,
    /// 앱 창이 닫혀 있어 아직 내보내지 못한 데이터(받은 순서 그대로).
    to_app: VecDeque<Vec<u8>>,
    to_app_bytes: usize,
    /// 주는 폰이 FIN 을 보냈는데 앱 창이 닫혀 받아 둔 데이터가 남아 있는 상태.
    /// 받아 둔 데이터를 다 내보낸 뒤에 FIN 을 보내야 앱이 데이터를 잃지 않는다.
    fin_pending: bool,
    open_ok: bool,
    open_at: Instant,
    pending: VecDeque<Vec<u8>>,
    pending_bytes: usize,
    app_fin: bool,
    remote_fin: bool,
    closed_at: Option<Instant>,
    last: Instant,
}

impl TcpFlow {
    fn pending_push(&mut self, data: &[u8]) {
        if self.pending_bytes + data.len() > PENDING_LIMIT {
            return;
        }
        self.pending_bytes += data.len();
        self.pending.push_back(data.to_vec());
    }

    fn take_pending(&mut self) -> Vec<Vec<u8>> {
        self.pending_bytes = 0;
        self.pending.drain(..).collect()
    }

    /// 앱 몫으로 더 내보낼 수 있는 바이트 — 앱이 광고한 창에서 아직 ACK 받지 못한 바이트를 뺀 값.
    fn to_app_room(&self) -> usize {
        let outstanding = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
        (self.app_wnd as usize).saturating_sub(outstanding)
    }

    /// 앱 창이 닫혀 바로 못 내보낸 데이터를 받아 둔다(한도 [`TO_APP_LIMIT`]).
    fn to_app_push(&mut self, data: &[u8]) {
        if data.is_empty() || self.to_app_bytes + data.len() > TO_APP_LIMIT {
            return;
        }
        self.to_app_bytes += data.len();
        self.to_app.push_back(data.to_vec());
    }

    fn view(&self) -> FlowView {
        FlowView {
            local: self.local,
            local_port: self.local_port,
            remote: self.remote,
            remote_port: self.remote_port,
        }
    }
}

struct UdpFlow {
    session: u32,
    local: [u8; 4],
    local_port: u16,
    remote: [u8; 4],
    remote_port: u16,
    last: Instant,
}

#[derive(Clone, Copy)]
struct FlowView {
    local: [u8; 4],
    local_port: u16,
    remote: [u8; 4],
    remote_port: u16,
}

/// 내보낼 것 한 개 — TUN 패킷이거나 USB 프레임.
enum Out {
    Packet(Vec<u8>),
    Frame(Frame),
}

struct State {
    tcp: HashMap<u16, TcpFlow>,
    tcp_session: HashMap<u32, u16>,
    udp: HashMap<u32, UdpFlow>,
    udp_key: HashMap<(u16, [u8; 4], u16), u32>,
    next_session: u32,
    rng: Rng,
    ip_id: u16,
    last_ping: Instant,
    /// 순서대로 내보낼 것들. 상태를 바꾼 그 잠금 안에서 쌓으므로 **바꾼 순서 = 내보내는 순서**다.
    out: VecDeque<Out>,
}

impl State {
    fn queue(&mut self, pkts: Vec<Vec<u8>>, frames: Vec<Frame>) {
        for pkt in pkts {
            self.out.push_back(Out::Packet(pkt));
        }
        for f in frames {
            self.out.push_back(Out::Frame(f));
        }
    }

    fn take_out(&mut self) -> VecDeque<Out> {
        std::mem::take(&mut self.out)
    }
}

pub struct Client {
    inner: Mutex<State>,
    /// 내보내는 순서를 하나로 만드는 잠금 — 상태 잠금과 순서가 겹치지 않게 따로 둔다.
    emit: Mutex<()>,
    tun: Arc<dyn TunSink>,
    link: Arc<LinkWriter>,
    stats: Arc<Stats>,
    log: Arc<dyn Log>,
    cfg: ClientConfig,
    /// 앱(APK) USB 전송 — 있으면 `APK_*` 프레임은 TCP/UDP 대신 여기로 간다.
    apk: Option<Arc<ApkXfer>>,
}

impl Client {
    pub fn new(
        cfg: ClientConfig,
        tun: Arc<dyn TunSink>,
        link: Arc<LinkWriter>,
        stats: Arc<Stats>,
        log: Arc<dyn Log>,
    ) -> Self {
        Client::with_apk(cfg, tun, link, stats, log, None)
    }

    /// APK 전송을 함께 다루는 클라이언트(엔진이 쓰는 쪽).
    pub fn with_apk(
        cfg: ClientConfig,
        tun: Arc<dyn TunSink>,
        link: Arc<LinkWriter>,
        stats: Arc<Stats>,
        log: Arc<dyn Log>,
        apk: Option<Arc<ApkXfer>>,
    ) -> Self {
        Client {
            inner: Mutex::new(State {
                tcp: HashMap::new(),
                tcp_session: HashMap::new(),
                udp: HashMap::new(),
                udp_key: HashMap::new(),
                next_session: 1,
                rng: Rng::seeded(),
                ip_id: 1,
                last_ping: Instant::now(),
                out: VecDeque::new(),
            }),
            emit: Mutex::new(()),
            tun,
            link,
            stats,
            log,
            cfg,
            apk,
        }
    }

    /// USB 가 붙었음을 알린다(인사 프레임 전송).
    pub fn hello(&self) {
        let _ = self
            .link
            .send(msg::HELLO, 0, &frame::hello_payload(frame::ROLE_CLIENT));
    }

    /// TUN 에서 읽은 IP 패킷 하나를 처리한다.
    pub fn on_tun_packet(&self, pkt: &[u8]) {
        let mut out_p = Vec::new();
        let mut out_f = Vec::new();
        {
            let Ok(mut st) = self.inner.lock() else { return };
            handle_tun(&mut st, &self.cfg, self.log.as_ref(), &self.stats, pkt, &mut out_p, &mut out_f);
            // 앱이 ACK 한 바이트가 모였으면 서버에 크레딧을 돌려준다(흐름 제어).
            report_windows(&mut st, &self.stats, WINDOW_REPORT, &mut out_f);
            // 상태를 바꾼 잠금 안에서 쌓는다 — 두 스레드(USB 쪽 / TUN 쪽)가 만든 순서가
            // 내보내는 순서와 어긋나면 앱이 받는 TCP 데이터가 뒤섞인다.
            st.queue(out_p, out_f);
        }
        self.drain();
    }

    /// USB 에서 받은 프레임 하나를 처리한다.
    pub fn on_frame(&self, f: &Frame) {
        // 앱(APK) 전송 프레임은 TCP/UDP 스택과 무관하다 — 전송 관리자로 넘긴다.
        if let Some(apk) = &self.apk {
            if apk.on_frame(f) {
                return;
            }
        }
        let mut out_p = Vec::new();
        let mut out_f = Vec::new();
        {
            let Ok(mut st) = self.inner.lock() else { return };
            handle_frame(&mut st, &self.cfg, self.log.as_ref(), &self.stats, f, &mut out_p, &mut out_f);
            st.queue(out_p, out_f);
        }
        self.drain();
    }

    /// 1초에 한 번: 멈춘 흐름 정리, 5초마다 PING.
    pub fn tick(&self) {
        let mut out_p = Vec::new();
        let mut out_f = Vec::new();
        {
            let Ok(mut st) = self.inner.lock() else { return };
            let now = Instant::now();

            let mut expired = Vec::new();
            let mut finished = Vec::new();
            for (&port, flow) in st.tcp.iter() {
                if !flow.open_ok && now.duration_since(flow.open_at) > OPEN_TIMEOUT {
                    expired.push(port);
                } else if flow.remote_fin && flow.app_fin {
                    finished.push(port);
                } else if let Some(t) = flow.closed_at {
                    if now.duration_since(t) > CLOSE_LINGER {
                        finished.push(port);
                    }
                }
            }
            for port in expired {
                if let Some(flow) = st.tcp.remove(&port) {
                    st.tcp_session.remove(&flow.session);
                    self.log.line(&format!(
                        "{}:{} 응답 없음 — 연결을 닫습니다",
                        fmt_ip(flow.remote),
                        flow.remote_port
                    ));
                    emit_segment(&mut st.ip_id, &flow.view(), flow.snd_nxt, flow.rcv_nxt, tcpseg::RST | tcpseg::ACK, &[], &mut out_p);
                }
            }
            for port in finished {
                if let Some(flow) = st.tcp.remove(&port) {
                    st.tcp_session.remove(&flow.session);
                }
            }

            let stale: Vec<u32> = st
                .udp
                .values()
                .filter(|f| now.duration_since(f.last) > UDP_IDLE)
                .map(|f| f.session)
                .collect();
            for s in stale {
                if let Some(f) = st.udp.remove(&s) {
                    st.udp_key.remove(&(f.local_port, f.remote, f.remote_port));
                }
            }

            self.stats
                .conns
                .store((st.tcp.len() + st.udp.len()) as i32, Ordering::Relaxed);

            if now.duration_since(st.last_ping) >= Duration::from_secs(5) {
                st.last_ping = now;
                out_f.push(Frame::new(msg::PING, 0, &frame::ping_payload(crate::util::now_ms())));
            }
            // 창 갱신 프레임이 늦게 와도 받아 둔 데이터가 갇히지 않도록 1초에 한 번은 내보낸다.
            let mut ip_id = st.ip_id;
            let ports: Vec<u16> = st.tcp.keys().copied().collect();
            for port in ports {
                if let Some(flow) = st.tcp.get_mut(&port) {
                    emit_to_app(&self.cfg, &mut ip_id, flow, &mut out_p);
                }
            }
            st.ip_id = ip_id;

            // 32KB 를 못 채운 자투리 크레딧도 1초마다 내보낸다 — 주는 폰이 마지막 몇 KB 때문에
            // 멈추는 일이 없도록(큰 덩어리는 ACK 경로에서 바로 내보낸다).
            report_windows(&mut st, &self.stats, 1, &mut out_f);
            st.queue(out_p, out_f);
        }
        self.drain();
    }

    pub fn flow_count(&self) -> usize {
        self.inner
            .lock()
            .map(|st| st.tcp.len() + st.udp.len())
            .unwrap_or(0)
    }

    /// 쌓인 것을 **쌓인 순서대로** 내보낸다.
    ///
    /// 내보내는 일은 한 번에 한 스레드만 한다(emit 잠금). 다른 스레드는 상태 잠금만 잡고
    /// 쌓아 두므로, TUN 쓰기가 느려도 USB 프레임 처리가 막히지 않는다.
    fn drain(&self) {
        let Ok(_emit) = self.emit.lock() else { return };
        loop {
            let items = {
                let Ok(mut st) = self.inner.lock() else { return };
                st.take_out()
            };
            if items.is_empty() {
                return;
            }
            for item in items {
                match item {
                    Out::Packet(pkt) => match self.tun.write_packet(&pkt) {
                        Ok(()) => {
                            self.stats.tun_tx_pkts.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            self.log.line(&format!("TUN 쓰기 실패: {e}"));
                            self.stats.link.store(LINK_ERROR, Ordering::Relaxed);
                            return;
                        }
                    },
                    Out::Frame(f) => {
                        if let Err(e) = self.link.send_frame(&f) {
                            self.log.line(&format!("USB 쓰기 실패: {e}"));
                            self.stats.link.store(LINK_ERROR, Ordering::Relaxed);
                            return;
                        }
                    }
                }
            }
        }
    }
}

// --- 패킷 생성 ------------------------------------------------------------

/// 앱으로 가는 TCP 세그먼트: 출발지가 상대 서버, 목적지가 이 폰의 TUN 주소.
fn emit_segment(
    ip_id: &mut u16,
    flow: &FlowView,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    out: &mut Vec<Vec<u8>>,
) {
    let mut seg = Vec::with_capacity(20 + payload.len());
    tcpseg::build(
        flow.remote,
        flow.local,
        flow.remote_port,
        flow.local_port,
        seq,
        ack,
        flags,
        65535,
        payload,
        &mut seg,
    );
    let mut pkt = Vec::with_capacity(20 + seg.len());
    *ip_id = ip_id.wrapping_add(1);
    ipv4::build(flow.remote, flow.local, PROTO_TCP, 64, *ip_id, &seg, &mut pkt);
    out.push(pkt);
}

fn emit_syn_ack(cfg: &ClientConfig, ip_id: &mut u16, flow: &FlowView, isn: u32, ack: u32, out: &mut Vec<Vec<u8>>) {
    let mut seg = Vec::with_capacity(24);
    tcpseg::build_syn_mss(
        flow.remote,
        flow.local,
        flow.remote_port,
        flow.local_port,
        isn,
        ack,
        tcpseg::SYN | tcpseg::ACK,
        65535,
        cfg.mss() as u16,
        &mut seg,
    );
    let mut pkt = Vec::with_capacity(44);
    *ip_id = ip_id.wrapping_add(1);
    ipv4::build(flow.remote, flow.local, PROTO_TCP, 64, *ip_id, &seg, &mut pkt);
    out.push(pkt);
}

// --- TUN → USB ------------------------------------------------------------

fn handle_tun(
    st: &mut State,
    cfg: &ClientConfig,
    log: &dyn Log,
    stats: &Stats,
    pkt: &[u8],
    out_p: &mut Vec<Vec<u8>>,
    out_f: &mut Vec<Frame>,
) {
    let Some(ip) = ipv4::parse(pkt) else { return };
    if !ipv4::verify_header_checksum(pkt) {
        log.line("IPv4 체크섬 오류 패킷 — 버림");
        return;
    }
    // TUN 에서 올라오는 패킷은 앱이 보낸 것: 출발지가 우리 TUN 주소다.
    if ip.hdr.src != cfg.tun_ip {
        return;
    }
    stats.tun_rx_pkts.fetch_add(1, Ordering::Relaxed);
    match ip.hdr.proto {
        PROTO_TCP => handle_tcp(st, cfg, log, stats, ip.hdr.dst, ip.payload, out_p, out_f),
        PROTO_UDP => handle_udp(st, cfg, log, stats, ip.hdr.dst, ip.payload, pkt, out_p, out_f),
        PROTO_ICMP => {
            if icmpv4::is_echo_request(ip.payload) {
                // ping 은 어느 주소로 보내든 그 주소에서 온 것처럼 응답한다.
                let reply = icmpv4::echo_reply(ip.payload);
                let mut p = Vec::new();
                st.ip_id = st.ip_id.wrapping_add(1);
                ipv4::build(ip.hdr.dst, cfg.tun_ip, PROTO_ICMP, 64, st.ip_id, &reply, &mut p);
                out_p.push(p);
            }
        }
        _ => {}
    }
}

fn alloc_session(st: &mut State) -> u32 {
    let s = st.next_session;
    st.next_session = st.next_session.wrapping_add(1).max(1);
    s
}

/// 앱이 보낸 세그먼트가 기대 순번보다 얼마나 뒤인지(재전송이면 건너뛸 바이트 수).
fn seq_offset(seq: u32, rcv_nxt: u32) -> Option<usize> {
    let d = rcv_nxt.wrapping_sub(seq);
    if d == 0 {
        Some(0)
    } else if d < 0x8000_0000 {
        Some(d as usize)
    } else {
        None
    }
}

fn handle_tcp(
    st: &mut State,
    cfg: &ClientConfig,
    log: &dyn Log,
    stats: &Stats,
    src: [u8; 4],
    payload: &[u8],
    out_p: &mut Vec<Vec<u8>>,
    out_f: &mut Vec<Frame>,
) {
    let Some(seg) = tcpseg::parse(payload) else { return };
    if !tcpseg::verify(src, cfg.tun_ip, payload) {
        log.line("TCP 체크섬 오류 세그먼트 — 버림");
        return;
    }
    let local_port = seg.src_port;
    let remote_port = seg.dst_port;
    let is_syn = seg.flags & tcpseg::SYN != 0 && seg.flags & tcpseg::ACK == 0;

    if is_syn {
        // 같은 로컬 포트로 새 SYN 이 오면 이전 흐름은 버린다.
        if let Some(old) = st.tcp.remove(&local_port) {
            st.tcp_session.remove(&old.session);
        }
        let session = alloc_session(st);
        let isn = st.rng.next_u32();
        let flow = TcpFlow {
            session,
            local: cfg.tun_ip,
            local_port,
            remote: src,
            remote_port,
            rcv_nxt: seg.seq.wrapping_add(1),
            snd_nxt: isn.wrapping_add(1),
            snd_una: isn.wrapping_add(1),
            acked: 0,
            open_ok: false,
            open_at: Instant::now(),
            pending: VecDeque::new(),
            pending_bytes: 0,
            // SYN 이 실어 온 앱의 수신 창 — 첫 ACK 부터는 ACK 마다 갱신된다.
            app_wnd: seg.window as u32,
            to_app: VecDeque::new(),
            to_app_bytes: 0,
            fin_pending: false,
            app_fin: false,
            remote_fin: false,
            closed_at: None,
            last: Instant::now(),
        };
        let view = flow.view();
        emit_syn_ack(cfg, &mut st.ip_id, &view, isn, flow.rcv_nxt, out_p);
        out_f.push(Frame::new(
            msg::TCP_OPEN,
            session,
            &frame::open_payload(src, remote_port),
        ));
        stats.tcp_open.fetch_add(1, Ordering::Relaxed);
        log.line(&format!("연결 요청 {}:{} (세션 {})", fmt_ip(src), remote_port, session));
        st.tcp.insert(local_port, flow);
        st.tcp_session.insert(session, local_port);
        return;
    }

    let Some(mut flow) = st.tcp.remove(&local_port) else {
        // 모르는 세그먼트 — 앱이 연결이 없다고 알도록 RST.
        if seg.flags & tcpseg::RST == 0 {
            let view = FlowView {
                local: cfg.tun_ip,
                local_port,
                remote: src,
                remote_port,
            };
            let ack = seg.seq.wrapping_add(seg.payload.len() as u32);
            emit_segment(&mut st.ip_id, &view, seg.ack, ack, tcpseg::RST | tcpseg::ACK, &[], out_p);
        }
        return;
    };

    if flow.remote != src || flow.remote_port != remote_port {
        st.tcp.insert(local_port, flow);
        return;
    }
    flow.last = Instant::now();

    // 앱이 보낸 ACK — "이 순번까지 앱 소켓 버퍼에 들어갔다"는 뜻이므로 소비한 양으로 센다.
    // (받는 폰이 이만큼 크레딧을 돌려주면 주는 폰이 다시 보낸다 — 흐름 제어의 기준점)
    if seg.flags & tcpseg::ACK != 0 {
        // 앱이 광고한 창을 기억한다 — 창이 열린 만큼 받아 둔 데이터를 이어서 내보낸다.
        flow.app_wnd = seg.window as u32;
        let acked = seg.ack.wrapping_sub(flow.snd_una);
        let outstanding = flow.snd_nxt.wrapping_sub(flow.snd_una);
        if acked > 0 && acked <= outstanding {
            flow.snd_una = seg.ack;
            flow.acked = flow.acked.saturating_add(acked as usize);
        }
        emit_to_app(cfg, &mut st.ip_id, &mut flow, out_p);
    }

    if seg.flags & tcpseg::RST != 0 {
        st.tcp_session.remove(&flow.session);
        out_f.push(Frame::new(msg::TCP_CLOSE, flow.session, &[frame::CLOSE_RST]));
        return;
    }

    let mut ack_needed = false;
    let len = seg.payload.len();
    if len > 0 {
        match seq_offset(seg.seq, flow.rcv_nxt) {
            Some(skip) if skip < len => {
                let fresh_len = len - skip;
                flow.rcv_nxt = flow.rcv_nxt.wrapping_add(fresh_len as u32);
                if flow.open_ok {
                    let session = flow.session;
                    for chunk in seg.payload[skip..].chunks(cfg.mss()) {
                        out_f.push(Frame::new(msg::TCP_DATA, session, chunk));
                    }
                } else {
                    let data = seg.payload[skip..].to_vec();
                    flow.pending_push(&data);
                }
            }
            _ => {}
        }
        ack_needed = true;
    }

    if seg.flags & tcpseg::FIN != 0 {
        flow.rcv_nxt = flow.rcv_nxt.wrapping_add(1);
        flow.app_fin = true;
        if flow.closed_at.is_none() {
            flow.closed_at = Some(Instant::now());
        }
        out_f.push(Frame::new(msg::TCP_CLOSE, flow.session, &[frame::CLOSE_FIN]));
        ack_needed = true;
    }

    if ack_needed {
        let view = flow.view();
        emit_segment(&mut st.ip_id, &view, flow.snd_nxt, flow.rcv_nxt, tcpseg::ACK, &[], out_p);
    }
    st.tcp.insert(local_port, flow);
}

fn handle_udp(
    st: &mut State,
    cfg: &ClientConfig,
    log: &dyn Log,
    stats: &Stats,
    src: [u8; 4],
    payload: &[u8],
    original: &[u8],
    out_p: &mut Vec<Vec<u8>>,
    out_f: &mut Vec<Frame>,
) {
    let Some(dg) = udpseg::parse(payload) else { return };
    if !udpseg::verify(src, cfg.tun_ip, payload) {
        log.line("UDP 체크섬 오류 데이터그램 — 버림");
        return;
    }
    if dg.dst_port == QUIC_PORT {
        // QUIC(HTTP/3) 는 이 터널로 감당이 안 된다 — 중계하지 않고 포트 도달 불가로 되돌린다.
        let n = stats.udp_blocked.fetch_add(1, Ordering::Relaxed) + 1;
        if n == 1 || n % 500 == 0 {
            log.line(&format!(
                "QUIC(UDP 443) 차단 — TCP 로 폴백 유도 (누적 {n}개)"
            ));
        }
        let msg = icmpv4::port_unreachable(original);
        let mut pkt = Vec::with_capacity(20 + msg.len());
        st.ip_id = st.ip_id.wrapping_add(1);
        ipv4::build(src, cfg.tun_ip, PROTO_ICMP, 64, st.ip_id, &msg, &mut pkt);
        out_p.push(pkt);
        return;
    }
    let key = (dg.src_port, src, dg.dst_port);
    let session = match st.udp_key.get(&key).copied() {
        Some(s) => s,
        None => {
            let s = alloc_session(st);
            st.udp.insert(
                s,
                UdpFlow {
                    session: s,
                    local: cfg.tun_ip,
                    local_port: dg.src_port,
                    remote: src,
                    remote_port: dg.dst_port,
                    last: Instant::now(),
                },
            );
            st.udp_key.insert(key, s);
            out_f.push(Frame::new(msg::UDP_OPEN, s, &frame::open_payload(src, dg.dst_port)));
            stats.udp_open.fetch_add(1, Ordering::Relaxed);
            s
        }
    };
    if let Some(flow) = st.udp.get_mut(&session) {
        flow.last = Instant::now();
    }
    out_f.push(Frame::new(msg::UDP_DGRAM, session, dg.payload));
}

// --- 흐름 제어 -----------------------------------------------------------

/// 주는 폰이 보낸 TCP 데이터를 앱(TUN) 쪽으로 내보낸다.
///
/// 앱이 광고한 창 안에 들어가는 만큼만 곧바로 세그먼트로 만들고, 넘는 몫은 [`TcpFlow::to_app`]
/// 에 받아 두었다가 앱의 ACK 마다 [`emit_to_app`] 이 이어서 내보낸다. 창보다 앞서 밀어 넣으면
/// 앱 커널이 그 세그먼트를 버리고 이 스택은 재전송을 하지 않으므로, 그 흐름은 영영 멈춘다.
fn deliver_to_app(
    cfg: &ClientConfig,
    ip_id: &mut u16,
    flow: &mut TcpFlow,
    data: &[u8],
    out: &mut Vec<Vec<u8>>,
) {
    // 앞선 데이터가 밀려 있으면 순서를 지키기 위해 새 데이터도 뒤에 붙인다.
    let room = if flow.to_app.is_empty() { flow.to_app_room() } else { 0 };
    let direct = room.min(data.len());
    if direct > 0 {
        let view = flow.view();
        let ack = flow.rcv_nxt;
        let mut seq = flow.snd_nxt;
        for part in data[..direct].chunks(cfg.mss()) {
            emit_segment(ip_id, &view, seq, ack, tcpseg::ACK | tcpseg::PSH, part, out);
            seq = seq.wrapping_add(part.len() as u32);
        }
        flow.snd_nxt = seq;
    }
    if direct < data.len() {
        flow.to_app_push(&data[direct..]);
    }
    emit_to_app(cfg, ip_id, flow, out);
}

/// 앱 창이 열린 만큼 받아 둔 데이터를 세그먼트로 내보낸다(순서 그대로).
///
/// 다 내보낸 뒤에 미뤄 둔 FIN([`TcpFlow::fin_pending`])이 있으면 그때 FIN 을 보낸다.
fn emit_to_app(cfg: &ClientConfig, ip_id: &mut u16, flow: &mut TcpFlow, out: &mut Vec<Vec<u8>>) {
    loop {
        let room = flow.to_app_room();
        if room == 0 {
            return;
        }
        let Some(front_len) = flow.to_app.front().map(|f| f.len()) else { break };
        if front_len == 0 {
            flow.to_app.pop_front();
            continue;
        }
        let take = room.min(front_len);
        // 내보내는 동안 `flow` 를 다시 빌리므로 조각을 먼저 떠 둔다(작은 조각만 생긴다).
        let part_data = flow
            .to_app
            .front()
            .map(|f| f[..take].to_vec())
            .unwrap_or_default();
        let view = flow.view();
        let ack = flow.rcv_nxt;
        let mut seq = flow.snd_nxt;
        for part in part_data.chunks(cfg.mss()) {
            emit_segment(ip_id, &view, seq, ack, tcpseg::ACK | tcpseg::PSH, part, out);
            seq = seq.wrapping_add(part.len() as u32);
        }
        flow.snd_nxt = seq;
        flow.to_app_bytes -= take;
        if take == front_len {
            flow.to_app.pop_front();
        } else {
            let rest = flow
                .to_app
                .front()
                .map(|f| f[take..].to_vec())
                .unwrap_or_default();
            flow.to_app.pop_front();
            flow.to_app.push_front(rest);
        }
    }
    // 받아 둔 데이터를 다 내보냈다 — 미뤄 둔 FIN 이 있으면 이제 보낸다.
    if flow.fin_pending {
        let view = flow.view();
        let seq = flow.snd_nxt;
        let ack = flow.rcv_nxt;
        emit_segment(ip_id, &view, seq, ack, tcpseg::FIN | tcpseg::ACK, &[], out);
        flow.snd_nxt = seq.wrapping_add(1);
        flow.remote_fin = true;
        flow.fin_pending = false;
        if flow.closed_at.is_none() {
            flow.closed_at = Some(Instant::now());
        }
    }
}

/// 앱이 ACK 한 바이트가 `min_bytes` 이상 모인 흐름마다 `TCP_WINDOW` 로 크레딧을 돌려준다.
///
/// 프로토콜 3 미만(구버전 주는 폰)에게는 보내지 않는다 — 그쪽은 이 프레임을 모른다.
fn report_windows(st: &mut State, stats: &Stats, min_bytes: usize, out_f: &mut Vec<Frame>) {
    if stats.peer_ver.load(Ordering::Relaxed) < frame::FLOW_VER {
        return;
    }
    for flow in st.tcp.values_mut() {
        if flow.acked == 0 || flow.acked < min_bytes {
            continue;
        }
        let n = flow.acked.min(u32::MAX as usize) as u32;
        flow.acked = 0;
        out_f.push(Frame::new(
            msg::TCP_WINDOW,
            flow.session,
            &frame::window_payload(n),
        ));
    }
}

// --- USB → TUN ------------------------------------------------------------

/// 상대 앱 버전(HELLO 3번째 바이트부터)을 기록하고, 처음 드러날 때 한 줄 남긴다.
/// 구버전 상대의 HELLO 에는 이 값이 없어 0(모름)이 된다.
fn note_peer_app_ver(stats: &Stats, log: &dyn Log, payload: &[u8]) {
    let app = frame::parse_app_ver(payload);
    let prev = stats.peer_app_ver.swap(app, Ordering::Relaxed);
    if app != 0 && prev != app {
        log.line(&format!(
            "상대 앱 v{} — {}",
            crate::version_text(app),
            if app < crate::VERSION {
                "내 앱이 더 새 버전입니다(USB 로 보낼 수 있음)"
            } else if app > crate::VERSION {
                "상대 앱이 더 새 버전입니다"
            } else {
                "같은 버전"
            }
        ));
    }
}

fn handle_frame(
    st: &mut State,
    cfg: &ClientConfig,
    log: &dyn Log,
    stats: &Stats,
    f: &Frame,
    out_p: &mut Vec<Vec<u8>>,
    out_f: &mut Vec<Frame>,
) {
    match f.typ {
        msg::TCP_OPEN_OK => {
            let Some(&port) = st.tcp_session.get(&f.session) else { return };
            let pending = match st.tcp.get_mut(&port) {
                Some(flow) => {
                    flow.open_ok = true;
                    flow.take_pending()
                }
                None => return,
            };
            for chunk in pending {
                for part in chunk.chunks(cfg.mss()) {
                    out_f.push(Frame::new(msg::TCP_DATA, f.session, part));
                }
            }
        }
        msg::TCP_OPEN_FAIL => {
            let Some(&port) = st.tcp_session.get(&f.session) else { return };
            if let Some(flow) = st.tcp.remove(&port) {
                st.tcp_session.remove(&f.session);
                log.line(&format!(
                    "상대가 연결하지 못했습니다: {}:{}",
                    fmt_ip(flow.remote),
                    flow.remote_port
                ));
                let view = flow.view();
                emit_segment(&mut st.ip_id, &view, flow.snd_nxt, flow.rcv_nxt, tcpseg::RST | tcpseg::ACK, &[], out_p);
                stats.failed.fetch_add(1, Ordering::Relaxed);
            }
        }
        msg::TCP_DATA => {
            let Some(&port) = st.tcp_session.get(&f.session) else { return };
            // `MutexGuard` 를 거친 두 필드를 동시에 빌리지 않으려고 ip_id 는 잠시 떠 둔다.
            let mut ip_id = st.ip_id;
            if let Some(flow) = st.tcp.get_mut(&port) {
                deliver_to_app(cfg, &mut ip_id, flow, &f.payload, out_p);
            }
            st.ip_id = ip_id;
        }
        msg::TCP_CLOSE => {
            let reason = f.payload.first().copied().unwrap_or(frame::CLOSE_FIN);
            let Some(&port) = st.tcp_session.get(&f.session) else { return };
            let Some(mut flow) = st.tcp.remove(&port) else { return };
            let view = flow.view();
            let seq = flow.snd_nxt;
            let ack = flow.rcv_nxt;
            if reason == frame::CLOSE_RST || reason == frame::CLOSE_ERROR {
                emit_segment(&mut st.ip_id, &view, seq, ack, tcpseg::RST | tcpseg::ACK, &[], out_p);
                st.tcp_session.remove(&f.session);
                return;
            }
            if !flow.remote_fin && !flow.fin_pending {
                if flow.to_app_bytes > 0 {
                    // 앱 창이 닫혀 아직 못 내보낸 데이터가 있다 — FIN 은 그 데이터 뒤에 보낸다
                    // (FIN 을 먼저 보내면 앱이 그 데이터를 받지 못한 채 연결이 끝난다).
                    flow.fin_pending = true;
                    let mut ip_id = st.ip_id;
                    emit_to_app(cfg, &mut ip_id, &mut flow, out_p);
                    st.ip_id = ip_id;
                } else {
                    emit_segment(&mut st.ip_id, &view, seq, ack, tcpseg::FIN | tcpseg::ACK, &[], out_p);
                    flow.snd_nxt = seq.wrapping_add(1);
                    flow.remote_fin = true;
                    if flow.closed_at.is_none() {
                        flow.closed_at = Some(Instant::now());
                    }
                }
            }
            st.tcp.insert(port, flow);
        }
        msg::UDP_DGRAM => {
            let Some(flow) = st.udp.get(&f.session) else { return };
            if f.payload.len() > crate::UDP_MAX_PAYLOAD {
                // TUN MTU 를 넘는 데이터그램은 커널이 버린다 — 넣지 않고 세기만 한다
                // (주는 폰이 v2.0.0 이하라 아직 걸러 주지 않을 때의 안전장치).
                let n = stats.udp_oversized.fetch_add(1, Ordering::Relaxed) + 1;
                if n == 1 || n % 500 == 0 {
                    log.line(&format!(
                        "UDP {}:{} — MTU 초과 {}바이트 데이터그램을 버렸습니다 (누적 {n}개)",
                        fmt_ip(flow.remote),
                        flow.remote_port,
                        f.payload.len()
                    ));
                }
                return;
            }
            let view = FlowView {
                local: flow.local,
                local_port: flow.local_port,
                remote: flow.remote,
                remote_port: flow.remote_port,
            };
            let mut dg = Vec::with_capacity(8 + f.payload.len());
            udpseg::build(view.remote, view.local, view.remote_port, view.local_port, &f.payload, &mut dg);
            let mut pkt = Vec::with_capacity(20 + dg.len());
            st.ip_id = st.ip_id.wrapping_add(1);
            ipv4::build(view.remote, view.local, PROTO_UDP, 64, st.ip_id, &dg, &mut pkt);
            out_p.push(pkt);
            if let Some(flow) = st.udp.get_mut(&f.session) {
                flow.last = Instant::now();
            }
        }
        msg::PING => {
            out_f.push(Frame::new(msg::PONG, 0, &f.payload));
        }
        msg::PONG => {
            if let Some(sent) = frame::parse_ping(&f.payload) {
                let now = crate::util::now_ms();
                if now >= sent {
                    stats.rtt_ms.store((now - sent).min(9_999) as u32, Ordering::Relaxed);
                }
            }
        }
        msg::HELLO => {
            if let Some(&ver) = f.payload.first() {
                stats.peer_ver.store(ver, Ordering::Relaxed);
            }
            note_peer_app_ver(stats, log, &f.payload);
            if let Some(&role) = f.payload.get(1) {
                stats.peer_role.store(role, Ordering::Relaxed);
                log.line(&format!(
                    "상대 폰 연결됨 — {}",
                    if role == frame::ROLE_SERVER {
                        "인터넷 주기(서버)"
                    } else {
                        "인터넷 받기(클라이언트)"
                    }
                ));
            }
            out_f.push(Frame::new(msg::HELLO_ACK, 0, &frame::hello_payload(frame::ROLE_CLIENT)));
        }
        msg::HELLO_ACK => {
            if let Some(&ver) = f.payload.first() {
                stats.peer_ver.store(ver, Ordering::Relaxed);
            }
            note_peer_app_ver(stats, log, &f.payload);
            if let Some(&role) = f.payload.get(1) {
                stats.peer_role.store(role, Ordering::Relaxed);
            }
        }
        _ => {}
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn test_flow(app_wnd: u32) -> TcpFlow {
        TcpFlow {
            session: 1,
            local: crate::TUN_IP,
            local_port: 40000,
            remote: [93, 184, 216, 34],
            remote_port: 443,
            rcv_nxt: 1000,
            snd_nxt: 5000,
            snd_una: 5000,
            acked: 0,
            app_wnd,
            to_app: VecDeque::new(),
            to_app_bytes: 0,
            fin_pending: false,
            open_ok: true,
            open_at: Instant::now(),
            pending: VecDeque::new(),
            pending_bytes: 0,
            app_fin: false,
            remote_fin: false,
            closed_at: None,
            last: Instant::now(),
        }
    }

    /// 내보낸 패킷의 (순번, 페이로드 길이) 목록 — TUN 으로 나간 TCP 세그먼트만.
    fn segments(out: &[Vec<u8>]) -> Vec<(u32, usize)> {
        out.iter()
            .filter_map(|p| {
                let ip = crate::ipv4::parse(p)?;
                let seg = crate::tcpseg::parse(ip.payload)?;
                Some((seg.seq, seg.payload.len()))
            })
            .collect()
    }

    fn payload_bytes(out: &[Vec<u8>]) -> usize {
        segments(out).iter().map(|(_, n)| n).sum()
    }

    #[test]
    fn flow_window_is_two_megabytes_and_the_app_buffer_keeps_up() {
        // 주는 폰의 크레딧(2MB)을 받는 폰이 그대로 받아 둘 수 있어야 흐름 제어가 성립한다.
        assert_eq!(crate::server::INITIAL_CREDIT, 2 * 1024 * 1024);
        assert!(TO_APP_LIMIT >= crate::server::INITIAL_CREDIT);
    }

    #[test]
    fn data_within_the_app_window_goes_out_at_once() {
        let cfg = ClientConfig::default();
        let mut flow = test_flow(65535);
        let mut ip_id = 1u16;
        let mut out = Vec::new();
        let data = vec![0x41u8; 32 * 1024];

        deliver_to_app(&cfg, &mut ip_id, &mut flow, &data, &mut out);

        assert_eq!(payload_bytes(&out), data.len(), "창 안이면 그대로 내보낸다");
        assert_eq!(flow.to_app_bytes, 0, "받아 둘 것이 없다");
        assert_eq!(flow.snd_nxt, 5000 + data.len() as u32, "순번이 보낸 만큼 늘어난다");
        // 세그먼트는 MSS 단위로 나뉘고 순번이 이어진다.
        let segs = segments(&out);
        assert!(segs.len() >= 2);
        let mut expect = 5000u32;
        for (seq, len) in segs {
            assert_eq!(seq, expect, "세그먼트 순번이 끊기면 앱이 버린다");
            expect = expect.wrapping_add(len as u32);
        }
    }

    #[test]
    fn data_beyond_the_app_window_waits_then_flushes_on_ack() {
        let cfg = ClientConfig::default();
        // 앱 창 64KB 에 96KB 를 밀어 넣는다 — 64KB 만 나가고 32KB 는 받아 둔다.
        let mut flow = test_flow(64 * 1024);
        let mut ip_id = 1u16;
        let mut out = Vec::new();
        let data = vec![0x42u8; 96 * 1024];

        deliver_to_app(&cfg, &mut ip_id, &mut flow, &data, &mut out);
        assert_eq!(payload_bytes(&out), 64 * 1024, "창을 넘겨 내보내지 않는다");
        assert_eq!(flow.to_app_bytes, 32 * 1024);

        // 앱이 64KB 를 ACK 하고 창을 다시 64KB 로 열었다.
        flow.snd_una = flow.snd_una.wrapping_add(64 * 1024);
        flow.app_wnd = 64 * 1024;
        let mut out2 = Vec::new();
        emit_to_app(&cfg, &mut ip_id, &mut flow, &mut out2);
        assert_eq!(payload_bytes(&out2), 32 * 1024, "창이 열린 만큼 이어서 내보낸다");
        assert_eq!(flow.to_app_bytes, 0, "받아 둔 것이 비었다");
        assert_eq!(
            segments(&out2)[0].0,
            5000 + 64 * 1024,
            "이어 보낼 순번이 맞아야 한다"
        );
        assert_eq!(flow.snd_nxt, 5000 + 96 * 1024);
    }

    #[test]
    fn a_closed_app_window_buffers_and_never_overflows_the_credit() {
        let cfg = ClientConfig::default();
        let mut flow = test_flow(0);
        let mut ip_id = 1u16;
        let mut out = Vec::new();

        // 창이 0 이면 아무것도 내보내지 않고 받아만 둔다.
        deliver_to_app(&cfg, &mut ip_id, &mut flow, &vec![7u8; 32 * 1024], &mut out);
        assert!(out.is_empty());
        assert_eq!(flow.to_app_bytes, 32 * 1024);

        // 크레딧(2MB)을 다 채우고 한 프레임 더 와도 한도를 넘지 않는다.
        flow.to_app_push(&vec![8u8; crate::server::INITIAL_CREDIT]);
        deliver_to_app(&cfg, &mut ip_id, &mut flow, &[9u8; 32 * 1024], &mut out);
        assert_eq!(flow.to_app_bytes, TO_APP_LIMIT, "한도까지만 받아 둔다");
        assert!(out.is_empty());
    }

    #[test]
    fn deferred_fin_waits_until_buffered_data_is_delivered() {
        let cfg = ClientConfig::default();
        let mut flow = test_flow(0);
        let mut ip_id = 1u16;
        let mut out = Vec::new();
        deliver_to_app(&cfg, &mut ip_id, &mut flow, &[5u8; 8 * 1024], &mut out);
        assert!(out.is_empty());

        // 주는 폰이 FIN 을 보냈다 — 하지만 받아 둔 데이터가 남아 있으면 FIN 은 미룬다.
        flow.fin_pending = true;
        emit_to_app(&cfg, &mut ip_id, &mut flow, &mut out);
        assert!(out.is_empty(), "받아 둔 데이터보다 FIN 이 먼저 나가면 앱이 데이터를 잃는다");
        assert!(!flow.remote_fin);

        // 앱이 창을 열면 데이터가 모두 나가고 그 **뒤에** FIN 이 나간다.
        flow.app_wnd = 65_535;
        emit_to_app(&cfg, &mut ip_id, &mut flow, &mut out);
        assert_eq!(payload_bytes(&out), 8 * 1024);
        let last = out.last().expect("마지막 패킷");
        let ip = crate::ipv4::parse(last).expect("ipv4");
        let seg = crate::tcpseg::parse(ip.payload).expect("tcp");
        assert!(seg.flags & tcpseg::FIN != 0, "데이터 뒤에 FIN");
        assert!(seg.payload.is_empty());
        assert!(flow.remote_fin && !flow.fin_pending);
        assert_eq!(flow.to_app_bytes, 0);
    }

    #[test]
    fn window_reopening_flushes_buffered_data_in_order() {
        let cfg = ClientConfig::default();
        let mut flow = test_flow(0);
        let mut ip_id = 1u16;
        let mut out = Vec::new();
        deliver_to_app(&cfg, &mut ip_id, &mut flow, &[1u8; 10 * 1024], &mut out);
        deliver_to_app(&cfg, &mut ip_id, &mut flow, &[2u8; 10 * 1024], &mut out);
        assert_eq!(flow.to_app_bytes, 20 * 1024);

        flow.app_wnd = 65535;
        emit_to_app(&cfg, &mut ip_id, &mut flow, &mut out);
        assert_eq!(payload_bytes(&out), 20 * 1024, "두 덩이 모두 나간다");
        assert_eq!(flow.to_app_bytes, 0);
        assert_eq!(flow.snd_nxt, 5000 + 20 * 1024);
    }
}
