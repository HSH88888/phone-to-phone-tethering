//! 인터넷을 **주는** 폰: USB 프레임 ↔ 실제 인터넷(`std::net`) 중계.
//!
//! 클라이언트가 `MSG_TCP_OPEN` 을 보내면 실제 `TcpStream` 을 열어 양방향으로 복사하고,
//! `MSG_UDP_OPEN`/`MSG_UDP_DGRAM` 은 세션마다 `UdpSocket` 을 하나씩 열어 중계한다.
//! USB 파이프는 신뢰할 수 있는 바이트 스트림으로 보므로 TCP 재전송은 하지 않는다.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::apk::ApkXfer;
use crate::frame::{self, msg, Frame};
use crate::linkio::LinkWriter;
use crate::log::Log;
use crate::stats::Stats;
use crate::util::fmt_ip;

/// 한 프레임에 담는 최대 바이트 — 32KB(프로토콜 2 이상 상대).
///
/// 예전에는 1400 이었다. 그러면 `Mutex` 잠금·`flush()` 가 1.4KB 마다 한 번씩 일어나
/// 작은 파일 하나 받는 데도 잠금이 수천 번 일어났다.
const MAX_CHUNK: usize = 32 * 1024;

/// 구버전(프로토콜 1) 상대에게 쓸 프레임 크기 — 1600바이트 프레임까지만 받는다.
const LEGACY_CHUNK: usize = 1400;

fn chunk_for(stats: &Stats) -> usize {
    if stats.peer_ver.load(Ordering::Relaxed) >= frame::FRAME_VER_32K {
        MAX_CHUNK
    } else {
        LEGACY_CHUNK
    }
}

/// TCP 흐름 제어를 쓸 상대인가(프로토콜 3 이상). 그 아래 상대는 예전처럼 묵묵히 밀어 넣는다.
///
/// `PROTO_VER`(4)가 아니라 기능 판 `FLOW_VER`(3)와 비교한다 — v2.0.2 상대도 크레딧을 쓴다.
fn flow_control_for(stats: &Stats) -> bool {
    stats.peer_ver.load(Ordering::Relaxed) >= frame::FLOW_VER
}

/// 세션 하나에 줄 처음 크레딧 — 받는 폰 앱 판에 따라 고른다.
///
/// v2.0.8 부터 받는 폰은 앱 창(최대 64KB)을 넘는 몫을 2MB 까지 받아 두었다가 창이 열릴 때
/// 내보낸다. 그보다 오래된 받는 폰은 밀어 넣는 대로 TUN 에 써서 넘치는 세그먼트를 커널이
/// 버리므로(그 폰은 재전송도 않는다) 예전 크레딧을 쓴다.
fn credit_for(stats: &Stats) -> usize {
    if stats.peer_app_ver.load(Ordering::Relaxed) >= WINDOWED_APP_VER {
        INITIAL_CREDIT
    } else {
        LEGACY_CREDIT
    }
}

/// 세션마다 처음 주는 크레딧 — 2MB(v2.0.8 에서 256KB 에서 늘렸다).
///
/// USB 한 번에 이만큼은 밀어 넣어도 받는 폰이 받아 둘 수 있는 양이다(받는 폰의 버퍼도 2MB).
/// 이 통이 작으면 고지연·고속(30~50Mbps+) 회선에서 크레딧을 기다리며 자주 서게 된다.
pub const INITIAL_CREDIT: usize = 2 * 1024 * 1024;

/// v2.0.8 이전 받는 폰에 쓰는 크레딧 — 그 폰들은 받은 만큼 바로 TUN 에 썼다.
///
/// 앱 창(창 확장 협상이 없어 최대 64KB)을 넘는 세그먼트는 앱 커널이 버리므로, 크게 풀면
/// 오히려 흐름이 멈춘다. 버전을 모르거나(v0) v2.0.8 보다 오래됐으면 이 값을 쓴다.
const LEGACY_CREDIT: usize = 256 * 1024;

/// 받는 폰 앱이 "앱 창을 넘는 몫을 받아 두는" 버전 — 이 판부터 2MB 크레딧을 쓴다.
const WINDOWED_APP_VER: u32 = 2_00_08;

/// 크레딧이 바닥났을 때 깨어나 중지·종료를 확인하는 간격.
const CREDIT_WAIT_SLICE: Duration = Duration::from_millis(100);

/// 한 TCP 세션의 송신 크레딧. 받는 폰이 소비한 만큼만 돌려주므로,
/// 주는 폰은 그 이상 USB 로 밀어 넣지 않고 기다린다(백프레셔).
struct Credit {
    avail: usize,
    closed: bool,
}

struct Flow {
    credit: Mutex<Credit>,
    cv: Condvar,
    /// 이 흐름에 돌려줄 수 있는 크레딧의 상한([`credit_for`] 가 고른다).
    cap: usize,
}

impl Flow {
    fn new(initial: usize) -> Flow {
        Flow {
            credit: Mutex::new(Credit {
                avail: initial,
                closed: false,
            }),
            cv: Condvar::new(),
            cap: initial,
        }
    }

    /// 받는 폰이 소비했다고 알린 바이트만큼 크레딧을 돌려준다.
    fn add(&self, n: usize) {
        if let Ok(mut c) = self.credit.lock() {
            // 돌려줄 수 있는 최대치는 그 흐름의 크레딧 상한이다 — 소비 보고는 보낸 양을 넘지 않는다.
            c.avail = (c.avail + n).min(self.cap);
            self.cv.notify_all();
        }
    }

    /// 세션이 끝났다 — 기다리는 스레드를 즉시 깨운다.
    fn close(&self) {
        if let Ok(mut c) = self.credit.lock() {
            c.closed = true;
            self.cv.notify_all();
        }
    }

    /// `want` 바이트만큼 보낼 수 있을 때까지 기다린다. 돌려주는 값은 실제로 보낼 수 있는 양
    /// (크레딧이 모자라면 그만큼만). 중지·종료·세션 닫힘이면 `None`.
    fn acquire(&self, want: usize, stop: &AtomicBool, stats: &Stats) -> Option<usize> {
        let mut c = self.credit.lock().ok()?;
        let mut waited = false;
        loop {
            if c.closed || stop.load(Ordering::Relaxed) {
                return None;
            }
            if c.avail > 0 {
                if waited {
                    stats.flow_stalls.fetch_add(1, Ordering::Relaxed);
                }
                let take = want.min(c.avail);
                c.avail -= take;
                return Some(take);
            }
            waited = true;
            // 시한부로 기다린다 — 알림이 없어도 중지 플래그를 확인하려고 100ms 마다 깨어난다.
            c = self.cv.wait_timeout(c, CREDIT_WAIT_SLICE).ok()?.0;
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ServerConfig {
    pub connect_timeout: Duration,
    pub udp_idle: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            connect_timeout: Duration::from_secs(6),
            udp_idle: Duration::from_secs(120),
        }
    }
}

enum TcpCmd {
    Data(Vec<u8>),
    Close,
}

enum Sess {
    Tcp {
        tx: mpsc::Sender<TcpCmd>,
        flow: Arc<Flow>,
    },
    Udp {
        tx: mpsc::Sender<Vec<u8>>,
    },
}

pub struct Server {
    link: Arc<LinkWriter>,
    stats: Arc<Stats>,
    log: Arc<dyn Log>,
    sessions: Arc<Mutex<HashMap<u32, Sess>>>,
    cfg: ServerConfig,
    last_ping: Mutex<Instant>,
    /// 엔진 중지 스레드 — 크레딧을 기다리는 중계 스레드가 즉시 깨어나도록.
    stop: Arc<AtomicBool>,
    /// 앱(APK) USB 전송 — 있으면 `APK_*` 프레임은 중계 대신 여기로 간다.
    apk: Option<Arc<ApkXfer>>,
}

impl Server {
    pub fn new(
        link: Arc<LinkWriter>,
        stats: Arc<Stats>,
        log: Arc<dyn Log>,
        cfg: ServerConfig,
        stop: Arc<AtomicBool>,
    ) -> Self {
        Server::with_apk(link, stats, log, cfg, stop, None)
    }

    /// APK 전송을 함께 다루는 중계기(엔진이 쓰는 쪽).
    pub fn with_apk(
        link: Arc<LinkWriter>,
        stats: Arc<Stats>,
        log: Arc<dyn Log>,
        cfg: ServerConfig,
        stop: Arc<AtomicBool>,
        apk: Option<Arc<ApkXfer>>,
    ) -> Self {
        Server {
            link,
            stats,
            log,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            cfg,
            last_ping: Mutex::new(Instant::now()),
            stop,
            apk,
        }
    }

    pub fn hello(&self) {
        let _ = self
            .link
            .send(msg::HELLO, 0, &frame::hello_payload(frame::ROLE_SERVER));
    }

    pub fn on_frame(&self, f: &Frame) {
        // 앱(APK) 전송 프레임은 인터넷 중계와 무관하다 — 전송 관리자로 넘긴다.
        if let Some(apk) = &self.apk {
            if apk.on_frame(f) {
                return;
            }
        }
        match f.typ {
            msg::TCP_OPEN => {
                let Some((ip, port)) = frame::parse_open(&f.payload) else { return };
                if self.contains(f.session) {
                    return;
                }
                self.spawn_tcp(f.session, ip, port);
            }
            msg::TCP_DATA => {
                self.with_tcp(f.session, |tx| {
                    let _ = tx.send(TcpCmd::Data(f.payload.clone()));
                });
            }
            msg::TCP_CLOSE => {
                self.with_tcp(f.session, |tx| {
                    let _ = tx.send(TcpCmd::Close);
                });
                self.remove_session(f.session);
            }
            msg::TCP_WINDOW => {
                // 받는 폰이 소비한 바이트를 알려 왔다 — 크레딧을 돌려주고 중계 스레드를 깨운다.
                if let Some(n) = frame::parse_window(&f.payload) {
                    self.with_flow(f.session, |flow| flow.add(n as usize));
                }
            }
            msg::UDP_OPEN => {
                let Some((ip, port)) = frame::parse_open(&f.payload) else { return };
                if self.contains(f.session) {
                    return;
                }
                self.spawn_udp(f.session, ip, port);
            }
            msg::UDP_DGRAM => {
                let mut ok = false;
                self.with_udp(f.session, |tx| {
                    ok = tx.send(f.payload.clone()).is_ok();
                });
                if !ok {
                    self.remove_session(f.session);
                }
            }
            msg::PING => {
                let _ = self.link.send(msg::PONG, 0, &f.payload);
            }
            msg::PONG => {
                if let Some(sent) = frame::parse_ping(&f.payload) {
                    let now = crate::util::now_ms();
                    if now >= sent {
                        self.stats.rtt_ms.store((now - sent).min(9_999) as u32, Ordering::Relaxed);
                    }
                }
            }
            msg::HELLO => {
                // 상대 폰이 엔진을 **새로 열었다** — 그 전에 맺어 둔 세션은 모두 죽은 것이다
                // (상대 앱의 TCP 연결도 사라졌다). 상대는 세션 번호를 1부터 다시 매기므로,
                // 옛 세션을 남겨 두면 새 `TCP_OPEN` 이 `contains` 에 걸려 **조용히 버려진다** —
                // USB 가 끊겼다 다시 붙은 뒤 인터넷이 응답 없이 멈추던 원인.
                self.drop_all_sessions();
                if let Some(&role) = f.payload.get(1) {
                    self.stats.peer_role.store(role, Ordering::Relaxed);
                    self.log.line(&format!(
                        "상대 폰 연결됨 — {}",
                        if role == frame::ROLE_SERVER {
                            "인터넷 주기(서버)"
                        } else {
                            "인터넷 받기(클라이언트)"
                        }
                    ));
                }
                self.note_peer_version(f);
                let _ = self
                    .link
                    .send(msg::HELLO_ACK, 0, &frame::hello_payload(frame::ROLE_SERVER));
            }
            msg::HELLO_ACK => {
                if let Some(&role) = f.payload.get(1) {
                    self.stats.peer_role.store(role, Ordering::Relaxed);
                }
                self.note_peer_version(f);
            }
            _ => {}
        }
    }

    /// 1초에 한 번: 연결 수 갱신, 5초마다 PING.
    pub fn tick(&self) {
        let n = self.sessions.lock().map(|s| s.len()).unwrap_or(0) as i32;
        self.stats.conns.store(n, Ordering::Relaxed);
        let mut ping = false;
        if let Ok(mut last) = self.last_ping.lock() {
            if last.elapsed() >= Duration::from_secs(5) {
                *last = Instant::now();
                ping = true;
            }
        }
        if ping {
            let _ = self
                .link
                .send(msg::PING, 0, &frame::ping_payload(crate::util::now_ms()));
        }
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().map(|s| s.len()).unwrap_or(0)
    }

    /// 엔진이 멈출 때 — 크레딧을 기다리는 모든 중계 스레드를 즉시 깨운다.
    pub fn shutdown(&self) {
        if let Ok(map) = self.sessions.lock() {
            for sess in map.values() {
                if let Sess::Tcp { flow, .. } = sess {
                    flow.close();
                }
            }
        }
    }

    // -- 내부 --------------------------------------------------------------

    /// HELLO/HELLO_ACK 의 첫 바이트(프로토콜 판)를 기록하고, 판이 처음 드러날 때 한 줄 남긴다.
    ///
    /// 이 값으로 프레임 크기를 고른다 — 구버전 폰(≤ v1.0.2)은 1600바이트가 넘는 프레임을
    /// `frame length out of range` 로 거부하며 링크를 끊어 버리기 때문이다.
    fn note_peer_version(&self, f: &Frame) {
        let Some(&ver) = f.payload.first() else { return };
        // 앱 버전(HELLO 3번째 바이트부터) — 구버전 상대는 없으므로 0 이 된다.
        let app = frame::parse_app_ver(&f.payload);
        let prev_app = self.stats.peer_app_ver.swap(app, Ordering::Relaxed);
        if app != 0 && prev_app != app {
            self.log.line(&format!(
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
        let prev = self.stats.peer_ver.swap(ver, Ordering::Relaxed);
        if prev != ver {
            self.log.line(&format!(
                "상대 프로토콜 v{ver} — {}",
                if ver >= frame::FRAME_VER_32K {
                    "32KB 프레임"
                } else {
                    "1.4KB 프레임(구버전 호환)"
                }
            ));
        }
    }

    /// 지금 상대에게 쓸 프레임 크기(단위 바이트).
    pub fn chunk_size(&self) -> usize {
        chunk_for(&self.stats)
    }

    fn contains(&self, id: u32) -> bool {
        self.sessions.lock().map(|s| s.contains_key(&id)).unwrap_or(false)
    }

    fn insert(&self, id: u32, sess: Sess) {
        if let Ok(mut map) = self.sessions.lock() {
            map.insert(id, sess);
            self.stats.conns.store(map.len() as i32, Ordering::Relaxed);
        }
    }

    fn remove_session(&self, id: u32) {
        if let Ok(mut map) = self.sessions.lock() {
            if let Some(Sess::Tcp { flow, .. }) = map.remove(&id) {
                // 기다리던 중계 스레드를 즉시 깨어나게 한다.
                flow.close();
            }
            self.stats.conns.store(map.len() as i32, Ordering::Relaxed);
        }
    }

    /// 상대 폰이 재연결됐을 때 옛 세션을 모두 닫는다.
    ///
    /// 중계 스레드는 `flow.close()` 로 깨어나 소켓을 정리하고, 송신 큐가 닫혀
    /// 쓰기 루프도 끝난다(세션 번호가 다시 1부터 시작해도 충돌하지 않는다).
    fn drop_all_sessions(&self) {
        let ids: Vec<u32> = match self.sessions.lock() {
            Ok(map) => map.keys().copied().collect(),
            Err(_) => return,
        };
        if ids.is_empty() {
            return;
        }
        let n = ids.len();
        for id in ids {
            self.remove_session(id);
        }
        self.log.line(&format!(
            "상대 폰 재연결 — 이전 세션 {n}개를 정리했습니다"
        ));
    }

    fn with_tcp(&self, id: u32, f: impl FnOnce(&mpsc::Sender<TcpCmd>)) {
        if let Ok(map) = self.sessions.lock() {
            if let Some(Sess::Tcp { tx, .. }) = map.get(&id) {
                f(tx);
            }
        }
    }

    fn with_flow(&self, id: u32, f: impl FnOnce(&Arc<Flow>)) {
        if let Ok(map) = self.sessions.lock() {
            if let Some(Sess::Tcp { flow, .. }) = map.get(&id) {
                f(flow);
            }
        }
    }

    fn with_udp(&self, id: u32, f: impl FnOnce(&mpsc::Sender<Vec<u8>>)) {
        if let Ok(map) = self.sessions.lock() {
            if let Some(Sess::Udp { tx }) = map.get(&id) {
                f(tx);
            }
        }
    }

    fn spawn_tcp(&self, id: u32, dst: [u8; 4], port: u16) {
        let link = self.link.clone();
        let sessions = self.sessions.clone();
        let log = self.log.clone();
        let stats = self.stats.clone();
        let timeout = self.cfg.connect_timeout;
        let flow = Arc::new(Flow::new(credit_for(&stats)));
        let (tx, rx) = mpsc::channel::<TcpCmd>();
        self.insert(
            id,
            Sess::Tcp {
                tx,
                flow: flow.clone(),
            },
        );
        let stop = self.stop.clone();

        let target = SocketAddrV4::new(Ipv4Addr::from(dst), port);
        std::thread::spawn(move || {
            let stream = match TcpStream::connect_timeout(&SocketAddr::V4(target), timeout) {
                Ok(s) => s,
                Err(e) => {
                    let kind = e.kind();
                    let code = match kind {
                        std::io::ErrorKind::ConnectionRefused => frame::FAIL_REFUSED,
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => frame::FAIL_TIMEOUT,
                        _ => frame::FAIL_ERROR,
                    };
                    log.line(&format!("{}:{} 연결 실패 — {}", fmt_ip(dst), port, e));
                    let _ = link.send(msg::TCP_OPEN_FAIL, id, &[code]);
                    stats.failed.fetch_add(1, Ordering::Relaxed);
                    flow.close();
                    if let Ok(mut map) = sessions.lock() {
                        map.remove(&id);
                        stats.conns.store(map.len() as i32, Ordering::Relaxed);
                    }
                    return;
                }
            };
            let _ = stream.set_nodelay(true);
            let _ = link.send(msg::TCP_OPEN_OK, id, &[]);
            stats.tcp_open.fetch_add(1, Ordering::Relaxed);
            log.line(&format!("{}:{} 중계 시작 (세션 {})", fmt_ip(dst), port, id));

            let reader = match stream.try_clone() {
                Ok(r) => r,
                Err(e) => {
                    log.line(&format!("소켓 복제 실패: {e}"));
                    let _ = link.send(msg::TCP_CLOSE, id, &[frame::CLOSE_ERROR]);
                    flow.close();
                    if let Ok(mut map) = sessions.lock() {
                        map.remove(&id);
                    }
                    return;
                }
            };

            let l2 = link.clone();
            let s2 = sessions.clone();
            let st2 = stats.clone();
            let f2 = flow.clone();
            let stop2 = stop.clone();
            let reader_thread = std::thread::spawn(move || {
                let mut buf = vec![0u8; 64 * 1024];
                let mut reader = reader;
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            // 한 프레임이 상대가 받을 수 있는 크기를 넘지 않게 나눠 보내고,
                            // 프로토콜 3 상대에게는 **받는 폰이 소비한 만큼만** 보낸다.
                            // 크레딧이 0이면 여기서 기다린다 — 이 멈춤이 실제 TCP 윈도를 닫아
                            // 유튜브 서버가 보내는 속도까지 같이 조절된다(버퍼 넘침 방지).
                            let mut off = 0;
                            while off < n {
                                let want = (n - off).min(chunk_for(&st2));
                                let allow = if flow_control_for(&st2) {
                                    match f2.acquire(want, &stop2, &st2) {
                                        Some(k) => k,
                                        None => return,
                                    }
                                } else {
                                    want
                                };
                                if allow == 0 {
                                    return;
                                }
                                if l2.send(msg::TCP_DATA, id, &buf[off..off + allow]).is_err() {
                                    return;
                                }
                                off += allow;
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                let _ = l2.send(msg::TCP_CLOSE, id, &[frame::CLOSE_FIN]);
                f2.close();
                if let Ok(mut map) = s2.lock() {
                    map.remove(&id);
                    st2.conns.store(map.len() as i32, Ordering::Relaxed);
                }
            });

            let mut stream = stream;
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    TcpCmd::Data(data) => {
                        if stream.write_all(&data).is_err() {
                            break;
                        }
                    }
                    TcpCmd::Close => break,
                }
            }
            let _ = stream.shutdown(Shutdown::Both);
            flow.close();
            let _ = reader_thread.join();
            if let Ok(mut map) = sessions.lock() {
                map.remove(&id);
                stats.conns.store(map.len() as i32, Ordering::Relaxed);
            }
        });
    }

    fn spawn_udp(&self, id: u32, dst: [u8; 4], port: u16) {
        let socket = match UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) {
            Ok(s) => s,
            Err(e) => {
                self.log.line(&format!("UDP 소켓 생성 실패: {e}"));
                return;
            }
        };
        let target = SocketAddrV4::new(Ipv4Addr::from(dst), port);
        if let Err(e) = socket.connect(target) {
            self.log.line(&format!("UDP {}:{} 연결 실패 — {}", fmt_ip(dst), port, e));
            return;
        }
        let _ = socket.set_read_timeout(Some(Duration::from_millis(300)));

        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        self.insert(id, Sess::Udp { tx });

        let writer = match socket.try_clone() {
            Ok(s) => s,
            Err(e) => {
                self.log.line(&format!("UDP 소켓 복제 실패: {e}"));
                return;
            }
        };
        std::thread::spawn(move || {
            for data in rx {
                if writer.send(&data).is_err() {
                    break;
                }
            }
        });

        let link = self.link.clone();
        let sessions = self.sessions.clone();
        let stats = self.stats.clone();
        let log = self.log.clone();
        let idle = self.cfg.udp_idle;
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 64 * 1024];
            let mut last = Instant::now();
            let mut oversize = 0u64;
            let mut oversize_note = Instant::now();
            loop {
                match socket.recv(&mut buf) {
                    Ok(n) => {
                        last = Instant::now();
                        if n > crate::UDP_MAX_PAYLOAD {
                            // TUN MTU(1500) 를 넘는 데이터그램은 받는 폰에서 커널이 버린다
                            // (IP 조각화를 하지 않는다). USB 를 그만큼 낭비하지 않고 여기서 버린다.
                            // 로그는 1초에 한 줄만 — 영상이 흐를 때 수천 줄이 쌓이지 않게.
                            oversize += 1;
                            if oversize_note.elapsed() >= Duration::from_secs(1) {
                                log.line(&format!(
                                    "UDP {}:{} — MTU 초과 데이터그램 {}개를 버렸습니다(최대 {}B, 마지막 {}B)",
                                    fmt_ip(dst),
                                    port,
                                    oversize,
                                    crate::UDP_MAX_PAYLOAD,
                                    n
                                ));
                                oversize = 0;
                                oversize_note = Instant::now();
                            }
                            continue;
                        }
                        if link.send(msg::UDP_DGRAM, id, &buf[..n]).is_err() {
                            break;
                        }
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        if last.elapsed() > idle {
                            break;
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        log.line(&format!("UDP {}:{} 수신 실패 — {}", fmt_ip(dst), port, e));
                        break;
                    }
                }
            }
            if let Ok(mut map) = sessions.lock() {
                map.remove(&id);
                stats.conns.store(map.len() as i32, Ordering::Relaxed);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn chunk_size_follows_peer_protocol_version() {
        let stats = Stats::new();
        // 아직 상대 판을 모르면 구버전으로 본다(1600바이트 프레임이 안전).
        assert_eq!(chunk_for(&stats), LEGACY_CHUNK);
        stats.peer_ver.store(1, Ordering::Relaxed);
        assert_eq!(chunk_for(&stats), LEGACY_CHUNK);
        // 32KB 프레임은 판 2부터.
        stats.peer_ver.store(frame::FRAME_VER_32K, Ordering::Relaxed);
        assert_eq!(chunk_for(&stats), MAX_CHUNK);
        // 흐름 제어(판 3) 상대도 같은 프레임 크기를 쓴다.
        stats.peer_ver.store(frame::FLOW_VER, Ordering::Relaxed);
        assert_eq!(chunk_for(&stats), MAX_CHUNK);
        assert_eq!(MAX_CHUNK, 32 * 1024);
        // 프레임 상한 안에 들어간다(길이 필드 u16).
        assert!(MAX_CHUNK <= frame::MAX_PAYLOAD);
        assert!(frame::MAX_PAYLOAD <= u16::MAX as usize);
    }

    #[test]
    fn flow_control_only_for_v3_peers() {
        let stats = Stats::new();
        // 판을 모르는 상대·v2 이하 구버전은 예전처럼 그냥 보낸다.
        assert!(!flow_control_for(&stats));
        stats.peer_ver.store(2, Ordering::Relaxed);
        assert!(!flow_control_for(&stats));
        // v2.0.2(판 3) 상대는 크레딧을 쓴다.
        stats.peer_ver.store(frame::FLOW_VER, Ordering::Relaxed);
        assert!(flow_control_for(&stats));
        // 판이 4(v2.0.3)로 올라간 상대도 그대로 흐름 제어를 쓴다(PROTO_VER 와 비교하면 안 된다).
        stats.peer_ver.store(frame::PROTO_VER, Ordering::Relaxed);
        assert!(flow_control_for(&stats));
    }

    #[test]
    fn credit_is_only_widened_for_peers_that_can_buffer_it() {
        let stats = Stats::new();
        // 상대 앱 판을 모르거나(구버전) v2.0.8 미만이면 예전 크레딧을 쓴다.
        assert_eq!(credit_for(&stats), LEGACY_CREDIT);
        stats.peer_app_ver.store(2_00_07, Ordering::Relaxed);
        assert_eq!(credit_for(&stats), LEGACY_CREDIT);
        // v2.0.8 부터는 앱 창을 넘는 몫도 받아 두므로 2MB 로 넓힌다.
        stats.peer_app_ver.store(WINDOWED_APP_VER, Ordering::Relaxed);
        assert_eq!(credit_for(&stats), INITIAL_CREDIT);
        assert_eq!(INITIAL_CREDIT, 2 * 1024 * 1024);
    }

    #[test]
    fn credit_blocks_when_exhausted_then_resumes_on_window() {
        let stats = Arc::new(Stats::new());
        let stop = AtomicBool::new(false);
        let flow = Flow::new(INITIAL_CREDIT);
        assert_eq!(INITIAL_CREDIT, 2 * 1024 * 1024);

        // 처음 크레딧만큼은 바로 나간다(2MB 중 1.5MB, 이어서 남은 512KB).
        let half = INITIAL_CREDIT / 2;
        assert_eq!(flow.acquire(half, &stop, &stats), Some(half));
        assert_eq!(flow.acquire(INITIAL_CREDIT, &stop, &stats), Some(INITIAL_CREDIT - half));
        assert_eq!(stats.flow_stalls.load(Ordering::Relaxed), 0);

        // 바닥났으면 기다린다 — 다른 스레드가 창을 돌려줘야 깨어난다.
        let f = Arc::new(flow);
        let f2 = f.clone();
        let st2 = stats.clone();
        let waiter = std::thread::spawn(move || {
            let stop = AtomicBool::new(false);
            let started = Instant::now();
            let got = f2.acquire(64 * 1024, &stop, &st2);
            (got, started.elapsed())
        });
        std::thread::sleep(Duration::from_millis(60));
        f.add(40 * 1024);
        let (got, waited) = waiter.join().expect("waiter");
        assert_eq!(got, Some(40 * 1024), "돌려준 만큼만 보낸다");
        assert!(waited >= Duration::from_millis(40), "창이 오기 전에는 멈춰 있어야 한다");
        assert_eq!(stats.flow_stalls.load(Ordering::Relaxed), 1, "멈춘 횟수가 세어져야 한다");
    }

    #[test]
    fn credit_drops_waiter_on_close_or_stop() {
        let stats = Arc::new(Stats::new());
        // 1) 세션 닫힘 → None
        let flow = Arc::new(Flow::new(1024));
        assert_eq!(flow.acquire(1024, &AtomicBool::new(false), &stats), Some(1024));
        let f2 = flow.clone();
        let st2 = stats.clone();
        let waiter = std::thread::spawn(move || f2.acquire(1024, &AtomicBool::new(false), &st2));
        std::thread::sleep(Duration::from_millis(30));
        flow.close();
        assert_eq!(waiter.join().expect("join"), None, "닫히면 바로 깨어나야 한다");

        // 2) 엔진 중지 → None (알림 없이도 100ms 안에 깨어난다)
        let flow = Flow::new(10);
        assert_eq!(flow.acquire(10, &AtomicBool::new(false), &stats), Some(10));
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let st3 = stats.clone();
        let f3 = Arc::new(flow);
        let f4 = f3.clone();
        let waiter = std::thread::spawn(move || f4.acquire(10, &stop2, &st3));
        std::thread::sleep(Duration::from_millis(30));
        let started = Instant::now();
        stop.store(true, Ordering::Relaxed);
        assert_eq!(waiter.join().expect("join"), None);
        assert!(started.elapsed() < Duration::from_millis(400), "중지도 곧바로 반영");
    }

    #[test]
    fn credit_never_exceeds_initial() {
        let flow = Flow::new(INITIAL_CREDIT);
        // 보고가 겹쳐 와도 크레딧은 처음 값 이상으로는 늘지 않는다(버퍼 상한 보장).
        flow.add(10 * INITIAL_CREDIT);
        let stats = Stats::new();
        assert_eq!(flow.acquire(usize::MAX, &AtomicBool::new(false), &stats), Some(INITIAL_CREDIT));
    }

    #[test]
    fn udp_payload_limit_is_tun_mtu_minus_headers() {
        // MTU 1500 − IPv4 20 − UDP 8 = 1472바이트까지만 중계한다.
        assert_eq!(crate::UDP_MAX_PAYLOAD, 1472);
    }
}

