//! 터널 엔진: 자바가 넘긴 fd 들로 읽기/쓰기 스레드를 만들고 통계를 노출한다.

use std::fs::File;
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::apk::ApkXfer;
use crate::client::{Client, ClientConfig};
use crate::frame::{FrameReader, HEADER_LEN, TRAILER_LEN};
use crate::linkio::LinkWriter;
use crate::log::{Log, NullLog, PipeLog};
use crate::server::{Server, ServerConfig};
use crate::stats::{Snapshot, Stats, LINK_DOWN, LINK_UP};
use crate::TUN_IP;

use super::fds::{dup_fd, file_from_fd, PollReader, TunFd};

pub const ROLE_SERVER: i32 = 0;
pub const ROLE_CLIENT: i32 = 1;

pub struct EngineConfig {
    /// 자바 쪽 USB→네이티브 파이프(fd 복제해서 쓴다)
    pub usb_in: i32,
    /// 네이티브→자바 USB 파이프
    pub usb_out: i32,
    /// VpnService TUN fd(서버 역할이면 -1)
    pub tun: i32,
    /// 로그 파이프(없으면 -1)
    pub log: i32,
    pub role: i32,
    /// 받은 APK 를 쓸 파일(fd 복제본). 자바가 미리 열어 넘기고, 없으면 받기만 못 한다.
    pub apk_recv: Option<File>,
}

pub struct Engine {
    stop: Arc<AtomicBool>,
    stats: Arc<Stats>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    pub client: Option<Arc<Client>>,
    pub server: Option<Arc<Server>>,
    /// 앱(APK) USB 전송 — 화면이 JNI 로 진행 상황을 물어 본다.
    apk: Arc<ApkXfer>,
}

impl Engine {
    pub fn start(cfg: EngineConfig) -> io::Result<Arc<Engine>> {
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(Stats::new());
        stats.link.store(LINK_UP, Ordering::Relaxed);

        let log: Arc<dyn Log> = if cfg.log >= 0 {
            let fd = dup_fd(cfg.log)?;
            Arc::new(PipeLog::new(file_from_fd(fd)))
        } else {
            Arc::new(NullLog)
        };

        let usb_in = dup_fd(cfg.usb_in)?;
        let usb_out = dup_fd(cfg.usb_out)?;
        let reader_file = file_from_fd(usb_in);
        let writer_file = file_from_fd(usb_out);

        let link = Arc::new(LinkWriter::new(Box::new(writer_file), stats.clone()));
        // 앱(APK) 전송 — 주는 폰·받는 폰 어느 쪽에서든 같은 링크로 주고받는다.
        let apk = Arc::new(ApkXfer::new(
            link.clone(),
            log.clone(),
            stop.clone(),
            cfg.apk_recv,
        ));

        let mut client: Option<Arc<Client>> = None;
        let mut server: Option<Arc<Server>> = None;
        let mut threads: Vec<JoinHandle<()>> = Vec::new();

        if cfg.role == ROLE_SERVER {
            log.line("엔진 시작 — 인터넷 주기(서버)");
            let srv = Arc::new(Server::with_apk(
                link.clone(),
                stats.clone(),
                log.clone(),
                ServerConfig::default(),
                stop.clone(),
                Some(apk.clone()),
            ));
            srv.hello();
            server = Some(srv.clone());

            let st = stop.clone();
            let lg = log.clone();
            let s = stats.clone();
            threads.push(thread::spawn(move || {
                let mut frames = FrameReader::new(PollReader::new(reader_file, st.clone()));
                let mut align_reported = false;
                loop {
                    match frames.read_frame() {
                        Ok(Some(f)) => {
                            // 시작할 때 상대는 이미 프레임 중간을 보내고 있었을 수 있다 —
                            // 몇 바이트를 건너뛰고 자리를 잡았는지 한 줄 남긴다(진단용).
                            if !align_reported {
                                align_reported = true;
                                let k = frames.skipped();
                                if k > 0 {
                                    lg.line(&format!(
                                        "USB 스트림 정렬 — {k}바이트를 건너뛰고 첫 프레임을 찾았습니다"
                                    ));
                                }
                            }
                            s.add_link_rx(HEADER_LEN + f.payload.len() + TRAILER_LEN);
                            srv.on_frame(&f);
                        }
                        Ok(None) => {
                            if !st.load(Ordering::Relaxed) {
                                lg.line("USB 연결이 끊어졌습니다");
                                s.link.store(LINK_DOWN, Ordering::Relaxed);
                            }
                            return;
                        }
                        Err(e) => {
                            lg.line(&format!("USB 읽기 오류: {e}"));
                            s.link.store(LINK_DOWN, Ordering::Relaxed);
                            return;
                        }
                    }
                }
            }));
        } else {
            log.line("엔진 시작 — 인터넷 받기(클라이언트)");
            if cfg.tun < 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "TUN fd missing"));
            }
            let tun_write = dup_fd(cfg.tun)?;
            let tun_read = dup_fd(cfg.tun)?;
            let sink = Arc::new(TunFd::new(file_from_fd(tun_write)));

            let cli = Arc::new(Client::with_apk(
                ClientConfig {
                    tun_ip: TUN_IP,
                    mtu: crate::MTU,
                },
                sink,
                link.clone(),
                stats.clone(),
                log.clone(),
                Some(apk.clone()),
            ));
            cli.hello();
            client = Some(cli.clone());

            // USB → 터널
            let st = stop.clone();
            let lg = log.clone();
            let s = stats.clone();
            let c = cli.clone();
            threads.push(thread::spawn(move || {
                let mut frames = FrameReader::new(PollReader::new(reader_file, st.clone()));
                let mut align_reported = false;
                loop {
                    match frames.read_frame() {
                        Ok(Some(f)) => {
                            if !align_reported {
                                align_reported = true;
                                let k = frames.skipped();
                                if k > 0 {
                                    lg.line(&format!(
                                        "USB 스트림 정렬 — {k}바이트를 건너뛰고 첫 프레임을 찾았습니다"
                                    ));
                                }
                            }
                            s.add_link_rx(HEADER_LEN + f.payload.len() + TRAILER_LEN);
                            c.on_frame(&f);
                        }
                        Ok(None) => {
                            if !st.load(Ordering::Relaxed) {
                                lg.line("USB 연결이 끊어졌습니다");
                                s.link.store(LINK_DOWN, Ordering::Relaxed);
                            }
                            return;
                        }
                        Err(e) => {
                            lg.line(&format!("USB 읽기 오류: {e}"));
                            s.link.store(LINK_DOWN, Ordering::Relaxed);
                            return;
                        }
                    }
                }
            }));

            // TUN → 터널
            let st2 = stop.clone();
            let lg2 = log.clone();
            let s2 = stats.clone();
            threads.push(thread::spawn(move || {
                let mut tun = PollReader::new(file_from_fd(tun_read), st2.clone());
                let mut buf = vec![0u8; 2048];
                loop {
                    match tun.read(&mut buf) {
                        Ok(0) => return,
                        Ok(n) => cli.on_tun_packet(&buf[..n]),
                        Err(e) => {
                            if !st2.load(Ordering::Relaxed) {
                                lg2.line(&format!("TUN 읽기 오류: {e}"));
                                s2.link.store(LINK_DOWN, Ordering::Relaxed);
                            }
                            return;
                        }
                    }
                }
            }));
        }

        // 1초 주기 작업(PING, 흐름 정리)
        {
            let st = stop.clone();
            let c = client.clone();
            let s = server.clone();
            threads.push(thread::spawn(move || {
                let mut last = Instant::now();
                while !st.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(100));
                    if last.elapsed() >= Duration::from_secs(1) {
                        last = Instant::now();
                        if let Some(c) = &c {
                            c.tick();
                        }
                        if let Some(s) = &s {
                            s.tick();
                        }
                    }
                }
            }));
        }

        Ok(Arc::new(Engine {
            stop,
            stats,
            threads: Mutex::new(threads),
            client,
            server,
            apk,
        }))
    }

    /// APK 전송 관리자 — 자바(`Native.sendApkFd`·`Native.apkState` …)가 쓴다.
    pub fn apk(&self) -> Arc<ApkXfer> {
        self.apk.clone()
    }

    pub fn snapshot(&self) -> Snapshot {
        self.stats.snapshot()
    }

    /// 스레드를 멈춘다(여러 번 불러도 안전).
    ///
    /// join 하지 않는다: 스레드는 `poll` 로 200ms 안에 스스로 끝나고, 파이프 쓰기에서
    /// 막혀 있어도 자바가 반대쪽 끝을 닫으면 EPIPE 로 풀린다. JNI 중지 경로가
    /// 화면을 붙잡지 않게 하려는 선택이다.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        // 크레딧을 기다리는 중계 스레드를 즉시 깨운다.
        if let Some(s) = &self.server {
            s.shutdown();
        }
        if let Ok(mut handles) = self.threads.lock() {
            handles.clear();
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}
