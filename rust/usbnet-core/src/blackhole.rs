//! 블랙홀 TUN 드레인 — VPN TUN 으로 들어온 IP 패킷을 읽어 그대로 버린다.
//!
//! 데이터 차단 VPN 은 허용하지 않은 앱의 패킷을 전부 TUN 으로 끌어들인다. 이 스레드가
//! 그 패킷을 **아무 응답 없이** 버리므로, 그 앱들은 인터넷이 없는 것처럼 보인다(연결 시도가
//! 시간 초과로 끝난다). 허용 앱은 `addDisallowedApplication` 으로 VPN 밖에서 통신하므로
//! 이 스레드를 지나가지 않는다.
//!
//! 자바가 `VpnService` 의 TUN fd 만 넘겨 주고, 여기서는 그 fd 를 복제해 읽기만 한다.
//! 응답 패킷을 쓰지 않으므로 Rust TCP/UDP 스택이 필요 없다(USB 터널과 달리 상태가 없다).

use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::native::fds::{dup_fd, file_from_fd, PollReader};

/// TUN 한 번 읽기에 넉넉한 크기(MTU 1500 + 여유).
const PACKET_BUF: usize = 2048;

/// WouldBlock 일 때 잠깐 쉬는 시간 — 바쁜 대기(spin)를 피한다.
const IDLE_PAUSE_MS: u64 = 2;

/// 드레인 스레드 한 벌. JNI 가 전역으로 하나만 들고 있는다.
pub struct Drain {
    stop: Arc<AtomicBool>,
    packets: Arc<AtomicU64>,
    bytes: Arc<AtomicU64>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Drain {
    /// 자바가 준 fd 를 복제해 드레인을 시작한다.
    ///
    /// 복제한 fd 는 드레인 스레드가 소유하고, 스레드가 끝날 때 닫힌다.
    pub fn start_fd(fd: i32) -> io::Result<Arc<Drain>> {
        let dup = dup_fd(fd)?;
        let stop = Arc::new(AtomicBool::new(false));
        // 폴 리더가 같은 정지 플래그를 보므로 정지 요청이 200ms 안에 반영된다.
        let reader = PollReader::new(file_from_fd(dup), stop.clone());
        Drain::spawn(stop, reader)
    }

    /// 읽기 스트림을 받아 드레인 스레드를 시작한다(테스트는 파이프를 넘긴다).
    pub fn start_reader<R: Read + Send + 'static>(reader: R) -> io::Result<Arc<Drain>> {
        Drain::spawn(Arc::new(AtomicBool::new(false)), reader)
    }

    fn spawn<R: Read + Send + 'static>(
        stop: Arc<AtomicBool>,
        reader: R,
    ) -> io::Result<Arc<Drain>> {
        let packets = Arc::new(AtomicU64::new(0));
        let bytes = Arc::new(AtomicU64::new(0));
        let (st, pk, by) = (stop.clone(), packets.clone(), bytes.clone());
        let handle = thread::Builder::new()
            .name("blackhole".to_string())
            .spawn(move || drain_loop(reader, &st, &pk, &by))?;
        Ok(Arc::new(Drain {
            stop,
            packets,
            bytes,
            handle: Mutex::new(Some(handle)),
        }))
    }

    /// 정지 신호를 세운다. 스레드는 곧(최대 200ms) 끝나고 fd 를 닫는다.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    /// 드레인 스레드가 끝날 때까지 기다린다(테스트·진단용, 여러 번 불러도 안전).
    pub fn join(&self) {
        let handle = self.handle.lock().ok().and_then(|mut g| g.take());
        if let Some(h) = handle {
            let _ = h.join();
        }
    }

    /// 버린 패킷 수.
    pub fn packets(&self) -> u64 {
        self.packets.load(Ordering::Relaxed)
    }

    /// 버린 바이트 수.
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }
}

impl Drop for Drain {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 읽은 만큼 세고 버리는 루프. EOF·오류·정지 신호에서 끝난다.
fn drain_loop<R: Read>(mut reader: R, stop: &AtomicBool, packets: &AtomicU64, bytes: &AtomicU64) {
    let mut buf = vec![0u8; PACKET_BUF];
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        match reader.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                packets.fetch_add(1, Ordering::Relaxed);
                bytes.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                thread::sleep(Duration::from_millis(IDLE_PAUSE_MS));
            }
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Instant;

    fn wait_bytes(d: &Drain, want: u64) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if d.bytes() >= want {
                return true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        false
    }

    #[test]
    fn drain_counts_bytes_and_packets() {
        let (reader, mut writer) = io::pipe().expect("pipe");
        let d = Drain::start_reader(reader).expect("start");
        writer.write_all(b"first-packet").expect("write");
        writer.flush().expect("flush");
        assert!(wait_bytes(&d, 12), "12바이트가 세어져야 한다");
        assert!(d.packets() >= 1, "패킷이 하나 이상 세어져야 한다");
        assert_eq!(d.bytes(), 12);
        d.stop();
        drop(writer);
        d.join();
        assert_eq!(d.bytes(), 12, "끝난 뒤에는 늘지 않는다");
    }

    #[test]
    fn stop_ends_the_thread_even_without_traffic() {
        let (reader, writer) = io::pipe().expect("pipe");
        let d = Drain::start_reader(reader).expect("start");
        assert_eq!(d.bytes(), 0);
        d.stop();
        drop(writer); // 파이프 쓰기 끝을 닫아 EOF 로도 풀리게 한다
        d.join();
        assert_eq!(d.packets(), 0);
    }

    #[test]
    fn stop_is_idempotent_and_reports_stable_counts() {
        let (reader, mut writer) = io::pipe().expect("pipe");
        let d = Drain::start_reader(reader).expect("start");
        writer.write_all(b"abc").expect("write");
        assert!(wait_bytes(&d, 3));
        d.stop();
        d.stop();
        drop(writer);
        d.join();
        assert_eq!(d.bytes(), 3);
        assert_eq!(d.packets(), 1, "파이프 한 번 쓰기는 한 번 읽힌다");
    }

    #[test]
    fn bad_fd_is_rejected() {
        assert!(Drain::start_fd(-1).is_err());
    }

    #[test]
    fn eof_ends_the_loop_by_itself() {
        let (reader, writer) = io::pipe().expect("pipe");
        drop(writer);
        let d = Drain::start_reader(reader).expect("start");
        d.join(); // EOF 를 만나 스스로 끝난다
        assert_eq!(d.packets(), 0);
        assert_eq!(d.bytes(), 0);
    }
}
