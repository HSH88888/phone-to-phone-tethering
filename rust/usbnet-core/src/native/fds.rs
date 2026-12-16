//! 원시 fd 다루기: `dup`/`poll`/`shutdown` 만 bionic 에서 직접 가져다 쓴다
//! (외부 크레이트 없이 `std` 만 쓰기 위해).

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::raw::{c_int, c_short, c_ulong};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::client::TunSink;

extern "C" {
    fn dup(fd: c_int) -> c_int;
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout_ms: c_int) -> c_int;
    fn shutdown(fd: c_int, how: c_int) -> c_int;
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

const POLLIN: c_short = 0x0001;
const POLLOUT: c_short = 0x0004;
const POLLERR: c_short = 0x0008;
const POLLHUP: c_short = 0x0010;

/// 자바가 준 fd 는 자바 소유이므로 반드시 복제해서 쓴다.
pub fn dup_fd(fd: i32) -> io::Result<RawFd> {
    if fd < 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "fd is negative"));
    }
    let d = unsafe { dup(fd as c_int) };
    if d < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(d)
    }
}

/// `dup_fd` 로 얻은 fd 를 소유하는 `File` 로 감싼다(드롭 시 close).
pub fn file_from_fd(fd: RawFd) -> File {
    unsafe { File::from_raw_fd(fd) }
}

pub fn shutdown_fd(fd: RawFd) {
    unsafe {
        shutdown(fd as c_int, 2 /* SHUT_RDWR */);
    }
}

/// fd 가 읽을/쓸 준비가 될 때까지 기다린다(정지 요청에 반응하려고 짧게 끊는다).
fn wait_fd(fd: RawFd, events: c_short, timeout_ms: i32) -> io::Result<bool> {
    let mut p = PollFd {
        fd: fd as c_int,
        events,
        revents: 0,
    };
    let r = unsafe { poll(&mut p, 1, timeout_ms as c_int) };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(e);
    }
    Ok(r > 0 && (p.revents & (events | POLLHUP | POLLERR)) != 0)
}

fn wait_readable(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    wait_fd(fd, POLLIN, timeout_ms)
}

/// `poll` 로 감싼 리더. 정지 신호를 받으면 EOF(Ok(0)) 를 돌려 스레드를 끝낸다.
pub struct PollReader {
    file: File,
    stop: Arc<AtomicBool>,
}

impl PollReader {
    pub fn new(file: File, stop: Arc<AtomicBool>) -> Self {
        PollReader { file, stop }
    }
}

impl Read for PollReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Ok(0);
            }
            match wait_readable(self.file.as_raw_fd(), 200) {
                Ok(true) => match self.file.read(buf) {
                    Ok(n) => return Ok(n),
                    // 비블로킹 TUN 은 경합이 나면 WouldBlock 을 준다 — 다시 기다린다.
                    Err(ref e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::Interrupted =>
                    {
                        continue
                    }
                    Err(e) => return Err(e),
                },
                Ok(false) => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

/// TUN 으로 IP 패킷을 내려보내는 쓰기 쪽.
pub struct TunFd {
    file: File,
}

impl TunFd {
    pub fn new(file: File) -> Self {
        TunFd { file }
    }
}

impl TunSink for TunFd {
    /// 앱이 읽지 않아 TUN 큐가 가득 차면 잠깐 기다린다(링크 처리 스레드를 오래 막지 않는다).
    fn write_packet(&self, pkt: &[u8]) -> io::Result<()> {
        let fd = self.file.as_raw_fd();
        for _ in 0..50 {
            match (&self.file).write(pkt) {
                Ok(n) if n == pkt.len() => return Ok(()),
                Ok(_) => return Ok(()),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let _ = wait_fd(fd, POLLOUT, 20);
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "TUN write queue full",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dup_gives_independent_fd() {
        let (r, _w) = std::io::pipe().expect("pipe");
        use std::os::fd::IntoRawFd;
        let raw = r.into_raw_fd();
        let d = dup_fd(raw).expect("dup");
        assert!(d >= 0);
        assert_ne!(d, raw);
    }

    #[test]
    fn bad_fd_is_rejected() {
        assert!(dup_fd(-1).is_err());
    }
}
