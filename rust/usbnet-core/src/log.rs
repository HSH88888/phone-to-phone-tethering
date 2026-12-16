//! 상태 로그. 앱에서는 파이프(fd)로 자바에 흘려보내 화면에 보여 준다.

use std::fs::File;
use std::io::Write;
use std::sync::Mutex;

pub trait Log: Send + Sync {
    fn raw(&self, line: &str);

    fn line(&self, line: &str) {
        self.raw(&format!("[{}] {}", crate::util::stamp(), line));
    }
}

pub struct NullLog;

impl Log for NullLog {
    fn raw(&self, _line: &str) {}
}

impl Log for () {
    fn raw(&self, _line: &str) {}
}

/// fd 로 한 줄씩 내보낸다. 자바 쪽에서 읽어 로그 창에 붙인다.
pub struct PipeLog {
    out: Mutex<Option<File>>,
}

impl PipeLog {
    pub fn new(file: File) -> Self {
        PipeLog {
            out: Mutex::new(Some(file)),
        }
    }
}

impl Log for PipeLog {
    fn raw(&self, line: &str) {
        if let Ok(mut guard) = self.out.lock() {
            if let Some(f) = guard.as_mut() {
                let mut buf = Vec::with_capacity(line.len() + 1);
                buf.extend_from_slice(line.as_bytes());
                buf.push(b'\n');
                if f.write_all(&buf).is_err() {
                    // 상대(자바)가 닫았으면 더 쓰지 않는다.
                    *guard = None;
                }
            }
        }
    }
}

/// 테스트용: 쌓아 두고 나중에 꺼낸다.
#[derive(Default)]
pub struct MemoryLog {
    lines: Mutex<Vec<String>>,
}

impl MemoryLog {
    pub fn new() -> Self {
        MemoryLog::default()
    }

    pub fn take(&self) -> Vec<String> {
        self.lines.lock().map(|mut v| std::mem::take(&mut *v)).unwrap_or_default()
    }

    pub fn joined(&self) -> String {
        self.lines
            .lock()
            .map(|v| v.join("\n"))
            .unwrap_or_default()
    }
}

impl Log for MemoryLog {
    fn raw(&self, line: &str) {
        if let Ok(mut v) = self.lines.lock() {
            v.push(line.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_log_keeps_lines() {
        let l = MemoryLog::new();
        l.line("hello");
        l.raw("plain");
        let lines = l.take();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with('['));
        assert!(lines[0].ends_with("] hello"));
        assert_eq!(lines[1], "plain");
        assert!(l.take().is_empty());
    }

    #[test]
    fn pipe_log_writes_newline_terminated() {
        use std::io::Read;
        use std::os::fd::OwnedFd;
        let (mut r, w) = std::io::pipe().expect("pipe");
        let owned: OwnedFd = w.into();
        let log = PipeLog::new(File::from(owned));
        log.line("first");
        log.raw("second");
        drop(log);
        let mut s = String::new();
        r.read_to_string(&mut s).expect("read");
        assert!(s.ends_with('\n'));
        assert!(s.contains("] first\n"));
        assert!(s.contains("second\n"));
    }
}
