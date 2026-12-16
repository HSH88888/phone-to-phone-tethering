//! USB 파이프 쓰기 쪽. 여러 스레드(중계 스레드들)가 하나의 바이트 스트림을
//! 공유하므로 프레임 하나를 통째로 잠그고 쓴다.

use std::io::Write;
use std::sync::{Arc, Mutex};

use crate::frame::Frame;
use crate::stats::Stats;

pub struct LinkWriter {
    sink: Mutex<Box<dyn Write + Send>>,
    stats: Arc<Stats>,
}

impl LinkWriter {
    pub fn new(sink: Box<dyn Write + Send>, stats: Arc<Stats>) -> Self {
        LinkWriter {
            sink: Mutex::new(sink),
            stats,
        }
    }

    pub fn send(&self, typ: u8, session: u32, payload: &[u8]) -> std::io::Result<()> {
        self.send_frame(&Frame::new(typ, session, payload))
    }

    pub fn send_frame(&self, frame: &Frame) -> std::io::Result<()> {
        let mut buf = Vec::with_capacity(crate::frame::HEADER_LEN + frame.payload.len() + 2);
        frame.encode(&mut buf);
        let mut guard = self
            .sink
            .lock()
            .map_err(|_| std::io::Error::other("link writer poisoned"))?;
        guard.write_all(&buf)?;
        guard.flush()?;
        self.stats.add_link_tx(buf.len());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{msg, FrameReader};
    use std::sync::mpsc;

    /// 쓰기를 Vec 로 모으는 간단한 싱크.
    struct Collect(mpsc::Sender<Vec<u8>>);

    impl Write for Collect {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.send(buf.to_vec()).map_err(|_| std::io::Error::other("closed"))?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn writes_encoded_frames_and_counts_bytes() {
        let stats = Arc::new(Stats::new());
        let (tx, rx) = mpsc::channel();
        let w = LinkWriter::new(Box::new(Collect(tx)), stats.clone());
        w.send(msg::HELLO, 0, &[1, 1]).unwrap();
        w.send(msg::TCP_DATA, 9, b"abc").unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&rx.recv().unwrap());
        bytes.extend_from_slice(&rx.recv().unwrap());
        assert_eq!(bytes.len(), stats.link_tx.load(std::sync::atomic::Ordering::Relaxed) as usize);

        let mut r = FrameReader::new(&bytes[..]);
        let a = r.read_frame().unwrap().unwrap();
        assert_eq!((a.typ, a.session), (msg::HELLO, 0));
        let b = r.read_frame().unwrap().unwrap();
        assert_eq!((b.typ, b.session, b.payload.as_slice()), (msg::TCP_DATA, 9, &b"abc"[..]));
    }
}
