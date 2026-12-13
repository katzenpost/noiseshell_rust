//! The server's `echo_ack` markers for a pty session that asked for them
//! (phase 5b, spec 5.1), as noiseshell_go's `session/echo.go`: once input
//! bytes have been at the terminal for [`ECHO_ACK_DELAY`], a marker with
//! the input's end offset follows the output read so far, so the client
//! knows that output already shows their echo, if there is one. Output
//! writes and markers are serialised by one lock, which is what places the
//! marker.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::channel::ECHO_ACK_DELAY;
use crate::frame::MAX_PAYLOAD;
use crate::mux::{self, Channel};

/// What the acker needs of the session's channel (a seam for tests).
pub(super) trait EchoChannel: Send + Sync {
    /// Reads the client's data; 0 is its end.
    fn receive(&self, buf: &mut [u8]) -> Result<usize, mux::Error>;
    /// Writes output.
    fn send_all(&self, bytes: &[u8]) -> std::io::Result<()>;
    /// Queues an `echo_ack` behind the output written so far.
    fn echo_ack(&self, seq: u64) -> Result<(), mux::Error>;
}

impl EchoChannel for Channel {
    fn receive(&self, buf: &mut [u8]) -> Result<usize, mux::Error> {
        Channel::receive(self, buf)
    }

    fn send_all(&self, bytes: &[u8]) -> std::io::Result<()> {
        let mut w = self;
        w.write_all(bytes)
    }

    fn echo_ack(&self, seq: u64) -> Result<(), mux::Error> {
        Channel::echo_ack(self, seq)
    }
}

/// Places the markers of one session.
pub(super) struct EchoAcker<C: EchoChannel = Channel> {
    channel: Arc<C>,
    delay: Duration,
    /// The channel's data writes and markers.
    writes: Mutex<()>,
    marks: Mutex<Marks>,
    wake: Condvar,
}

#[derive(Default)]
struct Marks {
    /// Written input, oldest first: its end offset and when the terminal
    /// took it.
    pending: VecDeque<(u64, Instant)>,
    /// The input copier has ended.
    done: bool,
}

impl<C: EchoChannel> EchoAcker<C> {
    pub(super) fn new(channel: Arc<C>) -> EchoAcker<C> {
        EchoAcker::with_delay(channel, ECHO_ACK_DELAY)
    }

    pub(super) fn with_delay(channel: Arc<C>, delay: Duration) -> EchoAcker<C> {
        EchoAcker {
            channel,
            delay,
            writes: Mutex::new(()),
            marks: Mutex::new(Marks::default()),
            wake: Condvar::new(),
        }
    }

    fn marks(&self) -> MutexGuard<'_, Marks> {
        self.marks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends output to the channel, ordered against the markers.
    pub(super) fn send(&self, bytes: &[u8]) -> std::io::Result<()> {
        let _writes = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
        self.channel.send_all(bytes)
    }

    /// Copies the client's data to the terminal, noting each write's end
    /// offset; it returns when either side ends and then stops [`run`].
    ///
    /// [`run`]: EchoAcker::run
    pub(super) fn copy_input(&self, dst: &mut impl Write) {
        let mut buf = vec![0u8; MAX_PAYLOAD];
        let mut off = 0u64;
        'copy: loop {
            let n = match self.channel.receive(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            // The echo clock of a byte starts when the write that took it
            // returns, so a blocking write delays it and a short one marks
            // only what the terminal took; the rest is written again.
            let mut rest = &buf[..n];
            while !rest.is_empty() {
                match dst.write(rest) {
                    Ok(0) => break 'copy,
                    Ok(w) => {
                        off += w as u64;
                        self.mark(off);
                        rest = &rest[w..];
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break 'copy,
                }
            }
        }
        self.marks().done = true;
        self.wake.notify_all();
    }

    /// Notes that input up to `end` has reached the terminal now.
    fn mark(&self, end: u64) {
        self.marks().pending.push_back((end, Instant::now()));
        self.wake.notify_all();
    }

    /// Sends the markers until the input copier ends.
    pub(super) fn run(&self) {
        let mut marks = self.marks();
        loop {
            if marks.done {
                return;
            }
            let now = Instant::now();
            let mut ack = 0;
            while let Some(&(end, at)) = marks.pending.front()
                && at + self.delay <= now
            {
                ack = end;
                marks.pending.pop_front();
            }
            if ack > 0 {
                drop(marks);
                let sent = {
                    let _writes = self.writes.lock().unwrap_or_else(PoisonError::into_inner);
                    self.channel.echo_ack(ack)
                };
                if sent.is_err() {
                    return;
                }
                marks = self.marks();
                continue;
            }
            marks = match marks.pending.front() {
                Some(&(_, at)) => {
                    let wait = (at + self.delay).saturating_duration_since(now);
                    self.wake
                        .wait_timeout(marks, wait)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
                None => self
                    .wake
                    .wait(marks)
                    .unwrap_or_else(PoisonError::into_inner),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    //! noiseshell_go's `session/echo_test.go`.

    use std::io;
    use std::sync::mpsc::{self, Receiver, SyncSender};
    use std::thread;

    use super::*;

    /// Stands in for the echo delay in these tests.
    const DELAY: Duration = Duration::from_millis(20);
    const TIMEOUT: Duration = Duration::from_secs(5);

    /// The channel side under test: receive yields the queued input
    /// chunks, then end of stream once the sender is dropped; echo_ack
    /// records each marker with the time it was sent.
    struct FakeChannel {
        input: Mutex<Receiver<Vec<u8>>>,
        acks: Mutex<Vec<(u64, Instant)>>,
    }

    impl EchoChannel for FakeChannel {
        fn receive(&self, buf: &mut [u8]) -> Result<usize, mux::Error> {
            match self.input.lock().unwrap().recv() {
                Ok(b) => {
                    buf[..b.len()].copy_from_slice(&b);
                    Ok(b.len())
                }
                Err(_) => Ok(0),
            }
        }

        fn send_all(&self, _: &[u8]) -> io::Result<()> {
            Ok(())
        }

        fn echo_ack(&self, seq: u64) -> Result<(), mux::Error> {
            self.acks.lock().unwrap().push((seq, Instant::now()));
            Ok(())
        }
    }

    impl FakeChannel {
        fn sent(&self) -> Vec<(u64, Instant)> {
            self.acks.lock().unwrap().clone()
        }
    }

    /// Starts the acker's two threads on a fake channel; returns the
    /// channel, the input feed and a join of both threads.
    fn start(
        mut dst: impl Write + Send + 'static,
    ) -> (Arc<FakeChannel>, SyncSender<Vec<u8>>, impl FnOnce()) {
        let (tx, rx) = mpsc::sync_channel(4);
        let channel = Arc::new(FakeChannel {
            input: Mutex::new(rx),
            acks: Mutex::new(Vec::new()),
        });
        let acker = Arc::new(EchoAcker::with_delay(Arc::clone(&channel), DELAY));
        let a = Arc::clone(&acker);
        let copier = thread::spawn(move || a.copy_input(&mut dst));
        let runner = thread::spawn(move || acker.run());
        (channel, tx, move || {
            copier.join().unwrap();
            runner.join().unwrap();
        })
    }

    /// Blocks every write until released.
    struct BlockingPty {
        release: Arc<(Mutex<bool>, Condvar)>,
        returned: Arc<Mutex<Option<Instant>>>,
    }

    impl Write for BlockingPty {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let (open, cv) = &*self.release;
            let mut open = open.lock().unwrap();
            while !*open {
                open = cv.wait(open).unwrap();
            }
            *self.returned.lock().unwrap() = Some(Instant::now());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The echo clock starts when the write to the terminal has returned,
    /// not when the input arrived.
    #[test]
    fn echo_ack_after_blocking_write() {
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let returned = Arc::new(Mutex::new(None));
        let pty = BlockingPty {
            release: Arc::clone(&release),
            returned: Arc::clone(&returned),
        };
        let (channel, input, join) = start(pty);
        input.send(b"abc".to_vec()).unwrap();
        thread::sleep(3 * DELAY);
        assert!(
            channel.sent().is_empty(),
            "an ack while the write still blocks"
        );
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        let deadline = Instant::now() + TIMEOUT;
        while channel.sent().is_empty() && Instant::now() < deadline {
            thread::sleep(DELAY / 4);
        }
        drop(input);
        join();
        let acks = channel.sent();
        assert_eq!(acks.iter().map(|a| a.0).collect::<Vec<_>>(), [3]);
        let returned = returned.lock().unwrap().unwrap();
        assert!(
            acks[0].1 >= returned + DELAY,
            "ack {:?} after the write returned: under the delay",
            acks[0].1 - returned
        );
    }

    /// Takes at most one byte per write, with no error, and pauses between
    /// writes.
    struct PartialPty(Arc<Mutex<u64>>);

    impl Write for PartialPty {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            thread::sleep(DELAY);
            if buf.is_empty() {
                return Ok(0);
            }
            *self.0.lock().unwrap() += 1;
            Ok(1)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A short write acknowledges only the bytes the terminal took, the
    /// rest are written too, and every input byte is acknowledged in the
    /// end.
    #[test]
    fn echo_ack_partial_writes() {
        const INPUT: &[u8] = b"abcd";
        let taken = Arc::new(Mutex::new(0u64));
        let (channel, input, join) = start(PartialPty(Arc::clone(&taken)));
        input.send(INPUT.to_vec()).unwrap();
        let mut last = 0;
        let deadline = Instant::now() + TIMEOUT;
        while last < INPUT.len() as u64 && Instant::now() < deadline {
            let at_terminal = *taken.lock().unwrap();
            for (seq, _) in channel.sent() {
                assert!(
                    seq <= at_terminal,
                    "ack {seq} with {at_terminal} bytes at the terminal"
                );
                last = last.max(seq);
            }
            thread::sleep(DELAY / 4);
        }
        drop(input);
        join();
        assert_eq!(last, INPUT.len() as u64);
        assert_eq!(*taken.lock().unwrap(), INPUT.len() as u64);
    }
}
