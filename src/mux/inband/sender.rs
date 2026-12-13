//! The sending thread: the coalescer that batches pending frames into
//! records on the send clock (PLAN section 3.3a).

use std::sync::Arc;
use std::time::Instant;

use super::batch::{self, ARRAY_HEADER_MAX, MAX_FRAMES_PER_RECORD};
use super::state::Shared;
use crate::frame::Frame;
use crate::mux::{Conn, Error};
use crate::noise::{self, CipherState};

/// What woke the sender.
enum Work {
    /// A record's worth is pending: send full records, keep the rest.
    FullRecords,
    /// The clock ran out: send everything.
    Everything,
    /// A flush was asked for: send everything and report this generation.
    Flush(u64),
}

/// One record ready to encrypt.
struct Batch {
    plaintext: Vec<u8>,
    /// The batch ends with a rekey frame.
    rekey: bool,
    /// Nothing more is pending.
    last: bool,
}

struct Sender {
    shared: Arc<Shared>,
    conn: Box<dyn Conn>,
    cipher: CipherState,
    last_flush: Option<Instant>,
    sent_since_rekey: usize,
}

/// Runs the sending thread until the connection ends.
pub(super) fn run(shared: Arc<Shared>, conn: Box<dyn Conn>, cipher: CipherState) {
    let mut sender = Sender {
        shared,
        conn,
        cipher,
        last_flush: None,
        sent_since_rekey: 0,
    };
    if let Err(e) = sender.run() {
        sender.shared.fail(e);
    }
}

impl Sender {
    fn run(&mut self) -> Result<(), Error> {
        while let Some(work) = self.wait_for_work() {
            let result = self.send_records(!matches!(work, Work::FullRecords));
            self.last_flush = Some(Instant::now());
            if let Work::Flush(generation) = work {
                self.shared.lock().flushes_done = generation;
                self.shared.notify();
            }
            result?;
        }
        Ok(())
    }

    /// Waits until a record is due: a full record at once, a flush or a
    /// control frame ([`flushes_now`](crate::mux::flushes_now)) at once,
    /// otherwise after the collection delay but no sooner than one send
    /// interval after the previous record. `None` once the connection has
    /// ended.
    fn wait_for_work(&self) -> Option<Work> {
        let mut due: Option<Instant> = None;
        let mut state = self.shared.lock();
        loop {
            #[cfg(test)]
            {
                state.sender_wakeups += 1;
            }
            if state.closed.is_some() {
                return None;
            }
            if state.flush_requests > state.flushes_done {
                return Some(Work::Flush(state.flush_requests));
            }
            if state.urgent {
                state.urgent = false;
                if state.pending_bytes > 0 {
                    return Some(Work::Everything);
                }
            }
            if state.pending_bytes > 0 && self.fills_record(state.pending_bytes + ARRAY_HEADER_MAX)
            {
                return Some(Work::FullRecords);
            }
            if state.pending_bytes == 0 {
                due = None;
                state = self.shared.wait_for_send_clock(state, None);
                continue;
            }
            let due_at = *due.get_or_insert_with(|| self.next_send_time());
            if Instant::now() >= due_at {
                return Some(Work::Everything);
            }
            state = self.shared.wait_for_send_clock(state, Some(due_at));
        }
    }

    fn next_send_time(&self) -> Instant {
        let policy = &self.shared.policy;
        let collected = Instant::now() + policy.collection_delay;
        match self.last_flush {
            Some(last) => collected.max(last + policy.send_interval),
            None => collected,
        }
    }

    /// Sends full records and, if `everything`, a last partial one.
    fn send_records(&mut self, everything: bool) -> Result<(), Error> {
        while let Some(batch) = self.take_batch(everything)? {
            let ciphertext = self
                .cipher
                .encrypt(&[], &batch.plaintext)
                .map_err(|e| Error::Connection(e.to_string()))?;
            noise::write_record(&mut self.conn, &ciphertext)
                .map_err(|e| Error::Connection(format!("write: {e}")))?;
            if batch.rekey {
                self.cipher.rekey();
            }
            if batch.last {
                break;
            }
        }
        Ok(())
    }

    /// Whether a batch of `size` plaintext bytes, head included, fills the
    /// record target. Both the wakeup and the batching decide on this, so a
    /// wakeup for full records always sends at least one.
    fn fills_record(&self, size: usize) -> bool {
        size >= self.shared.policy.record_plaintext
    }

    /// Takes the frames of the next record (see
    /// [`State::build_record`](super::state::State) for the order), or
    /// `None` if what is pending should wait for the clock: less than a
    /// record's worth waits, unless `everything`. A frame larger than the
    /// record target still goes out, alone.
    ///
    /// A rekey that came due in an earlier batch without room for its
    /// frame is owed: this batch keeps a frame and the frame's bytes free
    /// for it, and if not even the first pending frame fits beside it, the
    /// rekey frame goes out alone. So a rekey is at most one record late.
    fn take_batch(&mut self, everything: bool) -> Result<Option<Batch>, Error> {
        let record_plaintext = self.shared.policy.record_plaintext;
        let rekey_after_bytes = self.shared.policy.rekey_after_bytes;
        let rekey_frame = Frame::Rekey
            .encode()
            .map_err(|e| Error::Protocol(e.to_string()))?;
        let rekey_owed = self.sent_since_rekey >= rekey_after_bytes;
        let (max_frames, reserved) = if rekey_owed {
            (MAX_FRAMES_PER_RECORD - 1, rekey_frame.len())
        } else {
            (MAX_FRAMES_PER_RECORD, 0)
        };
        let mut state = self.shared.lock();
        if state.pending_bytes == 0
            || (!everything
                && !self.fills_record(state.pending_bytes + ARRAY_HEADER_MAX + reserved))
        {
            return Ok(None);
        }
        let (mut items, mut size) =
            state.build_record(record_plaintext.saturating_sub(reserved), max_frames);
        if items.is_empty()
            && !rekey_owed
            && let Some(item) = state.take_first()
        {
            size += item.len();
            items.push(item);
        }
        let last = state.pending_bytes == 0;
        if last {
            // Whatever made the flush urgent has left with this record.
            state.urgent = false;
        }
        let rekey_alone = rekey_owed && items.is_empty() && !last;
        if items.is_empty() && !rekey_alone {
            return Ok(None);
        }
        drop(state);

        self.sent_since_rekey += size;
        // Owed, there is room by construction; newly due, only if it fits.
        let rekey = self.sent_since_rekey >= rekey_after_bytes
            && (rekey_owed
                || (items.len() < MAX_FRAMES_PER_RECORD
                    && size + rekey_frame.len() <= record_plaintext));
        if rekey {
            items.push(rekey_frame);
            self.sent_since_rekey = 0;
        }
        Ok(Some(Batch {
            plaintext: batch::encode(&items),
            rekey,
            last,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read, Write};
    use std::sync::{Condvar, Mutex};
    use std::thread;
    use std::time::Duration;

    use super::*;
    use crate::mux::inband::Policy;
    use crate::noise::{KEY_SIZE, LENGTH_PREFIX_SIZE};
    use crate::protocol::Cipher;

    const KEY: [u8; KEY_SIZE] = [7; KEY_SIZE];
    /// Far longer than any test waits: only a full record can make the
    /// sender write.
    const CLOCK: Duration = Duration::from_secs(3600);
    const PROMPTLY: Duration = Duration::from_secs(5);
    /// A waiting sender wakes once per frame queued, once to send and once
    /// to stop; a spinning one wakes without end.
    const FEW_WAKEUPS: usize = 10;

    /// Collects the bytes the sender writes.
    #[derive(Clone, Default)]
    struct Sink(Arc<(Mutex<Vec<u8>>, Condvar)>);

    impl Sink {
        /// The bytes written once there are `len`, or when `timeout` passes.
        fn wait_for(&self, len: usize, timeout: Duration) -> Vec<u8> {
            let (bytes, arrived) = &*self.0;
            let guard = bytes.lock().unwrap();
            let (guard, _) = arrived
                .wait_timeout_while(guard, timeout, |b| b.len() < len)
                .unwrap();
            guard.clone()
        }
    }

    impl Read for Sink {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let (bytes, arrived) = &*self.0;
            bytes.lock().unwrap().extend_from_slice(buf);
            arrived.notify_all();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Conn for Sink {
        fn try_clone(&self) -> io::Result<Box<dyn Conn>> {
            Ok(Box::new(self.clone()))
        }
        fn shutdown(&self) -> io::Result<()> {
            Ok(())
        }
    }

    fn data(len: usize) -> Frame {
        Frame::Data {
            ch: 1,
            bytes: vec![0xab; len],
        }
    }

    fn encoded_len(frames: &[Frame]) -> usize {
        frames.iter().map(|f| f.encode().unwrap().len()).sum()
    }

    /// Starts a sender whose clock never fires within the test and queues
    /// `frames`. Returns the frames of the first record it writes (none if
    /// it wrote nothing in time) and how often it woke.
    fn first_record(record_plaintext: usize, frames: &[Frame]) -> (Vec<Frame>, usize) {
        let (mut records, wakeups) = records(record_plaintext, usize::MAX, frames, 1);
        (records.pop().unwrap_or_default(), wakeups)
    }

    /// As [`first_record`], with a rekey threshold, for the first `count`
    /// records; the reading side rekeys after each record carrying a rekey
    /// frame.
    fn records(
        record_plaintext: usize,
        rekey_after_bytes: usize,
        frames: &[Frame],
        count: usize,
    ) -> (Vec<Vec<Frame>>, usize) {
        let policy = Policy {
            window: 1 << 30,
            collection_delay: CLOCK,
            send_interval: CLOCK,
            record_plaintext,
            rekey_after_bytes,
        };
        let sink = Sink::default();
        let shared = Arc::new(Shared::new(Box::new(sink.clone()), policy));
        let sender = {
            let shared = Arc::clone(&shared);
            let conn = Box::new(sink.clone());
            thread::spawn(move || run(shared, conn, CipherState::new(Cipher::ChaChaPoly, &KEY)))
        };
        {
            let mut state = shared.lock();
            for frame in frames {
                shared.enqueue(&mut state, frame).unwrap();
            }
        }

        let mut records = Vec::new();
        let mut cipher = CipherState::new(Cipher::ChaChaPoly, &KEY);
        let mut offset = 0;
        while records.len() < count {
            let written = sink.wait_for(offset + LENGTH_PREFIX_SIZE, PROMPTLY);
            if written.len() < offset + LENGTH_PREFIX_SIZE {
                break;
            }
            let prefix = written[offset..][..LENGTH_PREFIX_SIZE].try_into().unwrap();
            let len = u32::from_be_bytes(prefix) as usize;
            offset += LENGTH_PREFIX_SIZE;
            let written = sink.wait_for(offset + len, PROMPTLY);
            let plaintext = cipher.decrypt(&[], &written[offset..][..len]).unwrap();
            offset += len;
            let record = batch::decode(&plaintext).unwrap();
            if record.contains(&Frame::Rekey) {
                cipher.rekey();
            }
            records.push(record);
        }
        // Give a spinning sender time to show itself.
        thread::sleep(Duration::from_millis(200));
        let wakeups = shared.lock().sender_wakeups;
        shared.fail(Error::Closed);
        sender.join().unwrap();
        (records, wakeups)
    }

    #[test]
    fn a_frame_exactly_filling_the_record_is_sent_at_once() {
        let frames = [data(100)];
        let (record, wakeups) = first_record(ARRAY_HEADER_MAX + encoded_len(&frames), &frames);
        assert_eq!(record, frames);
        assert!(wakeups <= FEW_WAKEUPS, "sender woke {wakeups} times");
    }

    #[test]
    fn frames_exactly_filling_the_record_are_sent_at_once() {
        let frames = [data(10), data(20), data(30)];
        let (record, wakeups) = first_record(ARRAY_HEADER_MAX + encoded_len(&frames), &frames);
        assert_eq!(record, frames);
        assert!(wakeups <= FEW_WAKEUPS, "sender woke {wakeups} times");
    }

    #[test]
    fn a_frame_larger_than_the_record_is_sent_at_once() {
        let frames = [data(100)];
        let (record, wakeups) = first_record(50, &frames);
        assert_eq!(record, frames);
        assert!(wakeups <= FEW_WAKEUPS, "sender woke {wakeups} times");
    }

    #[test]
    fn frames_under_the_record_wait_for_the_clock() {
        let frames = [data(100)];
        let (record, wakeups) = first_record(ARRAY_HEADER_MAX + encoded_len(&frames) + 1, &frames);
        assert!(record.is_empty(), "sent before the clock");
        assert!(wakeups <= FEW_WAKEUPS, "sender woke {wakeups} times");
    }

    /// A control frame leaves at once, with the data queued before it,
    /// though the record is far from full and the clock far off (phase
    /// 5a, spec 4.1).
    #[test]
    fn a_control_frame_is_sent_at_once_with_the_data_before_it() {
        let frames = [data(10), Frame::Ping];
        let (record, wakeups) = first_record(1 << 16, &frames);
        assert_eq!(record, frames);
        assert!(wakeups <= FEW_WAKEUPS, "sender woke {wakeups} times");
    }

    fn rekey_len() -> usize {
        encoded_len(&[Frame::Rekey])
    }

    /// A rekey on a batch already holding the most frames a record may
    /// carry waits for the next record rather than making one the reader
    /// rejects.
    #[test]
    fn a_rekey_never_exceeds_the_frame_limit() {
        let frames = vec![data(4); MAX_FRAMES_PER_RECORD + 1];
        let record_plaintext =
            ARRAY_HEADER_MAX + encoded_len(&frames[..MAX_FRAMES_PER_RECORD]) + rekey_len();
        let (records, wakeups) = records(record_plaintext, 1, &frames, 1);
        assert_eq!(records, [vec![data(4); MAX_FRAMES_PER_RECORD]]);
        assert!(wakeups <= FEW_WAKEUPS, "sender woke {wakeups} times");
    }

    /// Records packed to the target leave no room for a rekey frame; the
    /// next record keeps room for it.
    #[test]
    fn tightly_packed_records_do_not_starve_a_rekey() {
        let frames = vec![data(100); 9];
        let record_plaintext = ARRAY_HEADER_MAX + encoded_len(&frames[..3]);
        let (records, wakeups) = records(record_plaintext, 1, &frames, 2);
        assert_eq!(records.len(), 2, "records sent");
        assert!(!records[0].contains(&Frame::Rekey));
        assert_eq!(records[1].last(), Some(&Frame::Rekey));
        assert!(wakeups <= FEW_WAKEUPS, "sender woke {wakeups} times");
    }

    /// An owed rekey goes out alone when even the next frame does not fit
    /// beside it.
    #[test]
    fn an_owed_rekey_goes_alone_before_an_oversized_frame() {
        let frames = [data(100), data(200)];
        let record_plaintext = ARRAY_HEADER_MAX + encoded_len(&frames[..1]);
        let (records, _) = records(record_plaintext, 1, &frames, 2);
        assert_eq!(records, [vec![data(100)], vec![Frame::Rekey]]);
    }

    #[test]
    fn an_idle_sender_with_a_tiny_record_does_not_spin() {
        let (record, wakeups) = first_record(0, &[]);
        assert!(record.is_empty());
        assert!(wakeups <= FEW_WAKEUPS, "sender woke {wakeups} times");
    }
}
