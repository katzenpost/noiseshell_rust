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

    /// Waits until a record is due: a full record at once, a flush at once,
    /// otherwise after the collection delay but no sooner than one send
    /// interval after the previous record. `None` once the connection has
    /// ended.
    fn wait_for_work(&self) -> Option<Work> {
        let policy = &self.shared.policy;
        let mut due: Option<Instant> = None;
        let mut state = self.shared.lock();
        loop {
            if state.closed.is_some() {
                return None;
            }
            if state.flush_requests > state.flushes_done {
                return Some(Work::Flush(state.flush_requests));
            }
            if state.pending_bytes + ARRAY_HEADER_MAX >= policy.record_plaintext {
                return Some(Work::FullRecords);
            }
            if state.pending.is_empty() {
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

    /// Takes the frames of the next record, or `None` if what is pending
    /// should wait for the clock. The first frame is always taken, so a
    /// frame larger than the record target still goes out.
    fn take_batch(&mut self, everything: bool) -> Result<Option<Batch>, Error> {
        let record_plaintext = self.shared.policy.record_plaintext;
        let mut state = self.shared.lock();
        let mut items = Vec::new();
        let mut size = ARRAY_HEADER_MAX;
        while let Some(item) = state.pending.front() {
            let fits = size + item.len() <= record_plaintext;
            if items.len() == MAX_FRAMES_PER_RECORD || (!items.is_empty() && !fits) {
                break;
            }
            size += item.len();
            state.pending_bytes -= item.len();
            items.extend(state.pending.pop_front());
        }
        let last = state.pending.is_empty();
        if items.is_empty() || (last && !everything) {
            for item in items.into_iter().rev() {
                state.pending_bytes += item.len();
                state.pending.push_front(item);
            }
            return Ok(None);
        }
        drop(state);

        self.sent_since_rekey += size;
        let mut rekey = false;
        if self.sent_since_rekey >= self.shared.policy.rekey_after_bytes {
            let frame = Frame::Rekey
                .encode()
                .map_err(|e| Error::Protocol(e.to_string()))?;
            if size + frame.len() <= record_plaintext {
                items.push(frame);
                rekey = true;
                self.sent_since_rekey = 0;
            }
        }
        Ok(Some(Batch {
            plaintext: batch::encode(&items),
            rekey,
            last,
        }))
    }
}
