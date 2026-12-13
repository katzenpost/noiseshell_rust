//! Where received `echo_ack` markers sit in a channel's data stream
//! (phase 5b, spec 5.1), as noiseshell_go's `mux.EchoMarks`.
//!
//! An `echo_ack` says that the first `output_offset` bytes of the
//! channel's data already show the effect of the client's input up to its
//! sequence number, so a reader must learn of it exactly when it has read
//! that far. Both multiplexers keep one [`EchoMarks`] per channel, under
//! the channel's lock.
//!
//! Invariants: the markers are ordered by stream position and by input
//! sequence, both strictly increasing, and every sequence is above the
//! newest one accepted before it, so a reader never sees an
//! acknowledgement go backwards.

use std::collections::VecDeque;

use super::Error;

/// Bounds the markers waiting for the reader; beyond it the newest
/// replaces the last one waiting, which only delays that one's effect
/// until the reader passes the newer position.
pub const MAX_ECHO_MARKS: usize = 64;

/// One channel's markers and its data positions.
#[derive(Debug, Default, Clone)]
pub struct EchoMarks {
    /// Data bytes buffered so far.
    received: u64,
    /// Data bytes read so far.
    read: u64,
    /// The newest input sequence accepted.
    newest: u64,
    marks: VecDeque<Mark>,
}

#[derive(Debug, Clone, Copy)]
struct Mark {
    at: u64,
    seq: u64,
}

impl EchoMarks {
    /// Records `n` data bytes appended to the read buffer.
    pub fn data(&mut self, n: usize) {
        self.received += n as u64;
    }

    /// The number of data bytes buffered so far: the stream position an
    /// `echo_ack` arriving now must name.
    #[must_use]
    pub fn received(&self) -> u64 {
        self.received
    }

    /// Records an `echo_ack` for input up to `seq` that follows the first
    /// `at` bytes of the data stream, and reports whether it was accepted.
    /// A sequence not above the newest accepted is stale (a duplicate or a
    /// decrease) and is dropped. The marker is merged by position: one at
    /// or after `at` with a smaller sequence is superseded by it, and a
    /// position the reader has already passed counts as the read position.
    pub fn mark(&mut self, at: u64, seq: u64) -> bool {
        if seq <= self.newest {
            return false;
        }
        self.newest = seq;
        let at = at.max(self.read);
        while self.marks.back().is_some_and(|m| m.at >= at) {
            // Superseded: later in the stream, yet older input.
            self.marks.pop_back();
        }
        if self.marks.len() >= MAX_ECHO_MARKS {
            if let Some(last) = self.marks.back_mut() {
                *last = Mark { at, seq };
            }
            return true;
        }
        self.marks.push_back(Mark { at, seq });
        true
    }

    /// Whether a marker sits at the read position: a marked read reports
    /// it before any more data.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.marks.front().is_some_and(|m| m.at == self.read)
    }

    /// Caps a read of `n` bytes at the next marker.
    #[must_use]
    pub fn limit(&self, n: usize) -> usize {
        match self.marks.front() {
            Some(m) => {
                let room = m.at - self.read;
                usize::try_from(room).map_or(n, |room| room.min(n))
            }
            None => n,
        }
    }

    /// Records `n` bytes read and returns the newest marker passed, or 0.
    pub fn consumed(&mut self, n: usize) -> u64 {
        self.read += n as u64;
        let mut seq = 0;
        while let Some(m) = self.marks.front()
            && m.at <= self.read
        {
            // Sequences increase along the list.
            seq = m.seq;
            self.marks.pop_front();
        }
        seq
    }

    /// Forgets buffered data and markers: the reader stopped reading.
    pub fn reset(&mut self) {
        self.marks.clear();
        self.read = self.received;
    }

    /// Places an `echo_ack` that has just arrived on the channel. A
    /// channel's frames are ordered, so its position must be the data
    /// received so far.
    ///
    /// # Errors
    ///
    /// Any other position is a protocol violation (spec 5.1).
    pub fn arrived(&mut self, out: u64, seq: u64) -> Result<(), Error> {
        if out != self.received {
            return Err(Error::Protocol(format!(
                "echo_ack at output offset {out} after {} data bytes",
                self.received
            )));
        }
        self.mark(out, seq);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small deterministic generator for the randomised test.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            // xorshift64*
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, n: u64) -> u64 {
            if n == 0 { 0 } else { self.next() % n }
        }
    }

    #[test]
    fn echo_marks() {
        let mut e = EchoMarks::default();
        e.data(10);
        e.mark(10, 3);
        e.data(5);
        e.mark(15, 7);
        e.mark(15, 8); // same position: the newer replaces it
        assert!(!e.ready(), "ready before reading");
        assert_eq!(e.limit(100), 10);
        assert_eq!(e.consumed(4), 0, "before the marker");
        assert_eq!(e.consumed(6), 3, "at the marker");
        assert_eq!(e.limit(100), 5);
        assert_eq!(e.consumed(5), 8);
        // A marker with nothing after it is ready at once.
        e.mark(15, 9);
        assert!(e.ready());
        assert_eq!(e.limit(1), 0);
        assert_eq!(e.consumed(0), 9);
        assert!(!e.ready());
        // The list is bounded.
        for i in 0..2 * MAX_ECHO_MARKS as u64 {
            e.data(1);
            e.mark(e.received(), 100 + i);
        }
        assert_eq!(e.marks.len(), MAX_ECHO_MARKS);
        assert_eq!(
            e.consumed(2 * MAX_ECHO_MARKS),
            100 + 2 * MAX_ECHO_MARKS as u64 - 1
        );
    }

    /// A duplicate or decreasing sequence is rejected, so the
    /// acknowledgements a reader sees never go backwards.
    #[test]
    fn stale_markers() {
        let mut e = EchoMarks::default();
        e.data(1);
        assert!(e.mark(1, 7), "first marker rejected");
        e.data(1);
        assert!(!e.mark(2, 3), "decreasing sequence accepted");
        assert!(!e.mark(2, 7), "duplicate sequence accepted");
        assert_eq!(e.consumed(1), 7);
        assert_eq!(e.consumed(1), 0, "stale ack reported");
        assert!(
            !e.mark(2, 7) && !e.mark(2, 1),
            "stale marker accepted after consumption"
        );
    }

    /// Markers are merged by stream position, not by arrival.
    #[test]
    fn out_of_order_markers() {
        let mut e = EchoMarks::default();
        e.data(30);
        e.mark(20, 2);
        e.mark(30, 3);
        e.mark(10, 5); // earlier position, newer input: both above superseded
        assert_eq!(e.limit(100), 10);
        assert_eq!(e.consumed(10), 5);
        assert_eq!(e.consumed(20), 0, "superseded ack reported");
        e.mark(5, 6); // already read past: due now
        assert!(e.ready());
        assert_eq!(e.consumed(0), 6);
    }

    /// Under any arrival order of positions and sequences, reported acks
    /// strictly increase, each is reported no earlier than its position,
    /// and the newest accepted is reported once the reader has read past
    /// every position.
    #[test]
    fn random_markers() {
        const ROUNDS: usize = 500;
        const OPS: u64 = 40;
        const SPAN: u64 = 8;
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..ROUNDS {
            let mut e = EchoMarks::default();
            let mut pos = std::collections::HashMap::new();
            let (mut last, mut newest) = (0u64, 0u64);
            for _ in 0..OPS {
                match r.below(3) {
                    0 => e.data(r.below(SPAN) as usize),
                    1 => {
                        let at = r.below(e.received() + 1);
                        let seq = r.below(OPS);
                        if e.mark(at, seq) {
                            assert!(seq > newest, "accepted {seq} after {newest}");
                            newest = seq;
                            pos.insert(seq, at);
                        }
                    }
                    _ => {
                        let mut n = e.limit(r.below(SPAN + 1) as usize);
                        n = n.min((e.received - e.read) as usize);
                        let a = e.consumed(n);
                        if a != 0 {
                            assert!(a > last, "ack {a} after {last}");
                            assert!(pos[&a] <= e.read, "ack {a} before its position");
                            last = a;
                        }
                    }
                }
            }
            let a = e.consumed((e.received - e.read) as usize);
            if a != 0 {
                last = a;
            }
            if newest != 0 {
                assert_eq!(last, newest);
            }
        }
    }

    #[test]
    fn arrival_must_follow_the_data() {
        let mut e = EchoMarks::default();
        e.data(2);
        assert!(e.arrived(2, 5).is_ok());
        assert!(matches!(e.arrived(1, 6), Err(Error::Protocol(_))));
        assert!(matches!(e.arrived(3, 6), Err(Error::Protocol(_))));
    }
}
