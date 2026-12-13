//! The coalescer's queues driven directly, record by record, with no
//! threads and no clock, as noiseshell_go's
//! `mux/inbandmux/coalescer_test.go`. The invariants checked:
//!   - FIFO per channel: every frame queued on a channel leaves exactly
//!     once, in queue order;
//!   - a control frame leaves in the first record built after it is queued
//!     unless the control frames queued before it fill that record;
//!   - no starvation: a bulk channel with queued frames gets one within a
//!     bounded number of records, even while the session channel refills
//!     every record.

use std::collections::HashMap;

use super::super::*;
use crate::mux::inband::batch::{ARRAY_HEADER_MAX, MAX_FRAMES_PER_RECORD};

/// A small record, so the edge cases need few frames.
const TEST_RECORD: usize = 1 << 10;

fn channel(state: &mut State, channel_type: &str) -> u32 {
    let id = state.add_channel(OpenState::Open, 1 << 30, channel_type);
    state.channels.get_mut(&id).unwrap().set_peer(id, 1 << 30);
    id
}

fn enc(frame: &Frame) -> usize {
    frame.encode().unwrap().len()
}

/// A data frame on `ch` whose payload starts with `seq` and whose encoding
/// is exactly `size` bytes or, where CBOR's length head makes that size
/// impossible, the largest below it.
fn seq_data(ch: u32, seq: u32, size: usize) -> Frame {
    let mut best = None;
    for n in 4.. {
        let mut bytes = vec![0u8; n];
        bytes[..4].copy_from_slice(&seq.to_be_bytes());
        let f = Frame::Data { ch, bytes };
        if enc(&f) > size {
            break;
        }
        best = Some(f);
    }
    best.unwrap_or_else(|| panic!("no data frame fits {size} bytes"))
}

fn build(state: &mut State) -> (Vec<Frame>, usize) {
    let (items, size) = state.build_record(TEST_RECORD, MAX_FRAMES_PER_RECORD);
    assert!(size <= TEST_RECORD, "record of {size} bytes");
    let frames = items.iter().map(|b| Frame::decode(b).unwrap()).collect();
    (frames, size)
}

/// Follows every data frame queued and sent, per channel.
#[derive(Default)]
struct Checker {
    queued: HashMap<u32, u32>,
    sent: HashMap<u32, u32>,
}

impl Checker {
    fn queue(&mut self, state: &mut State, ch: u32, size: usize) {
        let seq = self.queued.entry(ch).or_default();
        let frame = seq_data(ch, *seq, size);
        *seq += 1;
        state.enqueue_channel(ch, &frame).unwrap();
    }

    /// Checks a record's data frames against per-channel FIFO and returns
    /// how many frames each channel had in it.
    fn out(&mut self, record: &[Frame]) -> HashMap<u32, usize> {
        let mut got = HashMap::new();
        for f in record {
            let Frame::Data { ch, bytes } = f else {
                continue;
            };
            let seq = u32::from_be_bytes(bytes[..4].try_into().unwrap());
            let want = self.sent.entry(*ch).or_default();
            assert_eq!(seq, *want, "channel {ch}: lost, duplicated or reordered");
            *want += 1;
            *got.entry(*ch).or_default() += 1;
        }
        got
    }

    /// Checks that everything queued has left.
    fn done(&self, state: &State) {
        for (ch, n) in &self.queued {
            assert_eq!(self.sent.get(ch), Some(n), "channel {ch}");
        }
        assert_eq!(state.pending_bytes, 0);
        assert!(state.ctrl.is_empty() && state.hot.is_empty() && state.bulk.is_empty());
        assert!(state.queues.is_empty());
    }
}

/// Frames that fill a record to the byte all go in it, and the queues are
/// left empty and unlisted.
#[test]
fn record_filled_exactly() {
    let mut state = State::new();
    let mut c = Checker::default();
    let hot = channel(&mut state, PRIORITY_TYPE);
    let room = TEST_RECORD - ARRAY_HEADER_MAX;
    const FRAMES: usize = 4;
    for i in 0..FRAMES {
        let size = if i == FRAMES - 1 {
            room - (FRAMES - 1) * (room / FRAMES)
        } else {
            room / FRAMES
        };
        c.queue(&mut state, hot, size);
    }
    let (r, size) = build(&mut state);
    assert_eq!((size, r.len()), (TEST_RECORD, FRAMES));
    c.out(&r);
    c.done(&state);
    // One byte over: the last frame starts the next record.
    c.queue(&mut state, hot, room - 20);
    c.queue(&mut state, hot, 21);
    let (r, _) = build(&mut state);
    assert_eq!(r.len(), 1, "an over-full record");
    c.out(&r);
    let (r, _) = build(&mut state);
    c.out(&r);
    c.done(&state);
}

/// A control frame (here a channel's eof, which must stay behind that
/// channel's data) that does not fit the record being built leads the
/// next one; the flush is urgent until it has left.
#[test]
fn urgent_frame_not_fitting() {
    let mut state = State::new();
    let mut c = Checker::default();
    let hot = channel(&mut state, PRIORITY_TYPE);
    // The ping and the data fill all but one byte of the record.
    c.queue(
        &mut state,
        hot,
        TEST_RECORD - ARRAY_HEADER_MAX - enc(&Frame::Ping) - 1,
    );
    assert!(!state.urgent, "data alone made the flush urgent");
    state.enqueue_channel(hot, &Frame::Eof { ch: hot }).unwrap();
    state.enqueue(&Frame::Ping).unwrap();
    assert!(state.urgent, "eof and ping did not make the flush urgent");
    // The ping (control queue) goes first and fits beside the data; the
    // eof never overtakes the data.
    let (r1, _) = build(&mut state);
    c.out(&r1);
    let (r2, _) = build(&mut state);
    c.out(&r2);
    assert_eq!(r1.len(), 2, "{r1:?}");
    assert_eq!(r1[0], Frame::Ping);
    assert!(matches!(r1[1], Frame::Data { .. }));
    assert_eq!(
        r2,
        [Frame::Eof { ch: hot }],
        "the eof should lead the next record"
    );
    c.done(&state);
}

/// Channels emptied by a record leave the lists and rejoin at the back
/// when they queue again, between builds; nothing is lost, duplicated or
/// reordered, and every channel is drained.
#[test]
fn emptied_and_relisted_channels() {
    let mut state = State::new();
    let mut c = Checker::default();
    let mut rng: u64 = 0x2545_f491_4f6c_dd1d;
    let mut below = |n: usize| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        (rng % n as u64) as usize
    };
    let chans: Vec<u32> = (0..6)
        .map(|i| channel(&mut state, if i % 2 == 0 { PRIORITY_TYPE } else { "file" }))
        .collect();
    let max_frame = TEST_RECORD - ARRAY_HEADER_MAX;
    for round in 0..500 {
        for _ in 0..below(4) {
            let ch = chans[below(chans.len())];
            let size = 32 + below(max_frame - 32);
            c.queue(&mut state, ch, size);
        }
        if below(5) == 0 {
            state.enqueue(&Frame::Ping).unwrap();
        }
        let (r, _) = build(&mut state);
        assert!(
            !r.is_empty() || state.pending_bytes == 0,
            "round {round}: an empty record with {} bytes queued",
            state.pending_bytes
        );
        c.out(&r);
    }
    while state.pending_bytes > 0 {
        let (r, _) = build(&mut state);
        c.out(&r);
    }
    c.done(&state);
}

/// While the session channel refills a whole record's worth before every
/// build, a bulk channel queuing full-size frames still gets one at least
/// every other record, and each of several bulk channels within a bound
/// set by their number; the session channel in turn waits at most one
/// record (the one that gives a full-size bulk frame its turn).
#[test]
fn bulk_not_starved() {
    for nbulk in [1, 3] {
        let mut state = State::new();
        let mut c = Checker::default();
        let hot = channel(&mut state, PRIORITY_TYPE);
        let bulk: Vec<u32> = (0..nbulk).map(|_| channel(&mut state, "file")).collect();
        let full = TEST_RECORD - ARRAY_HEADER_MAX;
        let mut since: HashMap<u32, usize> = HashMap::new();
        let mut hot_skipped = 0;
        let bound = 2 * nbulk;
        let queued = |state: &State, ch: u32| state.queues.get(&ch).map_or(0, VecDeque::len);
        for round in 0..200 {
            while queued(&state, hot) < 8 {
                // Keystroke-sized but endless: more than a record's worth.
                c.queue(&mut state, hot, 64);
            }
            for &b in &bulk {
                if queued(&state, b) < 2 {
                    c.queue(&mut state, b, full);
                }
            }
            let (r, _) = build(&mut state);
            let got = c.out(&r);
            for &b in &bulk {
                if got.get(&b).copied().unwrap_or(0) > 0 {
                    since.insert(b, 0);
                    continue;
                }
                let n = since.entry(b).or_default();
                *n += 1;
                assert!(
                    *n <= bound,
                    "{nbulk} bulk, round {round}: channel {b} starved for {n} records"
                );
            }
            if got.get(&hot).copied().unwrap_or(0) == 0 {
                hot_skipped += 1;
            } else {
                hot_skipped = 0;
            }
            assert!(
                hot_skipped <= 1,
                "{nbulk} bulk, round {round}: the session channel waited {hot_skipped} records"
            );
        }
    }
}

/// Session frames lead the record; credit and pongs go before both.
#[test]
fn priority_order() {
    let mut state = State::new();
    let bulk = channel(&mut state, "file");
    let hot = channel(&mut state, PRIORITY_TYPE);
    let file_data = seq_data(bulk, 0, 100);
    let keystroke = seq_data(hot, 0, 20);
    state.enqueue_channel(bulk, &file_data).unwrap();
    state.enqueue_channel(hot, &keystroke).unwrap();
    state.enqueue(&Frame::Credit { ch: 9, bytes: 1 }).unwrap();
    let (r, _) = build(&mut state);
    assert_eq!(r, [Frame::Credit { ch: 9, bytes: 1 }, keystroke, file_data]);
}
