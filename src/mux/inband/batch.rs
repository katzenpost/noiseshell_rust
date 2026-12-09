//! A record's plaintext: one CBOR array of encoded frames.

use crate::cbor::{self, Limits, Reader};
use crate::frame::{self, Frame, MAX_FRAME_SIZE};
use crate::mux::Error;

/// The most frames one record may carry.
pub(super) const MAX_FRAMES_PER_RECORD: usize = 16384;
/// The longest array head a batch needs (a two-byte count).
pub(super) const ARRAY_HEADER_MAX: usize = 3;
const MAJOR_ARRAY: u8 = 4;

/// Go decodes a record as one value under the frame limits, so the batch
/// array takes one of the frame's nesting levels.
const ITEM_LIMITS: Limits = Limits {
    max_depth: frame::LIMITS.max_depth - 1,
    ..frame::LIMITS
};

/// The array head followed by the already-encoded frames.
pub(super) fn encode(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ARRAY_HEADER_MAX + items.iter().map(Vec::len).sum::<usize>());
    cbor::write_head(&mut out, MAJOR_ARRAY, items.len() as u64);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

/// Splits a record's plaintext into frames, each strictly decoded.
pub(super) fn decode(plaintext: &[u8]) -> Result<Vec<Frame>, Error> {
    let violation = |e: &dyn std::fmt::Display| Error::Protocol(format!("record batch: {e}"));
    let mut reader = Reader::new(plaintext);
    let count = reader
        .array_len(MAX_FRAMES_PER_RECORD as u64)
        .map_err(|e| violation(&e))?;
    let mut frames = Vec::new();
    for _ in 0..count {
        let start = reader.position();
        let value = reader.value(&ITEM_LIMITS).map_err(|e| violation(&e))?;
        if reader.position() - start > MAX_FRAME_SIZE {
            return Err(violation(&frame::Error::TooLarge));
        }
        frames.push(Frame::from_value(value).map_err(|e| violation(&e))?);
    }
    reader.finish().map_err(|e| violation(&e))?;
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let frames = vec![Frame::Ping, Frame::Eof { ch: 3 }, Frame::Pong];
        let items: Vec<Vec<u8>> = frames.iter().map(|f| f.encode().unwrap()).collect();
        assert_eq!(decode(&encode(&items)).unwrap(), frames);
        let many = vec![Frame::Ping.encode().unwrap(); 300];
        assert_eq!(&encode(&many)[..3], &[0x99, 0x01, 0x2c]);
    }

    #[test]
    fn the_array_counts_against_the_nesting_limit() {
        // A request whose params nest six maps deep decodes on its own (8
        // levels) but not inside a batch (9), as in Go.
        let mut frame = vec![0xa2, 0x00, 0x0a, 0x01, 0xa2, 0x00, 0x00, 0x03];
        frame.extend([0xa1, 0x00].repeat(5));
        frame.push(0xa0);
        assert!(Frame::decode(&frame).is_ok());
        assert!(decode(&encode(&[frame])).is_err());
    }

    #[test]
    fn rejects_bad_batches() {
        assert!(decode(&[0x9f, 0xff]).is_err(), "indefinite array");
        assert!(decode(&[0x81, 0xa0]).is_err(), "not a frame");
        let ping = Frame::Ping.encode().unwrap();
        let mut trailing = encode(&[ping]);
        trailing.push(0);
        assert!(decode(&trailing).is_err(), "trailing bytes");
    }
}
