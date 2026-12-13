//! Records on one native stream: `u32be length || ciphertext`, the
//! ciphertext that stream's cipher state encrypting one CBOR array of
//! frames, exactly as on the in-band mux. Each stream rekeys on its own
//! byte and time budgets.

use std::time::{Duration, Instant};

use super::{RecvHalf, SendHalf};
use crate::frame::Frame;
use crate::mux::inband::batch;
use crate::mux::{Error, REKEY_AFTER_BYTES};
use crate::noise::{self, CipherState, TAG_SIZE};

/// The largest record plaintext.
const MAX_RECORD_PLAINTEXT: usize = noise::MAX_MESSAGE_SIZE - TAG_SIZE;

/// The sending side of one stream: it owns the send cipher state.
pub(super) struct RecordWriter {
    w: Box<dyn SendHalf>,
    cipher: Option<CipherState>,
    sent: usize,
    last_rekey: Instant,
    rekey_interval: Duration,
}

impl RecordWriter {
    pub(super) fn new(
        w: Box<dyn SendHalf>,
        cipher: CipherState,
        rekey_interval: Duration,
    ) -> RecordWriter {
        RecordWriter {
            w,
            cipher: Some(cipher),
            sent: 0,
            last_rekey: Instant::now(),
            rekey_interval,
        }
    }

    /// Encrypts the frames as one record and writes it, appending a rekey
    /// frame and rekeying when a budget is spent.
    pub(super) fn send(&mut self, frames: &[Frame]) -> Result<(), Error> {
        let mut items = Vec::with_capacity(frames.len() + 1);
        let mut size = batch::ARRAY_HEADER_MAX;
        for f in frames {
            let encoded = f.encode().map_err(|e| Error::Protocol(e.to_string()))?;
            size += encoded.len();
            items.push(encoded);
        }
        let cipher = self.cipher.as_mut().ok_or(Error::Closed)?;
        self.sent = self.sent.saturating_add(size);
        let mut rekey = false;
        if self.sent >= REKEY_AFTER_BYTES || self.last_rekey.elapsed() >= self.rekey_interval {
            let encoded = Frame::Rekey
                .encode()
                .map_err(|e| Error::Protocol(e.to_string()))?;
            if size + encoded.len() <= MAX_RECORD_PLAINTEXT {
                items.push(encoded);
                rekey = true;
            }
        }
        let ciphertext = cipher
            .encrypt(&[], &batch::encode(&items))
            .map_err(|e| Error::Connection(e.to_string()))?;
        noise::write_record(&mut self.w, &ciphertext)
            .map_err(|e| Error::Connection(format!("write: {e}")))?;
        if rekey {
            self.sent = 0;
            self.last_rekey = Instant::now();
            cipher.rekey();
        }
        Ok(())
    }

    /// Half-closes the stream (FIN) after what was written.
    pub(super) fn close_write(&mut self) {
        self.w.finish();
    }

    /// Ends sending for good: FIN, and the cipher state is dropped.
    pub(super) fn release(&mut self) {
        self.w.finish();
        self.cipher = None;
    }
}

/// The receiving side of one stream; one thread uses it.
pub(super) struct RecordReader {
    r: Box<dyn RecvHalf>,
    cipher: CipherState,
}

/// Why reading the next record failed.
pub(super) enum ReadError {
    /// The stream ended or failed underneath: FIN, reset, or the
    /// connection went.
    Ended,
    /// The record did not decrypt or decode: a protocol violation.
    Violation(Error),
}

impl RecordReader {
    pub(super) fn new(r: Box<dyn RecvHalf>, cipher: CipherState) -> RecordReader {
        RecordReader { r, cipher }
    }

    /// The frames of the next record; the receive state rekeys after a
    /// record that ends with `rekey`.
    pub(super) fn next(&mut self) -> Result<Vec<Frame>, ReadError> {
        let ciphertext = match noise::read_record(&mut self.r) {
            Ok(c) => c,
            Err(noise::Error::MessageSize) => {
                return Err(ReadError::Violation(Error::Protocol(
                    "record exceeds the maximum message size".to_string(),
                )));
            }
            Err(_) => return Err(ReadError::Ended),
        };
        let plaintext = self
            .cipher
            .decrypt(&[], &ciphertext)
            .map_err(|e| ReadError::Violation(Error::Protocol(e.to_string())))?;
        let mut frames = batch::decode(&plaintext).map_err(ReadError::Violation)?;
        if frames.last() == Some(&Frame::Rekey) {
            frames.pop();
            self.cipher.rekey();
        }
        Ok(frames)
    }

    /// A handle that ends a read blocked on this stream.
    pub(super) fn stopper(&self) -> super::Stopper {
        self.r.stopper()
    }
}
