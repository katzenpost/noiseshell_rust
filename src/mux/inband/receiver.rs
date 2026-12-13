//! The receiving thread: reads records, decrypts them and dispatches their
//! frames.

use super::batch;
use super::state::Shared;
use crate::frame::Frame;
use crate::mux::{Conn, Error};
use crate::noise::{self, CipherState};

/// Runs the receiving thread until the connection ends.
pub(super) fn run(shared: &Shared, mut conn: Box<dyn Conn>, mut cipher: CipherState) {
    loop {
        if let Err(e) = receive_record(shared, &mut conn, &mut cipher) {
            shared.fail(e);
            return;
        }
    }
}

/// Reads, decrypts and dispatches one record. A record with a rekey frame
/// is the last under the current key.
fn receive_record(
    shared: &Shared,
    conn: &mut Box<dyn Conn>,
    cipher: &mut CipherState,
) -> Result<(), Error> {
    let ciphertext =
        noise::read_record(conn).map_err(|e| Error::Connection(format!("read: {e}")))?;
    let plaintext = cipher
        .decrypt(&[], &ciphertext)
        .map_err(|e| Error::Protocol(e.to_string()))?;
    let frames = batch::decode(&plaintext)?;

    let mut state = shared.lock();
    state.check_open()?;
    let mut rekey = false;
    for frame in frames {
        rekey |= frame == Frame::Rekey;
        state.dispatch(frame, shared.policy.window)?;
    }
    drop(state);
    shared.notify();
    shared.wake_sender();
    if rekey {
        cipher.rekey();
    }
    Ok(())
}
