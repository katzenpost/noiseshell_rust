//! Length-prefixed messages on a byte stream, and a handshake driven over
//! one: every message is `u32be length || message`.

use std::io::{ErrorKind, Read, Write};

use super::{Error, Handshake, LENGTH_PREFIX_SIZE, MAX_MESSAGE_SIZE, Session};

/// Writes one length-prefixed message with a single write.
///
/// # Errors
///
/// Returns [`Error::MessageSize`] for a message over [`MAX_MESSAGE_SIZE`]
/// and [`Error::Io`] if the write fails.
pub fn write_record(writer: &mut impl Write, message: &[u8]) -> Result<(), Error> {
    let length = u32::try_from(message.len()).map_err(|_| Error::MessageSize)?;
    if message.len() > MAX_MESSAGE_SIZE {
        return Err(Error::MessageSize);
    }
    let mut record = Vec::with_capacity(LENGTH_PREFIX_SIZE + message.len());
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(message);
    writer.write_all(&record)?;
    Ok(())
}

/// Reads one length-prefixed message. A length over [`MAX_MESSAGE_SIZE`]
/// is refused before anything is allocated.
///
/// # Errors
///
/// Returns [`Error::MessageSize`] for an oversize length and [`Error::Io`]
/// if the read fails or the stream ends.
pub fn read_record(reader: &mut impl Read) -> Result<Vec<u8>, Error> {
    let mut prefix = [0; LENGTH_PREFIX_SIZE];
    reader.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > MAX_MESSAGE_SIZE {
        return Err(Error::MessageSize);
    }
    let mut message = vec![0; length];
    reader.read_exact(&mut message)?;
    Ok(message)
}

/// Drives a handshake to completion over `stream`. `payloads[i]` is this
/// side's i-th message payload (missing ones are empty); the peer's
/// payloads come back in order.
///
/// # Errors
///
/// Returns the handshake's errors and [`Error::Io`]. A peer that closes
/// the stream mid-handshake is [`Error::ProtocolMismatch`]: before any
/// application byte, that is what a rejection looks like.
pub fn run(
    mut handshake: Handshake,
    stream: &mut (impl Read + Write),
    payloads: &[&[u8]],
) -> Result<(Session, Vec<Vec<u8>>), Error> {
    let mut received = Vec::new();
    let mut sent = 0;
    let mut writing = handshake.is_initiator();
    while !handshake.is_done() {
        if writing {
            let payload = payloads.get(sent).copied().unwrap_or_default();
            sent += 1;
            write_record(stream, &handshake.write_message(payload)?)?;
        } else {
            let message = read_record(stream).map_err(hang_up_is_mismatch)?;
            received.push(handshake.read_message(&message)?);
        }
        writing = !writing;
    }
    let session = handshake.into_session().ok_or(Error::HandshakeState)?;
    Ok((session, received))
}

fn hang_up_is_mismatch(e: Error) -> Error {
    match e {
        Error::Io(io) if io.kind() == ErrorKind::UnexpectedEof => {
            Error::ProtocolMismatch("peer closed the connection during the handshake".to_string())
        }
        other => other,
    }
}
