//! Copies bytes between a channel and a TCP connection.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::thread;

use crate::mux::Channel;

/// The copy buffer per direction: one `data` frame's worth.
const BUFFER: usize = 32 * 1024;

/// Copies bytes between `ch` and `conn` in both directions, propagating
/// each half-close: the connection's EOF becomes `eof` on the channel,
/// the channel's `eof` a shutdown of the connection's write side. It
/// returns when both directions have ended, and closes both. A direction
/// that fails (the connection or the channel died) shuts the connection
/// down outright, so the other direction, blocked reading an idle
/// connection, returns too.
pub fn bridge(ch: &Channel, conn: TcpStream) {
    thread::scope(|s| {
        s.spawn(|| {
            if copy_to_channel(&conn, ch).is_err() {
                let _ = conn.shutdown(Shutdown::Both);
            }
            let _ = ch.close_write();
        });
        let shutdown = match copy_to_conn(ch, &conn) {
            Ok(()) => Shutdown::Write,
            Err(_) => Shutdown::Both,
        };
        let _ = conn.shutdown(shutdown);
    });
    let _ = ch.close();
}

/// The connection's bytes onto the channel until its EOF.
fn copy_to_channel(mut conn: &TcpStream, mut ch: &Channel) -> io::Result<()> {
    let mut buf = vec![0u8; BUFFER];
    loop {
        let n = match conn.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        ch.write_all(&buf[..n])?;
    }
}

/// The channel's bytes onto the connection until the channel's `eof`.
fn copy_to_conn(mut ch: &Channel, mut conn: &TcpStream) -> io::Result<()> {
    let mut buf = vec![0u8; BUFFER];
    loop {
        let n = match ch.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        conn.write_all(&buf[..n])?;
    }
}
