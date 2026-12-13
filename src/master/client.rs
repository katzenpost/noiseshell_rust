//! A thin client: hands its descriptors to the master.

use std::io::{self, IoSlice, Write};
use std::mem::MaybeUninit;
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc::Receiver;
use std::thread;

use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};

use super::{
    Error, Exit, KIND_EXIT, PASSED_FDS, Request, decode_record, encode_file_request, encode_winch,
    protocol, read_record,
};
use crate::cancel::Cancel;
use crate::channel::Winch;

/// A connection to a master.
#[derive(Debug)]
pub struct MasterClient {
    socket: UnixStream,
}

/// Reaches the master at `path`. A missing socket, or one nothing listens
/// on, is [`Error::NoMaster`]; the file is left for the next master to
/// replace under its lock.
///
/// # Errors
///
/// [`Error::NoMaster`], [`Error::ForeignMaster`] and the operating
/// system's errors.
pub fn connect(path: &Path) -> Result<MasterClient, Error> {
    let socket = match UnixStream::connect(path) {
        Ok(s) => s,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Err(Error::NoMaster);
        }
        Err(e) => return Err(e.into()),
    };
    crate::unixsock::check_peer(&socket, crate::sys::uid())
        .map_err(super::server::from_unixsock)?;
    Ok(MasterClient { socket })
}

impl MasterClient {
    /// Sends the request with stdin, stdout and stderr, forwards `resize`
    /// as winch records, and returns the exit code the master reports. An
    /// exit carrying an error is [`Error::Remote`]. `cancel` (an interrupt)
    /// hangs up, which ends the session on the master's side.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Remote`], [`Error::Protocol`] and the socket's
    /// errors.
    pub fn run(
        self,
        request: &Request,
        stdio: [BorrowedFd<'_>; PASSED_FDS],
        resize: Option<Receiver<Winch>>,
        cancel: &Cancel,
    ) -> Result<i32, Error> {
        let record = request.encode()?;
        let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(PASSED_FDS))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !control.push(SendAncillaryMessage::ScmRights(&stdio)) {
            return Err(protocol("descriptors do not fit"));
        }
        let sent = sendmsg(
            &self.socket,
            &[IoSlice::new(&record)],
            &mut control,
            SendFlags::empty(),
        )
        .map_err(io::Error::from)?;
        if sent < record.len() {
            (&self.socket).write_all(&record[sent..])?;
        }
        let hangup = self.socket.try_clone()?;
        let _registration = cancel.on_cancel(move || {
            let _ = hangup.shutdown(std::net::Shutdown::Both);
        });
        if let Some(resize) = resize {
            let mut socket = self.socket.try_clone()?;
            thread::spawn(move || {
                for w in resize {
                    let Ok(record) = encode_winch(&w) else { return };
                    if socket.write_all(&record).is_err() {
                        return;
                    }
                }
            });
        }
        let mut socket = &self.socket;
        let record = read_record(&mut socket).map_err(|e| {
            if cancel.is_cancelled() {
                Error::Remote {
                    code: crate::session::EXIT_NO_STATUS,
                    message: "interrupted".to_string(),
                }
            } else {
                Error::Io(io::Error::new(
                    e.kind(),
                    format!("master: connection lost: {e}"),
                ))
            }
        })?;
        let (kind, body) = decode_record(&record)?;
        if kind != KIND_EXIT {
            return Err(protocol(format!("expected exit, got kind {kind}")));
        }
        let exit = Exit::decode(body)?;
        if !exit.error.is_empty() {
            return Err(Error::Remote {
                code: exit.code,
                message: exit.error,
            });
        }
        Ok(exit.code)
    }
}

impl MasterClient {
    /// Asks the master for a file channel on its connection: the master
    /// answers with one exit record, an error or code 0, after which the
    /// returned socket carries the file protocol.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Remote`] for the master's error, [`Error::Protocol`]
    /// and the socket's errors.
    pub fn file(self) -> Result<UnixStream, Error> {
        let mut socket = self.socket;
        socket.write_all(&encode_file_request()?)?;
        let record = read_record(&mut socket).map_err(|e| {
            Error::Io(io::Error::new(
                e.kind(),
                format!("master: connection lost: {e}"),
            ))
        })?;
        let (kind, body) = decode_record(&record)?;
        if kind != KIND_EXIT {
            return Err(protocol(format!("expected exit, got kind {kind}")));
        }
        let exit = Exit::decode(body)?;
        if !exit.error.is_empty() {
            return Err(Error::Remote {
                code: exit.code,
                message: exit.error,
            });
        }
        Ok(socket)
    }
}
