//! A peer's `file` channel open on the server: open the root, accept, and
//! serve the channel on a thread of its own (the session role's part,
//! as Go's `privsep.Session.serveFile`).

use std::fs;
use std::path::Path;
use std::thread::{self, JoinHandle};

use super::server::{Options, serve};
use crate::log::Logger;
use crate::mux::{self, Incoming, OPEN_ERR_REFUSED};

/// The `open_err` message when the file root cannot be opened.
pub const REJECT_NO_ROOT: &str = "file mode is not available for this account";

/// The `[file]` policy minus the root: what the session role hands the
/// file server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// Refuses every writing operation.
    pub read_only: bool,
    /// When non-empty, the only operations served.
    pub allow: Vec<String>,
    /// Operations refused, applied first.
    pub deny: Vec<String>,
}

/// Serves one `file` channel open: opens `root` with the caller's
/// authority, so as the user in the session role, accepts, and runs the
/// file protocol until the client ends it. A root that cannot be opened
/// refuses the channel (`open_err` code 2). Returns the serving thread.
///
/// # Errors
///
/// The connection's error, if the answer cannot be sent.
pub fn accept_channel(
    incoming: Incoming,
    root: &Path,
    policy: &Policy,
    log: &Logger,
) -> Result<Option<JoinHandle<()>>, mux::Error> {
    let dir = match fs::File::open(root) {
        Ok(d) => d,
        Err(e) => {
            log.warn("file root", &[("path", &root.display()), ("err", &e)]);
            incoming.reject(OPEN_ERR_REFUSED, REJECT_NO_ROOT)?;
            return Ok(None);
        }
    };
    let ch = incoming.accept()?;
    let mut opts = Options::new(dir);
    opts.read_only = policy.read_only;
    opts.allow.clone_from(&policy.allow);
    opts.deny.clone_from(&policy.deny);
    let log = log.clone();
    let handle = thread::Builder::new()
        .name("noisesh-file".to_string())
        .spawn(move || {
            if let Err(e) = serve(&ch, opts) {
                log.debug("file channel ended", &[("err", &e)]);
            }
        })
        .map_err(|e| mux::Error::Connection(format!("filemode: cannot start a thread: {e}")))?;
    Ok(Some(handle))
}
