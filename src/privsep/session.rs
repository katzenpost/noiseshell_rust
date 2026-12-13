//! The session role (PLAN section 4), as noiseshell_go's
//! `privsep/sessionrole.go` and `session.go`: one per connection, running
//! as the user. It receives the cipher material and the relay from the
//! transport over its socketpair, rebuilds the multiplexer and runs the
//! session channels. It is not sandboxed: it runs the user's own
//! programs. [`Session::run`] is also what `noiseshd --no-privsep` runs
//! for each connection.

use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use super::relay::{Framed, PlainRelay};
use super::{Error, FD_SESSION_LOG, FD_SESSION_PAIR, ROLE_SESSION, RoleLog, proto};
use crate::cancel::Cancel;
use crate::channel::{self, Registry};
use crate::log::Logger;
use crate::mux::{self, Caps, Mux, inband, native};
use crate::noise;
use crate::session::{self, ServerOptions};

/// How long a channel accept waits before looking at shutdown.
const ACCEPT_POLL: Duration = Duration::from_millis(500);

/// The non-secret settings the broker passes a session role on its
/// command line; the cipher material comes separately, from the transport
/// over the socketpair.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionParams {
    /// The account.
    pub user: String,
    /// Its home directory.
    pub home: String,
    /// Its shell; empty uses `$SHELL`, then `/bin/sh`.
    pub shell: String,
    /// The env request allowlist.
    pub accept_env: Vec<String>,
}

impl SessionParams {
    /// The parameters as the session role's command line.
    #[must_use]
    pub fn args(&self) -> Vec<String> {
        let mut a = vec![
            format!("--{}", super::FLAG_USER),
            self.user.clone(),
            format!("--{}", super::FLAG_HOME),
            self.home.clone(),
        ];
        if !self.shell.is_empty() {
            a.extend([format!("--{}", super::FLAG_SHELL), self.shell.clone()]);
        }
        for e in &self.accept_env {
            a.extend([format!("--{}", super::FLAG_ACCEPT_ENV), e.clone()]);
        }
        a
    }
}

/// Runs the session role until the connection ends or `cancel` fires.
/// Once the connection is established, its end (the relay closing, the
/// client hanging up) is the normal lifecycle, not an error.
///
/// # Errors
///
/// Returns [`Error::Endowment`] and the hand-off's errors.
pub fn run(
    endowment: &[i32],
    params: &SessionParams,
    verbose: bool,
    cancel: &Cancel,
) -> Result<(), Error> {
    // Taking the descriptors marks them close-on-exec: neither the log nor
    // the socketpair may reach the programs the user runs.
    let mut fds = super::take_endowment(ROLE_SESSION, endowment, FD_SESSION_PAIR + 1)?.into_iter();
    let mut next = || fds.next().ok_or(Error::Endowment(ROLE_SESSION));
    debug_assert_eq!((FD_SESSION_LOG, FD_SESSION_PAIR), (0, 1));
    let (log_fd, pair_fd) = (next()?, next()?);
    let log = RoleLog::new(log_fd).logger(verbose);
    let mut pair = UnixStream::from(pair_fd);
    let handoff = proto::read_handoff(&mut pair)?;
    let session = noise::import(&handoff.material)?;
    let caps = Caps {
        rtt_hint: Duration::from_nanos(u64::try_from(handoff.rtt_hint).unwrap_or(0)),
        record_size_hint: 0,
    };
    let framed = handoff.framed;
    drop(handoff);
    let mux = if framed {
        Mux::Native(native::Mux::new(
            Box::new(Framed::new(pair, caps)?),
            session,
        )?)
    } else {
        Mux::Inband(inband::Mux::new(
            Box::new(PlainRelay::new(pair, caps)),
            session,
        )?)
    };
    let accept_env = params.accept_env.clone();
    let s = Session {
        options: ServerOptions {
            user: params.user.clone(),
            home: params.home.clone(),
            shell: params.shell.clone(),
            accept_env: Arc::new(move |name| accept_env.iter().any(|n| n == name)),
            log: log.clone(),
        },
        log,
    };
    if let Err(e) = s.run(mux, cancel) {
        s.log.debug("session connection ended", &[("err", &e)]);
    }
    Ok(())
}

/// Everything from the channel layer up for one authenticated
/// connection, running as the user.
#[derive(Debug, Clone)]
pub struct Session {
    /// How sessions run.
    pub options: ServerOptions,
    /// Debug lines.
    pub log: Logger,
}

impl Session {
    /// Serves channel opens until the connection ends or `cancel` fires,
    /// then waits for the sessions it started.
    ///
    /// # Errors
    ///
    /// Returns the connection's closing error; a clean close is `Ok`.
    pub fn run(&self, mux: Mux, cancel: &Cancel) -> Result<(), mux::Error> {
        let mux = Arc::new(mux);
        let _registration = {
            let mux = Arc::clone(&mux);
            cancel.on_cancel(move || mux.close())
        };
        let mut registry = Registry::default();
        let sessions = Arc::new(Mutex::new(Vec::new()));
        {
            let options = self.options.clone();
            let log = self.log.clone();
            let cancel = cancel.clone();
            let sessions = Arc::clone(&sessions);
            registry.register(
                channel::TYPE_SESSION,
                Box::new(move |incoming| {
                    let options = options.clone();
                    let log = log.clone();
                    let cancel = cancel.clone();
                    let handle = thread::spawn(move || {
                        if let Err(e) = session::serve(incoming, &options, &cancel) {
                            log.debug("session ended", &[("err", &e)]);
                        }
                    });
                    if let Ok(mut s) = sessions.lock() {
                        s.push(handle);
                    }
                    Ok(())
                }),
            );
        }
        let ended = loop {
            match mux.accept(ACCEPT_POLL) {
                Ok(incoming) => {
                    let channel_type = incoming.channel_type().to_string();
                    if let Err(e) = registry.serve(incoming) {
                        self.log
                            .debug("channel refused", &[("type", &channel_type), ("err", &e)]);
                    }
                }
                Err(mux::Error::TimedOut) => {}
                Err(e) => break e,
            }
        };
        let handles: Vec<_> = sessions
            .lock()
            .map(|mut s| s.drain(..).collect())
            .unwrap_or_default();
        for h in handles {
            let _ = h.join();
        }
        mux.close();
        if ended == mux::Error::Closed || cancel.is_cancelled() {
            return Ok(());
        }
        Err(ended)
    }
}
