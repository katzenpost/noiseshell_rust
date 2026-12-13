//! `-L`, `-R` and `-D`, as noiseshell_go's `cmd/noisesh/forward.go`.

use std::sync::Arc;
use std::thread;

use noisesh::cancel::Cancel;
use noisesh::forward::{self, Forwards as Table, Spec};
use noisesh::log::Logger;
use noisesh::mux::Mux;
use noisesh::sshcompat::Invocation;

/// How noisesh reports the port the server chose for `-R 0` (ssh's
/// wording).
const MSG_ALLOCATED_PORT: &str = "Allocated port";

/// The parsed `-L`, `-R` and `-D` set of one invocation.
#[derive(Debug, Default)]
pub struct Forwards {
    local: Vec<Spec>,
    dynamic: Vec<Spec>,
    remote: Vec<Spec>,
}

/// Parses the forwarding flags; a bad one is a usage error.
pub fn parse(inv: &Invocation) -> Result<Forwards, String> {
    let usage = |flag: &str, e: forward::Error| format!("usage: -{flag} {e}");
    let mut f = Forwards::default();
    for s in &inv.local_forwards {
        f.local
            .push(forward::parse_local(s).map_err(|e| usage("L", e))?);
    }
    for s in &inv.remote_forwards {
        f.remote
            .push(forward::parse_local(s).map_err(|e| usage("R", e))?);
    }
    for s in &inv.dynamic_forwards {
        f.dynamic
            .push(forward::parse_dynamic(s).map_err(|e| usage("D", e))?);
    }
    Ok(f)
}

impl Forwards {
    /// Whether any forward was asked for.
    pub fn any(&self) -> bool {
        !(self.local.is_empty() && self.dynamic.is_empty() && self.remote.is_empty())
    }

    /// Runs the forwards on `mux`: local and dynamic listeners on threads
    /// of their own (a listener that fails is logged, as in Go), remote
    /// forwards requested now, a refusal being fatal as ssh's
    /// ExitOnForwardFailure would make it, and a thread for the server's
    /// `forwarded_tcp` opens. It returns once the remote forwards are
    /// acknowledged; the forwards run until `cancel` fires or the
    /// connection ends.
    pub fn start(
        &self,
        mux: &Arc<Mux>,
        cancel: &Cancel,
        log: &Logger,
        report: &dyn Fn(&str),
    ) -> Result<(), String> {
        for (spec, what) in self
            .local
            .iter()
            .map(|s| (s, "local"))
            .chain(self.dynamic.iter().map(|s| (s, "dynamic")))
        {
            let (mux, spec, cancel, log) =
                (Arc::clone(mux), spec.clone(), cancel.clone(), log.clone());
            thread::spawn(move || {
                let result = if spec.dynamic {
                    forward::dynamic(&mux, &spec, &cancel, &log)
                } else {
                    forward::local(&mux, &spec, &cancel, &log)
                };
                if let Err(e) = result {
                    log.warn(
                        &format!("{what} forward ended"),
                        &[
                            ("bind", &spec.bind_addr),
                            ("port", &spec.bind_port),
                            ("err", &e),
                        ],
                    );
                }
            });
        }
        if self.remote.is_empty() {
            return Ok(());
        }
        let table = Arc::new(Table::new());
        for spec in &self.remote {
            let port = forward::remote(mux, spec).map_err(|e| e.to_string())?;
            table.add(&spec.bind_addr, port, spec.clone());
            if spec.bind_port == 0 {
                report(&format!("{MSG_ALLOCATED_PORT} {port} for remote forward"));
            }
        }
        let (mux, cancel, log) = (Arc::clone(mux), cancel.clone(), log.clone());
        thread::spawn(move || forward::serve_forwarded(&mux, &table, &cancel, &log));
        Ok(())
    }
}
