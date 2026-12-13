//! Reports an interactive session to a terminal that supports OSC 7577,
//! so the terminal can run the same noisesh command again after it
//! restarts, and withdraws the report when the remote shell exits (Go's
//! `cmd/noisesh/resume.go`).

use std::io::{self, Write};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use noisesh::log::Logger;
use noisesh::osc7577::{self, Splicer};
use noisesh::sshcompat::Invocation;

/// What a report names: noisesh's argv and working directory.
pub struct Resumer {
    token: String,
    argv: Vec<String>,
    cwd: String,
    log: Logger,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl Resumer {
    /// A resumer, unless the terminal set no token or this is not an
    /// interactive shell on a terminal: a remote command is not reported,
    /// as running it again on resume could repeat its effects, and neither
    /// is a session that reads a passphrase from a descriptor the resumed
    /// command would not have. `args` are the command line after the
    /// program name.
    pub fn new(
        token: Option<String>,
        inv: &Invocation,
        args: &[String],
        pty: bool,
        log: &Logger,
    ) -> Option<Resumer> {
        let token = token?;
        if !pty || !inv.command.is_empty() || inv.no_command || inv.passphrase_fd.is_some() {
            return None;
        }
        let exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(ToString::to_string))
            .unwrap_or_else(|| "noisesh".to_string());
        let cwd = std::env::current_dir()
            .ok()
            .and_then(|p| p.to_str().map(ToString::to_string))
            .unwrap_or_default();
        let mut argv = vec![exe];
        argv.extend(args.iter().cloned());
        Some(Resumer {
            token,
            argv,
            cwd,
            log: log.clone(),
        })
    }

    /// A fresh report, or a clear when the command cannot be reported, so
    /// an older report never outlives it.
    pub fn sequence(&self) -> String {
        match osc7577::report(
            &self.token,
            std::process::id(),
            now(),
            &self.argv,
            &self.cwd,
        ) {
            Ok(s) => s,
            Err(e) => {
                self.log
                    .debug("not reporting resume command", &[("err", &e)]);
                osc7577::clear(&self.token, std::process::id(), now()).unwrap_or_default()
            }
        }
    }

    /// Tells the terminal how to resume, once, while nothing else writes
    /// to it (the thin client: the master writes the passed descriptor).
    pub fn report(&self, out: &mut dyn Write) {
        let _ = out.write_all(self.sequence().as_bytes());
        let _ = out.flush();
    }

    /// Withdraws the report. Call it only when the remote shell exited,
    /// after the session's writes: a signal or a lost connection leaves
    /// the report so the terminal brings the session back.
    pub fn clear(&self, out: &mut dyn Write) {
        if let Ok(s) = osc7577::clear(&self.token, std::process::id(), now()) {
            let _ = out.write_all(s.as_bytes());
            let _ = out.flush();
        }
    }

    /// Reports now, through a splicer over `out` that the session writes
    /// through, and again each time the process is continued after a
    /// stop (SIGCONT), when the shell that had the terminal meanwhile may
    /// have replaced the report.
    pub fn watch<W: Write + Send + 'static>(self: &Arc<Self>, out: W) -> Watch<W> {
        let splicer = Arc::new(Splicer::new(out));
        splicer.splice(&self.sequence());
        let signals = signal_hook::iterator::Signals::new([signal_hook::consts::SIGCONT]).ok();
        let handle = signals.as_ref().map(signal_hook::iterator::Signals::handle);
        let thread = signals.map(|mut signals| {
            let (resumer, splicer) = (Arc::clone(self), Arc::clone(&splicer));
            std::thread::spawn(move || {
                for _ in signals.forever() {
                    splicer.splice(&resumer.sequence());
                }
            })
        });
        Watch {
            splicer,
            handle,
            thread,
        }
    }
}

/// A running [`Resumer::watch`]; dropping it stops the watcher.
pub struct Watch<W: Write> {
    splicer: Arc<Splicer<W>>,
    handle: Option<signal_hook::iterator::Handle>,
    thread: Option<JoinHandle<()>>,
}

impl<W: Write> Watch<W> {
    /// The writer for the session's output.
    pub fn writer(&self) -> SpliceWriter<W> {
        SpliceWriter(Arc::clone(&self.splicer))
    }
}

impl<W: Write> Drop for Watch<W> {
    fn drop(&mut self) {
        if let Some(h) = &self.handle {
            h.close();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Writes through a shared splicer.
pub struct SpliceWriter<W: Write>(Arc<Splicer<W>>);

impl<W: Write> Write for SpliceWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "abcdefghijklmnopqrstuvwxyz";

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_string()).collect()
    }

    /// Go's `TestResumerOnlyForInteractiveShells`.
    #[test]
    fn only_for_interactive_shells() {
        let log = Logger::discard();
        type Case = (
            &'static str,
            &'static [&'static str],
            Option<&'static str>,
            bool,
            bool,
        );
        let cases: [Case; 6] = [
            ("shell", &["host"], Some(TOKEN), true, true),
            ("no token", &["host"], None, true, false),
            ("no pty", &["host"], Some(TOKEN), false, false),
            (
                "remote command",
                &["host", "make", "deploy"],
                Some(TOKEN),
                true,
                false,
            ),
            ("forward only", &["-N", "host"], Some(TOKEN), true, false),
            (
                "passphrase fd",
                &["--passphrase-fd", "3", "host"],
                Some(TOKEN),
                true,
                false,
            ),
        ];
        for (name, a, token, pty, want) in cases {
            let a = args(a);
            let inv = noisesh::sshcompat::parse(&a).unwrap();
            let got = Resumer::new(token.map(String::from), &inv, &a, pty, &log).is_some();
            assert_eq!(got, want, "{name}");
        }
    }

    /// Go's `TestResumerReportsAndClears`.
    #[test]
    fn reports_and_clears() {
        let a = args(&["-p", "2222", "user@host"]);
        let inv = noisesh::sshcompat::parse(&a).unwrap();
        let r = Resumer::new(Some(TOKEN.into()), &inv, &a, true, &Logger::discard()).unwrap();
        let mut out = Vec::new();
        r.report(&mut out);
        let got = String::from_utf8(out).unwrap();
        let body = got
            .strip_prefix("\x1b]7577;")
            .and_then(|b| b.strip_suffix("\x1b\\"))
            .unwrap();
        let fields: Vec<&str> = body.split(':').collect();
        let pid: u32 = fields[0].strip_prefix("pid=").unwrap().parse().unwrap();
        let time: i64 = fields[1].strip_prefix("time=").unwrap().parse().unwrap();
        let mut argv = vec![
            std::env::current_exe()
                .unwrap()
                .to_str()
                .unwrap()
                .to_string(),
        ];
        argv.extend(a);
        let cwd = std::env::current_dir().unwrap();
        let want = osc7577::report(TOKEN, pid, time, &argv, cwd.to_str().unwrap()).unwrap();
        assert_eq!(got, want);
        let mut out = Vec::new();
        r.clear(&mut out);
        assert!(String::from_utf8(out).unwrap().contains(":clear=1:mac="));
    }
}
