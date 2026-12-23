//! The local terminal: when to ask for a pty, raw mode for the duration of
//! a pty session, window size changes, signals and completions.

use std::io;
use std::os::fd::BorrowedFd;
use std::sync::mpsc::{self, Receiver};
use std::thread;

use clap::{Arg, ArgAction, Command};
use clap_complete::Shell;
use noisesh::cancel::Cancel;
use noisesh::channel::{Pty, Winch};
use noisesh::config::Host;
use noisesh::sshcompat::{Invocation, MAX_FORCE_TTY};
use noisesh::term::{self, RawMode};
use noisesh::transport::{self, tcp};
use signal_hook::consts::{SIGINT, SIGTERM, SIGWINCH};
use signal_hook::iterator::Signals;

/// The terminal size when a pty is forced (`-tt`) without a local one.
const DEFAULT_COLS: u32 = 80;
const DEFAULT_ROWS: u32 = 24;

/// ssh's rules: `-T` never; `-tt` always; `-t` when stdin is a terminal;
/// otherwise only for an interactive shell on a terminal.
pub fn want_tty(inv: &Invocation, stdin_is_tty: bool) -> bool {
    if inv.no_pty {
        return false;
    }
    if inv.force_tty >= MAX_FORCE_TTY {
        return true;
    }
    if inv.force_tty == 1 {
        return stdin_is_tty;
    }
    inv.command.is_empty() && stdin_is_tty
}

/// Describes the local terminal, or a default size when stdin is not one.
pub fn pty_request(stdin_is_tty: bool) -> Pty {
    let mut pty = Pty {
        term: term::term(),
        cols: DEFAULT_COLS,
        rows: DEFAULT_ROWS,
        ..Pty::default()
    };
    if !stdin_is_tty {
        return pty;
    }
    let stdin = rustix::stdio::stdin();
    if let Ok(size) = term::get_size(stdin) {
        pty.cols = size.cols;
        pty.rows = size.rows;
        pty.x_pixels = size.x_pixels;
        pty.y_pixels = size.y_pixels;
    }
    if let Ok(modes) = term::read_modes(stdin) {
        pty.modes = modes;
    }
    pty
}

/// The local terminal in raw mode for a pty session, restored on drop.
pub struct Terminal {
    _raw: Option<RawMode<BorrowedFd<'static>>>,
    resize: Option<Receiver<Winch>>,
}

impl Terminal {
    /// Makes stdin raw and watches SIGWINCH, when stdin is a terminal.
    pub fn enter(stdin_is_tty: bool) -> Terminal {
        if !stdin_is_tty {
            return Terminal {
                _raw: None,
                resize: None,
            };
        }
        let raw = RawMode::enter(rustix::stdio::stdin()).ok();
        Terminal {
            _raw: raw,
            resize: watch_resize().ok(),
        }
    }

    /// Takes the window size changes to forward.
    pub fn take_resize(&mut self) -> Option<Receiver<Winch>> {
        self.resize.take()
    }
}

/// Window size changes of stdin's terminal, from SIGWINCH.
fn watch_resize() -> io::Result<Receiver<Winch>> {
    let mut signals = Signals::new([SIGWINCH])?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for _ in signals.forever() {
            let Ok(size) = term::get_size(rustix::stdio::stdin()) else {
                continue;
            };
            let winch = Winch {
                cols: size.cols,
                rows: size.rows,
                x_pixels: size.x_pixels,
                y_pixels: size.y_pixels,
            };
            if tx.send(winch).is_err() {
                return;
            }
        }
    });
    Ok(rx)
}

/// SIGINT and SIGTERM cancel the session, as Go's signal context does.
pub fn cancel_on_signals(cancel: &Cancel) -> io::Result<()> {
    let mut signals = Signals::new([SIGINT, SIGTERM])?;
    let cancel = cancel.clone();
    thread::spawn(move || {
        if signals.forever().next().is_some() {
            cancel.cancel();
        }
    });
    Ok(())
}

/// The command line as clap describes it, for completion scripts only:
/// noisesh parses its arguments itself, getopt-style.
fn command() -> Command {
    let flag = |id: &'static str, help: &'static str| {
        Arg::new(id)
            .short(id.chars().next().unwrap_or_default())
            .help(help)
            .action(ArgAction::Count)
    };
    let value = |id: &'static str, name: &'static str, help: &'static str| {
        Arg::new(id)
            .short(id.chars().next().unwrap_or_default())
            .value_name(name)
            .help(help)
            .action(ArgAction::Append)
    };
    Command::new("noisesh")
        .about("remote shell over a Noise or PQ Noise handshake, ssh-compatible flags")
        .disable_help_flag(true)
        .arg(flag("4", "use IPv4 only"))
        .arg(flag("6", "use IPv6 only"))
        .arg(flag("G", "print the configuration and exit"))
        .arg(flag("N", "run no remote command"))
        .arg(flag("n", "stdin from /dev/null"))
        .arg(flag("q", "quiet"))
        .arg(flag("s", "the command is a subsystem"))
        .arg(flag("T", "no pseudo-terminal"))
        .arg(flag("t", "force a pseudo-terminal"))
        .arg(flag("V", "print the version"))
        .arg(flag("v", "verbose"))
        .arg(value("E", "log_file", "log file"))
        .arg(value("F", "configfile", "configuration file"))
        .arg(value("i", "identity", "identity key file"))
        .arg(value("J", "destination", "jump host"))
        .arg(value("l", "login_name", "remote user"))
        .arg(value("o", "option", "ssh option"))
        .arg(value("p", "port", "port"))
        .arg(value("W", "host:port", "stdio forward"))
        .arg(
            Arg::new("predict")
                .long("predict")
                .value_name("mode")
                .value_parser(["adaptive", "always", "never", "experimental"])
                .help("predictive local echo, as mosh"),
        )
        .arg(Arg::new("destination").value_name("[user@]host"))
        .arg(
            Arg::new("command")
                .value_name("command")
                .num_args(0..)
                .trailing_var_arg(true),
        )
}

/// Prints a completion script.
pub fn completion(shell: &str) -> Result<(), String> {
    let shell: Shell = shell.parse().map_err(|_| {
        format!("unknown shell {shell:?}; valid: bash, zsh, fish, elvish, powershell")
    })?;
    clap_complete::generate(shell, &mut command(), "noisesh", &mut io::stdout());
    Ok(())
}

/// Follows the "last contact" banner on a session over the tcp transport,
/// which cannot roam.
pub const MSG_TCP_LATE: &str = "This session is over TCP and cannot follow a network change: reconnect, or set transport = \"quic\" for this host.";

/// What the "last contact" banner adds on a session to `host` when a
/// network change would strand it: a TCP connection stays on the address
/// it was opened from, so over the tcp transport the banner says the
/// session will not follow the client, rather than count as if it might.
/// Other transports add nothing.
pub fn late_note(host: &Host) -> String {
    if host.transport != transport::NAME_TCP {
        return String::new();
    }
    match tcp::split_address(&host.address) {
        Ok(tcp::Address::Tcp(_)) => MSG_TCP_LATE.to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a session over the tcp transport to a TCP address is told it
    /// cannot follow a network change; quic roams, and socks and
    /// pigeonhole connections, and unix sockets, are not the client's to
    /// move.
    #[test]
    fn late_note_only_on_tcp() {
        for (transport, address, want) in [
            ("tcp", "example.org:49361", MSG_TCP_LATE),
            ("tcp", "tcp:[2001:db8::1]:49361", MSG_TCP_LATE),
            ("tcp", "unix:/run/noiseshd.sock", ""),
            ("", "example.org:49361", ""),
            ("quic", "example.org:49361", ""),
            ("socks", "example.org:49361", ""),
            ("pigeonhole", "pigeonhole:abc", ""),
        ] {
            let host = Host {
                transport: transport.into(),
                address: address.into(),
                ..Host::default()
            };
            assert_eq!(
                late_note(&host),
                want,
                "transport {transport:?} address {address:?}"
            );
        }
    }
}
