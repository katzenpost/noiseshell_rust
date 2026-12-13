//! noisesh-agent holds decrypted identity keys in memory and performs the
//! static key operations of handshakes over a unix socket in
//! `$XDG_RUNTIME_DIR/noisesh` (PLAN section 5, D4). It never forwards and
//! never writes a private key onto the socket.

mod cli;
mod commands;
mod daemon;
mod lifetime;

use std::fmt;
use std::io::{self, Write};
use std::process::ExitCode;

use clap::{CommandFactory, Parser};

use cli::{Cli, Command};

const NAME: &str = "noisesh-agent";

/// Why a command failed; printed as `noisesh-agent: <message>`.
#[derive(Debug)]
pub struct Failure(String);

impl Failure {
    fn msg(message: impl Into<String>) -> Failure {
        Failure(message.into())
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<E: std::error::Error> From<E> for Failure {
    fn from(e: E) -> Failure {
        Failure(e.to_string())
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{NAME}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Failure> {
    let mut out = io::stdout().lock();
    if cli.version {
        writeln!(out, "{NAME} version {}", env!("CARGO_PKG_VERSION"))?;
        return Ok(());
    }
    match cli.command {
        Some(Command::Add(args)) => commands::add(&args, &mut out),
        Some(Command::List) => commands::list(&mut out),
        Some(Command::Remove { target }) => commands::remove(&target),
        Some(Command::RemoveAll) => commands::remove_all(),
        Some(Command::Lock) => commands::lock(),
        Some(Command::Unlock) => commands::unlock(),
        Some(Command::Completion { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), NAME, &mut out);
            Ok(())
        }
        None => {
            drop(out);
            let env_shell = std::env::var("SHELL").unwrap_or_default();
            let shell = daemon::pick_shell(cli.csh, cli.sh, &env_shell)?;
            if cli.kill {
                daemon::run_kill(shell)
            } else if cli.foreground {
                daemon::run_foreground(shell, cli.report_ready)
            } else {
                daemon::run_daemonise(shell)
            }
        }
    }
}
