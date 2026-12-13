//! noisesh-keygen creates and inspects identity key files, turns protocol
//! TOML tables into their canonical Noise protocol string and back, and
//! (in a later phase) records a server's host line as a known host.

mod cli;
mod key;
mod passphrase;
mod protocol;

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{CommandFactory, Parser};

use cli::{Cli, Command, HostCommand, KeyCommand, ProtocolCommand};

const NAME: &str = "noisesh-keygen";

/// Why a command failed; printed as `noisesh-keygen: <error>`.
#[derive(Debug, thiserror::Error)]
enum Error {
    #[error(transparent)]
    Keyfile(#[from] noisesh::keyfile::Error),
    #[error(transparent)]
    Protocol(#[from] noisesh::protocol::Error),
    #[error(transparent)]
    Config(#[from] noisesh::config::NoHomeError),
    #[error("{path}: {source}")]
    File { path: PathBuf, source: io::Error },
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Passphrase(#[from] passphrase::Error),
    #[error("--kind and --scheme are required")]
    KindAndSchemeRequired,
    #[error("not implemented in this phase")]
    NotImplemented,
}

/// An I/O error with the path it happened on.
fn file_error(path: &Path, source: io::Error) -> Error {
    Error::File {
        path: path.to_path_buf(),
        source,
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

fn run(cli: Cli) -> Result<(), Error> {
    let mut out = io::stdout().lock();
    if cli.version {
        writeln!(out, "{NAME} version {}", env!("CARGO_PKG_VERSION"))?;
        return Ok(());
    }
    match cli.command {
        None => {
            Cli::command().write_long_help(&mut out)?;
            Ok(())
        }
        Some(Command::Key { command }) => match command {
            KeyCommand::New(args) => key::new(&args, &mut out),
            KeyCommand::Pub { keyfile } => key::public(&keyfile, &mut out),
            KeyCommand::Passwd(args) => key::passwd(&args, &mut out),
            KeyCommand::Fingerprint { file } => key::fingerprint(&file, &mut out),
        },
        Some(Command::Protocol { command }) => match command {
            ProtocolCommand::Show { file } => protocol::show(&file, &mut out),
            ProtocolCommand::Import { protocol, output } => {
                protocol::import(&protocol, &output, &mut out)
            }
            ProtocolCommand::New(args) => protocol::new(&args, &mut out),
        },
        Some(Command::Host {
            command: HostCommand::Add { .. },
        }) => Err(Error::NotImplemented),
        Some(Command::Completion { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), NAME, &mut out);
            Ok(())
        }
    }
}
