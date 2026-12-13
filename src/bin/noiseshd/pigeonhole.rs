//! `noiseshd pigeonhole`: the experimental pigeonhole transport's operator
//! command, which prints a listener's service ID, the address its clients
//! dial (as noiseshell_go's `cmd/noiseshd/pigeonhole.go`).

use std::path::Path;

use clap::Subcommand;

/// The pigeonhole transport's commands.
#[derive(Debug, Subcommand)]
pub(crate) enum PigeonholeCommand {
    /// Print a pigeonhole listener's address: pigeonhole: and its service
    /// ID, what clients put in their [[host]] entry.
    ///
    /// The ID is the BLAKE2b-256 hash of the service's public key, kept in
    /// the listener's directory under state_dir (state_dir/<listen label>).
    /// An existing key is read without kpclientd; the first time, kpclientd
    /// (the listener's daemon) makes it. Once noiseshd runs, the mixnet's
    /// service directories list the service under this ID.
    Id {
        /// The pigeonhole listener's listen label (default: the only one).
        #[arg(long, default_value = "")]
        listener: String,
    },
}

/// Runs a pigeonhole command against the server configuration at
/// `config_path`.
#[cfg(feature = "pigeonhole")]
pub(crate) fn run(config_path: &Path, command: &PigeonholeCommand) -> Result<(), String> {
    use noisesh::transport::pigeonhole;

    let PigeonholeCommand::Id { listener } = command;
    let cfg = noisesh::config::load_server(config_path).map_err(|e| e.to_string())?;
    let mut found = Vec::new();
    for l in &cfg.listeners {
        if l.transport != pigeonhole::NAME {
            continue;
        }
        let label = pigeonhole::label(&l.listen).map_err(|e| e.to_string())?;
        if listener.is_empty() || label == listener {
            found.push(l);
        }
    }
    let l = match found.as_slice() {
        [] => {
            return Err(
                "no [[listener]] with transport = \"pigeonhole\" (and that listen label) in the \
                 config"
                    .to_string(),
            );
        }
        [l] => *l,
        many => {
            return Err(format!(
                "{} pigeonhole listeners; name one with --listener",
                many.len()
            ));
        }
    };
    let address = pigeonhole::service_address(&l.transport_options(), &l.listen)
        .map_err(|e| e.to_string())?;
    println!("{address}");
    Ok(())
}

/// Says how to get the experimental transport.
#[cfg(not(feature = "pigeonhole"))]
pub(crate) fn run(_config_path: &Path, _command: &PigeonholeCommand) -> Result<(), String> {
    Err(format!(
        "noiseshd was built without the experimental pigeonhole transport; rebuild with \
         --features {}",
        noisesh::transport::FEATURE_PIGEONHOLE
    ))
}
