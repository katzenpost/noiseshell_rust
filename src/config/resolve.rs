//! Protocol files by name, and command-line destinations to `[[host]]`
//! entries.

use std::path::Path;

use super::{Client, DEFAULT_PORT, Error, Host, PROTOCOL_FILE_SUFFIX};
use crate::netaddr::{join_host_port, split_host_port};
use crate::protocol::ProtocolFile;

/// Reads `<dir>/<name>.toml`. The instance's name is set to `name` when
/// the file leaves it empty.
///
/// # Errors
///
/// Returns [`Error::ProtocolName`] for a name with a path separator,
/// [`Error::Io`] and [`Error::Protocol`].
pub fn load_protocol_named(dir: &Path, name: &str) -> Result<ProtocolFile, Error> {
    if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." {
        return Err(Error::ProtocolName(name.to_string()));
    }
    let path = dir.join(format!("{name}{PROTOCOL_FILE_SUFFIX}"));
    let text = std::fs::read_to_string(&path).map_err(|e| Error::io(&path, e))?;
    let mut file = ProtocolFile::from_toml(&text).map_err(|source| Error::Protocol {
        name: name.to_string(),
        source,
    })?;
    if file.protocol.name.is_empty() {
        file.protocol.name = name.to_string();
    }
    Ok(file)
}

impl Client {
    /// Maps a command-line destination to a host: the `[[host]]` entry
    /// with that name, with `port` (from `-p`; 0 for none) replacing the
    /// entry's port; otherwise a literal host or `host:port` with the
    /// defaults' protocol and [`DEFAULT_PORT`] when no port is given.
    #[must_use]
    pub fn resolve(&self, name: &str, port: u16) -> Host {
        if let Some(entry) = self.host(name) {
            let mut out = entry.clone();
            if port != 0
                && let Ok((host, _)) = split_host_port(&entry.address)
            {
                out.address = join_host_port(&host, &port.to_string());
            }
            if out.protocol.is_empty() {
                out.protocol.clone_from(&self.defaults.protocol);
            }
            return out;
        }
        let address = match split_host_port(name) {
            Ok((host, p)) if port == 0 => join_host_port(&host, &p),
            Ok((host, _)) => join_host_port(&host, &port.to_string()),
            Err(_) if port != 0 => join_host_port(name, &port.to_string()),
            Err(_) => join_host_port(name, &DEFAULT_PORT.to_string()),
        };
        Host {
            name: name.to_string(),
            address,
            protocol: self.defaults.protocol.clone(),
            ..Host::default()
        }
    }
}
