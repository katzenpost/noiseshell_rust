//! `noisesh-keygen host add`.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use noisesh::config::{self, Base64, KnownHost};
use noisesh::hostline;
use noisesh::keyfile::{self, PUBLIC_FILE_MODE, fingerprint};
use noisesh::protocol::{Instance, ProtocolFile};

use crate::{Error, file_error};

/// The longest host line read from stdin; a Classic McEliece key makes it
/// about 2 MB.
const MAX_HOST_LINE_SIZE: u64 = 8 << 20;

/// `host add`.
pub fn add(line: &str, name: &str, out: &mut impl Write) -> Result<(), Error> {
    let line = if line == "-" {
        let mut text = String::new();
        std::io::stdin()
            .take(MAX_HOST_LINE_SIZE + 1)
            .read_to_string(&mut text)?;
        if text.len() as u64 > MAX_HOST_LINE_SIZE {
            return Err(Error::HostLine(format!(
                "host line longer than {MAX_HOST_LINE_SIZE} bytes"
            )));
        }
        text.trim().to_string()
    } else {
        line.to_string()
    };
    let parsed = hostline::parse(&line, name).map_err(|e| Error::HostLine(e.to_string()))?;
    let dir = config::config_dir()?;
    let protocol_path = dir
        .join(config::PROTOCOLS_DIR)
        .join(format!("{name}{}", config::PROTOCOL_FILE_SUFFIX));
    write_protocol_if_new(&protocol_path, &parsed.protocol)?;
    let scheme = parsed.protocol.validate()?.scheme_name().to_string();
    let known_hosts = dir.join(config::KNOWN_HOSTS_FILE);
    config::update_known_hosts(&known_hosts, |file| {
        file.add(KnownHost {
            address: parsed.address.clone(),
            scheme: scheme.clone(),
            key: Base64(parsed.key.clone()),
            comment: String::new(),
        });
        Ok(())
    })
    .map_err(|e| Error::HostLine(e.to_string()))?;
    writeln!(
        out,
        "known host: {} {} {scheme}\nprotocol:   {} ({})",
        parsed.address,
        fingerprint(&scheme, &parsed.key),
        protocol_path.display(),
        parsed.protocol.protocol_string()?
    )?;
    Ok(())
}

/// Writes the protocol file unless an identical one exists; a different
/// file under the same name is an error.
fn write_protocol_if_new(path: &Path, instance: &Instance) -> Result<(), Error> {
    if let Ok(text) = fs::read_to_string(path) {
        let have = ProtocolFile::from_toml(&text)?.protocol.protocol_string()?;
        let want = instance.protocol_string()?;
        if have != want {
            return Err(Error::HostLine(format!(
                "a different protocol file with that name exists; pass --name: {} has {have}, host line says {want}",
                path.display()
            )));
        }
        return Ok(());
    }
    let text = ProtocolFile {
        protocol: instance.clone(),
    }
    .to_toml()?;
    keyfile::write_new(path, text.as_bytes(), PUBLIC_FILE_MODE).map_err(|e| file_error(path, e))
}
