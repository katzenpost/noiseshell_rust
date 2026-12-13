//! `noisesh-keygen protocol`: show, import and new.

use std::fs;
use std::io::Write;
use std::path::Path;

use noisesh::config;
use noisesh::keyfile::{self, PUBLIC_FILE_MODE};
use noisesh::protocol::{Instance, ProtocolFile};

use crate::cli::{OutputArgs, ProtocolNewArgs};
use crate::{Error, file_error};

/// Appended to the protocol name for its default file name.
const PROTOCOL_FILE_SUFFIX: &str = ".toml";

/// `protocol show`.
pub fn show(path: &Path, out: &mut impl Write) -> Result<(), Error> {
    let text = fs::read_to_string(path).map_err(|e| file_error(path, e))?;
    let file = ProtocolFile::from_toml(&text)?;
    writeln!(out, "{}", file.protocol.protocol_string()?)?;
    Ok(())
}

/// `protocol import`.
pub fn import(
    protocol_string: &str,
    output: &OutputArgs,
    out: &mut impl Write,
) -> Result<(), Error> {
    let instance = Instance::parse(&output.name, protocol_string)?;
    write_protocol(instance, output, out)
}

/// `protocol new`.
pub fn new(args: &ProtocolNewArgs, out: &mut impl Write) -> Result<(), Error> {
    let instance = Instance {
        name: args.output.name.clone(),
        kind: args.kind.clone(),
        kem: args.kem.clone(),
        nike: args.nike.clone(),
        cipher: args.cipher.clone(),
        hash: args.hash.clone(),
    };
    instance.validate()?;
    write_protocol(instance, &args.output, out)
}

/// Writes a new protocol file and prints its path and protocol string.
fn write_protocol(
    instance: Instance,
    output: &OutputArgs,
    out: &mut impl Write,
) -> Result<(), Error> {
    let path = match &output.out {
        Some(path) => path.clone(),
        None => config::config_dir()?
            .join(config::PROTOCOLS_DIR)
            .join(format!("{}{PROTOCOL_FILE_SUFFIX}", instance.name)),
    };
    let protocol_string = instance.protocol_string()?;
    let text = ProtocolFile { protocol: instance }.to_toml()?;
    keyfile::write_new(&path, text.as_bytes(), PUBLIC_FILE_MODE)
        .map_err(|e| file_error(&path, e))?;
    writeln!(out, "{}\n{protocol_string}", path.display())?;
    Ok(())
}
