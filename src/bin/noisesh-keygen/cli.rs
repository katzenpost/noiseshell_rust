//! The command line, as clap parses it.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use clap_complete::Shell;
use noisesh::keyfile::{DEFAULT_ARGON2_MEMORY_KIB, DEFAULT_ARGON2_TIME};

/// Create keys, protocol files and host entries for noisesh.
///
/// noisesh-keygen creates and inspects identity key files (Argon2id-protected
/// PEM), turns protocol TOML tables into their canonical Noise protocol
/// string and back, and records a server's host line as a known-hosts entry
/// plus a protocol file.
#[derive(Debug, Parser)]
#[command(name = "noisesh-keygen", disable_version_flag = true)]
pub struct Cli {
    /// Print the version.
    #[arg(short = 'v', long)]
    pub version: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Identity and host key files.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Protocol instance files.
    Protocol {
        #[command(subcommand)]
        command: ProtocolCommand,
    },
    /// Known hosts.
    Host {
        #[command(subcommand)]
        command: HostCommand,
    },
    /// Print a shell completion script.
    #[command(hide = true)]
    Completion {
        /// The shell.
        shell: Shell,
    },
}

#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Generate a key pair for an hpqc KEM or NIKE scheme.
    ///
    /// new generates a key pair, encrypts the private half under a
    /// passphrase (Argon2id + XChaCha20-Poly1305) and writes <file> plus
    /// <file>.pub in hpqc's public key PEM format. Without --out the file is
    /// $XDG_DATA_HOME/noisesh/keys/id_<scheme>.
    New(KeyNewArgs),
    /// Print the public key in hpqc PEM (no passphrase needed).
    Pub {
        /// The private key file.
        keyfile: PathBuf,
    },
    /// Change the passphrase (and KDF parameters) of a key file.
    Passwd(KeyPasswdArgs),
    /// Print a key's fingerprint, scheme and comment.
    Fingerprint {
        /// A private or public key file.
        file: PathBuf,
        /// Also print the identicon and word phrase.
        #[arg(long)]
        visual: bool,
    },
}

#[derive(Debug, Args)]
pub struct KeyNewArgs {
    /// Key kind: kem or nike.
    #[arg(long, default_value = "", hide_default_value = true)]
    pub kind: String,
    /// hpqc scheme name (kem/schemes or nike/schemes).
    #[arg(long, default_value = "", hide_default_value = true)]
    pub scheme: String,
    /// Private key file to write; the public key goes to <out>.pub.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Comment stored in the key file.
    #[arg(long, default_value = "", hide_default_value = true)]
    pub comment: String,
    #[command(flatten)]
    pub kdf: KdfArgs,
    #[command(flatten)]
    pub passphrase: PassphraseArgs,
}

#[derive(Debug, Args)]
pub struct KeyPasswdArgs {
    /// The private key file.
    pub keyfile: PathBuf,
    #[command(flatten)]
    pub kdf: KdfArgs,
    #[command(flatten)]
    pub passphrase: PassphraseArgs,
    #[command(flatten)]
    pub new_passphrase: NewPassphraseArgs,
}

#[derive(Debug, Args)]
pub struct KdfArgs {
    /// Argon2id memory in KiB.
    #[arg(long, default_value_t = DEFAULT_ARGON2_MEMORY_KIB)]
    pub kdf_memory: u32,
    /// Argon2id passes.
    #[arg(long, default_value_t = DEFAULT_ARGON2_TIME)]
    pub kdf_time: u32,
}

#[derive(Debug, Args)]
pub struct PassphraseArgs {
    /// Read the passphrase from this file (one trailing newline is stripped).
    #[arg(long)]
    pub passphrase_file: Option<PathBuf>,
    /// Read the passphrase from this file descriptor.
    #[arg(long)]
    pub passphrase_fd: Option<i32>,
    /// Use an empty passphrase.
    #[arg(long)]
    pub no_passphrase: bool,
}

#[derive(Debug, Args)]
pub struct NewPassphraseArgs {
    /// Read the new passphrase from this file (one trailing newline is
    /// stripped).
    #[arg(long)]
    pub new_passphrase_file: Option<PathBuf>,
    /// Read the new passphrase from this file descriptor.
    #[arg(long)]
    pub new_passphrase_fd: Option<i32>,
    /// Use an empty new passphrase.
    #[arg(long)]
    pub new_no_passphrase: bool,
}

#[derive(Debug, Subcommand)]
pub enum ProtocolCommand {
    /// Print a protocol file's canonical Noise string.
    Show {
        /// The protocol file.
        file: PathBuf,
    },
    /// Write a protocol file from a canonical Noise string.
    Import {
        /// The canonical protocol string, such as
        /// Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b.
        protocol: String,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Write a protocol file from kind, scheme, cipher and hash.
    New(ProtocolNewArgs),
}

#[derive(Debug, Args)]
pub struct ProtocolNewArgs {
    /// pqnoise (KEM, pattern pqXX) or noise (NIKE, pattern XX).
    #[arg(long, default_value = "", hide_default_value = true)]
    pub kind: String,
    /// hpqc KEM scheme name, for kind pqnoise.
    #[arg(long, default_value = "", hide_default_value = true)]
    pub kem: String,
    /// hpqc NIKE scheme name, for kind noise.
    #[arg(long, default_value = "", hide_default_value = true)]
    pub nike: String,
    /// Noise cipher: ChaChaPoly or AESGCM.
    #[arg(long, default_value = "ChaChaPoly")]
    pub cipher: String,
    /// Noise hash: BLAKE2b, BLAKE2s, SHA256 or SHA512.
    #[arg(long, default_value = "BLAKE2b")]
    pub hash: String,
    #[command(flatten)]
    pub output: OutputArgs,
}

#[derive(Debug, Args)]
pub struct OutputArgs {
    /// The protocol's name field, used by [[host]] and [[listener]] entries.
    #[arg(long, default_value = "default")]
    pub name: String,
    /// File to write; default $XDG_CONFIG_HOME/noisesh/protocols/<name>.toml.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum HostCommand {
    /// Record a server's host line as a known-hosts entry and protocol file.
    ///
    /// add parses the line a server operator publishes (noiseshd prints it at
    /// start), pins the host key in $XDG_CONFIG_HOME/noisesh/known_hosts.toml
    /// under host:port, and writes the protocol instance to
    /// $XDG_CONFIG_HOME/noisesh/protocols/<name>.toml unless an identical file
    /// is already there. A [[host]] entry naming that protocol then connects.
    /// "-" reads the host line from stdin instead: a Classic McEliece host key
    /// makes the line about 2 MB, more than one command-line argument may
    /// hold.
    Add {
        /// noisesh://host:port/#proto=...&key=..., or - for stdin.
        line: String,
        /// Name of the protocol file to write.
        #[arg(long, default_value = "default")]
        name: String,
    },
}
