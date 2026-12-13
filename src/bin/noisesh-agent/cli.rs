//! The command line, as clap parses it.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use clap_complete::Shell;

const LONG_ABOUT: &str = "\
noisesh-agent decrypts identity key files and answers DH and decapsulation
requests from noisesh with session binding on every request. There is no
agent forwarding.

Run with no subcommand it starts the agent in the background, as ssh-agent
does, and prints shell commands that set NOISESH_AUTH_SOCK and
NOISESH_AGENT_PID:

    eval \"$(noisesh-agent)\"

-c prints csh commands and -s sh commands (the default unless $SHELL ends
in csh). -D (--foreground) serves in the foreground instead, for a
supervisor; -k stops the agent named by NOISESH_AGENT_PID. A daemonised
agent has no controlling terminal, so --confirm keys need -D on a terminal.
The subcommands manage a running agent.";

/// Identity key agent for noisesh.
#[derive(Debug, Parser)]
#[command(
    name = "noisesh-agent",
    disable_version_flag = true,
    long_about = LONG_ABOUT,
    args_conflicts_with_subcommands = true
)]
pub struct Cli {
    /// Serve in the foreground (for a supervisor) instead of daemonising.
    #[arg(short = 'D', long)]
    pub foreground: bool,
    /// Print csh commands.
    #[arg(short = 'c', long)]
    pub csh: bool,
    /// Print sh commands.
    #[arg(short = 's', long)]
    pub sh: bool,
    /// Stop the agent named by NOISESH_AGENT_PID.
    #[arg(short = 'k', long)]
    pub kill: bool,
    /// Set by a daemonising parent in the agent it starts: start a new
    /// session, report how listening went on standard output, then point
    /// standard output at /dev/null.
    #[arg(long, hide = true)]
    pub report_ready: bool,
    /// Print the version.
    #[arg(short = 'v', long)]
    pub version: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Decrypt a key file and add it to the agent.
    Add(AddArgs),
    /// List the agent's identities.
    List,
    /// Remove one identity by fingerprint or key file.
    Remove {
        /// A fingerprint, or a private or public key file.
        #[arg(value_name = "fingerprint|keyfile")]
        target: String,
    },
    /// Remove every identity.
    RemoveAll,
    /// Lock the agent with a passphrase.
    Lock,
    /// Unlock the agent.
    Unlock,
    /// Print a shell completion script.
    #[command(hide = true)]
    Completion {
        /// The shell.
        shell: Shell,
    },
}

#[derive(Debug, Args)]
pub struct AddArgs {
    /// The private key file.
    pub keyfile: PathBuf,
    /// Limit the key to this destination (host:port or protocol string);
    /// repeatable.
    #[arg(long = "host", value_name = "HOST")]
    pub hosts: Vec<String>,
    /// Prompt on the agent's terminal before each use.
    #[arg(long)]
    pub confirm: bool,
    /// Remove the key this long after adding it (a Go duration such as 90s
    /// or 8h, whole seconds, 1s or more; 0 keeps it).
    #[arg(long, default_value = "0s", allow_hyphen_values = true)]
    pub lifetime: String,
}
