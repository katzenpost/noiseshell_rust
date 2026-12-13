//! The ssh(1) command line subset that rsync, git, scp and sftp rely on,
//! parsed getopt-style as OpenSSH's `ssh.c` does, as noiseshell_go's
//! `sshcompat`: clustered letters (`-vvT`), values attached (`-p2222`) or
//! detached (`-p 2222`), parsing stops at the destination and everything
//! after it is the remote command. Every other ssh flag is accepted and
//! listed in [`Invocation::ignored`].

use std::io::{self, Write};

/// ssh's exit status when it fails before the remote command runs, and
/// for usage errors; rsync and git expect it.
pub const EXIT_CONNECTION_ERROR: i32 = 255;
/// OpenSSH's option letters that take no argument ...
const OPT_NO_ARG: &str = "1246ACGKMNTVXYZafgknqstvxy";
/// ... and those that take one (a detached value is the next argument).
pub const OPT_WITH_ARG: &str = "BDEFIJLOPQRSWbceilmopw";
/// The hidden noisesh-only option that reads the identity passphrase from
/// a file descriptor.
pub const LONG_PASSPHRASE_FD: &str = "--passphrase-fd";
/// The noisesh-only option that picks predictive local echo, mosh's
/// `--predict`: adaptive, always, never or experimental.
pub const LONG_PREDICT: &str = "--predict";
/// Repeated `-v` beyond this count changes nothing, as in ssh.
pub const MAX_VERBOSE: u8 = 3;
/// `-tt` forces a tty even without a local one; more changes nothing.
pub const MAX_FORCE_TTY: u8 = 2;
/// The `-o` key git uses to pass `GIT_PROTOCOL`.
pub const OPTION_SEND_ENV: &str = "SendEnv";

/// A command line error; noisesh exits with [`EXIT_CONNECTION_ERROR`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("usage: {0}")]
pub struct UsageError(String);

fn usage(message: impl Into<String>) -> UsageError {
    UsageError(message.into())
}

/// One `-o key=value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshOption {
    /// The key, as given.
    pub key: String,
    /// The value.
    pub value: String,
}

/// A parsed noisesh command line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Invocation {
    /// `-l`, else the `user@` prefix of the destination.
    pub user: String,
    /// The destination host.
    pub host: String,
    /// `-p`; 0 when not given.
    pub port: u16,
    /// `-4`.
    pub ipv4: bool,
    /// `-6`.
    pub ipv6: bool,
    /// `-o`, in order, repeats kept.
    pub options: Vec<SshOption>,
    /// `-i`, in order.
    pub identities: Vec<String>,
    /// `-T`.
    pub no_pty: bool,
    /// How many `-t`, at most [`MAX_FORCE_TTY`].
    pub force_tty: u8,
    /// `-q`.
    pub quiet: bool,
    /// How many `-v`, at most [`MAX_VERBOSE`].
    pub verbose: u8,
    /// `-G`.
    pub print_config: bool,
    /// `-W host:port`.
    pub stdio_forward: String,
    /// `-L`, in order.
    pub local_forwards: Vec<String>,
    /// `-R`, in order.
    pub remote_forwards: Vec<String>,
    /// `-D`, in order.
    pub dynamic_forwards: Vec<String>,
    /// `-J`.
    pub jump_hosts: String,
    /// `-s`: the command names a subsystem.
    pub subsystem: bool,
    /// `-N`.
    pub no_command: bool,
    /// `-n`.
    pub stdin_null: bool,
    /// `-F`.
    pub config_file: String,
    /// `-E`.
    pub log_file: String,
    /// `-V` or `--version`.
    pub version: bool,
    /// `-h` or `--help`.
    pub help: bool,
    /// `--passphrase-fd N`.
    pub passphrase_fd: Option<i32>,
    /// `--predict MODE`; empty when absent.
    pub predict: String,
    /// Accepted ssh flags noisesh does not act on, with their arguments.
    pub ignored: Vec<String>,
    /// The arguments after the destination joined with single spaces;
    /// empty means an interactive shell.
    pub command: String,
}

/// Parses a command line (without argv\[0\]).
///
/// # Errors
///
/// Returns [`UsageError`] as ssh would refuse the line.
pub fn parse(args: &[String]) -> Result<Invocation, UsageError> {
    let mut inv = Invocation::default();
    let mut end_of_options = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            end_of_options = true;
            i += 1;
            break;
        }
        if a == "--version" {
            inv.version = true;
            return Ok(inv);
        }
        if a == "--help" || a == "-h" {
            inv.help = true;
            return Ok(inv);
        }
        if let Some(rest) = a.strip_prefix(LONG_PASSPHRASE_FD)
            && (rest.is_empty() || rest.starts_with('='))
        {
            let value = if rest.is_empty() {
                i += 1;
                args.get(i)
                    .ok_or_else(|| usage(format!("{LONG_PASSPHRASE_FD} requires an argument")))?
                    .as_str()
            } else {
                &rest[1..]
            };
            let fd: i32 = value
                .parse()
                .ok()
                .filter(|fd| *fd >= 0)
                .ok_or_else(|| usage(format!("bad file descriptor {value:?}")))?;
            inv.passphrase_fd = Some(fd);
            i += 1;
            continue;
        }
        if let Some(rest) = a.strip_prefix(LONG_PREDICT)
            && (rest.is_empty() || rest.starts_with('='))
        {
            let value = if rest.is_empty() {
                i += 1;
                args.get(i)
                    .ok_or_else(|| usage(format!("{LONG_PREDICT} requires an argument")))?
                    .as_str()
            } else {
                &rest[1..]
            };
            inv.predict = value.to_string();
            i += 1;
            continue;
        }
        if a.len() < 2 || !a.starts_with('-') {
            break;
        }
        let consumed = inv.cluster(&a[1..], &args[i + 1..])?;
        i += 1 + consumed;
    }
    if inv.version || inv.help {
        return Ok(inv);
    }
    let Some(destination) = args.get(i) else {
        return Err(usage("no destination given"));
    };
    inv.destination(destination, end_of_options)?;
    inv.command = args[i + 1..].join(" ");
    Ok(inv)
}

impl Invocation {
    /// One argument's option letters; `rest` is the remaining argv for a
    /// detached value. Returns how many of `rest` were consumed.
    fn cluster(&mut self, letters: &str, rest: &[String]) -> Result<usize, UsageError> {
        for (j, c) in letters.char_indices() {
            if OPT_WITH_ARG.contains(c) {
                let attached = &letters[j + c.len_utf8()..];
                if !attached.is_empty() {
                    self.apply(c, attached)?;
                    return Ok(0);
                }
                let value = rest
                    .first()
                    .ok_or_else(|| usage(format!("option -{c} requires an argument")))?;
                self.apply(c, value)?;
                return Ok(1);
            }
            if OPT_NO_ARG.contains(c) {
                self.apply(c, "")?;
            } else {
                return Err(usage(format!("unknown option -{c}")));
            }
        }
        Ok(0)
    }

    fn apply(&mut self, c: char, value: &str) -> Result<(), UsageError> {
        match c {
            'l' => self.user = value.to_string(),
            'p' => {
                self.port = value
                    .parse()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| usage(format!("bad port {value:?}")))?;
            }
            '4' => self.ipv4 = true,
            '6' => self.ipv6 = true,
            'o' => self.options.push(split_option(value)),
            'i' => self.identities.push(value.to_string()),
            'T' => self.no_pty = true,
            't' => self.force_tty = (self.force_tty + 1).min(MAX_FORCE_TTY),
            'q' => self.quiet = true,
            'v' => self.verbose = (self.verbose + 1).min(MAX_VERBOSE),
            'G' => self.print_config = true,
            'W' => self.stdio_forward = value.to_string(),
            'L' => self.local_forwards.push(value.to_string()),
            'R' => self.remote_forwards.push(value.to_string()),
            'D' => self.dynamic_forwards.push(value.to_string()),
            'J' => self.jump_hosts = value.to_string(),
            's' => self.subsystem = true,
            'N' => self.no_command = true,
            'n' => self.stdin_null = true,
            'F' => self.config_file = value.to_string(),
            'E' => self.log_file = value.to_string(),
            'V' => self.version = true,
            _ => {
                let mut flag = format!("-{c}");
                if !value.is_empty() {
                    flag.push(' ');
                    flag.push_str(value);
                }
                self.ignored.push(flag);
            }
        }
        Ok(())
    }

    /// Parses `[user@]host`; `-l` wins over `user@`, as in ssh.c, and the
    /// split is on the last `@`. A destination starting with `-` is
    /// refused unless `--` came first.
    fn destination(&mut self, destination: &str, after_end: bool) -> Result<(), UsageError> {
        if !after_end && destination.starts_with('-') {
            return Err(usage(format!("strange hostname {destination:?}")));
        }
        let mut host = destination;
        if let Some(at) = destination.rfind('@') {
            if at == 0 {
                return Err(usage(format!("empty user in {destination:?}")));
            }
            if self.user.is_empty() {
                self.user = destination[..at].to_string();
            }
            host = &destination[at + 1..];
        }
        if host.is_empty() {
            return Err(usage(format!("empty hostname in {destination:?}")));
        }
        self.host = host.to_string();
        Ok(())
    }

    /// The values of every `-o` with the key, compared case-insensitively
    /// as ssh does.
    #[must_use]
    pub fn option_values(&self, key: &str) -> Vec<&str> {
        self.options
            .iter()
            .filter(|o| o.key.eq_ignore_ascii_case(key))
            .map(|o| o.value.as_str())
            .collect()
    }

    /// The last value of a `-o` key.
    #[must_use]
    pub fn option(&self, key: &str) -> Option<&str> {
        self.option_values(key).last().copied()
    }

    /// Prints the resolved configuration for `-G`, in `ssh -G`'s style;
    /// the defaults fill what the command line left unset. It never
    /// touches the network.
    ///
    /// # Errors
    ///
    /// Returns the writer's error.
    pub fn write_config(
        &self,
        w: &mut impl Write,
        default_user: &str,
        default_port: u16,
    ) -> io::Result<()> {
        let user = if self.user.is_empty() {
            default_user
        } else {
            &self.user
        };
        let port = if self.port == 0 {
            default_port
        } else {
            self.port
        };
        writeln!(w, "user {user}")?;
        writeln!(w, "hostname {}", self.host)?;
        writeln!(w, "port {port}")?;
        writeln!(w, "addressfamily {}", self.address_family())?;
        writeln!(w, "requesttty {}", self.request_tty())?;
        for id in &self.identities {
            writeln!(w, "identityfile {id}")?;
        }
        for v in self.option_values(OPTION_SEND_ENV) {
            writeln!(w, "sendenv {v}")?;
        }
        for (key, values) in [
            ("localforward", &self.local_forwards),
            ("remoteforward", &self.remote_forwards),
            ("dynamicforward", &self.dynamic_forwards),
        ] {
            for v in values {
                writeln!(w, "{key} {v}")?;
            }
        }
        let command = if self.command.is_empty() {
            "none"
        } else {
            &self.command
        };
        writeln!(w, "remotecommand {command}")
    }

    fn address_family(&self) -> &'static str {
        match (self.ipv4, self.ipv6) {
            (true, false) => "inet",
            (false, true) => "inet6",
            _ => "any",
        }
    }

    fn request_tty(&self) -> &'static str {
        if self.no_pty {
            "no"
        } else if self.force_tty >= MAX_FORCE_TTY {
            "force"
        } else if self.force_tty == 1 {
            "yes"
        } else {
            "auto"
        }
    }
}

/// Splits `Key=Value` or `Key Value`.
fn split_option(s: &str) -> SshOption {
    if let Some((k, v)) = s.split_once('=') {
        return SshOption {
            key: k.to_string(),
            value: v.to_string(),
        };
    }
    let (k, v) = s.split_once(' ').unwrap_or((s, ""));
    SshOption {
        key: k.to_string(),
        value: v.trim().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(ToString::to_string).collect()
    }

    fn opt(k: &str, v: &str) -> SshOption {
        SshOption {
            key: k.into(),
            value: v.into(),
        }
    }

    #[test]
    fn rsync_invocation() {
        let inv = parse(&args(&[
            "-l",
            "user",
            "host",
            "rsync",
            "--server",
            "--sender",
            "-vlogDtpre.iLsfxCIvu",
            ".",
            "/src/",
        ]))
        .unwrap();
        assert_eq!(
            inv,
            Invocation {
                user: "user".into(),
                host: "host".into(),
                command: "rsync --server --sender -vlogDtpre.iLsfxCIvu . /src/".into(),
                ..Invocation::default()
            }
        );
    }

    #[test]
    fn git_invocation() {
        let inv = parse(&args(&[
            "-p",
            "2222",
            "-o",
            "SendEnv=GIT_PROTOCOL",
            "user@host",
            "git-upload-pack '/x'",
        ]))
        .unwrap();
        assert_eq!(
            inv,
            Invocation {
                user: "user".into(),
                host: "host".into(),
                port: 2222,
                options: vec![opt("SendEnv", "GIT_PROTOCOL")],
                command: "git-upload-pack '/x'".into(),
                ..Invocation::default()
            }
        );
        assert_eq!(inv.option_values("sendenv"), ["GIT_PROTOCOL"]);
    }

    #[test]
    fn git_probe() {
        let inv = parse(&args(&["-G", "-p", "2222", "-4", "host"])).unwrap();
        assert!(inv.print_config && inv.port == 2222 && inv.ipv4 && inv.command.is_empty());
        let mut out = Vec::new();
        inv.write_config(&mut out, "me", 7447).unwrap();
        let text = String::from_utf8(out).unwrap();
        for line in [
            "user me\n",
            "hostname host\n",
            "port 2222\n",
            "addressfamily inet\n",
            "requesttty auto\n",
            "remotecommand none\n",
        ] {
            assert!(text.contains(line), "{line:?} in {text}");
        }
    }

    #[test]
    fn clusters_and_attached_values() {
        let inv = parse(&args(&[
            "-vvTq",
            "-p2222",
            "-luser",
            "-tt",
            "-ia",
            "-i",
            "b",
            "-oBatchMode=yes",
            "-o",
            "StrictHostKeyChecking no",
            "host",
        ]))
        .unwrap();
        assert_eq!(
            inv,
            Invocation {
                user: "user".into(),
                host: "host".into(),
                port: 2222,
                verbose: 2,
                no_pty: true,
                quiet: true,
                force_tty: 2,
                identities: vec!["a".into(), "b".into()],
                options: vec![opt("BatchMode", "yes"), opt("StrictHostKeyChecking", "no")],
                ..Invocation::default()
            }
        );
    }

    #[test]
    fn dash_l_wins_and_last_at_splits() {
        let inv = parse(&args(&["-l", "a", "b@host"])).unwrap();
        assert_eq!((inv.user.as_str(), inv.host.as_str()), ("a", "host"));
        let inv = parse(&args(&["x@y@host"])).unwrap();
        assert_eq!((inv.user.as_str(), inv.host.as_str()), ("x@y", "host"));
    }

    #[test]
    fn other_flags() {
        let inv = parse(&args(&[
            "-W", "h:1", "-J", "jump", "-s", "-N", "-n", "-F", "cfg", "-E", "log", "-6", "host",
            "sftp",
        ]))
        .unwrap();
        assert_eq!(
            inv,
            Invocation {
                host: "host".into(),
                stdio_forward: "h:1".into(),
                jump_hosts: "jump".into(),
                subsystem: true,
                no_command: true,
                stdin_null: true,
                config_file: "cfg".into(),
                log_file: "log".into(),
                ipv6: true,
                command: "sftp".into(),
                ..Invocation::default()
            }
        );
    }

    #[test]
    fn ignored_flags() {
        let inv = parse(&args(&[
            "-x",
            "-oForwardAgent=no",
            "-oPermitLocalCommand=no",
            "-oClearAllForwardings=yes",
            "-A",
            "-Y",
            "-c",
            "aes128-ctr",
            "host",
        ]))
        .unwrap();
        assert_eq!(inv.ignored, ["-x", "-A", "-Y", "-c aes128-ctr"]);
        assert_eq!(inv.options.len(), 3);
    }

    #[test]
    fn forward_flags_and_print() {
        let inv = parse(&args(&[
            "-N",
            "-L",
            "8080:localhost:80",
            "-L9090:db:5432",
            "-R",
            "0:127.0.0.1:22",
            "-D1080",
            "host",
        ]))
        .unwrap();
        assert_eq!(inv.local_forwards, ["8080:localhost:80", "9090:db:5432"]);
        assert_eq!(inv.remote_forwards, ["0:127.0.0.1:22"]);
        assert_eq!(inv.dynamic_forwards, ["1080"]);
        assert!(inv.ignored.is_empty());
        let mut out = Vec::new();
        inv.write_config(&mut out, "me", 7447).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains(
            "localforward 8080:localhost:80\nlocalforward 9090:db:5432\n\
             remoteforward 0:127.0.0.1:22\ndynamicforward 1080\nremotecommand none\n"
        ));
    }

    #[test]
    fn verbosity_caps() {
        let inv = parse(&args(&["-vvvvv", "-ttt", "host"])).unwrap();
        assert_eq!((inv.verbose, inv.force_tty), (MAX_VERBOSE, MAX_FORCE_TTY));
    }

    #[test]
    fn end_of_options_version_help() {
        let inv = parse(&args(&["-v", "--", "-weird-host", "cmd"])).unwrap();
        assert_eq!(
            (inv.host.as_str(), inv.command.as_str()),
            ("-weird-host", "cmd")
        );
        for a in [&["--version"][..], &["-V"]] {
            assert!(parse(&args(a)).unwrap().version);
        }
        for a in [&["--help"][..], &["-h"]] {
            assert!(parse(&args(a)).unwrap().help);
        }
    }

    #[test]
    fn usage_errors() {
        for a in [
            &["-v"][..],
            &["-p"],
            &["-p", "70000", "host"],
            &["-p", "0", "host"],
            &["-z", "host"],
            &["-%", "host"],
            &["-G", "-host"],
            &["@host"],
            &["user@"],
            &["-o"],
            &[],
        ] {
            assert!(parse(&args(a)).is_err(), "{a:?}");
        }
    }

    #[test]
    fn passphrase_fd() {
        let inv = parse(&args(&["--passphrase-fd", "3", "-p", "22", "host", "cmd"])).unwrap();
        assert_eq!(inv.passphrase_fd, Some(3));
        assert_eq!(
            (inv.port, inv.host.as_str(), inv.command.as_str()),
            (22, "host", "cmd")
        );
        assert_eq!(
            parse(&args(&["--passphrase-fd=4", "host"]))
                .unwrap()
                .passphrase_fd,
            Some(4)
        );
        assert_eq!(parse(&args(&["host"])).unwrap().passphrase_fd, None);
        for bad in [
            &["--passphrase-fd"][..],
            &["--passphrase-fd=x", "host"],
            &["--passphrase-fd", "-1", "host"],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
    }

    /// Go's `TestPredict`.
    #[test]
    fn predict() {
        let inv = parse(&args(&["--predict", "always", "-t", "host"])).unwrap();
        assert_eq!(
            (inv.predict.as_str(), inv.host.as_str(), inv.force_tty),
            ("always", "host", 1)
        );
        let inv = parse(&args(&["--predict=never", "host", "--predict=x"])).unwrap();
        assert_eq!(
            (inv.predict.as_str(), inv.command.as_str()),
            ("never", "--predict=x")
        );
        assert!(
            parse(&args(&["--predict"])).is_err(),
            "--predict without a mode accepted"
        );
    }
}
