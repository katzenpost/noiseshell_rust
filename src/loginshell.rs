//! An account's login shell from the system user database, as
//! noiseshell_go's `internal/loginshell`, without C code or libc's
//! `getpwnam_r`: it asks getent(1) where that exists (FreeBSD, Linux; NSS,
//! LDAP and NIS included), dscl(1) on macOS (whose `/etc/passwd` lacks
//! regular users), and otherwise reads `/etc/passwd` itself.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use crate::log::Logger;
use crate::session::DEFAULT_SHELL;

/// Bounds one getent or dscl run.
pub const TIMEOUT: Duration = Duration::from_secs(5);
/// The file read when no lookup tool exists.
pub const PASSWD_PATH: &str = "/etc/passwd";

const GETENT_NAME: &str = "getent";
const GETENT_DB: &str = "passwd";
const DSCL_NAME: &str = "dscl";
const DSCL_NODE: &str = ".";
const DSCL_READ: &str = "-read";
const DSCL_USERS: &str = "/Users/";
const DSCL_KEY: &str = "UserShell";
const MACOS: &str = "macos";
/// name:password:uid:gid:gecos:home:shell
const PASSWD_FIELDS: usize = 7;
const SHELL_FIELD: usize = PASSWD_FIELDS - 1;

/// A failed lookup.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A name that cannot be an account name.
    #[error("loginshell: invalid user name: {0:?}")]
    UserName(String),
    /// An account, or its shell, absent from the database.
    #[error("loginshell: no login shell: {0}")]
    NotFound(String),
    /// A lookup tool that failed or could not be found, or an unreadable
    /// passwd file.
    #[error("loginshell: {0}")]
    Lookup(String),
}

/// Runs a lookup tool (its path and arguments, never a shell command line)
/// within a timeout and returns its standard output.
pub type Runner = dyn Fn(&Path, &[&str], Duration) -> Result<Vec<u8>, String> + Send + Sync;

/// Finds a lookup tool by name.
pub type LookPath = dyn Fn(&str) -> Option<PathBuf> + Send + Sync;

/// Resolves login shells. Its default uses the host's tools; the fields
/// are seams for tests.
#[derive(Default)]
pub struct Lookuper {
    /// Executes a lookup tool; `None` spawns it with a timeout.
    pub run: Option<Box<Runner>>,
    /// Finds a tool; `None` searches `$PATH`.
    pub look_path: Option<Box<LookPath>>,
    /// Picks the platform path; empty is [`std::env::consts::OS`].
    pub os: String,
    /// The passwd file read as the last resort; empty is [`PASSWD_PATH`].
    pub passwd: PathBuf,
    /// Bounds one tool run; zero is [`TIMEOUT`].
    pub timeout: Duration,
}

/// The default [`Lookuper`]'s [`Lookuper::shell`].
///
/// # Errors
///
/// As [`Lookuper::shell`].
pub fn lookup(user: &str) -> Result<String, Error> {
    Lookuper::default().shell(user)
}

impl Lookuper {
    /// Returns `user`'s login shell: getent when it exists, else dscl on
    /// macOS, else the passwd file. An empty shell field is
    /// [`Error::NotFound`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::UserName`] for a name outside the portable set,
    /// [`Error::NotFound`] for an absent account or shell, and
    /// [`Error::Lookup`] when the tool or the file fails.
    pub fn shell(&self, user: &str) -> Result<String, Error> {
        if !valid_name(user) {
            return Err(Error::UserName(user.to_string()));
        }
        if let Some(path) = self.find(GETENT_NAME) {
            let out = self
                .exec(&path, &[GETENT_DB, user])
                .map_err(|e| Error::Lookup(format!("{GETENT_NAME} {GETENT_DB} {user}: {e}")))?;
            return parse_passwd(&String::from_utf8_lossy(&out), user);
        }
        if self.os() == MACOS {
            let path = self
                .find(DSCL_NAME)
                .ok_or_else(|| Error::Lookup(format!("{DSCL_NAME}: not found in $PATH")))?;
            let record = format!("{DSCL_USERS}{user}");
            let out = self
                .exec(&path, &[DSCL_NODE, DSCL_READ, &record, DSCL_KEY])
                .map_err(|e| Error::Lookup(format!("{DSCL_NAME} {user}: {e}")))?;
            return parse_dscl(&String::from_utf8_lossy(&out));
        }
        let passwd = self.passwd_path();
        let text = std::fs::read(passwd)
            .map_err(|e| Error::Lookup(format!("{}: {e}", passwd.display())))?;
        parse_passwd(&String::from_utf8_lossy(&text), user)
    }

    fn exec(&self, path: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
        let timeout = if self.timeout.is_zero() {
            TIMEOUT
        } else {
            self.timeout
        };
        match &self.run {
            Some(run) => run(path, args, timeout),
            None => run_tool(path, args, timeout),
        }
    }

    fn find(&self, name: &str) -> Option<PathBuf> {
        match &self.look_path {
            Some(look) => look(name),
            None => look_path(name),
        }
    }

    fn os(&self) -> &str {
        if self.os.is_empty() {
            std::env::consts::OS
        } else {
            &self.os
        }
    }

    fn passwd_path(&self) -> &Path {
        if self.passwd.as_os_str().is_empty() {
            Path::new(PASSWD_PATH)
        } else {
            &self.passwd
        }
    }
}

/// The login shell a session for `user` runs, from the user database and
/// never the server's inherited `$SHELL`; [`DEFAULT_SHELL`], with a
/// warning, when the lookup fails or the shell field is empty.
pub fn account_shell(
    lookup: &dyn Fn(&str) -> Result<String, Error>,
    user: &str,
    log: &Logger,
) -> String {
    match lookup(user) {
        Ok(shell) if !shell.is_empty() => shell,
        result => {
            let err = match result {
                Err(e) => e.to_string(),
                Ok(_) => "empty shell".to_string(),
            };
            log.warn(
                "login shell lookup failed; using default",
                &[("user", &user), ("shell", &DEFAULT_SHELL), ("err", &err)],
            );
            DEFAULT_SHELL.to_string()
        }
    }
}

/// The portable account name set (POSIX 3.437), plus a trailing `$` for
/// machine accounts. It never starts with `-`, so the name cannot become
/// an option of the tool that receives it.
fn valid_name(name: &str) -> bool {
    let body = name.strip_suffix('$').unwrap_or(name);
    let mut chars = body.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphanumeric() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Runs `path` with `args` as an argv, never through a shell, so the name
/// reaches the tool as one argument; kills it after `timeout`.
fn run_tool(path: &Path, args: &[&str], timeout: Duration) -> Result<Vec<u8>, String> {
    let mut child = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut stdout = child.stdout.take().ok_or("no stdout")?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let read = stdout.read_to_end(&mut out).map(|_| out);
        let _ = tx.send(read);
    });
    let Ok(read) = rx.recv_timeout(timeout) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("timed out after {timeout:?}"));
    };
    let status = child.wait().map_err(|e| e.to_string())?;
    let out = read.map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(status.to_string());
    }
    Ok(out)
}

/// The first executable file named `name` in a `$PATH` directory.
fn look_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// The shell of `user`'s first well-formed entry in passwd(5) lines, as
/// `/etc/passwd` and getent print them. Comments, NIS `+`/`-` lines and
/// lines without seven fields are skipped.
///
/// # Errors
///
/// Returns [`Error::NotFound`] when no entry names `user` or its shell
/// field is empty.
pub fn parse_passwd(text: &str, user: &str) -> Result<String, Error> {
    for line in text.lines() {
        if line.is_empty() || line.starts_with(['#', '+', '-']) {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() != PASSWD_FIELDS || fields[0] != user {
            continue;
        }
        let shell = fields[SHELL_FIELD].trim();
        if shell.is_empty() {
            return Err(Error::NotFound(format!("{user} has an empty shell field")));
        }
        return Ok(shell.to_string());
    }
    Err(Error::NotFound(user.to_string()))
}

/// The `UserShell` value of `dscl . -read /Users/<u> UserShell`:
/// `UserShell: /bin/zsh`, or the key alone on its line and the value
/// indented on the next, as dscl prints values with spaces.
///
/// # Errors
///
/// Returns [`Error::NotFound`] when the output holds no value.
pub fn parse_dscl(out: &str) -> Result<String, Error> {
    let lines: Vec<&str> = out.split('\n').collect();
    let prefix = format!("{DSCL_KEY}:");
    for (i, line) in lines.iter().enumerate() {
        let Some(v) = line.strip_prefix(&prefix) else {
            continue;
        };
        let mut v = v.trim();
        if v.is_empty()
            && let Some(next) = lines.get(i + 1)
            && next.starts_with(' ')
        {
            v = next.trim();
        }
        if v.is_empty() {
            break;
        }
        return Ok(v.to_string());
    }
    Err(Error::NotFound(format!("no {DSCL_KEY} in dscl output")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn passwd_lines() {
        type Case = (
            &'static str,
            &'static str,
            &'static str,
            Option<&'static str>,
        );
        let cases: &[Case] = &[
            (
                "getent line",
                "alice:*:1001:1001:Alice:/home/alice:/usr/local/bin/bash\n",
                "alice",
                Some("/usr/local/bin/bash"),
            ),
            (
                "no trailing newline",
                "alice:x:1:1::/h:/bin/zsh",
                "alice",
                Some("/bin/zsh"),
            ),
            (
                "skips others and comments",
                "# alice:x:1:1::/h:/bin/no\nbob:x:2:2::/b:/bin/ksh\n+alice:::::/bin/nis\nalice:x:1:1::/h:/bin/tcsh\n",
                "alice",
                Some("/bin/tcsh"),
            ),
            (
                "prefix is not a match",
                "alicex:x:1:1::/h:/bin/zsh\n",
                "alice",
                None,
            ),
            (
                "short line skipped",
                "alice:x:1:1:/h:/bin/short\nalice:x:1:1::/h:/bin/sh7\n",
                "alice",
                Some("/bin/sh7"),
            ),
            (
                "long line skipped",
                "alice:x:1:1::/h:/bin/zsh:extra\n",
                "alice",
                None,
            ),
            ("empty shell", "alice:x:1:1::/h:\n", "alice", None),
            ("blank shell", "alice:x:1:1::/h:  \n", "alice", None),
            ("garbage", "not a passwd line\n\n:::\n", "alice", None),
            ("empty", "", "alice", None),
        ];
        for (name, input, user, want) in cases {
            match (parse_passwd(input, user), want) {
                (Ok(got), Some(want)) => assert_eq!(&got, want, "{name}"),
                (Err(Error::NotFound(_)), None) => {}
                (got, want) => panic!("{name}: parse_passwd = {got:?}; want {want:?}"),
            }
        }
    }

    #[test]
    fn dscl_output() {
        let cases: &[(&str, &str, Option<&str>)] = &[
            ("one line", "UserShell: /bin/zsh\n", Some("/bin/zsh")),
            (
                "continued",
                "UserShell:\n /opt/my shell/bin/fish\n",
                Some("/opt/my shell/bin/fish"),
            ),
            (
                "other keys",
                "RecordName: alice\nUserShell: /bin/bash\n",
                Some("/bin/bash"),
            ),
            ("no key", "No such key: UserShell\n", None),
            ("empty value", "UserShell:\n", None),
            (
                "empty value then unrelated line",
                "UserShell:\nRecordName: alice\n",
                None,
            ),
            ("empty output", "", None),
        ];
        for (name, input, want) in cases {
            match (parse_dscl(input), want) {
                (Ok(got), Some(want)) => assert_eq!(&got, want, "{name}"),
                (Err(Error::NotFound(_)), None) => {}
                (got, want) => panic!("{name}: parse_dscl = {got:?}; want {want:?}"),
            }
        }
    }

    /// Records the tool runs a [`Lookuper`] makes.
    #[derive(Default)]
    struct Fake {
        argv: Mutex<Option<Vec<String>>>,
    }

    fn fake(
        tools: &'static [&'static str],
        out: &'static str,
        err: Option<&'static str>,
        os: &str,
        passwd: &Path,
    ) -> (Lookuper, Arc<Fake>) {
        let rec = Arc::new(Fake::default());
        let seen = rec.clone();
        let l = Lookuper {
            os: os.to_string(),
            passwd: passwd.to_path_buf(),
            look_path: Some(Box::new(move |n: &str| {
                tools
                    .contains(&n)
                    .then(|| PathBuf::from(format!("/usr/bin/{n}")))
            })),
            run: Some(Box::new(move |path: &Path, args: &[&str], timeout| {
                if timeout.is_zero() {
                    return Err("run without a timeout".into());
                }
                let mut argv = vec![path.display().to_string()];
                argv.extend(args.iter().map(ToString::to_string));
                *seen.argv.lock().unwrap() = Some(argv);
                match err {
                    Some(e) => Err(e.to_string()),
                    None => Ok(out.as_bytes().to_vec()),
                }
            })),
            timeout: Duration::ZERO,
        };
        (l, rec)
    }

    fn argv(rec: &Fake) -> Option<Vec<String>> {
        rec.argv.lock().unwrap().clone()
    }

    #[test]
    fn getent_first() {
        let (l, rec) = fake(
            &[GETENT_NAME, DSCL_NAME],
            "alice:*:1:1::/h:/usr/local/bin/bash\n",
            None,
            MACOS,
            Path::new("/nonexistent"),
        );
        assert_eq!(l.shell("alice").unwrap(), "/usr/local/bin/bash");
        assert_eq!(argv(&rec).unwrap(), ["/usr/bin/getent", "passwd", "alice"]);
    }

    #[test]
    fn getent_failure_fails() {
        let (l, _) = fake(
            &[GETENT_NAME],
            "",
            Some("exit status: 2"),
            "linux",
            Path::new(""),
        );
        assert!(matches!(l.shell("alice"), Err(Error::Lookup(_))));
    }

    #[test]
    fn dscl_on_macos() {
        let (l, rec) = fake(
            &[DSCL_NAME],
            "UserShell: /bin/zsh\n",
            None,
            MACOS,
            Path::new(""),
        );
        assert_eq!(l.shell("alice").unwrap(), "/bin/zsh");
        assert_eq!(
            argv(&rec).unwrap(),
            ["/usr/bin/dscl", ".", "-read", "/Users/alice", "UserShell"]
        );
    }

    #[test]
    fn passwd_file_last() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("passwd");
        std::fs::write(&p, "root:*:0:0::/root:/bin/csh\nalice:*:1:1::/h:/bin/ksh\n").unwrap();
        let (l, rec) = fake(&[DSCL_NAME], "", None, "freebsd", &p);
        assert_eq!(l.shell("alice").unwrap(), "/bin/ksh");
        assert_eq!(argv(&rec), None, "ran a tool off macOS without getent");
        let (l, _) = fake(
            &[DSCL_NAME],
            "",
            None,
            "freebsd",
            &dir.path().join("missing"),
        );
        assert!(l.shell("alice").is_err(), "succeeded with no passwd file");
    }

    #[test]
    fn rejects_names() {
        for name in [
            "", "-alice", "--help", "a b", "a:b", "../x", "a/b", "a\nb", "a$b", "$",
        ] {
            let (l, rec) = fake(&[GETENT_NAME], "", None, "linux", Path::new(""));
            assert!(
                matches!(l.shell(name), Err(Error::UserName(_))),
                "{name:?} accepted"
            );
            assert_eq!(argv(&rec), None, "{name:?} ran a tool");
        }
        for name in ["alice", "a.b-c_d", "_svc", "host$", "1user"] {
            let rec = Arc::new(Fake::default());
            let seen = rec.clone();
            let line = format!("{name}:x:1:1::/h:/bin/zsh\n");
            let l = Lookuper {
                look_path: Some(Box::new(|n: &str| Some(PathBuf::from(n)))),
                run: Some(Box::new(move |_: &Path, args: &[&str], _| {
                    *seen.argv.lock().unwrap() =
                        Some(args.iter().map(ToString::to_string).collect());
                    Ok(line.clone().into_bytes())
                })),
                ..Lookuper::default()
            };
            assert_eq!(l.shell(name).unwrap(), "/bin/zsh", "{name:?}");
            assert_eq!(argv(&rec).unwrap(), ["passwd", name]);
        }
    }

    #[test]
    fn real_tool_times_out() {
        let Some(sleep) = look_path("sleep") else {
            return;
        };
        let err = run_tool(&sleep, &["10"], Duration::from_millis(100)).unwrap_err();
        assert!(err.contains("timed out"), "{err}");
    }

    #[test]
    fn real_tool_nonzero_exit_fails() {
        let Some(f) = look_path("false") else {
            return;
        };
        assert!(run_tool(&f, &[], TIMEOUT).is_err());
    }

    #[test]
    fn account_shell_falls_back() {
        let log = Logger::discard();
        let ok = |_: &str| Ok("/usr/local/bin/bash".to_string());
        assert_eq!(account_shell(&ok, "alice", &log), "/usr/local/bin/bash");
        let failed = |_: &str| Err(Error::Lookup("no getent".into()));
        assert_eq!(account_shell(&failed, "alice", &log), DEFAULT_SHELL);
        let empty = |_: &str| Ok(String::new());
        assert_eq!(account_shell(&empty, "alice", &log), DEFAULT_SHELL);
    }

    /// The real lookup against the current account on hosts that list it.
    #[test]
    fn host_lookup() {
        let user = crate::user::current().name;
        if !valid_name(&user) {
            return;
        }
        let Ok(shell) = lookup(&user) else {
            return; // the host's user database has no shell for us
        };
        assert!(
            Path::new(&shell).is_absolute(),
            "lookup({user}) = {shell:?}"
        );
    }
}
