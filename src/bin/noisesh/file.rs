//! `noisesh file`: file mode on a `file` channel, as noiseshell_go's
//! `cmd/noisesh/file.go`, through a running connection master when one
//! holds the connection.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use noisesh::cancel::Cancel;
use noisesh::channel::TYPE_FILE;
use noisesh::filemode::{
    self, Client, ROOT_HANDLE, TYPE_BLOCK_DEVICE, TYPE_CHAR_DEVICE, TYPE_DIRECTORY, TYPE_FIFO,
    TYPE_REGULAR, TYPE_SOCKET, TYPE_SPECIAL, TYPE_SYMLINK, TYPE_UNKNOWN, WANT_ALL, WANT_GROUP,
    WANT_MODE, WANT_MTIME, WANT_OWNER, WANT_SIZE, WANT_TYPE,
    wire::{Attrs, Time},
};
use noisesh::sshcompat::{self, Invocation, OPT_WITH_ARG};
use noisesh::sys;

use crate::{target, tty};

/// The subcommand's name: `noisesh file ...`.
pub const NAME: &str = "file";
const VERB_LS: &str = "ls";
const VERB_GET: &str = "get";
const VERB_PUT: &str = "put";
const VERB_RM: &str = "rm";
const VERB_MKDIR: &str = "mkdir";
const VERB_STAT: &str = "stat";
const VERBS: [&str; 6] = [VERB_LS, VERB_GET, VERB_PUT, VERB_RM, VERB_MKDIR, VERB_STAT];
const FLAG_RECURSIVE: &str = "-r";
/// Splits `host:path` in a destination.
const PATH_SEPARATOR: char = ':';
/// Where `get` writes when no local path is given.
const LOCAL_DEFAULT: &str = ".";
/// How long the file channel's open may take.
const OPEN_TIMEOUT: Duration = Duration::from_secs(120);

/// The usage line.
pub const USE: &str = "file <ls|get|put|rm|mkdir|stat> [-r] [-q] [-v] [-p port] [-i identity] \
[-l login] [-o option] [-F configfile] [user@]host[:path] [path ...]";
const LONG: &str = r#"noisesh file speaks the file protocol (docs/spec section 6) on a file
channel of a connection, through a running connection master when one holds
the connection, like exec does. Remote paths are relative to the server's
file root (its [file] root, the account's home by default); absolute paths
and ".." are refused.

  ls    [user@]host[:dir]          list a directory (type, mode, size, mtime, name)
  get   [user@]host:path [local]   copy a file here; -r copies a directory tree
  put   local [user@]host[:path]   copy a file there; -r copies a directory tree
  rm    [user@]host:path           remove a file; -r removes a directory tree
  mkdir [user@]host:dir            create a directory
  stat  [user@]host:path           print attributes

Transfers write <name>.noisesh-part and rename it into place, resume a part
whose mtime matches the source, skip a target with the source's size and
mtime, and report progress on stderr unless -q. A host literally named
"file" must be written with a user@ prefix or a :port suffix, since "noisesh
file" is this subcommand."#;

/// The `mtime` column of `ls`.
fn ls_time(t: Time) -> String {
    sys::local_time(t.sec).map_or_else(String::new, |l| {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            l.year, l.month, l.day, l.hour, l.minute
        )
    })
}

/// Go's `time.RFC3339Nano` of a local time.
fn rfc3339_nano(t: Time) -> String {
    let Some(l) = sys::local_time(t.sec) else {
        return String::new();
    };
    let mut s = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        l.year, l.month, l.day, l.hour, l.minute, l.second
    );
    if t.nsec != 0 {
        let frac = format!("{:09}", t.nsec);
        s.push('.');
        s.push_str(frac.trim_end_matches('0'));
    }
    if l.utc_offset == 0 {
        s.push('Z');
    } else {
        let minutes = l.utc_offset.abs() / 60;
        let sign = if l.utc_offset < 0 { '-' } else { '+' };
        let _ = write!(s, "{sign}{:02}:{:02}", minutes / 60, minutes % 60);
    }
    s
}

/// Prints the subcommand's help.
pub fn help() {
    println!("{LONG}\n\nUsage:\n  noisesh {USE}");
}

/// A parsed file command line.
#[derive(Debug)]
struct FileInvocation {
    verb: String,
    recursive: bool,
    /// The connection flags and the destination.
    inv: Invocation,
    /// The components of the remote path.
    remote: Vec<String>,
    /// The local path for get and put.
    local: String,
}

fn usage() -> String {
    format!("usage: noisesh {USE}")
}

/// Splits "verb [flags] positionals": the flags are ssh's plus `-r`; the
/// destination is the first positional for every verb but put, where it
/// is the last.
fn parse(args: &[String]) -> Result<FileInvocation, String> {
    let Some(verb) = args.first() else {
        return Err(usage());
    };
    if !VERBS.contains(&verb.as_str()) {
        return Err(format!("unknown file verb {verb:?}"));
    }
    let (mut recursive, mut flags, mut positional) = (false, Vec::new(), Vec::new());
    let rest = &args[1..];
    let mut i = 0;
    while i < rest.len() {
        let a = &rest[i];
        if a == FLAG_RECURSIVE {
            recursive = true;
        } else if a == "--" {
            positional.extend(rest[i + 1..].iter().cloned());
            break;
        } else if a.len() > 1 && a.starts_with('-') {
            flags.push(a.clone());
            // A flag letter that takes a value, given detached, consumes
            // the next argument.
            let letter = &a[1..];
            if letter.len() == 1 && OPT_WITH_ARG.contains(letter) && i + 1 < rest.len() {
                flags.push(rest[i + 1].clone());
                i += 1;
            }
        } else {
            positional.push(a.clone());
        }
        i += 1;
    }
    let (dest, local) = match verb.as_str() {
        VERB_PUT => match <[String; 2]>::try_from(positional) {
            Ok([local, dest]) => (dest, local),
            Err(_) => return Err(usage()),
        },
        VERB_GET => match positional.len() {
            1 => (positional.remove(0), LOCAL_DEFAULT.to_string()),
            2 => {
                let local = positional.remove(1);
                (positional.remove(0), local)
            }
            _ => return Err(usage()),
        },
        _ => match <[String; 1]>::try_from(positional) {
            Ok([dest]) => (dest, String::new()),
            Err(_) => return Err(usage()),
        },
    };
    let (host, remote_path) = split_destination(&dest);
    flags.push(host.to_string());
    let inv = sshcompat::parse(&flags).map_err(|e| e.to_string())?;
    let remote = filemode::split_path(remote_path).map_err(|e| e.to_string())?;
    if remote.is_empty() && verb != VERB_LS && verb != VERB_PUT {
        return Err("a remote path is required (host:path)".to_string());
    }
    Ok(FileInvocation {
        verb: verb.clone(),
        recursive,
        inv,
        remote,
        local,
    })
}

/// Separates `[user@]host` from `:path`. The first colon after the user
/// part (and outside IPv6 brackets) starts the path, so paths may contain
/// colons and `[::1]:dir` works.
fn split_destination(dest: &str) -> (&str, &str) {
    let mut start = dest.rfind('@').map_or(0, |at| at + 1);
    if dest[start..].starts_with('[')
        && let Some(end) = dest[start..].find(']')
    {
        start += end;
    }
    match dest[start..].find(PATH_SEPARATOR) {
        Some(i) => (&dest[..start + i], &dest[start + i + 1..]),
        None => (dest, ""),
    }
}

/// Runs one file verb; the exit code, or the error to print.
pub fn main(args: &[String]) -> Result<i32, String> {
    let fi = parse(args)?;
    if fi.inv.verbose > 0 {
        for flag in &fi.inv.ignored {
            eprintln!("noisesh: ignoring unsupported ssh option {flag}");
        }
    }
    let mut t = target::prepare(&fi.inv)?;
    let cancel = Cancel::new();
    tty::cancel_on_signals(&cancel).map_err(|e| e.to_string())?;
    let fcancel = filemode::Cancel::new();
    let _registration = {
        let fcancel = fcancel.clone();
        cancel.on_cancel(move || fcancel.cancel())
    };
    let mut progress =
        |p: &str, done: u64, total: u64| eprint!("{}", progress_line(p, done, total));
    let progress: Option<&mut filemode::Progress<'_>> = if fi.inv.quiet {
        None
    } else {
        Some(&mut progress)
    };
    // A running master lends its connection; otherwise dial our own.
    if let Some(mc) = t.master_client() {
        let stream = mc.file().map_err(|e| e.to_string())?;
        let fc = Client::new(stream, &fcancel).map_err(|e| e.to_string())?;
        return finish(run_verb(&fc, &fi, &fcancel, progress), &cancel);
    }
    let client = t.dial()?;
    if client.host_key_new && !fi.inv.quiet {
        eprintln!(
            "Warning: permanently added {} to the list of known hosts.",
            t.host.address
        );
    }
    let ch = client
        .mux
        .open(TYPE_FILE, Vec::new(), OPEN_TIMEOUT)
        .map_err(|e| e.to_string())?;
    let fc = Client::new(ch, &fcancel).map_err(|e| e.to_string())?;
    let result = run_verb(&fc, &fi, &fcancel, progress);
    drop(fc);
    client.mux.close();
    finish(result, &cancel)
}

fn finish(result: Result<(), Failure>, cancel: &Cancel) -> Result<i32, String> {
    match result {
        Ok(()) => Ok(0),
        Err(_) if cancel.is_cancelled() => Err("interrupted".to_string()),
        Err(e) => Err(e.0),
    }
}

/// A verb's failure: the message to print.
struct Failure(String);

impl From<filemode::Error> for Failure {
    fn from(e: filemode::Error) -> Failure {
        Failure(e.to_string())
    }
}

/// Executes the verb on an open client.
fn run_verb(
    fc: &Client,
    fi: &FileInvocation,
    cancel: &filemode::Cancel,
    progress: Option<&mut filemode::Progress<'_>>,
) -> Result<(), Failure> {
    let remote_path = fi.remote.join("/");
    match fi.verb.as_str() {
        VERB_LS => {
            let d = fc.walk_path(cancel, ROOT_HANDLE, &fi.remote)?;
            let want = WANT_TYPE | WANT_SIZE | WANT_MODE | WANT_MTIME | WANT_OWNER | WANT_GROUP;
            let entries = fc.readdir(cancel, d, want);
            let _ = fc.close_handle(cancel, d);
            let mut out = String::new();
            for e in entries? {
                out.push_str(&format_entry(&e.name, &e.attrs));
                out.push('\n');
            }
            print!("{out}");
            Ok(())
        }
        VERB_STAT => {
            let (dir, name) = split_remote(&fi.remote);
            let d = fc.walk_path(cancel, ROOT_HANDLE, dir)?;
            let result = fc.stat(cancel, d, name, WANT_ALL).map(|a| {
                let mut out = format_attrs(&remote_path, &a);
                if a.kind == TYPE_SYMLINK
                    && let Ok(target) = fc.readlink(cancel, d, name)
                {
                    let _ = writeln!(out, "target: {}", terminal_safe(&target));
                }
                out
            });
            let _ = fc.close_handle(cancel, d);
            print!("{}", result?);
            Ok(())
        }
        VERB_MKDIR => {
            let (dir, name) = split_remote(&fi.remote);
            let d = fc.walk_path(cancel, ROOT_HANDLE, dir)?;
            let result = fc.mkdir(cancel, d, name, 0);
            let _ = fc.close_handle(cancel, d);
            Ok(result?)
        }
        VERB_RM => remove(fc, cancel, &fi.remote, fi.recursive),
        VERB_GET => {
            let mut local = PathBuf::from(&fi.local);
            if fi.recursive {
                if local.is_dir()
                    && let Some(last) = fi.remote.last()
                {
                    local = local.join(last);
                }
                return Ok(fc.get_tree(cancel, &fi.remote, &local, progress)?);
            }
            Ok(fc.get(cancel, &fi.remote, &local, progress)?)
        }
        VERB_PUT => {
            let local = Path::new(&fi.local);
            if fi.recursive {
                let mut remote = fi.remote.clone();
                let probe = fc.walk_path(cancel, ROOT_HANDLE, &remote);
                if let Ok(h) = probe
                    && h != ROOT_HANDLE
                {
                    // Only probing that it exists.
                    let _ = fc.close_handle(cancel, h);
                }
                if probe.is_ok() || remote.is_empty() {
                    // An existing directory (or the root) receives the
                    // tree under the local name, as cp -r does.
                    let base = local
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    remote.push(base);
                }
                return Ok(fc.put_tree(cancel, local, &remote, progress)?);
            }
            Ok(fc.put(cancel, local, &fi.remote, progress)?)
        }
        other => Err(Failure(format!("unknown file verb {other:?}"))),
    }
}

/// The parent components and the last one; `comps` is never empty here.
fn split_remote(comps: &[String]) -> (&[String], &str) {
    match comps.split_last() {
        Some((last, dir)) => (dir, last),
        None => (comps, ""),
    }
}

/// Removes a file, or with `recursive` a tree.
fn remove(
    fc: &Client,
    cancel: &filemode::Cancel,
    comps: &[String],
    recursive: bool,
) -> Result<(), Failure> {
    if recursive {
        return Ok(fc.remove_tree(cancel, comps)?);
    }
    let (dir, name) = split_remote(comps);
    let d = fc.walk_path(cancel, ROOT_HANDLE, dir)?;
    let result = match fc.stat(cancel, d, name, WANT_TYPE) {
        Ok(a) if a.kind == TYPE_DIRECTORY => Err(Failure(format!(
            "{}: is a directory; use -r",
            comps.join("/")
        ))),
        Ok(_) => fc.unlink(cancel, d, name, 0).map_err(Failure::from),
        Err(e) => Err(e.into()),
    };
    let _ = fc.close_handle(cancel, d);
    result
}

/// The type attribute in listings, `ls -l` style.
fn type_letter(kind: u8) -> char {
    match kind {
        TYPE_REGULAR => '-',
        TYPE_DIRECTORY => 'd',
        TYPE_SYMLINK => 'l',
        TYPE_SOCKET => 's',
        TYPE_CHAR_DEVICE => 'c',
        TYPE_BLOCK_DEVICE => 'b',
        TYPE_FIFO => 'p',
        _ => '?',
    }
}

fn type_name(kind: u8) -> String {
    match kind {
        TYPE_REGULAR => "regular",
        TYPE_DIRECTORY => "directory",
        TYPE_SYMLINK => "symlink",
        TYPE_SOCKET => "socket",
        TYPE_CHAR_DEVICE => "char device",
        TYPE_BLOCK_DEVICE => "block device",
        TYPE_FIFO => "fifo",
        TYPE_SPECIAL => "special",
        TYPE_UNKNOWN => "unknown",
        other => return format!("type {other}"),
    }
    .to_string()
}

/// The permission bits as Go's `os.FileMode.String` spells them, without
/// the type letter.
fn perm_string(mode: u32) -> String {
    const RWX: &[u8; 9] = b"rwxrwxrwx";
    (0..9)
        .map(|i| {
            if mode & (1 << (8 - i)) != 0 {
                char::from(RWX[i])
            } else {
                '-'
            }
        })
        .collect()
}

/// One `ls` line: type and mode, owner, group, size, mtime, name.
fn format_entry(name: &str, a: &Attrs) -> String {
    let mode = a.mode.unwrap_or(0) & 0o777;
    let when = a.mtime.map(ls_time).unwrap_or_default();
    let owner = a
        .owner
        .as_deref()
        .map_or_else(|| "-".to_string(), terminal_safe);
    let group = a
        .group
        .as_deref()
        .map_or_else(|| "-".to_string(), terminal_safe);
    format!(
        "{}{} {owner:<8} {group:<8} {:>10} {when} {}",
        type_letter(a.kind),
        perm_string(mode),
        a.size.unwrap_or(0),
        terminal_safe(name)
    )
}

/// Every provided attribute, one per line.
fn format_attrs(path: &str, a: &Attrs) -> String {
    let mut b = format!(
        "path: {}\ntype: {}\n",
        terminal_safe(path),
        type_name(a.kind)
    );
    if let Some(size) = a.size {
        let _ = writeln!(b, "size: {size}");
    }
    if let Some(alloc) = a.alloc {
        let _ = writeln!(b, "alloc: {alloc}");
    }
    if let Some(mode) = a.mode {
        let _ = writeln!(b, "mode: {mode:04o}");
    }
    if let Some(owner) = &a.owner {
        let _ = writeln!(b, "owner: {}", terminal_safe(owner));
    }
    if let Some(group) = &a.group {
        let _ = writeln!(b, "group: {}", terminal_safe(group));
    }
    if let Some(nlink) = a.nlink {
        let _ = writeln!(b, "nlink: {nlink}");
    }
    for (name, t) in [
        ("atime", a.atime),
        ("mtime", a.mtime),
        ("ctime", a.ctime),
        ("btime", a.btime),
    ] {
        if let Some(t) = t {
            let _ = writeln!(b, "{name}: {}", rfc3339_nano(t));
        }
    }
    b
}

/// One progress line, as Go's `newProgress` prints it.
fn progress_line(p: &str, done: u64, total: u64) -> String {
    let p = terminal_safe(p);
    if total == 0 {
        format!("{p}\n")
    } else if done >= total {
        format!("{p}: {}\n", human_size(total))
    } else {
        format!(
            "{p}: {} / {} ({}%)\n",
            human_size(done),
            human_size(total),
            u128::from(done) * 100 / u128::from(total)
        )
    }
}

/// A byte count in binary units.
fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    #[allow(clippy::cast_precision_loss)] // a display value, as Go's float64
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} {}", UNITS[0])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// `s` unchanged when it has no control characters, else quoted with Go
/// escapes: names, owners and link targets come from the server, and a
/// control sequence in one must not reach the terminal (scp's
/// CVE-2019-6109).
fn terminal_safe(s: &str) -> String {
    if !s.chars().any(char::is_control) {
        return s.to_string();
    }
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            c if u32::from(c) < 0x20 || c == '\x7f' => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn destinations() {
        assert_eq!(split_destination("u@h:a/b"), ("u@h", "a/b"));
        assert_eq!(split_destination("h"), ("h", ""));
        assert_eq!(split_destination("h:"), ("h", ""));
        assert_eq!(split_destination("u@[::1]:dir"), ("u@[::1]", "dir"));
        assert_eq!(split_destination("[::1]"), ("[::1]", ""));
        assert_eq!(split_destination("h:a:b"), ("h", "a:b"));
        assert_eq!(split_destination("a@b@h:x"), ("a@b@h", "x"));
    }

    #[test]
    fn parsing() {
        let fi = parse(&args(&["get", "-r", "-p", "2222", "u@h:a/b", "out"])).unwrap();
        assert_eq!(
            (fi.verb.as_str(), fi.recursive, fi.local.as_str()),
            ("get", true, "out")
        );
        assert_eq!(fi.remote, ["a", "b"]);
        assert_eq!((fi.inv.port, fi.inv.user.as_str()), (2222, "u"));
        let fi = parse(&args(&["put", "-q", "local", "h"])).unwrap();
        assert!(fi.inv.quiet && fi.remote.is_empty() && fi.local == "local");
        let fi = parse(&args(&["get", "h:x"])).unwrap();
        assert_eq!(fi.local, ".");
        let fi = parse(&args(&["ls", "--", "h:-dir"])).unwrap();
        assert_eq!(fi.remote, ["-dir"]);
        for bad in [
            &[][..],
            &["h:x"],
            &["get"],
            &["get", "h"],
            &["put", "x"],
            &["rm", "h:a", "h:b"],
            &["get", "h:/etc/passwd"],
            &["get", "h:../x"],
            &["get", "h:a/../../x"],
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad:?}");
        }
        let err = parse(&args(&["get", "h:/etc/passwd"])).unwrap_err();
        assert!(err.contains("relative to the file root"), "{err}");
    }

    #[test]
    fn formats() {
        assert_eq!(perm_string(0o640), "rw-r-----");
        assert_eq!(perm_string(0o7777 & 0o777), "rwxrwxrwx");
        assert_eq!(human_size(10 << 20), "10.0 MiB");
        assert_eq!(human_size(1023), "1023 B");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(progress_line("a", 0, 0), "a\n");
        assert_eq!(progress_line("a", 5, 5), "a: 5 B\n");
        assert_eq!(progress_line("a", 512, 2048), "a: 512 B / 2.0 KiB (25%)\n");
        assert_eq!(terminal_safe("plain name"), "plain name");
        assert_eq!(terminal_safe("a\x1b[2Jb\n"), "\"a\\x1b[2Jb\\n\"");
        assert_eq!(terminal_safe("\"q\"\u{85}"), "\"\\\"q\\\"\\u0085\"");
        let a = Attrs {
            kind: TYPE_REGULAR,
            size: Some(10),
            mode: Some(0o640),
            owner: Some("u".into()),
            ..Attrs::default()
        };
        assert_eq!(
            format_entry("big.bin", &a),
            "-rw-r----- u        -                10  big.bin"
        );
        let s = format_attrs("up/big.bin", &a);
        assert_eq!(
            s,
            "path: up/big.bin\ntype: regular\nsize: 10\nmode: 0640\nowner: u\n"
        );
        assert_eq!(type_name(42), "type 42");
    }
}
