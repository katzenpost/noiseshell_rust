//! Stat results as wire attributes, and the owner and group names a server
//! reports.

use std::collections::HashMap;

use rustix::fs::{FileType, Stat};

use super::sys::{birth_time, convert};
use super::wire::{Attrs, Time};
use super::{
    BLOCK_UNIT, MODE_BITS, TYPE_BLOCK_DEVICE, TYPE_CHAR_DEVICE, TYPE_DIRECTORY, TYPE_FIFO,
    TYPE_REGULAR, TYPE_SOCKET, TYPE_SYMLINK, TYPE_UNKNOWN, WANT_ALLOC, WANT_ATIME, WANT_BTIME,
    WANT_CTIME, WANT_GROUP, WANT_MODE, WANT_MTIME, WANT_NLINK, WANT_OWNER, WANT_SIZE,
};

/// The user database.
const PASSWD: &str = "/etc/passwd";
/// The group database.
const GROUP: &str = "/etc/group";

/// Caches uid and gid to name lookups for a server.
#[derive(Debug, Default)]
pub(super) struct Names {
    users: HashMap<u32, String>,
    groups: HashMap<u32, String>,
}

impl Names {
    /// The user name of `uid`, or its decimal form.
    fn user(&mut self, uid: u32) -> String {
        self.users
            .entry(uid)
            .or_insert_with(|| lookup(PASSWD, uid).unwrap_or_else(|| uid.to_string()))
            .clone()
    }

    /// The group name of `gid`, or its decimal form.
    fn group(&mut self, gid: u32) -> String {
        self.groups
            .entry(gid)
            .or_insert_with(|| lookup(GROUP, gid).unwrap_or_else(|| gid.to_string()))
            .clone()
    }

    /// The attributes in `want` of a stat result (the type always).
    pub(super) fn attrs_of(&mut self, st: &Stat, want: u32) -> Attrs {
        let mode: u32 = convert(st.st_mode);
        let mut a = Attrs {
            kind: type_of(st),
            ..Attrs::default()
        };
        if want & WANT_SIZE != 0 {
            a.size = Some(convert(st.st_size));
        }
        if want & WANT_ALLOC != 0 {
            a.alloc = Some(convert::<u64, _>(st.st_blocks).saturating_mul(BLOCK_UNIT));
        }
        if want & WANT_OWNER != 0 {
            a.owner = Some(self.user(convert(st.st_uid)));
        }
        if want & WANT_GROUP != 0 {
            a.group = Some(self.group(convert(st.st_gid)));
        }
        if want & WANT_MODE != 0 {
            a.mode = Some(mode & MODE_BITS);
        }
        if want & WANT_ATIME != 0 {
            a.atime = Some(time(st.st_atime, st.st_atime_nsec));
        }
        if want & WANT_MTIME != 0 {
            a.mtime = Some(mtime_of(st));
        }
        if want & WANT_CTIME != 0 {
            a.ctime = Some(time(st.st_ctime, st.st_ctime_nsec));
        }
        if want & WANT_BTIME != 0 {
            a.btime = birth_time(st);
        }
        if want & WANT_NLINK != 0 {
            a.nlink = Some(convert(st.st_nlink));
        }
        a
    }
}

/// The modification time of a stat result.
pub(super) fn mtime_of(st: &Stat) -> Time {
    time(st.st_mtime, st.st_mtime_nsec)
}

/// The access time of a stat result.
pub(super) fn atime_of(st: &Stat) -> Time {
    time(st.st_atime, st.st_atime_nsec)
}

fn time<S, N>(sec: S, nsec: N) -> Time
where
    i64: TryFrom<S>,
    u32: TryFrom<N>,
{
    Time {
        sec: convert(sec),
        nsec: convert(nsec),
    }
}

/// The type attribute of a stat result.
pub(super) fn type_of(st: &Stat) -> u8 {
    match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => TYPE_REGULAR,
        FileType::Directory => TYPE_DIRECTORY,
        FileType::Symlink => TYPE_SYMLINK,
        FileType::Socket => TYPE_SOCKET,
        FileType::CharacterDevice => TYPE_CHAR_DEVICE,
        FileType::BlockDevice => TYPE_BLOCK_DEVICE,
        FileType::Fifo => TYPE_FIFO,
        _ => TYPE_UNKNOWN,
    }
}

/// Finds the name of `id` in a `name:password:id:...` database, as Go's
/// `os/user` does without cgo. A database that cannot be read, or has no
/// such id, gives `None`.
fn lookup(path: &str, id: u32) -> Option<String> {
    let contents = std::fs::read_to_string(path).ok()?;
    parse_id_name(&contents, id)
}

/// The first entry of `contents` whose third field is `id`.
fn parse_id_name(contents: &str, id: u32) -> Option<String> {
    contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            let _password = fields.next()?;
            let entry_id: u32 = fields.next()?.parse().ok()?;
            (entry_id == id && !name.is_empty()).then(|| name.to_string())
        })
}

#[cfg(test)]
mod tests {
    use super::parse_id_name;

    #[test]
    fn id_names_come_from_the_third_field() {
        let passwd = "# comment\nroot:*:0:0:Charlie &:/root:/bin/sh\n\
                      \nd:*:1001:1001:d:/home/d:/bin/sh\nbroken\n+:::\n";
        assert_eq!(parse_id_name(passwd, 0).as_deref(), Some("root"));
        assert_eq!(parse_id_name(passwd, 1001).as_deref(), Some("d"));
        assert_eq!(parse_id_name(passwd, 7), None);
        let group = "wheel:*:0:root\nstaff:*:20:\n";
        assert_eq!(parse_id_name(group, 20).as_deref(), Some("staff"));
    }
}
