//! The account this process runs as, as Go's `os/user.Current` finds it:
//! the password database entry of our uid, else `$USER` and `$HOME`.

use std::env;

/// An account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct User {
    /// The login name.
    pub name: String,
    /// The home directory.
    pub home: String,
}

/// The current user: the `/etc/passwd` entry of our uid if there is one
/// (as Go reads it without cgo), else `$USER` (or `$LOGNAME`) and `$HOME`.
#[must_use]
pub fn current() -> User {
    let uid = rustix::process::getuid().as_raw();
    if let Some(user) = std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|text| lookup(&text, uid))
    {
        return user;
    }
    User {
        name: env::var("USER")
            .or_else(|_| env::var("LOGNAME"))
            .unwrap_or_default(),
        home: env::var("HOME").unwrap_or_default(),
    }
}

/// The entry for `uid` in passwd(5) text.
fn lookup(passwd: &str, uid: u32) -> Option<User> {
    passwd
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            (fields.len() >= 7 && fields[2].parse() == Ok(uid)).then(|| User {
                name: fields[0].to_string(),
                home: fields[5].to_string(),
            })
        })
}

/// An account in the password database, for a privileged server to run a
/// session as.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Account {
    /// The login name.
    pub name: String,
    /// The user id.
    pub uid: u32,
    /// The primary group id.
    pub gid: u32,
    /// The home directory.
    pub home: String,
}

/// The `/etc/passwd` entry named `name`, as Go's `os/user.Lookup` finds it
/// without cgo.
#[must_use]
pub fn account(name: &str) -> Option<Account> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    lookup_name(&text, name)
}

fn lookup_name(passwd: &str, name: &str) -> Option<Account> {
    passwd
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 7 || fields[0] != name {
                return None;
            }
            Some(Account {
                name: fields[0].to_string(),
                uid: fields[2].parse().ok()?,
                gid: fields[3].parse().ok()?,
                home: fields[5].to_string(),
            })
        })
}

/// The group ids of an account: its primary group, then every
/// `/etc/group` entry that lists it as a member, as Go's
/// `User.GroupIds` reads them without cgo.
#[must_use]
pub fn group_ids(account: &Account) -> Vec<u32> {
    let text = std::fs::read_to_string("/etc/group").unwrap_or_default();
    groups_of(&text, account)
}

fn groups_of(group: &str, account: &Account) -> Vec<u32> {
    let mut ids = vec![account.gid];
    for line in group.lines().filter(|l| !l.starts_with('#')) {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 4 || !fields[3].split(',').any(|m| m.trim() == account.name) {
            continue;
        }
        if let Ok(id) = fields[2].parse()
            && !ids.contains(&id)
        {
            ids.push(id);
        }
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwd_lines() {
        let text =
            "# comment\nroot:*:0:0:Charlie &:/root:/bin/sh\nd:*:1001:1001:D:/home/d:/bin/sh\n";
        assert_eq!(
            lookup(text, 1001),
            Some(User {
                name: "d".into(),
                home: "/home/d".into()
            })
        );
        assert_eq!(lookup(text, 7), None);
        assert!(!current().name.is_empty());
    }

    #[test]
    fn accounts_by_name_and_their_groups() {
        let passwd = "# c\nroot:*:0:0:Charlie &:/root:/bin/sh\nd:*:1001:1001:D:/home/d:/bin/sh\nbad:*:x:1:B:/:/bin/sh\n";
        let d = lookup_name(passwd, "d").unwrap();
        assert_eq!((d.uid, d.gid, d.home.as_str()), (1001, 1001, "/home/d"));
        assert_eq!(lookup_name(passwd, "nobody"), None);
        assert_eq!(lookup_name(passwd, "bad"), None);
        let group = "wheel:*:0:root,d\nd:*:1001:\naudio:*:43:d, e\nvideo:*:44:dd\n";
        assert_eq!(groups_of(group, &d), vec![1001, 0, 43]);
    }
}
