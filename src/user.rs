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
}
