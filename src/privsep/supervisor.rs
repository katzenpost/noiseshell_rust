//! The broker process (PLAN section 4), as noiseshell_go's
//! `privsep/supervisor.go`: it parses the config, opens the host key file
//! and the listener sockets, spawns the key, transport and per-connection
//! session roles, and answers the transport's authorization questions. It
//! is the only privileged process and holds no session key and no network
//! byte.

use std::fs::File;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::ipc::{self, Conn, ONCE, PERMIT, Permits, Table};
use super::proto::{
    Authorize, Config, ListenerSpec, NO_FD, SandboxStatus, T_AUTHORIZE, T_AUTHORIZE_NO,
    T_AUTHORIZE_OK, T_CONFIG, T_SANDBOX_STATUS,
};
use super::session::SessionParams;
use super::{
    Error, FLAG_ENDOWMENT, FLAG_ROLE, ROLE_EXIT_GRACE, ROLE_KEY, ROLE_SESSION, ROLE_TRANSPORT,
    SandboxPolicy, exit_description,
};
use crate::cancel::Cancel;
use crate::config::{self, AUTHORIZED_FILE};
use crate::conn::{Authorizer, FileAuthorizer, UserAuthorizer};
use crate::keyfile::{self, KeyKind};
use crate::log::Logger;
use crate::loginshell;
use crate::sys::{self, Credential};
use crate::transport::{self, tcp};

/// How often the broker looks at its roles while it waits.
const POLL: Duration = Duration::from_millis(50);

/// The broker.
pub struct Supervisor {
    cfg: config::Server,
    log: Logger,
    scheme: String,
    public: Vec<u8>,
    kind: KeyKind,
    /// Debug logging in the roles too.
    pub verbose: bool,
    listeners: Vec<BoundListener>,
    policy: SandboxPolicy,
    refusal: Refusal,
    /// Resolves an account's login shell: the system user database's.
    shell_lookup: Box<ShellLookup>,
}

/// Resolves an account's login shell.
type ShellLookup = dyn Fn(&str) -> Result<String, loginshell::Error> + Send + Sync;

/// One bound listener, its socket waiting to be handed to the transport.
struct BoundListener {
    spec: ListenerSpec,
    socket: Option<OwnedFd>,
    addr: String,
    protocol_name: String,
    protocol_string: String,
}

/// A listener as the startup banner shows it.
#[derive(Debug, Clone)]
pub struct Bound {
    /// The transport name.
    pub transport: String,
    /// The resolved address, with the transport's scheme prefix.
    pub addr: String,
    /// The protocol file's name.
    pub protocol: String,
    /// The canonical protocol string.
    pub protocol_string: String,
}

/// The account policy: a root broker serves every account, an
/// unprivileged one only its own.
enum Accounts {
    Root(UserAuthorizer),
    Own {
        authorizer: FileAuthorizer,
        user: crate::user::User,
    },
}

impl Supervisor {
    /// Validates the config and reads the host key's public header, never
    /// its private half: the key process decrypts that.
    ///
    /// # Errors
    ///
    /// Returns the config's, the key file's and the sandbox policy's
    /// errors.
    pub fn new(mut cfg: config::Server, log: Logger) -> Result<Supervisor, Error> {
        cfg.validate()?;
        let file = keyfile::load(Path::new(&cfg.host_key)).map_err(|e| Error::HostKey {
            path: cfg.host_key.clone(),
            message: e.to_string(),
        })?;
        let policy = SandboxPolicy::new(&cfg)?;
        Ok(Supervisor {
            scheme: file.header.scheme.clone(),
            public: file.header.public.clone(),
            kind: file.header.kind,
            cfg,
            log,
            verbose: false,
            listeners: Vec::new(),
            policy,
            refusal: Refusal::default(),
            shell_lookup: Box::new(loginshell::lookup),
        })
    }

    /// The host key's scheme.
    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// The host public key.
    #[must_use]
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// The host key fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        keyfile::fingerprint(&self.scheme, &self.public)
    }

    /// Opens every listener socket and loads its protocol, checking that
    /// the scheme matches the host key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SchemeMismatch`], [`Error::Bind`] and the config's
    /// and protocol's errors.
    pub fn bind(&mut self) -> Result<(), Error> {
        let registry = transport::Registry::default();
        for l in &self.cfg.listeners.clone() {
            let name = if l.transport.is_empty() {
                transport::DEFAULT_NAME.to_string()
            } else {
                l.transport.clone()
            };
            let file = config::load_protocol_named(Path::new(&self.cfg.protocols), &l.protocol)?;
            let protocol = file.protocol.validate()?;
            if !protocol.scheme_name().eq_ignore_ascii_case(&self.scheme) {
                return Err(Error::SchemeMismatch {
                    key: self.scheme.clone(),
                    name: l.protocol.clone(),
                    needs: protocol.scheme_name().to_string(),
                });
            }
            let bind_error = |source| Error::Bind {
                transport: name.clone(),
                address: l.listen.clone(),
                source,
            };
            let socket = registry
                .lookup(&name)
                .and_then(|c| c(&l.transport_options()))
                .and_then(|t| t.bind(&l.listen))
                .map_err(bind_error)?;
            // A socket the transport role inherits; or none, and the
            // transport role listens itself before its sandbox
            // (pigeonhole).
            let (fd, addr) = match &socket {
                Some(s) => (
                    i64::from(s.as_raw_fd()),
                    bound_addr(&name, s.as_fd(), &l.listen)?,
                ),
                None => (NO_FD, l.listen.clone()),
            };
            let framed = name == transport::NAME_QUIC;
            self.listeners.push(BoundListener {
                spec: ListenerSpec {
                    fd,
                    transport: name,
                    protocol: file.protocol.clone(),
                    framed,
                    listen: l.listen.clone(),
                    daemon: l.daemon.clone(),
                    state_dir: l.state_dir.clone(),
                    idle_timeout: l.idle_timeout.0,
                },
                socket,
                addr,
                protocol_name: l.protocol.clone(),
                protocol_string: protocol.to_string(),
            });
        }
        Ok(())
    }

    /// Each listener's resolved address, for the startup banner.
    #[must_use]
    pub fn bound(&self) -> Vec<Bound> {
        self.listeners
            .iter()
            .map(|l| Bound {
                transport: l.spec.transport.clone(),
                addr: l.addr.clone(),
                protocol: l.protocol_name.clone(),
                protocol_string: l.protocol_string.clone(),
            })
            .collect()
    }

    /// Spawns the roles and serves authorizations until `cancel` fires.
    /// Each sandboxed role first reports its confinement; a report the
    /// sandbox policy refuses ends the run with [`Error::Sandbox`] before
    /// any client is served. A role exiting is fatal.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Sandbox`], [`Error::RoleExited`],
    /// [`Error::BrokerClosed`] and the spawn and role protocol errors.
    pub fn run(mut self, cancel: &Cancel) -> Result<(), Error> {
        let accounts = self.accounts()?;
        let key_file = File::open(&self.cfg.host_key)?;
        // The transport and the key share a socketpair the broker keeps no
        // end of; the broker and the transport share one the broker holds,
        // and the broker and the key one that carries the key's sandbox
        // report only.
        let (key_end_t, key_end_k) = ipc::raw_pair()?;
        let (broker, trans_end_b) = ipc::pair()?;
        let (key_status, key_status_end) = ipc::pair()?;

        let log_k = dup_stderr()?;
        let mut key_child = Role::spawn(
            ROLE_KEY,
            &[
                log_k.as_fd(),
                key_file.as_fd(),
                key_end_k.as_fd(),
                key_status_end.as_fd(),
            ],
            &[],
            None,
            self.verbose,
        )?;
        drop((log_k, key_file, key_end_k, key_status_end));
        self.log
            .info("spawned", &[("role", &ROLE_KEY), ("pid", &key_child.pid())]);

        let cfg = Config {
            scheme: self.scheme.clone(),
            public: self.public.clone(),
            kind: self.kind.name().to_string(),
            listeners: self.listeners.iter().map(|l| l.spec.clone()).collect(),
        };
        let sockets: Vec<OwnedFd> = self
            .listeners
            .iter_mut()
            .filter_map(|l| l.socket.take())
            .collect();
        let log_t = dup_stderr()?;
        let mut files = vec![log_t.as_fd(), trans_end_b.as_fd(), key_end_t.as_fd()];
        files.extend(sockets.iter().map(AsFd::as_fd));
        let transport_child = Role::spawn(ROLE_TRANSPORT, &files, &[], None, self.verbose);
        drop(files);
        drop((log_t, trans_end_b, key_end_t, sockets));
        let transport_child = match transport_child {
            Ok(c) => c,
            Err(e) => {
                key_child.stop();
                return Err(e);
            }
        };
        self.log.info(
            "spawned",
            &[("role", &ROLE_TRANSPORT), ("pid", &transport_child.pid())],
        );
        let mut roles = [key_child, transport_child];

        thread::scope(|scope| {
            let (events, outcome) = mpsc::channel::<Result<(), Error>>();
            let _registration = {
                let events = events.clone();
                cancel.on_cancel(move || {
                    let _ = events.send(Ok(()));
                })
            };
            if let Err(e) = broker.send(T_CONFIG, &cfg.encode()) {
                return Err(e.into());
            }
            let broker = &broker;
            let key_status = &key_status;
            let accounts = &accounts;
            let this = &self;
            let serving = events.clone();
            scope.spawn(move || {
                let served = this.serve(broker, key_status, accounts);
                // A role that dies closes the broker socket first: the
                // loop below waits for its exit to name it.
                let _ = serving.send(served.and(Err(Error::BrokerClosed)));
            });
            let mut ended: Option<Error> = None;
            loop {
                if let Some(e) = first_exit(&mut roles) {
                    ended = Some(e);
                    break;
                }
                match outcome.recv_timeout(POLL) {
                    Ok(Ok(())) => break,
                    Ok(Err(e)) => {
                        let deadline = Instant::now() + ROLE_EXIT_GRACE;
                        ended = Some(e);
                        while Instant::now() < deadline {
                            if let Some(exit) = first_exit(&mut roles) {
                                ended = Some(exit);
                                break;
                            }
                            thread::sleep(POLL);
                        }
                        break;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            broker.close();
            key_status.close();
            for r in &mut roles {
                r.stop();
            }
            match ended {
                // A policy refusal also surfaces as a protocol violation;
                // report the refusal itself.
                Some(e) => Err(self.refusal.take_or(e)),
                None => Ok(()),
            }
        })
    }

    fn accounts(&self) -> Result<Accounts, Error> {
        if rustix::process::geteuid().is_root() {
            return Ok(Accounts::Root(UserAuthorizer::default()));
        }
        let user = crate::user::current();
        let path: PathBuf = config::config_dir()
            .map_err(|e| Error::Config(e.into()))?
            .join(AUTHORIZED_FILE);
        Ok(Accounts::Own {
            authorizer: FileAuthorizer {
                user: user.name.clone(),
                path,
                uid: Some(sys::uid()),
            },
            user,
        })
    }

    /// The key role's one report first, then the transport's table: its
    /// report once, and authorizations only after the policy accepted it.
    fn serve(&self, broker: &Conn, key_status: &Conn, accounts: &Accounts) -> Result<(), Error> {
        let (body, _) = key_status.expect(T_SANDBOX_STATUS)?;
        let st = SandboxStatus::decode(&body).map_err(ipc::Error::Body)?;
        key_status.close();
        self.accept_status(ROLE_KEY, &st)?;
        let mut table = Table::new();
        table.insert(
            T_SANDBOX_STATUS,
            PERMIT | ONCE,
            Box::new(|_: &Conn, body: &[u8], _, permits: &mut Permits| {
                let st = SandboxStatus::decode(body)?;
                self.accept_status(ROLE_TRANSPORT, &st)
                    .map_err(|e| ipc::Error::Violation(e.to_string()))?;
                permits.permit(&[T_AUTHORIZE]);
                Ok(())
            }),
        );
        table.insert(
            T_AUTHORIZE,
            0,
            Box::new(|c: &Conn, body: &[u8], _, _: &mut Permits| self.authorize(c, body, accounts)),
        );
        ipc::serve(broker, &mut table, &self.log)?;
        Ok(())
    }

    /// Checks that a report names the role whose socket carried it and
    /// holds it to the sandbox policy.
    fn accept_status(&self, role: &str, st: &SandboxStatus) -> Result<(), Error> {
        if st.role != role {
            return Err(Error::Sandbox(format!(
                "{role} role reported sandbox status as {:?}",
                st.role
            )));
        }
        if let Err(e) = self.policy.check(st, &self.log) {
            self.refusal.set(&e);
            return Err(e);
        }
        Ok(())
    }

    /// Authorizes a client and, on success, spawns its session as the
    /// account and replies with the transport's end of their socketpair.
    /// A refusal is a normal reply, not a fatal error.
    fn authorize(&self, c: &Conn, body: &[u8], accounts: &Accounts) -> Result<(), ipc::Error> {
        let req = Authorize::decode(body)?;
        let refuse = |err: &dyn std::fmt::Display| {
            self.log.warn(
                "refused",
                &[
                    ("user", &req.user),
                    ("key", &keyfile::fingerprint(&req.scheme, &req.key)),
                    ("err", err),
                ],
            );
            c.send(T_AUTHORIZE_NO, &[])
        };
        // Authorize before resolving the account: account runs the login
        // shell lookup, which an unauthenticated client must not trigger.
        let authorized = match accounts {
            Accounts::Root(a) => a.authorize(&req.user, &req.scheme, &req.key),
            Accounts::Own { authorizer, .. } => {
                authorizer.authorize(&req.user, &req.scheme, &req.key)
            }
        };
        if let Err(e) = authorized {
            return refuse(&e);
        }
        let (params, credential) = match self.account(&req.user, accounts) {
            Ok(a) => a,
            Err(e) => return refuse(&e),
        };
        let (trans_end, sess_end) = ipc::raw_pair()?;
        let log_s = dup_stderr().map_err(|e| ipc::Error::Violation(e.to_string()))?;
        let child = Role::spawn(
            ROLE_SESSION,
            &[log_s.as_fd(), sess_end.as_fd()],
            &params.args(),
            credential,
            self.verbose,
        )
        .map_err(|e| ipc::Error::Violation(e.to_string()))?;
        drop((log_s, sess_end));
        self.log.debug(
            "spawned",
            &[
                ("role", &ROLE_SESSION),
                ("pid", &child.pid()),
                ("user", &req.user),
            ],
        );
        let sent = c.send_fd(T_AUTHORIZE_OK, &[], Some(trans_end.as_fd()));
        // The broker keeps its reference to the transport's end until the
        // session exits, so the socket is never referenced only by the
        // message in flight. XNU's unix socket garbage collector can run
        // while the transport's recvmsg has taken the message off its
        // queue but not yet installed the descriptor; it then sees a
        // socket with no reference outside a message and no message
        // holding it, and flushes it: the transport receives a socket
        // that reads end of file at once (writes still work), and the
        // connection ends just after the hand-off. The transport shuts
        // its end down when it is done with it, so this reference delays
        // no end of file. An end that was not sent is closed now, so the
        // session waiting for its hand-off reads end of file.
        child.reap_holding(sent.is_ok().then_some(trans_end));
        sent
    }

    /// The session parameters of an account and, for a root broker, the
    /// credential to spawn its session with.
    fn account(
        &self,
        name: &str,
        accounts: &Accounts,
    ) -> Result<(SessionParams, Option<Credential>), Error> {
        let (allow_local, allow_remote, gateway_ports) = self.cfg.forwarding.resolved();
        let mut params = SessionParams {
            user: name.to_string(),
            accept_env: self.cfg.accept_env.clone().unwrap_or_default(),
            file: crate::filemode::Policy {
                read_only: self.cfg.file.read_only,
                allow: self.cfg.file.allow.clone(),
                deny: self.cfg.file.deny.clone(),
            },
            forwarding: crate::forward::Policy {
                allow_local,
                allow_remote,
                gateway_ports,
            },
            ..SessionParams::default()
        };
        match accounts {
            Accounts::Own { user, .. } => {
                if name != user.name {
                    return Err(Error::Conn(crate::conn::Error::NotAuthorized(format!(
                        "unprivileged server serves only {:?}",
                        user.name
                    ))));
                }
                params.home = user.home.clone();
                params.file_root = file_root(&self.cfg, &user.home);
                params.shell =
                    loginshell::account_shell(&*self.shell_lookup, &user.name, &self.log);
                Ok((params, None))
            }
            Accounts::Root(authorizer) => {
                let account = authorizer.user(name)?;
                params.home = account.home.clone();
                params.file_root = file_root(&self.cfg, &account.home);
                params.shell =
                    loginshell::account_shell(&*self.shell_lookup, &account.name, &self.log);
                let credential = Credential {
                    uid: account.uid,
                    gid: account.gid,
                    groups: crate::user::group_ids(&account),
                };
                Ok((params, Some(credential)))
            }
        }
    }
}

/// The policy refusal that ends a run, kept to report it rather than the
/// protocol violation it also causes.
#[derive(Default)]
struct Refusal(std::sync::Mutex<Option<String>>);

impl Refusal {
    fn set(&self, e: &Error) {
        if let Ok(mut r) = self.0.lock()
            && r.is_none()
        {
            *r = Some(e.to_string());
        }
    }

    fn take_or(&self, e: Error) -> Error {
        match self.0.lock().ok().and_then(|mut r| r.take()) {
            Some(refusal) => Error::Sandbox(
                refusal
                    .strip_prefix("privsep: sandbox policy: ")
                    .unwrap_or(&refusal)
                    .to_string(),
            ),
            None => e,
        }
    }
}

/// The exit that ends the run, if a role has exited: when several are
/// seen at once, the one that did not exit cleanly, since one role's
/// death ends the others' conversations (the key role exits 0 once the
/// transport that talked to it is gone).
fn first_exit(roles: &mut [Role]) -> Option<Error> {
    let exits: Vec<(bool, Error)> = roles.iter_mut().filter_map(Role::exited).collect();
    let cause = exits.iter().position(|(clean, _)| !clean).unwrap_or(0);
    exits.into_iter().nth(cause).map(|(_, e)| e)
}

/// A spawned role process.
struct Role {
    name: &'static str,
    child: Option<Child>,
}

impl Role {
    /// Re-executes this binary in `role`, its endowment the descriptors
    /// `files` at the numbers they have here, listed on its command line.
    /// Its stderr is the broker's, so its log and panics share the stream
    /// the operator watches.
    fn spawn(
        role: &'static str,
        files: &[BorrowedFd<'_>],
        args: &[String],
        credential: Option<Credential>,
        verbose: bool,
    ) -> Result<Role, Error> {
        let spawn_error = |source| Error::Spawn { role, source };
        let exe = std::env::current_exe().map_err(spawn_error)?;
        let numbers: Vec<RawFd> = files.iter().map(AsRawFd::as_raw_fd).collect();
        let list = numbers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut cmd = Command::new(exe);
        cmd.arg(format!("--{FLAG_ROLE}"))
            .arg(role)
            .arg(format!("--{FLAG_ENDOWMENT}"))
            .arg(list)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        if verbose {
            cmd.arg("-v");
        }
        sys::role_on_spawn(&mut cmd, numbers, credential);
        let child = cmd.spawn().map_err(spawn_error)?;
        Ok(Role {
            name: role,
            child: Some(child),
        })
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().map_or(0, Child::id)
    }

    /// The role's exit as an error, once it has exited.
    /// The role's exit, once it has exited: whether it was clean (status
    /// 0), and the error that names it.
    fn exited(&mut self) -> Option<(bool, Error)> {
        let child = self.child.as_mut()?;
        let status = child.try_wait().ok().flatten()?;
        self.child = None;
        Some((
            status.success(),
            Error::RoleExited {
                role: self.name,
                how: exit_description(status),
            },
        ))
    }

    /// Asks a role still running to stop (`SIGTERM`), and reaps it.
    fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if child.try_wait().ok().flatten().is_none() {
            let pid = i32::try_from(child.id()).unwrap_or(0);
            let _ = sys::terminate(pid);
        }
        thread::spawn(move || {
            let _ = child.wait();
        });
    }

    /// Reaps a session when it exits, and only then closes `held`.
    fn reap_holding(mut self, held: Option<OwnedFd>) {
        if let Some(mut child) = self.child.take() {
            thread::spawn(move || {
                let _ = child.wait();
                drop(held);
            });
        }
    }
}

/// A duplicate of the broker's standard error: a role's own log
/// descriptor.
fn dup_stderr() -> Result<OwnedFd, Error> {
    Ok(std::io::stderr().as_fd().try_clone_to_owned()?)
}

/// A bound socket's local address, so that the broker can print the
/// banner without serving on the socket: a bare `host:port` for quic and
/// a `tcp:` address for tcp, as each transport's listener spells it, and
/// the configured `unix:` address for a unix socket.
fn bound_addr(transport_name: &str, socket: BorrowedFd<'_>, listen: &str) -> Result<String, Error> {
    let addr = rustix::net::getsockname(socket).map_err(std::io::Error::from)?;
    let Ok(inet) = SocketAddr::try_from(addr) else {
        return Ok(listen.to_string());
    };
    if transport_name == transport::NAME_QUIC {
        return Ok(inet.to_string());
    }
    Ok(format!("{}{inet}", tcp::SCHEME_TCP))
}

/// An account's `[file]` root, resolved against its home directory.
fn file_root(cfg: &config::Server, home: &str) -> String {
    cfg.file.root_for(home).to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::session::DEFAULT_SHELL;

    /// A shell no host's `$SHELL` names, so a session that gets it got the
    /// lookup's answer and not the inherited environment's.
    const ACCOUNT_SHELL: &str = "/nonexistent/account/bash";

    fn supervisor(
        lookup: impl Fn(&str) -> Result<String, loginshell::Error> + Send + Sync + 'static,
    ) -> Supervisor {
        let cfg = config::Server::default();
        Supervisor {
            policy: SandboxPolicy::new(&cfg).unwrap(),
            cfg,
            log: Logger::discard(),
            scheme: String::new(),
            public: Vec::new(),
            kind: KeyKind::Nike,
            verbose: false,
            listeners: Vec::new(),
            refusal: Refusal::default(),
            shell_lookup: Box::new(lookup),
        }
    }

    fn fixed(
        shell: Result<&'static str, &'static str>,
    ) -> impl Fn(&str) -> Result<String, loginshell::Error> + Send + Sync + 'static {
        move |_| {
            shell
                .map(str::to_string)
                .map_err(|e| loginshell::Error::Lookup(e.into()))
        }
    }

    fn own(name: &str) -> Accounts {
        Accounts::Own {
            authorizer: FileAuthorizer {
                user: name.to_string(),
                path: PathBuf::from("/nonexistent/authorized.toml"),
                uid: None,
            },
            user: crate::user::User {
                name: name.to_string(),
                home: format!("/home/{name}"),
            },
        }
    }

    /// The current account when the password database lists it, for the
    /// root path, which looks the account up.
    fn listed_account() -> Option<String> {
        let name = crate::user::current().name;
        crate::user::account(&name).map(|a| a.name)
    }

    #[test]
    fn sessions_get_the_account_shell() {
        let cases = [
            (Ok(ACCOUNT_SHELL), ACCOUNT_SHELL),
            (Err("no getent"), DEFAULT_SHELL),
            (Ok(""), DEFAULT_SHELL),
        ];
        for (lookup, want) in cases {
            let s = supervisor(fixed(lookup));
            let (params, credential) = s.account("alice", &own("alice")).unwrap();
            assert!(credential.is_none());
            assert_eq!(params.shell, want, "unprivileged, lookup {lookup:?}");
            let Some(name) = listed_account() else {
                continue;
            };
            let root = Accounts::Root(UserAuthorizer::default());
            let (params, credential) = s.account(&name, &root).unwrap();
            assert!(credential.is_some());
            assert_eq!(params.shell, want, "root, lookup {lookup:?}");
        }
    }

    #[test]
    fn the_lookup_asks_for_the_account() {
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = asked.clone();
        let s = supervisor(move |name| {
            seen.lock().unwrap().push(name.to_string());
            Ok(ACCOUNT_SHELL.to_string())
        });
        s.account("alice", &own("alice")).unwrap();
        let mut want = vec!["alice".to_string()];
        if let Some(name) = listed_account() {
            s.account(&name, &Accounts::Root(UserAuthorizer::default()))
                .unwrap();
            want.push(name);
        }
        assert_eq!(*asked.lock().unwrap(), want);
    }

    /// An unauthorized client is refused before its account is resolved,
    /// so it cannot make the broker run getent or dscl.
    #[test]
    fn refusal_precedes_the_shell_lookup() {
        let lookups = Arc::new(AtomicUsize::new(0));
        let n = lookups.clone();
        let s = supervisor(move |_| {
            n.fetch_add(1, Ordering::SeqCst);
            Ok(ACCOUNT_SHELL.to_string())
        });
        let (broker, transport) = ipc::pair().unwrap();
        let transport = Conn::new(transport).unwrap();
        let req = Authorize {
            user: "alice".into(),
            scheme: "x25519".into(),
            key: vec![0; 32],
        };
        s.authorize(&broker, &req.encode(), &own("alice")).unwrap();
        let (t, _, _) = transport.recv().unwrap();
        assert_eq!(t, T_AUTHORIZE_NO);
        assert_eq!(
            lookups.load(Ordering::SeqCst),
            0,
            "looked up a refused account"
        );
    }

    /// The broker's reference to a sent transport end lasts exactly as
    /// long as the session: while the session runs, the end is open even
    /// with every other copy closed (so it is never referenced only by a
    /// message in flight, which XNU's garbage collector may flush), and
    /// once the session exits it is closed.
    #[test]
    fn a_sent_end_is_held_until_the_session_exits() {
        let (held, peer) = UnixStream::pair().unwrap();
        let mut session = Command::new("/bin/sh")
            .args(["-c", "read line"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = session.stdin.take().unwrap();
        let role = Role {
            name: ROLE_SESSION,
            child: Some(session),
        };
        role.reap_holding(Some(OwnedFd::from(held)));
        let mut peer = peer;
        peer.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 1];
        thread::sleep(Duration::from_millis(100));
        assert_eq!(
            peer.read(&mut buf).map_err(|e| e.kind()),
            Err(ErrorKind::WouldBlock),
            "the end was closed while the session runs"
        );
        stdin.write_all(b"\n").unwrap();
        drop(stdin);
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert_eq!(
            peer.read(&mut buf).unwrap(),
            0,
            "the end outlived the session"
        );
    }
}
