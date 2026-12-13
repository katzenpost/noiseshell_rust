//! The key role, which holds the host static private key and answers DH
//! and decapsulate requests from the transport and nothing else (PLAN
//! section 4), and the transport's view of that key: a [`StaticKey`] whose
//! operations are requests to the key process, as noiseshell_go's
//! `privsep/keyrole.go` and `ipcbackend.go`.

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, Mutex, PoisonError};

use hpqc::SecretBytes;
use secrecy::{ExposeSecret, SecretSlice};
use zeroize::Zeroizing;

use super::ipc::{self, Conn, PERMIT, Permits, Table};
use super::proto::{
    KeyDecap, KeyDh, KeyInfoReply, KeyResult, T_KEY_DECAP, T_KEY_DH, T_KEY_INFO, T_KEY_INFO_REPLY,
    T_KEY_RESULT, T_SANDBOX_STATUS,
};
use super::{
    Error, FD_KEY_HOST_KEY, FD_KEY_IPC, FD_KEY_LOG, FD_KEY_STATUS, ROLE_KEY, RoleLog, status_of,
    take_endowment,
};
use crate::agent::{self, BackendError, KemBackend, NikeBackend, StaticKey};
use crate::keyfile::{self, KeyKind};
use crate::sandbox::{self, Descriptors};
use crate::schemes;

/// The bound on the host key file the key role reads: a Classic McEliece
/// key file is about 1.8 MB (the public key, base64, is in its header).
pub const MAX_KEY_FILE: u64 = 8 << 20;

/// Runs the key role: reads the host key from its endowment, drops into
/// the sandbox, reports the confinement it observes to the broker once,
/// and serves the transport until it closes.
///
/// # Errors
///
/// Returns [`Error::Endowment`], the key's, the sandbox's and the role
/// protocol's errors.
pub fn run(endowment: &[i32], verbose: bool) -> Result<(), Error> {
    let mut fds = take_endowment(ROLE_KEY, endowment, FD_KEY_STATUS + 1)?.into_iter();
    let mut next = || fds.next().ok_or(Error::Endowment(ROLE_KEY));
    let (log_fd, key_fd, ipc_fd, status_fd) = (next()?, next()?, next()?, next()?);
    debug_assert_eq!((FD_KEY_LOG, FD_KEY_HOST_KEY, FD_KEY_IPC), (0, 1, 2));
    let role_log = RoleLog::new(log_fd);
    let log = role_log.logger(verbose);
    let key = load_key(key_fd)?;
    let conn = Conn::new(ipc_fd)?;
    let status = Conn::new(status_fd)?;
    let stderr = std::io::stderr();
    let st = sandbox::restrict(
        ROLE_KEY,
        &Descriptors {
            write_only: vec![stderr.as_fd(), role_log.fd()],
            read_write: vec![conn.fd(), status.fd()],
            datagram: false,
        },
        &log,
    )?;
    // The report is the status socket's only message; closing it leaves
    // the key role talking to the transport alone.
    let sent = status.send(T_SANDBOX_STATUS, &status_of(ROLE_KEY, &st).encode());
    drop(status);
    sent?;
    let server = KeyServer { key };
    let mut table = server.table();
    ipc::serve(&conn, &mut table, &log)?;
    Ok(())
}

/// Reads and decrypts the host key from an open descriptor, so that the
/// broker hands the file over without parsing its private half.
fn load_key(fd: OwnedFd) -> Result<StaticKey, Error> {
    let failed = |message: String| Error::HostKey {
        path: "(descriptor)".to_string(),
        message,
    };
    let mut bytes = Zeroizing::new(Vec::new());
    File::from(fd)
        .take(MAX_KEY_FILE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_KEY_FILE {
        return Err(failed(format!("key file exceeds {MAX_KEY_FILE} bytes")));
    }
    let file = keyfile::File::from_pem(&bytes).map_err(|e| failed(e.to_string()))?;
    let key = file.decrypt(b"").map_err(|e| failed(e.to_string()))?;
    agent::soft_key(&key).map_err(|e| failed(e.to_string()))
}

/// Answers static operations for one host key.
struct KeyServer {
    key: StaticKey,
}

impl KeyServer {
    fn table(&self) -> Table<'_> {
        let mut t = Table::new();
        t.insert(
            T_KEY_INFO,
            PERMIT,
            Box::new(|c: &Conn, _: &[u8], _, _: &mut Permits| self.info(c)),
        );
        t.insert(
            T_KEY_DH,
            PERMIT,
            Box::new(|c: &Conn, body: &[u8], _, _: &mut Permits| self.dh(c, body)),
        );
        t.insert(
            T_KEY_DECAP,
            PERMIT,
            Box::new(|c: &Conn, body: &[u8], _, _: &mut Permits| self.decap(c, body)),
        );
        t
    }

    fn info(&self, c: &Conn) -> Result<(), ipc::Error> {
        let kind = match self.key {
            StaticKey::Nike(_) => KeyKind::Nike,
            StaticKey::Kem(_) => KeyKind::Kem,
        };
        let reply = KeyInfoReply {
            scheme: self.key.scheme().to_string(),
            public: self.key.public_key().to_vec(),
            kind: kind.name().to_string(),
        };
        c.send(T_KEY_INFO_REPLY, &reply.encode())
    }

    /// Checks the peer public key's length (a wrong length is a transport
    /// bug, not client input, so it is a fatal violation), then performs
    /// the agreement, reporting a crypto failure as a non-fatal result.
    fn dh(&self, c: &Conn, body: &[u8]) -> Result<(), ipc::Error> {
        let StaticKey::Nike(backend) = &self.key else {
            return Err(ipc::Error::Violation(
                "DH request for a KEM host key".into(),
            ));
        };
        let req = KeyDh::decode(body)?;
        let want = backend.public_key().len();
        if req.peer.len() != want {
            return Err(ipc::Error::Violation(format!(
                "DH peer public key is {} bytes, want {want}",
                req.peer.len()
            )));
        }
        c.send(
            T_KEY_RESULT,
            &result(backend.shared_secret(&req.peer)).encode(),
        )
    }

    /// Checks the ciphertext length (fatal on a wrong length) and
    /// decapsulates, reporting a crypto failure as a non-fatal result.
    fn decap(&self, c: &Conn, body: &[u8]) -> Result<(), ipc::Error> {
        let StaticKey::Kem(backend) = &self.key else {
            return Err(ipc::Error::Violation(
                "Decapsulate request for a NIKE host key".into(),
            ));
        };
        let req = KeyDecap::decode(body)?;
        if let Some(want) = schemes::kem(backend.scheme()).map(|s| s.ciphertext_size())
            && req.ciphertext.len() != want
        {
            return Err(ipc::Error::Violation(format!(
                "decapsulate ciphertext is {} bytes, want {want}",
                req.ciphertext.len()
            )));
        }
        c.send(
            T_KEY_RESULT,
            &result(backend.decapsulate(&req.ciphertext)).encode(),
        )
    }
}

fn result(r: Result<SecretBytes, BackendError>) -> KeyResult {
    match r {
        Ok(secret) => KeyResult::secret(SecretSlice::from(secret.to_vec())),
        Err(e) => KeyResult::failed(e.to_string()),
    }
}

/// The transport role's view of the host static key: its operations are
/// requests to the key process. It never holds key bytes, only the public
/// key and the key process's socket.
struct IpcKey {
    conn: Arc<Conn>,
    /// One static operation at a time on the shared link.
    lock: Mutex<()>,
    scheme: String,
    public: Vec<u8>,
}

impl IpcKey {
    fn op(&self, t: ipc::Type, body: &[u8]) -> Result<SecretBytes, BackendError> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (reply, _) = self
            .conn
            .request(t, body, T_KEY_RESULT)
            .map_err(|e| BackendError::Failed(e.to_string()))?;
        let res = KeyResult::decode(&reply).map_err(|e| BackendError::Failed(e.to_string()))?;
        if !res.ok {
            return Err(BackendError::Failed(format!(
                "privsep: key operation failed: {}",
                res.err
            )));
        }
        Ok(Zeroizing::new(
            res.secret
                .as_ref()
                .map(|s| s.expose_secret().to_vec())
                .unwrap_or_default(),
        ))
    }
}

impl NikeBackend for IpcKey {
    fn scheme(&self) -> &str {
        &self.scheme
    }

    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn shared_secret(&self, peer_public: &[u8]) -> Result<SecretBytes, BackendError> {
        self.op(
            T_KEY_DH,
            &KeyDh {
                peer: peer_public.to_vec(),
            }
            .encode(),
        )
    }
}

impl KemBackend for IpcKey {
    fn scheme(&self) -> &str {
        &self.scheme
    }

    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBytes, BackendError> {
        self.op(
            T_KEY_DECAP,
            &KeyDecap {
                ciphertext: ciphertext.to_vec(),
            }
            .encode(),
        )
    }
}

/// Asks the key process for the host key's identity and returns the
/// static key backed by it, of the kind the key is.
///
/// # Errors
///
/// Returns the role protocol's errors.
pub fn remote_key(conn: Arc<Conn>) -> Result<(StaticKey, KeyInfoReply), Error> {
    let (reply, _) = conn.request(T_KEY_INFO, &[], T_KEY_INFO_REPLY)?;
    let info = KeyInfoReply::decode(&reply).map_err(ipc::Error::Body)?;
    let key = IpcKey {
        conn,
        lock: Mutex::new(()),
        scheme: info.scheme.clone(),
        public: info.public.clone(),
    };
    let key = if info.kind == KeyKind::Kem.name() {
        StaticKey::Kem(Box::new(key))
    } else {
        StaticKey::Nike(Box::new(key))
    };
    Ok((key, info))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::Logger;
    use std::thread;

    fn serve(key: StaticKey) -> (Arc<Conn>, thread::JoinHandle<Result<(), ipc::Error>>) {
        let (client, server) = ipc::pair().unwrap();
        let server = Conn::new(server).unwrap();
        let handle = thread::spawn(move || {
            let ks = KeyServer { key };
            let mut table = ks.table();
            ipc::serve(&server, &mut table, &Logger::discard())
        });
        (Arc::new(client), handle)
    }

    #[test]
    fn a_remote_nike_key_agrees_like_the_local_one() {
        let host = keyfile::Key::generate(KeyKind::Nike, "x25519").unwrap();
        let peer = keyfile::Key::generate(KeyKind::Nike, "x25519").unwrap();
        let (conn, handle) = serve(agent::soft_key(&host).unwrap());
        let (remote, info) = remote_key(Arc::clone(&conn)).unwrap();
        assert_eq!(
            (info.scheme.as_str(), info.kind.as_str()),
            ("x25519", "nike")
        );
        assert_eq!(remote.public_key(), host.public.as_slice());
        let StaticKey::Nike(remote) = remote else {
            panic!("kind")
        };
        let StaticKey::Nike(local) = agent::soft_key(&peer).unwrap() else {
            panic!("kind")
        };
        let a = remote.shared_secret(&peer.public).unwrap();
        let b = local.shared_secret(&host.public).unwrap();
        assert_eq!(*a, *b);
        // A low-order point fails one handshake, not the key process.
        assert!(remote.shared_secret(&[0; 32]).is_err());
        assert!(remote.shared_secret(&peer.public).is_ok());
        // A wrong length is a transport bug: fatal.
        assert!(remote.shared_secret(&[1; 31]).is_err());
        assert!(matches!(
            handle.join().unwrap(),
            Err(ipc::Error::Violation(_))
        ));
    }

    #[test]
    fn a_remote_kem_key_decapsulates() {
        let host = keyfile::Key::generate(KeyKind::Kem, "MLKEM768-X25519").unwrap();
        let (conn, handle) = serve(agent::soft_key(&host).unwrap());
        let (remote, _) = remote_key(conn).unwrap();
        let StaticKey::Kem(remote) = remote else {
            panic!("kind")
        };
        let scheme = schemes::kem("MLKEM768-X25519").unwrap();
        let public = scheme.public_key_from_bytes(&host.public).unwrap();
        let (ct, secret) = scheme
            .encapsulate(&*public, &mut crate::random::system_rng())
            .unwrap();
        assert_eq!(*remote.decapsulate(&ct).unwrap(), *secret);
        assert!(remote.decapsulate(&ct[1..]).is_err());
        assert!(matches!(
            handle.join().unwrap(),
            Err(ipc::Error::Violation(_))
        ));
    }
}
