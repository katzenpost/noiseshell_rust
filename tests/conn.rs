//! Dial and accept with the hello, host key policies and authorization, as
//! noiseshell_go's `conn` tests, plus the configuration files they read.

mod common;

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use noisesh::agent::{self, StaticKey};
use noisesh::config::{self, AuthorizedKey, Base64, Host, KnownHost};
use noisesh::conn::{
    self, AcceptOptions, Confirmer, DialOptions, Error, FileAuthorizer, FileKnownHosts,
    HostKeyPolicy, KnownHosts, MemoryKnownHosts,
};
use noisesh::keyfile::{Key, KeyKind};
use noisesh::log::Logger;
use noisesh::protocol::Protocol;
use noisesh::transport::{Listener, Options, Registry};

const XX: &str = "Noise_XX_x25519_ChaChaPoly_BLAKE2b";
const WAIT: Duration = Duration::from_secs(10);

struct Server {
    listener: Box<dyn Listener>,
    host_key: Arc<StaticKey>,
    dir: tempfile::TempDir,
    protocol: Protocol,
    transport: String,
}

fn server(transport_name: &str, listen: &str) -> Server {
    let protocol = common::protocol(XX);
    let tr = Registry::default().lookup(transport_name).unwrap()(&Options::default()).unwrap();
    Server {
        listener: tr.listen(listen).unwrap(),
        host_key: Arc::new(common::static_key(&protocol)),
        dir: tempfile::tempdir().unwrap(),
        protocol,
        transport: transport_name.to_string(),
    }
}

impl Server {
    fn authorized_path(&self) -> std::path::PathBuf {
        self.dir.path().join("authorized.toml")
    }

    fn authorize(&self, key: &Key) {
        let path = self.authorized_path();
        let mut file = config::load_authorized(&path).unwrap();
        file.keys.push(AuthorizedKey {
            scheme: key.scheme.to_uppercase(),
            key: Base64(agent::soft_key(key).unwrap().public_key().to_vec()),
            comment: "client".into(),
        });
        config::save_authorized(&path, &file).unwrap();
    }

    fn accept_one(&self) -> Result<conn::Server, Error> {
        let c = self.listener.accept()?;
        let authorizer = FileAuthorizer {
            user: "d".into(),
            path: self.authorized_path(),
            uid: None,
        };
        conn::accept(
            c,
            AcceptOptions {
                protocol: &self.protocol,
                host_key: &self.host_key,
                authorizer: &authorizer,
                log: &Logger::discard(),
            },
        )
    }

    fn host(&self) -> Host {
        Host {
            name: "srv".into(),
            address: self.listener.addr().trim_start_matches("tcp:").to_string(),
            transport: self.transport.clone(),
            ..Host::default()
        }
    }

    fn known(&self, key: &[u8]) -> KnownHost {
        KnownHost {
            address: self.host().address,
            scheme: "x25519".into(),
            key: Base64(key.to_vec()),
            comment: String::new(),
        }
    }

    fn dial(
        &self,
        identity: &Key,
        user: &str,
        known: Option<&dyn KnownHosts>,
        policy: HostKeyPolicy,
        confirm: Option<&Confirmer>,
    ) -> Result<conn::Client, Error> {
        let registry = Registry::default();
        let host = self.host();
        conn::dial(DialOptions {
            registry: &registry,
            host: &host,
            protocol: &self.protocol,
            identity: agent::soft_key(identity).unwrap(),
            user,
            known_hosts: known,
            policy,
            confirm,
            log: &Logger::discard(),
        })
    }

    /// Dials with a server accepting in parallel.
    fn connect(
        &self,
        identity: &Key,
        user: &str,
        known: Option<&dyn KnownHosts>,
        policy: HostKeyPolicy,
        confirm: Option<&Confirmer>,
    ) -> (Result<conn::Client, Error>, Result<conn::Server, Error>) {
        thread::scope(|s| {
            let accepted = s.spawn(|| self.accept_one());
            let client = self.dial(identity, user, known, policy, confirm);
            (client, accepted.join().unwrap())
        })
    }
}

fn policies(transport_name: &str, listen: &str) {
    let s = server(transport_name, listen);
    let id = Key::generate(KeyKind::Nike, "x25519").unwrap();
    s.authorize(&id);
    let host_public = s.host_key.public_key().to_vec();

    // Unknown host under ask without a terminal, and under yes: refused
    // before anything is sent.
    let known = MemoryKnownHosts::default();
    for policy in [HostKeyPolicy::Ask, HostKeyPolicy::Strict] {
        let err = s.dial(&id, "d", Some(&known), policy, None).unwrap_err();
        assert!(matches!(err, Error::HostKeyUnknown { .. }), "{err}");
    }

    // accept-new records the key; the server sees the hello's user and
    // the client's key.
    let (client, server) = s.connect(&id, "d", Some(&known), HostKeyPolicy::AcceptNew, None);
    let (client, server) = (client.unwrap(), server.unwrap());
    assert!(client.host_key_new);
    assert_eq!(client.host_key, host_public);
    assert_eq!(server.user, "d");
    assert_eq!(
        server.client_key,
        agent::soft_key(&id).unwrap().public_key()
    );
    assert_eq!(
        known.lookup(&s.host().address).unwrap().unwrap().key.0,
        host_public
    );
    client.mux.ping(WAIT).unwrap();
    server.mux.ping(WAIT).unwrap();

    // Now known: strict connects without recording again.
    let (client, server) = s.connect(&id, "d", Some(&known), HostKeyPolicy::Strict, None);
    assert!(!client.unwrap().host_key_new);
    drop(server.unwrap());

    // ask with a confirmer that says no, then yes.
    let fresh = MemoryKnownHosts::default();
    let no: Confirmer = Box::new(|_, _, _| Ok(false));
    let (client, _) = s.connect(&id, "d", Some(&fresh), HostKeyPolicy::Ask, Some(&no));
    assert!(matches!(client, Err(Error::HostKeyRejected { .. })));
    assert!(fresh.lookup(&s.host().address).unwrap().is_none());
    let yes: Confirmer =
        Box::new(|_, scheme, fp| Ok(scheme == "x25519" && fp.starts_with("BLAKE2b:")));
    let (client, _) = s.connect(&id, "d", Some(&fresh), HostKeyPolicy::Ask, Some(&yes));
    assert!(client.unwrap().host_key_new);

    // no: connects to anything and records nothing.
    let none = MemoryKnownHosts::default();
    let (client, _) = s.connect(&id, "d", Some(&none), HostKeyPolicy::None, None);
    assert!(!client.unwrap().host_key_new);
    assert!(none.lookup(&s.host().address).unwrap().is_none());

    // A changed key is refused under every policy, no as well.
    for policy in [HostKeyPolicy::AcceptNew, HostKeyPolicy::None] {
        let wrong = MemoryKnownHosts::default();
        wrong.add(s.known(&[7u8; 32])).unwrap();
        let (client, server) = s.connect(&id, "d", Some(&wrong), policy, None);
        let err = client.unwrap_err();
        assert!(matches!(err, Error::HostKeyChanged { .. }), "{err}");
        assert!(err.to_string().contains("HOST KEY HAS CHANGED"));
        assert!(server.is_err());
    }

    // A pinned key of another scheme is refused before dialing.
    let other = MemoryKnownHosts::default();
    let mut entry = s.known(&host_public);
    entry.scheme = "MLKEM768-X25519".into();
    other.add(entry).unwrap();
    let err = s
        .dial(&id, "d", Some(&other), HostKeyPolicy::AcceptNew, None)
        .unwrap_err();
    assert!(matches!(err, Error::KeyScheme(_)), "{err}");

    // An unauthorized key or another user: the server answers with one
    // refused record, without a reason, and the client's mux fails with
    // it.
    let stranger = Key::generate(KeyKind::Nike, "x25519").unwrap();
    for (key, user) in [(&stranger, "d"), (&id, "root")] {
        let (client, server) = s.connect(key, user, Some(&known), HostKeyPolicy::Strict, None);
        assert!(matches!(server, Err(Error::NotAuthorized(_))));
        let client = client.unwrap();
        let err = client.mux.open("session", Vec::new(), WAIT).unwrap_err();
        assert_eq!(err, noisesh::mux::Error::Refused, "{transport_name}");
    }
}

#[test]
fn policies_over_tcp() {
    policies("tcp", "tcp:127.0.0.1:0");
}

#[test]
fn policies_over_quic() {
    policies("quic", "127.0.0.1:0");
}

#[test]
fn known_hosts_file_round_trip_and_concurrent_updates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sub").join("known_hosts.toml");
    let store = FileKnownHosts { path: path.clone() };
    assert!(
        store.lookup("h:1").unwrap().is_none(),
        "a missing file is empty"
    );
    thread::scope(|s| {
        for i in 0..16 {
            let store = store.clone();
            s.spawn(move || {
                store
                    .add(KnownHost {
                        address: format!("h{i}:1"),
                        scheme: "x25519".into(),
                        key: Base64(vec![i; 32]),
                        comment: String::new(),
                    })
                    .unwrap();
            });
        }
    });
    let file = config::load_known_hosts(&path).unwrap();
    assert_eq!(file.hosts.len(), 16, "every concurrent update landed");
    assert_eq!(file.lookup("h3:1").unwrap().key.0, vec![3; 32]);
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // Go writes literal strings; both spellings read.
    let go = "[[host]]\naddress = 'a:1'\nscheme = 'x25519'\nkey = 'AQID'\n";
    std::fs::write(&path, go).unwrap();
    assert_eq!(store.lookup("a:1").unwrap().unwrap().key.0, vec![1, 2, 3]);
    std::fs::write(&path, "[[host]]\naddress = 'a:1'\nbogus = 1\n").unwrap();
    assert!(store.lookup("a:1").is_err(), "unknown keys are errors");
    std::fs::write(&path, "[[host]]\naddress = 'a:1'\nkey = '!!'\n").unwrap();
    assert!(store.lookup("a:1").is_err(), "bad base64");
}

#[test]
fn client_and_server_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        "[defaults]\nprotocol = \"pq\"\n\n[[host]]\nname = \"build\"\naddress = \"b.example:2222\"\nuser = \"d\"\n\n[[host]]\nname = \"hidden\"\naddress = \"x.onion:7447\"\ntransport = \"socks\"\nproxy = \"socks5://127.0.0.1:9050\"\nprotocol = \"other\"\n",
    )
    .unwrap();
    let c = config::load_client(&path).unwrap();
    let h = c.resolve("build", 0);
    assert_eq!(
        (h.address.as_str(), h.protocol.as_str()),
        ("b.example:2222", "pq")
    );
    assert_eq!(c.resolve("build", 22).address, "b.example:22");
    assert_eq!(c.resolve("hidden", 0).protocol, "other");
    assert_eq!(c.resolve("literal", 0).address, "literal:7447");
    assert_eq!(c.resolve("literal:9", 0).address, "literal:9");
    assert_eq!(c.resolve("literal:9", 10).address, "literal:10");
    assert_eq!(c.resolve("::1", 0).address, "[::1]:7447");
    assert_eq!(c.resolve("[::1]:5", 0).address, "[::1]:5");
    assert_eq!(c.resolve("literal", 3).protocol, "pq");

    std::fs::write(&path, "[[host]]\nname = \"x\"\nbogus = 1\n").unwrap();
    assert!(config::load_client(&path).is_err());

    let server = dir.path().join("noiseshd.toml");
    std::fs::write(&server, "host_key = \"/k\"\n").unwrap();
    assert!(matches!(
        config::load_server(&server),
        Err(config::Error::NoListener(_))
    ));
    std::fs::write(
        &server,
        "[[listener]]\ntransport = \"tcp\"\nprotocol = \"p\"\n",
    )
    .unwrap();
    assert!(matches!(
        config::load_server(&server),
        Err(config::Error::NoListener(_))
    ));
    std::fs::write(
        &server,
        "[[listener]]\ntransport = \"tcp\"\nlisten = \"tcp:127.0.0.1:7447\"\nprotocol = \"p\"\n",
    )
    .unwrap();
    let s = config::load_server(&server).unwrap();
    assert_eq!(s.host_key, "/etc/noisesh/host_key");
    assert_eq!(s.protocols, "/etc/noisesh/protocols");
    assert!(s.env_accepted("GIT_PROTOCOL") && !s.env_accepted("FOO"));
    std::fs::write(
        &server,
        "accept_env = []\n[[listener]]\nlisten = \"127.0.0.1:1\"\nprotocol = \"p\"\n",
    )
    .unwrap();
    assert!(
        !config::load_server(&server)
            .unwrap()
            .env_accepted("GIT_PROTOCOL")
    );

    // [file] and [forwarding]: defaults, the root forms, and refusals.
    let listener = "[[listener]]\nlisten = \"127.0.0.1:1\"\nprotocol = \"p\"\n";
    std::fs::write(&server, listener).unwrap();
    let s = config::load_server(&server).unwrap();
    assert_eq!(s.file.root, config::DEFAULT_FILE_ROOT);
    assert_eq!(s.file.root_for("/home/u"), std::path::Path::new("/home/u"));
    assert_eq!(s.forwarding.resolved(), (true, true, false));
    std::fs::write(
        &server,
        format!(
            "{listener}[file]\nroot = \"~/pub\"\nread_only = true\ndeny = [\"tree\"]\n\
             [forwarding]\nallow_local = false\ngateway_ports = true\n"
        ),
    )
    .unwrap();
    let s = config::load_server(&server).unwrap();
    assert_eq!(
        s.file.root_for("/home/u"),
        std::path::Path::new("/home/u/pub")
    );
    assert!(s.file.read_only && s.file.deny == ["tree"]);
    assert_eq!(s.forwarding.resolved(), (false, true, true));
    for bad in [
        "[file]\nroot = \"relative\"\n",
        "[file]\nbogus = 1\n",
        "[forwarding]\nallow = true\n",
    ] {
        std::fs::write(&server, format!("{listener}{bad}")).unwrap();
        assert!(config::load_server(&server).is_err(), "{bad}");
    }
    std::fs::write(&server, format!("{listener}[file]\nroot = \"/srv\"\n")).unwrap();
    assert_eq!(
        config::load_server(&server)
            .unwrap()
            .file
            .root_for("/home/u"),
        std::path::Path::new("/srv")
    );

    let protocols = dir.path().join("protocols");
    std::fs::create_dir(&protocols).unwrap();
    std::fs::write(
        protocols.join("pq.toml"),
        "[protocol]\nkind = \"noise\"\nnike = \"x25519\"\ncipher = \"ChaChaPoly\"\nhash = \"BLAKE2b\"\n",
    )
    .unwrap();
    let p = config::load_protocol_named(&protocols, "pq").unwrap();
    assert_eq!(p.protocol.name, "pq", "an unnamed file takes its file name");
    for bad in ["", "../pq", "a/b", ".."] {
        assert!(matches!(
            config::load_protocol_named(&protocols, bad),
            Err(config::Error::ProtocolName(_))
        ));
    }
}
