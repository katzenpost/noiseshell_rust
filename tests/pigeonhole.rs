//! The experimental pigeonhole transport (the `pigeonhole` feature), over
//! the service framework's in-memory network: the boxes on the wire, the
//! service a listener runs and the clients that dial it by its ID through
//! the directory and a router (one framework session per connection), the
//! end of a stream either way, restarts, deadlines, and noisesh's dial and
//! noiseshd's accept with an exec and a pty session over it.

#![cfg(feature = "pigeonhole")]

mod common;

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use common::pigeonhole::{RTT, ctx, listen, transport, wait_listed, world};
use noisesh::agent;
use noisesh::cancel::Cancel;
use noisesh::channel::{Pty, Winch};
use noisesh::config::{self, AuthorizedKey, Base64, Host};
use noisesh::conn::{self, AcceptOptions, DialOptions, FileAuthorizer, HostKeyPolicy};
use noisesh::keyfile::{Key, KeyKind};
use noisesh::log::Logger;
use noisesh::session::{self, ServerOptions, Stdio};
use noisesh::transport::pigeonhole::{
    self, Conn, Error, FLAGS_SIZE, REMOTE_PREFIX, Transport, daemon_address, format_address, label,
    parse_address, service_address, valid_label,
};
use noisesh::transport::{self as tr, Options, Registry};
use pigeonhole_protocols::transport::sim::World;

/// Reads exactly `n` bytes.
fn read_n(r: &mut impl Read, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    r.read_exact(&mut b).unwrap();
    b
}

/// Dials `address` and accepts the connection the client's first box
/// brings.
fn connect(
    client: &Transport<World>,
    listener: &pigeonhole::Listener,
    address: &str,
) -> (Conn, Conn) {
    let mut c = client.dial_ctx(&ctx(), address).unwrap();
    c.write_all(b"hi").unwrap();
    let mut s = listener.accept_conn().unwrap();
    assert_eq!(read_n(&mut s, 2), b"hi");
    (c, s)
}

#[test]
fn addresses_and_labels() {
    let id = "ab".repeat(32);
    let parsed = parse_address(&format!("pigeonhole:{id}")).unwrap();
    assert_eq!(format_address(&parsed), format!("pigeonhole:{id}"));
    assert_eq!(parse_address(&id).unwrap().to_string(), id);
    for bad in [
        "pigeonhole:",
        "pigeonhole:abc",
        &format!("pigeonhole:{}", "zz".repeat(32)),
        &format!("pigeonhole:{}", "ab".repeat(33)),
    ] {
        assert!(
            matches!(parse_address(bad), Err(Error::Address(_))),
            "{bad}"
        );
    }
    // kpclientd addresses as noiseshell_go writes them.
    assert_eq!(
        daemon_address("tcp:127.0.0.1:64331").unwrap(),
        "127.0.0.1:64331"
    );
    assert_eq!(daemon_address("unix:/run/kp.sock").unwrap(), "/run/kp.sock");
    assert_eq!(daemon_address("/run/kp.sock").unwrap(), "/run/kp.sock");
    assert_eq!(daemon_address("@katzenpost").unwrap(), "@katzenpost");
    let relative = daemon_address("kp.sock").unwrap();
    assert!(
        relative.starts_with('/') && relative.ends_with("/kp.sock"),
        "{relative}"
    );
    assert_eq!(label("").unwrap(), "default");
    assert_eq!(label("pigeonhole:main").unwrap(), "main");
    for good in ["default", "main", "a.b_c-d", &"x".repeat(64)] {
        valid_label(good).unwrap();
    }
    for bad in ["", ".hidden", "-x", "a/b", "../x", "a b", &"x".repeat(65)] {
        assert!(valid_label(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn registry_and_options() {
    let registry = Registry::default();
    assert_eq!(registry.names(), ["pigeonhole", "quic", "socks", "tcp"]);
    let open = registry.lookup(tr::NAME_PIGEONHOLE).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let err = |o: Options| open(&o).err().map(|e| e.to_string()).unwrap_or_default();
    assert!(err(Options::default()).contains("(daemon)"));
    let none = err(Options {
        daemon: dir.path().join("none.sock").display().to_string(),
        ..Options::default()
    });
    assert!(none.contains("kpclientd"), "{none}");
    // A client keeps no state; a listener needs a directory for its
    // service, under a label.
    let stateless = Transport::with_backend(Arc::new(world()), None, Duration::ZERO);
    assert!(matches!(stateless.listen_label(""), Err(Error::NoStateDir)));
    let t = transport(&world(), dir.path());
    assert!(matches!(t.listen_label("a b"), Err(Error::Label(_))));
    assert!(matches!(
        service_address(&Options::default(), ""),
        Err(Error::NoStateDir)
    ));
}

/// The boxes on the wire are `protocols::stream`'s: a flags byte, then the
/// data; the end box has bit 0 set and no data. Bytes cross both ways in
/// every size around one box, and the record size hint is one box of
/// data.
#[test]
fn boxes_and_bytes() {
    let net = world();
    let dir = tempfile::tempdir().unwrap();
    let (_server, listener) = listen(&net, &dir.path().join("server"));
    let address = listener.address();
    assert!(address.starts_with("pigeonhole:") && address.len() == "pigeonhole:".len() + 64);
    let client = transport(&net, &dir.path().join("client"));
    let (mut c, mut s) = connect(&client, &listener, &address);
    assert!(net.plaintexts().contains(&vec![0, b'h', b'i']));
    assert_eq!(c.remote_addr(), address);
    let remote = s.remote_addr();
    assert!(
        remote.starts_with(REMOTE_PREFIX) && remote.len() == REMOTE_PREFIX.len() + 8,
        "{remote}"
    );
    let payload = c.caps().record_size_hint;
    assert_eq!(
        payload,
        1530 - FLAGS_SIZE,
        "the sim's box less the flags byte"
    );
    assert_eq!(c.caps().rtt_hint, RTT);
    assert_eq!(s.caps().record_size_hint, payload);
    for n in [1, payload - 1, payload, payload + 1, 3 * payload + 7] {
        let data: Vec<u8> = (0..n).map(|i| (i * 7 % 251) as u8).collect();
        for (w, r) in [(&c, &mut s.clone()), (&s, &mut c.clone())] {
            thread::scope(|scope| {
                let mut w = w.clone();
                let d = data.clone();
                scope.spawn(move || w.write_all(&d).unwrap());
                assert_eq!(read_n(r, n), data, "{n} bytes");
            });
        }
    }
    // Close sends the end box, after which the peer reads the end of the
    // stream; the closed side's reads and writes fail at once.
    let before = net.plaintexts().iter().filter(|b| **b == [1]).count();
    c.close();
    assert_eq!(s.read(&mut [0; 1]).unwrap(), 0, "end of stream");
    assert_eq!(
        net.plaintexts().iter().filter(|b| **b == [1]).count(),
        before + 1
    );
    assert_eq!(
        c.read(&mut [0; 1]).map_err(|e| e.kind()),
        Err(ErrorKind::BrokenPipe)
    );
    assert_eq!(
        c.write(b"x").map_err(|e| e.kind()),
        Err(ErrorKind::BrokenPipe)
    );
    // And the other way.
    let (mut c, s) = connect(&client, &listener, &address);
    s.close();
    assert_eq!(c.read(&mut [0; 1]).unwrap(), 0);
}

/// Every dial is a session of its own: two at once, each with its own
/// connection on the service.
#[test]
fn a_session_per_dial() {
    let net = world();
    let dir = tempfile::tempdir().unwrap();
    let (_server, listener) = listen(&net, &dir.path().join("server"));
    let address = listener.address();
    let client = transport(&net, &dir.path().join("client"));
    let (mut c1, mut s1) = connect(&client, &listener, &address);
    let (mut c2, mut s2) = connect(&client, &listener, &address);
    assert_ne!(s1.remote_addr(), s2.remote_addr());
    s1.write_all(b"one").unwrap();
    s2.write_all(b"two").unwrap();
    assert_eq!(read_n(&mut c2, 3), b"two");
    assert_eq!(read_n(&mut c1, 3), b"one");
    // A service nobody advertises.
    let other = format!("pigeonhole:{}", "00".repeat(32));
    assert!(matches!(
        client.dial_ctx(&ctx(), &other),
        Err(Error::Lookup { .. })
    ));
}

/// The service keeps its key, and so its ID, across restarts; the ID is
/// read from the key without kpclientd. Closing the listener ends its open
/// connections without an end box.
#[test]
fn restarts_and_listener_close() {
    let net = world();
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("server");
    let (server, listener) = listen(&net, &state);
    let address = listener.address();
    let options = Options {
        state_dir: state.display().to_string(),
        ..Options::default()
    };
    assert_eq!(service_address(&options, "").unwrap(), address);
    assert!(state.join("default").join("service.public.pem").exists());
    let client = transport(&net, &dir.path().join("client"));
    let (mut c, s) = connect(&client, &listener, &address);
    listener.shut();
    assert_eq!(
        s.clone().read(&mut [0; 1]).map_err(|e| e.kind()),
        Err(ErrorKind::BrokenPipe)
    );
    c.set_timeout(Some(Duration::from_millis(200)));
    assert_eq!(
        c.read(&mut [0; 1]).map_err(|e| e.kind()),
        Err(ErrorKind::TimedOut),
        "no end box from an aborted connection"
    );
    drop(listener);
    drop(server);
    let restarted = transport(&net, &state);
    let listener = restarted.listen_label("").unwrap();
    assert_eq!(listener.address(), address);
    wait_listed(&net, &listener);
    let (mut c, mut s) = connect(&client, &listener, &address);
    s.write_all(b"again").unwrap();
    assert_eq!(read_n(&mut c, 5), b"again");
    c.close();
}

#[test]
fn deadline() {
    let net = world();
    let dir = tempfile::tempdir().unwrap();
    let (_server, listener) = listen(&net, &dir.path().join("server"));
    let client = transport(&net, &dir.path().join("client"));
    let (mut c, _s) = connect(&client, &listener, &listener.address());
    c.set_timeout(Some(Duration::from_millis(100)));
    assert_eq!(
        c.read(&mut [0; 1]).map_err(|e| e.kind()),
        Err(ErrorKind::TimedOut)
    );
    c.set_timeout(None);
}

/// The sim network the registered constructor of [`noisesh_and_noiseshd`]
/// builds its transports on.
static NET: OnceLock<World> = OnceLock::new();

fn sim_transport(options: &Options) -> Result<Box<dyn tr::Transport>, tr::Error> {
    let net = NET
        .get()
        .ok_or_else(|| tr::Error::Address("no sim".into()))?;
    let t = Transport::with_backend(
        Arc::new(net.clone()),
        (!options.state_dir.is_empty()).then(|| options.state_dir.clone().into()),
        common::pigeonhole::POLL,
    );
    t.set_rtt_hint(RTT);
    Ok(Box::new(t))
}

/// noisesh's dial and noiseshd's accept over pigeonhole, as the binaries
/// run them: the host entry names the service by its ID, the hello and the
/// authorization pass, and an exec and a pty session run.
#[test]
fn noisesh_and_noiseshd() {
    let net = NET.get_or_init(world);
    let dir = tempfile::tempdir().unwrap();
    let mut registry = Registry::default();
    registry.register(tr::NAME_PIGEONHOLE, sim_transport);
    let server_tr = registry.lookup(tr::NAME_PIGEONHOLE).unwrap()(&Options {
        state_dir: dir.path().join("server").display().to_string(),
        ..Options::default()
    })
    .unwrap();
    let listener = server_tr.listen("main").unwrap();
    let address = listener.addr();
    let id = parse_address(&address).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(pigeonhole_protocols::pigeonservice::testkit::lookup_linked(
            net, id, 2,
        ));

    let protocol = common::protocol("Noise_XX_x25519_ChaChaPoly_BLAKE2b");
    let host_key = Arc::new(common::static_key(&protocol));
    let identity = Key::generate(KeyKind::Nike, "x25519").unwrap();
    let authorized = dir.path().join("authorized.toml");
    let mut file = config::load_authorized(&authorized).unwrap();
    file.keys.push(AuthorizedKey {
        scheme: "X25519".into(),
        key: Base64(agent::soft_key(&identity).unwrap().public_key().to_vec()),
        comment: String::new(),
    });
    config::save_authorized(&authorized, &file).unwrap();
    let user = noisesh::user::current();
    let host = Host {
        name: "hidden".into(),
        address: address.clone(),
        transport: tr::NAME_PIGEONHOLE.into(),
        daemon: "unused by the sim".into(),
        ..Host::default()
    };

    let (client, server) = thread::scope(|s| {
        let accepted = s.spawn(|| {
            let c = listener.accept().unwrap();
            conn::accept(
                c,
                AcceptOptions {
                    protocol: &protocol,
                    host_key: &host_key,
                    authorizer: &FileAuthorizer {
                        user: user.name.clone(),
                        path: authorized.clone(),
                        uid: None,
                    },
                    log: &Logger::discard(),
                },
            )
        });
        let client = conn::dial(DialOptions {
            registry: &registry,
            host: &host,
            protocol: &protocol,
            identity: agent::soft_key(&identity).unwrap(),
            user: &user.name,
            known_hosts: None,
            policy: HostKeyPolicy::None,
            confirm: None,
            log: &Logger::discard(),
        });
        (client.unwrap(), accepted.join().unwrap().unwrap())
    });
    assert_eq!(server.user, user.name);
    assert_eq!(client.caps.rtt_hint, RTT);

    // noiseshd's session server, with a home of its own so that the
    // login shell reads no one's profile.
    let home = dir.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let opts = ServerOptions {
        user: user.name.clone(),
        home: home.display().to_string(),
        shell: "/bin/sh".into(),
        accept_env: Arc::new(|_| false),
        log: Logger::discard(),
    };
    let server_mux = server.mux;
    thread::spawn(move || {
        let cancel = Cancel::new();
        while let Ok(incoming) = server_mux.accept(Duration::from_secs(3600)) {
            let opts = opts.clone();
            let cancel = cancel.clone();
            thread::spawn(move || {
                let _ = session::serve(incoming, &opts, &cancel);
            });
        }
    });

    // An exec, with its output and exit status.
    let out = Shared::default();
    let request = session::Request {
        command: "echo over pigeonhole; exit 3".into(),
        ..session::Request::default()
    };
    let stdio = Stdio {
        stdin: None,
        stdout: Box::new(out.clone()),
        stderr: Box::new(std::io::sink()),
    };
    let code = session::run(
        &client.mux,
        request,
        stdio,
        &Cancel::new(),
        &Logger::discard(),
    );
    assert_eq!(code.unwrap(), 3);
    assert_eq!(out.text(), "over pigeonhole\n");

    // A pty session.
    let (mut typing, stdin) = UnixStream::pair().unwrap();
    let (resize_tx, resize) = std::sync::mpsc::channel();
    let out = Shared::default();
    let request = session::Request {
        pty: Some(Pty {
            term: "dumb".into(),
            cols: 80,
            rows: 24,
            modes: [(53, 1), (51, 1), (72, 1)].into_iter().collect(),
            ..Pty::default()
        }),
        resize: Some(resize),
        ..session::Request::default()
    };
    let code = thread::scope(|s| {
        let stdio = Stdio {
            stdin: Some(Box::new(stdin)),
            stdout: Box::new(out.clone()),
            stderr: Box::new(std::io::sink()),
        };
        let mux = &client.mux;
        let running =
            s.spawn(move || session::run(mux, request, stdio, &Cancel::new(), &Logger::discard()));
        resize_tx
            .send(Winch {
                cols: 100,
                rows: 40,
                ..Winch::default()
            })
            .unwrap();
        thread::sleep(Duration::from_millis(500));
        typing
            .write_all(b"stty size; echo marker-$((40+2))\n")
            .unwrap();
        thread::sleep(Duration::from_millis(500));
        typing.write_all(b"exit 4\n").unwrap();
        running.join().unwrap()
    });
    let text = out.text();
    assert_eq!(code.unwrap(), 4, "{text:?}");
    for want in ["40 100", "marker-42"] {
        assert!(text.contains(want), "{want:?} not in {text:?}");
    }
}

/// A buffer the session writes output to.
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<u8>>>);

impl Shared {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
