# noiseshell_rust

This README is for a contributor who wants to build the Rust
implementation of noisesh and check it against the Go one.

noiseshell_rust is the Rust implementation of noisesh, a remote shell and
file transfer suite whose only security layer is a Noise or PQ Noise
handshake built from [hpqc](https://github.com/katzenpost/hpqc) schemes
named in a config file; it speaks the same wire and on-disk formats as the
Go reference implementation,
[noiseshell_go](https://github.com/katzenpost/noiseshell_go).

## Is it for you?

Only for reading, contributing and testing. This is phase 5: `noisesh`
and `noiseshd` run exec and shell sessions, with or without a pty, over
QUIC, TCP and SOCKS5 (Tor), with exit status, the ssh flag subset rsync
and git use, and connection sharing; they interoperate with
noiseshell_go's binaries in both directions. `noiseshd` is
privilege-separated by default: a broker, a key holder, a transport that
runs every handshake, and one session per connection, the key and
transport roles confined with Capsicum (FreeBSD) or Landlock (Linux);
`--no-privsep` runs every role in one process. Port forwarding (`-L`,
`-R`, `-D`) and file mode (`noisesh file`) work between noisesh and
noiseshd, also across the two implementations. `noisesh` authenticates
with `noisesh-agent` when one holds a matching identity. On a terminal
noisesh predicts local echo as mosh does (`--predict`), shows mosh's
"last contact" banner when the server goes quiet, moves a QUIC
connection to a fresh socket to roam, and reports interactive sessions
to terminals that resume them (OSC 7577). There is no security review.
It is not SSH and does not read OpenSSH files. If you need a remote
shell today, use
[OpenSSH](https://www.openssh.com/).

## Fastest path

Requires a stable Rust toolchain (edition 2024) and a C compiler (hpqc's
CTIDH and ring are C). The first build compiles hpqc and takes a few
minutes.

```sh
git clone https://github.com/katzenpost/noiseshell_rust
cd noiseshell_rust
cargo build --release
export PATH=$PWD/target/release:$PATH

# Server side: a host key, a protocol file and a config.
mkdir -p /tmp/srv/protocols
noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 --out /tmp/srv/host_key --no-passphrase
noisesh-keygen protocol new --kind pqnoise --kem MLKEM768-X25519 --name pq --out /tmp/srv/protocols/pq.toml
cat > /tmp/srv/noiseshd.toml <<'TOML'
host_key = "/tmp/srv/host_key"
protocols = "/tmp/srv/protocols"
# FreeBSD: a QUIC listener keeps the transport role out of capability
# mode, a partial confinement to acknowledge; macOS has no sandboxing
# for the roles and needs sandbox = "best-effort".
sandbox_allow_partial = ["transport-quic"]
[[listener]]
transport = "quic"
listen = "127.0.0.1:7447"
protocol = "pq"
TOML
noiseshd --config /tmp/srv/noiseshd.toml   # prints the host line

# Client side (another terminal): an identity, authorized for your user.
noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 --no-passphrase
#   add ~/.local/share/noisesh/keys/id_mlkem768-x25519.pub to
#   ~/.config/noisesh/authorized.toml as a [[key]] (scheme, base64 key)
noisesh-keygen host add '<host line>' --name pq
noisesh -o ControlMaster=no 127.0.0.1 -p 7447 -oStrictHostKeyChecking=yes uname -a
```

`noisesh` needs a `[defaults] protocol = "pq"` (or a `[[host]]` entry
naming it) in `~/.config/noisesh/config.toml`; `tests/common/e2e.rs`
builds the whole setup the same way.

## Map

- `src/protocol.rs`: the `[protocol]` TOML table, validated against hpqc's
  registries, and its canonical Noise protocol string.
- `src/schemes.rs`: registry lookups, and the schemes only hpqc Go has.
- `src/keyfile/`: Argon2id + XChaCha20-Poly1305 key files, hpqc public key
  PEM, fingerprints.
- `src/agent.rs`: the static key behind `NikeBackend` / `KemBackend`, and
  the in-process soft key.
- `src/agent/`: noisesh-agent's wire protocol, identity store
  (constraints, confirm prompt, lock, lifetime), server and client.
- `src/unixsock.rs`, `src/sys.rs`: unix sockets owned through a lock file,
  peer credentials, and every libc call behind a safe wrapper.
- `src/filemode/`: file mode (spec section 6): its wire format, the
  server state machine and `serve` loop, the pipelined client and its
  transfers, and the per-OS beneath-constrained opens.
- `src/forward/`: TCP port forwarding (spec section 5.2): `direct_tcp`
  and `forwarded_tcp` channels, `tcpip_forward`, the SOCKS5 listener of
  `-D`, and the server's `[forwarding]` policy.
- `src/fingerprint/`: a key fingerprint as words and an identicon, as the
  host key prompt and `noiseshd fingerprint` show it.
- `src/noise/`: Noise `CipherState`, `SymmetricState` and
  `HandshakeState` for XX and pqXX, sessions, per-stream keys, record
  framing, the hello payload.
- `src/cbor.rs`: deterministic CBOR encoding and strict decoding.
- `src/frame.rs`, `src/channel.rs`: frames, session request bodies, the
  channel type registry.
- `src/chanfsm.rs`, `src/sessionfsm.rs`: the channel and session
  lifecycles as pure state machines (ports of Go's).
- `src/mux/`: the in-band multiplexer (`inband`, tcp and socks), the
  native one (`native`, one QUIC stream per channel) and the types that
  are either.
- `src/transport/`: `tcp` (and unix sockets), `socks` (SOCKS5 client),
  `quic` (quinn + rustls), the registry, and with the `pigeonhole` cargo
  feature the experimental `pigeonhole` transport (a Katzenpost
  pigeonhole service and its client, docs/README.md); quic and pigeonhole
  are the only async code.
- `src/conn.rs`: dial and accept: handshake with the hello, host key
  policy, authorization (one account, or every account for a root
  server, with StrictModes), the refused record.
- `src/privsep/`: the privilege-separated server: the role IPC and its
  messages, the session relay, and the broker, key, transport and
  session roles.
- `src/sandbox.rs`: the key and transport roles' confinement (Capsicum,
  Landlock) and what they report.
- `src/config/`: client and server TOML, known_hosts, authorized keys,
  XDG paths and the runtime directory.
- `src/session/`: the session channel: exec, shell, pty, env, signals,
  exit status; server and client.
- `src/term.rs`: RFC 4254 terminal modes, raw mode, window sizes.
- `src/master/`: the connection master (fd passing over a unix socket).
- `src/sshcompat.rs`: the ssh command line subset.
- `src/hostline.rs`: `noisesh://host:port/#key=..&proto=..` host lines.
- `src/bin/`: `noisesh`, `noiseshd`, `noisesh-keygen`, `noisesh-agent`.
- `testdata/`: test vectors from noiseshell_go, with their provenance.
- `interop/`: scripts that run this implementation against a
  noiseshell_go checkout.
- `docs/`: notes on how this implementation relates to the specification.

## Specification

The source of truth is noiseshell_go's
[docs/spec](https://github.com/katzenpost/noiseshell_go/blob/main/docs/spec/README.md)
and its design, [docs/PLAN.md](https://github.com/katzenpost/noiseshell_go/blob/main/docs/PLAN.md).
[docs/README.md](docs/README.md) lists where this implementation differs
from Go.

## Status

Pre-alpha, phase 5. Unix only: Linux, FreeBSD and macOS are supported
and tested in CI; other BSDs are best effort. Windows is not supported,
and the crate refuses to compile on non-Unix targets. Depends on hpqc's Rust port (crate `hpqc` 0.0.96, git
pinned), which lacks some schemes hpqc Go has (HQC, sntrup, FrodoKEM,
X-Wing, Kyber, hedged ML-KEM, most CTIDH variants; see `src/schemes.rs`);
protocol validation names them as Go-only.

Interoperates with noiseshell_go at its phase 3 merge (`1e64107`,
whose test vectors are its phase 2 merge's; forwarding and the file
mode CLI with its phase 4b merge, `b2a50cf`; the agent, file mode and
the role protocol with `main`). What proves it:

- the Go key file, XX transcript and stream key vectors reproduce byte for
  byte (`testdata/`, `tests/keyfile.rs`, `tests/handshake_vectors.rs`);
- every frame kind, request body and the hello encode as Go's encoder does
  (`testdata/frames.json`, `tests/frame.rs`, `tests/channel.rs`);
- Go's channel frame-sequence vectors replay against the in-band mux at
  the wire (`testdata/interop/channel.json`, `tests/channel_vectors.rs`);
- `interop/keyfile-interop.sh`: each `noisesh-keygen` reads and
  re-encrypts the other's key files and protocol files;
- `interop/session-interop.sh`: live Go-Rust handshakes (pqXX and XX, both
  roles) followed by an in-band mux exchange;
- `interop/e2e-interop.sh`: Go's end-to-end scenarios (exec, exit status,
  signals, stdin, env, host key policy, pqXX with a passphrase, rsync,
  git, a pty session, a refused client) with a Go noiseshd and the Rust
  noisesh and the other way round, over quic, tcp and socks, both
  servers privilege-separated, and each noisesh serving the other as
  connection master (`tests/interop.rs`);
- `interop/privsep-interop.sh`: the role messages, the session hand-off
  and the relay frames encode as Go's do, and the role decoder accepts
  what Go's accepts (`testdata/privsep_vectors.json`,
  `tests/privsep_vectors.rs`, against noiseshell_go `main`);
- `interop/agent-interop.sh`: the agent wire vectors
  (`testdata/agent_vectors.json`), Go and Rust agents with Go and Rust
  clients in all four pairings, each `noisesh-agent` CLI managing the
  other's agent, and each `-k` stopping the other's daemonised agent
  (against noiseshell_go `main`);
- file mode (against noiseshell_go `main`): Go's wire vectors reproduce
  byte for byte (`testdata/filemode_vectors.json`, `tests/filemode_wire.rs`),
  and `interop/filemode-interop.sh` runs a Go server with a Rust client
  and a Rust server with a Go client;
- `interop/forward-interop.sh` (against noiseshell_go's phase 4b merge,
  `b2a50cf`): `-L`, `-R` and `-D` through a Go noiseshd from the Rust
  noisesh and the other way round, the `[forwarding]` refusals, `noisesh
  file` transfers and the `[file]` policy, and each noisesh's master
  lending its connection to the other's file commands
  (`tests/forward_interop.rs`);
- `interop/fingerprint-vectors.sh`: the host key words and identicons,
  plain and in colour, as Go's `fingerprint` renders them
  (`testdata/fingerprint_vectors.json`);
- predictive echo and roaming (against noiseshell_go `main`):
  `interop/predict-interop.sh` runs Go and Rust servers and clients in
  all pairings over tcp and quic: `echo_ack` markers checked against the
  input and output, a predicting pty session, and a session across two
  QUIC connection migrations.

## Testing

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                                    # includes tests/e2e.rs and tests/privsep.rs (rsync, git when installed)
NOISESH_ALL_SCHEMES=1 cargo test --test handshake   # every registered scheme, slow
cargo clippy --features pigeonhole --all-targets -- -D warnings
cargo test --features pigeonhole              # the pigeonhole transport, over an in-memory mixnet
NOISESH_TEST_KPCLIENTD=/path/kpclientd.sock cargo test --features pigeonhole --test pigeonhole_live
interop/vectors.sh ../noiseshell_go           # testdata/ against a Go checkout
interop/keyfile-interop.sh ../noiseshell_go   # needs Go
interop/session-interop.sh ../noiseshell_go   # needs Go
interop/e2e-interop.sh ../noiseshell_go       # needs Go, rsync and git
interop/agent-interop.sh ../noiseshell_go     # needs Go and the agent package
interop/privsep-interop.sh ../noiseshell_go   # needs Go, a checkout of main
interop/filemode-interop.sh ../noiseshell_go  # needs Go, a checkout of main
interop/fingerprint-vectors.sh ../noiseshell_go  # needs Go, a checkout of main
interop/forward-interop.sh ../noiseshell_go   # needs Go, a checkout of b2a50cf
```

`tests/transport.rs` also dials through Tor when one listens on
127.0.0.1:9050. The vector and session scripts copy small Go programs
into the checkout's `cmd/` (and a test into `agent/`), so point them at a
scratch checkout. CI runs the checks on Ubuntu, macOS and FreeBSD, and
the interop scripts against pinned noiseshell_go commits (`.github/workflows/ci.yml`).

## Contributing

Open a pull request against `main`; CI must pass. Wire-visible behaviour
follows the Go implementation and its spec; a change there starts in
noiseshell_go.

## License

AGPL-3.0-only, see [LICENSE](LICENSE).
