# noiseshell_rust

noiseshell_rust is the Rust implementation of noisesh, a remote shell and
file transfer suite secured only by a Noise or post-quantum Noise
handshake, wire-compatible with the Go reference implementation,
[noiseshell_go](https://github.com/katzenpost/noiseshell_go).

This README is for contributors who want to build it, test it and check
it against the Go implementation. A secondary audience is anyone
evaluating noisesh who wants a second implementation to compare.

## Is it for you?

Use it to read, test or contribute to a second, independent noisesh
implementation. It is pre-alpha and has had no security review; it is
not SSH and does not read OpenSSH files. If you need a remote shell
today, use [OpenSSH](https://www.openssh.com/). The protocol and its
design are defined in noiseshell_go, not here.

It provides the same four binaries as noiseshell_go: `noisesh`,
`noiseshd`, `noisesh-keygen` and `noisesh-agent`. They run exec and
shell sessions (with or without a pty) over QUIC, TCP and SOCKS5 (Tor),
with port forwarding (`-L`, `-R`, `-D`), file mode (`noisesh file`),
connection sharing, the ssh flag subset rsync and git use, and
mosh-style predictive echo. `noiseshd` is privilege-separated by
default, its key and transport roles confined with Capsicum (FreeBSD) or
Landlock (Linux). The handshake schemes are [hpqc](https://github.com/katzenpost/hpqc)
schemes named in a protocol file.

## Fastest path

Needs a stable Rust toolchain (edition 2024) and a C compiler. The first
build compiles hpqc and takes a few minutes.

```sh
git clone https://github.com/katzenpost/noiseshell_rust
cd noiseshell_rust
cargo build --release
export PATH=$PWD/target/release:$PATH
```

Start a server with a host key, a protocol file and a config:

```sh
mkdir -p /tmp/srv/protocols
noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 --out /tmp/srv/host_key --no-passphrase
noisesh-keygen protocol new --kind pqnoise --kem MLKEM768-X25519 --name pq --out /tmp/srv/protocols/pq.toml
cat > /tmp/srv/noiseshd.toml <<'TOML'
host_key = "/tmp/srv/host_key"
protocols = "/tmp/srv/protocols"
# FreeBSD cannot put a QUIC listener in capability mode; accept that.
# On macOS, which has no sandbox for the roles, use sandbox = "best-effort".
sandbox_allow_partial = ["transport-quic"]
[[listener]]
transport = "quic"
listen = "127.0.0.1:7447"
protocol = "pq"
TOML
noiseshd --config /tmp/srv/noiseshd.toml   # prints "host line: noisesh://..."
```

In another terminal, as the same user, create an identity, authorize it,
record the server's host line and run a command:

```sh
noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 --no-passphrase
mkdir -p ~/.config/noisesh
cat >> ~/.config/noisesh/authorized.toml <<EOF
[[key]]
scheme = "MLKEM768-X25519"
key = "$(grep -v -- ----- ~/.local/share/noisesh/keys/id_mlkem768-x25519.pub | tr -d '\n')"
EOF
noisesh-keygen host add '<host line>' --name pq
printf '[defaults]\nprotocol = "pq"\n' >> ~/.config/noisesh/config.toml
noisesh -o ControlMaster=no -p 7447 127.0.0.1 uname -a
```

Options go before the host: anything after it is the remote command.
`tests/common/e2e.rs` builds the same setup for the end-to-end tests.

## Map

- `src/bin/`: the binaries `noisesh`, `noiseshd`, `noisesh-keygen` and
  `noisesh-agent`.
- `src/noise/`, `src/protocol.rs`, `src/schemes.rs`: the XX and pqXX
  handshakes, record framing, protocol files and hpqc scheme lookups.
- `src/frame.rs`, `src/channel.rs`, `src/cbor.rs`, `src/mux/`: frames,
  channel requests, deterministic CBOR and the multiplexers.
- `src/transport/`: tcp and unix sockets, SOCKS5, QUIC, and the
  experimental pigeonhole transport (`--features pigeonhole`).
- `src/conn.rs`, `src/config/`, `src/hostline.rs`: dial and accept, host
  key policy and authorization, the TOML files and host lines.
- `src/session/`, `src/term.rs`, `src/master/`, `src/sshcompat.rs`:
  sessions and ptys, connection sharing, the ssh command line subset.
- `src/forward/`, `src/filemode/`: port forwarding and file mode.
- `src/privsep/`, `src/sandbox.rs`: the privilege-separated server and its
  Capsicum and Landlock confinement.
- `src/agent/`, `src/keyfile/`, `src/fingerprint/`: the agent, key files,
  fingerprint words and identicons.
- `tests/`: unit, end-to-end and vector tests.
- `testdata/`: vectors from noiseshell_go, with their provenance
  ([testdata/README.md](testdata/README.md)).
- `interop/`: scripts that run this implementation against a
  noiseshell_go checkout.
- `docs/`: [implementation notes](docs/README.md) and
  [interop proofs](docs/interop.md).

## Specification

The source of truth is noiseshell_go's
[specification](https://github.com/katzenpost/noiseshell_go/blob/main/docs/spec/README.md)
and [design](https://github.com/katzenpost/noiseshell_go/blob/main/docs/PLAN.md).
[docs/README.md](docs/README.md) lists where this implementation differs
from Go; none of the differences changes a byte on the wire for inputs Go
produces.

## Status and compatibility

Pre-alpha, version 0.1.0, not published to crates.io. Unix only: Linux,
FreeBSD and macOS are tested in CI, other BSDs are best effort, and the
crate does not compile for non-Unix targets.

It interoperates with noiseshell_go in both directions, each feature
against a pinned noiseshell_go commit. Go's key file, handshake, frame,
channel, role protocol, agent, file mode and fingerprint vectors
reproduce byte for byte (`testdata/`), and the `interop/` scripts run Go
and Rust clients and servers against each other. CI runs all of them;
[docs/interop.md](docs/interop.md) lists each proof and the commit it
runs against.

It depends on hpqc's Rust port (git pinned in `Cargo.toml`), which lacks
some schemes hpqc Go has (HQC, sntrup, FrodoKEM, X-Wing, Kyber, hedged
ML-KEM, most CTIDH variants); protocol validation names them as Go-only
(`src/schemes.rs`).

## Testing

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                                          # rsync and git scenarios run when installed
NOISESH_ALL_SCHEMES=1 cargo test --test handshake   # every registered scheme, slow
cargo test --features pigeonhole                    # the pigeonhole transport, over an in-memory mixnet
```

`tests/transport.rs` also dials through Tor when one listens on
127.0.0.1:9050, and `NOISESH_TEST_KPCLIENTD=/path/kpclientd.sock cargo
test --features pigeonhole --test pigeonhole_live` runs against a live
mixnet. The interop scripts need Go and a noiseshell_go checkout; see
[docs/interop.md](docs/interop.md). CI (`.github/workflows/ci.yml`) runs
the checks on Ubuntu, macOS and FreeBSD, and the interop scripts.

## Contributing

Open a pull request against `main`; CI must pass. Wire-visible behaviour
follows noiseshell_go and its specification, so a change there starts
in noiseshell_go.

## Licence

AGPL-3.0-only, see [LICENSE](LICENSE).
