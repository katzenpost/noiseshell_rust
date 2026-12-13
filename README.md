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

Only for reading and contributing. This is phase 1: protocol instances,
key files, the XX and pqXX handshakes, per-stream keys, CBOR frames and
the in-band multiplexer are implemented, `noisesh-keygen` works, and
`noisesh-agent` (the key agent and its client library) works. There is
no client, server or transport yet, and no security review. The file
mode library (server, client and transfers) is implemented and tested,
but no binary uses it yet. It is not
SSH and does not read OpenSSH files. If you need a remote shell today, use
[OpenSSH](https://www.openssh.com/).

## Fastest path

Requires a stable Rust toolchain (edition 2024) and a C compiler (hpqc's
CTIDH is C). The first build compiles hpqc and takes a few minutes.

```sh
git clone https://github.com/katzenpost/noiseshell_rust
cd noiseshell_rust
cargo build --release
./target/release/noisesh-keygen key new --kind kem --scheme MLKEM768-X25519 --out /tmp/id --no-passphrase
./target/release/noisesh-keygen key fingerprint /tmp/id
./target/release/noisesh-keygen protocol new --kind pqnoise --kem MLKEM768-X25519 --name pq --out /tmp/pq.toml
./target/release/noisesh-keygen protocol show /tmp/pq.toml   # Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b
eval "$(./target/release/noisesh-agent)"                       # starts the agent
./target/release/noisesh-agent add /tmp/id
./target/release/noisesh-agent list
eval "$(./target/release/noisesh-agent -k)"                    # stops it
cargo test
```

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
- `src/noise/`: Noise `CipherState`, `SymmetricState` and
  `HandshakeState` for XX and pqXX, sessions, per-stream keys, record
  framing.
- `src/cbor.rs`: deterministic CBOR encoding and strict decoding.
- `src/frame.rs`, `src/channel.rs`: frames, session request bodies, the
  channel type registry.
- `src/mux/`: the send clock and the in-band multiplexer (`mux::inband`).
- `src/filemode/`: file mode (spec section 6): its wire format, the
  server state machine and `serve` loop, the pipelined client and its
  transfers, and the per-OS beneath-constrained opens.
- `src/config.rs`: XDG paths and the runtime directory.
- `src/bin/noisesh-keygen/`: the key and protocol file tool.
- `src/bin/noisesh-agent/`: the key agent.
- `testdata/`: test vectors from noiseshell_go, with their provenance.
- `interop/`: scripts that run this implementation against a
  noiseshell_go checkout.
- `docs/`: notes on how this implementation relates to the specification.

## Specification

The source of truth is noiseshell_go's
[docs/spec](https://github.com/katzenpost/noiseshell_go/blob/phase1-protocol/docs/spec/README.md)
and its design, [docs/PLAN.md](https://github.com/katzenpost/noiseshell_go/blob/phase1-protocol/docs/PLAN.md).
[docs/README.md](docs/README.md) lists where this implementation is
stricter or looser than Go.

## Status

Pre-alpha, phase 1. Unix only: Linux, FreeBSD and macOS are supported
and tested in CI; other BSDs are best effort. Windows is not supported,
and the crate refuses to compile on non-Unix targets. Depends on hpqc's Rust port (crate `hpqc` 0.0.96, git
pinned), which lacks some schemes hpqc Go has (HQC, sntrup, FrodoKEM,
X-Wing, Kyber, hedged ML-KEM, most CTIDH variants; see `src/schemes.rs`);
protocol validation names them as Go-only.

Interoperates with noiseshell_go (branch `phase1-protocol`; the agent
with `main`). What proves it:

- the Go key file, XX transcript and stream key vectors reproduce byte for
  byte (`testdata/`, `tests/keyfile.rs`, `tests/handshake_vectors.rs`);
- every frame kind and request body encodes as Go's encoder does
  (`testdata/frames.json`, `tests/frame.rs`, `tests/channel.rs`);
- `interop/keyfile-interop.sh`: each `noisesh-keygen` reads and
  re-encrypts the other's key files and protocol files;
- `interop/session-interop.sh`: live Go-Rust handshakes (pqXX and XX, both
  roles) followed by an in-band mux exchange.
- `interop/agent-interop.sh`: the agent wire vectors
  (`testdata/agent_vectors.json`), Go and Rust agents with Go and Rust
  clients in all four pairings, each `noisesh-agent` CLI managing the
  other's agent, and each `-k` stopping the other's daemonised agent.
- file mode (against noiseshell_go `main`): Go's wire vectors reproduce
  byte for byte (`testdata/filemode_vectors.json`, `tests/filemode_wire.rs`),
  and `interop/filemode-interop.sh` runs a Go server with a Rust client
  and a Rust server with a Go client.

Go cannot yet produce deterministic pqXX transcripts (hpqc Go's
encapsulation is not seedable), so pqXX is checked by the live sessions.

## Testing

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
NOISESH_ALL_SCHEMES=1 cargo test --test handshake   # every registered scheme, slow
interop/vectors.sh ../noiseshell_go           # testdata/ against a Go checkout
interop/keyfile-interop.sh ../noiseshell_go   # needs Go
interop/session-interop.sh ../noiseshell_go   # needs Go
interop/agent-interop.sh ../noiseshell_go     # needs Go and the agent package
interop/filemode-interop.sh ../noiseshell_go  # needs Go, a checkout of main
```

The interop scripts copy small Go programs into the checkout's `cmd/`
(and a test into `agent/`), so point them at a scratch checkout. CI runs
the checks on Ubuntu, macOS and FreeBSD, and the interop scripts against
pinned noiseshell_go commits (`.github/workflows/ci.yml`).

## Contributing

Open a pull request against `main`; CI must pass. Wire-visible behaviour
follows the Go implementation and its spec; a change there starts in
noiseshell_go.

## License

AGPL-3.0-only, see [LICENSE](LICENSE).
