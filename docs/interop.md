# Interoperability with noiseshell_go

What proves that this implementation and
[noiseshell_go](https://github.com/katzenpost/noiseshell_go) speak the
same wire and on-disk formats. CI runs each script against the
noiseshell_go commit pinned in `.github/workflows/ci.yml`;
[testdata/README.md](../testdata/README.md) records where each vector
file comes from.

| Area | noiseshell_go commit |
|---|---|
| key files, live sessions, end-to-end | phase 3 merge, `1e64107` |
| forwarding and the file mode CLI | phase 4b merge, `b2a50cf` |
| the `testdata/` vectors, agent, file mode, role protocol, fingerprints, predictive echo and roaming | `main`, `46ae998` |

## Vectors and scripts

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
  `tests/privsep_vectors.rs`);
- `interop/agent-interop.sh`: the agent wire vectors
  (`testdata/agent_vectors.json`), Go and Rust agents with Go and Rust
  clients in all four pairings, each `noisesh-agent` CLI managing the
  other's agent, and each `-k` stopping the other's daemonised agent;
- file mode: Go's wire vectors reproduce byte for byte
  (`testdata/filemode_vectors.json`, `tests/filemode_wire.rs`), and
  `interop/filemode-interop.sh` runs a Go server with a Rust client and a
  Rust server with a Go client;
- `interop/forward-interop.sh`: `-L`, `-R` and `-D` through a Go noiseshd
  from the Rust noisesh and the other way round, the `[forwarding]`
  refusals, `noisesh file` transfers and the `[file]` policy, and each
  noisesh's master lending its connection to the other's file commands
  (`tests/forward_interop.rs`);
- `interop/fingerprint-vectors.sh`: the host key words and identicons,
  plain and in colour, as Go's `fingerprint` renders them
  (`testdata/fingerprint_vectors.json`);
- `interop/predict-interop.sh`: Go and Rust servers and clients in all
  pairings over tcp and quic: `echo_ack` markers checked against the
  input and output, a predicting pty session, and a session across two
  QUIC connection migrations.

## Running them

Each script takes a noiseshell_go checkout at the commit above and needs
Go. The vector and session scripts copy small Go programs into the
checkout's `cmd/` (and a test into `agent/`), so point them at a scratch
checkout.

```sh
interop/vectors.sh ../noiseshell_go           # testdata/ against a Go checkout
interop/keyfile-interop.sh ../noiseshell_go
interop/session-interop.sh ../noiseshell_go
interop/e2e-interop.sh ../noiseshell_go       # also needs rsync and git
interop/agent-interop.sh ../noiseshell_go
interop/privsep-interop.sh ../noiseshell_go
interop/filemode-interop.sh ../noiseshell_go
interop/fingerprint-vectors.sh ../noiseshell_go
interop/forward-interop.sh ../noiseshell_go   # at b2a50cf
interop/predict-interop.sh ../noiseshell_go
```
