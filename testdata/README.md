# Test vectors

The wire vectors come from noiseshell_go `main`, commit
`46ae99894e37940f73595e15a72650141d3feafa6e586dc2b85fbb5670b10fd2`, which
has phase 5 (predictive echo, roaming, output pacing). From its phase 2
merge (PR #4, `1bf206e1542674de19047f23dcecb0cecfdfa21368df40e61e8170de44e64f9b`)
to that commit the key file and handshake vectors are unchanged; phase 5
gave `echo_ack` its output offset, the `pty` request its `echo_ack` key
and the channel frame sequences three `echo_ack` scenarios. The phase 1
files are unchanged from PR #2 (`b72e98b4bc79`).

| File | Source | Read by |
|---|---|---|
| `keyfile_vectors.json` | `keyfile/testdata/vectors.json`, copied unchanged | `tests/keyfile.rs` |
| `handshake.json` | `noise/testdata/handshake.json`, copied unchanged | `tests/handshake_vectors.rs` |
| `frames.json` | printed by `interop/go/framevectors` (Go's `frame.Marshal`, `channel.EncodeRequest` and `noise.HelloPayloads`) run in that checkout | `tests/frame.rs`, `tests/channel.rs` |
| `interop/channel.json` | `testdata/interop/channel.json`, copied unchanged | `tests/channel_vectors.rs` |

`interop/vectors.sh <noiseshell_go checkout>` regenerates them and
compares them with these files. The end-to-end interop
(`interop/session-interop.sh`, `interop/e2e-interop.sh`) runs against
the phase 3 merge (below), whose binaries read the configuration layout
this crate writes.

The agent and file mode vectors come from noiseshell_go `main`, commit
`46ae99894e37940f73595e15a72650141d3feafa6e586dc2b85fbb5670b10fd2`: the
phase 1 commit has no agent server or client and no `filemode/` yet.

| File | Source | Read by |
|---|---|---|
| `agent_vectors.json` | written by `interop/go/agentvectors/rust_vectors_test.go` (a test in Go's `agent` package, so it uses the real message types and `encMode`/`decMode`) run in that checkout: request and response encodings, and which malformed messages Go's decoder accepts | `tests/agent_vectors.rs` |
| `filemode_vectors.json` | `filemode/testdata/vectors.json`, copied unchanged | `tests/filemode_wire.rs` |

`interop/agent-interop.sh <noiseshell_go checkout>` regenerates
`agent_vectors.json` and compares it with this file, then runs the live
agent sessions. `interop/filemode-interop.sh <checkout>` compares
`filemode_vectors.json` before it runs file mode between the two
implementations.

The fingerprint vectors come from noiseshell_go `main`, commit
`46ae99894e37940f73595e15a72650141d3feafa6e586dc2b85fbb5670b10fd2`:
`fingerprint/` came after phase 4.

| File | Source | Read by |
|---|---|---|
| `fingerprint_vectors.json` | printed by `interop/go/fingerprintvectors` (Go's `fingerprint.Words` and `fingerprint.Show`, plain and in colour, for 24 digests) run in that checkout | `tests/fingerprint_vectors.rs` |

`interop/fingerprint-vectors.sh <checkout>` regenerates it and compares
it with this file.

Port forwarding and the file mode CLI have no vector files: their params
are checked against the spec's `direct_tcp` vector (`tests/forward.rs`),
and `interop/forward-interop.sh <checkout>` runs them live against
noiseshell_go's phase 4b merge (PR #8, `phase4-forwarding`), commit
`b2a50cf0d96abccbce7f85a11fb9848129c6406bd58e29eaaf41b42a5d9af3ff`. That
commit has `forward/`, `noisesh file` and the connection master's file
relay, and still the XDG client and server file layout this crate reads;
noiseshell_go later moved its files under `~/.noisesh`, which the
fixture does not set up.

The role protocol vectors of the privilege-separated server come from
noiseshell_go `main` too (`46ae9989`), whose privsep
package has the sandbox status reports and the session-initiated relay
opens that its phase 3 merge does not.

| File | Source | Read by |
|---|---|---|
| `privsep_vectors.json` | written by `interop/go/privsepvectors/rust_vectors_test.go` (a test in Go's `privsep` package, so it uses the real message types and `ipc.Conn`) run in that checkout: each role message as framed on the socketpair, the session hand-off as `writeHandoff` writes it, the relay's frames, and which malformed bodies Go's role decoder accepts | `tests/privsep_vectors.rs` |

`interop/privsep-interop.sh <noiseshell_go checkout>` regenerates
`privsep_vectors.json` and compares it with this file.

The live interop (`interop/session-interop.sh`, `interop/e2e-interop.sh`,
`tests/interop.rs`) runs against noiseshell_go's phase 3 merge (PR #5,
`phase3-privsep`), commit
`1e6410781dfefe522f135dfcb3d6285f7b36eb9e0ef7e0ea0ebf6e0507e7daf4`, so
that both servers run privilege-separated.
