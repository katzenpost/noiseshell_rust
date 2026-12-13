# Test vectors

The phase 1 vectors come from noiseshell_go, branch `phase1-protocol` (PR #2),
commit `b72e98b4bc793eac21a7fc97d5599a22f6a48d7fd83ba5defc7103603e50ce58`.

| File | Source | Read by |
|---|---|---|
| `keyfile_vectors.json` | `keyfile/testdata/vectors.json`, copied unchanged | `tests/keyfile.rs` |
| `handshake.json` | `noise/testdata/handshake.json`, copied unchanged | `tests/handshake_vectors.rs` |
| `frames.json` | printed by `interop/go/framevectors` (Go's `frame.Marshal` and `channel.EncodeRequest`) run in that checkout | `tests/frame.rs`, `tests/channel.rs` |

`interop/vectors.sh <noiseshell_go checkout>` regenerates all three and
compares them with these files.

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
