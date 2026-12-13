# Test vectors

All vectors come from noiseshell_go, branch `phase1-protocol` (PR #2),
commit `b72e98b4bc793eac21a7fc97d5599a22f6a48d7fd83ba5defc7103603e50ce58`.

| File | Source | Read by |
|---|---|---|
| `keyfile_vectors.json` | `keyfile/testdata/vectors.json`, copied unchanged | `tests/keyfile.rs` |
| `handshake.json` | `noise/testdata/handshake.json`, copied unchanged | `tests/handshake_vectors.rs` |
| `frames.json` | printed by `interop/go/framevectors` (Go's `frame.Marshal` and `channel.EncodeRequest`) run in that checkout | `tests/frame.rs`, `tests/channel.rs` |

`interop/vectors.sh <noiseshell_go checkout>` regenerates all three and
compares them with these files.
