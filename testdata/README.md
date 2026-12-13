# Test vectors

All vectors come from noiseshell_go. The phase 1 vectors are from branch
`phase1-protocol` (PR #2), commit
`b72e98b4bc793eac21a7fc97d5599a22f6a48d7fd83ba5defc7103603e50ce58`; the
file mode vectors are from `main`, commit
`46ae99894e37940f73595e15a72650141d3feafa6e586dc2b85fbb5670b10fd2`.

| File | Source | Read by |
|---|---|---|
| `keyfile_vectors.json` | `keyfile/testdata/vectors.json`, copied unchanged | `tests/keyfile.rs` |
| `handshake.json` | `noise/testdata/handshake.json`, copied unchanged | `tests/handshake_vectors.rs` |
| `frames.json` | printed by `interop/go/framevectors` (Go's `frame.Marshal` and `channel.EncodeRequest`) run in that checkout | `tests/frame.rs`, `tests/channel.rs` |
| `filemode_vectors.json` | `filemode/testdata/vectors.json` at the file mode commit, copied unchanged | `tests/filemode_wire.rs` |

`interop/vectors.sh <noiseshell_go checkout>` regenerates the first three
and compares them with these files; `interop/filemode-interop.sh
<checkout at the file mode commit>` compares `filemode_vectors.json` before
it runs file mode between the two implementations.
