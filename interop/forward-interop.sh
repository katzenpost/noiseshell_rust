#!/bin/sh
# Runs the phase 4 scenarios across the implementations: port forwarding
# (-L, -R, -D and the [forwarding] policy) and file mode (noisesh file
# against the [file] table, and through a connection master of the other
# implementation), with a Go noiseshd and the Rust noisesh and a Rust
# noiseshd and the Go noisesh, over quic and tcp (tests/forward_interop.rs).
#
# Usage: interop/forward-interop.sh <noiseshell_go checkout>
#
# The checkout must have phase 4 (testdata/README.md names the commit).
# Builds noisesh, noiseshd and noisesh-keygen in it; it is not modified.
set -eu

go_repo=$(cd "$1" && pwd)
rust_repo=$(cd "$(dirname "$0")/.." && pwd)
bin=$(mktemp -d)
trap 'rm -r -- "$bin"' EXIT

for b in noisesh noiseshd noisesh-keygen; do
	(cd "$go_repo" && go build -o "$bin/$b" "./cmd/$b")
done
cd "$rust_repo"
NOISESH_GO_BIN="$bin" cargo test --test forward_interop -- --test-threads=2
printf 'forwarding and file mode against noiseshell_go %s: ok\n' "$(git -C "$go_repo" rev-parse HEAD)"
