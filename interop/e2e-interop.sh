#!/bin/sh
# Runs the end-to-end scenarios across the implementations: a Go noiseshd
# with the Rust noisesh and a Rust noiseshd with the Go noisesh, over
# quic, tcp and socks, the servers privilege-separated (exec, exit status
# and signals, stdin, env, host key policy, pqXX with a passphrase, rsync,
# git, a pty session, the refusal of an unauthorized client) and
# single-process (exec), and the connection master with a master of one
# implementation serving a thin client of the other (tests/interop.rs).
#
# Usage: interop/e2e-interop.sh <noiseshell_go checkout>
#
# Builds noisesh, noiseshd and noisesh-keygen in the checkout; it is not
# modified.
set -eu

go_repo=$(cd "$1" && pwd)
rust_repo=$(cd "$(dirname "$0")/.." && pwd)
bin=$(mktemp -d)
trap 'rm -r -- "$bin"' EXIT

for b in noisesh noiseshd noisesh-keygen; do
	(cd "$go_repo" && go build -o "$bin/$b" "./cmd/$b")
done
cd "$rust_repo"
NOISESH_GO_BIN="$bin" cargo test --test interop -- --test-threads=2
printf 'end to end against noiseshell_go %s: ok\n' "$(git -C "$go_repo" rev-parse HEAD)"
