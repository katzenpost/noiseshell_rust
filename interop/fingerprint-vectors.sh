#!/bin/sh
# Regenerates testdata/fingerprint_vectors.json with noiseshell_go's
# fingerprint package and checks it equals the committed copy, then runs
# the Rust test that reads it.
#
# Usage: interop/fingerprint-vectors.sh <noiseshell_go checkout>
#
# The checkout must contain fingerprint/ (noiseshell_go main;
# testdata/README.md names the commit). interop/go/fingerprintvectors is
# copied into it (cmd/rust-fingerprint-vectors) and run there; use a
# scratch checkout.
set -eu

go_repo=$(cd "$1" && pwd)
rust_repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

mkdir -p "$go_repo/cmd/rust-fingerprint-vectors"
cp "$rust_repo/interop/go/fingerprintvectors/main.go" "$go_repo/cmd/rust-fingerprint-vectors/"
(cd "$go_repo" && go run ./cmd/rust-fingerprint-vectors) >"$work/fingerprint_vectors.json"
cmp "$work/fingerprint_vectors.json" "$rust_repo/testdata/fingerprint_vectors.json"
(cd "$rust_repo" && cargo test --quiet --test fingerprint_vectors)
printf 'fingerprint vectors match noiseshell_go %s\n' "$(git -C "$go_repo" rev-parse HEAD)"
