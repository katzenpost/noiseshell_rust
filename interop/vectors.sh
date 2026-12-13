#!/bin/sh
# Regenerates the Go-side test vectors from a noiseshell_go checkout and
# compares them with testdata/.
#
# Usage: interop/vectors.sh <noiseshell_go checkout>
#
# keyfile_vectors.json and handshake.json are the Go repository's own
# committed vectors; frames.json is printed by interop/go/framevectors,
# which is copied into the checkout (cmd/rust-interop-framevectors) and run
# there. Use a scratch checkout: the copy is left in place.
set -eu

go_repo=$(cd "$1" && pwd)
rust_repo=$(cd "$(dirname "$0")/.." && pwd)

cmp "$go_repo/keyfile/testdata/vectors.json" "$rust_repo/testdata/keyfile_vectors.json"
cmp "$go_repo/noise/testdata/handshake.json" "$rust_repo/testdata/handshake.json"
cmp "$go_repo/testdata/interop/channel.json" "$rust_repo/testdata/interop/channel.json"
mkdir -p "$go_repo/cmd/rust-interop-framevectors"
cp "$rust_repo/interop/go/framevectors/main.go" "$go_repo/cmd/rust-interop-framevectors/"
(cd "$go_repo" && go run ./cmd/rust-interop-framevectors) | cmp - "$rust_repo/testdata/frames.json"
printf 'testdata/ matches noiseshell_go at %s\n' "$(git -C "$go_repo" rev-parse HEAD)"
