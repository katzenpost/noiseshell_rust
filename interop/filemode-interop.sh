#!/bin/sh
# Runs file mode between the Go and the Rust implementation, both ways: a
# Go server with a Rust client, then a Rust server with a Go client. The
# client puts and gets a file and a tree, reads and writes bytes on a
# handle, checks that a symlink out of the root is refused and removes the
# tree; afterwards the server's copy of the file must equal the client's.
# First it checks testdata/filemode_vectors.json against the checkout.
# File mode runs on any byte stream, so this uses plain TCP; the mux under
# it is covered by session-interop.sh.
#
# Usage: interop/filemode-interop.sh <noiseshell_go checkout>
#
# The checkout must contain filemode/ (noiseshell_go main; testdata/README.md
# names the commit). interop/go/filepeer is copied into it
# (cmd/rust-filemode-peer) and built there; use a scratch checkout.
set -eu

go_repo=$(cd "$1" && pwd)
rust_repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# The wire vectors first: the committed copy must be the checkout's.
cmp "$go_repo/filemode/testdata/vectors.json" "$rust_repo/testdata/filemode_vectors.json"

mkdir -p "$go_repo/cmd/rust-filemode-peer"
cp "$rust_repo/interop/go/filepeer/main.go" "$go_repo/cmd/rust-filemode-peer/"
(cd "$go_repo" && go build -o "$work/go-filepeer" ./cmd/rust-filemode-peer)
(cd "$rust_repo" && cargo build --quiet --example filemode_peer)
rust_peer="$rust_repo/target/debug/examples/filemode_peer"

# run <server binary> <client binary> <label>
run() {
	server=$1 client=$2 label=$3
	dir="$work/$label"
	mkdir -p "$dir/root" "$dir/client"
	"$server" serve "$dir/root" >"$dir/server.out" &
	server_pid=$!
	while ! grep -q '^listening' "$dir/server.out" 2>/dev/null; do sleep 0.1; done
	address=$(sed -n 's/^listening //p' "$dir/server.out")
	if ! "$client" client "$address" "$dir/client" >"$dir/client.out"; then
		kill "$server_pid" 2>/dev/null || true
		printf 'FAIL %s: client\n' "$label" >&2
		exit 1
	fi
	wait "$server_pid"
	grep -q '^client ok' "$dir/client.out"
	grep -q '^served ok' "$dir/server.out"
	cmp "$dir/client/src/big.bin" "$dir/root/up/big.bin"
	test ! -e "$dir/root/up/big.bin.noisesh-part"
	test -z "$(ls -A "$dir/root/remote")"
	printf 'ok   %s\n' "$label"
}

run "$work/go-filepeer" "$rust_peer" "go-server-rust-client"
run "$rust_peer" "$work/go-filepeer" "rust-server-go-client"
printf 'file mode interop: all passed\n'
