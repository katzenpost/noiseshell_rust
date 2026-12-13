#!/bin/sh
# Runs predictive echo and roaming between the Go and the Rust
# implementation (phase 5): for each pairing of server and client
# (Go/Rust, Rust/Go, and each with itself as a control) over tcp (in-band
# mux) and quic (native mux), the client runs cat on a pty that asked for
# echo_ack and checks every marker against its input and the output before
# it, runs a predicting session whose final screen must be the server's,
# and on quic moves its connection to new sockets twice in the middle of a
# 4 MiB session (QUIC connection migration). interop/vectors.sh checks
# the wire vectors against the same checkout.
#
# Usage: interop/predict-interop.sh <noiseshell_go checkout>
#
# The checkout must have phase 5 (noiseshell_go main; testdata/README.md
# names the commit). interop/go/ptypeer is copied into it
# (cmd/rust-pty-peer) and built there; use a scratch checkout.
set -eu

go_repo=$(cd "$1" && pwd)
rust_repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

mkdir -p "$go_repo/cmd/rust-pty-peer"
cp "$rust_repo/interop/go/ptypeer/main.go" "$go_repo/cmd/rust-pty-peer/"
(cd "$go_repo" && go build -o "$work/go-ptypeer" ./cmd/rust-pty-peer)
(cd "$rust_repo" && cargo build --quiet --example pty_peer --bin noisesh-keygen)
rust_peer="$rust_repo/target/debug/examples/pty_peer"
keygen="$rust_repo/target/debug/noisesh-keygen"
protocol="Noise_XX_x25519_ChaChaPoly_BLAKE2b"
for who in server client; do
	"$keygen" key new --kind nike --scheme x25519 --out "$work/$who" \
		--no-passphrase --kdf-memory 1024 --kdf-time 1 >/dev/null
done

# run <server peer> <client peer> <transport> <label>
run() {
	server=$1 client=$2 tr=$3 label=$4
	dir="$work/$label-$tr"
	mkdir -p "$dir"
	"$server" serve "$tr" "$protocol" "$work/server" >"$dir/server.out" 2>"$dir/server.err" &
	server_pid=$!
	while ! grep -q '^listening' "$dir/server.out" 2>/dev/null; do
		if ! kill -0 "$server_pid" 2>/dev/null; then
			cat "$dir/server.err" >&2
			printf 'FAIL %s over %s: the server did not start\n' "$label" "$tr" >&2
			exit 1
		fi
		sleep 0.1
	done
	address=$(sed -n 's/^listening //p' "$dir/server.out")
	if ! "$client" client "$tr" "$address" "$protocol" "$work/client" >"$dir/client.out" 2>"$dir/client.err"; then
		kill "$server_pid" 2>/dev/null || true
		cat "$dir/client.out" "$dir/client.err" "$dir/server.err" >&2
		printf 'FAIL %s over %s: client\n' "$label" "$tr" >&2
		exit 1
	fi
	wait "$server_pid"
	grep -q '^echo_ack ok' "$dir/client.out"
	grep -q '^prediction ok' "$dir/client.out"
	if [ "$tr" = quic ]; then
		grep -q '^roaming ok' "$dir/client.out"
	fi
	grep -q '^client ok' "$dir/client.out"
	grep -q '^served ok' "$dir/server.out"
	printf 'ok   %-24s %s\n' "$label" "$tr"
}

for tr in tcp quic; do
	run "$work/go-ptypeer" "$rust_peer" "$tr" go-server-rust-client
	run "$rust_peer" "$work/go-ptypeer" "$tr" rust-server-go-client
	run "$rust_peer" "$rust_peer" "$tr" rust-server-rust-client
	run "$work/go-ptypeer" "$work/go-ptypeer" "$tr" go-server-go-client
done
printf 'predictive echo and roaming interop against noiseshell_go %s: all passed\n' \
	"$(git -C "$go_repo" rev-parse HEAD)"
