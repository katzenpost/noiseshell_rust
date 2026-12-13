#!/bin/sh
# Runs live sessions between the Go and the Rust implementation: a
# handshake (XX and pqXX), then an in-band mux exchange (3 MiB echoed both
# ways through credit windows, a request and reply, a ping). Both sides
# must report the same handshake hash. This covers pqXX, for which Go
# cannot yet produce deterministic transcript vectors.
#
# Usage: interop/session-interop.sh <noiseshell_go checkout>
#
# interop/go/peer is copied into the checkout (cmd/rust-interop-peer) and
# built there; use a scratch checkout.
set -eu

go_repo=$(cd "$1" && pwd)
rust_repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT

mkdir -p "$go_repo/cmd/rust-interop-peer"
cp "$rust_repo/interop/go/peer/main.go" "$go_repo/cmd/rust-interop-peer/"
(cd "$go_repo" && go build -o "$work/go-peer" ./cmd/rust-interop-peer)
(cd "$rust_repo" && cargo build --quiet --example interop_peer --bin noisesh-keygen)
rust_peer="$rust_repo/target/debug/examples/interop_peer"
keygen="$rust_repo/target/debug/noisesh-keygen"

# session <protocol string> <kind> <scheme> <go role> <rust role>
session() {
	protocol=$1 kind=$2 scheme=$3 go_role=$4 rust_role=$5
	"$keygen" key new --kind "$kind" --scheme "$scheme" --out "$work/go-$go_role-$kind-$scheme" \
		--no-passphrase --kdf-memory 1024 --kdf-time 1 >/dev/null
	"$keygen" key new --kind "$kind" --scheme "$scheme" --out "$work/rust-$rust_role-$kind-$scheme" \
		--no-passphrase --kdf-memory 1024 --kdf-time 1 >/dev/null

	# The previous peer's "listening" line must not be read as this one's.
	rm -f "$work/go.out"
	"$work/go-peer" "$go_role" "$protocol" "$work/go-$go_role-$kind-$scheme" >"$work/go.out" &
	go_pid=$!
	while ! grep -q '^listening' "$work/go.out" 2>/dev/null; do sleep 0.1; done
	address=$(sed -n 's/^listening //p' "$work/go.out")
	"$rust_peer" "$address" "$rust_role" "$protocol" "$work/rust-$rust_role-$kind-$scheme" >"$work/rust.out"
	wait "$go_pid"

	go_hash=$(sed -n 's/^handshake //p' "$work/go.out")
	rust_hash=$(sed -n 's/^handshake //p' "$work/rust.out")
	if [ -z "$go_hash" ] || [ "$go_hash" != "$rust_hash" ]; then
		printf 'FAIL %s: handshake hashes differ\n  go:   %s\n  rust: %s\n' "$protocol" "$go_hash" "$rust_hash" >&2
		exit 1
	fi
	grep -q '^session ok' "$work/go.out"
	grep -q '^session ok' "$work/rust.out"
	printf 'ok   %-48s go %-9s rust %s\n' "$protocol" "$go_role" "$rust_role"
}

for line in \
	"Noise_pqXX_MLKEM768-X25519_ChaChaPoly_BLAKE2b kem MLKEM768-X25519" \
	"Noise_pqXX_MLKEM1024-X448_AESGCM_SHA512 kem MLKEM1024-X448" \
	"Noise_pqXX_x25519_ChaChaPoly_BLAKE2s kem x25519" \
	"Noise_XX_x25519_ChaChaPoly_BLAKE2b nike x25519" \
	"Noise_XX_x448_AESGCM_SHA256 nike x448"; do
	set -- $line
	session "$1" "$2" "$3" initiator responder
	session "$1" "$2" "$3" responder initiator
done
printf 'handshake and mux session interop: all passed\n'
