#!/bin/sh
# Checks that key files and protocol files move between the Go and the Rust
# noisesh-keygen in both directions.
#
# Usage: interop/keyfile-interop.sh <noiseshell_go checkout>
#
# For each scheme, a key written by one implementation must give the same
# public key PEM and fingerprint in both, must be decrypted and re-encrypted
# by the other's `key passwd`, and must still be readable by the first
# afterwards. Protocol files written by one must show the same protocol
# string in the other.
set -eu

go_repo=$(cd "$1" && pwd)
rust_repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT

(cd "$go_repo" && go build -o "$work/go-keygen" ./cmd/noisesh-keygen)
(cd "$rust_repo" && cargo build --quiet --bin noisesh-keygen)
go_keygen="$work/go-keygen"
rust_keygen="$rust_repo/target/debug/noisesh-keygen"

printf 'first passphrase\n' >"$work/first"
printf 'second passphrase\n' >"$work/second"

keygen() {
	implementation=$1
	shift
	if [ "$implementation" = go ]; then
		"$go_keygen" "$@"
	else
		"$rust_keygen" "$@"
	fi
}

same() {
	if [ "$2" != "$3" ]; then
		printf 'FAIL %s\n  go:   %s\n  rust: %s\n' "$1" "$2" "$3" >&2
		exit 1
	fi
}

# key_round_trip <writer> <reader> <kind> <scheme>
key_round_trip() {
	writer=$1 reader=$2 kind=$3 scheme=$4
	key="$work/$writer-$kind-$scheme"
	keygen "$writer" key new --kind "$kind" --scheme "$scheme" --out "$key" \
		--passphrase-file "$work/first" --comment "from $writer" \
		--kdf-memory 1024 --kdf-time 1 >/dev/null

	same "$scheme key pub" "$(keygen go key pub "$key")" "$(keygen rust key pub "$key")"
	same "$scheme fingerprint" "$(keygen go key fingerprint "$key")" "$(keygen rust key fingerprint "$key")"
	same "$scheme public key fingerprint" \
		"$(keygen go key fingerprint "$key.pub")" "$(keygen rust key fingerprint "$key.pub")"
	before=$(keygen go key fingerprint "$key")

	# The reader decrypts the writer's file and re-encrypts it, then the
	# writer decrypts the reader's.
	keygen "$reader" key passwd "$key" --passphrase-file "$work/first" \
		--new-passphrase-file "$work/second" --kdf-memory 1024 --kdf-time 1 >/dev/null
	keygen "$writer" key passwd "$key" --passphrase-file "$work/second" \
		--new-passphrase-file "$work/first" --kdf-memory 1024 --kdf-time 1 >/dev/null
	same "$scheme fingerprint after passwd" "$before" "$(keygen rust key fingerprint "$key")"
	printf 'ok   %-4s key %-16s written by %-4s, re-encrypted by %s\n' \
		"$kind" "$scheme" "$writer" "$reader"
}

for scheme in x25519 x448; do
	key_round_trip rust go nike "$scheme"
	key_round_trip go rust nike "$scheme"
done
for scheme in x25519 MLKEM768-X25519 MLKEM1024-X448; do
	key_round_trip rust go kem "$scheme"
	key_round_trip go rust kem "$scheme"
done

# protocol_round_trip <writer> <name> <protocol subcommand and flags...>
protocol_round_trip() {
	writer=$1 name=$2
	shift 2
	file="$work/$writer-$name.toml"
	keygen "$writer" protocol "$@" --name "$name" --out "$file" >/dev/null
	same "protocol $*" "$(keygen go protocol show "$file")" "$(keygen rust protocol show "$file")"
	printf 'ok   protocol file written by %-4s: %s\n' "$writer" "$(keygen rust protocol show "$file")"
}

for writer in rust go; do
	protocol_round_trip "$writer" pq new --kind pqnoise --kem mlkem768-x25519
	protocol_round_trip "$writer" classic new --kind noise --nike x448 --cipher AESGCM --hash SHA512
	protocol_round_trip "$writer" imported import Noise_XX_x25519_AESGCM_SHA256
done
printf 'key file and protocol file interop: all passed\n'
