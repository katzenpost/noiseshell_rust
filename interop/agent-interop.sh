#!/bin/sh
# Checks noisesh-agent against the Go implementation over the agent
# socket: the wire vectors in testdata/agent_vectors.json, then live
# sessions in all four pairings of agent and client (Go and Rust), and each
# implementation's noisesh-agent CLI managing the other's agent.
#
# Usage: interop/agent-interop.sh <noiseshell_go checkout>
#
# The checkout must have the agent package (testdata/README.md names the
# pinned commit). interop/go/agentvectors is copied into its agent/
# directory and interop/go/agentclient into cmd/rust-interop-agentclient;
# use a scratch checkout.
set -eu

go_repo=$(cd "$1" && pwd)
rust_repo=$(cd "$(dirname "$0")/.." && pwd)
# Socket paths are limited to about 100 bytes, so the work directory is
# kept short.
work=$(mktemp -d /tmp/nsa.XXXXXX)
trap 'kill $(cat "$work"/*.pid 2>/dev/null) 2>/dev/null || true; rm -r -- "$work"' EXIT

cp "$rust_repo/interop/go/agentvectors/rust_vectors_test.go" "$go_repo/agent/"
(cd "$go_repo" && RUST_AGENT_VECTORS="$work/agent_vectors.json" go test ./agent -run TestRustAgentVectors -count=1 >/dev/null)
cmp "$work/agent_vectors.json" "$rust_repo/testdata/agent_vectors.json"
printf 'ok   testdata/agent_vectors.json matches noiseshell_go at %s\n' "$(git -C "$go_repo" rev-parse HEAD)"

mkdir -p "$go_repo/cmd/rust-interop-agentclient"
cp "$rust_repo/interop/go/agentclient/main.go" "$go_repo/cmd/rust-interop-agentclient/"
(cd "$go_repo" && go build -o "$work/go-agent" ./cmd/noisesh-agent && go build -o "$work/go-client" ./cmd/rust-interop-agentclient)
(cd "$rust_repo" && cargo build --quiet --bin noisesh-agent --bin noisesh-keygen --example agent_client)
rust_agent="$rust_repo/target/debug/noisesh-agent"
rust_client="$rust_repo/target/debug/examples/agent_client"
keygen="$rust_repo/target/debug/noisesh-keygen"
go_agent="$work/go-agent"
go_client="$work/go-client"

"$keygen" key new --kind nike --scheme x25519 --out "$work/nike" --comment "nike@interop" \
	--no-passphrase --kdf-memory 1024 --kdf-time 1 >/dev/null
"$keygen" key new --kind kem --scheme MLKEM768-X25519 --out "$work/kem" \
	--no-passphrase --kdf-memory 1024 --kdf-time 1 >/dev/null

impl() {
	case $1 in
	go) printf '%s' "$2" | sed "s|^|$work/go-|" ;;
	rust) if [ "$2" = agent ]; then printf '%s' "$rust_agent"; else printf '%s' "$rust_client"; fi ;;
	esac
}

# start_agent <impl> <socket>: runs <impl>'s noisesh-agent -D until stopped.
start_agent() {
	NOISESH_AUTH_SOCK=$2 "$(impl "$1" agent)" -D >"$work/$1-agent.out" 2>"$work/$1-agent.log" &
	echo $! >"$work/$1-agent.pid"
	tries=0
	while [ ! -S "$2" ]; do
		tries=$((tries + 1))
		if [ $tries -gt 100 ]; then
			printf 'FAIL %s agent did not start\n' "$1" >&2
			cat "$work/$1-agent.log" >&2
			exit 1
		fi
		sleep 0.1
	done
}

# stop_agent <impl> <socket>: SIGTERM, and the socket and lock file go.
stop_agent() {
	pid=$(cat "$work/$1-agent.pid")
	kill -TERM "$pid"
	wait "$pid"
	rm "$work/$1-agent.pid"
	if [ -e "$2" ] || [ -e "$2.lock" ]; then
		printf 'FAIL %s agent left its socket or lock file\n' "$1" >&2
		exit 1
	fi
}

# session <agent impl> <client impl>
session() {
	sock="$work/$1-$2.sock"
	start_agent "$1" "$sock"
	if ! "$(impl "$2" client)" "$sock" "$work/nike" "$work/kem" >"$work/client.out" 2>&1; then
		cat "$work/client.out" >&2
		printf 'FAIL %s client against %s agent\n' "$2" "$1" >&2
		exit 1
	fi
	grep -q '^client ok$' "$work/client.out"
	stop_agent "$1" "$sock"
	printf 'ok   %-4s client, %-4s agent\n' "$2" "$1"
}

for agent in go rust; do
	for client in go rust; do
		session "$agent" "$client"
	done
done

same() {
	if [ "$2" != "$3" ]; then
		printf 'FAIL %s\n  want: %s\n  got:  %s\n' "$1" "$2" "$3" >&2
		exit 1
	fi
}

# cli <agent impl> <cli impl>: the CLI of one implementation adds, lists
# and removes keys in the other's agent; both CLIs list the same.
cli() {
	sock="$work/cli-$1-$2.sock"
	start_agent "$1" "$sock"
	export NOISESH_AUTH_SOCK="$sock"
	ctl=$(impl "$2" agent)
	other=$(impl "$1" agent)
	nike_fp=$("$keygen" key fingerprint "$work/nike" | cut -d' ' -f1)
	kem_fp=$("$keygen" key fingerprint "$work/kem" | cut -d' ' -f1)
	same "$2 add" "added $nike_fp x25519" "$("$ctl" add "$work/nike" --host allowed.example:22 --lifetime 1h)"
	same "$2 add" "added $kem_fp MLKEM768-X25519" "$("$ctl" add "$work/kem" --confirm)"
	listed=$("$ctl" list | sort)
	same "$2 list" "$(printf '%s\n%s' "$kem_fp MLKEM768-X25519" "$nike_fp x25519 nike@interop" | sort)" "$listed"
	same "$1 list" "$listed" "$("$other" list | sort)"
	if "$ctl" add "$work/nike" --host a.example:22 --host A.example:022 2>"$work/err"; then
		printf 'FAIL %s agent took repeated hosts\n' "$1" >&2
		exit 1
	fi
	grep -q 'name the same destination' "$work/err"
	"$ctl" remove "$work/nike.pub"
	same "$2 remove" "$kem_fp MLKEM768-X25519" "$("$ctl" list)"
	"$ctl" remove "$kem_fp"
	same "$2 list" "the agent has no identities" "$("$ctl" list)"
	"$ctl" add "$work/kem" >/dev/null
	"$ctl" remove-all
	same "$1 list" "the agent has no identities" "$("$other" list)"
	unset NOISESH_AUTH_SOCK
	stop_agent "$1" "$sock"
	printf 'ok   %-4s noisesh-agent CLI, %-4s agent\n' "$2" "$1"
}

cli go rust
cli rust go

# kill <agent impl> <cli impl>: one implementation's -k stops the other's
# daemonised agent after checking its pid on the socket.
kill_check() {
	run="$work/run-$1-$2"
	mkdir -m 0700 "$run"
	env=$(XDG_RUNTIME_DIR=$run "$(impl "$1" agent)")
	eval "$env" >/dev/null
	XDG_RUNTIME_DIR=$run "$(impl "$2" agent)" list >/dev/null
	eval "$(XDG_RUNTIME_DIR=$run "$(impl "$2" agent)" -k)" >/dev/null
	tries=0
	while [ -e "$run/noisesh/agent.sock" ]; do
		tries=$((tries + 1))
		if [ $tries -gt 100 ]; then
			printf 'FAIL %s -k left the %s agent running\n' "$2" "$1" >&2
			exit 1
		fi
		sleep 0.1
	done
	if [ -n "${NOISESH_AGENT_PID:-}" ]; then
		printf 'FAIL %s -k left NOISESH_AGENT_PID set\n' "$2" >&2
		exit 1
	fi
	printf 'ok   %-4s -k stops a daemonised %s agent\n' "$2" "$1"
}

kill_check go rust
kill_check rust go
printf 'agent interop: all passed\n'
