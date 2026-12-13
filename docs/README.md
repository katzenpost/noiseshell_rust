# Implementation notes

The specification is noiseshell_go's
[docs/spec/README.md](https://github.com/katzenpost/noiseshell_go/blob/phase1-protocol/docs/spec/README.md);
this crate implements its sections 1 to 4 and 7, and, from the spec on
noiseshell_go's
[`main`](https://github.com/katzenpost/noiseshell_go/blob/main/docs/spec/README.md),
section 12 (the agent) and the socket ownership rules of section 10.
Where the two implementations differ, the differences are below. None
changes a byte on the wire for inputs Go produces.

## Handshake

- nyquist (the Go Noise library) is not used: the Noise `CipherState`,
  `SymmetricState` and `HandshakeState` are in `src/noise/`, with the XX and
  pqXX token sequences of nyquist v0.0.13 (`pattern/pq_interactive.go`,
  `handshakestate_kem.go`). Ephemeral KEM keys are derived from a seed drawn
  from the handshake RNG, as nyquist does.
- KEM encapsulation draws from the handshake RNG too, so Rust pqXX
  transcripts are deterministic under a fixed RNG; Go's are not.
- hpqc Rust refuses an all-zero NIKE shared secret (a low-order peer key);
  hpqc Go returns it and nyquist mixes it in. A peer sending such a key
  fails the Rust handshake as a protocol mismatch.
- `Session::split_keys` exposes k1 and k2 directly; the Go implementation
  recovers them from nyquist with a cipher wrapper.

## Transport

- `CipherState::rekey` sets the nonce back to 0, as Go does and the spec
  says. Noise revision 34 section 4.2 leaves the nonce unchanged; the two
  ends agree either way.
- A peer's `credit` may raise the send window up to the window the peer
  announced. Go checks against its own window instead, which only differs
  when the two sides announce different windows.
- `open`, `request` and `ping` take a timeout where Go takes a context.

## Encodings

- Opaque `params` are re-encoded canonically on decode; Go keeps the bytes
  as received. For Go-encoded params the bytes are the same.
- Argon2id needs at least 8 KiB of memory per lane (RFC 9106). Go's argon2
  silently raises smaller values, so a Go key file with `m_kib < 8 * p` is
  refused here; neither CLI writes one with the defaults.
- Protocol files are written with TOML basic strings (`"..."`); Go writes
  literal strings (`'...'`). Both read both.

## Agent

- The wire encoding is Go's byte for byte (`testdata/agent_vectors.json`).
  The decoder accepts what Go's accepts but one thing: Go takes a CBOR
  array of small integers where a byte string belongs (a peer key, a
  ciphertext); this crate refuses it. Go's encoder never writes one.
- `list` returns identities oldest first. Go's agent keeps them in a map
  and lists them in map order, so clients must not rely on either order.
- The store's error texts, which reach the client as the response's
  `err`, are Go's (`agent: locked`, `agent: no such key`, the constraint,
  confirm and unlock errors). Texts that carry a library's message, such
  as an unknown scheme or a malformed peer key, differ.
- A key's private side (the backend and the private bytes, `mlock`ed best
  effort like Go's) lives in types that wipe themselves on drop. Removing,
  replacing or expiring a key drops it under the identity's key lock,
  which operations hold shared while they use the key, so a remove still
  waits for the operations in flight, as Go's does with its per-identity
  lock and `Wiper`. hpqc's expanded private keys are not `mlock`ed, as in
  Go.
- `Combine` and `NIKEAsKEM` (the seams for keeping a hybrid key's legs in
  different holders) are not ported: nothing uses them before hardware
  token backends exist, and hpqc Rust's NIKE-adapter PRF is not public.
- Daemonising re-executes the binary with a hidden `--report-ready` flag:
  the child starts its own session (`setsid`) and reports on its standard
  output, which it then points at /dev/null. Go's child gets the session
  from its parent and reports on an extra descriptor (`--ready-fd 3`).
  Both flags are private to one implementation's parent and child.
- Peer credentials on BSDs other than FreeBSD and macOS come from
  `getpeereid`, so the uid check works there but `-k` (which needs the
  pid) does not; Go refuses every peer on those systems.
- Connecting to the agent has no 2 s timeout: a unix socket connect does
  not wait on a network, and the agent accepts continuously.
- `--lifetime` takes Go's duration syntax; its error messages show the
  argument as given rather than Go's normalised duration.
- Log lines have the keys of Go's `log/slog` text handler; the time is UTC
  with milliseconds rather than local time.

## Internals

The internals follow Rust rather than the Go code's structure; only the
wire and on-disk behaviour and the test vectors are shared. The in-band
mux's protocol logic is a sans-I/O state machine (`mux::inband::state`):
frame-sequence vectors for channels and sessions, as noiseshell_go adds
them to its testdata, can be fed to it directly. All calls into libc are
in `src/sys.rs`, each behind a safe wrapper with its justification.
