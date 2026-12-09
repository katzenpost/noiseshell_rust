# Implementation notes

The specification is noiseshell_go's
[docs/spec/README.md](https://github.com/katzenpost/noiseshell_go/blob/phase1-protocol/docs/spec/README.md);
this crate implements its sections 1 to 4 and 7. Where the two
implementations differ, the differences are below. None changes a byte on
the wire for inputs Go produces.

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

## Internals

The internals follow Rust rather than the Go code's structure; only the
wire and on-disk behaviour and the test vectors are shared. The in-band
mux's protocol logic is a sans-I/O state machine (`mux::inband::state`):
frame-sequence vectors for channels and sessions, as noiseshell_go adds
them to its testdata, can be fed to it directly.
