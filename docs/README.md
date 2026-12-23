# Implementation notes

The specification is noiseshell_go's
[docs/spec/README.md](https://github.com/katzenpost/noiseshell_go/blob/main/docs/spec/README.md);
this crate implements its sections 1 to 5, 7, 9 and 10 as noiseshell_go
has them at its phase 2 merge, and, from the spec on noiseshell_go's
`main`, section 11 (privilege separation: the role IPC, the session
relay, the sandbox reports and policy), section 12 (the agent), the
socket ownership rules of section 10, file mode (section 6, in the
library and in `noisesh file` and `noiseshd`), port forwarding (section
5.2), the fingerprint words and identicon, phase 5 (the coalescing rules
of 4.1, roaming in 4.2, `echo_ack`, predictive echo and output pacing in
5.1, and OSC 7577 resume reports), and, behind the `pigeonhole` feature,
section 13 as noiseshell_go's `main` has it since its pigeonhole service
rewrite (below). Where the two implementations differ, the differences
are below. None changes a byte on the wire for inputs Go produces.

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
## File mode

- Owner and group names come from `/etc/passwd` and `/etc/group`, as Go's
  `os/user` reads them without cgo; NSS sources (LDAP and the like) are not
  consulted. An id with no entry is sent as its decimal form, as in Go.
- A directory entry whose name is not UTF-8 fails `readdir` and `tree`
  with `invalid_filename`, and a symlink target that is not UTF-8 fails
  `readlinkat` with `invalid_parameter`. Go sends such names as invalid
  CBOR text, which its own client (and this one) refuses as a protocol
  violation, ending the channel. A local name that is not UTF-8 fails a
  put.
- `close` does not report the operating system's `close(2)` error; Go's
  does.
- The server owns the root directory it is given and closes it when it
  ends; Go's `Serve` leaves it to the caller. Go's debug log lines are not
  ported.
- Waiting calls take a `Cancel` (cancel flag, deadline, parent) where Go
  takes a context; a cancellable wait looks at it every 10 ms. Dropping a
  `Pending` abandons its request as a cancelled Go wait does: replies that
  still arrive are dropped.
- A file transfer keeps 64 requests in flight from one thread, awaiting
  the oldest first, where Go runs a goroutine per request; a tree transfer
  works on 16 files in 16 threads. A file's requests are the same as Go's, in the
  same order. `put_tree` lists the whole local tree before it
  uploads (Go uploads while it walks), so a tree deeper than 64 levels
  fails before anything is sent.
- The local side of a download is confined to the target directory as
  Go's `os.Root` confines it, using the server's beneath-constrained open:
  on macOS a symlink inside the target is not followed (`os.Root` follows
  one that stays inside). The up-to-date check uses `lstat`, so a symlink
  at the target name is replaced rather than followed; directory modes
  after `get_tree` are set through an `O_NOFOLLOW` open and `fchmod`
  instead of `Lstat` then `Chmod`.
- The hello's `attrs` is encoded as a byte string, as Go's `[]uint8` is
  (the spec's CDDL says an array); both are accepted on decode, as Go's
  decoder accepts both.
- Error messages carry the C library's errno text with a lower case first
  letter, which is Go's text for the common errors; the text of
  `bad_message` replies differs.

## Internals

The internals follow Rust rather than the Go code's structure; only the
wire and on-disk behaviour and the test vectors are shared. The in-band
mux's protocol logic is a sans-I/O state machine (`mux::inband::state`):
frame-sequence vectors for channels and sessions, as noiseshell_go adds
them to its testdata, can be fed to it directly. The file mode server is
also a state machine (`filemode::Server`: a request in, its replies out
through a sink), and `filemode::serve` is the loop around it. All calls
into libc are in `src/sys.rs`, each behind a safe wrapper with its
justification; file mode makes its system calls through `rustix`.

## Phase 2: transports, sessions, client and server

The reference is noiseshell_go at its phase 2 merge (`1bf206e`), which
`testdata/README.md` and CI pin. `tests/interop.rs` runs Go's end-to-end
scenarios with a Go noiseshd and the Rust noisesh and the other way
round, and both noisesh implementations as each other's connection
master. These differences remain; none is visible on the wire to a Go
peer.

### QUIC

- quinn with rustls replaces quic-go. The TLS crypto provider is ring
  (quinn compiles its rustls integration only with ring or aws-lc-rs).
  The tokio runtime quinn needs is confined to `transport::quic`; every
  call there blocks on it from the caller's thread.
- The throwaway server certificate is ed25519, DER built by hand
  (`transport::cert`); it is valid from a day before start, Go's from an
  hour before. The client accepts any certificate and checks the TLS 1.3
  handshake signature against it, which is what Go's
  `InsecureSkipVerify` does.
- UDP sockets ask for 7 MiB buffers, as quic-go does; quinn asks for
  none, and on FreeBSD's 42 KiB default a Classic McEliece handshake
  message is lost in drops.
- A dial gives up after 10 s of QUIC handshake (quic-go: 5 s without a
  packet).
- On the native mux, a channel record that does not decrypt or decode
  fails the connection, as the spec says. Go treats any read failure on a
  channel stream, this one included, as the stream ending.

### Multiplexers

- The in-band mux keeps its own sans-I/O state machine
  (`mux::inband::state`); Go phase 2 rewrote inbandmux over chanfsm. The
  frame sequences are checked against Go's `testdata/interop/channel.json`
  (`tests/channel_vectors.rs`). That replay found data after the peer's
  `eof` (and a second `eof` or `eor`) accepted here; they are protocol
  violations now, as in Go.
- The native mux drives channels through `chanfsm`, a port of Go's.
- The in-band mux rekeys on its byte budget only. Go phase 2 added the
  hourly time budget to both muxes; here only the native mux has it so
  far (the in-band sender is being reworked in the PR 1 review fixes).
- `open`, `request` and `accept` take timeouts where Go takes contexts;
  the session client waits up to 120 s for an answer.

### Sessions, client, server, master

- `sessionfsm` is a port of Go's; the session code around it uses
  threads and one event queue per session instead of goroutines and
  `select`.
- The PTY child is started with `setsid` and `TIOCSCTTY` in `pre_exec`
  (`sys::session_leader_on_spawn`); that, and duplicating the
  `--passphrase-fd` descriptor, are the new `unsafe` blocks, both in
  `src/sys.rs`. The connection master owns its socket through `unixsock`
  and checks peers with `sys::peer_cred`, as the agent does. rustix
  rather than nix for the rest: it was already a dependency, it wraps
  `TIOCSCTTY`, the pty calls, termios and `SCM_RIGHTS` safely, and on
  Linux it needs no libc.
- The connection master does not set the passed descriptors
  non-blocking: `O_NONBLOCK` belongs to the open file description, which
  the thin client and its terminal share. It reads the passed stdin
  through `poll` instead, so it can stop when the session ends.
- `--passphrase-fd` duplicates the descriptor and leaves it open; Go's
  noisesh closes it.
- Log lines follow slog's text format, with UTC timestamps.
- The current user is the `/etc/passwd` entry of the uid, else `$USER`,
  as Go's `os/user` does without cgo.
- `noisesh --help` prints the long description and the usage line;
  completions come from clap_complete (bash, zsh, fish, elvish,
  powershell), Go's from cobra.

## Phase 3: the privilege-separated server

`noiseshd` runs privilege-separated by default, as noiseshell_go's does:
a broker, a key role, a transport role and one session role per
connection, one binary re-executed with a hidden `--role`
(`src/privsep/`), and the key and transport roles confined
(`src/sandbox.rs`). The role protocol, the hand-off, the relay frames and
the sandbox policy are Go `main`'s (`46ae9989`), whose role messages
`testdata/privsep_vectors.json` checks byte for byte; the configuration
and the authorized files stay at the phase 3 merge's layout (`1e64107`,
XDG directories, a protocols directory, inline authorized keys), which
the live interop runs against. `noisesh` authenticates through
noisesh-agent as Go's does (`-o IdentityAgent`, the default socket, `-i`
matched by fingerprint, every operation bound to the protocol hash and
the known host key). These differences remain; none is visible to a
client.

- A role's descriptors are inherited at the numbers they have in the
  broker, which lists them on a hidden `--endowment` flag in the role's
  `FD_*` order; Go's `ExtraFiles` moves them to 3, 4, 5 and so on, and a
  `ListenerSpec`'s `FD` carries that number. The standard library can
  move descriptors only with `dup2` between fork and exec, which could
  land on the descriptor it reports exec errors on.
- noiseshd marks every descriptor it inherited above standard error
  close-on-exec at startup (`close_range` where the kernel has
  `CLOSE_RANGE_CLOEXEC`), so that no descriptor its own parent leaked
  reaches a role or a user's program: a leaked directory would let a
  confined role open files beneath it. Go's broker passes such
  descriptors on.
- Capsicum limits the log descriptor and standard error of a role (Go
  limits standard error, its log descriptor being a separate one), and a
  stream listener's own descriptor (Go limits a duplicate of it).
- An accepted TCP or unix socket is made blocking with `fcntl`: the
  standard library's `set_nonblocking` is an `ioctl`, which Go's socket
  rights do not allow. Go's runtime needs no such call.
- On Linux the sandbox ignores `SIGXFSZ` before it sets `RLIMIT_FSIZE`
  to 0, so that a role whose stderr the operator pointed at a file loses
  the log line (`EFBIG`) instead of being killed.
- The relay: the session side never sends `reset` when the native mux
  stops reading a stream (it drops what arrives instead, and the stream's
  FIN goes out as usual), because a reset racing the bytes the transport
  still has to forward would discard them; a `reset` that follows the
  peer's `fin` leaves the bytes the `fin` completed to be read. A stream
  leaves the relay's table once both its halves are dropped; Go's table
  only grows. The hand-off is decoded strictly (Go's `readHandoff` uses
  the default decoder).
- The broker watches its role processes by polling, and when several
  have exited at once names the one that did not exit cleanly (the key
  role exits 0 once the transport that talked to it is gone); Go names
  whichever `Wait` returns first. Exits are worded as Go words them
  (`exit status 1`, `signal: killed`).
- A session spawned by a root broker gets the account's groups from
  `/etc/group` and, as in Go, the account's login shell from getent(1),
  dscl(1) on macOS or `/etc/passwd`, never the broker's `$SHELL`
  (`/bin/sh`, with a warning, when the lookup fails).
- The session role gets Go's file mode and forwarding flags
  (`--file-root`, `--file-read-only`, `--file-allow`, `--file-deny`,
  `--forward-local`, `--forward-remote`, `--forward-gateway-ports`) and
  serves file channels, `direct_tcp` and the forwarding global requests
  with the account's authority, as Go's does. A listener without a
  socket (`NO_FD`, the pigeonhole transport) is opened by the transport
  role itself, as in Go (see the pigeonhole section).
- On macOS the role reports `no sandbox mechanism on macos` (Go:
  `darwin`).
- Go's `TestCTIDHThroughSandboxedTransport` uses the CTIDH512-X25519 KEM,
  which hpqc Rust does not have; `tests/privsep.rs` runs the `ctidh1024`
  NIKE through the sandboxed transport instead.
- The `refused` frame and `Pending::refuse` came with Go's phase 3 too
  (a refused client is told so before the connection closes, and
  `noisesh` prints `authentication refused by <host>`), as did the
  authorizers' StrictModes check and the per-account authorized files of
  a root broker (`/etc/noisesh/authorized.d/<user>.toml`, else
  `~/.config/noisesh/authorized.toml`). The client side of the phase 3
  handshake change, deciding the host key before message 3, is not
  ported yet.

## Phase 4: forwarding and file mode

The forwarding and file mode CLI interop runs against noiseshell_go's
phase 4b merge (`b2a50cf`, `testdata/README.md`); the library's file mode
and the fingerprint rendering are checked against `main`. These
differences remain; none is visible on the wire to a Go peer.

### Global requests

- `Mux::global` takes a timeout where Go's `Global` takes a context; a
  `tcpip_forward` waits up to 120 s for the server's answer.
- A `GlobalRequest` dropped unanswered answers `false`; Go leaves an
  unread request to the peer's context. Before this phase the Rust
  muxes answered every global request `false` and ignored replies; now a
  reply to a request never sent is a protocol violation, as in Go.

### Forwarding

- Every accepted connection, connect and bridge runs on threads of its
  own (Go: goroutines). `listen_local` returns when cancelled without
  waiting for the connections it already bridged; Go's waits for them.
- Listeners accept in `poll` on the socket and a wake pipe, so a cancel
  ends them on the BSDs, where closing a listening socket does not wake
  `accept`. A cancelled remote forward's socket is closed before the
  cancel is answered. Binding follows Go's `net.Listen`: `localhost` is
  its first IPv4 address, and `*`, `0.0.0.0` and `::` are one dual-stack
  socket (`IPV6_V6ONLY` off).
- The text after `connect failed: ` in a refusal is the operating
  system's error text (such as `Connection refused (os error 111)`), not Go's
  `net` error text; a SOCKS client only sees the reply code, which is
  the same. The connect timeout applies per resolved address; Go's
  covers the whole dial.
- A SOCKS5 domain name that is not UTF-8 is converted lossily; Go passes
  the bytes on. Neither resolves such a name.
- `transport::tcp::connect_tcp` (forwards and the tcp transport) now
  checks that a connect std reports done has a peer: under load FreeBSD
  can wake std's `poll` for a refused connect with no error pending, and
  `connect_timeout` returned a socket that never connected.

### File mode in the binaries

- The session role (the one process under `--no-privsep`) opens
  the `[file]` root per file channel with the account's authority, as
  Go's session role does, and refuses the channel with Go's message when
  it cannot.
- The connection master relays file channels (`KIND_FILE`) as Go's does
  at the pinned commit: one exit record, code 0 or the error, then the
  file protocol bytes; either side's end closes both.
- `ls` and `stat` show times in the local time zone through
  `localtime_r` (`sys::local_time`), so `TZ` and `/etc/localtime` as the
  C library reads them; Go's `time.Local` reads the same sources itself.
- Names, owners and link targets with control characters are quoted
  with Go's `strconv.Quote` escapes; other non-printable characters
  (format characters, unassigned code points) inside such a quoted name
  are kept, where Go escapes them too.
- `noisesh file --help` prints the long description and the usage line;
  Go's comes from cobra, with flags and subcommands.

### Fingerprints

- `fingerprint` renders Go's words and identicon byte for byte
  (`testdata/fingerprint_vectors.json`), and noisesh's host key prompt,
  `noisesh-keygen key fingerprint --visual` and `noiseshd fingerprint`
  show them as Go's do. Colour needs a terminal, `NO_COLOR` unset or
  empty and `TERM` other than `dumb`, as in Go.
- `noiseshd --config` is accepted before or after `fingerprint`; Go's
  `fingerprint` takes its own `--config`.

## Pigeonhole transport (experimental)

`transport::pigeonhole` is built only with `cargo build --features
pigeonhole` (Go: `-tags pigeonhole`). A default build compiles and links
none of it: `pigeonhole` is not in its registry, and naming it says which
feature builds it, as Go's registry names the tag. Cargo still fetches the
feature's git dependencies to resolve `Cargo.lock`.

The design is noiseshell_go's pigeonhole transport since its PR #55
(734bb3d on its `main`, spec section 13 there): noiseshd is
a Katzenpost pigeonhole service and noisesh its client, on
pigeonhole_protocols' service framework, layer 0 version 0, at e58c75e,
the commit the Go side pins (the Rust `pigeonservice` module, with its
thin client backend for kpclientd). A listener's address is
`pigeonhole:<service id>`; noisesh looks the service up in the service
directories and dials it through a voucher router; each connection is one
framework session, carrying `protocols::stream` boxes (a flags byte, bit 0
on the sender's last box, then data), with an end box on close within 60
s. `noiseshd pigeonhole id [--listener LABEL]` prints the address. The
`[[host]]` entry names only `daemon`; the `[[listener]]` names `daemon`
and `state_dir`, the service's key and database being in
`state_dir/<label>`. The transport Go had before (an operator-minted Contact Voucher, links
with numbered connections, `noiseshd pigeonhole voucher new|list|revoke`,
a host's `voucher_file` and `state_dir`) is not ported.

- Go-Rust interop over pigeonhole is untested: both sides build on the
  same framework version, box form, address and config, but no test has
  run the two against each other yet; noiseshell_go `main` now has the
  Go side to test against.
- The tokio runtime the framework needs is confined to
  `transport::pigeonhole` (one process-wide runtime, as for QUIC); every
  call blocks on it from the caller's thread and gives up when its `Ctx`
  (Go: context) ends. A send cut short goes on in the background, and the
  next send waits for it, so boxes stay in order.
- `noiseshd pigeonhole id` reads an existing service key without
  kpclientd; the first time it needs the listener's kpclientd, because the
  Rust framework makes its NIKE keys in the daemon. Go's makes the key
  locally. The key files (`service.private.pem`, `service.public.pem`,
  hpqc PEM) are the same in both; the framework databases are not, so a
  listener's directory moves between the implementations with its sessions
  lost (they do not outlive a restart either way).
- Every 64 boxes a connection sends, it lets the framework forget the
  boxes it sent before (the framework rewrites a session's sent boxes for a
  week, for a peer that is offline; a noisesh peer is online). Go's
  transport keeps the framework's retention.
- `daemon` takes Go's forms (`unix:path` or a path, `tcp:host:port`) and
  `@name` for a Linux abstract socket; a relative path is taken from the
  current directory.
- `Transport::dial`'s timeout does not bound a pigeonhole dial (minutes);
  the process's interrupt ends it, as Go's dial runs until its context
  ends. `set_timeout` bounds each read and write where Go sets a deadline.
- There are no pigeonhole test vectors: the box form is the framework's
  own (`protocols::stream::encode`), and the tests check the boxes the
  in-memory network stores.
- Testing: `cargo test --features pigeonhole` runs the transport tests
  (`tests/pigeonhole.rs`) and the whole session suite (`tests/session.rs`)
  over the framework's in-memory network with its own voucher routers and
  service directory (`pigeonservice::testkit`), and noisesh's dial and
  noiseshd's accept with an exec and a pty session. The binaries reach
  the mixnet only through a kpclientd, and the framework's out-of-process
  sim (`transport::remote`) serves no routers or directories, so the
  binaries themselves are not run over the sim. `tests/pigeonhole_live.rs`
  is Go's `TestLiveKPClientd`: set `NOISESH_TEST_KPCLIENTD` to a running
  kpclientd's socket on a mixnet whose service nodes run katzenpost's
  `voucher-router` and `service-directory` plugins, and run `cargo test
  --features pigeonhole --test pigeonhole_live -- --nocapture` (many
  minutes). thin_client's `check-live.sh` shows how to build and start a
  kpclientd for a public network; Go's `NOISESH_TEST_LOCALNET` harness
  builds katzenpost's Go localnet in process and is not ported.
- Under privilege separation a pigeonhole listener has no socket for the
  broker to hand over (`NO_FD`): the transport role opens it itself,
  before it confines itself, as Go's does. As in Go it needs `sandbox =
  "best-effort"`: the service keeps writing its database, which
  capability mode and Linux's `RLIMIT_FSIZE` of 0 forbid.

## Phase 5: predictive echo, roaming, output pacing

The reference is noiseshell_go `main` (`46ae998`), which
`testdata/README.md` and CI pin for the wire vectors and for
`interop/predict-interop.sh`. That script runs library peers
(`interop/go/ptypeer`, `examples/pty_peer.rs`) built in the Go checkout
rather than the Go binaries, which on `main` read `~/.noisesh` where this
crate's still use the XDG layout. These differences remain; none is
visible on the wire to a Go peer.

### Coalescing and pacing

- The in-band coalescer is Go's (a control queue drained first, then
  `session` channels, then the rest, each class in rotation, a bulk frame
  never more than one record late, control frames flushing at once). Two
  things are kept from this crate's sender: a rekey that came due without
  room in a record is owed a frame slot in the next, and a frame larger
  than a record leaves alone (Go's builder would leave it queued). An
  `open_err` rejecting a peer's open goes on the control queue (Go: the
  rejected channel's queue; nothing else of that channel is ever sent).
  Go's cap on unread control replies (its PR 46) is not ported.
- On the native mux a run of `data`, `stderr` and `echo_ack` frames
  queued behind each other leaves in one record; Go sends a record per
  frame. Records of several frames are what the spec defines and what
  both readers take; without it an acknowledgement per keystroke cost a
  QUIC write each.
- `tests/pacing.rs` is Go's pacing test without its heap check: the tests
  share the process here. The bound on what arrives after the signal is
  the check that output was paced.

### Screen model and prediction

- The escape-sequence parser is a port of charmbracelet/x/ansi v0.11.6's
  (the one Go's `term.Screen` and engine use), table and all, so both
  split a byte stream alike, C1 controls and UTF-8 included. String
  sequences (OSC, DCS, SOS, PM, APC) are consumed without keeping their
  data, which nothing reads.
- Character widths come from unicode-width; Go uses go-runewidth. They
  disagree on a few emoji and ambiguous-width characters, and go-runewidth
  makes ambiguous characters wide in an East Asian locale; here they are
  always narrow. Only the client's model and its predictions see widths.
- A wide character printed on a one-column screen is dropped (Go's model
  indexes past the row).
- The engine's clock is `Instant`; a prediction never timed counts as
  pending for ever, as Go's zero time does.
- The heartbeat pings in a thread of its own and folds the round trip in
  on its next tick, at most 50 ms later.
- A server that refuses a `pty` request carrying `echo_ack` (one from
  before phase 5, whose strict decoder rejects the unknown key) is asked
  again without it, and the session predicts nothing (mode `never`,
  banner and roaming kept). Go asks once.
- A thin client's `--predict` mode travels in the master request's key 3,
  as Go's; an unknown mode predicts nothing.

### Roaming

- quinn has no path API like quic-go's `AddPath`, `Probe` and `Switch`.
  `quic::Migrator` rebinds the dialing endpoint to a fresh UDP socket:
  quinn sends from it at once, with a new connection id and a ping, the
  server validates the new path, and the migration is done when a packet
  arrives on the new socket. If none does within the timeout the endpoint
  goes back to its old socket. While it waits all traffic uses the new
  socket, where quic-go keeps sending on the old path until the probe
  succeeds. quinn drops the old socket once a packet arrives on the new
  one; Go keeps every old path's socket until the connection closes.
- Only a dialed connection has a migrator (`conn::Client::migrator`), as
  only a client migrates in Go.
- A failed migration needs no spare socket. quic-go registers the
  connection on the probing socket, so Go keeps a failed try's socket and
  reuses it on the next; here the endpoint goes back to its old socket and
  the probing one closes, which leaves the connection as it was.

### Outages and timeouts

From noiseshell_go's PR 60 (long outages), PR 64 (no route) and its 30 s
handshake timeout, with the same `idle_timeout` key on a `[[listener]]`
and a `[[host]]`, the same syntax (a Go duration such as `"90m"` or
`"720h"`, or whole days such as `"30d"`), the same default and limit of a
year, and the same banner text on TCP.

- quinn accepts an idle timeout of up to 2^62 - 1 ms; a year is kept as
  the limit, as Go's (quic-go overflows at about 292 years), and a value
  above it is refused when the transport is built.
- quinn has no handshake idle timeout. `quic::HANDSHAKE_TIMEOUT`, 30 s as
  Go's quic-go `HandshakeIdleTimeout`, bounds the whole QUIC handshake
  instead, on the client's dial and on each handshake a listener accepts.
- quinn-udp counts every failed send but `WouldBlock` as a lost datagram.
  Go counts only the no-route errors (`EHOSTUNREACH`, `ENETUNREACH`,
  `ENETDOWN`, `EADDRNOTAVAIL`) as loss and ends the connection on any
  other; here those others are loss too. As in Go, a dial whose handshake
  sends fail with a no-route error fails at once with that error, rather
  than after the handshake timeout.

### OSC 7577

- The terminal's `OSC7577_TOKEN` stays in noisesh's environment: removing
  it takes `unsafe` in Rust 2024, which this crate keeps to `src/sys.rs`
  for system calls. It is never passed on: `-o SendEnv` skips it, and
  noisesh starts no other programs.
