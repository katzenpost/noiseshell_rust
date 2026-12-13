// The Go reference encodings of the privilege-separated server's role
// protocol, as JSON: each role message framed as ipc.Conn sends it, the
// session hand-off as writeHandoff writes it, the relay's frames as its
// framed connection writes them, and which malformed bodies Go's role
// decoder accepts. It is a test in package privsep, since the message type
// numbers are unexported: interop/privsep-interop.sh copies it into a
// noiseshell_go checkout's privsep/ directory and runs it there with
// RUST_PRIVSEP_VECTORS set to the output path; the output is
// testdata/privsep_vectors.json.
package privsep

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"

	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/privsep/ipc"
	"github.com/katzenpost/noiseshell_go/privsep/relay"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/transport"
)

type rustMessage struct {
	Name string `json:"name"`
	Type int    `json:"type"`
	Hex  string `json:"hex"`
}

type rustBytesVector struct {
	Name string `json:"name"`
	Hex  string `json:"hex"`
}

type rustDecodeCase struct {
	Name     string `json:"name"`
	Message  string `json:"message"`
	Hex      string `json:"hex"`
	Accepted bool   `json:"accepted"`
}

type rustPrivsepVectors struct {
	Messages []rustMessage     `json:"messages"`
	Handoffs []rustBytesVector `json:"handoffs"`
	Relay    []rustBytesVector `json:"relay"`
	Decode   []rustDecodeCase  `json:"decode"`
}

// rustBytes is n bytes counting up from start.
func rustBytes(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// rustRaw reads exactly n bytes, or fails the test.
func rustRaw(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRustPrivsepVectors(t *testing.T) {
	out := os.Getenv("RUST_PRIVSEP_VECTORS")
	if out == "" {
		t.Skip("RUST_PRIVSEP_VECTORS is not set")
	}
	xx := protocol.Instance{Name: "test", Kind: protocol.KindNoise, NIKE: "x25519", Cipher: "ChaChaPoly", Hash: "BLAKE2b"}
	pq := protocol.Instance{Name: "pq", Kind: protocol.KindPQNoise, KEM: "MLKEM768-X25519", Cipher: "ChaChaPoly", Hash: "BLAKE2b"}
	messages := []struct {
		name string
		t    ipc.Type
		body any
	}{
		{"config", tConfig, Config{Scheme: "x25519", Public: rustBytes(1, 32), Kind: "nike", Listeners: []ListenerSpec{
			{FD: 6, Transport: "tcp", Protocol: xx, Listen: "tcp:127.0.0.1:0"},
			{FD: 7, Transport: "quic", Protocol: pq, Framed: true, Listen: "127.0.0.1:0"},
		}}},
		{"config_socketless", tConfig, Config{Scheme: "x25519", Public: rustBytes(1, 32), Kind: "nike", Listeners: []ListenerSpec{
			{FD: NoFD, Transport: "pigeonhole", Protocol: xx, Listen: "label", Daemon: "/run/kpclientd.sock", StateDir: "/var/db/noisesh"},
		}}},
		{"authorize", tAuthorize, Authorize{User: "d", Scheme: "x25519", Key: rustBytes(0x40, 32)}},
		{"authorize_ok", tAuthorizeOK, nil},
		{"authorize_no", tAuthorizeNo, nil},
		{"sandbox_full", tSandboxStatus, SandboxStatus{Role: RoleKey, Mechanism: "capsicum", Mode: "full", Reason: "cap_getmode=1; path open refused"}},
		{"sandbox_partial", tSandboxStatus, SandboxStatus{Role: RoleTransport, Mechanism: "capsicum", Mode: "partial", Reason: "no capability mode for a datagram (UDP/QUIC) listener; descriptor rights limited", Partial: "quic"}},
		{"key_info", tKeyInfo, nil},
		{"key_info_reply", tKeyInfoReply, KeyInfoReply{Scheme: "MLKEM768-X25519", Public: rustBytes(0, 1216), Kind: "kem"}},
		{"key_dh", tKeyDH, KeyDH{Peer: rustBytes(0x80, 32)}},
		{"key_decap", tKeyDecap, KeyDecap{Ciphertext: rustBytes(0, 1120)}},
		{"key_result", tKeyResult, KeyResult{Secret: rustBytes(0x20, 32), OK: true}},
		{"key_result_failed", tKeyResult, KeyResult{OK: false, Err: "nike: low order point"}},
	}
	var v rustPrivsepVectors
	for _, m := range messages {
		a, child, err := ipc.Pair()
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Send(m.t, m.body); err != nil {
			t.Fatalf("%s: %v", m.name, err)
		}
		head := rustRaw(t, child, 4)
		n := int(head[0])<<24 | int(head[1])<<16 | int(head[2])<<8 | int(head[3])
		rest := rustRaw(t, child, n)
		v.Messages = append(v.Messages, rustMessage{Name: m.name, Type: int(m.t), Hex: hex.EncodeToString(append(head, rest...))})
		a.Close()
		child.Close()
	}

	handoffs := []struct {
		name string
		h    Handoff
	}{
		{"handoff_quic", Handoff{Material: noise.Material{Instance: xx, HandshakeHash: rustBytes(0x70, 64), PeerStatic: rustBytes(0x40, 32), K1: rustBytes(1, 32), K2: rustBytes(0x21, 32)}, RTTHint: int64(time.Millisecond), Framed: true}},
		{"handoff_tcp", Handoff{Material: noise.Material{Instance: pq, Initiator: true, HandshakeHash: rustBytes(0x70, 64), PeerStatic: rustBytes(0, 1216), K1: rustBytes(1, 32), K2: rustBytes(0x21, 32)}, RTTHint: int64(10 * time.Millisecond)}},
	}
	for _, h := range handoffs {
		w, r, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan []byte)
		go func() { b, _ := io.ReadAll(r); done <- b }()
		if err := writeHandoff(w, h.h); err != nil {
			t.Fatal(err)
		}
		w.Close()
		v.Handoffs = append(v.Handoffs, rustBytesVector{Name: h.name, Hex: hex.EncodeToString(<-done)})
		r.Close()
	}

	// The relay's frames, from its framed connection: control-stream data,
	// a session's open request, and the reset of a stream it gives up.
	a, b, err := ipc.RawPair()
	if err != nil {
		t.Fatal(err)
	}
	conn := relay.Conn(a, transport.Caps{}, true)
	mx := conn.(transport.Multiplexed)
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	v.Relay = append(v.Relay, rustBytesVector{Name: "control_data", Hex: hex.EncodeToString(rustRaw(t, b, 13+5))})
	ctx, cancel := context.WithCancel(context.Background())
	opened := make(chan error, 1)
	go func() { _, err := mx.OpenStream(ctx); opened <- err }()
	v.Relay = append(v.Relay, rustBytesVector{Name: "open_request", Hex: hex.EncodeToString(rustRaw(t, b, 13))})
	// The transport answers stream 4 for token 1, and opens stream 8.
	reply := []byte{0, 0, 0, 0, 0, 0, 0, 1, 5, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 4}
	if _, err := b.Write(reply); err != nil {
		t.Fatal(err)
	}
	if err := <-opened; err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte{0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	s, err := mx.AcceptStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(rustBytes(0, 3)); err != nil {
		t.Fatal(err)
	}
	v.Relay = append(v.Relay, rustBytesVector{Name: "stream_data", Hex: hex.EncodeToString(rustRaw(t, b, 13+3))})
	s.(interface{ CloseWrite() error }).CloseWrite()
	v.Relay = append(v.Relay, rustBytesVector{Name: "stream_fin", Hex: hex.EncodeToString(rustRaw(t, b, 13))})
	s.Close()
	v.Relay = append(v.Relay, rustBytesVector{Name: "stream_reset", Hex: hex.EncodeToString(rustRaw(t, b, 13))})
	cancel()
	conn.Close()
	b.Close()

	decodes := []struct {
		name, message, hex string
		into               any
	}{
		{"authorize", "authorize", "a30061640166783235353139025820" + hex.EncodeToString(rustBytes(0x40, 32)), &Authorize{}},
		{"authorize_unknown_key", "authorize", "a10361", &Authorize{}},
		{"authorize_text_key", "authorize", "a1617561", &Authorize{}},
		{"authorize_duplicate_key", "authorize", "a200610061", &Authorize{}},
		{"authorize_indefinite", "authorize", "bf0061ff", &Authorize{}},
		{"authorize_tagged", "authorize", "a100c16161", &Authorize{}},
		{"authorize_wrong_type", "authorize", "a10001", &Authorize{}},
		{"authorize_null_key", "authorize", "a102f6", &Authorize{}},
		{"authorize_empty", "authorize", "a0", &Authorize{}},
		{"key_result_null_secret", "key_result", "a200f601f4", &KeyResult{}},
		{"key_result_bool_as_int", "key_result", "a10101", &KeyResult{}},
		{"listener_negative_fd", "config", "a10381a10020", &Config{}},
		{"config_listeners_null", "config", "a103f6", &Config{}},
		{"sandbox_status_extra_key", "sandbox_status", "a10561", &SandboxStatus{}},
		{"instance_lower_case_name", "config", "a10381a102a1646e616d656474657374", &Config{}},
		{"instance_unknown_field", "config", "a10381a102a1634b65796161", &Config{}},
	}
	for _, d := range decodes {
		b, err := hex.DecodeString(d.hex)
		if err != nil {
			t.Fatalf("%s: %v", d.name, err)
		}
		v.Decode = append(v.Decode, rustDecodeCase{Name: d.name, Message: d.message, Hex: d.hex, Accepted: ipc.Decode(b, d.into) == nil})
	}

	j, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(j, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
