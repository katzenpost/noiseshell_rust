// The Go reference encodings of agent requests and responses, and which
// malformed messages Go's agent decoder accepts, as JSON. It is a test in
// package agent, since the message types are unexported:
// interop/vectors.sh copies it into a noiseshell_go checkout's agent/
// directory and runs it there with RUST_AGENT_VECTORS set to the output
// path; the output is testdata/agent_vectors.json.
package agent

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"testing"
)

type rustVector struct {
	Name string `json:"name"`
	Hex  string `json:"hex"`
}

type rustDecodeCase struct {
	Name     string `json:"name"`
	Hex      string `json:"hex"`
	Response bool   `json:"response"`
	Accepted bool   `json:"accepted"`
}

type rustVectors struct {
	Requests  []rustVector     `json:"requests"`
	Responses []rustVector     `json:"responses"`
	Decode    []rustDecodeCase `json:"decode"`
}

// rustBytes is n bytes counting up from start.
func rustBytes(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func TestRustAgentVectors(t *testing.T) {
	out := os.Getenv("RUST_AGENT_VECTORS")
	if out == "" {
		t.Skip("RUST_AGENT_VECTORS is not set")
	}
	const (
		fp = "BLAKE2b:UOc9CuxhvPMgUTRtNvTFAiSjFvCJs7loTPhPmr657tw"
		xx = "Noise_XX_x25519_ChaChaPoly_BLAKE2b"
	)
	binding := Binding{ProtocolHash: rustBytes(0x10, 32), PeerStatic: rustBytes(0x40, 32)}
	requests := []struct {
		name string
		r    request
	}{
		{"list", request{Op: opList}},
		{"add", request{Op: opAdd, Kind: "nike", Scheme: "x25519", Private: rustBytes(1, 32)}},
		{"add_constrained", request{Op: opAdd, Kind: "kem", Scheme: "MLKEM768-X25519", Comment: "me@host",
			Private: rustBytes(1, 64), Constraints: Constraints{Hosts: []string{"a.example:22", xx}, Confirm: true, LifetimeSeconds: 3600}}},
		{"add_confirm_only", request{Op: opAdd, Kind: "nike", Scheme: "x25519", Private: rustBytes(1, 32), Constraints: Constraints{Confirm: true}}},
		{"add_longest_lifetime", request{Op: opAdd, Kind: "nike", Scheme: "x25519", Private: rustBytes(1, 32), Constraints: Constraints{LifetimeSeconds: math.MaxUint32}}},
		{"remove", request{Op: opRemove, Fingerprint: fp}},
		{"remove_all", request{Op: opRemoveAll}},
		{"lock", request{Op: opLock, Passphrase: []byte("hunter2")}},
		{"unlock", request{Op: opUnlock, Passphrase: []byte("hunter2")}},
		{"dh", request{Op: opDH, Fingerprint: fp, Peer: rustBytes(0x80, 32), Dest: "h.example:22"}},
		{"dh_bound", request{Op: opDH, Fingerprint: fp, Peer: rustBytes(0x80, 32), Dest: "h.example:22", Binding: binding}},
		{"dh_full_binding", request{Op: opDH, Fingerprint: fp, Peer: rustBytes(0x80, 56), Binding: Binding{
			ProtocolHash: rustBytes(0x10, 32), PeerStatic: rustBytes(0x40, 56), HandshakeHash: rustBytes(0x70, 64)}}},
		{"decapsulate", request{Op: opDecap, Fingerprint: fp, Ciphertext: rustBytes(0, 1120), Dest: "[::1]:7447", Binding: binding}},
		{"decapsulate_large", request{Op: opDecap, Fingerprint: fp, Ciphertext: rustBytes(0, 70000)}},
	}
	responses := []struct {
		name string
		r    response
	}{
		{"ok", response{OK: true}},
		{"error", response{Err: "agent: locked"}},
		{"failed_empty", response{}},
		{"secret", response{OK: true, Secret: rustBytes(0x20, 32)}},
		{"secret_64", response{OK: true, Secret: rustBytes(0x20, 64)}},
		{"list", response{OK: true, Identities: []IdentityInfo{
			{Fingerprint: fp, Scheme: "x25519", Kind: "nike", Public: rustBytes(0x30, 32)},
			{Fingerprint: "BLAKE2b:other", Scheme: "MLKEM768-X25519", Kind: "kem", Comment: "me@host", Public: rustBytes(0, 1216)},
		}}},
		{"list_empty_public", response{OK: true, Identities: []IdentityInfo{{Fingerprint: fp, Scheme: "x25519", Kind: "nike", Public: []byte{}}}}},
	}

	var v rustVectors
	for _, r := range requests {
		b, err := encMode.Marshal(&r.r)
		if err != nil {
			t.Fatal(err)
		}
		v.Requests = append(v.Requests, rustVector{r.name, hex.EncodeToString(b)})
	}
	for _, r := range responses {
		b, err := encMode.Marshal(&r.r)
		if err != nil {
			t.Fatal(err)
		}
		v.Responses = append(v.Responses, rustVector{r.name, hex.EncodeToString(b)})
	}

	// Messages built by hand or from generic maps, and whether Go's agent
	// decoder accepts them.
	enc := func(x any) []byte {
		b, err := encMode.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	hosts := func(n int) []string {
		h := make([]string, n)
		for i := range h {
			h[i] = "h.example:22"
		}
		return h
	}
	decodeCases := []struct {
		name     string
		b        []byte
		response bool
	}{
		{"empty_map", []byte{0xa0}, false},
		{"lifetime_overflow", enc(map[int]any{0: opAdd, 10: map[int]any{2: uint64(math.MaxUint32) + 1}}), false},
		{"lifetime_negative", enc(map[int]any{0: opAdd, 10: map[int]any{2: -1}}), false},
		{"op_256", enc(map[int]any{0: 256}), false},
		{"op_negative", enc(map[int]any{0: -1}), false},
		{"op_text", enc(map[int]any{0: "1"}), false},
		{"op_non_shortest", []byte{0xa1, 0x00, 0x18, 0x01}, false},
		{"unknown_field", enc(map[int]any{0: opList, 12: 1}), false},
		{"text_key", enc(map[string]any{"0": 1}), false},
		{"null_fields", enc(map[int]any{0: opDH, 1: nil, 6: nil, 9: nil, 10: nil}), false},
		{"null_binding_field", enc(map[int]any{0: opDH, 9: map[int]any{0: nil}}), false},
		{"binding_unknown_field", enc(map[int]any{0: opDH, 9: map[int]any{3: []byte{1}}}), false},
		{"binding_not_map", enc(map[int]any{0: opDH, 9: []byte{1}}), false},
		{"private_as_text", enc(map[int]any{0: opAdd, 5: "secret"}), false},
		{"fingerprint_as_bytes", enc(map[int]any{0: opRemove, 1: []byte("fp")}), false},
		{"peer_as_array", enc(map[int]any{0: opDH, 6: []int{1, 2, 3}}), false},
		{"hosts_as_text", enc(map[int]any{0: opAdd, 10: map[int]any{0: "h.example:22"}}), false},
		{"hosts_256", enc(map[int]any{0: opAdd, 10: map[int]any{0: hosts(256)}}), false},
		{"hosts_257", enc(map[int]any{0: opAdd, 10: map[int]any{0: hosts(257)}}), false},
		{"host_not_text", enc(map[int]any{0: opAdd, 10: map[int]any{0: []any{1}}}), false},
		{"confirm_as_int", enc(map[int]any{0: opAdd, 10: map[int]any{1: 1}}), false},
		{"duplicate_key", []byte{0xa2, 0x00, 0x01, 0x00, 0x01}, false},
		{"indefinite_map", []byte{0xbf, 0x00, 0x01, 0xff}, false},
		{"tagged", []byte{0xc1, 0xa1, 0x00, 0x01}, false},
		{"trailing_bytes", []byte{0xa1, 0x00, 0x01, 0x00}, false},
		{"not_a_map", []byte{0x01}, false},
		{"null_message", []byte{0xf6}, false},
		{"response_null_message", []byte{0xf6}, true},
		{"float_op", []byte{0xa1, 0x00, 0xf9, 0x3c, 0x00}, false},
		{"invalid_utf8", []byte{0xa2, 0x00, 0x03, 0x01, 0x62, 0xc3, 0x28}, false},
		{"deep_nesting", bytes.Repeat([]byte{0x81}, 9), false},
		{"response_unknown_field", enc(map[int]any{0: true, 4: 1}), true},
		{"response_ok_as_int", enc(map[int]any{0: 1}), true},
		{"response_null_identities", enc(map[int]any{0: true, 3: nil}), true},
		{"response_identity_unknown_field", enc(map[int]any{0: true, 3: []any{map[int]any{5: 1}}}), true},
		{"response_identity_null_public", enc(map[int]any{0: true, 3: []any{map[int]any{0: "f", 4: nil}}}), true},
		{"response_secret_as_text", enc(map[int]any{0: true, 2: "s"}), true},
	}
	for _, c := range decodeCases {
		var err error
		if c.response {
			var r response
			err = decMode.Unmarshal(c.b, &r)
		} else {
			var r request
			err = decMode.Unmarshal(c.b, &r)
		}
		v.Decode = append(v.Decode, rustDecodeCase{c.name, hex.EncodeToString(c.b), c.response, err == nil})
	}

	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
