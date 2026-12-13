// Command agentclient drives a noisesh agent (the Go or the Rust one)
// through Go's agent.Client: add with constraints, list, bound DH and
// decapsulation checked against the result computed here, a refused
// destination, lock and unlock, remove and remove-all. It prints
// "client ok" when every step behaved as specified.
// interop/agent-interop.sh copies it into a noiseshell_go checkout
// (cmd/rust-interop-agentclient) and builds it there; examples/agent_client.rs
// is the same scenario in Rust.
//
// Usage: agentclient <socket> <nike key file> <kem key file>
package main

import (
	"bytes"
	"fmt"
	"os"

	"golang.org/x/crypto/blake2b"

	kemschemes "github.com/katzenpost/hpqc/kem/schemes"
	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/keyfile"
)

const (
	xx      = "Noise_XX_x25519_ChaChaPoly_BLAKE2b"
	allowed = "allowed.example:22"
	refused = "other.example:22"
)

func main() {
	if len(os.Args) != 4 {
		fail("usage: agentclient <socket> <nike key file> <kem key file>")
	}
	c, err := agent.Dial(os.Args[1])
	check(err)
	defer c.Close()
	nikeKey := load(os.Args[2])
	kemKey := load(os.Args[3])
	nikeFP := keyfile.Fingerprint(nikeKey.Scheme, nikeKey.Public)
	kemFP := keyfile.Fingerprint(kemKey.Scheme, kemKey.Public)

	ids, err := c.List()
	check(err)
	expect(len(ids) == 0, "a fresh agent lists %d identities", len(ids))
	check(c.Add(nikeKey.Kind, nikeKey.Scheme, nikeKey.Comment, nikeKey.Private, agent.Constraints{Hosts: []string{allowed, xx}}))
	check(c.Add(kemKey.Kind, kemKey.Scheme, kemKey.Comment, kemKey.Private, agent.Constraints{LifetimeSeconds: 3600}))
	ids, err = c.List()
	check(err)
	expect(len(ids) == 2, "lists %d identities, want 2", len(ids))
	// Go's agent lists in map order, Rust's oldest first.
	byFP := map[string]agent.IdentityInfo{}
	for _, id := range ids {
		byFP[id.Fingerprint] = id
	}
	for _, want := range []*keyfile.Key{nikeKey, kemKey} {
		id := byFP[keyfile.Fingerprint(want.Scheme, want.Public)]
		expect(id.Scheme == want.Scheme && id.Kind == want.Kind && id.Comment == want.Comment &&
			bytes.Equal(id.Public, want.Public), "identity %+v for %s", id, want.Scheme)
	}
	nikeID, kemID := byFP[nikeFP], byFP[kemFP]
	fmt.Println("ok   add and list")

	// A bound DH, checked against the peer's side of the agreement.
	nike := nikeschemes.ByName(nikeKey.Scheme)
	peerPub, peerPriv, err := nike.GenerateKeyPair()
	check(err)
	agentPub, err := nike.UnmarshalBinaryPublicKey(nikeKey.Public)
	check(err)
	want := nike.DeriveSecret(peerPriv, agentPub)
	ph := blake2b.Sum256([]byte(xx))
	binding := agent.Binding{ProtocolHash: ph[:], PeerStatic: peerPub.Bytes()}
	key := c.StaticKey(nikeID, allowed, agent.Binding{PeerStatic: peerPub.Bytes()}).(agent.NIKEBackend)
	got, err := key.DH(peerPub.Bytes())
	check(err)
	expect(bytes.Equal(got, want), "DH through the agent differs")
	// The protocol-string constraint admits any destination for XX.
	got, err = c.StaticKey(nikeID, refused, binding).(agent.NIKEBackend).DH(peerPub.Bytes())
	check(err)
	expect(bytes.Equal(got, want), "DH bound to the protocol differs")
	_, err = c.StaticKey(nikeID, refused, agent.Binding{}).(agent.NIKEBackend).DH(peerPub.Bytes())
	expectErr(err, "agent: key is not allowed for this destination: "+refused)
	fmt.Println("ok   dh, bound and refused")

	// A decapsulation, checked against the encapsulation made here.
	kem := kemschemes.ByName(kemKey.Scheme)
	pk, err := kem.UnmarshalBinaryPublicKey(kemKey.Public)
	check(err)
	ct, ss, err := kem.Encapsulate(pk)
	check(err)
	got, err = c.StaticKey(kemID, allowed, binding).(agent.KEMBackend).Decapsulate(ct)
	check(err)
	expect(bytes.Equal(got, ss), "decapsulation through the agent differs")
	fmt.Println("ok   decapsulate")

	check(c.Lock([]byte("lock passphrase")))
	ids, err = c.List()
	check(err)
	expect(len(ids) == 0, "a locked agent lists %d identities", len(ids))
	_, err = key.DH(peerPub.Bytes())
	expectErr(err, "agent: locked")
	expectErr(c.Unlock([]byte("wrong")), "agent: wrong passphrase")
	check(c.Unlock([]byte("lock passphrase")))
	_, err = key.DH(peerPub.Bytes())
	check(err)
	fmt.Println("ok   lock and unlock")

	check(c.Remove(nikeFP))
	expectErr(c.Remove(nikeFP), "agent: no such key")
	ids, err = c.List()
	check(err)
	expect(len(ids) == 1 && ids[0].Fingerprint == kemFP, "after remove: %+v", ids)
	check(c.RemoveAll())
	ids, err = c.List()
	check(err)
	expect(len(ids) == 0, "after remove-all: %d identities", len(ids))
	fmt.Println("ok   remove and remove-all")
	fmt.Println("client ok")
}

func load(path string) *keyfile.Key {
	f, err := keyfile.Load(path)
	check(err)
	k, err := keyfile.Decrypt(f, nil)
	check(err)
	return k
}

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func expect(ok bool, format string, args ...any) {
	if !ok {
		fail(fmt.Sprintf(format, args...))
	}
}

func expectErr(err error, want string) {
	if err == nil || err.Error() != want {
		fail(fmt.Sprintf("error %v, want %q", err, want))
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "FAIL", msg)
	os.Exit(1)
}
