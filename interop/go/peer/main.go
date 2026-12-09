// Command peer is the Go side of interop/session-interop.sh: it listens on
// a local TCP port, runs a noisesh handshake and an in-band mux session
// with whoever connects, and prints the handshake hash. The Rust side is
// examples/interop_peer.rs; the two run the same exchange.
//
// Usage: peer <initiator|responder> <protocol string> <unprotected key file>
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/mux/inbandmux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/transport"
)

// payloadSize is more than one channel window, so credit has to flow.
const payloadSize = 3 << 20

type conn struct{ net.Conn }

func (conn) Caps() transport.Caps { return transport.Caps{RTTHint: time.Millisecond} }
func (conn) Binding() []byte      { return nil }
func (c conn) RemoteAddr() string { return c.Conn.RemoteAddr().String() }

func main() {
	if err := run(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Fprintln(os.Stderr, "go peer:", err)
		os.Exit(1)
	}
}

func run(role, protocolString, keyPath string) error {
	inst, err := protocol.Parse("interop", protocolString)
	if err != nil {
		return err
	}
	f, err := keyfile.Load(keyPath)
	if err != nil {
		return err
	}
	key, err := keyfile.Decrypt(f, nil)
	if err != nil {
		return err
	}
	static, err := agent.SoftKey(key)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	fmt.Println("listening", ln.Addr())
	c, err := ln.Accept()
	if err != nil {
		return err
	}
	ln.Close()

	var h *noise.Handshake
	if role == "initiator" {
		h, err = noise.Initiator(inst, static, nil, nil)
	} else {
		h, err = noise.Responder(inst, static, nil)
	}
	if err != nil {
		return err
	}
	sess, _, err := noise.Run(h, c, nil)
	if err != nil {
		return err
	}
	fmt.Println("handshake", hex.EncodeToString(sess.HandshakeHash))
	m := inbandmux.New(conn{c}, sess)
	defer m.Close()
	if role == "initiator" {
		err = openAndCheck(m)
	} else {
		err = acceptAndEcho(m)
	}
	if err != nil {
		return err
	}
	fmt.Println("session ok")
	return nil
}

func payload() []byte {
	b := make([]byte, payloadSize)
	for i := range b {
		b[i] = byte(i * 7)
	}
	return b
}

// openAndCheck opens a channel, sends the payload while reading the echo,
// makes a request and pings.
func openAndCheck(m *inbandmux.Mux) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ch, err := m.Open(ctx, "session", frame.Params{0xa1, 0x00, 0x01})
	if err != nil {
		return err
	}
	want := payload()
	echoed := make(chan []byte, 1)
	go func() {
		got, _ := io.ReadAll(ch)
		echoed <- got
	}()
	if _, err := ch.Write(want); err != nil {
		return err
	}
	if err := ch.CloseWrite(); err != nil {
		return err
	}
	if got := <-echoed; !bytes.Equal(got, want) {
		return fmt.Errorf("echo: got %d bytes, want %d", len(got), len(want))
	}
	ok, reply, err := ch.Request(ctx, "exec", frame.Params{0xa1, 0x00, 0x62, 0x6c, 0x73})
	if err != nil {
		return err
	}
	if !ok || !bytes.Equal(reply, frame.Params{0xa1, 0x00, 0x00}) {
		return fmt.Errorf("reply %v %x", ok, reply)
	}
	if err := m.Ping(ctx); err != nil {
		return err
	}
	return ch.Close()
}

// acceptAndEcho accepts a channel, echoes its data and answers its request.
func acceptAndEcho(m *inbandmux.Mux) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	in, err := m.Accept(ctx)
	if err != nil {
		return err
	}
	if in.Type() != "session" || !bytes.Equal(in.Params(), frame.Params{0xa1, 0x00, 0x01}) {
		return fmt.Errorf("open %q %x", in.Type(), in.Params())
	}
	ch, err := in.Accept()
	if err != nil {
		return err
	}
	if _, err := io.Copy(ch, ch); err != nil {
		return err
	}
	if err := ch.CloseWrite(); err != nil {
		return err
	}
	req := <-ch.Requests()
	if req == nil || req.Kind != "exec" || !bytes.Equal(req.Params, frame.Params{0xa1, 0x00, 0x62, 0x6c, 0x73}) {
		return fmt.Errorf("request %+v", req)
	}
	if err := req.Reply(true, frame.Params{0xa1, 0x00, 0x00}); err != nil {
		return err
	}
	if err := m.Ping(ctx); err != nil {
		return err
	}
	// The initiator closes the channel when it is done; wait for that.
	if _, err := io.ReadAll(ch); err != nil && err != mux.ErrClosed {
		return err
	}
	<-ch.Requests()
	return nil
}
