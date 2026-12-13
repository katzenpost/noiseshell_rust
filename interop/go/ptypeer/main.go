// Command ptypeer is the Go side of interop/predict-interop.sh: pty
// sessions with echo_ack and predictive echo (phase 5b), and on QUIC a
// session across connection migrations (phase 5c), between the Go and
// the Rust implementation. The Rust side is examples/pty_peer.rs; both
// run the same scenario.
//
// Usage:
//
//	ptypeer serve <tcp|quic> <protocol> <key>         print "listening <addr>", serve sessions until the client goes
//	ptypeer client <tcp|quic> <addr> <protocol> <key> run the scenario, print "client ok"
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"
	"sync"
	"time"

	"github.com/katzenpost/noiseshell_go/agent"
	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/keyfile"
	"github.com/katzenpost/noiseshell_go/mux"
	"github.com/katzenpost/noiseshell_go/mux/inbandmux"
	"github.com/katzenpost/noiseshell_go/mux/nativemux"
	"github.com/katzenpost/noiseshell_go/noise"
	"github.com/katzenpost/noiseshell_go/predict"
	"github.com/katzenpost/noiseshell_go/protocol"
	"github.com/katzenpost/noiseshell_go/session"
	"github.com/katzenpost/noiseshell_go/term"
	"github.com/katzenpost/noiseshell_go/transport"
	"github.com/katzenpost/noiseshell_go/transport/quic"
	"github.com/katzenpost/noiseshell_go/transport/tcp"
)

const (
	cols, rows = 40, 10
	// roamTotal is what cat echoes across the migrations, in roamChunk
	// writes.
	roamTotal = 4 << 20
	roamChunk = 32 << 10
	wait      = 30 * time.Second
)

func main() {
	var err error
	switch {
	case len(os.Args) == 5 && os.Args[1] == "serve":
		err = serve(os.Args[2], os.Args[3], os.Args[4])
	case len(os.Args) == 6 && os.Args[1] == "client":
		err = client(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
	default:
		err = errors.New("usage: ptypeer serve <tcp|quic> <protocol> <key> | ptypeer client <tcp|quic> <addr> <protocol> <key>")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "go ptypeer:", err)
		os.Exit(1)
	}
}

func newTransport(name string) (transport.Transport, string, error) {
	switch name {
	case "tcp":
		t, err := tcp.New(transport.Options{})
		return t, "tcp:127.0.0.1:0", err
	case "quic":
		t, err := quic.New(transport.Options{})
		return t, "127.0.0.1:0", err
	}
	return nil, "", fmt.Errorf("unknown transport %q", name)
}

func identity(protocolString, keyPath string) (protocol.Instance, noise.StaticKey, error) {
	inst, err := protocol.Parse("interop", protocolString)
	if err != nil {
		return inst, nil, err
	}
	f, err := keyfile.Load(keyPath)
	if err != nil {
		return inst, nil, err
	}
	key, err := keyfile.Decrypt(f, nil)
	if err != nil {
		return inst, nil, err
	}
	static, err := agent.SoftKey(key)
	return inst, static, err
}

func newMux(c transport.Conn, sess *noise.Session) (mux.Mux, error) {
	if _, ok := c.(transport.Multiplexed); ok {
		return nativemux.New(c, sess)
	}
	return inbandmux.New(c, sess), nil
}

func serve(trName, protocolString, keyPath string) error {
	tr, listen, err := newTransport(trName)
	if err != nil {
		return err
	}
	inst, static, err := identity(protocolString, keyPath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	l, err := tr.Listen(ctx, listen)
	if err != nil {
		return err
	}
	defer l.Close()
	fmt.Println("listening", l.Addr())
	c, err := l.Accept(ctx)
	if err != nil {
		return err
	}
	h, err := noise.Responder(inst, static, c.Binding())
	if err != nil {
		return err
	}
	sess, _, err := noise.Run(h, c, nil)
	if err != nil {
		return err
	}
	m, err := newMux(c, sess)
	if err != nil {
		return err
	}
	defer m.Close()
	u, err := user.Current()
	if err != nil {
		return err
	}
	opts := session.ServerOptions{User: u.Username, Shell: "/bin/sh"}
	var sessions sync.WaitGroup
	for {
		in, err := m.Accept(ctx)
		if err != nil {
			break // the client went
		}
		sessions.Add(1)
		go func() {
			defer sessions.Done()
			session.Serve(ctx, in, opts)
		}()
	}
	sessions.Wait()
	fmt.Println("served ok")
	return nil
}

func client(trName, addr, protocolString, keyPath string) error {
	tr, _, err := newTransport(trName)
	if err != nil {
		return err
	}
	inst, static, err := identity(protocolString, keyPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	c, err := tr.Dial(ctx, addr)
	if err != nil {
		return err
	}
	h, err := noise.Initiator(inst, static, nil, c.Binding())
	if err != nil {
		return err
	}
	sess, _, err := noise.Run(h, c, nil)
	if err != nil {
		return err
	}
	m, err := newMux(c, sess)
	if err != nil {
		return err
	}
	defer m.Close()
	if err := echoAcks(ctx, m); err != nil {
		return fmt.Errorf("echo_ack: %w", err)
	}
	fmt.Println("echo_ack ok")
	if err := predicted(ctx, m); err != nil {
		return fmt.Errorf("predictive echo: %w", err)
	}
	fmt.Println("prediction ok")
	if qc, ok := c.(*quic.Conn); ok {
		if err := roaming(ctx, m, qc); err != nil {
			return fmt.Errorf("roaming: %w", err)
		}
		fmt.Println("roaming ok")
	}
	fmt.Println("client ok")
	return nil
}

func ptyRequest(echoAck bool) *channel.PTY {
	return &channel.PTY{Term: "xterm", Cols: cols, Rows: rows, EchoAck: echoAck,
		Modes: map[uint8]uint32{term.OpECHO: 1, term.OpICANON: 1, term.OpONLCR: 1}}
}

// acks reads output with the echo_ack markers until the marker for want
// arrives, checking that markers only grow; it returns the output read.
func acks(ch mux.Channel, want uint64, last *uint64) ([]byte, error) {
	var out []byte
	buf := make([]byte, 4096)
	for *last < want {
		n, ack, err := ch.ReadEchoAck(buf)
		out = append(out, buf[:n]...)
		if ack != 0 {
			if ack <= *last {
				return out, fmt.Errorf("ack %d after %d", ack, *last)
			}
			*last = ack
		}
		if err != nil {
			return out, fmt.Errorf("no ack for %d (last %d, output %q): %w", want, *last, out, err)
		}
	}
	if *last != want {
		return out, fmt.Errorf("ack %d, want %d", *last, want)
	}
	return out, nil
}

// echoAcks runs cat on a pty that asked for echo_ack and checks each
// marker against the input and the output before it (spec 5.1).
func echoAcks(ctx context.Context, m mux.Mux) error {
	ch, err := m.Open(ctx, channel.TypeSession, nil)
	if err != nil {
		return err
	}
	defer ch.Close()
	for _, b := range []channel.Body{ptyRequest(true), &channel.Exec{Command: "cat"}} {
		p, err := channel.EncodeRequest(b)
		if err != nil {
			return err
		}
		ok, _, err := ch.Request(ctx, b.RequestKind(), p)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s refused", b.RequestKind())
		}
	}
	exit := make(chan uint32, 1)
	go func() {
		for r := range ch.Requests() {
			b, err := channel.DecodeRequest(r.Kind, r.Params)
			r.Reply(err == nil, nil)
			if s, ok := b.(*channel.ExitStatus); ok {
				exit <- s.Status
			}
		}
	}()
	var last uint64
	if _, err := ch.Write([]byte("abc")); err != nil {
		return err
	}
	out, err := acks(ch, 3, &last)
	if err != nil {
		return err
	}
	if !bytes.Contains(out, []byte("abc")) {
		return fmt.Errorf("the marker for 3 came before the echo: %q", out)
	}
	if _, err := ch.Write([]byte("\n")); err != nil {
		return err
	}
	more, err := acks(ch, 4, &last)
	out = append(out, more...)
	if err != nil {
		return err
	}
	if !bytes.Contains(out, []byte("abc\r\n")) {
		return fmt.Errorf("the marker for 4 came before the echo: %q", out)
	}
	if _, err := ch.Write([]byte{0x04}); err != nil {
		return err
	}
	rest, _ := io.ReadAll(ch)
	out = append(out, rest...)
	if !bytes.Contains(out, []byte("abc\r\nabc\r\n")) {
		return fmt.Errorf("output %q", out)
	}
	select {
	case s := <-exit:
		if s != 0 {
			return fmt.Errorf("exit %d", s)
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

// screenWriter is the user's terminal: a screen model.
type screenWriter struct {
	mu sync.Mutex
	s  *term.Screen
}

func (w *screenWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.s.Write(p)
}

func (w *screenWriter) row(r int) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var b strings.Builder
	for c := 0; c < cols; c++ {
		cell := w.s.Cell(r, c)
		switch {
		case cell.Width == 0:
		case cell.Content == "":
			b.WriteByte(' ')
		default:
			b.WriteString(cell.Content)
		}
	}
	return strings.TrimRight(b.String(), " ")
}

func waitFor(what string, cond func() bool) error {
	for deadline := time.Now().Add(wait); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: not within %v", what, wait)
		}
	}
	return nil
}

// predicted runs cat with predictive echo always on: the keystrokes
// show, and once the session ends the terminal is exactly the server's.
func predicted(ctx context.Context, m mux.Mux) error {
	in, keys := io.Pipe()
	screen := &screenWriter{s: term.NewScreen(cols, rows)}
	mode := predict.Always
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := session.Run(ctx, m, session.Request{Command: "cat", PTY: ptyRequest(false), Predict: &mode},
			session.Stdio{Stdin: in, Stdout: screen}, nil)
		done <- result{code, err}
	}()
	time.Sleep(500 * time.Millisecond) // cat is running
	for i, k := range []string{"x", "y", "z"} {
		if _, err := keys.Write([]byte(k)); err != nil {
			return err
		}
		want := "xyz"[:i+1]
		if err := waitFor("echo of "+k, func() bool { return screen.row(0) == want }); err != nil {
			return err
		}
	}
	if _, err := keys.Write([]byte("\n\x04")); err != nil {
		return err
	}
	r := <-done
	if r.err != nil || r.code != 0 {
		return fmt.Errorf("exit %d: %v", r.code, r.err)
	}
	if a, b := screen.row(0), screen.row(1); a != "xyz" || b != "xyz" {
		return fmt.Errorf("screen %q %q", a, b)
	}
	return nil
}

// lockedBuffer collects cat's output.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// roaming moves the connection to new loopback sockets twice while cat
// echoes a stream back: every byte returns and the exit status arrives.
func roaming(ctx context.Context, m mux.Mux, qc *quic.Conn) error {
	src := make([]byte, roamTotal)
	for i := range src {
		src[i] = byte(i*13 + i/4093)
	}
	in, keys := io.Pipe()
	var out lockedBuffer
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := session.Run(ctx, m, session.Request{Command: "cat; exit 7"}, session.Stdio{Stdin: in, Stdout: &out}, nil)
		done <- result{code, err}
	}()
	addrs := map[string]bool{qc.LocalAddr(): true}
	for off := 0; off < roamTotal; off += roamChunk {
		if _, err := keys.Write(src[off : off+roamChunk]); err != nil {
			return err
		}
		if off == roamTotal/4 || off == roamTotal/2 {
			if err := qc.Migrate(ctx, "127.0.0.1:0"); err != nil {
				return fmt.Errorf("migrate at %d: %w", off, err)
			}
			addrs[qc.LocalAddr()] = true
		}
	}
	keys.Close()
	r := <-done
	if r.err != nil || r.code != 7 {
		return fmt.Errorf("exit %d: %v", r.code, r.err)
	}
	out.mu.Lock()
	defer out.mu.Unlock()
	if !bytes.Equal(out.b.Bytes(), src) {
		return fmt.Errorf("got %d of %d bytes intact", out.b.Len(), roamTotal)
	}
	if len(addrs) != 3 {
		return fmt.Errorf("local addresses %v", addrs)
	}
	return nil
}
