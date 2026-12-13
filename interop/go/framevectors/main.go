// Command framevectors prints the Go reference encodings of every frame
// kind, every session request body and the hello payload as JSON.
// interop/vectors.sh copies it into a noiseshell_go checkout and runs it
// there; the output is testdata/frames.json.
package main

import (
	"encoding/hex"
	"encoding/json"
	"os"

	"github.com/katzenpost/noiseshell_go/channel"
	"github.com/katzenpost/noiseshell_go/frame"
	"github.com/katzenpost/noiseshell_go/noise"
)

type vector struct {
	Name string `json:"name"`
	Hex  string `json:"hex"`
}

type output struct {
	Frames   []vector `json:"frames"`
	Requests []vector `json:"requests"`
	Hello    []vector `json:"hello"`
}

func main() {
	params := frame.Params{0xa1, 0x00, 0x01}
	frames := []struct {
		name string
		f    frame.Frame
	}{
		{"open", &frame.Open{Ch: 1, Type: "session", Window: 2 << 20, Params: params}},
		{"open_no_params", &frame.Open{Ch: 70000, Type: "file", Window: 65536}},
		{"open_ok", &frame.OpenOK{Ch: 1, PeerCh: 7, Window: 2 << 20}},
		{"open_err", &frame.OpenErr{Ch: 1, Code: 2, Msg: "no"}},
		{"data", &frame.Data{Ch: 1, Bytes: []byte("hello")}},
		{"data_empty", &frame.Data{Ch: 1, Bytes: []byte{}}},
		{"stderr", &frame.Stderr{Ch: 1, Bytes: []byte("warn")}},
		{"credit", &frame.Credit{Ch: 1, N: 32768}},
		{"eof", &frame.EOF{Ch: 1}},
		{"eor", &frame.EOR{Ch: 1}},
		{"close", &frame.Close{Ch: 4294967295}},
		{"request", &frame.Request{Ch: 1, ID: 9, Kind_: "exec", Params: params}},
		{"reply", &frame.Reply{Ch: 1, ID: 9, OK: true}},
		{"reply_params", &frame.Reply{Ch: 1, ID: 10, OK: false, Params: params}},
		{"global", &frame.Global{ID: 3, Kind_: "keepalive"}},
		{"global_reply", &frame.GlobalReply{ID: 3, OK: false, Params: params}},
		{"rekey", &frame.Rekey{}},
		{"ping", &frame.Ping{}},
		{"pong", &frame.Pong{}},
		{"echo_ack", &frame.EchoAck{Ch: 1, InputSeq: 1 << 40, Out: 1 << 33}},
	}
	bodies := []struct {
		name string
		b    channel.Body
	}{
		{"pty", &channel.PTY{Term: "xterm-256color", Cols: 80, Rows: 24, XPixels: 640, YPixels: 480}},
		{"pty_no_pixels", &channel.PTY{Term: "vt100", Cols: 80, Rows: 24}},
		{"pty_modes", &channel.PTY{Term: "xterm", Cols: 80, Rows: 24, Modes: map[uint8]uint32{1: 3, 3: 127, 53: 1, 72: 0, 128: 38400, 129: 38400}}},
		{"pty_echo_ack", &channel.PTY{Term: "xterm", Cols: 80, Rows: 24, EchoAck: true}},
		{"env", &channel.Env{Name: "GIT_PROTOCOL", Value: "version=2"}},
		{"shell", &channel.Shell{}},
		{"exec", &channel.Exec{Command: "rsync --server --sender . /src"}},
		{"subsystem", &channel.Subsystem{Name: "file"}},
		{"winch", &channel.Winch{Cols: 132, Rows: 43}},
		{"signal", &channel.Signal{Name: "INT"}},
		{"exit_status", &channel.ExitStatus{Status: 3}},
		{"exit_signal", &channel.ExitSignal{Signal: "SEGV", CoreDumped: true, Message: "boom"}},
		{"exit_signal_bare", &channel.ExitSignal{Signal: "KILL"}},
	}
	var out output
	for _, f := range frames {
		b, err := frame.Marshal(f.f)
		if err != nil {
			panic(err)
		}
		out.Frames = append(out.Frames, vector{f.name, hex.EncodeToString(b)})
	}
	for _, b := range bodies {
		p, err := channel.EncodeRequest(b.b)
		if err != nil {
			panic(err)
		}
		out.Requests = append(out.Requests, vector{b.name, hex.EncodeToString(p)})
	}
	for _, user := range []string{"d", "user-with-a-long-name"} {
		p, err := noise.HelloPayloads(&noise.Hello{User: user})
		if err != nil {
			panic(err)
		}
		out.Hello = append(out.Hello, vector{user, hex.EncodeToString(p[noise.HelloMessageIndex])})
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}
