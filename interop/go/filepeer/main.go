// Command filepeer is the Go side of interop/filemode-interop.sh: file mode
// over a plain TCP connection (the protocol runs on any byte stream; the
// mux is covered by session-interop.sh). The Rust side is
// examples/filemode_peer.rs; both run the same scenario.
//
// Usage:
//
//	filepeer serve <root>          listen on 127.0.0.1, print "listening <addr>", serve one client
//	filepeer client <addr> <work>  run the scenario against a server, print "client ok"
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	fm "github.com/katzenpost/noiseshell_go/filemode"
)

const (
	bigSize   = 3<<20 + 777
	treeFiles = 60
	bigMtime  = 1500000000
)

func main() {
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "serve":
		err = serve(os.Args[2])
	case len(os.Args) == 4 && os.Args[1] == "client":
		err = client(os.Args[2], os.Args[3])
	default:
		err = errors.New("usage: filepeer serve <root> | filepeer client <addr> <work>")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "go filepeer:", err)
		os.Exit(1)
	}
}

func serve(root string) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Println("listening", ln.Addr())
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	rf, err := os.Open(root)
	if err != nil {
		return err
	}
	defer rf.Close()
	if err := fm.Serve(context.Background(), conn, fm.Options{Root: rf}); err != nil {
		return err
	}
	fmt.Println("served ok")
	return nil
}

// inputs writes the scenario's local files: a big file and a tree with a
// symlink, the same bytes the Rust peer writes.
func inputs(work string) error {
	src := filepath.Join(work, "src")
	big := make([]byte, bigSize)
	for i := range big {
		big[i] = byte(i*7 + i>>8)
	}
	if err := os.MkdirAll(src, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(src, "big.bin"), big, 0o640); err != nil {
		return err
	}
	t := time.Unix(bigMtime, 0)
	if err := os.Chtimes(filepath.Join(src, "big.bin"), t, t); err != nil {
		return err
	}
	for i := 0; i < treeFiles; i++ {
		d := filepath.Join(src, "tree", fmt.Sprintf("d%d", i%5), fmt.Sprintf("e%d", i%2))
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(d, fmt.Sprintf("f%02d", i)), []byte(fmt.Sprintf("file %d\n", i)), 0o600); err != nil {
			return err
		}
	}
	return os.Symlink("d0/e0/f00", filepath.Join(src, "tree", "link"))
}

func check(ok bool, format string, args ...any) error {
	if !ok {
		return fmt.Errorf(format, args...)
	}
	return nil
}

func code(err error) uint32 {
	var e *fm.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return 0xffff
}

func client(addr, work string) error {
	if err := inputs(work); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	c, err := fm.NewClient(ctx, conn)
	if err != nil {
		return err
	}
	defer c.Close()
	h := c.Hello()
	if err := check(h.Version == fm.Version && slices.Equal(h.Ops, fm.Ops) && slices.Equal(h.Attrs, fm.AttrKeys) && h.MaxRead == fm.DefaultMaxRead, "hello %+v", h); err != nil {
		return err
	}
	src := filepath.Join(work, "src")

	// One file up and back, with its mode and mtime.
	if err := c.Mkdir(ctx, fm.RootHandle, "up", 0); err != nil {
		return err
	}
	if err := c.Put(ctx, filepath.Join(src, "big.bin"), []string{"up", "big.bin"}, nil); err != nil {
		return fmt.Errorf("put: %w", err)
	}
	up, err := c.Walk(ctx, fm.RootHandle, "up")
	if err != nil {
		return err
	}
	a, err := c.Stat(ctx, up, "big.bin", fm.WantAll)
	if err != nil {
		return err
	}
	if err := check(a.Type == fm.TypeRegular && *a.Size == bigSize && *a.Mode == 0o640 && a.Mtime.Sec == bigMtime, "stat %+v", a); err != nil {
		return err
	}
	if err := c.Get(ctx, []string{"up", "big.bin"}, filepath.Join(work, "back.bin"), nil); err != nil {
		return fmt.Errorf("get: %w", err)
	}
	if err := sameFile(filepath.Join(src, "big.bin"), filepath.Join(work, "back.bin")); err != nil {
		return err
	}
	// Byte-level operations on one handle.
	fh, err := c.Open(ctx, up, "small", fm.AccessRead|fm.AccessWrite|fm.AccessCreate|fm.AccessExcl, 0o600)
	if err != nil {
		return err
	}
	if err := c.Write(ctx, fh, 0, []byte("hello, rust")); err != nil {
		return err
	}
	data, eof, err := c.Read(ctx, fh, 7, 100)
	if err := check(err == nil && string(data) == "rust" && eof, "read %q %v %v", data, eof, err); err != nil {
		return err
	}
	if err := c.CloseHandle(ctx, fh); err != nil {
		return err
	}
	ents, err := c.Readdir(ctx, up, fm.WantType)
	if err != nil {
		return err
	}
	if err := check(len(ents) == 2, "readdir %+v", ents); err != nil {
		return err
	}

	// A tree up and back.
	if err := c.Mkdir(ctx, fm.RootHandle, "remote", 0); err != nil {
		return err
	}
	if err := c.PutTree(ctx, filepath.Join(src, "tree"), []string{"remote", "tree"}, nil); err != nil {
		return fmt.Errorf("put tree: %w", err)
	}
	if err := c.GetTree(ctx, []string{"remote", "tree"}, filepath.Join(work, "tree-back"), nil); err != nil {
		return fmt.Errorf("get tree: %w", err)
	}
	if err := sameTree(filepath.Join(src, "tree"), filepath.Join(work, "tree-back")); err != nil {
		return err
	}

	// The root holds: a symlink leading out is refused.
	if err := c.Symlink(ctx, fm.RootHandle, "esc", ".."); err != nil {
		return err
	}
	_, err = c.Walk(ctx, fm.RootHandle, "esc")
	if err := check(code(err) == fm.CodePermissionDenied || code(err) == fm.CodeLinkLoop, "walk through escaping link: %v", err); err != nil {
		return err
	}
	_, err = c.Stat(ctx, fm.RootHandle, "..", fm.WantType)
	if err := check(code(err) == fm.CodeInvalidFilename, "stat ..: %v", err); err != nil {
		return err
	}

	// And the tree goes away.
	if err := c.RemoveTree(ctx, []string{"remote", "tree"}); err != nil {
		return fmt.Errorf("remove tree: %w", err)
	}
	_, err = c.Stat(ctx, fm.RootHandle, "remote", fm.WantType)
	if err != nil {
		return err
	}
	rd, err := c.Walk(ctx, fm.RootHandle, "remote")
	if err != nil {
		return err
	}
	left, err := c.Readdir(ctx, rd, fm.WantType)
	if err := check(err == nil && len(left) == 0, "after remove: %+v %v", left, err); err != nil {
		return err
	}
	fmt.Println("client ok")
	return nil
}

func sameFile(a, b string) error {
	x, err := os.ReadFile(a)
	if err != nil {
		return err
	}
	y, err := os.ReadFile(b)
	if err != nil {
		return err
	}
	return check(bytes.Equal(x, y), "%s and %s differ", a, b)
}

// sameTree compares regular files and symlinks under two directories.
func sameTree(a, b string) error {
	n := 0
	err := filepath.WalkDir(a, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(a, p)
		switch {
		case d.Type().IsRegular():
			n++
			return sameFile(p, filepath.Join(b, rel))
		case d.Type()&os.ModeSymlink != 0:
			x, err := os.Readlink(p)
			if err != nil {
				return err
			}
			y, err := os.Readlink(filepath.Join(b, rel))
			if err != nil {
				return err
			}
			return check(x == y, "link %s: %q != %q", rel, x, y)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return check(n == treeFiles, "%d files in the tree", n)
}
