# noiseshell_rust

A Rust implementation of noisesh, a remote shell and file transfer tool
that replaces SSH's transport with a post-quantum Noise handshake (pqXX
over any hpqc KEM, or classical XX over any hpqc NIKE). It implements the
same wire and on-disk formats as the Go reference implementation,
[noiseshell_go](https://github.com/katzenpost/noiseshell_go), whose
`docs/spec` is the source of truth. Licensed AGPL-3.0-only.
