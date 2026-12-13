// Command fingerprintvectors prints testdata/fingerprint_vectors.json:
// noiseshell_go's fingerprint.Show, plain and in colour, and Words for a
// spread of digests. interop/fingerprint-vectors.sh copies it into a
// noiseshell_go checkout (cmd/rust-fingerprint-vectors) and runs it there.
package main

import (
	"encoding/base64"
	"encoding/json"
	"os"

	"github.com/katzenpost/noiseshell_go/fingerprint"
	"github.com/katzenpost/noiseshell_go/keyfile"
)

type vector struct {
	Fingerprint string `json:"fingerprint"`
	Scheme      string `json:"scheme"`
	Words       string `json:"words"`
	Plain       string `json:"plain"`
	Colour      string `json:"colour"`
}

func main() {
	var out []vector
	for i := 0; i < 24; i++ {
		d := make([]byte, fingerprint.DigestSize)
		for j := range d {
			// A spread of bytes: every colour-wheel position class and
			// cell pattern appears over the vectors.
			d[j] = byte(i*37 + j*11 + (i*j)%7)
		}
		fp := keyfile.FingerprintPrefix + base64.RawStdEncoding.EncodeToString(d)
		w, err := fingerprint.Words(fp)
		if err != nil {
			panic(err)
		}
		plain, err := fingerprint.Show(fp, "x25519", false)
		if err != nil {
			panic(err)
		}
		colour, err := fingerprint.Show(fp, "x25519", true)
		if err != nil {
			panic(err)
		}
		out = append(out, vector{Fingerprint: fp, Scheme: "x25519", Words: w, Plain: plain, Colour: colour})
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}
