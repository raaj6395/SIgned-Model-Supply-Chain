package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	signCtx     = "modelsig/v1"
	sigAlgName  = "ML-DSA-65"
	hashAlgName = "SHA-256"
	schemaVer   = 1
)

type Manifest struct {
	SchemaVersion      int               `json:"schema_version"`
	ArtefactName       string            `json:"artefact_name"`
	ArtefactBytes      int64             `json:"artefact_bytes"`
	HashAlgorithm      string            `json:"hash_algorithm"`
	ArtefactSHA256     string            `json:"artefact_sha256"`
	SignatureAlgorithm string            `json:"signature_algorithm"`
	CreatedAt          string            `json:"created_at"`
	Metadata           map[string]string `json:"metadata"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: modelsig <keygen|sign> [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "sign":
		sign(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		os.Exit(2)
	}
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("o", "publisher", "output key basename")
	fs.Parse(args)

	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		die("keygen: %v", err)
	}

	pubPath, keyPath := *out+".pub", *out+".key"
	if err := os.WriteFile(pubPath, pk.Bytes(), 0644); err != nil {
		die("keygen: writing %s: %v", pubPath, err)
	}
	if err := os.WriteFile(keyPath, sk.Bytes(), 0600); err != nil {
		die("keygen: writing %s: %v", keyPath, err)
	}

	fmt.Printf("algorithm   : %s\n", mldsa65.Scheme().Name())
	fmt.Printf("%-12s: %d bytes\n", pubPath, len(pk.Bytes()))
	fmt.Printf("%-12s: %d bytes (mode 0600)\n", keyPath, len(sk.Bytes()))
}

// hashArtefact streams the file through SHA-256 so memory stays constant
// regardless of artefact size.
func hashArtefact(path string) (digest []byte, n int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	h := sha256.New()
	n, err = io.CopyBuffer(h, f, make([]byte, 1<<20))
	if err != nil {
		return nil, 0, err
	}
	return h.Sum(nil), n, nil
}

// manifestPath derives the manifest name from the signature path so the two
// files sign+verify always agree without a separate flag.
func manifestPath(sigPath string) string {
	return strings.TrimSuffix(sigPath, ".sig") + ".manifest.json"
}

func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("k", "", "private key file")
	inPath := fs.String("i", "", "artefact to sign")
	metaPath := fs.String("m", "", "metadata JSON file")
	sigPath := fs.String("o", "", "output signature file")
	fs.Parse(args)

	if *keyPath == "" || *inPath == "" || *metaPath == "" || *sigPath == "" {
		die("sign: -k, -i, -m and -o are all required")
	}

	start := time.Now()

	keyBytes, err := os.ReadFile(*keyPath)
	if err != nil {
		die("sign: reading key: %v", err)
	}
	var sk mldsa65.PrivateKey
	if err := sk.UnmarshalBinary(keyBytes); err != nil {
		die("sign: parsing key: %v", err)
	}

	metaBytes, err := os.ReadFile(*metaPath)
	if err != nil {
		die("sign: reading metadata: %v", err)
	}
	meta := map[string]string{}
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		die("sign: parsing metadata: %v", err)
	}

	digest, size, err := hashArtefact(*inPath)
	if err != nil {
		die("sign: hashing artefact: %v", err)
	}

	m := Manifest{
		SchemaVersion:      schemaVer,
		ArtefactName:       *inPath,
		ArtefactBytes:      size,
		HashAlgorithm:      hashAlgName,
		ArtefactSHA256:     hex.EncodeToString(digest),
		SignatureAlgorithm: sigAlgName,
		CreatedAt:          time.Now().UTC().Format(time.RFC3339),
		Metadata:           meta,
	}

	// Marshal once. These exact bytes are both written to disk and signed --
	// the verifier must never re-marshal, or key ordering could change them.
	manifestBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		die("sign: marshalling manifest: %v", err)
	}

	mPath := manifestPath(*sigPath)
	if err := os.WriteFile(mPath, manifestBytes, 0644); err != nil {
		die("sign: writing manifest: %v", err)
	}

	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(&sk, manifestBytes, []byte(signCtx), false, sig); err != nil {
		die("sign: signing: %v", err)
	}
	if err := os.WriteFile(*sigPath, sig, 0644); err != nil {
		die("sign: writing signature: %v", err)
	}

	fmt.Printf("artefact    : %s (%d bytes)\n", *inPath, size)
	fmt.Printf("sha256      : %s\n", m.ArtefactSHA256)
	fmt.Printf("manifest    : %s (%d bytes)\n", mPath, len(manifestBytes))
	fmt.Printf("signature   : %s (%d bytes)\n", *sigPath, len(sig))
	fmt.Printf("elapsed     : %s\n", time.Since(start).Round(time.Microsecond))
}
