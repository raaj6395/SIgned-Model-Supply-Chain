package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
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
	SchemaVersion  int    `json:"schema_version"`
	ArtifactName   string `json:"artifact_name"`
	ArtifactBytes  int64  `json:"artifact_bytes"`
	HashAlg        string `json:"hash_alg"`
	Digest         string `json:"digest"`
	SigAlg         string `json:"sig_alg"`
	TrainingSource string `json:"training_source"`
	Version        string `json:"version"`
	CreatedAt      string `json:"created_at"`
}

type Meta struct {
	TrainingSource string `json:"training_source"`
	Version        string `json:"version"`
}

// checkError carries the exit code for the check that refused.
type checkError struct {
	code  int
	check string
	msg   string
}

func (e *checkError) Error() string {
	return fmt.Sprintf("FAIL [%s]: %s", e.check, e.msg)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: modelsig <keygen|sign|signraw|verify|load|serve|web> [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "sign":
		sign(os.Args[2:])
	case "signraw":
		signraw(os.Args[2:])
	case "verify":
		verify(os.Args[2:])
	case "load":
		load(os.Args[2:])
	case "serve":
		serve(os.Args[2:])
	case "web":
		web(os.Args[2:])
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
	if err := fs.Parse(args); err != nil {
		die("keygen: %v", err)
	}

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

	fmt.Printf("algorithm     : %s\n", mldsa65.Scheme().Name())
	fmt.Printf("%-14s: %d bytes (0644)\n", pubPath, len(pk.Bytes()))
	fmt.Printf("%-14s: %d bytes (0600)\n", keyPath, len(sk.Bytes()))
}

// hashArtifact streams the file through SHA-256 so memory stays constant
// regardless of artifact size. The byte count comes from io.Copy.
func hashArtifact(path string) (digest []byte, n int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	h := sha256.New()
	n, err = io.Copy(h, f)
	if err != nil {
		return nil, 0, err
	}
	return h.Sum(nil), n, nil
}

func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("k", "", "private key file")
	inPath := fs.String("i", "", "artifact to sign")
	metaPath := fs.String("m", "", "metadata JSON file")
	sigPath := fs.String("o", "", "output signature file")
	manPath := fs.String("man", "manifest.json", "output manifest file")
	if err := fs.Parse(args); err != nil {
		die("sign: %v", err)
	}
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
	var meta Meta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		die("sign: parsing metadata: %v", err)
	}

	digest, size, err := hashArtifact(*inPath)
	if err != nil {
		die("sign: hashing artifact: %v", err)
	}

	m := Manifest{
		SchemaVersion:  schemaVer,
		ArtifactName:   *inPath,
		ArtifactBytes:  size,
		HashAlg:        hashAlgName,
		Digest:         hex.EncodeToString(digest),
		SigAlg:         sigAlgName,
		TrainingSource: meta.TrainingSource,
		Version:        meta.Version,
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
	}

	// GUESS: this is deterministic, not canonical. Go fixes field order from the
	// struct and escapes <, > and & as \u003c etc. RFC 8785 canonical JSON does
	// not escape those. Safe here only because verify never re-marshals -- it
	// checks the signature over the exact bytes read from disk.
	manifestBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		die("sign: marshalling manifest: %v", err)
	}
	if err := os.WriteFile(*manPath, manifestBytes, 0644); err != nil {
		die("sign: writing manifest: %v", err)
	}

	// Sign the exact bytes on disk. Re-read them so what is signed is
	// provably what a verifier will read back, not a parallel copy.
	onDisk, err := os.ReadFile(*manPath)
	if err != nil {
		die("sign: re-reading manifest: %v", err)
	}

	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(&sk, onDisk, []byte(signCtx), false, sig); err != nil {
		die("sign: signing: %v", err)
	}
	if err := os.WriteFile(*sigPath, sig, 0644); err != nil {
		die("sign: writing signature: %v", err)
	}

	fmt.Printf("artifact      : %s (%d bytes)\n", *inPath, size)
	fmt.Printf("digest        : %s\n", m.Digest)
	fmt.Printf("manifest      : %s (%d bytes)\n", *manPath, len(onDisk))
	fmt.Printf("signature     : %s (%d bytes)\n", *sigPath, len(sig))
	fmt.Printf("elapsed       : %s\n", time.Since(start).Round(time.Microsecond))
}

// signraw signs the exact bytes of an arbitrary file. It exists so the demo
// can play an attacker who owns a key and signs a manifest we did not build.
func signraw(args []string) {
	fs := flag.NewFlagSet("signraw", flag.ExitOnError)
	keyPath := fs.String("k", "", "private key file")
	manPath := fs.String("m", "", "file whose exact bytes to sign")
	sigPath := fs.String("o", "", "output signature file")
	if err := fs.Parse(args); err != nil {
		die("signraw: %v", err)
	}
	if *keyPath == "" || *manPath == "" || *sigPath == "" {
		die("signraw: -k, -m and -o are all required")
	}

	keyBytes, err := os.ReadFile(*keyPath)
	if err != nil {
		die("signraw: reading key: %v", err)
	}
	var sk mldsa65.PrivateKey
	if err := sk.UnmarshalBinary(keyBytes); err != nil {
		die("signraw: parsing key: %v", err)
	}
	body, err := os.ReadFile(*manPath)
	if err != nil {
		die("signraw: reading %s: %v", *manPath, err)
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(&sk, body, []byte(signCtx), false, sig); err != nil {
		die("signraw: signing: %v", err)
	}
	if err := os.WriteFile(*sigPath, sig, 0644); err != nil {
		die("signraw: writing signature: %v", err)
	}
}

// preflight reports a missing or unreadable input before any check runs, so a
// file-not-found is never reported as a signature or digest failure.
func preflight(paths ...string) error {
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return &checkError{5, "preflight", fmt.Sprintf("cannot read %s: %v", p, err)}
		}
		f.Close()
	}
	return nil
}

// runChecks performs all four checks in order and returns a typed error
// carrying the exit code of whichever check refused. It never opens the
// artifact for use -- callers do that only after this returns nil.
func runChecks(pubPath, inPath, manPath, sigPath string) (*Manifest, error) {
	if err := preflight(pubPath, manPath, sigPath, inPath); err != nil {
		return nil, err
	}

	// Check 1: signature over the raw manifest bytes. The manifest is an
	// opaque blob here -- it is not parsed until this passes.
	pubBytes, err := os.ReadFile(pubPath)
	if err != nil {
		return nil, &checkError{2, "check 1 signature", fmt.Sprintf("reading public key: %v", err)}
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(pubBytes); err != nil {
		return nil, &checkError{2, "check 1 signature", fmt.Sprintf("parsing public key: %v", err)}
	}
	manifestBytes, err := os.ReadFile(manPath)
	if err != nil {
		return nil, &checkError{2, "check 1 signature", fmt.Sprintf("reading manifest: %v", err)}
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return nil, &checkError{2, "check 1 signature", fmt.Sprintf("reading signature: %v", err)}
	}
	if !mldsa65.Verify(&pk, manifestBytes, []byte(signCtx), sig) {
		return nil, &checkError{2, "check 1 signature", "manifest bytes do not carry a valid signature for this public key (malformed signature, malformed manifest, or wrong key)"}
	}

	// Check 2: algorithm fields must equal the hardcoded constants. The
	// verifier is never selected from the manifest.
	var m Manifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return nil, &checkError{3, "check 2 algorithm", fmt.Sprintf("parsing manifest: %v", err)}
	}
	if m.SigAlg != sigAlgName {
		return nil, &checkError{3, "check 2 algorithm", fmt.Sprintf("manifest declares sig_alg %q, this tool only accepts %q", m.SigAlg, sigAlgName)}
	}
	if m.HashAlg != hashAlgName {
		return nil, &checkError{3, "check 2 algorithm", fmt.Sprintf("manifest declares hash_alg %q, this tool only accepts %q", m.HashAlg, hashAlgName)}
	}

	// Check 3: re-hash the artifact and compare in constant time.
	digest, size, err := hashArtifact(inPath)
	if err != nil {
		return nil, &checkError{4, "check 3 digest", fmt.Sprintf("hashing artifact: %v", err)}
	}
	want, err := hex.DecodeString(m.Digest)
	if err != nil {
		return nil, &checkError{4, "check 3 digest", fmt.Sprintf("manifest digest is not valid hex: %v", err)}
	}
	if subtle.ConstantTimeCompare(digest, want) != 1 {
		return nil, &checkError{4, "check 3 digest", fmt.Sprintf("artifact digest %s does not match manifest digest %s", hex.EncodeToString(digest), m.Digest)}
	}
	if size != m.ArtifactBytes {
		return nil, &checkError{4, "check 3 digest", fmt.Sprintf("artifact is %d bytes, manifest declares %d", size, m.ArtifactBytes)}
	}

	return &m, nil
}

func printProvenance(m *Manifest) {
	fmt.Println("VERIFIED")
	fmt.Printf("  artifact        : %s\n", m.ArtifactName)
	fmt.Printf("  bytes           : %d\n", m.ArtifactBytes)
	fmt.Printf("  digest          : %s\n", m.Digest)
	fmt.Printf("  hash_alg        : %s\n", m.HashAlg)
	fmt.Printf("  sig_alg         : %s\n", m.SigAlg)
	fmt.Printf("  training_source : %s\n", m.TrainingSource)
	fmt.Printf("  version         : %s\n", m.Version)
	fmt.Printf("  created_at      : %s\n", m.CreatedAt)
}

func verifyFlags(name string, args []string) (pub, in, man, sig string) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	p := fs.String("p", "", "public key file")
	i := fs.String("i", "", "artifact")
	m := fs.String("m", "manifest.json", "manifest file")
	s := fs.String("s", "", "signature file")
	if err := fs.Parse(args); err != nil {
		die("%s: %v", name, err)
	}
	if *p == "" || *i == "" || *m == "" || *s == "" {
		die("%s: -p, -i, -m and -s are all required", name)
	}
	return *p, *i, *m, *s
}

func verify(args []string) {
	pub, in, man, sig := verifyFlags("verify", args)
	m, err := runChecks(pub, in, man, sig)
	if err != nil {
		ce := err.(*checkError)
		fmt.Fprintln(os.Stderr, ce.Error())
		os.Exit(ce.code)
	}
	printProvenance(m)
}

func load(args []string) {
	pub, in, man, sig := verifyFlags("load", args)

	// The artifact is not opened anywhere above this point.
	m, err := runChecks(pub, in, man, sig)
	if err != nil {
		ce := err.(*checkError)
		fmt.Fprintln(os.Stderr, ce.Error())
		fmt.Fprintln(os.Stderr, "REFUSED: artifact was not opened for use")
		os.Exit(ce.code)
	}

	printProvenance(m)

	f, err := os.Open(in)
	if err != nil {
		die("load: opening verified artifact: %v", err)
	}
	defer f.Close()

	head := make([]byte, 16)
	n, err := io.ReadFull(f, head)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		die("load: reading artifact: %v", err)
	}
	fmt.Println("LOADED")
	fmt.Printf("  size            : %d bytes\n", m.ArtifactBytes)
	fmt.Printf("  first %2d bytes  : %s\n", n, hex.EncodeToString(head[:n]))
}
