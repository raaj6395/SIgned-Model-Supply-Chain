package main

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

//go:embed ui/*.html
var uiFS embed.FS

// checkResult is one row of the verify pipeline as the UI renders it.
type checkResult struct {
	N       int    `json:"n"`
	Name    string `json:"name"`
	Status  string `json:"status"` // pass | fail | skipped
	Detail  string `json:"detail"`
}

type verifyResponse struct {
	OK       bool          `json:"ok"`
	ExitCode int           `json:"exit_code"`
	Checks   []checkResult `json:"checks"`
	Manifest *Manifest     `json:"manifest,omitempty"`
}

var checkNames = []string{
	"preflight: all four inputs readable",
	"check 1: signature over raw manifest bytes",
	"check 2: algorithm equals hardcoded constant",
	"check 3: digest comparison, constant time",
	"check 4: provenance",
}

// exit code -> index in checkNames that refused.
var codeToIndex = map[int]int{5: 0, 2: 1, 3: 2, 4: 3}

// verifyReport runs the real runChecks and expands its single typed error into
// a per-check pipeline. It does NOT reimplement any check -- the verdict and
// the exit code come from runChecks alone.
func verifyReport(pub, in, man, sig string) verifyResponse {
	m, err := runChecks(pub, in, man, sig)

	res := verifyResponse{Checks: make([]checkResult, len(checkNames))}
	for i, n := range checkNames {
		res.Checks[i] = checkResult{N: i, Name: n}
	}

	if err == nil {
		res.OK = true
		res.ExitCode = 0
		res.Manifest = m
		for i := range res.Checks {
			res.Checks[i].Status = "pass"
		}
		res.Checks[3].Detail = "artifact digest matches manifest digest"
		res.Checks[4].Detail = "provenance printed"
		return res
	}

	var ce *checkError
	if !errors.As(err, &ce) {
		res.ExitCode = 1
		res.Checks[0].Status = "fail"
		res.Checks[0].Detail = err.Error()
		return res
	}

	res.ExitCode = ce.code
	failed, ok := codeToIndex[ce.code]
	if !ok {
		failed = 0
	}
	for i := range res.Checks {
		switch {
		case i < failed:
			res.Checks[i].Status = "pass"
		case i == failed:
			res.Checks[i].Status = "fail"
			res.Checks[i].Detail = ce.msg
		default:
			res.Checks[i].Status = "skipped"
			res.Checks[i].Detail = "not reached"
		}
	}
	return res
}

type server struct {
	token string
	tmpl  *template.Template
}

// requireToken rejects any request without the per-run token. Any web page can
// POST to 127.0.0.1, so binding to loopback alone is not an access control.
func (s *server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t := r.URL.Query().Get("t")
		if t == "" {
			t = r.Header.Get("X-Modelsig-Token")
		}
		if t != s.token {
			http.Error(w, "bad or missing token", http.StatusForbidden)
			return
		}
		// Reject cross-origin form posts outright.
		if o := r.Header.Get("Origin"); o != "" && !strings.HasPrefix(o, "http://127.0.0.1:") {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("t") != s.token {
		http.Error(w, "bad or missing token -- use the URL printed by `modelsig serve`", http.StatusForbidden)
		return
	}
	if err := s.tmpl.ExecuteTemplate(w, "app.html", map[string]string{
		"Token": s.token,
		"Cwd":   mustCwd(),
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func mustCwd() string {
	d, err := os.Getwd()
	if err != nil {
		return "."
	}
	return d
}

func (s *server) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Pub      string `json:"pub"`
		Artifact string `json:"artifact"`
		Manifest string `json:"manifest"`
		Sig      string `json:"sig"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}
	if req.Pub == "" || req.Artifact == "" || req.Manifest == "" || req.Sig == "" {
		http.Error(w, "all four paths are required", http.StatusBadRequest)
		return
	}
	writeJSON(w, verifyReport(req.Pub, req.Artifact, req.Manifest, req.Sig))
}

func (s *server) handleKeygen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Out string `json:"out"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}
	if req.Out == "" {
		req.Out = "publisher"
	}
	if strings.ContainsAny(req.Out, "\x00") {
		http.Error(w, "bad output name", http.StatusBadRequest)
		return
	}

	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	pubPath, keyPath := req.Out+".pub", req.Out+".key"
	if err := os.WriteFile(pubPath, pk.Bytes(), 0644); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := os.WriteFile(keyPath, sk.Bytes(), 0600); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"algorithm":   mldsa65.Scheme().Name(),
		"pub_path":    pubPath,
		"pub_bytes":   len(pk.Bytes()),
		"key_path":    keyPath,
		"key_bytes":   len(sk.Bytes()),
		"key_mode":    "0600",
	})
}

func (s *server) handleSign(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key            string `json:"key"`
		Artifact       string `json:"artifact"`
		TrainingSource string `json:"training_source"`
		Version        string `json:"version"`
		SigOut         string `json:"sig_out"`
		ManOut         string `json:"man_out"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}
	if req.Key == "" || req.Artifact == "" {
		http.Error(w, "key and artifact are required", http.StatusBadRequest)
		return
	}
	if req.SigOut == "" {
		req.SigOut = "model.sig"
	}
	if req.ManOut == "" {
		req.ManOut = "manifest.json"
	}

	start := time.Now()

	keyBytes, err := os.ReadFile(req.Key)
	if err != nil {
		http.Error(w, "reading key: "+err.Error(), http.StatusBadRequest)
		return
	}
	var sk mldsa65.PrivateKey
	if err := sk.UnmarshalBinary(keyBytes); err != nil {
		http.Error(w, "parsing key: "+err.Error(), http.StatusBadRequest)
		return
	}

	digest, size, err := hashArtifact(req.Artifact)
	if err != nil {
		http.Error(w, "hashing artifact: "+err.Error(), http.StatusBadRequest)
		return
	}

	m := Manifest{
		SchemaVersion:  schemaVer,
		ArtifactName:   req.Artifact,
		ArtifactBytes:  size,
		HashAlg:        hashAlgName,
		Digest:         hex.EncodeToString(digest),
		SigAlg:         sigAlgName,
		TrainingSource: req.TrainingSource,
		Version:        req.Version,
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
	}
	manifestBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := os.WriteFile(req.ManOut, manifestBytes, 0644); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Sign the exact bytes on disk, same as the CLI.
	onDisk, err := os.ReadFile(req.ManOut)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(&sk, onDisk, []byte(signCtx), false, sig); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := os.WriteFile(req.SigOut, sig, 0644); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, map[string]any{
		"manifest_path":  req.ManOut,
		"manifest_bytes": len(onDisk),
		"manifest_text":  string(onDisk),
		"sig_path":       req.SigOut,
		"sig_bytes":      len(sig),
		"digest":         m.Digest,
		"artifact_bytes": size,
		"elapsed":        time.Since(start).Round(time.Microsecond).String(),
	})
}

// handlePreview builds a manifest WITHOUT signing or writing anything, so the
// sign screen can show what will be signed before the key is touched.
func (s *server) handlePreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Artifact       string `json:"artifact"`
		TrainingSource string `json:"training_source"`
		Version        string `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}
	if req.Artifact == "" {
		http.Error(w, "artifact is required", http.StatusBadRequest)
		return
	}
	digest, size, err := hashArtifact(req.Artifact)
	if err != nil {
		http.Error(w, "hashing artifact: "+err.Error(), http.StatusBadRequest)
		return
	}
	m := Manifest{
		SchemaVersion:  schemaVer,
		ArtifactName:   req.Artifact,
		ArtifactBytes:  size,
		HashAlg:        hashAlgName,
		Digest:         hex.EncodeToString(digest),
		SigAlg:         sigAlgName,
		TrainingSource: req.TrainingSource,
		Version:        req.Version,
		CreatedAt:      "<set at signing time>",
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"manifest_text": string(b), "artifact_bytes": size, "digest": m.Digest})
}

// attackSpec is one row of the playground. Each mutates COPIES in a temp dir --
// the originals on disk are never touched.
type attackSpec struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	WantExit int    `json:"want_exit"`
	Why      string `json:"why"`
}

var attacks = []attackSpec{
	{"tamper_weights", "Flip one byte of the model", 4, "The digest binds the bytes. Check 3 re-hashes and refuses."},
	{"tamper_manifest", "Edit training_source in the manifest", 2, "Metadata is inside the signed region, so check 1 breaks."},
	{"rollback", "Rollback: v1 manifest+sig with a v2 artifact", 4, "Digests differ. But a COMPLETE authentic v1 bundle would pass -- signatures prove authenticity, never freshness."},
	{"alg_unsigned", "Algorithm confusion: edit sig_alg to Ed25519", 2, "The edit is inside the signed region, so check 1 kills it. Check 2 never runs -- this does NOT test check 2."},
	{"alg_signed", "Algorithm confusion: publisher SIGNS the Ed25519 manifest", 3, "Check 1 passes legitimately. Check 2 is what refuses. This is the only case that proves we never dispatch on the algorithm field."},
	{"wrong_key", "Wrong key: signed with key B, verified with key A", 2, "Verification is bound to a specific public key."},
	{"sig_truncated", "Signature truncated to half length", 2, "Malformed signature. Refused cleanly, no panic."},
	{"sig_empty", "Signature is 0 bytes", 2, "Malformed signature. Refused cleanly, no panic."},
	{"sig_random", "Signature is random bytes, correct length", 2, "Correct length, invalid signature. Lattice verification refuses."},
	{"missing_file", "Delete the signature file", 5, "Preflight names the missing path instead of reporting a false digest failure."},
	{"same_size", "Swap the artifact for a different file of the same size", 4, "Length is not identity. The digest binds content."},
}

func (s *server) handleAttacks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, attacks)
}

// runAttack copies the good bundle into a temp dir, mutates the copy, and runs
// the real runChecks against it. Originals are never modified.
func (s *server) handleAttack(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID       string `json:"id"`
		Pub      string `json:"pub"`
		Key      string `json:"key"`
		Artifact string `json:"artifact"`
		Manifest string `json:"manifest"`
		Sig      string `json:"sig"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}

	dir, err := os.MkdirTemp("", "modelsig-attack-")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer os.RemoveAll(dir)

	cp := func(src, name string) (string, error) {
		b, err := os.ReadFile(src)
		if err != nil {
			return "", err
		}
		dst := filepath.Join(dir, name)
		return dst, os.WriteFile(dst, b, 0644)
	}

	pub, err := cp(req.Pub, "publisher.pub")
	if err != nil {
		http.Error(w, "copying public key: "+err.Error(), http.StatusBadRequest)
		return
	}
	art, err := cp(req.Artifact, "model.onnx")
	if err != nil {
		http.Error(w, "copying artifact: "+err.Error(), http.StatusBadRequest)
		return
	}
	man, err := cp(req.Manifest, "manifest.json")
	if err != nil {
		http.Error(w, "copying manifest: "+err.Error(), http.StatusBadRequest)
		return
	}
	sig, err := cp(req.Sig, "model.sig")
	if err != nil {
		http.Error(w, "copying signature: "+err.Error(), http.StatusBadRequest)
		return
	}

	mutate := func() error {
		switch req.ID {
		case "tamper_weights":
			b, err := os.ReadFile(art)
			if err != nil {
				return err
			}
			if len(b) == 0 {
				return errors.New("artifact is empty, nothing to flip")
			}
			b[len(b)/2] ^= 0xff
			return os.WriteFile(art, b, 0644)

		case "tamper_manifest":
			b, err := os.ReadFile(man)
			if err != nil {
				return err
			}
			out := strings.Replace(string(b), "\"training_source\": \"", "\"training_source\": \"HACKED-", 1)
			return os.WriteFile(man, []byte(out), 0644)

		case "rollback", "same_size":
			b, err := os.ReadFile(art)
			if err != nil {
				return err
			}
			other := make([]byte, len(b))
			if _, err := rand.Read(other); err != nil {
				return err
			}
			return os.WriteFile(art, other, 0644)

		case "alg_unsigned":
			b, err := os.ReadFile(man)
			if err != nil {
				return err
			}
			out := strings.Replace(string(b), "\"sig_alg\": \"ML-DSA-65\"", "\"sig_alg\": \"Ed25519\"", 1)
			return os.WriteFile(man, []byte(out), 0644)

		case "alg_signed":
			b, err := os.ReadFile(man)
			if err != nil {
				return err
			}
			out := strings.Replace(string(b), "\"sig_alg\": \"ML-DSA-65\"", "\"sig_alg\": \"Ed25519\"", 1)
			if err := os.WriteFile(man, []byte(out), 0644); err != nil {
				return err
			}
			// The REAL publisher key signs the edited manifest, so check 1 passes.
			keyBytes, err := os.ReadFile(req.Key)
			if err != nil {
				return fmt.Errorf("this attack needs the private key: %w", err)
			}
			var sk mldsa65.PrivateKey
			if err := sk.UnmarshalBinary(keyBytes); err != nil {
				return err
			}
			onDisk, err := os.ReadFile(man)
			if err != nil {
				return err
			}
			ns := make([]byte, mldsa65.SignatureSize)
			if err := mldsa65.SignTo(&sk, onDisk, []byte(signCtx), false, ns); err != nil {
				return err
			}
			return os.WriteFile(sig, ns, 0644)

		case "wrong_key":
			_, osk, err := mldsa65.GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			onDisk, err := os.ReadFile(man)
			if err != nil {
				return err
			}
			ns := make([]byte, mldsa65.SignatureSize)
			if err := mldsa65.SignTo(osk, onDisk, []byte(signCtx), false, ns); err != nil {
				return err
			}
			return os.WriteFile(sig, ns, 0644)

		case "sig_truncated":
			b, err := os.ReadFile(sig)
			if err != nil {
				return err
			}
			return os.WriteFile(sig, b[:len(b)/2], 0644)

		case "sig_empty":
			return os.WriteFile(sig, nil, 0644)

		case "sig_random":
			b := make([]byte, mldsa65.SignatureSize)
			if _, err := rand.Read(b); err != nil {
				return err
			}
			return os.WriteFile(sig, b, 0644)

		case "missing_file":
			return os.Remove(sig)
		}
		return fmt.Errorf("unknown attack %q", req.ID)
	}

	if err := mutate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	res := verifyReport(pub, art, man, sig)
	var want int
	var why string
	for _, a := range attacks {
		if a.ID == req.ID {
			want, why = a.WantExit, a.Why
		}
	}
	writeJSON(w, map[string]any{
		"result":    res,
		"want_exit": want,
		"held":      res.ExitCode == want,
		"why":       why,
	})
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	port := fs.Int("port", 8731, "port to listen on (127.0.0.1 only)")
	if err := fs.Parse(args); err != nil {
		die("serve: %v", err)
	}

	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		die("serve: generating token: %v", err)
	}
	token := hex.EncodeToString(raw)

	tmpl, err := template.ParseFS(uiFS, "ui/*.html")
	if err != nil {
		die("serve: parsing ui templates: %v", err)
	}
	s := &server{token: token, tmpl: tmpl}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/verify", s.requireToken(s.handleVerify))
	mux.HandleFunc("/api/keygen", s.requireToken(s.handleKeygen))
	mux.HandleFunc("/api/sign", s.requireToken(s.handleSign))
	mux.HandleFunc("/api/preview", s.requireToken(s.handlePreview))
	mux.HandleFunc("/api/attack", s.requireToken(s.handleAttack))
	mux.HandleFunc("/api/attacks", s.requireToken(s.handleAttacks))

	// Bind loopback explicitly. Never 0.0.0.0 -- the private key is on this box.
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		die("serve: %v", err)
	}

	url := fmt.Sprintf("http://%s/?t=%s", addr, token)
	fmt.Println("modelsig serve")
	fmt.Println("  listening on : " + addr + " (loopback only)")
	fmt.Println("  working dir  : " + mustCwd())
	fmt.Println()
	fmt.Println("  open this URL (the token is required):")
	fmt.Println("  " + url)
	fmt.Println()
	fmt.Println("  the private key never leaves this machine; nothing is uploaded.")

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	if err := srv.Serve(ln); err != nil {
		die("serve: %v", err)
	}
}
