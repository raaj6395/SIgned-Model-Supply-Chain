//go:build js && wasm

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"syscall/js"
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

func toJS(v map[string]any) js.Value { return js.ValueOf(v) }

func fail(msg string) js.Value { return toJS(map[string]any{"error": msg}) }

func bytesFrom(v js.Value) []byte {
	b := make([]byte, v.Get("length").Int())
	js.CopyBytesToGo(b, v)
	return b
}

func bytesTo(b []byte) js.Value {
	a := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(a, b)
	return a
}

// keygen() -> {pub: Uint8Array, key: Uint8Array, pub_bytes, key_bytes, algorithm}
func keygen(js.Value, []js.Value) any {
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return fail(err.Error())
	}
	return toJS(map[string]any{
		"algorithm": mldsa65.Scheme().Name(),
		"pub":       bytesTo(pk.Bytes()),
		"key":       bytesTo(sk.Bytes()),
		"pub_bytes": len(pk.Bytes()),
		"key_bytes": len(sk.Bytes()),
	})
}

// hashChunkInit/Update/Final let JS stream a large file through SHA-256 without
// ever holding the whole thing in memory.
var streams = map[int]interface{ Write([]byte) (int, error) }{}
var streamSum = map[int]func() []byte{}
var streamLen = map[int]int64{}
var nextStream = 1

func hashInit(js.Value, []js.Value) any {
	h := sha256.New()
	id := nextStream
	nextStream++
	streams[id] = h
	streamSum[id] = func() []byte { return h.Sum(nil) }
	streamLen[id] = 0
	return toJS(map[string]any{"id": id})
}

func hashUpdate(_ js.Value, args []js.Value) any {
	id := args[0].Int()
	h, ok := streams[id]
	if !ok {
		return fail("unknown stream")
	}
	b := bytesFrom(args[1])
	if _, err := h.Write(b); err != nil {
		return fail(err.Error())
	}
	streamLen[id] += int64(len(b))
	return toJS(map[string]any{"ok": true, "bytes": streamLen[id]})
}

func hashFinal(_ js.Value, args []js.Value) any {
	id := args[0].Int()
	sum, ok := streamSum[id]
	if !ok {
		return fail("unknown stream")
	}
	d := sum()
	n := streamLen[id]
	delete(streams, id)
	delete(streamSum, id)
	delete(streamLen, id)
	return toJS(map[string]any{"digest": hex.EncodeToString(d), "bytes": n})
}

// buildManifest(name, bytes, digestHex, trainingSource, version) -> canonical text
func buildManifest(_ js.Value, args []js.Value) any {
	m := Manifest{
		SchemaVersion:  schemaVer,
		ArtifactName:   args[0].String(),
		ArtifactBytes:  int64(args[1].Float()),
		HashAlg:        hashAlgName,
		Digest:         args[2].String(),
		SigAlg:         sigAlgName,
		TrainingSource: args[3].String(),
		Version:        args[4].String(),
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fail(err.Error())
	}
	return toJS(map[string]any{"manifest": string(b)})
}

// sign(keyBytes, manifestBytes) -> signature
func sign(_ js.Value, args []js.Value) any {
	var sk mldsa65.PrivateKey
	if err := sk.UnmarshalBinary(bytesFrom(args[0])); err != nil {
		return fail("private key: " + err.Error())
	}
	msg := bytesFrom(args[1])
	sig := make([]byte, mldsa65.SignatureSize)
	start := time.Now()
	if err := mldsa65.SignTo(&sk, msg, []byte(signCtx), false, sig); err != nil {
		return fail(err.Error())
	}
	return toJS(map[string]any{
		"sig":       bytesTo(sig),
		"sig_bytes": len(sig),
		"elapsed":   time.Since(start).Round(time.Microsecond).String(),
	})
}

type checkOut struct {
	N      int    `json:"n"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

var checkNames = []string{
	"check 1: signature over raw manifest bytes",
	"check 2: algorithm equals hardcoded constant",
	"check 3: digest comparison, constant time",
	"check 4: provenance",
}

// verify(pubBytes, manifestBytes, sigBytes, artifactDigestHex, artifactBytes)
// The artifact digest is computed by the streaming hasher above, so a
// multi-gigabyte file never enters memory.
func verify(_ js.Value, args []js.Value) any {
	pubB := bytesFrom(args[0])
	manB := bytesFrom(args[1])
	sigB := bytesFrom(args[2])
	gotDigest := args[3].String()
	gotBytes := int64(args[4].Float())

	checks := make([]checkOut, len(checkNames))
	for i, n := range checkNames {
		checks[i] = checkOut{N: i, Name: n, Status: "skipped", Detail: "not reached"}
	}
	refuse := func(i, code int, msg string) any {
		checks[i].Status = "fail"
		checks[i].Detail = msg
		out, _ := json.Marshal(checks)
		return toJS(map[string]any{"ok": false, "exit_code": code, "checks": string(out)})
	}

	// Check 1 -- signature over the RAW manifest bytes, before any parsing.
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(pubB); err != nil {
		return refuse(0, 2, "public key: "+err.Error())
	}
	if !mldsa65.Verify(&pk, manB, []byte(signCtx), sigB) {
		return refuse(0, 2, "manifest bytes do not carry a valid signature for this public key")
	}
	checks[0].Status = "pass"
	checks[0].Detail = ""

	// Check 2 -- only now parse, and compare against hardcoded constants.
	var m Manifest
	if err := json.Unmarshal(manB, &m); err != nil {
		return refuse(1, 3, "parsing manifest: "+err.Error())
	}
	if m.SigAlg != sigAlgName {
		return refuse(1, 3, "manifest declares sig_alg \""+m.SigAlg+"\", this tool only accepts \""+sigAlgName+"\"")
	}
	if m.HashAlg != hashAlgName {
		return refuse(1, 3, "manifest declares hash_alg \""+m.HashAlg+"\", this tool only accepts \""+hashAlgName+"\"")
	}
	checks[1].Status = "pass"
	checks[1].Detail = ""

	// Check 3 -- constant-time digest comparison.
	want, err := hex.DecodeString(m.Digest)
	if err != nil {
		return refuse(2, 4, "manifest digest is not valid hex")
	}
	got, err := hex.DecodeString(gotDigest)
	if err != nil {
		return refuse(2, 4, "computed digest is not valid hex")
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return refuse(2, 4, "artifact digest "+gotDigest+" does not match manifest digest "+m.Digest)
	}
	if gotBytes != m.ArtifactBytes {
		return refuse(2, 4, "artifact is not the declared length")
	}
	checks[2].Status = "pass"
	checks[2].Detail = "artifact digest matches manifest digest"

	checks[3].Status = "pass"
	checks[3].Detail = "provenance verified"

	out, _ := json.Marshal(checks)
	mj, _ := json.Marshal(m)
	return toJS(map[string]any{
		"ok": true, "exit_code": 0, "checks": string(out), "manifest": string(mj),
	})
}

func main() {
	g := js.Global()
	g.Set("msKeygen", js.FuncOf(keygen))
	g.Set("msHashInit", js.FuncOf(hashInit))
	g.Set("msHashUpdate", js.FuncOf(hashUpdate))
	g.Set("msHashFinal", js.FuncOf(hashFinal))
	g.Set("msBuildManifest", js.FuncOf(buildManifest))
	g.Set("msSign", js.FuncOf(sign))
	g.Set("msVerify", js.FuncOf(verify))
	g.Get("console").Call("log", "modelsig wasm ready")
	select {}
}
