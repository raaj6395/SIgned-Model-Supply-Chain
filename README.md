# modelsig

## 1. What it does

`modelsig` signs a machine-learning model artefact with a post-quantum
signature (ML-DSA-65, FIPS 204) and refuses to load that artefact if
verification fails. It signs a small JSON manifest containing the artefact's
streamed SHA-256 digest and its provenance metadata, rather than signing the
model bytes directly. Verification runs four ordered checks and the artefact is
never opened for use unless all of them pass.

## 2. How to run

Requires **Go 1.25.6** and **github.com/cloudflare/circl v1.6.5** (declared in
`go.mod`, fetched automatically by `go build`).

The fastest path — builds the binary, generates its own fixtures in
`demo-work/`, and runs all 22 cases:

```sh
./demo.sh
```

`.gitignore` excludes `model.onnx`, `manifest.json`, `*.sig`, `publisher.key`
and `publisher.pub`, so a clean clone contains **none** of them. To drive the
tool by hand, generate them first:

```sh
go build -o modelsig .

# 1. keys (publisher.pub 1952 B, publisher.key 4032 B mode 0600)
./modelsig keygen -o publisher

# 2. a dummy artefact and the publisher metadata
head -c 1048576 /dev/urandom > model.onnx
cat > meta.json <<'META'
{
  "training_source": "imagenet-1k subset A, commit 9f2c1ab",
  "version": "v1.0.0"
}
META

# 3. sign -> writes manifest.json and model.sig
./modelsig sign -k publisher.key -i model.onnx -m meta.json -o model.sig

# 4. verify, then load
./modelsig verify -p publisher.pub -i model.onnx -m manifest.json -s model.sig
./modelsig load   -p publisher.pub -i model.onnx -m manifest.json -s model.sig
```

**Flag ambiguity, and how it was resolved:** the brief gives `sign -m meta.json`
but `verify -m manifest.json` — the same flag naming two different files.
`sign -m` is the *publisher input* (training source, version); `sign` writes the
manifest to `manifest.json` (override with `-man`), and `verify -m` is that
*generated manifest*. Two files, one flag letter, disambiguated by subcommand.

**Platforms:** run on macOS 15 (Darwin 24.5.0, arm64) under `bash`, `/bin/sh`
and `dash` — 22/22 pass in each. `dash` is Debian and Ubuntu's `/bin/sh`, so the
script is portable in practice, but **Linux is not verified**: the Go build and
the binary have never been executed there. `shellcheck` is not installed on the
build machine and was not run.

## 2b. Web UI

`modelsig serve` starts a local-only web interface on `127.0.0.1` with four
screens: keygen, sign, verify, and a live attack playground.

```sh
./modelsig serve
# open the printed URL -- it carries a required per-run token
```

Nothing is uploaded. The browser sends file *paths*; the Go process on the same
machine streams them from disk, so a multi-gigabyte model still hashes in
constant memory. The private key never leaves the machine and is never sent over
the socket.

**Why it is not a hosted app:** if a server signed on the publisher's behalf,
whoever ran that server could impersonate any publisher, and the tool would stop
proving authorship. Local-only signing is the whole point.

**Access control:** binding to loopback stops remote hosts but not local browsers
— any page you visit can POST to `127.0.0.1`. A 128-bit per-run token in the URL,
plus an `Origin` check, is the actual gate.

The web UI never reimplements the checks: `/api/verify` calls the same
`runChecks()` the CLI uses, so the two cannot disagree. Verified by signing a
bundle in the browser and verifying it with the CLI.

## 2c. React web UI

```sh
make          # builds the WASM module and the CLI
./modelsig web
# open http://127.0.0.1:8080
```

Three pages: **Publisher** (generate keys, select a model, sign), **Consumer**
(supply the four files, watch the checks run), **Attacks** (build a valid bundle
in the browser, then attack it).

**All cryptography runs in the browser via WebAssembly** — the same Go code as
the CLI, compiled with `GOOS=js GOARCH=wasm`. The Go server is a static file
server and nothing else: it never receives a private key, never receives a model
file, and its verdict is never trusted, because the consumer verifies locally.

This matters. If the server signed on the publisher's behalf, whoever ran it
could impersonate any publisher and the tool would stop proving authorship. If
the server verified, the consumer would have to trust it. Neither happens.

The model is streamed through SHA-256 in 1 MB chunks in the browser, so a
multi-gigabyte file never enters memory whole — the same property the CLI has.

**Interop is verified, not assumed:** a keypair generated in the browser, used
to sign a manifest in the browser, produces a bundle the CLI accepts with
`exit 0`. The browser's digest also matches system `shasum -a 256`.

## 3. Failure cases and exit codes

Exit codes: `0` success, `2` check 1 signature, `3` check 2 algorithm,
`4` check 3 digest, `5` preflight, missing or unreadable input.
(`2` is also emitted for bad invocation — overloaded, see §8.)

★ marks the five cases the brief requires demonstrated live.

| # | Case | Exit | Caught by |
|---|---|---|---|
| 1 | keygen | 0 | — |
| 2 | sign v1 | 0 | — |
| 3 | load verified artefact | 0 | — |
| 4 | ★ tampered weights, one byte flipped | 4 | check 3 digest |
| 5 | ★ tampered manifest, `training_source` edited | 2 | check 1 signature |
| 6 | ★ rollback, valid v1 manifest + sig with v2 artefact | 4 | check 3 digest |
| 7 | ★ algorithm confusion, `sig_alg` edited to `Ed25519` | 2 | check 1 signature |
| 8 | ★ algorithm confusion, **publisher-signed** (4b) | 3 | check 2 algorithm |
| 9 | ★ wrong key, signed with B verified with A | 2 | check 1 signature |
| 10 | missing public key | 5 | preflight |
| 11 | missing artefact | 5 | preflight |
| 12 | missing manifest | 5 | preflight |
| 13 | missing signature | 5 | preflight |
| 14 | signature truncated to half length | 2 | check 1 signature |
| 15 | signature is 0 bytes | 2 | check 1 signature |
| 16 | signature is random bytes, correct length | 2 | check 1 signature |
| 17 | public key truncated by 10 bytes | 2 | check 1, key unpack |
| 18 | manifest is 0 bytes | 2 | check 1 signature |
| 19 | artefact swapped for a different file of the same size | 4 | check 3 digest |
| 20 | artefact is 0 bytes, signed and verified | 0 | — |
| 21 | no artefact bytes printed on refusal (grep) | — | gate assertion |
| 22 | no `LOADED` line on refusal (grep) | — | gate assertion |

Cases 7 and 8 are both "algorithm confusion" and they are **not** the same test.
Case 7 edits `sig_alg` inside the signed region, so check 1 kills it and check 2
never runs — it proves the signature works, not the algorithm check. Case 8 has
the real `publisher.key` sign a manifest declaring `Ed25519`, verified against
the real `publisher.pub`: check 1 passes legitimately and **check 2** is what
refuses. Only case 8 exercises "never dispatch on the manifest algorithm field".

`demo.sh` asserts the exact exit code of every case and exits 1 if any case
misbehaves. Verified by deliberately inverting one expectation.

## 4. Non-goals

Quoted verbatim from the brief:

- "No key management, no HSM, no keyring. The private key sits on disk in a file."
- "No certificate chain, no root of trust, no revocation."
- "No real ONNX or pickle parsing. The artefact is an opaque byte stream."
- "No hybrid classical+PQ signature."
- "No transparency log or Rekor-style witness."

## 5. What is real vs. faked

Real: the ML-DSA-65 keypair, signature and verification are `cloudflare/circl`
v1.6.5, not a stub. Sizes are measured from serialised keys, not quoted:
pk 1952 B, sk 4032 B, sig 3309 B. The streaming property is measured — a 2 GB
artefact hashes at 4.25 MB peak RSS. The digest was cross-checked against system
`shasum`.

Faked, hardcoded or assumed (`grep -n "FAKE:\|GUESS:" main.go`):

- **`model.onnx` is 1 MB of `/dev/urandom`.** Not a real model; we never parse ONNX.
- **The manifest is deterministic, not canonical.** Go fixes field order from the
  struct and escapes `<`, `>`, `&` as `<` etc., which RFC 8785 canonical
  JSON does not. Harmless here because verify never re-marshals — it checks the
  signature over the exact bytes read from disk — but it would break a
  cross-language verifier. Marked `// GUESS:` at `main.go:173`.
- **The private key is a plaintext file on disk.** Mode 0600 is the only protection.
- **No key distribution.** `publisher.pub` is trusted because it is on disk.
- **No expiry, no revocation, no transparency log.** A signature is valid forever.
- **`artifact_name` records the path as passed to `-i`.** The digest is what
  binds; the field must not be treated as a filesystem path.
- **`created_at` is self-asserted.** Signed, so unforgeable, but checked against nothing.
- **The `artifact_bytes` comparison at `main.go:306` is unreachable** — it runs
  after the digest compare, so it can only fire on a SHA-256 collision between
  files of different lengths.
- **`len(sig)` is never validated by our code.** Safe only because circl's
  `unpackedSignature.Unpack` rejects `len != 3309` before touching the buffer.
- **Linux is unverified.** See §2.
- **FIPS 204 itself was never consulted.** The key and signature sizes come from
  running the library, not from reading the standard.

## 6. The design decision

The signature covers the manifest, not the artefact bytes.

**For:** one 3309-byte signature covers an artefact of any size and covers the
provenance metadata at the same time, so an attacker cannot rewrite the training
source while keeping the weights.

**Against:** the artefact is bound in only by SHA-256, so security rests on the
hash and on the correctness of the digest comparison, not on the signature alone.

## 7. What I do not understand

## 8. What I would do with two more days

1. **Fix the TOCTOU between hashing and loading.** `hashArtifact` opens the path
   at `main.go:295` and `load` opens the same path again at `main.go:365` — two
   separate `os.Open` calls, so the file can change between them. Open the
   artefact **once**, hash from that handle, `Seek(0, io.SeekStart)`, and read
   from the same fd, so the verified bytes and the loaded bytes are provably the
   same inode. This is the most serious defect in the tool.
2. **Validate `len(sig)` in our own code** rather than relying on circl's
   `Unpack` to reject wrong-length input. It is correct today; it becomes a live
   bug the moment the library is swapped.
3. **RFC 8785 canonical JSON**, so a non-Go verifier can reproduce the signed
   bytes.
4. **A separate exit code for bad invocation.** `2` currently means both "you
   invoked me wrong" and "check 1 signature failed". `64` (`EX_USAGE`) would
   disambiguate.
5. **Put a real parser behind the gate** so the verify-before-parse ordering is
   actually tested. Today nothing is parsed, so the property is correct in the
   code but unexercised by the demo.

See [THREAT_MODEL.md](THREAT_MODEL.md) for assets, trust boundaries and the
numbered threat list, and [NOTES.md](NOTES.md) for the demo crib sheet.
