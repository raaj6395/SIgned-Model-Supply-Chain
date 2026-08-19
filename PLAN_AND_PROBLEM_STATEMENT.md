# Option 4 — Signed Model Supply Chain

## Problem statement

You downloaded a model file off the internet. How do you know nobody tampered
with the weights?

Build a Go command-line tool, `modelsig`, that establishes provenance and
integrity for a machine-learning model artefact using a post-quantum digital
signature, and refuses to load an artefact that fails verification.

### The scenario to defend

A publisher trains a model and releases `model.onnx`. A consumer downloads it
from a mirror they do not control and loads it into a production inference
process. Between publisher and consumer sit: a CDN, a package registry, a
corporate proxy, and a disk. Any of them can change bytes. The consumer must be
able to establish — offline, with only the publisher's public key — that the
artefact is byte-identical to what the publisher released, and that the metadata
describing it (training source, version, hash) was not altered independently.

The signature must be post-quantum, because a model released today may still be
in production when a cryptographically relevant quantum computer exists, and an
adversary who can forge the publisher's signature retroactively can ship
poisoned weights that verify cleanly.

### Functional requirements

**`modelsig keygen -o publisher`**
Generate an ML-DSA-65 keypair (FIPS 204). Write `publisher.pub` and
`publisher.key`. Print both key sizes in bytes.

**`modelsig sign -k publisher.key -i model.onnx -m meta.json -o model.sig`**
1. Hash the artefact with SHA-256, streaming — do not read a multi-gigabyte
   file into memory.
2. Build a **manifest**: a canonical JSON document containing at minimum the
   artefact filename, its byte length, its SHA-256 digest, the hash algorithm
   name, the signature algorithm name, a schema version, the training source,
   and a creation timestamp.
3. Sign the serialised manifest bytes. Emit a **detached** signature file.
4. Print the signature size and the time taken.

**`modelsig verify -p publisher.pub -i model.onnx -m manifest.json -s model.sig`**
1. Verify the signature over the manifest bytes. If it fails: refuse.
2. Check the manifest's declared algorithm matches what the verifier expects.
   If the manifest says `Ed25519` but the tool is an ML-DSA verifier: refuse.
   **Never** dispatch on an attacker-supplied algorithm field.
3. Re-hash the artefact and compare against the manifest digest, in constant
   time. If it differs: refuse.
4. Only on success, print the verified provenance metadata.

**`modelsig load -p publisher.pub ...`**
The gate. Runs `verify`, and **only if it passes** opens the artefact for use.
On any failure: print which check failed, exit non-zero, and do not open,
deserialise, or execute anything. Verification happens *before* parsing, not
after.

### Failure cases that must be demonstrated live

1. **Tampered weights** — flip one byte in `model.onnx`. Digest mismatch.
2. **Tampered manifest** — edit the declared training source or the digest.
   Signature mismatch.
3. **Mix-and-match / rollback** — take a validly signed manifest for v1 and
   present it alongside the v2 artefact. Must fail, and you must be able to say
   *why* this class of attack is only partly solved by signing.
4. **Algorithm confusion** — a manifest declaring a different signature
   algorithm than the one actually used. Must refuse, not attempt.
5. **Wrong key** — a valid signature from a different publisher. Must refuse.

### The AI layer

Have an LLM produce a threat model for this design. Then critique it yourself in
writing and state what it missed. The critique is the graded artefact, not the
threat model. Candidate gaps to check whether it found:

- Key distribution. The whole scheme reduces to "how did you get the public
  key?" Signing solves nothing if the attacker also serves the key.
- Rollback / replay of an older, validly signed release.
- No expiry, no revocation, no transparency log.
- Deserialisation RCE firing before verification if you load first.
- The signature covers the manifest, not the file — so the binding is only as
  strong as SHA-256 and the correctness of the comparison.
- Nothing binds the manifest to a *particular consumer* or *point in time*.

### Non-goals — say these out loud in the README

- No key management, no HSM, no keyring. The private key sits on disk in a file.
- No certificate chain, no root of trust, no revocation.
- No real ONNX or pickle parsing. The artefact is an opaque byte stream.
- No hybrid classical+PQ signature.
- No transparency log or Rekor-style witness.

### Design decision to be ready to defend

**What does the signature cover?** Signing a manifest containing the artefact
digest, rather than signing the artefact bytes directly, keeps the signature
small, lets metadata be covered by the same signature, and lets you verify
provenance before touching the payload. The cost: an extra indirection whose
security rests entirely on the hash, and a signature that says nothing about
*when* or *to whom* the artefact was released.

---

## Build plan — 90 minutes

Commit at the end of every block. Never leave `main` broken.

**Block 1 (0:00–0:10) — Prove the primitive works.**
`go mod init modelsig`, `go get github.com/cloudflare/circl`. One `main.go`:
generate an ML-DSA-65 keypair, sign the literal string `hello`, verify it, print
public key size, private key size, signature size. Nothing else.
*Exit condition: real numbers on screen from a real PQC library.*

**Block 2 (0:10–0:25) — Manifest and sign.**
`keygen` and `sign` subcommands. Streaming SHA-256. Manifest struct, marshalled
deterministically. Detached `.sig` on disk.
*Exit condition: three files on disk — artefact, manifest, signature.*

**Block 3 (0:25–0:40) — Verify and the load gate.**
`verify` and `load`. All four checks in the order specified above. Every refusal
path prints which check failed and exits non-zero.
*Exit condition: happy path passes, and you have not yet tried to break it.*

**Block 4 (0:40–0:55) — Break it on purpose.**
A `demo.sh` that runs the happy path then all five failure cases in sequence,
each with a printed header. This script **is** the five-minute demo.
*Exit condition: the script runs top to bottom without you touching the keyboard.*

**Block 5 (0:55–1:10) — AI layer.**
LLM writes the threat model into `THREAT_MODEL.md`. You append a section headed
"What this missed" and fill it in yourself. Log the exchange in `AI_LOG.md`.

**Block 6 (1:10–1:25) — Write-up.**
`README.md`: what it does, how to run, what is real vs faked, what I do not
understand, what I would do with two more days. Finish `AI_LOG.md`.

**Block 7 (1:25–1:30) — Rehearse.**
Run `demo.sh` once, out loud, narrating. Fix nothing. Decide which single design
decision you will name as the one you are least sure about.

### Cut order if you are behind

Cut failure cases 4 and 5 first. Cut the `load` subcommand and fold it into
`verify`. Cut the timing output. **Never cut** the tamper demo, `AI_LOG.md`, or
the "what I do not understand" section.
