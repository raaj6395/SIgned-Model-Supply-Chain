# SOLUTION.md — how `modelsig` works, step by step

Theory and design only. No implementation in this document. Every number below
that concerns ML-DSA-65 was measured on this machine, not recalled — see
§9 for how it was measured and what is still unverified.

---

## Deviations from this design — 2026-08-19

This document was written before the code. The build diverged from it in the
following ways. Nothing below is a correction to the document; it is a record
of where the shipped tool differs from the plan and why.

- **Flat manifest fields, not a nested `metadata` map.** The build spec required
  no maps, no floats, no `interface{}`. `training_source` and `version` are
  top-level string fields. A map would also have made the signed byte sequence
  depend on Go's map-marshalling behaviour.
- **Literal `manifest.json`, not a derived `model.manifest.json`.** The doc had
  `sign` deriving the manifest name from `-o`. The build spec named the file
  directly. `sign` takes an optional `-man` flag defaulting to `manifest.json`.
- **Field names shortened.** `artefact_sha256` → `digest`, `hash_algorithm` →
  `hash_alg`, `signature_algorithm` → `sig_alg`, and every `artefact_*` →
  `artifact_*` (US spelling, to match the flag and struct names in the code).
- **A `version` field was added.** The doc's manifest had no version; the build
  spec required one, read from `meta.json`.
- **`io.Copy`, not `io.CopyBuffer` with an explicit 64 KiB/1 MiB buffer.** The
  build spec named `io.Copy`. It uses a 32 KiB internal buffer, so the
  constant-memory property holds either way — measured at 4.25 MB peak RSS
  hashing a 2 GB artifact.
- **A fifth exit code and a preflight check were added.** The doc described
  three refusal paths. Missing or unreadable inputs were being reported as
  signature or digest failures, which was a wrong error message rather than a
  missing one, so `preflight()` now exits 5 naming the offending path.
- **A `signraw` subcommand was added.** Not in the doc. It signs an arbitrary
  file's exact bytes, and exists so the demo can produce a legitimately signed
  manifest that declares the wrong algorithm — the only way to exercise check 2.
- **An `artifact_bytes` length comparison was added to check 3.** Not in the
  doc. It sits after the digest comparison, so it is unreachable in practice —
  see the note in NOTES.md. Kept, but it earns nothing.
- **The refusal message was narrowed.** The doc implies the artifact is never
  opened on failure. Check 3 must open it to hash it, so the message now says
  "not opened **for use**", which is what `load` actually guarantees.

Section 12's list of unverified claims still stands, with one addition: the
streaming property is now measured (2 GB → 4.25 MB peak RSS), and FIPS 204
itself has still not been consulted for the key and signature sizes.

## 1. The one-sentence idea

The publisher signs a **small JSON manifest that contains the artefact's
SHA-256 digest**, not the artefact itself; the consumer verifies that signature
first, and only then re-hashes the artefact to check it matches the digest the
signature vouched for. Trust flows: public key → signature → manifest → digest →
bytes on disk.

If any link breaks, nothing gets opened.

---

## 2. The trust chain, drawn out

```
publisher.key ──signs──> manifest bytes ──contains──> sha256(model.onnx)
                              │                              │
                          model.sig                          │
                              │                              │
consumer: publisher.pub ──verifies──> manifest bytes         │
                                          │                  │
                              re-hash model.onnx ────compare─┘
                                          │
                                    only now: open the file
```

Two independent things are being established, and it matters that they are
separate:

| Property | Established by | Breaks if |
|---|---|---|
| **Authenticity** — the publisher wrote this manifest | ML-DSA-65 signature over the manifest bytes | private key stolen, or wrong public key trusted |
| **Integrity** — these bytes are the ones the manifest describes | SHA-256 digest comparison | SHA-256 collision, or a sloppy comparison |

The signature says nothing about the artefact directly. It only says "the
publisher asserts this digest". The artefact is bound in by the hash function
alone. That indirection is the central design decision and §8 defends it.

---

## 3. Why ML-DSA-65 specifically

ML-DSA is the FIPS 204 standardisation of CRYSTALS-Dilithium — a lattice
signature scheme whose security rests on Module-LWE and Module-SIS, not on
factoring or discrete log. Shor's algorithm does not apply to it, which is the
whole point: a model signed today may still be running in 2035, and a signature
scheme broken retroactively lets an adversary ship poisoned weights that verify
cleanly against the original public key.

**Measured sizes for ML-DSA-65 (run on this machine, `circl v1.6.5`):**

| Item | Bytes |
|---|---|
| Public key | 1952 |
| Private key | 4032 |
| Signature | 3309 |
| Seed | 32 |

For contrast, Ed25519 is 32 / 64 / 64. The signature is ~50× larger. This is
exactly why we sign a manifest rather than chunks of the artefact — one 3309-byte
signature covers a 10 GB file.

Parameter-set choice: ML-DSA-65 sits at NIST security category 3. ML-DSA-44
(cat 2) would be smaller, ML-DSA-87 (cat 5) larger. 65 is the middle default and
the one the task names; there is no independent justification beyond that.

---

## 4. `keygen` — step by step

```
modelsig keygen -o publisher
```

1. Draw 32 bytes from `crypto/rand` (the OS CSPRNG). ML-DSA-65 derives the
   entire keypair deterministically from this seed.
2. Expand the seed into the keypair via the library. **Never implement the
   lattice arithmetic.**
3. Serialise the public key to `publisher.pub` (1952 bytes) and the private key
   to `publisher.key` (4032 bytes).
4. Write the private key with mode `0600`. This is the only key-hygiene measure
   in the system.
5. Print both sizes so the numbers on screen come from a real library, not from
   a README.

**What is deliberately absent:** no passphrase, no KDF, no HSM, no keyring. The
private key is a plaintext file on disk. Anyone who reads that file becomes the
publisher, permanently, with no way to revoke.

---

## 5. `sign` — step by step

```
modelsig sign -k publisher.key -i model.onnx -m meta.json -o model.sig
```

**Step 1 — stream the hash.**
Open the artefact and copy it into a SHA-256 hasher through a fixed buffer
(64 KiB or 1 MiB). Memory stays constant regardless of file size. A 10 GB model
must never be read into RAM — that is both an OOM and a denial-of-service
surface.

**Step 2 — build the manifest.**
A JSON document with, at minimum:

```json
{
  "schema_version": 1,
  "artefact_name": "model.onnx",
  "artefact_bytes": 4718592,
  "hash_algorithm": "SHA-256",
  "artefact_sha256": "<64 hex chars>",
  "signature_algorithm": "ML-DSA-65",
  "training_source": "imagenet-1k, subset A, commit 9f2c1ab",
  "created_at": "2026-08-19T11:04:22Z"
}
```

**Step 3 — serialise canonically.**
This is the step that silently breaks everything if you get it wrong. The
signature covers *bytes*, not a Go struct. If the verifier re-marshals the
manifest and produces even one different byte — a reordered key, a changed
space, a different float rendering — the signature fails on an honest file and
the tool becomes untrustworthy noise.

Two ways out, and only one is safe:

- **Sign exactly the bytes that get written to disk, and verify over exactly the
  bytes read back from disk.** Never re-marshal on the verify side. This is the
  choice here.
- Define a strict canonical form (sorted keys, no insignificant whitespace,
  fixed number rendering) and re-derive it identically on both sides. More
  fragile, more code, and the failure mode is silent.

So: marshal once, write those bytes to `manifest.json`, sign *those same bytes*.
The verifier reads the file as an opaque blob, verifies it, and only then parses
it.

**Step 4 — sign, detached.**
Feed the manifest bytes to the ML-DSA-65 signer. Write the 3309-byte signature
to `model.sig` as its own file. Detached rather than embedded because the
artefact stays byte-identical to what the publisher shipped — no wrapper format,
no re-encoding, and the consumer can hash the file they actually downloaded.

The library exposes a `ctx` (context string) parameter that is bound into the
signature. Using it — e.g. `"modelsig/v1"` — would give domain separation, so a
signature produced by this tool cannot be replayed as a signature in some other
protocol that happens to use the same key. Confirmed by measurement: verifying
with a different `ctx` than was used to sign returns false.

**Step 5 — print** the signature size and elapsed time. Observable numbers, per
the repo rule that every "it worked" claim needs one.

---

## 6. `verify` — step by step, and the order is the design

```
modelsig verify -p publisher.pub -i model.onnx -m manifest.json -s model.sig
```

The four checks run **in this order**, and each one refuses loudly before the
next runs. The order is not cosmetic — it is what keeps untrusted data away from
any parser.

**Check 1 — signature over the manifest bytes.**
Read `manifest.json` as raw bytes. Read `model.sig`. Read `publisher.pub`.
Verify. At this point the manifest is still an unparsed blob; we do not know or
care what is inside it. If verification fails: print `FAIL: signature`, exit
non-zero, stop.

*Why first:* everything downstream reads fields out of the manifest. Until the
signature passes, every one of those fields is attacker-controlled input.

**Check 2 — algorithm is what we expect.**
Now parse the JSON. Compare `signature_algorithm` against the hardcoded constant
`"ML-DSA-65"` and `hash_algorithm` against `"SHA-256"`. Mismatch: refuse.

*Why this is not redundant:* the check is not "is this algorithm supported" — it
is "is this the algorithm this binary is". **Never dispatch on the algorithm
field.** A verifier that reads `"alg": "Ed25519"` and helpfully switches to an
Ed25519 code path is the JWT `alg: none` bug rebuilt from scratch. The field is
compared as data and never used to select code. Here the field is inside the
signed region, so an attacker cannot edit it without breaking check 1 — but the
comparison must exist anyway, because a future version that supports two
algorithms will have a real dispatch point, and the habit of never dispatching
on the field is what stops it becoming a hole.

**Check 3 — re-hash the artefact, compare in constant time.**
Stream the artefact through SHA-256 again. Decode the manifest's hex digest to
bytes. Compare with `crypto/subtle.ConstantTimeCompare` (or `hmac.Equal`).

*Why constant time:* the honest answer is that a timing side channel on a
public-value comparison is close to unexploitable — both values are known to the
attacker, and there is no secret to leak. The reason to do it anyway is
discipline: digest comparison is the exact place where a `==` on a truncated
slice, or a prefix comparison, or an early return, silently weakens the check.
Using the constant-time primitive removes a whole class of comparison bugs and
costs one function call. Claiming it defeats a real timing attack here would be
overstating it.

**Check 4 — only now, print the provenance.**
Artefact name, byte length, digest, training source, creation time. This is the
only output path that implies trust.

---

## 7. `load` — the gate

```
modelsig load -p publisher.pub -i model.onnx -m manifest.json -s model.sig
```

`load` runs `verify` in full and opens the artefact **only if all four checks
pass**. On any failure: name the failed check, exit non-zero, and do not open,
`mmap`, deserialise, or execute anything.

This is the part that actually matters in practice, and it is why the ordering
in §6 is a security property rather than a style preference. Real model formats
are not inert. Python pickle executes arbitrary code during deserialisation by
design. ONNX parsers are large C++ surfaces with a history of memory-safety
CVEs. If you parse first and verify after, a malicious artefact has already
achieved code execution by the time your signature check runs — the check runs
inside a process the attacker owns, and can simply be made to return true.

Verification happens before parsing. Not after, not in parallel.

The honest limit: this tool treats the artefact as an opaque byte stream. It
never opens ONNX, never touches pickle. So `load` demonstrates the *gate*, not
safe model loading. A real deployment would additionally sandbox the parser,
because a validly signed artefact can still be malicious — signing proves who
sent it, never that it is safe.

---

## 8. The design decision to defend

**Q: Why sign a manifest containing the digest, instead of signing the artefact
bytes directly?**

In favour:
- The signature stays 3309 bytes whether the model is 5 MB or 50 GB.
- Metadata — training source, version, timestamp — is covered by the *same*
  signature, so an attacker cannot swap the provenance story while keeping the
  weights, or vice versa. One signature, one atomic assertion.
- Provenance can be checked before touching the payload. The manifest is a few
  hundred bytes; you can verify it, decide you do not trust the training source,
  and never download the 50 GB file.
- Signing 50 GB directly means streaming 50 GB through the signer, twice
  (publisher and consumer). Hashing is much faster than lattice signing over a
  huge message.

The cost, stated plainly:
- Security now rests on **SHA-256 collision resistance**, not just on the
  signature. If SHA-256 collisions became practical, a publisher could be
  tricked into signing a manifest whose digest matches two different artefacts.
  (Grover gives at best a quadratic speedup on preimages — ~2^128 work — so the
  quantum concern here is real but far weaker than the Shor concern that
  motivated the PQ signature in the first place.)
- Security also rests on the **correctness of the comparison** in check 3. A
  bug there voids the entire chain regardless of how strong the signature is.
- The signature says **nothing about when or to whom** the artefact was
  released. Which leads directly to the next section.

---

## 9. What this does not solve — and I want these said out loud

**Key distribution is the whole ballgame.** The scheme reduces to "how did you
get `publisher.pub`?" If the attacker controls the mirror, they serve their own
public key, their own manifest, and their own artefact — all three verify
perfectly against each other. Signing moves trust from the artefact to the key;
it does not create trust. Nothing in this tool addresses that. A real system
needs the key delivered out-of-band, pinned, or chained to a root.

**Rollback / replay is only partly solved.** Failure case 3 in the task — a
valid v1 manifest presented with the v2 artefact — fails, and it is worth being
precise about *why*: it fails at check 3, on the digest, because the v1 manifest
names v1's digest. But present the v1 manifest **with the v1 artefact and the v1
signature**, and everything verifies, because it is all genuinely the
publisher's. A mirror that serves a complete, authentic, *old* release — one
with a known CVE — passes every check this tool has. Signatures prove
authenticity, never freshness. Fixing it needs monotonic versions the consumer
remembers across runs, expiry, or a transparency log — none of which exist here.

**No expiry, no revocation, no transparency log.** A signature is valid forever.
A leaked private key cannot be un-trusted. There is no append-only record that
would let anyone detect that the publisher signed two different artefacts for
the same version.

**Nothing binds the manifest to a consumer or a point in time.** `created_at`
is a self-asserted field the publisher writes; it is signed, so it cannot be
altered, but it also cannot be *checked* against anything.

**A valid signature is not a safety property.** It proves the publisher sent
these bytes. A compromised or malicious publisher signs poisoned weights and
they verify cleanly. This tool answers "who", never "is this safe".

---

## 10. The five failure cases, and what each one proves

| # | Attack | Which check catches it | What it actually proves |
|---|---|---|---|
| 1 | Flip one byte in `model.onnx` | Check 3, digest mismatch | The hash binding works; the artefact is covered even though it is not signed |
| 2 | Edit `training_source` or the digest in the manifest | Check 1, signature fails | Metadata is inside the signed region — provenance cannot be rewritten independently of the weights |
| 3 | v1 manifest + v1 signature + v2 artefact | Check 3, digest mismatch | Mix-and-match fails — but see §9, the *full* v1 bundle still passes, so this is only half a defence |
| 4 | Manifest declaring `Ed25519` | Check 2 (and check 1, since the field is signed) | The verifier never dispatches on attacker-supplied algorithm fields |
| 5 | Valid signature from a different keypair | Check 1, signature fails | Verification is bound to the specific public key, not to "some valid signature" |

Case 3 is the interesting one to be asked about, because the honest answer is
"partly". Cases 4 and 5 fail at check 1 anyway; they are worth demonstrating
because they show the *ordering* is right, not because they are hard to catch.

---

## 11. Explicit non-goals

- No key management, no HSM, no keyring. Private key is a file on disk.
- No certificate chain, no root of trust, no revocation.
- No real ONNX or pickle parsing. The artefact is an opaque byte stream.
- No hybrid classical+PQ signature. (A real deployment would likely sign with
  Ed25519 **and** ML-DSA, so a break in either alone is survivable. Not done
  here.)
- No transparency log, no Rekor-style witness.

---

## 12. What was verified vs. what is still assumed

**Verified by running code on this machine** (`circl v1.6.5`, Go 1.25.6):
- Scheme name reports as `ML-DSA-65`.
- Public key 1952 B, private key 4032 B, signature 3309 B, seed 32 B — the
  library constants and the actual serialised lengths agree.
- A correct signature verifies; a one-character message change fails.
- Verifying with a different `ctx` than was used at signing fails, confirming
  the context string is bound into the signature.

**Not yet verified — check before claiming:**
- That circl's `ML-DSA-65` sizes match the FIPS 204 published parameters. They
  are consistent with what the library reports, but I have not opened FIPS 204
  and compared. **Do this before putting the numbers in the README.**
- Streaming-hash throughput on a genuinely large file. No multi-GB artefact has
  been tested; the constant-memory claim is a property of the code shape, not a
  measurement.
- Signing/verification timings. Not measured.
- Whether `circl`'s ML-DSA implementation is constant-time or side-channel
  hardened. Assumed, not checked. Not claiming it.

---

## 13. Build order this implies

Matching the 90-minute plan, and each block ends with something runnable:

1. **Primitive first** — keygen, sign `"hello"`, verify, print three sizes.
   Nothing else. Real numbers from a real library or the rest is fiction.
2. **`keygen` + `sign`** — streaming hash, manifest, marshal-once-and-sign-those-
   bytes, detached `.sig`. Ends with three files on disk.
3. **`verify` + `load`** — four checks in the §6 order, each refusal naming
   itself and exiting non-zero.
4. **`demo.sh`** — happy path, then the five failure cases from §10, each with a
   printed header. This script *is* the demo.
5. **Threat model + written critique**, then README.

If behind: cut failure cases 4 and 5, fold `load` into `verify`, drop the
timing output. Never cut the tamper demo, `AI_LOG.md`, or the honesty section.
