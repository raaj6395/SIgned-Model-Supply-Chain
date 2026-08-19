# AI Activity Log

Every human input and AI action in this repo, in order.

---

## 2026-08-19

### Entry 1
**Human:** before we do anything in this repo i want to log every ai activity we do it here so make a .md file to record every conversation and step human input and ai doing

**AI:**
- Ran `ls -a`, `git log --oneline -5` — directory empty, no files tracked here.
- Created `AI_LOG.md` with this format.

**Files changed:** `AI_LOG.md` (new)

---
## [00:05] Read the plan, write a theory-only SOLUTION.md
- Asked: read PLAN_AND_PROBLEM_STATEMENT.md, do not implement, write SOLUTION.md explaining step by step how the system works, theoretically sound.
- Got right: trust chain (key -> sig -> manifest -> digest -> bytes); the four verify checks and why their *order* is the security property; the marshal-once-sign-those-exact-bytes canonicalisation trap; named rollback as only half-solved (v1 manifest + v1 sig + v1 artefact still verifies).
- Got wrong: nothing caught yet. I nearly wrote ML-DSA-65 key/sig sizes from memory, which CLAUDE.md §1 forbids — stopped and measured instead.
- Verified against: live run of cloudflare/circl v1.6.5 on Go 1.25.6 (scratchpad). Scheme name "ML-DSA-65"; pk 1952 B, sk 4032 B, sig 3309 B, seed 32 B; good sig verifies, mutated msg fails, mismatched ctx fails (so ctx is bound into the signature). NOT verified against FIPS 204 itself — flagged in SOLUTION.md §12.
- Rejected: (a) defining a strict canonical-JSON form and re-deriving it on the verify side — more code, silent failure mode; chose sign-the-bytes-you-wrote instead. (b) Writing sizes from memory. (c) Implementing anything — user asked for theory only.

**Files changed:** `SOLUTION.md` (new)

---
## [00:12] Block 1 — prove the primitive works
- Asked: main.go that generates an ML-DSA-65 keypair, signs "hello", verifies it, also verifies a tampered message and a wrong context string (both must be false), prints scheme/pk/sk/sig/seed sizes, exits non-zero if any result is wrong.
- Got right: all three verifications behave as required; sizes printed from len() of the actual serialised keys rather than the library constants, so they are measurements. go vet clean, exit 0.
- Got wrong: nothing caught yet. Note: go.mod, go.sum and an empty main.go already existed in the repo — `go mod init` failed and I read main.go before writing rather than assuming it was mine to clobber.
- Verified against: `go run .` output on this machine, circl v1.6.5 / Go 1.25.6 — ML-DSA-65, pk 1952 B, sk 4032 B, sig 3309 B, seed 32 B; good=true, tampered=false, wrongCtx=false, exit 0. Still NOT verified against FIPS 204 itself.
- Rejected: signing with a nil context (chose ctx="modelsig/v1" for domain separation, and the wrong-ctx check demonstrates the binding); printing the library size constants instead of measured lengths; a separate test file (the non-zero exit is the self-check).

**Files changed:** `main.go`

---
## [00:25] Block 2 — manifest and sign
- Asked: meta.json with arbitrary relevant key/value pairs; keep filenames consistent so sign and verify cannot mismatch.
- Got right: keygen writes publisher.pub (1952 B) / publisher.key (4032 B, mode 0600 confirmed in ls); streaming SHA-256 via io.CopyBuffer with a 1 MiB buffer; manifest marshalled ONCE, the same bytes written to disk and signed; detached 3309 B .sig. Manifest path derived from -o (model.sig -> model.manifest.json) so there is no second flag to get wrong.
- Got wrong: nothing caught yet. Noted a real limit: artefact_name stores the path as passed (-i ./dir/model.onnx records that string, not the basename). Digest is what binds, so this is cosmetic, but verify must not treat that field as a filesystem path.
- Verified against: `go run . sign` output cross-checked with system `shasum -a 256 model.onnx` -- both 65cbdaa3e7a564143aac89cda095d6e4dc7d70e7567b28b44f71ab9b4305b1e0. So the streaming hash is correct, not merely self-consistent. go vet clean. Exit condition met: artefact + manifest + signature on disk.
- Rejected: a separate -manifest flag (two flags = two ways to mismatch); re-marshalling the manifest on the verify side (silent-failure trap, SOLUTION.md section 5); a typed metadata struct (map[string]string takes arbitrary pairs and Go sorts map keys on marshal, which is free canonicalisation).

**Files changed:** `main.go`, `meta.json` (new)

---
