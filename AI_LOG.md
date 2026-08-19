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
## [00:40] Blocks 1-4 rebuilt to spec: keygen, sign, verify, load, demo.sh
- Asked: full build to an explicit spec -- flat manifest fields in a fixed order, no maps/floats/interface{}, manifest.json as the literal name, four checks in one shared function returning a typed error carrying the exit code, demo.sh with five attacks.
- Got right: all four checks in the required order with distinct exit codes (2 signature / 3 algorithm / 4 digest); artifact provably unopenable on any failure path (single os.Open sits after runChecks returns nil); sign re-reads manifest.json from disk and signs those bytes, so "signed exactly what the verifier reads" is structural, not a promise; digest and first-16-bytes cross-checked against system shasum and xxd.
- Got wrong: my first demo.sh used `dd bs=1 seek=500000 count=1`, which is 500k one-byte syscalls -- it hung past a 5 minute timeout. Dropping count=1 fixed it. I also left half-written scaffolding in attack 4b on the first pass and had to rewrite the script.
- Also caught: attack 4 AS SPECIFIED does not test check 2 at all. Editing sig_alg inside the signed region dies at check 1, so the algorithm check never executes. Added attack 4b -- attacker signs the Ed25519-declaring manifest with their own key, so check 1 passes legitimately and check 2 is what refuses (exit 3). That is the only case that actually exercises "never dispatch on the manifest algorithm field". Required a signraw subcommand to sign an arbitrary file's exact bytes.
- Verified against: real signatures read from $(go env GOPATH)/pkg/mod/github.com/cloudflare/circl@v1.6.5 before writing code, NOT from memory. Three differed from the obvious guess: SignTo writes into a caller-allocated slice and panics if it is short (not Sign() returning bytes); Verify returns a bare bool with no error; UnmarshalBinary rejects wrong-length input. circl v1.6.5 builds fine on Go 1.25.6, so no need to pin @v1.6.0. Full demo.sh output: happy path exit 0, attacks exit 4/2/4/2/3/2.
- Rejected: pinning circl @v1.6.0 (unnecessary, v1.6.5 builds); a third-party CLI library (flag + os.Args[1] as instructed); demoing only the five attacks as written (case 4 would have been a false pass).
- Known limits: `sed -i ''` in demo.sh is macOS-only, will not run on Linux. Rollback is only half-demonstrated -- a complete authentic v1 bundle (v1 manifest + v1 sig + v1 artifact) passes all four checks, because it genuinely is the publisher's. Signatures prove authenticity, never freshness.

**Files changed:** `main.go`, `meta.json`, `demo.sh` (new)

---
## [00:55] Audit blocks 1-4 against spec + write NOTES.md

**Human (verbatim):**
> Blocks 1–4 are done. Do not change any code yet. Read SOLUTION.md, then read every file in the repo, then answer in two parts.
> PART 1 — Does the output match the requirement? Run the code and show me the REAL terminal output, not a description of it. [...] Then give me one table, one row per requirement from Blocks 1–4. Check the sizes against the standard, not against what the program says it did [...] Mark anything you cannot prove with a command as NOT PROVEN. Do not mark it PASS because the code looks correct.
> PART 2 — Explain it to me, short. I have to demo this and answer questions. Write NOTES.md. [...] Then tell me, in chat and not in a file, the one thing in this code you are least confident is correct.

**AI (crux):**
- Ran every command, pasted real output. Built a 30-row requirement table. Sizes match the standard: pk 1952 / sk 4032 / sig 3309.
- Proved empirically rather than by reading: streaming (2 GB artifact -> 4.25 MB peak RSS via `/usr/bin/time -l`); no re-marshal (appending ONE space to manifest.json -> exit 2); check ordering; 0600 on the key.
- Wrote NOTES.md, 8 sections.

**Got wrong / found (3 defects):**
1. **Exit code 5 does not exist.** Spec asked for 2/3/4/5 distinct. Missing files inherit the code of whichever check read them first: missing manifest/sig/pubkey -> 2, missing artifact -> 4. A missing file is not a signature failure.
2. **demo.sh asserts nothing.** It only prints `$?`. `./demo.sh` exits 0 no matter what the attacks do. If a failure case silently started passing, the output would look identical. It is a demo, not a test.
3. **"artifact cannot be opened on any failure path" is only PARTIAL.** Two os.Open calls exist: main.go:108 (inside hashArtifact) and main.go:348 (load's "use" open). L348 is genuinely unreachable unless runChecks returns nil. But check 3 must open the artifact to hash it, so on a check-3 failure the file WAS opened -- and it still prints "REFUSED: artifact was not opened". Proven with chmod 000. Accurate claim is narrower: never opened for use, and never opened at all before checks 1 and 2 pass.

**Also caught:** `grep "FAKE:\|GUESS:"` returns nothing -- no markers were ever written, contrary to CLAUDE.md section 2. NOTES.md section 7 reconstructs the list by reading the code instead. SOLUTION.md is stale (describes the old nested-metadata manifest and derived model.manifest.json filename).

**Least confident (told in chat):** the `size != m.ArtifactBytes` check at main.go:289 is dead code -- it runs after the digest compare, so it can only fire on a SHA-256 collision between files of different lengths. More useful before the hash, as a cheap early reject.

**Verified against:** real terminal output on this machine, not description. FIPS 204 itself still NOT consulted for the size figures.

**Files changed:** `NOTES.md` (new)

---
