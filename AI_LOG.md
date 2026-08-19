# AI Activity Log

Every human prompt in this session, in order, with a short description of what
the AI did in response. Human asks are paraphrased to their substance; AI
responses are summarised, not pasted.

Session date: 2026-08-19

---

### 1. "before we do anything in this repo i want to log every ai activity we do it here so make a .md file to record every conversation and step human input and ai doing"

Checked the repo (empty, git root is the home directory). Created `AI_LOG.md`.

---

### 2. "read the plan and problem statement .md file, get a context of it, do not implement it right now, make another solution.md file where how this system works step by step written, must work theoretically"

Read the brief and `CLAUDE.md`. Refused to write PQC sizes from memory (CLAUDE.md §1 forbids it) — pulled `cloudflare/circl` v1.6.5 and measured them instead: pk 1952 B, sk 4032 B, sig 3309 B, seed 32 B. Also confirmed a mismatched context string fails verification. Wrote `SOLUTION.md`: trust chain, per-command walkthroughs, the design decision, what it does not solve, verified-vs-assumed.

---

### 3. "what is .onnx file type?"

Explained ONNX: protobuf graph + weight tensors, portable across runtimes. Made the point that matters for the build — ONNX is safer than pickle (no execution by design) but parsing it is still a large C++ attack surface, which is why verify-before-parse exists. Noted our tool treats it as opaque bytes.

---

### 4. "write in main.go: generate an ML-DSA-65 keypair, sign 'hello', verify, also verify a tampered message and a wrong context string, print sizes, exit non-zero if any result is wrong"

Found `go.mod` and an empty `main.go` already present — read before writing rather than clobbering. Wrote Block 1. Output: ML-DSA-65, 1952/4032/3309, good=true, tampered=false, wrongCtx=false, exit 0.

---

### 5. "i think at this point we have basic setup to sign and verify msg, now according to plan what is next thing we have to do?"

Said Block 2: subcommand dispatch, `keygen`, streaming SHA-256, manifest, detached `.sig`. Flagged two decisions needing an answer — what goes in `meta.json`, and the `sign -o model.sig` vs `verify -m manifest.json` filename mismatch.

---

### 6. "for the meta.json take random relevant key value pairs, make file name consistent to avoid error or any mismatch"

Wrote `meta.json`, added `keygen` and `sign`. Derived the manifest name from `-o` so the two could not drift. Cross-checked the digest against system `shasum` — matched. Three files on disk, Block 2 exit condition met.

---

### 7. Full rebuild spec: "Build a Go CLI tool called modelsig from scratch… Blocks 1–4… read the real function signatures in $(go env GOPATH)/pkg/mod, do not write them from memory… Stop after each block."

Read circl's real signatures first. Reported three that differ from the obvious guess: `SignTo` writes into a caller-allocated slice and panics if short; `Verify` returns a bare bool with no error; `UnmarshalBinary` rejects wrong-length input. Noted circl v1.6.5 builds on Go 1.25.6, so no need to pin @v1.6.0. Delivered Block 1 to the new spec and stopped.

---

### 8. "do all"

Rebuilt Blocks 2–4: flat manifest fields in the specified order, no maps/floats/interface{}, four checks in one shared `runChecks` returning a typed error carrying the exit code, `demo.sh` with five attacks.

**Got wrong:** first `demo.sh` used `dd bs=1 seek=500000 count=1` — 500k one-byte syscalls, hung past a 5-minute timeout. Fixed by dropping `count=1`. Also left half-written scaffolding in attack 4b and had to rewrite the script.

**Caught:** attack 4 as specified does not test check 2 at all — editing `sig_alg` inside the signed region dies at check 1. Added attack 4b and a `signraw` subcommand to exercise check 2 properly.

---

### 9. Audit request: "Do not change any code yet… run the code and show me the REAL terminal output… one table, one row per requirement… mark anything you cannot prove with a command as NOT PROVEN… then write NOTES.md."

Ran everything, pasted real output, built a 30-row table. Proved empirically rather than by reading: streaming (2 GB artefact → 4.25 MB peak RSS), no re-marshal (appending one space to `manifest.json` → exit 2), 0600 on the key. Wrote `NOTES.md`.

**Three defects found:**
1. Exit code 5 does not exist — missing files inherited exit 2 or 4, reporting "digest mismatch" when the truth was "file not found".
2. `demo.sh` printed exit codes but asserted nothing; it exited 0 regardless.
3. "artefact cannot be opened on any failure path" was only partly true — check 3 must open it to hash it, yet it still printed "was not opened".

Also caught: `grep "FAKE:\|GUESS:"` returned nothing — the markers CLAUDE.md §2 requires were never written during the build, so the NOTES.md §7 honesty list had to be reconstructed by reading code. A process miss, caught after the fact.

**Least confident (told in chat):** the `artifact_bytes` comparison is dead code — it runs after the digest compare, so it can only fire on a SHA-256 collision between files of different lengths.

---

### 10. "are you maintaining AI_LOG file?"

Yes, but it had fallen one exchange behind — the audit was not in it. Appended the missing entry and committed.

---

### 11. "do not write exact ai output, write a crux of it else it becomes so big; human input write as it is"

Adopted the format: human input verbatim, AI side compressed to the gist.

---

### 12. Parts 1–8: fix the three defects, confirm 4b, robustness cases, SOLUTION drift, AI_LOG, threat model, README, final pass.

**Part 1.** Chose option (i) for exit 5 — a `preflight()` check naming the offending path, because a wrong error message is worse than a missing one. Added `expect_exit`, tracked `FAILED`, exit 1 at the end; proved it catches failures by inverting one expectation. Replaced `sed -i ''` with `sed -i.bak`, used `dd` for the binary tamper, and dropped `status=none` and `\xff` as non-POSIX. 22 cases, all PASS.

---

### 13. "docker is up" → then "taking too much time"

Started a Linux run via Docker, cancelled on request. Linux left explicitly NOT PROVEN rather than claimed.

---

### 14. Re-issued Parts 1–8.

**Part 2.** Confirmed the original 4b used the *attacker's* keypair, which proved nothing — a verifier already trusting the attacker's key has lost regardless of the algorithm field. The critique was correct. Replaced with: real `publisher.key` signs a manifest declaring `Ed25519`, verified against real `publisher.pub` → check 1 passes, check 2 refuses, exit 3.

**Got wrong:** the first control test was invalid — editing `sig_alg` back without re-signing changes the bytes, so exit 2 was correct and the test proved nothing. Replaced with an A/B control that re-signs each variant. Corrected `NOTES.md` §6.

---

### 15. Parts 3–9: report robustness, cheap portability check, SOLUTION drift, AI_LOG, threat model, README, final pass.

**Part 3.** Reported all 22 cases. Answered the three questions a green table cannot: three of five panic-capable paths are protected **only by circl**, not our code — we pass an arbitrary-length `[]byte` to `Verify` with no length check of our own. Found one misleading message: `REFUSED: artefact was not opened` was false on every check-3 failure.

---

### 16. "go ahead"

Fixed both message defects: "not opened **for use**", and the check-1 message no longer implies a key mismatch when the real cause is malformed input. Suite still 22/22.

**Part 4.** Portability audit: no bash-only constructs, no BSD/GNU-divergent commands. Script runs clean under `/bin/sh` **and `dash`** — which is Debian and Ubuntu's `/bin/sh`. `shellcheck` not installed, said so rather than skipping silently. Go binary on Linux still unverified.

---

### 17. "go ahead"

**Part 5.** Added a dated "Deviations from this design" section to `SOLUTION.md`. Diffing the doc against the code found **nine** drifts, not the two named: field renames, an added `version` field, `io.Copy` vs `io.CopyBuffer`, exit code 5 and `preflight()`, `signraw`, the unreachable length comparison, and the narrowed refusal message. All stale-doc, no code defects.

---

### 18. "go run main.go → usage: modelsig… exit status 2. explain"

Explained that this is correct — `main.go` is no longer a demo, it is a CLI requiring a subcommand. Flagged that exit 2 is overloaded: it means both "bad invocation" and "check 1 signature failed".

---

### 19. Full audit against the brief: line-by-line table, SOLUTION.md vs code, what is missing, fix only one-line gaps, four questions in chat.

Produced the requirement table. All 8 required manifest fields present.

**Found:** "canonical JSON" is a **PARTIAL** — the manifest is deterministic, not canonical. Proved it: Go escapes `<`, `>`, `&` as `<` etc., which RFC 8785 does not. Added a `// GUESS:` marker at `main.go:173`.

**MUST FIX at that point:** `THREAT_MODEL.md`, `## What this missed`, and `README.md` did not exist.

**Adversarial finding (the important one):** a real **TOCTOU** defect. `hashArtifact` opens the artefact by path at `main.go:295`; `load` opens the same path again at `main.go:365` — two separate opens, so the bytes verified are not provably the bytes read. Demonstrated the mechanism with a symlink swap. Also noted "verification happens before parsing" is satisfied only vacuously: nothing is ever parsed, so the gate stands in front of nothing.

---

### 20. "Two files, fast, no stopping. THREAT_MODEL.md and README.md."

Wrote `THREAT_MODEL.md` — assets, trust-boundary diagram, 15 numbered threats each marked mitigated / partly / not, two lines for the stolen-key case, `## What this missed` left empty. Wrote `README.md` — eight sections, non-goals verbatim from the brief, 22-case table with the brief's five starred and 4b as its own row, §7 left empty. Committed.

---

### 21. "can write everything human asked in conversation in AI_LOG.md and what ai did in return of every prompt in small just description"

Rewrote this file as a complete chronological record of every prompt and response.

---

## Summary — what the AI got wrong

Kept separate because an empty "got wrong" column reads worse than a real one.

1. **Never wrote the `// FAKE:` / `// GUESS:` markers during the build**, though CLAUDE.md §2 required them. The honesty list had to be reconstructed by reading code. Caught by grep during the audit, not during the work.
2. **`dd bs=1 seek=500000 count=1`** in the first `demo.sh` — 500k one-byte syscalls, hung past a 5-minute timeout.
3. **Left half-written scaffolding** in the first attack 4b and had to rewrite the script.
4. **Built attack 4b with the attacker's own keypair**, which proved nothing about check 2. Caught by human review, not by the test — the test passed.
5. **First 4b control test was invalid** — editing `sig_alg` back without re-signing changes the bytes, so the exit 2 it produced was correct and meaningless.
6. **`REFUSED: artefact was not opened`** was false on every check-3 failure, since check 3 must open the file to hash it.
7. **`demo.sh` asserted nothing** for four blocks — it printed exit codes and exited 0 regardless.
8. **Exit code 5 was specified and never implemented**; missing files reported "digest mismatch".
9. **Called the manifest "canonical JSON"** in SOLUTION.md when it is only deterministic.
10. **Shipped a TOCTOU defect** — two separate opens of the artefact path — undetected until the adversarial pass.

## Still not verified

- **FIPS 204 itself was never consulted.** Every key and signature size comes from running circl, not from reading the standard.
- **Linux was never executed.** `dash` passes 22/22, but the Go build and binary have not run there.
- **`shellcheck` was never run** — not installed on the build machine.
- **No real parser sits behind the gate**, so verify-before-parse is correct in code but untested.
