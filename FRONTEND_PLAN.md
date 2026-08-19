# modelsig-web — plan

**Status: plan only. Nothing built yet.**

A local-first web UI over the existing `modelsig` tool. Four surfaces: keygen,
sign, verify, and a live attack playground.

---

## 1. The constraint that shapes everything

The private key must never reach a server. If a hosted backend signs on the
publisher's behalf, whoever operates that server can impersonate any publisher,
and the tool stops proving authorship — which is the only thing it exists to do.

So this is **not a hosted web app**. It is a local binary that serves a UI on
`127.0.0.1`:

```
$ modelsig serve
  listening on http://127.0.0.1:8731
```

The publisher runs it on their own machine. The browser is the interface; the Go
process is the tool. The key sits at `0600` on their disk exactly as it does now.

**What this buys us:** the file never uploads, so streaming SHA-256 over a 50 GB
model still works (measured: 2 GB → 4.25 MB RSS). A browser upload would throw
that property away.

**Stated non-goal:** this is not a public registry. Key distribution — the
unsolved problem in the CLI — stays unsolved here. The UI must say so on screen,
not just in a doc.

---

## 2. Architecture

```
  BROWSER (localhost only)              GO PROCESS (same machine)
  ────────────────────────              ─────────────────────────
  /keygen    ──POST /api/keygen──────→  mldsa65.GenerateKey
                                        writes publisher.key 0600
             ←──sizes, paths────────────

  /sign      ──POST /api/sign─────────→ hashArtifact(path)   ← streams from disk
             (sends a PATH, not bytes)  builds manifest
             ←──manifest + sig paths──── signs, writes .sig

  /verify    ──POST /api/verify───────→ runChecks(...)
             ←──per-check results──────  returns which check, exit code

  /attacks   ──POST /api/attack───────→ mutate a temp copy, then runChecks
             ←──check that refused─────
```

**Two decisions worth defending:**

- **The browser sends a file *path*, not file bytes.** Only works because
  client and server are the same machine. Keeps constant-memory hashing intact.
  A file picker gives a path via a native dialog (see §5, risk 2).
- **`runChecks()` is reused verbatim.** The API does not reimplement the four
  checks. Same function, same order, same typed error carrying the exit code —
  so the UI cannot drift from the CLI's behaviour.

---

## 3. Screens

### `/keygen`
Generate a keypair. Show the real measured sizes (pk 1952 B, sk 4032 B), the
paths written, and the `0600` mode on the private key. One prominent warning:
*this key is a plaintext file; anyone who reads it becomes you; there is no
revocation.*

### `/sign`
Pick a model file. Fill `training_source` and `version`. Live preview of the
manifest JSON as you type. On submit: show the digest, the manifest bytes, the
3309-byte signature, and elapsed time. A copyable "here is what to publish"
block naming the three files a consumer needs.

### `/verify`
The centrepiece. Four checks rendered as a vertical pipeline, evaluated in order,
each resolving pass/fail with its exit code:

```
  ✓ 1  signature over raw manifest bytes         exit 0
  ✓ 2  algorithm equals hardcoded constant       exit 0
  ✗ 3  digest comparison (constant time)         exit 4
        artifact  893375b5…  ≠  manifest  cab96a9f…
  ·  4  provenance                               not reached
```

Checks below a failure render greyed and explicitly "not reached" — the ordering
*is* the security property, so the UI should make it visible rather than just
reporting a verdict.

### `/attacks`
`demo.sh` turned into buttons. Each runs against a temp copy, never the originals:

| Button | Expected |
|---|---|
| Flip one byte of the model | check 3, exit 4 |
| Edit `training_source` | check 1, exit 2 |
| Rollback: v1 manifest + v2 model | check 3, exit 4 |
| Algorithm confusion (unsigned edit) | check 1, exit 2 |
| **Algorithm confusion (publisher-signed)** | **check 2, exit 3** |
| Wrong key | check 1, exit 2 |
| Truncated / empty / random signature | check 1, exit 2 |
| Delete a file | preflight, exit 5 |

The publisher-signed case needs its own callout. It is the only one that proves
check 2 does anything, and the distinction from the unsigned edit is the sharpest
thing in the project.

---

## 4. Build order

Each step ends with something runnable. Stop at any point and it still demos.

**Step 1 — `serve` subcommand + `/verify`.** One new file, `serve.go`. Embed the
UI with `//go:embed`. `/verify` calls the existing `runChecks()`. No new
dependencies, stdlib `net/http`.
*Exit condition: drop three paths into a browser form, watch four checks resolve.*

**Step 2 — `/keygen` and `/sign`.** Wrap the existing `keygen()` and `sign()`.
Live manifest preview.
*Exit condition: full publisher flow without touching a terminal.*

**Step 3 — `/attacks`.** Each button mutates a temp copy and re-runs `runChecks`.
*Exit condition: `demo.sh` is clickable.*

**Step 4 — polish.** Trust-chain diagram, the honest-limitations panel, keyboard
flow.

**Cut order if short:** step 4, then step 3, then step 2. Never cut `/verify` —
it is the only screen that shows the actual security property.

---

## 5. Risks, named now

1. **Localhost-only is a real security boundary, not decoration.** Bind
   `127.0.0.1` explicitly, never `0.0.0.0`. Add a random per-run token in the URL
   so another local process cannot drive the API. Any browser page can POST to
   localhost; the token is what stops that.
2. **Browsers do not give real filesystem paths.** `<input type=file>` yields a
   sandboxed handle, not `/Users/…/model.onnx`. Options: a text field where the
   user pastes a path (ugly, honest, zero deps), a native file dialog opened by
   the Go process, or drag-and-drop resolving to a path via a small shim. Pick
   the text field first; it works and it is one line.
3. **The UI must not become a second implementation of the checks.** Every
   verification result comes from `runChecks()`. If the UI ever computes a
   verdict itself, the demo starts lying.
4. **Do not let the pretty UI imply the trust problem is solved.** Key
   distribution and rollback are still unsolved. A permanent panel says so.
5. **Temp file hygiene in `/attacks`.** Mutations happen on copies under a temp
   dir, cleaned per run. A bug that tampers the real artefact would be an
   embarrassing live failure.

---

## 6. Deliberately excluded

- No React, no build step, no npm. Server-rendered HTML plus a little vanilla JS,
  embedded via `//go:embed`. The whole point is that this stays one Go binary.
- No accounts, no database, no multi-user.
- No hosted deployment. Localhost only, by design.
- No key distribution, no transparency log, no revocation — same non-goals as
  the CLI.

---

## 7. Alternative considered and rejected: WASM

`GOOS=js GOARCH=wasm go build` on circl **succeeds** — verified, so real ML-DSA-65
could run in the browser with no server at all. Rejected for the publisher side:
browser storage (IndexedDB) is a weaker vault than a `0600` file, and one XSS
steals the signing key permanently, with no revocation to fall back on.

Worth revisiting for a **consumer-side, hosted verify page** — a public URL where
anyone drops a bundle and verifies it entirely client-side, no server trust
required. That is a genuinely good use of WASM and does not touch a private key.
Out of scope for now.
