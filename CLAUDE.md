# CLAUDE.md — operating rules for this repo

This is a 90-minute timed build for a hiring task. The graders care about
**learning velocity, engineering judgement, AI leverage, intellectual honesty,
and working software** — in that order. Optimise for those, not for polish.

---

## 0. The one rule

> Finishing 40% of a hard thing and stating exactly which 60% is missing beats
> handing over 100% of something that can't be explained.

If you are about to build something I cannot defend in a 15-minute oral, stop
and tell me instead of building it.

---

## 1. Non-negotiables

- **Never implement a cryptographic primitive.** Use `liboqs` / `oqs-python` /
  `PQClean` / `pqcrypto` / Bouncy Castle / the language's stdlib. Rolling our own
  AES, KDF, or lattice arithmetic is an automatic fail. If a binding won't
  install in 5 minutes, say so and stub the call behind an interface — do not
  reimplement it.
- **Never claim a security property we haven't tested.** Write "nonce handling is
  not verified" rather than "this is secure". Uncertainty in writing scores
  higher than false confidence.
- **Never state a PQC fact from memory.** Key sizes, signature sizes, parameter
  set names, API signatures — all of it. Check against FIPS 203/204/205, the
  actual header file, or `--help` output, and cite where you checked. This
  domain post-dates a lot of training data and confident wrong answers are the
  known failure mode. If I catch you wrong, that is a win worth logging.
- **No scaffolding rabbit holes.** No Docker, no frontend framework, no auth, no
  ORM, no CI. Single language, stdlib + one or two libraries, run from one
  command. Budget: ≤10 minutes total on project setup.

---

## 2. How to write code here

**Vertical slices, not layers.** Get one end-to-end path running in the first
25 minutes — even if every branch is hardcoded. Then widen. Never leave the repo
in a state where `python main.py` (or equivalent) does nothing.

**Order of work:**
1. Smallest thing that executes and prints a real result.
2. The genuinely unknown part (the thing neither of us has used before).
3. The AI layer.
4. Breadth: more cases, more inputs, nicer output.
5. Only then: cleanup.

**Style:**
- One file until it hurts. Split at ~300 lines, not before.
- Real names over clever ones. `verify_signature()`, not `do_check()`.
- No abstractions with one implementation. No base classes "for later".
- Comments only for *why*, never for *what*. One comment on every line where we
  guessed, hardcoded, or faked something — prefixed `# FAKE:` or `# GUESS:` so
  they're greppable at the end. These become the README's honesty section.
- Errors surface loudly. No bare `except:`, no swallowed failures, no fallback
  that silently returns a wrong-but-plausible value. In a crypto task a silent
  fallback is the worst possible bug.
- Every "it worked" claim needs an observable: a printed hash, a byte count, an
  exit code, a failing test that now passes.

**Testing:** no framework. A `demo.py` / `demo.sh` that runs the happy path *and*
the failure path, with printed output a human can read aloud. The tamper case,
the truncated signature, the wrong algorithm — those are the demo. Make them
visible, not assertions hidden in a runner.

---

## 3. Maintaining state across the session

Keep these three files current *as we go*, not at the end. Update them at every
natural checkpoint — I would rather lose code than lose the log.

### `AI_LOG.md`
Append after every non-trivial exchange with me. Format:

```
## [mm:ss] <what I asked for>
- Asked: <one line>
- Got right: <one line>
- Got wrong: <one line, or "nothing caught yet">
- Verified against: <spec section / header file / command output / "not verified">
- Rejected: <what I chose not to use, and why>
```

Two things matter more than the rest: **what you got wrong**, and **what I
rejected**. An empty "got wrong" column across the whole session reads as
someone who wasn't checking. If you notice yourself having been wrong earlier in
the session, go back and log it.

### `README.md`
Sections, in this order:
1. **What it does** — three sentences, no marketing.
2. **How to run it** — exact commands, from a clean checkout.
3. **What is real vs. faked** — the `# FAKE:` / `# GUESS:` greps, written out
   plainly. Simulated QRNG, stubbed verification, hardcoded input, one-path-only:
   all of it named here.
4. **What I do not understand** — the honest list. This section is scored.
5. **What I would do with two more days** — concrete and ordered, not "add tests".

### `NOTES.md` (scratch, not handed in)
Running list of: decisions taken and the alternative rejected; anything to
double-check; anything surprising. This is the raw material for the oral defence.

---

## 4. Git

Commit every working slice, small and often. Message = what changed and what it
now does: `verify: reject truncated sigs, tamper case now fails loudly`.
Never commit broken `main`. History is welcome but not graded — don't spend time
curating it. `git add -A && git commit` is fine.

---

## 5. How you should talk to me

- Answer the question asked. No preamble, no summary of what you're about to do.
- When there's a design fork, name both options in one line each and recommend
  one — don't hand me a menu and wait.
- Flag your own uncertainty inline: "I am not sure this is the right parameter
  set name — check §4.1 of FIPS 204." Do this *before* I ask.
- If I'm about to spend time on something that won't be graded, say so.
- At the 45-minute and 70-minute marks, unprompted: tell me what's done, what's
  at risk, and what to cut.

---

## 6. Cut rules

When time is short, cut in this order:
1. Extra input formats / extra languages / extra algorithms.
2. Dashboards, graphs, pretty output → plain stdout.
3. Config files → constants at the top of the file.
4. Breadth of test cases → keep exactly one failure case, make it vivid.

**Never cut:** the failure/tamper demo, `AI_LOG.md`, the "what I don't
understand" section. Those are the scored parts.
