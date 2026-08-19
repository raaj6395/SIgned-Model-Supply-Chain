# THREAT_MODEL.md — modelsig

## Assets

| Asset | Why it matters |
|---|---|
| `publisher.key` | Whoever holds it *is* the publisher. No revocation exists. |
| `publisher.pub` | The root of trust. If the consumer accepts the wrong one, nothing else matters. |
| `model.onnx` | The payload. Its bytes end up in a production inference process. |
| `manifest.json` | The signed assertion binding provenance metadata to a digest. |
| `model.sig` | The 3309-byte ML-DSA-65 signature over the manifest bytes. |
| Provenance metadata | `training_source`, `version`, `created_at` — what the consumer believes about the model's origin. |

## Trust boundaries

```
  PUBLISHER SIDE          |  UNTRUSTED TRANSPORT  |   CONSUMER SIDE
  (trusted)               |  (attacker-controlled)|   (trusted after verify)
                          |                       |
  publisher.key ----------|-----------------------|--> never crosses
  manifest.json ----------|---> CDN, registry, ---|--> raw bytes, unparsed
  model.sig     ----------|---> proxy, mirror,  --|--> until check 1 passes
  model.onnx    ----------|---> disk            --|--> opened only after check 3
                          |                       |
  publisher.pub ----------|--- OUT OF BAND -------|--> ASSUMED authentic.
                          |    (not solved here)  |    This is the weak link.
```

Boundary 1 — publisher/transport: everything crossing is attacker-modifiable.
Boundary 2 — transport/consumer: `runChecks()` in `main.go`. Nothing is treated as trusted before it returns nil.
Boundary 3 — public key delivery: **outside this tool entirely.** Assumed, not established.

## Attacker capabilities — primary case

The attacker controls the mirror serving the model. They can serve any bytes for
`model.onnx`, `manifest.json`, and `model.sig`, in any combination, including
genuine older releases. They can observe every download. They **do not** hold
`publisher.key` and cannot forge an ML-DSA-65 signature. They are not assumed to
break SHA-256 or to hold a cryptographically relevant quantum computer.

## Threats

**T1. Tamper with the model weights.** — **Mitigated.**
Check 3 re-hashes the artifact and compares against the signed digest. Demo case 1, exit 4.

**T2. Tamper with the provenance metadata.** — **Mitigated.**
`training_source`, `version` and `created_at` are inside the signed region, so any edit breaks check 1. Demo case 2, exit 2.

**T3. Substitute a different artifact of the same length.** — **Mitigated.**
The digest binds the content, not the length. Demo case, exit 4.

**T4. Mix and match a valid manifest with a different artifact.** — **Mitigated.**
The manifest names one digest. Demo case 3, exit 4.

**T5. Rollback — serve a complete, authentic, older release.** — **NOT mitigated.**
A v1 manifest, v1 signature and v1 artifact served together verify perfectly, because they genuinely are the publisher's. A known-vulnerable old model passes every check. Signatures prove authenticity, never freshness.

**T6. Algorithm confusion — declare a weaker algorithm.** — **Mitigated.**
`sig_alg` and `hash_alg` are compared against hardcoded constants; the verifier is never selected from the manifest. Demo case 4b: publisher-signed `Ed25519` manifest, check 1 passes, check 2 refuses, exit 3.

**T7. Substitute the attacker's own keypair.** — **Mitigated only if the consumer holds the right public key.**
Check 1 binds verification to the specific key presented. But the tool cannot tell a real `publisher.pub` from an attacker's — see T8.

**T8. Serve the attacker's public key alongside the attacker's artifact.** — **NOT mitigated.**
Everything verifies cleanly against the wrong root of trust. Key distribution is out of scope for this tool, and the entire scheme reduces to it.

**T9. Malformed input crashes or hangs the verifier.** — **Mitigated.**
Truncated, empty and random signatures, truncated public keys and empty manifests all exit cleanly with a named reason. No panics. Seven robustness cases in `demo.sh`.

**T10. Deserialisation RCE before verification.** — **Not applicable here, not solved in general.**
This tool never parses the artifact — it hashes bytes and prints 16 of them. The check ordering is correct, but no real parser sits behind the gate, so the property is untested rather than proven.

**T11. TOCTOU between hashing and opening.** — **NOT mitigated.**
`hashArtifact` opens the path at `main.go:295`; `load` opens the same path again at `main.go:365`. Two separate `os.Open` calls. On a shared or hostile filesystem the file can be swapped between them, so the bytes verified are not provably the bytes read.

**T12. Replay a manifest to a different consumer or protocol.** — **Partly mitigated.**
The FIPS 204 context string `modelsig/v1` gives domain separation, so a signature made here cannot be replayed into another protocol using the same key. Nothing binds a manifest to a particular consumer or point in time.

**T13. Signature stripped, tool invoked without one.** — **Mitigated.**
`preflight()` exits 5 naming the missing path, rather than reporting a signature or digest failure.

**T14. Harvest-now-decrypt-later against the signature.** — **Mitigated by design.**
ML-DSA-65 is lattice-based; Shor's algorithm does not apply. This is the reason for the post-quantum scheme.

**T15. SHA-256 collision lets one signature cover two artifacts.** — **Partly mitigated.**
The signature covers a digest, not the bytes, so the binding is only as strong as SHA-256. No practical collision is known; Grover gives at best a quadratic preimage speedup (~2^128).

## If the attacker holds publisher.key

Every check above passes on anything they choose to sign — the tool answers "who signed this", never "is this safe". There is no revocation, no expiry and no transparency log, so a leaked key cannot be un-trusted and nobody can detect that two different artifacts were signed for the same version.

## What this missed
