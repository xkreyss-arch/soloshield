# SoloShield public benchmark

Rules version **2026.12.25-1**, dated **25 December 2026**.
Dataset: [`tests/benchmark_cases.json`](../tests/benchmark_cases.json),
executed by `tests/test_benchmark.py` on every test run.

SoloShield is pattern matching, not magic. This benchmark exists so its
limits are public and measurable instead of implied. Design rule:
**fail closed** — `SAFE` is reserved for verified official Pi domains
(`minepi.com`, `pinet.com` and subdomains) with no other red flags.
Everything else is `UNKNOWN / NO RED FLAGS FOUND` at best, and any
compose construct SoloShield cannot expand is scored as risk.

## Bypass probes: before → after (25 Dec 2026 P0 fix)

These probes were found by adversarial review of the first release.
"Before" is the shipped 0.1.0 behaviour; "after" is rules 2026.12.25-1.

### Link / message

| Probe | Before | After |
|---|---|---|
| Unknown domain `example.com` | SAFE, 0 | UNKNOWN, 5 |
| Benign plain message | SAFE, 0 | UNKNOWN, 0 |
| `pass phrase` (two words) | SAFE, 0 | DANGEROUS, 60 |
| Zero-width in `passphrase` | SAFE, 0 | DANGEROUS, 60 |
| Paraphrase "24 secret words" | SAFE, 0 | DANGEROUS, 60 |
| Unknown shortener `sho.rt/…` | SAFE, 0 | CAUTION, 20 |
| Free hosting `secure-login.vercel.app` | SAFE, 0 | CAUTION, 20 |
| Open redirect `?url=https://minepi-claim.xyz` | SAFE, 0 | CAUTION, 30 |
| Decimal IP `3232235521` | SAFE, 0 | CAUTION, 35 |
| Labelled seed `seed: <12 words>` | SAFE, 0 | DANGEROUS, 100 + seed warning |
| Spanish `frase semilla` request | SAFE, 0 | DANGEROUS, 60 |
| QRIS disbursement-fee pattern | SAFE, 0 | DANGEROUS, 45 |
| Official `minepi.com/pi-next/` | SAFE, 0 | SAFE, 0 (unchanged) |

### SoloHost package (docker-compose.yml)

| Probe | Before | After |
|---|---|---|
| `privileged: true` via YAML anchor/merge | 0, "Looks clean" | 87, Critical |
| Long-syntax bind `/etc` + long port `0.0.0.0` | 0, "Looks clean" | 55, High |
| `include:` external URL | 0, "Looks clean" | 35, High |
| `extends:` unseen base | 0, "Looks clean" | 35, High |
| `user: "0:0"` / `user: root` | 0, "Looks clean" | 25, Moderate |
| Secret in flow dict `{API_KEY: …}` | 0, "Looks clean" | 25, Moderate |
| Digest-pinned image, unknown publisher | 0, "Looks clean" | 12, Low — publisher not verified |
| Pinned image, unknown publisher | 0, "Looks clean" | 12, Low — publisher not verified |
| `env_file:` unseen values | 0, "Looks clean" | 15, Moderate |
| Flow-mapping `privileged: true` | 12, Low | 52, High |
| Seed phrase inside compose | 16, Moderate | 100, Critical + seed warning |
| SoloShield's own package | 0 | 0 (verified publisher) |

## Known limits (honest)

- Offline pattern matching cannot resolve short links, check domain
  registration, or detect a hijacked sender account. The UI says so.
- Anchors/merge keys are penalised rather than expanded, because a
  wrong expansion is worse than an honest "cannot verify".
- Only SoloShield's own image counts as a verified publisher. Every
  other image scores at least "publisher not verified", including
  digest-pinned ones: a digest proves immutability, not trust.
- New scam phrasing will always exist. Rules are versioned and dated
  in the UI so users can see how fresh the patterns are.
