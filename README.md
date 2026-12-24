# SoloShield

**Check before you tap.** A 100% local safety checker for Pi Pioneers,
built for the Pi Next Hackathon (SoloHost track).

Paste a suspicious link or message and get a clear verdict with
concrete reasons and next steps. **SAFE is reserved for verified
official Pi domains**; anything else is **UNKNOWN / NO RED FLAGS
FOUND** at best, then CAUTION, then DANGEROUS. Paste a
SoloHost app's `docker-compose.yml` before installing it and get a
0–100 risk score. Everything runs on your own computer: no account, no
API key, no network calls, no analytics. Recent verdicts (never the pasted text) are kept
in your browser only and can be cleared in the UI.

> SoloShield is an independent community tool, not affiliated with
> Pi Network. Never paste your 24-word passphrase anywhere.

## What it detects

**Link / message checker**
- Official Pi domains (`minepi.com`, `pinet.com` and their subdomains)
- Lookalike/typosquat domains, digit swaps, punycode, raw IP hosts
- Official name hidden as a subdomain, `@` redirect tricks, shorteners
- Requests for passphrase / seed phrase / OTP / password (English,
  Indonesian, and basic Spanish patterns), including paraphrases,
  zero-width and homoglyph disguises, unknown shorteners, free-hosting
  pages, open redirects, and decimal/hex IP hosts
- Advance-fee and deposit-to-claim scams, guaranteed-profit promises
- Pi Core Team impersonation, account-block threats, urgency pressure
- Seed-phrase-looking input triggers an immediate warning and is never
  stored or echoed

**SoloHost package checker**
- `privileged: true`, host/container networking, `cap_add`, `devices`
- Docker socket and sensitive host-path mounts, bind mounts
- Ports exposed beyond loopback (`0.0.0.0` or unbound)
- Unpinned `:latest` images, unfamiliar registries
- Hardcoded secrets (values are redacted in findings), `curl | sh`
- `build:` (SoloHost only pulls public images), missing
  `pi.ui.primary` label or loopback port
- Fail-closed on anything it cannot expand: YAML anchors/merge keys,
  `include:`, `extends:`, long-syntax bind mounts and ports,
  `user: root/0:0`, `env_file:`, dict/flow-style secrets, and
  unverified image publishers (digest pinning is not trust)

## Run locally (no Docker)

```bash
cd app
python3 server.py            # listens on port 8080
# open http://127.0.0.1:8080
```

Optional: `SOLOSHIELD_SENSITIVITY=strict python3 server.py` warns
earlier on borderline links. `PORT=9000` changes the port.

## Run with Docker

```bash
docker build -t soloshield:0.1.1 .
docker run --rm -p 127.0.0.1:18771:8080 soloshield:0.1.1
# open http://127.0.0.1:18771
```

The image is Python 3.12 standard library only — no pip dependencies —
and runs as a non-root user with a healthcheck.

## SoloHost package

`package/docker-compose.yml` + `package/config_options.yml` follow the
official SoloHost package contract
(github.com/pi-node/solohost). The package points at
`ghcr.io/xkreyss-arch/soloshield:0.1.1`, binds
`127.0.0.1:18771:8080`, labels the UI service `pi.ui.primary`, and
exposes one real install option: warning sensitivity
(standard/strict), which the app reads from
`SOLOSHIELD_SENSITIVITY`.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

91 tests cover both checkers, including the adversarial bypass probes
from the 50-agent teardown and the public benchmark dataset in
`tests/benchmark_cases.json` (see `docs/BENCHMARK.md` for the
before/after table and known limits). Detection rules are versioned
and dated in the UI (v2026.12.25-1, 25 December 2026).

## Privacy

See [PRIVACY.md](PRIVACY.md). Short version: input is analysed in
memory on your machine, never logged, never stored, never sent
anywhere.
