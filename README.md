# SoloShield

**Check before you tap.** A 100% local safety checker for Pi Pioneers,
built for the Pi Next Hackathon (SoloHost track).

Paste a suspicious link or message and get a clear **SAFE / CAUTION /
DANGEROUS** verdict with concrete reasons and next steps. Paste a
SoloHost app's `docker-compose.yml` before installing it and get a
0–100 risk score. Everything runs on your own computer: no account, no
API key, no network calls, no analytics, no stored history.

> SoloShield is an independent community tool, not affiliated with
> Pi Network. Never paste your 24-word passphrase anywhere.

## What it detects

**Link / message checker**
- Official Pi domains (`minepi.com`, `pinet.com` and their subdomains)
- Lookalike/typosquat domains, digit swaps, punycode, raw IP hosts
- Official name hidden as a subdomain, `@` redirect tricks, shorteners
- Requests for passphrase / seed phrase / OTP / password (English +
  Indonesian patterns)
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
docker build -t soloshield:0.1.0 .
docker run --rm -p 127.0.0.1:18771:8080 soloshield:0.1.0
# open http://127.0.0.1:18771
```

The image is Python 3.12 standard library only — no pip dependencies —
and runs as a non-root user with a healthcheck.

## SoloHost package

`package/docker-compose.yml` + `package/config_options.yml` follow the
official SoloHost package contract
(github.com/pi-node/solohost). The package points at
`ghcr.io/xkreyss-arch/soloshield:0.1.0`, binds
`127.0.0.1:18771:8080`, labels the UI service `pi.ui.primary`, and
exposes one real install option: warning sensitivity
(standard/strict), which the app reads from
`SOLOSHIELD_SENSITIVITY`.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

50 unit tests cover both checkers, including official-domain
recognition, lookalike detection, Indonesian scam patterns, secret
redaction, and a clean-package score of 0.

## Privacy

See [PRIVACY.md](PRIVACY.md). Short version: input is analysed in
memory on your machine, never logged, never stored, never sent
anywhere.
