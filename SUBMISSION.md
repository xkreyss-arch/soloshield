# Pi Next submission draft — SoloShield (SoloHost)

> Superseded 25 Dec 2026 by SUBMISSION-FINAL.md (P0 fail-closed fix,
> rules v2026.12.25-1, image 0.1.1). Kept for history.

Deadline: 6 Jan 2027, 14:59 WIB (5 Jan 2027 23:59 PST).
Status (24 Dec 2026): Pi account kreyssbel created, email verified,
registered for Pi Next, SoloHost menu visible in Pi Desktop, public repo
github.com/xkreyss-arch/soloshield and public image
ghcr.io/xkreyss-arch/soloshield:0.1.0 (amd64+arm64) live, SoloShield
listed in the SoloHost directory with App ID kreyssbel/soloshield.
Install test on Naufal's PC is parked: Docker Desktop is not running
there. Demo video recorded locally (soloshield-demo.mp4, 1:57, 1080p),
not yet uploaded. Final submission not yet sent.
See SUBMISSION-FINAL.md for the paste-ready form package.

## App name (English)

SoloShield — Check Before You Tap

## Short description (English, for the submission form)

SoloShield is a 100% local safety checker for Pi Pioneers, running on
your own computer through SoloHost. Paste a suspicious link or message
and instantly get a clear SAFE, CAUTION, or DANGEROUS verdict with the
exact reasons — lookalike Pi domains, passphrase requests, claim-fee
scams, impersonation, and pressure tactics, in English and Indonesian
patterns. Before installing any SoloHost app, paste its
docker-compose.yml and get a 0–100 risk score covering privileged
mode, host mounts, exposed ports, unpinned images, and hardcoded
secrets. SoloHost is permissionless, so anyone can publish; SoloShield
gives every Pioneer a private, offline way to judge an app before
trusting it. No account, no API key, no network calls, no tracking —
nothing you paste ever leaves your machine, and SoloShield warns you
immediately if you paste something that looks like a seed phrase.

## Why it fits Pi Next judging

- **Real utility:** Pi's biggest user harm is passphrase theft by fake
  sites and impersonators; SoloShield answers "is this safe?" in
  seconds, on the first screen, with one paste.
- **Pi utility:** built for the Pi ecosystem's actual threats and for
  SoloHost's permissionless catalog, where Pi itself tells users to
  assess packages at their own risk.
- **Technical completeness:** working app, 50 unit tests, hardened
  container (non-root, read-only, cap_drop ALL, loopback-only port),
  security headers, zero dependencies, multi-arch friendly.
- **UI/UX:** verdict-first design, one-click examples, plain-language
  reasons and next steps, accessible contrast and keyboard focus.
- **Long-term utility:** every new Pioneer and every new SoloHost app
  is a future user; the checker improves by adding patterns, with no
  server cost.

## Demo video script (max 3 minutes, public link)

1. **0:00–0:20 — The problem.** "Every week, Pioneers lose Pi to fake
   websites that imitate Pi and ask for their passphrase. And on
   SoloHost, anyone can publish an app — so how do you know what is
   safe to install? SoloShield answers both, locally."
2. **0:20–0:55 — Fake link.** Click the "Fake Pi link" example.
   Verdict DANGEROUS fills the screen. Read two reasons: lookalike
   domain, claim bait. "One paste, one straight answer."
3. **0:55–1:25 — Passphrase request.** Click "Passphrase request".
   Show the impersonation + passphrase + account-block findings and
   the "what to do next" steps. Mention: "SoloShield never asks for
   your passphrase — and warns you if you paste one."
4. **1:25–1:45 — Official link.** Click "Official Pi page". Verdict
   SAFE, official domain recognised. "It also knows what real Pi
   looks like: minepi.com and pinet.com."
5. **1:45–2:30 — Package checker.** Switch tab, click "Dangerous
   package": score 100/100, privileged mode, Docker socket, curl|sh.
   Then "Clean package": 0/100. "Judge any SoloHost app before it
   touches your computer."
6. **2:30–3:00 — Privacy + close.** "Everything ran on this computer.
   No account, no upload, no tracking. SoloShield: check before you
   tap." End card with app name.

Recording notes: record the real app window at 1080p, verdict text
large and readable, no passphrase or personal data on screen, English
voiceover or captions.

## Submission checklist

- [x] Pi account kreyssbel created by Naufal (24 Dec 2026), email
      verified, Pi Browser signed in
- [x] Registered for Pi Next in Developer Web Console (Hackathon tab)
- [x] SoloHost menu visible in Pi Desktop on Naufal's computer
- [x] Public repo + GHCR image `ghcr.io/xkreyss-arch/soloshield:0.1.0`
      published (multi-arch amd64/arm64), anonymous manifest HTTP 200
- [x] Package published in SoloHost, App ID kreyssbel/soloshield,
      listed in directory
- [x] Logo (trademark-safe, no Pi logo): logo-512.png + logo-1024.png;
      preview images from real UI: preview-home.png,
      preview-dangerous.png, preview-package.png
- [x] Privacy policy public URL verified HTTP 200:
      https://github.com/xkreyss-arch/soloshield/blob/main/PRIVACY.md
- [ ] PiNet: official page says every app must integrate PiNet with
      no explicit SoloHost exemption; how the form treats SoloHost
      entries is still unverified (form is behind login)
- [x] Demo video recorded from the real app: soloshield-demo.mp4
      (1:57, 1080p, English voiceover + burned captions)
- [ ] Demo video uploaded publicly (YouTube/other), link captured
- [ ] Final submission in Developer Web Console with SoloHost App ID
