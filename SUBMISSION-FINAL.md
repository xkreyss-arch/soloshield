# Pi Next final submission package — SoloShield (paste-ready)

Deadline: 6 Jan 2027, 14:59 WIB (5 Jan 2027 23:59 PST).
Submit in the Developer Web Console (Hackathon tab), one team member.
Status 25 Dec 2026: registered, SoloHost listing live, P0 fail-closed
fix done after 50-agent teardown (rules v2026.12.25-1), image version
0.1.1 prepared, video re-recorded locally. Not yet uploaded, not yet
submitted. Before submitting: run the Publish image workflow with
version 0.1.1 and update the SoloHost listing package to 0.1.1.

## Form fields (paste exactly)

**App name (English)**
SoloShield — Check Before You Tap

**SoloHost App ID**
kreyssbel/soloshield

**Category**
Utility

**Description (English)**
SoloShield is pre-flight safety before you tap or install: a 100% local safety checker for Pi Pioneers, running on your own computer through SoloHost. Paste a suspicious link or message and get a clear verdict with the exact reasons. SAFE is reserved for verified official Pi domains (minepi.com, pinet.com); anything else is UNKNOWN / NO RED FLAGS FOUND at best, then CAUTION or DANGEROUS — lookalike Pi domains, passphrase requests and paraphrases, claim-fee and QRIS scams, unknown shorteners, free-hosting pages, impersonation, and pressure tactics, in English, Indonesian, and basic Spanish patterns. Before installing any SoloHost app, paste its docker-compose.yml and get a 0–100 risk score that fails closed: privileged mode, YAML anchors and merge keys, include/extends, long-syntax bind mounts and ports, root user, env_file, hardcoded secrets, and unverified image publishers are all scored as risk, never waved through as clean. SoloHost is permissionless, so anyone can publish; SoloShield gives every Pioneer a private, offline way to judge an app before trusting it, with versioned detection rules, a public benchmark dataset in the repository, local verdict history, and a copyable verdict card to forward to their group. No account, no API key, no network calls, no tracking — nothing you paste ever leaves your machine, and SoloShield warns you immediately if you paste something that looks like a seed phrase.

**Privacy policy URL** (verified public, HTTP 200 on 24 Dec 2026)
https://github.com/xkreyss-arch/soloshield/blob/main/PRIVACY.md

**Team members**
Solo entry — kreyssbel (Pi username). All team members registered: yes (solo).

**Logo**
logo-1024.png (1024×1024; logo-512.png also available). No Pi logo or
Pi wordmark used, per trademark guidelines.

**Preview images** (real UI screenshots)
preview-home.png, preview-dangerous.png, preview-package.png

**Demo video**
File ready: soloshield-demo.mp4 — re-recorded 25 Dec 2026 with the new
verdicts, 1920×1080, English voiceover, burned-in captions. Recorded
from the real running app: fake link DANGEROUS, passphrase request,
unknown short link UNKNOWN/CAUTION (never SAFE), official page SAFE,
dangerous package 100/100, verified package 0/100, rules version shown.
TODO: upload publicly to YouTube (or another video platform) and paste
the public link into the form. Suggested title:
"SoloShield — Check Before You Tap | Pi Next SoloHost demo"

**Video description (paste on the video platform)**
SoloShield is pre-flight safety before you tap or install: a 100% local safety checker for Pi Pioneers, published on SoloHost (App ID: kreyssbel/soloshield) for the Pi Next hackathon. Paste a suspicious link or message and get a clear verdict with the exact reasons — SAFE only for verified official Pi domains, UNKNOWN / NO RED FLAGS FOUND at best for anything else. Before installing any SoloHost app, paste its docker-compose.yml and get a 0–100 risk score. No account, no API key, no tracking — nothing you paste ever leaves your computer. SoloShield never asks for your passphrase. Independent community tool, not affiliated with Pi Network. Source: https://github.com/xkreyss-arch/soloshield

**How Pi is part of the experience (if the form asks)**
SoloShield is built for the Pi ecosystem and distributed through
SoloHost in Pi Desktop (App ID kreyssbel/soloshield), where Pioneers
discover, assess, install, and run it on their own computers. It
protects Pioneers from the ecosystem's biggest harm — passphrase theft
by fake Pi sites and impersonators — and helps them judge permissionless
SoloHost packages before installing. It deliberately uses no Pi
sign-in or payments: a safety checker must never ask for credentials,
and everything runs locally with no data leaving the machine.

## PiNet — open risk, read before submitting

The official Pi Next page (minepi.com/pi-next, checked 24 Dec 2026)
says under "Every app must also": English name, trademark-compliant
logo, English description, preview images, "integrate with PiNet", and
a privacy policy. It then adds only: "SoloHost apps must follow
relevant SoloHost publishing requirements." No explicit SoloHost
exemption from PiNet is stated anywhere public.

PiNet itself (official developer guide) is for Mainnet Ecosystem apps:
eligibility requires the app to be listed in the Ecosystem App
directory, register a PiNet subdomain in the Developer Portal, and use
a subdomain of a previously verified app domain. A local SoloHost app
has no hosted domain, so literal PiNet integration appears impossible
for the SoloHost track — which suggests the form may waive it, ask for
a URL optionally, or treat the SoloHost App ID as the distribution
equivalent. This is UNVERIFIED: the submission form is behind Pi
sign-in and was not opened.

Before final submit, in the form: if a PiNet URL field is optional,
leave it empty; if mandatory for SoloHost entries, stop and reassess
(a companion hosted landing page + Developer Portal registration may
be needed, possibly with KYC for Mainnet listing).

## Remaining hand steps (minimal)

1. GitHub repo soloshield → Actions → Publish image → Run workflow →
   version 0.1.1. Then update the SoloHost listing package
   (docker-compose.yml image 0.1.1) in Pi Desktop Manage.
2. Upload soloshield-demo.mp4 publicly (YouTube), copy the link.
3. Open Developer Web Console → Hackathon → submit form; paste the
   fields above, upload logo + 3 previews, enter App ID
   kreyssbel/soloshield and the video link.
4. Check the PiNet field behaviour (see above) before pressing submit.
5. Screenshot the submission confirmation.
Optional, not blocking: install Docker Desktop and install SoloShield
from the catalog once to verify in-Desktop embedding.
