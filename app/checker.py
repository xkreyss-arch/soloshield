"""SoloShield checking logic.

Pure functions, standard library only, no network calls, no storage.
Input text is analysed in memory and never logged or returned verbatim
(secret-looking values are always redacted in findings).
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

OFFICIAL_DOMAINS = ("minepi.com", "pinet.com")

SHORTENER_DOMAINS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "rb.gy", "cutt.ly",
    "is.gd", "ow.ly", "buff.ly", "shorturl.at", "rebrand.ly", "bl.ink",
    "s.id", "lynk.id",
}

KNOWN_REGISTRIES = {
    "docker.io", "index.docker.io", "ghcr.io", "quay.io", "gcr.io",
    "registry.gitlab.com", "public.ecr.aws", "mcr.microsoft.com",
    "registry.k8s.io", "docker.elastic.co",
}


def _finding(severity: str, title: str, detail: str, points: int) -> dict:
    return {
        "severity": severity,  # critical | high | medium | low | good
        "title": title,
        "detail": detail,
        "points": points,
    }


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (0 if ca == cb else 1),
            ))
        previous = current
    return previous[-1]


def _is_official_host(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in OFFICIAL_DOMAINS)


def _registrable(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


# --------------------------------------------------------------------------
# 1. Link / message checker
# --------------------------------------------------------------------------

_URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\)\]]+", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|xyz|top|site|online|click|"
    r"link|app|dev|info|live|vip|pro|fun|cc|me|co|id)\b(?:/[^\s<>\"'\)\]]*)?",
    re.IGNORECASE)

# (pattern, severity, title, detail, points)
_TEXT_RULES = [
    (r"\b(passphrase|seed phrase|recovery phrase|mnemonic|frasa sandi|"
     r"kata pemulihan|frasa pemulihan|24 kata|12 kata)\b",
     "critical", "Asks about your passphrase",
     "No real Pi service ever needs your 24-word passphrase. Anyone asking "
     "for it wants your wallet. Never type it anywhere except the official "
     "Pi Wallet unlock screen you opened yourself.", 60),
    (r"\b(otp|one[- ]time (code|password)|kode verifikasi|kode otp|"
     r"verification code)\b.{0,40}\b(send|share|give|kirim|berikan|"
     r"sebutkan|balas)\b|\b(send|share|give|kirim|berikan)\b.{0,40}"
     r"\b(otp|kode verifikasi|verification code)\b",
     "critical", "Asks you to share a verification code",
     "Verification codes are only for you. Sharing one lets a stranger "
     "take over your account.", 55),
    (r"\b(password|kata sandi)\b.{0,30}\b(send|share|give|enter here|"
     r"kirim|berikan|masukkan di sini)\b",
     "high", "Asks for your password",
     "Support teams never ask for your password in chat or on a form like "
     "this.", 40),
    (r"\b(deposit|activation fee|unlock fee|claim fee|gas fee|"
     r"biaya (klaim|aktivasi|admin|penarikan)|bayar (dulu|fee|biaya)|"
     r"transfer (dulu|sebesar)|kirim (pi|usdt) (dulu|untuk))\b",
     "high", "Asks for a payment to claim or unlock",
     "Real rewards never require an upfront deposit or fee. This is the "
     "classic advance-fee scam pattern.", 45),
    (r"\b(guaranteed|100%\s*(profit|aman|untung)|pasti (untung|cuan|cair)|"
     r"dijamin (untung|cair)|double your|gandakan|2x lipat|"
     r"profit pasti|tanpa risiko)\b",
     "high", "Promises guaranteed profit",
     "Nobody can guarantee profit or double your Pi. Guaranteed returns "
     "are a hallmark of fraud.", 35),
    (r"\b(pi core team|core team|admin (resmi|pi)|official (admin|support)|"
     r"tim resmi|dukungan resmi)\b",
     "medium", "Claims to be Pi Core Team or official support",
     "Scammers routinely impersonate the Pi Core Team. Real announcements "
     "live on minepi.com and the official Pi app, not in a random message.",
     20),
    (r"\b(urgent|immediately|act now|last chance|limited time|"
     r"segera|secepatnya|kesempatan terakhir|terbatas|"
     r"dalam 24 jam|24 hours|hari ini juga)\b",
     "medium", "Creates time pressure",
     "Urgency is used to stop you checking. A real deadline survives the "
     "two minutes it takes to verify on minepi.com.", 15),
    (r"\b(account (will be )?(suspended|blocked|locked|closed)|"
     r"akun (anda )?(akan )?(diblokir|ditutup|dibekukan|dinonaktifkan)|"
     r"verify now or|verifikasi sekarang atau)\b",
     "high", "Threatens to block your account",
     "Threats of instant account closure are a pressure tactic. Check your "
     "account status inside the official Pi app instead.", 30),
    (r"\b(giveaway|airdrop|free pi|pi gratis|hadiah gratis|"
     r"klaim (hadiah|bonus|pi)|claim your (reward|prize|bonus))\b",
     "medium", "Free Pi / prize claim bait",
     "Free-money claims are the most common Pi scam lure. Verify any "
     "campaign on minepi.com before touching a link.", 20),
    (r"\b(kyc).{0,30}\b(fee|bayar|deposit|transfer)\b|"
     r"\b(bayar|deposit).{0,30}\bkyc\b",
     "high", "Charges a fee for KYC",
     "Pi KYC is done inside the official Pi app and does not require "
     "sending Pi or money to a stranger.", 40),
]


def _seed_phrase_like(text: str) -> bool:
    """12/24 short lowercase words in a row looks like a seed phrase."""
    words = re.findall(r"[a-z]{3,8}", text.lower())
    if len(words) not in (12, 24):
        return False
    stripped = re.sub(r"[^a-z\s]", "", text.lower()).split()
    return len(stripped) == len(words)


def _check_host(host: str, scheme: str, raw_url: str) -> list[dict]:
    findings: list[dict] = []
    host = host.lower().rstrip(".")

    if _is_official_host(host):
        findings.append(_finding(
            "good", f"Official Pi domain: {host}",
            "This host belongs to an official Pi domain "
            "(minepi.com / pinet.com).", 0))
        return findings

    # IP address host
    try:
        ipaddress.ip_address(host)
        findings.append(_finding(
            "high", "Link points to a raw IP address",
            f"{host} is an IP address, not a named website. Legitimate Pi "
            "pages never use raw IPs.", 35))
        return findings
    except ValueError:
        pass

    if "xn--" in host:
        findings.append(_finding(
            "high", "Punycode (lookalike-letter) domain",
            f"{host} uses punycode, which can disguise lookalike letters "
            "from other alphabets to imitate a real domain.", 35))

    registrable = _registrable(host)
    squashed = re.sub(r"[^a-z0-9]", "", registrable)
    brand_tokens = ("minepi", "pinet", "pinetwork", "picoreteam")
    digit_swaps = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s"}
    normalised = "".join(digit_swaps.get(c, c) for c in squashed)

    lookalike = False
    for official in OFFICIAL_DOMAINS:
        official_squashed = re.sub(r"[^a-z0-9]", "", official)
        if _levenshtein(normalised, official_squashed) <= 2 and \
                normalised != official_squashed:
            lookalike = True
    if any(token in normalised for token in brand_tokens):
        lookalike = True
    # official domain hidden as a subdomain of another domain
    if any(host.startswith(d + ".") or ("." + d + ".") in host
           for d in OFFICIAL_DOMAINS):
        findings.append(_finding(
            "critical", "Official name hidden inside another domain",
            f"{host} only pretends to be Pi: the real domain is "
            f"{registrable}, and the Pi name is just a subdomain label "
            "the owner controls.", 55))
        lookalike = False  # already reported, strongest form
    elif lookalike:
        findings.append(_finding(
            "critical", f"Lookalike Pi domain: {host}",
            "This domain imitates Pi branding but is not minepi.com or "
            "pinet.com. Typo/lookalike domains are built to steal "
            "passphrases.", 55))

    pi_word = bool(re.search(r"(^|[.-])pi([.-]|$)", host))
    lure_words = ("kyc", "wallet", "claim", "bonus", "reward", "airdrop",
                  "giveaway", "verify", "unlock", "mining", "node")
    if not lookalike and pi_word and any(w in host for w in lure_words):
        findings.append(_finding(
            "high", f"Pi-themed lure domain: {host}",
            "The domain mixes 'Pi' with words like KYC/wallet/claim but is "
            "not an official Pi domain.", 35))

    if registrable in SHORTENER_DOMAINS:
        findings.append(_finding(
            "medium", "Shortened link hides the destination",
            f"{registrable} redirects elsewhere, so you cannot see where "
            "you will land. Ask for the full official link instead.", 20))

    if scheme == "http" and (pi_word or lookalike):
        findings.append(_finding(
            "medium", "Not using HTTPS",
            "This Pi-themed page is served over plain HTTP, so anything you "
            "type can be read or altered in transit.", 15))

    if "@" in raw_url.split("://", 1)[-1].split("/", 1)[0]:
        findings.append(_finding(
            "critical", "Link contains a hidden '@' redirect trick",
            "Everything before '@' in a link is ignored by the browser; "
            "the real destination is what follows it.", 50))

    if host.count(".") >= 4 and not _is_official_host(host):
        findings.append(_finding(
            "low", "Unusually many subdomains",
            f"{host} stacks many subdomain labels, a common trick to push "
            "the real domain out of sight on a phone screen.", 10))

    return findings


def check_link_or_message(text: str, sensitivity: str = "standard") -> dict:
    """Return verdict SAFE / CAUTION / DANGEROUS with reasons + next steps."""
    text = (text or "").strip()
    if not text:
        return {
            "verdict": "CAUTION", "score": 0, "findings": [_finding(
                "medium", "Nothing to check yet",
                "Paste a link or a message and SoloShield will check it "
                "locally.", 0)],
            "next_steps": ["Paste the suspicious link or message above."],
            "seed_warning": False,
        }

    findings: list[dict] = []
    seed_warning = _seed_phrase_like(text)
    if seed_warning:
        findings.append(_finding(
            "critical", "This looks like a seed phrase — stop",
            "You pasted what looks like a 12/24-word recovery phrase. "
            "SoloShield did not store it. Clear the box now, never paste "
            "it into any website or chat, and if you already shared it "
            "anywhere, move your funds to a new wallet immediately.", 100))

    urls = _URL_RE.findall(text)
    if not urls:
        urls = [m.group(0) for m in _BARE_DOMAIN_RE.finditer(text)]
    hosts_checked: set[str] = set()
    official_seen = False
    for raw in urls[:10]:
        candidate = raw if "://" in raw else "https://" + raw
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
        if not host or host in hosts_checked:
            continue
        hosts_checked.add(host)
        if _is_official_host(host):
            official_seen = True
        findings.extend(_check_host(host, parsed.scheme, raw))

    lowered = text.lower()
    for pattern, severity, title, detail, points in _TEXT_RULES:
        if re.search(pattern, lowered):
            findings.append(_finding(severity, title, detail, points))

    score = sum(f["points"] for f in findings)
    has_critical = any(f["severity"] == "critical" for f in findings)
    danger_at = 45 if sensitivity != "strict" else 35
    caution_at = 15 if sensitivity != "strict" else 8

    if has_critical or score >= danger_at:
        verdict = "DANGEROUS"
    elif score >= caution_at:
        verdict = "CAUTION"
    else:
        verdict = "SAFE"

    if verdict == "SAFE" and not findings:
        findings.append(_finding(
            "good", "No red flags found",
            "SoloShield found no known scam patterns in this text. That is "
            "not a guarantee — still open Pi pages by typing minepi.com "
            "yourself.", 0))
    if verdict == "SAFE" and official_seen:
        pass  # official-domain finding already explains why

    if verdict == "DANGEROUS":
        next_steps = [
            "Do not open the link and do not reply to the sender.",
            "Never enter your passphrase, password, or verification code.",
            "Open the official Pi app yourself and check there instead.",
            "Report and block the sender if it came by chat or social media.",
        ]
    elif verdict == "CAUTION":
        next_steps = [
            "Do not log in or pay anything through this link or message.",
            "Verify the claim on minepi.com, typed by hand in your browser.",
            "Ask the sender for the official announcement link.",
        ]
    else:
        next_steps = [
            "Still type minepi.com yourself instead of tapping links.",
            "Your passphrase only ever goes into the official Pi Wallet "
            "unlock screen.",
        ]

    findings.sort(key=lambda f: -f["points"])
    return {
        "verdict": verdict,
        "score": score,
        "findings": findings,
        "next_steps": next_steps,
        "seed_warning": seed_warning,
    }


# --------------------------------------------------------------------------
# 2. SoloHost package (docker-compose.yml) checker
# --------------------------------------------------------------------------

_SENSITIVE_HOST_PATHS = (
    "/etc", "/root", "/home", "/var", "/usr", "/proc", "/sys", "/dev",
    "/boot", "/bin", "/sbin", "/lib",
)

_SECRET_ENV_RE = re.compile(
    r"^\s*-?\s*([A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|"
    r"PRIVATE[_-]?KEY|ACCESS[_-]?KEY)[A-Za-z0-9_]*)\s*[:=]\s*(\S.*)$",
    re.IGNORECASE)


def _line_no(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def check_package(compose_text: str) -> dict:
    """Return a 0-100 risk score, grade, and findings for a compose file."""
    text = compose_text or ""
    findings: list[dict] = []

    def add(severity, title, detail, points):
        findings.append(_finding(severity, title, detail, points))

    if not text.strip():
        return {"score": 0, "grade": "Nothing to check",
                "findings": [_finding(
                    "medium", "Nothing to check yet",
                    "Paste a docker-compose.yml and SoloShield will score "
                    "its risk locally.", 0)]}

    if re.search(r"^\s*privileged\s*:\s*true\b", text, re.M | re.I):
        add("critical", "privileged: true",
            "Privileged mode removes container isolation and gives the app "
            "near-host-level access. SoloHost rejects this — do not install.",
            40)
    if re.search(r"network_mode\s*:\s*[\"']?host\b", text, re.I):
        add("critical", "network_mode: host",
            "The app shares your computer's network directly and can reach "
            "local services. SoloHost rejects host networking.", 30)
    if re.search(r"network_mode\s*:\s*[\"']?container:", text, re.I):
        add("high", "network_mode: container:…",
            "The app joins another container's network namespace, which can "
            "expose that app's traffic. SoloHost rejects this.", 25)
    cap = re.search(r"cap_add\s*:\s*(?:\[[^\]]*\]|\n(?:\s*-\s*\S+\n?)+)",
                    text, re.I)
    if cap:
        if re.search(r"SYS_ADMIN|ALL|NET_ADMIN", cap.group(0), re.I):
            add("critical", "cap_add grants powerful capabilities",
                "SYS_ADMIN/NET_ADMIN/ALL capabilities can be used to escape "
                "the container. SoloHost rejects cap_add.", 35)
        else:
            add("high", "cap_add present",
                "Extra Linux capabilities widen what the app can do to your "
                "system. SoloHost rejects cap_add.", 20)
    if re.search(r"^\s*devices\s*:", text, re.M | re.I):
        add("high", "devices: passes hardware into the container",
            "Direct device access can expose disks, cameras, or USB "
            "hardware. SoloHost rejects devices.", 20)
    if "docker.sock" in text:
        add("critical", "Mounts the Docker socket",
            "/var/run/docker.sock gives the app full control of Docker on "
            "your computer — effectively root. Never install this.", 40)
    if re.search(r"^\s*(pid|ipc|uts|cgroup)\s*:\s*[\"']?host\b", text,
                 re.M | re.I) or re.search(
                     r"userns_mode\s*:\s*[\"']?host\b", text, re.I):
        add("high", "Shares a host namespace",
            "Host pid/ipc/uts/cgroup/user namespaces weaken isolation. "
            "SoloHost rejects them.", 25)
    if re.search(r"^\s*security_opt\s*:", text, re.M | re.I):
        add("medium", "security_opt present",
            "SoloHost's validator rejects security_opt, so this package "
            "will not publish as-is.", 10)
    if re.search(r"^\s*build\s*:", text, re.M | re.I):
        add("medium", "build: instead of a public image",
            "SoloHost only pulls published images; it never builds. A "
            "package with build: cannot be installed by other Pioneers.",
            15)

    # Volume mounts: "- source:target" lines
    for match in re.finditer(r"^\s*-\s*[\"']?([^\"'\s:]+):([^\"'\s]+)",
                             text, re.M):
        source = match.group(1)
        line = _line_no(text, match.start())
        if source.startswith(("/", "~", ".")):
            sensitive = any(
                source == p or source.startswith(p + "/")
                for p in _SENSITIVE_HOST_PATHS)
            if sensitive:
                add("critical", f"Mounts sensitive host path (line {line})",
                    f"'{source}' exposes a sensitive part of your computer "
                    "to the app. SoloHost blocks bind mounts like this.",
                    30)
            else:
                add("high", f"Bind-mounts a host folder (line {line})",
                    f"'{source}' gives the app direct access to files on "
                    "your computer. Prefer a named volume; SoloHost blocks "
                    "bind mounts.", 18)

    # Published ports
    loopback_port = False
    for match in re.finditer(
            r"[\"']((?:\d{1,3}(?:\.\d{1,3}){3}:)?\d{2,5}:\d{2,5})[\"']",
            text):
        binding = match.group(1)
        if binding.startswith("127.0.0.1:"):
            loopback_port = True
        elif binding.startswith("0.0.0.0:") or \
                binding.count(":") == 1:
            add("high", f"Port exposed beyond this computer: {binding}",
                "Binding to 0.0.0.0 (or no address) makes the app reachable "
                "from your whole network. SoloHost apps should bind "
                "127.0.0.1 only.", 18)

    # Images
    images = re.findall(r"^\s*image\s*:\s*[\"']?([^\s\"'#]+)", text,
                        re.M | re.I)
    if not images:
        add("medium", "No image: found",
            "A SoloHost package must point at a published public image.", 12)
    for image in images:
        if "@sha256:" in image:
            add("good", f"Image pinned by digest: {image.split('@')[0]}",
                "Digest pinning means the image cannot change under you.",
                0)
            continue
        last = image.rsplit("/", 1)[-1]
        if ":" not in last or last.endswith(":latest"):
            add("medium", f"Image not pinned to a version: {image}",
                "':latest' or a missing tag can silently change the app "
                "between installs. Pin an exact version tag.", 10)
        first = image.split("/", 1)[0]
        if "." in first and first not in KNOWN_REGISTRIES:
            add("medium", f"Unfamiliar image registry: {first}",
                "This image comes from a registry SoloShield does not "
                "recognise. Confirm who publishes it before installing.",
                10)

    # Hardcoded secrets (values always redacted)
    for line_text in text.splitlines():
        secret = _SECRET_ENV_RE.match(line_text)
        if secret:
            value = secret.group(2).strip().strip("\"'")
            if value and "${" not in value and \
                    value.lower() not in ("true", "false", "null", "~"):
                add("high",
                    f"Hardcoded secret in the file: {secret.group(1)}",
                    "A real-looking secret is written directly in the "
                    "package (value hidden by SoloShield). Anyone with the "
                    "file has the secret; use the install form instead.",
                    25)

    if re.search(r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b", text):
        add("critical", "Downloads and runs a script (curl | sh)",
            "The package pipes a remote script straight into a shell. That "
            "code can do anything and can change at any time.", 35)

    if "pi.ui.primary" not in text:
        add("low", "No pi.ui.primary label",
            "Without this label Pi Desktop cannot find and embed the app's "
            "interface — the tab will render blank.", 8)
    if images and not loopback_port:
        add("low", "No loopback port published",
            "SoloHost expects exactly one 127.0.0.1:HOST:CONTAINER port on "
            "the UI service so Pi Desktop can open it safely.", 8)
    if re.search(r"^\s*container_name\s*:", text, re.M | re.I):
        add("low", "container_name is set",
            "A fixed container name collides on reinstall. SoloHost "
            "packages should omit it.", 5)

    score = min(100, sum(f["points"] for f in findings))
    if score >= 60:
        grade = "Critical risk — do not install"
    elif score >= 35:
        grade = "High risk"
    elif score >= 15:
        grade = "Moderate risk"
    elif score > 0:
        grade = "Low risk"
    else:
        grade = "Looks clean"
        findings.append(_finding(
            "good", "No risky constructs found",
            "This package uses a pinned image, a loopback port, and no "
            "privileged access, host mounts, or hardcoded secrets. Still "
            "only install apps from publishers you trust.", 0))

    findings.sort(key=lambda f: -f["points"])
    return {"score": score, "grade": grade, "findings": findings}
