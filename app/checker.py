"""SoloShield checking logic.

Pure functions, standard library only, no network calls, no storage.
Input text is analysed in memory and never logged or returned verbatim
(secret-looking values are always redacted in findings).

Design rule (P0 fix, 25 Dec 2026): fail closed. "SAFE" is reserved for
verified official Pi domains with no other red flags. Anything SoloShield
cannot verify is UNKNOWN / NO RED FLAGS FOUND at best, and any compose
construct it cannot fully expand is scored as risk, never "clean".
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import parse_qs, unquote, urlparse

RULES_VERSION = "2026.12.25-1"
RULES_DATE = "25 December 2026"

# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

OFFICIAL_DOMAINS = ("minepi.com", "pinet.com")

SHORTENER_DOMAINS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "rb.gy", "cutt.ly",
    "is.gd", "ow.ly", "buff.ly", "shorturl.at", "rebrand.ly", "bl.ink",
    "s.id", "lynk.id", "sho.rt", "short.io", "tiny.cc", "v.gd", "qr.ae",
    "t.ly", "surl.li", "clck.ru", "gg.gg", "yourls.org",
}

# Anyone can publish a page under these in minutes, so a Pi-looking page
# hosted here proves nothing about who runs it.
FREE_HOSTING_SUFFIXES = (
    ".github.io", ".vercel.app", ".netlify.app", ".pages.dev",
    ".web.app", ".firebaseapp.com", ".glitch.me", ".repl.co",
    ".replit.dev", ".herokuapp.com", ".blogspot.com", ".wordpress.com",
    ".wixsite.com", ".framer.website", ".notion.site", ".carrd.co",
    ".weebly.com", ".tumblr.com", ".surge.sh", ".onrender.com",
    ".railway.app", ".fly.dev", ".deno.dev", ".workers.dev",
)

KNOWN_REGISTRIES = {
    "docker.io", "index.docker.io", "ghcr.io", "quay.io", "gcr.io",
    "registry.gitlab.com", "public.ecr.aws", "mcr.microsoft.com",
    "registry.k8s.io", "docker.elastic.co",
}

# The only publisher SoloShield can vouch for is its own image. A pinned
# tag or digest proves the image cannot change; it says nothing about
# whether the publisher is trustworthy.
VERIFIED_IMAGE_PREFIXES = ("ghcr.io/xkreyss-arch/soloshield",)

_ZERO_WIDTH = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0xFEFF, 0x00AD, 0x2060, 0x180E], None)

# Cyrillic/Greek lookalikes commonly used to disguise Latin words.
_HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "к": "k", "м": "m", "н": "h", "т": "t", "в": "b",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g",
    "ο": "o", "α": "a", "е": "e", "ρ": "p", "τ": "t", "ν": "v",
}


def _normalise(text: str) -> str:
    """NFKC + strip zero-width + fold homoglyphs, for pattern matching."""
    text = unicodedata.normalize("NFKC", text or "")
    text = text.translate(_ZERO_WIDTH)
    text = "".join(_HOMOGLYPHS.get(ch, ch) for ch in text)
    return text


def _despace(text: str) -> str:
    """Join runs of spaced-out single letters: 'p a s s' -> 'pass'."""
    return re.sub(
        r"\b(?:[a-z] ){3,}[a-z]\b",
        lambda m: m.group(0).replace(" ", ""), text)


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


def _rules() -> dict:
    return {"rules_version": RULES_VERSION, "rules_date": RULES_DATE}


# --------------------------------------------------------------------------
# Seed-phrase detection (shared by both checkers)
# --------------------------------------------------------------------------

_SEED_LABEL_RE = re.compile(
    r"(seed( phrase)?|pass ?phrase|recovery (phrase|words)|mnemonic|"
    r"frasa (sandi|pemulihan)|kata pemulihan|frase semilla|"
    r"palabras (secretas|de recuperaci[oó]n))\s*[:\-]?\s*(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL)


def _word_tokens(text: str) -> list[str]:
    return re.findall(r"[a-z]{3,8}", _normalise(text).lower())


def _seed_phrase_like(text: str) -> bool:
    """True for 12/24-word seed shapes: bare, labelled, numbered, CSV."""
    normalised = _normalise(text).strip()
    if not normalised:
        return False

    # Numbered list: "1. apple 2. banana ..." with 12 or 24 entries.
    numbered = re.findall(r"(?:^|\s)(\d{1,2})[.)]\s*([a-z]{3,8})\b",
                          normalised.lower())
    if len(numbered) in (12, 24):
        numbers = [int(n) for n, _ in numbered]
        if numbers == list(range(1, len(numbered) + 1)):
            return True

    # Labelled: "seed: word word word ..." (>=12 short words after label)
    label = _SEED_LABEL_RE.search(normalised)
    if label:
        rest = label.group("rest") or ""
        words = _word_tokens(rest)
        # Stop at the first sentence-like break is unnecessary: a label
        # followed by 12+ short words is treated as a seed, fail closed.
        if len(words) >= 12:
            return True

    # Bare / comma-separated: the whole input is 12 or 24 short words.
    stripped = re.sub(r"[^a-z\s]", " ", normalised.lower()).split()
    if len(stripped) in (12, 24) and all(
            3 <= len(w) <= 8 and w.isalpha() for w in stripped):
        return True
    return False


# --------------------------------------------------------------------------
# 1. Link / message checker
# --------------------------------------------------------------------------

_URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\)\]]+", re.IGNORECASE)
_BARE_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|xyz|top|site|online|click|"
    r"link|app|dev|info|live|vip|pro|fun|cc|me|co|id|rt|ly|gd|gl|at|"
    r"sh|page|website|host|space|store|club|buzz|monster)\b"
    r"(?:/[^\s<>\"'\)\]]*)?",
    re.IGNORECASE)

# (pattern, severity, title, detail, points) — matched on normalised text
_TEXT_RULES = [
    (r"\b(pass ?phrase|seed phrase|recovery phrase|mnemonic|frasa sandi|"
     r"kata pemulihan|frasa pemulihan|frase semilla|"
     r"palabras secretas|24 kata|12 kata|24 palabras|12 palabras)\b",
     "critical", "Asks about your passphrase",
     "No real Pi service ever needs your 24-word passphrase. Anyone asking "
     "for it wants your wallet. Never type it anywhere except the official "
     "Pi Wallet unlock screen you opened yourself.", 60),
    (r"\b(send|share|give|tell|enter|type|submit|kirim|berikan|"
     r"sebutkan|masukkan|env[ií]a|comparte)\b.{0,50}"
     r"\b(secret words|recovery words|seed words|wallet words|"
     r"kata rahasia|24 (secret )?words|12 (secret )?words|"
     r"the words (for|to) your wallet)\b|"
     r"\b(secret words|recovery words|seed words|kata rahasia)\b"
     r".{0,50}\b(send|share|give|tell|kirim|berikan)\b",
     "critical", "Asks for your secret recovery words",
     "However it is phrased — 'secret words', 'recovery words', 'the 24 "
     "words' — that is your passphrase. Sharing it hands over your wallet.",
     60),
    (r"\b(otp|one[- ]time (code|password)|kode verifikasi|kode otp|"
     r"verification code|c[oó]digo de verificaci[oó]n)\b.{0,40}"
     r"\b(send|share|give|kirim|berikan|sebutkan|balas|env[ií]a)\b|"
     r"\b(send|share|give|kirim|berikan)\b.{0,40}"
     r"\b(otp|kode verifikasi|verification code)\b",
     "critical", "Asks you to share a verification code",
     "Verification codes are only for you. Sharing one lets a stranger "
     "take over your account.", 55),
    (r"\b(password|kata sandi|contrase[nñ]a)\b.{0,30}"
     r"\b(send|share|give|enter here|kirim|berikan|masukkan di sini)\b",
     "high", "Asks for your password",
     "Support teams never ask for your password in chat or on a form like "
     "this.", 40),
    (r"\b(deposit|activation fee|unlock fee|claim fee|gas fee|"
     r"biaya (klaim|aktivasi|admin|penarikan|pencairan)|"
     r"bayar (dulu|fee|biaya)|transfer (dulu|sebesar)|"
     r"kirim (pi|usdt) (dulu|untuk)|qris\b.{0,40}"
     r"(biaya|fee|pencairan|cair|bayar|transfer)|"
     r"(biaya|fee) pencairan)\b",
     "high", "Asks for a payment to claim or unlock",
     "Real rewards never require an upfront deposit, QRIS payment, or "
     "'disbursement fee'. This is the classic advance-fee scam pattern.",
     45),
    (r"\b(guaranteed|100%\s*(profit|aman|untung)|pasti (untung|cuan|cair)|"
     r"dijamin (untung|cair)|double your|gandakan|2x lipat|"
     r"profit pasti|tanpa risiko|ganancia garantizada)\b",
     "high", "Promises guaranteed profit",
     "Nobody can guarantee profit or double your Pi. Guaranteed returns "
     "are a hallmark of fraud.", 35),
    (r"\b(pi core team|core team|admin (resmi|pi)|official (admin|support)|"
     r"tim resmi|dukungan resmi|equipo oficial)\b",
     "medium", "Claims to be Pi Core Team or official support",
     "Scammers routinely impersonate the Pi Core Team. Real announcements "
     "live on minepi.com and the official Pi app, not in a random message.",
     20),
    (r"\b(urgent|immediately|act now|last chance|limited time|"
     r"segera|secepatnya|kesempatan terakhir|terbatas|"
     r"dalam 24 jam|24 hours|hari ini juga|urgente)\b",
     "medium", "Creates time pressure",
     "Urgency is used to stop you checking. A real deadline survives the "
     "two minutes it takes to verify on minepi.com.", 15),
    (r"\b(account (will be )?(suspended|blocked|locked|closed)|"
     r"akun (anda )?(akan )?(diblokir|ditutup|dibekukan|dinonaktifkan)|"
     r"verify now or|verifikasi sekarang atau|"
     r"cuenta (ser[aá] )?(bloqueada|suspendida))\b",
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


def _numeric_ip_host(host: str) -> bool:
    """Decimal/octal/hex IP forms browsers accept: 3232235521, 0x7f000001,
    0177.0.0.1, 0x7f.1 ..."""
    if re.fullmatch(r"\d{6,10}", host):
        return int(host) <= 0xFFFFFFFF
    if re.fullmatch(r"0x[0-9a-f]{6,8}", host):
        return True
    parts = host.split(".")
    if 1 < len(parts) <= 4 and all(
            re.fullmatch(r"(0x[0-9a-f]+|\d+)", p) for p in parts):
        return any(p.startswith("0x") or
                   (len(p) > 1 and p.startswith("0")) for p in parts)
    return False


def _check_host(host: str, scheme: str, raw_url: str) -> list[dict]:
    findings: list[dict] = []
    host = _normalise(host).lower().rstrip(".")

    if _is_official_host(host):
        findings.append(_finding(
            "good", f"Official Pi domain: {host}",
            "This host belongs to an official Pi domain "
            "(minepi.com / pinet.com).", 0))
        return findings

    # IP address host (plain, decimal, octal, hex)
    is_ip = _numeric_ip_host(host)
    if not is_ip:
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            pass
    if is_ip:
        findings.append(_finding(
            "high", "Link points to a raw IP address",
            f"{host} is an IP address in disguise, not a named website. "
            "Legitimate Pi pages never use raw IPs.", 35))
        return findings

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
    if any(host.startswith(d + ".") or ("." + d + ".") in host
           for d in OFFICIAL_DOMAINS):
        findings.append(_finding(
            "critical", "Official name hidden inside another domain",
            f"{host} only pretends to be Pi: the real domain is "
            f"{registrable}, and the Pi name is just a subdomain label "
            "the owner controls.", 55))
        lookalike = False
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
    elif re.fullmatch(r"[a-z0-9-]{1,4}\.[a-z]{2}", registrable) and \
            re.search(r"/[A-Za-z0-9_-]{4,}$", raw_url.split("?")[0]):
        # Unknown shortener shape: tiny domain + opaque token path.
        findings.append(_finding(
            "medium", "Possible unknown link shortener",
            f"{registrable} is not a domain SoloShield recognises and the "
            "link hides its destination behind a short code. Treat the "
            "real destination as unknown.", 20))

    if any(host.endswith(suffix) for suffix in FREE_HOSTING_SUFFIXES):
        findings.append(_finding(
            "medium", "Free-hosting page — publisher unverified",
            f"{host} sits on free hosting anyone can publish to in "
            "minutes. The page looking official proves nothing about who "
            "runs it.", 20))

    # Open-redirect parameters pointing at another site.
    parsed = urlparse(raw_url if "://" in raw_url else "https://" + raw_url)
    for key, values in parse_qs(parsed.query).items():
        if key.lower() in ("url", "redirect", "next", "return", "to",
                           "u", "target", "dest", "destination", "r"):
            for value in values:
                target = unquote(value)
                if re.match(r"https?://", target):
                    target_host = (urlparse(target).hostname or "").lower()
                    if target_host and target_host != host and \
                            not _is_official_host(target_host):
                        findings.append(_finding(
                            "high", "Open-redirect link",
                            "This link bounces you to "
                            f"{target_host} through a redirect parameter, "
                            "hiding the real destination behind a "
                            "respectable-looking address.", 30))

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

    if host.count(".") >= 4:
        findings.append(_finding(
            "low", "Unusually many subdomains",
            f"{host} stacks many subdomain labels, a common trick to push "
            "the real domain out of sight on a phone screen.", 10))

    if not findings:
        findings.append(_finding(
            "low", f"Not an official Pi domain: {host}",
            "SoloShield found no known scam pattern in this domain, but "
            "it is not minepi.com or pinet.com, so who runs it is "
            "unverified. No red flags is not the same as safe.", 5))

    return findings


def check_link_or_message(text: str, sensitivity: str = "standard") -> dict:
    """Verdict SAFE (official only) / UNKNOWN / CAUTION / DANGEROUS."""
    raw_text = (text or "").strip()
    if not raw_text:
        return {
            "verdict": "UNKNOWN",
            "verdict_label": "UNKNOWN",
            "score": 0, "findings": [_finding(
                "medium", "Nothing to check yet",
                "Paste a link or a message and SoloShield will check it "
                "locally.", 0)],
            "next_steps": ["Paste the suspicious link or message above."],
            "seed_warning": False, **_rules(),
        }

    text = _normalise(raw_text)
    findings: list[dict] = []
    seed_warning = _seed_phrase_like(raw_text)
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
    non_official_seen = False
    for raw in urls[:10]:
        candidate = raw if "://" in raw else "https://" + raw
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
        if not host or host in hosts_checked:
            continue
        hosts_checked.add(host)
        if _is_official_host(host):
            official_seen = True
        else:
            non_official_seen = True
        findings.extend(_check_host(host, parsed.scheme, raw))

    lowered = _despace(text.lower())
    # "pass phrase" / "pass-phrase" / "pass_phrase" all mean passphrase.
    lowered = re.sub(r"pass[\s\-_]+phrase", "passphrase", lowered)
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
    elif official_seen and not non_official_seen and score == 0:
        verdict = "SAFE"
    else:
        verdict = "UNKNOWN"

    if verdict == "UNKNOWN" and not findings:
        findings.append(_finding(
            "low", "No red flags found — still unverified",
            "SoloShield found no known scam patterns in this text, but it "
            "cannot verify the sender or the destination offline. That "
            "is not a guarantee of safety.", 0))
    if verdict == "UNKNOWN":
        findings.append(_finding(
            "low", "What SoloShield cannot check offline",
            "It cannot see where a short link lands, who registered a "
            "domain, whether a page changed after you copied the link, "
            "or whether the sender's account was hijacked. Verify on "
            "minepi.com, typed by hand.", 0))

    labels = {
        "SAFE": "SAFE — OFFICIAL PI DOMAIN",
        "UNKNOWN": "NO RED FLAGS FOUND — UNKNOWN",
        "CAUTION": "CAUTION",
        "DANGEROUS": "DANGEROUS",
    }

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
    elif verdict == "UNKNOWN":
        next_steps = [
            "Treat the sender and destination as unverified.",
            "Type minepi.com yourself instead of tapping the link.",
            "Never enter your passphrase, password, or code anywhere "
            "this message leads.",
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
        "verdict_label": labels[verdict],
        "score": score,
        "findings": findings,
        "next_steps": next_steps,
        "seed_warning": seed_warning,
        **_rules(),
    }


# --------------------------------------------------------------------------
# 2. SoloHost package (docker-compose.yml) checker — fail closed
# --------------------------------------------------------------------------

_SENSITIVE_HOST_PATHS = (
    "/etc", "/root", "/home", "/var", "/usr", "/proc", "/sys", "/dev",
    "/boot", "/bin", "/sbin", "/lib", "/",
)

_SECRET_KEY = (r"[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|"
               r"API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)[A-Za-z0-9_]*")
_SECRET_RE = re.compile(
    r"[\"']?(" + _SECRET_KEY + r")[\"']?\s*[:=]\s*[\"']?([^\s,\"'}\]]+)",
    re.IGNORECASE)


def _line_no(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _is_sensitive_path(source: str) -> bool:
    source = source.strip().strip("\"'")
    if source in ("/", "~", "$HOME", "${HOME}"):
        return True
    return any(source == p or source.startswith(p + "/")
               for p in _SENSITIVE_HOST_PATHS if p != "/")


def check_package(compose_text: str) -> dict:
    """Return a 0-100 risk score, grade, and findings for a compose file.

    Fail closed: YAML features SoloShield cannot expand (anchors, merge
    keys, include, extends), long-syntax mounts/ports, root user,
    env_file, and unverified publishers are all scored as risk. A score
    of 0 is only possible for a verified-publisher image with a loopback
    port, UI label, and no other findings.
    """
    text = _normalise(compose_text or "")
    findings: list[dict] = []

    def add(severity, title, detail, points):
        findings.append(_finding(severity, title, detail, points))

    if not text.strip():
        return {"score": 0, "grade": "Nothing to check",
                "seed_warning": False, **_rules(),
                "findings": [_finding(
                    "medium", "Nothing to check yet",
                    "Paste a docker-compose.yml and SoloShield will score "
                    "its risk locally.", 0)]}

    seed_warning = _seed_phrase_like(compose_text or "") or bool(
        re.search(r"[:=]\s*(?:[a-z]{3,8}[ ,]+){11,}[a-z]{3,8}\b",
                  _normalise(compose_text or "").lower()))
    if seed_warning:
        add("critical", "This looks like a seed phrase — stop",
            "The pasted package contains what looks like a 12/24-word "
            "recovery phrase. SoloShield did not store it. Clear the box "
            "now and never put a passphrase in a compose file.", 100)

    # --- YAML constructs that hide the effective config -----------------
    if re.search(r"<<\s*:", text) or re.search(r"&[A-Za-z0-9_-]+\b", text) \
            or re.search(r"\*[A-Za-z0-9_-]+\b", text):
        add("high", "YAML anchor / merge key hides the real config",
            "Anchors (&name), aliases (*name), and merge keys (<<:) can "
            "smuggle settings like privileged: true past a text scan. "
            "SoloShield cannot expand them offline, so it fails closed: "
            "expand the YAML by hand and check the result.", 35)
    if re.search(r"^\s*include\s*:", text, re.M | re.I):
        add("high", "include: pulls in another compose file",
            "Included files (local or remote URL) are not shown here, so "
            "the real services are unknown. SoloShield fails closed on "
            "config it cannot see.", 35)
    if re.search(r"\bextends\s*:", text, re.I):
        add("high", "extends: inherits unseen service config",
            "The service inherits settings from a base definition that "
            "may add privileged mode, mounts, or ports. SoloShield "
            "cannot resolve it offline and fails closed.", 35)
    if re.search(r"![A-Za-z][\w-]*\s", text):
        add("medium", "Custom YAML tag present",
            "Custom tags can change how values are interpreted. "
            "SoloShield cannot verify tagged values and fails closed.",
            15)
    if re.search(r"\benv_file\s*:", text, re.I):
        add("medium", "env_file loads unseen environment values",
            "Secrets and settings come from a file that is not in this "
            "package text, so SoloShield cannot audit them. Prefer the "
            "SoloHost install form.", 15)

    # --- Dangerous keys, block or flow style ----------------------------
    if re.search(r"\bprivileged\s*:\s*[\"']?true\b", text, re.I):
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
    if re.search(r"\bdevices\s*:", text, re.I):
        add("high", "devices: passes hardware into the container",
            "Direct device access can expose disks, cameras, or USB "
            "hardware. SoloHost rejects devices.", 20)
    if "docker.sock" in text:
        add("critical", "Mounts the Docker socket",
            "/var/run/docker.sock gives the app full control of Docker on "
            "your computer — effectively root. Never install this.", 40)
    if re.search(r"\b(pid|ipc|uts|cgroup)\s*:\s*[\"']?host\b", text,
                 re.I) or re.search(
                     r"userns_mode\s*:\s*[\"']?host\b", text, re.I):
        add("high", "Shares a host namespace",
            "Host pid/ipc/uts/cgroup/user namespaces weaken isolation. "
            "SoloHost rejects them.", 25)
    if re.search(r"\bsecurity_opt\s*:", text, re.I):
        add("medium", "security_opt present",
            "SoloHost's validator rejects security_opt, so this package "
            "will not publish as-is.", 10)
    if re.search(r"\bbuild\s*:", text, re.I):
        add("medium", "build: instead of a public image",
            "SoloHost only pulls published images; it never builds. A "
            "package with build: cannot be installed by other Pioneers.",
            15)
    if re.search(r"\bvolumes_from\s*:", text, re.I):
        add("high", "volumes_from mounts another container's volumes",
            "The app inherits mounts SoloShield cannot see in this file. "
            "Fail closed: check what it actually receives.", 25)

    user_match = re.search(
        r"\buser\s*:\s*[\"']?(root|0(?::0)?)[\"']?\s*(?:#.*)?$",
        text, re.M | re.I)
    if user_match:
        add("high", f"Runs as root (user: {user_match.group(1)})",
            "The container explicitly runs as root, so a bug or malicious "
            "image has full control inside the container and an easier "
            "path out of it. Prefer a non-root user.", 25)

    # --- Volume mounts: short syntax ------------------------------------
    for match in re.finditer(r"^\s*-\s*[\"']?([^\"'\s:]+):([^\"'\s]+)",
                             text, re.M):
        source = match.group(1)
        line = _line_no(text, match.start())
        if source.startswith(("/", "~", ".", "$")) or \
                re.match(r"[A-Za-z]:[\\/]", source):
            if _is_sensitive_path(source):
                add("critical", f"Mounts sensitive host path (line {line})",
                    f"'{source}' exposes a sensitive part of your computer "
                    "to the app. SoloHost blocks bind mounts like this.",
                    30)
            else:
                add("high", f"Bind-mounts a host folder (line {line})",
                    f"'{source}' gives the app direct access to files on "
                    "your computer. Prefer a named volume; SoloHost blocks "
                    "bind mounts.", 18)

    # --- Volume mounts: long syntax -------------------------------------
    for match in re.finditer(
            r"type\s*:\s*[\"']?bind[\"']?\s*\n"
            r"(?:[^\n]*\n){0,3}?\s*source\s*:\s*[\"']?([^\s\"'#]+)",
            text, re.I):
        source = match.group(1)
        line = _line_no(text, match.start())
        if _is_sensitive_path(source):
            add("critical",
                f"Long-syntax bind mount of sensitive path (line {line})",
                f"'{source}' is bind-mounted into the app using long "
                "syntax. Writing it the long way does not make it safer: "
                "SoloHost blocks bind mounts like this.", 35)
        else:
            add("high", f"Long-syntax bind mount (line {line})",
                f"'{source}' gives the app direct access to files on "
                "your computer. Prefer a named volume; SoloHost blocks "
                "bind mounts.", 20)
    if re.search(r"type\s*:\s*[\"']?bind\b", text, re.I) and \
            not any("bind mount" in f["title"].lower() for f in findings):
        add("high", "Bind mount in long syntax",
            "A type: bind volume is present but SoloShield could not "
            "read its source, so it fails closed.", 20)

    # --- Published ports: short syntax (quoted or not) ------------------
    loopback_port = False
    port_patterns = (
        r"[\"']((?:\d{1,3}(?:\.\d{1,3}){3}:)?\d{2,5}:\d{2,5})[\"']",
        r"^\s*-\s*((?:\d{1,3}(?:\.\d{1,3}){3}:)?\d{2,5}:\d{2,5})\s*$",
    )
    seen_bindings: set[str] = set()
    for pattern in port_patterns:
        for match in re.finditer(pattern, text, re.M):
            binding = match.group(1)
            if binding in seen_bindings:
                continue
            seen_bindings.add(binding)
            if binding.startswith("127.0.0.1:"):
                loopback_port = True
            elif binding.startswith("0.0.0.0:") or \
                    binding.count(":") == 1:
                add("high", f"Port exposed beyond this computer: {binding}",
                    "Binding to 0.0.0.0 (or no address) makes the app "
                    "reachable from your whole network. SoloHost apps "
                    "should bind 127.0.0.1 only.", 18)

    # --- Published ports: long syntax -----------------------------------
    for match in re.finditer(
            r"published\s*:\s*[\"']?(\d{2,5})", text, re.I):
        window = text[max(0, match.start() - 200):match.end() + 200]
        host_ip = re.search(r"host_ip\s*:\s*[\"']?([0-9.]+|::)",
                            window, re.I)
        if host_ip and host_ip.group(1) == "127.0.0.1":
            loopback_port = True
        else:
            shown = host_ip.group(1) if host_ip else "no host_ip"
            add("high",
                "Long-syntax port exposed beyond this computer "
                f"(published {match.group(1)}, {shown})",
                "A published port without host_ip: 127.0.0.1 is reachable "
                "from your whole network. SoloHost apps should bind "
                "loopback only.", 20)

    # --- Images ----------------------------------------------------------
    images = re.findall(r"\bimage\s*:\s*[\"']?([^\s\"'#,}]+)", text, re.I)
    if not images:
        add("medium", "No image: found",
            "A SoloHost package must point at a published public image.", 12)
    for image in images:
        image_clean = image.rstrip(",")
        verified = any(image_clean == p or
                       image_clean.startswith(p + ":") or
                       image_clean.startswith(p + "@")
                       for p in VERIFIED_IMAGE_PREFIXES)
        digest_pinned = "@sha256:" in image_clean
        if not verified:
            add("medium",
                f"Publisher not verified: {image_clean.split('@')[0]}",
                "SoloShield cannot vouch for who publishes this image. "
                + ("A digest pin only proves the image cannot change — "
                   "it says nothing about whether the publisher is "
                   "trustworthy. " if digest_pinned else "")
                + "Check the publisher's repository and reputation "
                  "before installing.", 12)
        last = image_clean.rsplit("/", 1)[-1]
        if not digest_pinned and (":" not in last or
                                  last.endswith(":latest")):
            add("medium", f"Image not pinned to a version: {image_clean}",
                "':latest' or a missing tag can silently change the app "
                "between installs. Pin an exact version tag.", 10)
        first = image_clean.split("/", 1)[0]
        if "." in first and first not in KNOWN_REGISTRIES:
            add("medium", f"Unfamiliar image registry: {first}",
                "This image comes from a registry SoloShield does not "
                "recognise. Confirm who publishes it before installing.",
                10)

    # --- Hardcoded secrets: list, dict, flow, quoted (values redacted) --
    seen_secrets: set[str] = set()
    for match in _SECRET_RE.finditer(text):
        key, value = match.group(1), match.group(2).strip().strip("\"'")
        if key.upper() in seen_secrets:
            continue
        if value and "${" not in value and \
                value.lower() not in ("true", "false", "null", "~",
                                      "changeme", "example"):
            seen_secrets.add(key.upper())
            add("high", f"Hardcoded secret in the file: {key}",
                "A real-looking secret is written directly in the "
                "package (value hidden by SoloShield). Anyone with the "
                "file has the secret; use the install form instead.", 25)

    if re.search(r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b", text):
        add("critical", "Downloads and runs a script (curl | sh)",
            "The package pipes a remote script straight into a shell. That "
            "code can do anything and can change at any time.", 35)
    if re.search(r"\b(nsenter|chroot|mount\s+--bind)\b", text):
        add("critical", "Command reaches outside the container",
            "nsenter/chroot/bind-mount commands are container-escape "
            "tooling. Do not install this.", 35)

    if "pi.ui.primary" not in text:
        add("low", "No pi.ui.primary label",
            "Without this label Pi Desktop cannot find and embed the app's "
            "interface — the tab will render blank.", 8)
    if images and not loopback_port:
        add("low", "No loopback port published",
            "SoloHost expects exactly one 127.0.0.1:HOST:CONTAINER port on "
            "the UI service so Pi Desktop can open it safely.", 8)
    if re.search(r"\bcontainer_name\s*:", text, re.I):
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
        grade = "Low risk — publisher or config not fully verified"
    else:
        grade = "No risky constructs found — publisher verified"
        findings.append(_finding(
            "good", "No risky constructs found",
            "This package uses the verified SoloShield image, a loopback "
            "port, and no privileged access, host mounts, or hardcoded "
            "secrets.", 0))

    findings.sort(key=lambda f: -f["points"])
    return {"score": score, "grade": grade, "findings": findings,
            "seed_warning": seed_warning, **_rules()}
