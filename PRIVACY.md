# SoloShield Privacy Policy

Last updated: 25 December 2026

SoloShield is a local-first safety checker. It runs entirely on your
own computer (for example through SoloHost on Pi Desktop) and is
designed so that the text you check never leaves your machine.

## What SoloShield collects

Nothing. SoloShield has:

- No user accounts and no sign-in
- No analytics, trackers, cookies, or advertising
- No outbound network calls of any kind
- No database. Recent check verdicts (verdict, score, and time only —
  never the text you pasted) are kept in your own browser's local
  storage so you can see and forward them; clear them any time with
  the "Clear history" button. They never leave your computer.

## How your input is handled

When you paste a link, message, or `docker-compose.yml` file and run a
check, the text is sent only to the SoloShield process running on your
own computer, analysed in memory, and discarded when the check
finishes. It is not written to disk, not included in logs, and not
transmitted to the developer or any third party.

If the pasted text looks like a recovery (seed) phrase, SoloShield
warns you immediately, clears the input box, and does not echo the
words back. You should never paste your Pi passphrase into any app,
website, or chat — including this one.

## Install-time settings

The only setting SoloShield stores is your chosen warning sensitivity
(standard or strict), saved by SoloHost in the app's local `.env` file
on your computer. It contains no personal information.

## Third parties

SoloShield makes no requests to third-party services. Links and
domains you paste are analysed locally by pattern matching; they are
never visited or resolved over the network.

## Disclaimer

SoloShield is an independent community tool and is not affiliated
with Pi Network. Its verdicts are guidance based on known scam
patterns, not a guarantee of safety.

## Contact

Questions about this policy can be raised through the project's
public repository once published, or through the Pi Next Hackathon
submission page for SoloShield.
