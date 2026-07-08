# PhishGuard — Technical Implementation Document

**Version:** 2.0.0
**Companion to:** `ARCHITECTURE.md` (read that first for the big picture)

This document covers *how* each algorithm works, the specific implementation
choices that aren't obvious from reading the code once, and where the sharp
edges are.

## 1. Email parsing (`parser/email_parser.py`)

Uses Python's stdlib `email` package with `policy=policy.default` (the modern
policy, not the legacy `compat32`), which gives Unicode-aware header decoding
and a saner `get_content()` API. The file is read in one call
(`message_from_binary_file`) after a cheap `os.path.getsize()` check:

```python
if file_size > config.max_email_size_bytes:
    raise EmailTooLargeError(...)
```

Default cap is 50 MB (`Config.max_email_size_bytes`). This is a hard
allocation-based guard against memory exhaustion from a hostile oversized
`.eml`, checked *before* any parsing work happens.

Two typed exceptions distinguish failure modes for the CLI's exit codes:
`EmailTooLargeError` → exit code 2, `EmailParseError` (any exception from the
`email` package itself, or a file I/O error) → exit code 3. Both wrap the
underlying exception's message rather than swallowing it, so the analyst
sees *why* a file didn't parse.

## 2. Header analysis and anomaly detection (`parser/header_parser.py`)

### Authentication-Results parsing

`Authentication-Results` headers are parsed with one bounded regex applied
per header instance:

```python
_AUTH_FIELD_RE = re.compile(r"(spf|dkim|dmarc)=([a-z0-9_-]+)", re.IGNORECASE)
```

This is intentionally permissive rather than a full grammar-based parser for
RFC 8601 — mail servers' real-world `Authentication-Results` headers vary
enough in exact formatting that a strict parser would produce more false
negatives (missed verdicts) than the regex approach produces false
positives. Multiple DKIM signatures are all captured into a list (`dkim: []`)
since a message can carry more than one DKIM-Signature.

### Anomaly detection logic

`_detect_anomalies()` runs five independent checks and returns a flat list of
human-readable strings:

1. **Reply-To / From domain mismatch** — extracts the registrable domain via
   `email.utils.parseaddr` + a simple `rsplit("@", 1)`, then string-compares.
   This is a *shape* comparison, not a DNS/organizational-domain comparison
   (i.e. `mail.example.com` vs `example.com` would register as a mismatch
   even though they may share an org) — a deliberate false-positive bias,
   since missing a real mismatch is worse than an analyst spending five
   extra seconds dismissing a subdomain false alarm.
2. **Return-Path / From domain mismatch** — same logic, applied to
   Return-Path.
3. **SPF/DKIM/DMARC not-pass** — `not in ("pass", "none")` for SPF/DMARC
   (so `"none"` — no policy published — is *not* flagged, but `"fail"`,
   `"softfail"`, `"neutral"`, `"temperror"`, `"permerror"` all are); DKIM
   requires **every** signature to be non-pass before flagging, since one
   valid signature among several is generally sufficient.
4. **Missing Received header chain** — zero `Received:` headers is a strong
   signal of direct SMTP injection or a fully header-stripped message.
5. **Non-ASCII in From header** — a coarse but effective homograph/spoofing
   detector: `re.search(r"[^\x00-\x7F]", from_header)`. This will also flag
   legitimately non-English sender names (a real limitation — see §7).

## 3. IOC extraction (`analyzers/ioc_analyzer.py`)

### Regex design and ReDoS avoidance

Every extraction regex uses **bounded quantifiers** instead of unbounded
`+`/`*`, specifically to prevent catastrophic backtracking on adversarial
input:

```python
_URL_RE = re.compile(r"https?://[^\s'\"<>]{1,2048}")
_EMAIL_RE = re.compile(r"[\w.+-]{1,128}@[\w.-]{1,255}\.\w{2,24}")
_IMG_SRC_RE = re.compile(r'<img[^>]{1,500}?\bsrc=["\']?([^"\'\s>]{1,2048})', re.IGNORECASE)
```

Additionally, `_cap_text()` truncates the combined plain+HTML body to
`config.max_regex_input_chars` (default 5,000,000 characters) **before** any
regex runs — a second, independent layer of protection so even a
theoretically-safe bounded regex can't be handed an unbounded amount of
input to begin with.

### URL classification

For each raw URL match, `_analyze_url()` parses it with `urlparse`, strips
userinfo/port from the host (`domain.split("@")[-1].split(":")[0]`), and
runs four independent boolean checks:

| Check | Method |
|---|---|
| `is_shortened` | host membership in `config.url_shorteners` (14-entry frozenset: bit.ly, tinyurl.com, t.co, etc.) |
| `is_ip_based` | `classify_ip(host)["valid"]` — host parses as a literal IP rather than a domain name |
| `has_suspicious_tld` | TLD membership in `config.suspicious_tlds` (zip, mov, top, xyz, tk, ml, ga, cf, ...) |
| `is_punycode` | `xn--` prefix regex match against the host — the encoding used for internationalized domain names, commonly abused for homograph attacks |

Every URL is also **defanged** (`hxxps://` + `[.]`) via `utils/defang.py`
before it's ever placed in a report, regardless of format.

### Tracking pixel detection

A separate bounded regex scans HTML body content for `<img src="http...">`
tags. This is a heuristic (any remote image *could* be a tracking pixel, not
just 1×1 ones) — the scoring engine only weights it when **2 or more** are
found (`phishing_score.py`), since a single remote image is common in
legitimate marketing email and not worth a score contribution on its own.

## 4. Encoding detection (`analyzers/encoding_detector.py`)

This module has the strictest containment invariant in the codebase: **it
contains zero calls to any decode primitive** (`base64.b64decode`,
`bytes.fromhex`, `codecs.decode`, `urllib.parse.unquote`, etc.). It only
performs pattern matching and reports `status="NOT DECODED"` on every
finding.

### Hex-vs-base64 disambiguation

Hex digits (`0-9A-Fa-f`) are a strict subset of the base64 alphabet
(`A-Za-z0-9+/`), which means a pure-hex string would otherwise be
double-claimed by both patterns. The module resolves this with an
order-of-operations trick: hex spans are matched **first** and recorded in a
`seen_spans` set, then the base64 pass skips any span already claimed:

```python
for match in _HEX_RE.finditer(text):
    ...
    seen_spans.add(match.span())
    findings.append(EncodingFinding(encoding_type="hex", ...))

for match in _BASE64_RE.finditer(text):
    ...
    if match.span() in seen_spans:
        continue
    if _is_pure_hex(candidate):
        continue  # belt-and-suspenders: catches non-overlapping-but-still-pure-hex matches
    ...
```

`_looks_like_hex_noise()` additionally requires at least 4 distinct
characters in a hex candidate before flagging it, to suppress noise from
repeated-character runs (e.g. `aaaaaaaaaa`) that technically match the hex
pattern but carry no signal.

### Confidence tiers for base64

```python
confidence = "high" if len(candidate) >= config.base64_min_length * 2 else "medium"
if len(candidate) < config.base64_short_suspicious_threshold:
    confidence = "low-suspicious-short"
```

A short base64-shaped string (under 40 chars by default) is actually flagged
as *more* suspicious in label (`low-suspicious-short`), not less — the
reasoning is that short base64 blobs are less likely to be legitimate
structured data (a signature, an image) and more likely to be a
deliberately-obfuscated short payload (a URL, a command fragment) hidden
inline. "Confidence" here means "confidence this is base64-shaped," not
"confidence this is malicious" — the string is intentionally in the same
field as the shape-confidence tiers, which is worth clarifying since it
reads ambiguously in the raw output.

## 5. Risk scoring (`analyzers/phishing_score.py`)

The scorer is a pure function: `(HeaderSignals, IocReport,
list[EncodingFinding], list[AttachmentInfo], body_text, Config) →
RiskScore`. It has no knowledge of *how* any signal was derived — it only
reads booleans, list lengths, and simple thresholds.

### Weight table

```python
_WEIGHTS = {
    "spf_fail": 12, "dkim_fail": 12, "dmarc_fail": 15,
    "sender_mismatch": 10, "reply_to_mismatch": 8,
    "missing_received_chain": 6, "non_ascii_from": 6, "suspicious_mailer": 5,
    "url_shortener": 8, "ip_based_url": 12, "suspicious_tld": 6, "punycode_url": 10,
    "dangerous_attachment": 20, "double_extension_attachment": 18, "high_entropy_attachment": 8,
    "credential_keyword": 7, "credential_keyword_cap": 21,
    "suspicious_encoding_in_body": 5, "many_tracking_pixels": 4,
}
```

Weights are additive, **capped at 100** (`score = min(score, 100)`), and each
category contributes **at most once** regardless of how many instances are
found (e.g. three shortened URLs still only add 8 points, not 24) — the
*count* is preserved in the reason string (`"URL shortener(s) detected (3)"`)
for the analyst's benefit, but doesn't multiply the score. The one exception
is credential-harvesting keywords, which scale per-keyword up to an explicit
cap (`credential_keyword_cap: 21`, i.e. at most 3 keywords' worth of points)
— a deliberate choice, since the number of urgency/credential phrases used
*is* a meaningfully graded signal of social-engineering intensity in a way
that "how many shortened URLs" mostly isn't.

### Classification bands

```python
def _classify(score: int, config: Config) -> str:
    if score <= config.score_low_max:        return "LOW"        # ≤ 20
    if score <= config.score_suspicious_max:  return "SUSPICIOUS" # ≤ 50
    if score <= config.score_high_max:        return "HIGH"       # ≤ 80
    return "CRITICAL"                                             # > 80
```

All four thresholds are `Config` fields, not hardcoded, so re-tuning
sensitivity is a one-line config change with no code edit.

## 6. Attachment metadata (`parser/attachment_parser.py`)

Payload bytes are read via `part.get_payload(decode=True)` **once**, then
immediately fed into three independent computations — SHA-256/MD5/SHA-1
(`hashlib`) and Shannon entropy — and never touched again. The payload
variable goes out of scope at the end of the loop iteration; there's no
temp-file write, no subprocess handoff, no decompression.

### Shannon entropy

```python
def shannon_entropy(data: bytes) -> float:
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy
```

Standard byte-level Shannon entropy, bounded `[0, 8]` bits/byte. `>= 7.5` is
the threshold used by the scorer to flag "possible packing/encryption" —
this is a widely-used rule of thumb in malware triage (uncompressed
documents typically sit well under 6; packed/encrypted binaries push above
7.5) but is a soft heuristic, not a certainty — a small, already-compressed
legitimate attachment (e.g. a `.docx`, which is itself a zip) can also read
high-entropy. This is why entropy contributes a comparatively small weight
(8 points) versus a definitive signal like a dangerous extension (20 points).

### Double-extension detection

```python
parts = filename.lower().rsplit(".", 2)
...
_, middle_ext, _final_ext = parts
return middle_ext in {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png", "zip", "csv"}
```

Only inspects the **middle** segment of a three-part `rsplit`, so it
correctly flags `invoice.pdf.exe` (middle=`pdf`) but will not flag
`archive.backup.tar.gz` the way you might expect (middle=`tar`, not in the
lure set — correctly so, since `tar.gz` is a legitimate compound extension,
not a lure pattern). **Known limitation:** a lure using an *uncommon* document
extension in the middle segment (e.g. `invoice.rtf.exe`, `invoice.odt.exe`)
won't be caught, since `rtf`/`odt` aren't in `common_lures`. Extending this
set is a one-line change in `utils/validators.py`.

## 7. Known limitations and edge cases

- **Non-ASCII-From heuristic is coarse.** It flags *any* non-ASCII character
  in the From display name, including legitimate use of non-Latin scripts
  (Arabic, CJK, Cyrillic sender names that aren't homograph attacks at all).
  In its current form this is a blunt instrument best paired with the other
  signals rather than trusted alone — a message from a legitimately
  non-English sender will always register this anomaly.
- **Domain-mismatch checks are string-shape comparisons**, not
  organizational-domain-aware (no public-suffix-list lookup). `noreply@mail.example.com`
  vs `noreply@example.com` registers as a mismatch even though they're
  plausibly the same organization.
- **Reasons-as-strings coupling** (flagged in `ARCHITECTURE.md` §5): if
  `phishing_score.py`'s reason strings change wording (e.g. `"SPF failure"` →
  `"SPF check failed"`), `html_report.py::_friendly_signal()`'s substring
  matching against `_SIGNAL_EXPLAINERS` silently stops matching and falls
  back to showing the raw reason string with a generic ❗ icon — no
  exception, no test failure unless a reporting test explicitly checks
  for the friendly explanation text (which `tests/test_reporting.py` now
  does for a subset of cases). Any change to a reason string in
  `phishing_score.py` should be cross-checked against `_SIGNAL_EXPLAINERS`
  in the same commit.
- **No test coverage prior to this document's companion pytest suite.**
  `requirements.txt` declared `pytest>=8.0` as a dev dependency but no test
  files existed. The suite added alongside this document (`tests/`) covers
  parser/analyzer/reporting/utils modules using the numbered `.eml`
  fixtures already present in the repo root as its primary integration
  fixtures — see `tests/conftest.py` for how they're wired in.
- **Threat-intel clients are unimplemented by design**, not by oversight —
  every concrete `ThreatIntelClient` subclass raises `NotImplementedError`
  from `lookup()`, and none are called anywhere in `main.py::run()`. Wiring
  one up is a self-contained, single-file change (see
  `ARCHITECTURE.md` §6).

## 8. Glossary (for the plain-English HTML report layer)

`html_report.py` translates each raw technical signal into an analogy for a
non-technical reader. The three authentication mechanisms it explains:

- **SPF** (Sender Policy Framework) — checks whether the server that
  actually sent the message is on the sending domain's approved list.
- **DKIM** (DomainKeys Identified Mail) — a cryptographic signature proving
  the message body/headers weren't altered after the domain signed it.
- **DMARC** (Domain-based Message Authentication) — the domain's own policy
  for what a receiving server should do when SPF/DKIM fail, and whether the
  visible "From" name is required to match the authenticated domain.
