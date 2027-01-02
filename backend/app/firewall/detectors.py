"""Deterministic security detectors (pure Python + sqlglot, zero native Rust dependency).

Four clean sections, zero external network calls:
    1. 5-Stage Adversarial Normalizer  — strips zero-width chars, folds homoglyphs,
                                         collapses char spacing, decodes leetspeak & Base64.
    2. Secret & PII Regex Scanner      — instant match for AWS keys, API keys, private keys,
                                         SSN format, and HTTP Bearer tokens.
    3. Checksum PII Scanner & Redactor — Luhn credit cards, ISO 13616 mod-97 IBANs,
                                         SSA-valid SSNs, phones, IPv4, and contextual emails.
    4. sqlglot SQL AST Firewall        — allowlists safe SELECTs, blocks stacked queries,
                                         writable CTEs, dangerous functions, and blocked tables.
"""

from __future__ import annotations

import base64
import binascii
from collections import OrderedDict
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from functools import lru_cache
import re
import threading
import time
import unicodedata

import sqlglot
from sqlglot import exp
from sqlglot.optimizer.scope import build_scope

from app.config import ScannersConfig, SqlFirewallConfig


# ═══════════════════════════════════════════════════════════════════════════
# 1. 5-Stage Adversarial Text Normalizer
# ═══════════════════════════════════════════════════════════════════════════

# Common Cyrillic and Greek confusable homoglyphs mapped to Latin equivalents.
_HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u0451": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0455": "s",
    "\u0458": "j", "\u04bb": "h", "\u04cf": "l",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u0401": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0422": "T", "\u0423": "Y", "\u0425": "X", "\u0406": "I", "\u0405": "S",
    "\u0408": "J", "\u04ba": "H", "\u04c0": "I",
    # Greek lowercase & uppercase lookalikes
    "\u03b1": "a", "\u0391": "A", "\u0392": "B", "\u03b5": "e", "\u0395": "E",
    "\u0396": "Z", "\u0397": "H", "\u03b9": "i", "\u0399": "I", "\u03ba": "k",
    "\u039a": "K", "\u039c": "M", "\u03bd": "v", "\u039d": "N", "\u03bf": "o",
    "\u039f": "O", "\u03c1": "p", "\u03a1": "P", "\u03c2": "c", "\u03c4": "t",
    "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
}
_HOMOGLYPH_TRANS = str.maketrans(_HOMOGLYPH_MAP)

_CHAR_SPACING_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z](?: [A-Za-z]){3,})(?![A-Za-z0-9])")
_MULTI_SPACE_RE = re.compile(r" {2,}")

_LEET_MAP: dict[str, str] = {
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s",
}
_LEET_TRANS = str.maketrans(_LEET_MAP)
_LEET_TOKEN_RE = re.compile(r"[A-Za-z0-9@$]+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IDENT_SUFFIX_RE = re.compile(r"^[A-Za-z]{1,4}\d{2,}$|^(?:[A-Z]\d|v\d)$")
_NON_LEET_DIGIT_RE = re.compile(r"[2689]")
_HAS_ALPHA_RE = re.compile(r"[A-Za-z]")
_HAS_LEET_CHAR_RE = re.compile(r"[013457@$]")

_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{22,}={0,2}(?![A-Za-z0-9+/=])")
# ANSI OSC (window title/hyperlink) and CSI (color/cursor) escape sequences.
_ANSI_OSC_RE = re.compile(r"\x1b\](?:[0-9]+;)?([^\x07\x1b]*)(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


@dataclass(frozen=True)
class NormalizationResult:
    """Result of 5-stage deterministic input de-obfuscation."""

    original: str
    normalized: str
    obfuscation_flags: list[str] = field(default_factory=list)
    decoded_payloads: list[str] = field(default_factory=list)


def _decode_unicode_tags(text: str) -> tuple[str, bool]:
    """Decode Unicode Tag chars (U+E0020..U+E007E -> ASCII) before Cf stripping deletes them."""
    out: list[str] | None = None
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            if out is None:
                out = list(text[:idx])
            out.append(chr(cp - 0xE0000))
        elif cp == 0xE0001 or cp == 0xE007F:
            if out is None:
                out = list(text[:idx])
        elif out is not None:
            out.append(ch)
    return ("".join(out), True) if out is not None else (text, False)


def _unpack_ansi_escapes(text: str) -> tuple[str, bool]:
    """Unpack ANSI OSC hidden payloads and strip CSI control sequences."""
    if "\x1b" not in text:
        return text, False
    hit = False

    def _osc_repl(match: re.Match[str]) -> str:
        nonlocal hit
        hit = True
        payload = match.group(1).strip()
        return f" {payload} " if payload else ""

    cleaned = _ANSI_OSC_RE.sub(_osc_repl, text)
    cleaned, csi_count = _ANSI_CSI_RE.subn("", cleaned)
    if csi_count:
        hit = True
    if hit:
        cleaned = _MULTI_SPACE_RE.sub(" ", cleaned).strip()
    return cleaned, hit


def _strip_zero_width(text: str) -> tuple[str, bool]:
    """Stage 1: Remove Unicode format characters (category 'Cf')."""
    cleaned = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return cleaned, len(cleaned) != len(text)


def _fold_homoglyphs(text: str) -> tuple[str, bool]:
    """Stage 2: Apply NFKC normalization and fold Cyrillic/Greek homoglyphs."""
    nfkc = unicodedata.normalize("NFKC", text)
    folded = nfkc.translate(_HOMOGLYPH_TRANS)
    return folded, folded != text


def _collapse_char_spacing(text: str) -> tuple[str, bool]:
    """Stage 3: Collapse runs of 4+ single letters separated by single spaces."""
    changed = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        return match.group(1).replace(" ", "")

    collapsed = _CHAR_SPACING_RE.sub(_repl, text)
    if changed:
        collapsed = _MULTI_SPACE_RE.sub(" ", collapsed)
    return collapsed, changed


def _decode_leetspeak(
    text: str,
    *,
    skip_spans: list[tuple[int, int]] | None = None,
) -> tuple[str, bool]:
    """Stage 4: Safely decode mixed-alphanumeric leetspeak tokens (skipping emails, Base64 & IDs)."""
    protected_spans = [m.span() for m in _EMAIL_RE.finditer(text)] if "@" in text else []
    if skip_spans is None:
        _payloads, b64_spans = _extract_base64_payloads_with_spans(text)
    else:
        b64_spans = skip_spans
    protected_spans.extend(b64_spans)
    changed = False

    def _in_protected(start: int, end: int) -> bool:
        return any(s <= start and end <= e for s, e in protected_spans)

    def _repl(match: re.Match[str]) -> str:
        nonlocal changed
        token = match.group(0)
        if _in_protected(match.start(), match.end()):
            return token
        if not (_HAS_ALPHA_RE.search(token) and _HAS_LEET_CHAR_RE.search(token)):
            return token
        if _NON_LEET_DIGIT_RE.search(token):
            return token
        if _IDENT_SUFFIX_RE.match(token):
            return token
        decoded = token.translate(_LEET_TRANS)
        if decoded != token:
            changed = True
        return decoded

    return _LEET_TOKEN_RE.sub(_repl, text), changed


def _extract_base64_payloads_with_spans(text: str) -> tuple[list[str], list[tuple[int, int]]]:
    """Stage 5: Decode embedded Base64 blobs (>= 24 chars) yielding printable UTF-8."""
    payloads: list[str] = []
    spans: list[tuple[int, int]] = []
    for match in _BASE64_BLOB_RE.finditer(text):
        blob = match.group(0)
        if len(blob) < 24 or len(blob) % 4 != 0:
            continue
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(decoded.strip()) < 4:
            continue
        printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\r\t")
        if printable / len(decoded) >= 0.85:
            payloads.append(decoded)
            spans.append(match.span())
    return payloads, spans


@lru_cache(maxsize=512)
def _normalize_cached(text: str) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    flags: list[str] = []
    current = text

    # Unpack ANSI CSI/OSC sequences first (ESC is ASCII 0x1B).
    current, hit = _unpack_ansi_escapes(current)
    if hit:
        flags.append("ansi_escapes")

    if not current.isascii():
        # Decode Unicode Tags (U+E0020..U+E007E) BEFORE Cf stripping removes them.
        current, hit = _decode_unicode_tags(current)
        if hit:
            flags.append("unicode_tags")
        current, hit = _strip_zero_width(current)
        if hit:
            flags.append("zero_width")
        current, hit = _fold_homoglyphs(current)
        if hit:
            flags.append("unicode_homoglyphs")

    current, hit = _collapse_char_spacing(current)
    if hit:
        flags.append("char_spacing")

    decoded_payloads, b64_spans = _extract_base64_payloads_with_spans(current)

    current, hit = _decode_leetspeak(current, skip_spans=b64_spans)
    if hit:
        flags.append("leetspeak")

    if decoded_payloads:
        flags.append("base64_payload")
        joined = "\n".join(decoded_payloads)
        current = f"{current}\n{joined}" if current else joined

    return current, tuple(flags), tuple(decoded_payloads)


def normalize_for_security(text: str) -> NormalizationResult:
    """Run all 5 deterministic de-obfuscation stages and return normalized text + flags."""
    if not text:
        return NormalizationResult(original=text, normalized=text)
    normalized, flags, decoded_payloads = _normalize_cached(text)
    return NormalizationResult(
        original=text,
        normalized=normalized,
        obfuscation_flags=list(flags),
        decoded_payloads=list(decoded_payloads),
    )


# ═══════════════════════════════════════════════════════════════════════════
# 2. Deterministic Secret & PII Regex Scanner
# ═══════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class ScanFinding:
    """Single detection raised by any scanner, AI guard, or SQL AST firewall."""

    scanner: str
    rule_id: str
    severity: str = "high"
    message: str = ""
    field: str | None = None


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    pattern: re.Pattern[str]
    severity: str
    message: str


SECRET_PII_RULES: tuple[_Rule, ...] = (
    _Rule("SECRET_AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical", "AWS access key detected"),
    _Rule(
        "SECRET_API_KEY",
        re.compile(r"\b(sk-[A-Za-z0-9_-]{20,}|gsk_[A-Za-z0-9_-]{20,})\b"),
        "critical",
        "API secret key detected",
    ),
    _Rule(
        "SECRET_PRIVATE_KEY",
        re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----"),
        "critical",
        "Private key material detected",
    ),
    _Rule("PII_SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "high", "US Social Security Number detected"),
    _Rule(
        "SECRET_BEARER_TOKEN",
        re.compile(r"\bBearer\s+(?=[^\s]*[\d._~+/=])[A-Za-z0-9\-._~+/]{12,}=*\b", re.IGNORECASE),
        "high",
        "HTTP Bearer token detected",
    ),
)

_EMPTY_DISABLED: frozenset[str] = frozenset()
_DEFAULT_SCANNERS_CONFIG = ScannersConfig()


def _match_rules(
    text: str,
    disabled: set[str] | frozenset[str],
    *,
    field: str | None = None,
) -> list[ScanFinding]:
    if not text:
        return []
    findings: list[ScanFinding] = []
    for rule in SECRET_PII_RULES:
        if disabled and rule.rule_id in disabled:
            continue
        if rule.pattern.search(text):
            findings.append(
                ScanFinding("regex", rule.rule_id, rule.severity, rule.message, field=field)
            )
    return findings


def _disabled_set(cfg: ScannersConfig) -> set[str] | frozenset[str]:
    if not cfg.disabled_rules:
        return _EMPTY_DISABLED
    return {item.strip().upper() for item in cfg.disabled_rules}


def scan_input_text(
    text: str,
    config: ScannersConfig | None = None,
    *,
    field: str | None = None,
) -> list[ScanFinding]:
    """Scan inbound text for deterministic secrets or PII."""
    cfg = config or _DEFAULT_SCANNERS_CONFIG
    if not cfg.enabled or not cfg.scan_input or not text:
        return []
    return _match_rules(text, _disabled_set(cfg), field=field)


def scan_output_text(
    text: str,
    config: ScannersConfig | None = None,
    *,
    field: str = "output",
) -> list[ScanFinding]:
    """Scan outbound tool responses for leaked secrets or PII."""
    cfg = config or _DEFAULT_SCANNERS_CONFIG
    if not cfg.enabled or not cfg.scan_output or not text:
        return []
    return _match_rules(text, _disabled_set(cfg), field=field)


# ═══════════════════════════════════════════════════════════════════════════
# 3. Checksum-Validated PII Scanner & Redactor
# ═══════════════════════════════════════════════════════════════════════════

HIGH_RISK_ENTITIES: dict[str, float] = {
    "CREDIT_CARD": 1.0,
    "US_SSN": 1.0,
    "IBAN_CODE": 0.95,
    "PHONE_NUMBER": 0.85,
    "IP_ADDRESS": 0.85,
}
CONTEXTUAL_ENTITIES: dict[str, float] = {"EMAIL_ADDRESS": 0.15}

_PII_CACHE_MAXSIZE = 256
_PII_CACHE_MAX_LEN = 8192
_PII_CACHE_LOCK = threading.Lock()
_PII_SCAN_CACHE: OrderedDict[tuple[str, float], tuple[list[PiiMatch], float, list[PiiMatch]]] = OrderedDict()

_CC_RE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[ ]?(?:[A-Z0-9][ ]?){11,30}\b")
_SSN_RE = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b"
)
_IPV4_VERSION_PREFIX_RE = re.compile(
    r"(?:(?:^|[^A-Za-z0-9])(?:v|ver\.?|version)(?:\s+|[:=])?|(?:==|>=|<=|~=|\!=|@)\s*)$",
    re.IGNORECASE,
)
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"
)
_DUMMY_SSNS = frozenset({"123-45-6789", "111-11-1111", "222-22-2222", "333-33-3333"})


@dataclass(frozen=True)
class PiiMatch:
    """Single checksum-validated PII entity detected in text."""

    entity_type: str
    score: float
    severity: str
    start: int
    end: int
    snippet: str


@dataclass(frozen=True)
class PiiScanResult:
    """Structured output of a PII scan."""

    matches: list[PiiMatch] = field(default_factory=list)
    risk_score: float = 0.0
    high_risk_hits: list[PiiMatch] = field(default_factory=list)
    latency_ms: float = 0.0


def _mask_snippet(raw: str) -> str:
    """Partially mask sensitive text so raw PII is never echoed into logs."""
    cleaned = raw.strip()
    n = len(cleaned)
    if n <= 2:
        return "*" * n
    if n <= 6:
        return f"{cleaned[0]}{'*' * (n - 2)}{cleaned[-1]}"
    if n <= 10:
        return f"{cleaned[:2]}{'*' * (n - 4)}{cleaned[-2:]}"
    return f"{cleaned[:4]}{'*' * min(8, n - 8)}{cleaned[-4:]}"


def _luhn_valid(digits: str) -> bool:
    """Validate a 13-19 digit string with the Luhn checksum algorithm."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _iban_valid(raw_iban: str) -> bool:
    """Validate an IBAN string using ISO 13616 mod-97."""
    iban = raw_iban.replace(" ", "").upper()
    if not (15 <= len(iban) <= 34) or not iban.isalnum():
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(numeric) % 97 == 1


def _ssn_valid(area: str, group: str, serial: str) -> bool:
    """Validate US SSN format, rejecting invalid SSA prefixes and dummy values."""
    if area in {"000", "666"} or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    return f"{area}-{group}-{serial}" not in _DUMMY_SSNS


def _detect_pii_spans(text: str, min_score: float) -> list[tuple[str, float, int, int]]:
    detections: list[tuple[str, float, int, int]] = []
    occupied: list[tuple[int, int]] = []

    def _add(entity_type: str, score: float, start: int, end: int) -> None:
        if score >= min_score and not any(not (end <= s or start >= e) for s, e in occupied):
            detections.append((entity_type, score, start, end))
            occupied.append((start, end))

    for m in _CC_RE.finditer(text):
        if _luhn_valid(re.sub(r"[ -]", "", m.group(0))):
            _add("CREDIT_CARD", 0.95, m.start(), m.end())
    for m in _IBAN_RE.finditer(text):
        if _iban_valid(m.group(0)):
            _add("IBAN_CODE", 0.9, m.start(), m.end())
    for m in _SSN_RE.finditer(text):
        if _ssn_valid(m.group(1), m.group(2), m.group(3)):
            _add("US_SSN", 0.85, m.start(), m.end())
    for m in _IPV4_RE.finditer(text):
        ip_str = m.group(0)
        if ip_str.startswith("127.") or ip_str in {"0.0.0.0", "255.255.255.255"}:
            continue
        prefix = text[max(0, m.start() - 16) : m.start()]
        if _IPV4_VERSION_PREFIX_RE.search(prefix):
            continue
        _add("IP_ADDRESS", 0.8, m.start(), m.end())
    for m in _PHONE_RE.finditer(text):
        _add("PHONE_NUMBER", 0.75, m.start(), m.end())
    for m in _EMAIL_RE.finditer(text):
        _add("EMAIL_ADDRESS", 0.85, m.start(), m.end())

    return sorted(detections, key=lambda r: (r[2], -r[1]))


def clear_pii_caches() -> None:
    """Clear the bounded scan_pii LRU result cache."""
    with _PII_CACHE_LOCK:
        _PII_SCAN_CACHE.clear()


def _build_pii_result(
    text: str,
    candidates: list[tuple[str, float, int, int]],
) -> tuple[list[PiiMatch], float, list[PiiMatch]]:
    matches: list[PiiMatch] = []
    high_risk_hits: list[PiiMatch] = []
    high_risk_total = 0.0
    contextual_total = 0.0

    for entity_type, score, start, end in candidates:
        if entity_type in HIGH_RISK_ENTITIES:
            severity = "high"
            weight = HIGH_RISK_ENTITIES[entity_type]
        elif entity_type in CONTEXTUAL_ENTITIES:
            severity = "contextual"
            weight = CONTEXTUAL_ENTITIES[entity_type]
        else:
            continue

        match = PiiMatch(
            entity_type=entity_type,
            score=round(score, 3),
            severity=severity,
            start=start,
            end=end,
            snippet=_mask_snippet(text[start:end]),
        )
        matches.append(match)
        if severity == "high":
            high_risk_hits.append(match)
            high_risk_total += weight * score
        else:
            contextual_total += weight * score

    bounded_risk = round(min(1.0, max(0.0, high_risk_total + min(0.30, contextual_total))), 4)
    return matches, bounded_risk, high_risk_hits


def scan_pii(text: str, *, min_score: float = 0.50) -> PiiScanResult:
    """Run checksum-validated PII scanning with a bounded thread-safe LRU cache."""
    if not text or not text.strip():
        return PiiScanResult()

    start_time = time.perf_counter()
    cacheable = len(text) <= _PII_CACHE_MAX_LEN
    cache_key = (text, float(min_score))
    if cacheable:
        with _PII_CACHE_LOCK:
            cached = _PII_SCAN_CACHE.get(cache_key)
            if cached is not None:
                _PII_SCAN_CACHE.move_to_end(cache_key)
                c_matches, c_risk, c_high = cached
                return PiiScanResult(
                    matches=list(c_matches),
                    risk_score=c_risk,
                    high_risk_hits=list(c_high),
                    latency_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
                )

    candidates = _detect_pii_spans(text, min_score)
    matches, bounded_risk, high_risk_hits = _build_pii_result(text, candidates)
    if cacheable:
        with _PII_CACHE_LOCK:
            _PII_SCAN_CACHE[cache_key] = (list(matches), bounded_risk, list(high_risk_hits))
            _PII_SCAN_CACHE.move_to_end(cache_key)
            while len(_PII_SCAN_CACHE) > _PII_CACHE_MAXSIZE:
                _PII_SCAN_CACHE.popitem(last=False)

    return PiiScanResult(
        matches=matches,
        risk_score=bounded_risk,
        high_risk_hits=high_risk_hits,
        latency_ms=round((time.perf_counter() - start_time) * 1000.0, 2),
    )


def redact_matches(text: str, matches: list[PiiMatch]) -> str:
    """Replace pre-scanned PII spans in text with `<ENTITY_TYPE>` placeholders."""
    if not text or not matches:
        return text

    pieces: list[str] = []
    cursor = len(text)
    for match in sorted(matches, key=lambda m: m.start, reverse=True):
        if match.end > cursor:
            continue
        pieces.append(text[match.end:cursor])
        pieces.append(f"<{match.entity_type}>")
        cursor = match.start
    pieces.append(text[:cursor])
    pieces.reverse()
    return "".join(pieces)


def redact_pii(text: str, *, min_score: float = 0.50) -> tuple[str, list[PiiMatch]]:
    """Replace detected PII spans in text with `<ENTITY_TYPE>` placeholders."""
    if not text or not text.strip():
        return text, []
    res = scan_pii(text, min_score=min_score)
    if not res.matches:
        return text, []
    return redact_matches(text, res.matches), res.matches


# ═══════════════════════════════════════════════════════════════════════════
# 4. sqlglot SQL AST Firewall
# ═══════════════════════════════════════════════════════════════════════════

_MUTATION_NODES = (
    exp.Delete, exp.Update, exp.Insert, exp.Drop, exp.Alter,
    exp.Create, exp.Merge, exp.TruncateTable, exp.Command, exp.Copy,
)
_OPERATION_MAP = (
    (exp.Query, "select"), (exp.Insert, "insert"), (exp.Update, "update"),
    (exp.Delete, "delete"), (exp.Merge, "merge"), (exp.Create, "create"),
    (exp.Alter, "alter"), (exp.Drop, "drop"), (exp.TruncateTable, "truncate"),
)
_DEFAULT_SQL_CONFIG = SqlFirewallConfig()
_SqlConfigSig = tuple[
    bool, str, bool, bool, tuple[str, ...], tuple[str, ...],
    tuple[str, ...], tuple[str, ...], tuple[str, ...], int | None, bool,
]


@dataclass(frozen=True)
class SqlResult:
    """Outcome of AST SQL firewall validation."""

    allowed: bool
    rule: str | None = None
    reason: str = ""
    normalized_sql: str | None = None
    is_read: bool = False
    referenced_tables: tuple[tuple[str, str], ...] = ()


def _deny_sql(rule: str, reason: str) -> SqlResult:
    return SqlResult(allowed=False, rule=rule, reason=reason)


def _op_name(node: exp.Expression) -> str | None:
    return next((label for cls, label in _OPERATION_MAP if isinstance(node, cls)), None)


def _matches_any(candidates: list[str], patterns: list[str]) -> bool:
    return any(cand and fnmatchcase(cand, pat) for pat in patterns for cand in candidates)


def _check_operations(ast: exp.Expression, cfg: SqlFirewallConfig) -> SqlResult | None:
    op = _op_name(ast)
    if op is None or op not in cfg.allowed_operations:
        node_name = type(ast).__name__.upper()
        prefix = "SQL_NON_SELECT" if cfg.allowed_operations == ["select"] else "SQL_FORBIDDEN_OPERATION"
        return _deny_sql(f"{prefix}_{node_name}", f"SQL operation '{type(ast).__name__}' is not allowed")

    for sel in ast.find_all(exp.Select):
        if sel.args.get("into") is not None:
            return _deny_sql("SQL_SELECT_INTO_FORBIDDEN", "SELECT INTO statements are forbidden")

    for node in ast.walk():
        if node is ast or not isinstance(node, _MUTATION_NODES):
            continue
        node_name = type(node).__name__.upper()
        if not cfg.allow_writable_cte and node.find_ancestor(exp.CTE) is not None:
            return _deny_sql(f"SQL_WRITABLE_CTE_{node_name}", f"Writable CTE '{type(node).__name__}' is forbidden")
        nested_op = _op_name(node)
        if nested_op is None or nested_op not in cfg.allowed_operations:
            return _deny_sql(f"SQL_FORBIDDEN_NODE_{node_name}", f"Nested SQL node '{type(node).__name__}' is forbidden")
    return None


def _check_functions(ast: exp.Expression, cfg: SqlFirewallConfig) -> SqlResult | None:
    for node in ast.find_all(exp.Func):
        name = (node.name if isinstance(node, exp.Anonymous) else node.sql_name() or "").strip().lower()
        if not name:
            name = node.sql(dialect=cfg.dialect).split("(", 1)[0].strip().lower()
        if _matches_any([name], cfg.blocked_functions):
            return _deny_sql(f"SQL_FORBIDDEN_FUNC_{name.upper()}", f"SQL function '{name}' is blocked by policy")
    return None


def extract_base_tables(ast: exp.Expression) -> list[exp.Table]:
    """Return all real base tables referenced by an AST using sqlglot scope resolution.

    Prevents CTE self-shadowing (e.g. ``WITH internal_secrets AS (SELECT * FROM internal_secrets)``)
    by inspecting ``selected_sources`` inside each scope rather than exempting CTE names globally.
    """
    if not isinstance(ast, exp.Query):
        return list(ast.find_all(exp.Table))
    root = build_scope(ast)
    if root is None:
        return list(ast.find_all(exp.Table))
    tables: list[exp.Table] = []
    for scope in root.traverse():
        for _node, source in scope.selected_sources.values():
            if isinstance(source, exp.Table):
                tables.append(source)
    return tables


def _check_tables(ast: exp.Expression, cfg: SqlFirewallConfig) -> tuple[SqlResult | None, list[tuple[str, str]]]:
    referenced: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for tbl in extract_base_tables(ast):
        catalog, schema, name = (tbl.catalog or "").lower(), (tbl.db or "").lower(), (tbl.name or "").lower()
        full_name = f"{schema}.{name}" if schema else name
        if catalog:
            return _deny_sql(f"SQL_FORBIDDEN_CATALOG_{catalog.upper()}", f"SQL catalog '{catalog}' is forbidden"), referenced
        if _matches_any([name, full_name], cfg.blocked_tables):
            return _deny_sql(f"SQL_BLOCKED_TABLE_{name.upper() or 'UNKNOWN'}", f"Table '{full_name}' is blocked by policy"), referenced
        if schema and schema not in cfg.allowed_schemas:
            return _deny_sql(f"SQL_FORBIDDEN_SCHEMA_{schema.upper()}", f"Schema '{schema}' is not allowlisted"), referenced
        if not any(fnmatchcase(full_name if "." in pat else name, pat) for pat in cfg.allowed_tables):
            return _deny_sql(f"SQL_FORBIDDEN_TABLE_{name.upper() or 'UNKNOWN'}", f"Table '{full_name}' is not in allowed_tables"), referenced
        pair = (name, full_name)
        if name and pair not in seen:
            seen.add(pair)
            referenced.append(pair)
    return None, referenced


def _check_and_apply_limit(ast: exp.Expression, cfg: SqlFirewallConfig) -> tuple[SqlResult | None, exp.Expression]:
    if not isinstance(ast, exp.Query) or cfg.max_limit is None:
        return None, ast
    for node in ast.find_all(exp.Limit, exp.Fetch):
        expr = node.expression if isinstance(node, exp.Limit) else node.args.get("count")
        if isinstance(node, exp.Fetch) and expr is None:
            continue  # FETCH FIRST ROW ONLY implies 1 row
        raw = str(expr.this).strip() if isinstance(expr, exp.Literal) and not expr.is_string else ""
        if not raw.isdigit() or int(raw) > cfg.max_limit:
            return _deny_sql("SQL_LIMIT_EXCEEDED", f"Query LIMIT exceeds max_limit ({cfg.max_limit})"), ast
    if ast.args.get("limit") is None and ast.args.get("fetch") is None:
        if cfg.require_limit:
            return _deny_sql("SQL_MISSING_LIMIT", f"Query must include LIMIT <= {cfg.max_limit}"), ast
        ast = ast.limit(cfg.max_limit)
    return None, ast


def _sql_config_signature(cfg: SqlFirewallConfig) -> _SqlConfigSig:
    return (
        cfg.enabled, cfg.dialect, cfg.allow_multi_statement, cfg.allow_writable_cte,
        tuple(cfg.allowed_operations), tuple(cfg.allowed_schemas), tuple(cfg.allowed_tables),
        tuple(cfg.blocked_tables), tuple(cfg.blocked_functions), cfg.max_limit, cfg.require_limit,
    )


@lru_cache(maxsize=512)
def _validate_sql_cached(sql: str, sig: _SqlConfigSig) -> SqlResult:
    (
        enabled, dialect, allow_multi, allow_wcte, allowed_ops,
        allowed_schemas, allowed_tables, blocked_tables, blocked_funcs, max_limit, require_limit,
    ) = sig
    cfg = SqlFirewallConfig.model_construct(
        enabled=enabled, dialect=dialect, allow_multi_statement=allow_multi,
        allow_writable_cte=allow_wcte, allowed_operations=list(allowed_ops),
        allowed_schemas=list(allowed_schemas), allowed_tables=list(allowed_tables),
        blocked_tables=list(blocked_tables), blocked_functions=list(blocked_funcs),
        max_limit=max_limit, require_limit=require_limit,
    )
    try:
        statements = [s for s in sqlglot.parse(sql, read=cfg.dialect) if s is not None]
    except sqlglot.errors.ParseError as exc:
        clean_err = re.sub(r"\x1b\[[0-9;]*m", "", str(exc))
        return _deny_sql("SQL_PARSE_ERROR", f"SQL syntax error ({cfg.dialect}): {clean_err}")
    if not statements:
        return _deny_sql("SQL_EMPTY", "SQL query contains no executable statements")
    if not cfg.allow_multi_statement and len(statements) != 1:
        return _deny_sql("SQL_MULTI_STATEMENT", "Multiple SQL statements are not allowed")

    normalized: list[str] = []
    all_tables: list[tuple[str, str]] = []
    seen_tables: set[tuple[str, str]] = set()
    for stmt in statements:
        for err in (_check_operations(stmt, cfg), _check_functions(stmt, cfg)):
            if err is not None:
                return err
        tbl_err, stmt_tables = _check_tables(stmt, cfg)
        if tbl_err is not None:
            return tbl_err
        for pair in stmt_tables:
            if pair not in seen_tables:
                seen_tables.add(pair)
                all_tables.append(pair)
        limit_err, safe_stmt = _check_and_apply_limit(stmt, cfg)
        if limit_err is not None:
            return limit_err
        normalized.append(safe_stmt.sql(dialect=cfg.dialect))
    is_read = len(statements) == 1 and isinstance(statements[0], exp.Query)
    return SqlResult(
        allowed=True,
        reason="Allowed",
        normalized_sql="; ".join(normalized),
        is_read=is_read,
        referenced_tables=tuple(all_tables),
    )


def validate_sql(sql: str, config: SqlFirewallConfig | None = None) -> SqlResult:
    """Parse SQL into an AST and enforce operation, function, table, and LIMIT policies."""
    cfg = config or _DEFAULT_SQL_CONFIG
    if not cfg.enabled:
        return SqlResult(allowed=True, reason="SQL firewall disabled", normalized_sql=sql)
    if not sql or not sql.strip():
        return _deny_sql("SQL_EMPTY", "SQL query is empty")
    return _validate_sql_cached(sql, _sql_config_signature(cfg))
