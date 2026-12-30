"""Deterministic removal of secrets and PII. No language model is involved.

Text is scrubbed by an ordered list of redaction rules, applied to it as received and percent-decoded; only what they
recognize is replaced, in the text as received. Metadata is first filtered by a key allowlist and
its remaining values are scrubbed the same way.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from .alert import Alert, Frame
from .percent_encoding import Reading, readings

METADATA_ALLOWLIST: frozenset[str] = frozenset(
    {"route", "http_method", "controller", "action", "job_class", "release", "runtime", "host"}
)

_SECRET_KEY = (
    r"[\w.\[\]-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key(?:[_-]?id)?"
    r"|private[_-]?key|authorization|credentials?|session(?:[_-]?id)?|cookie)[\w.\[\]-]*"
)
_SECRET_KEY_NAME = re.compile(rf"^{_SECRET_KEY}$", re.IGNORECASE)

_MASK = re.compile(r"\[REDACTED(?::\w+)?\]")


@dataclass(frozen=True)
class _Rule:
    """Masks with `mask` the `secret` group of each match of `pattern`, or the whole match if it has no such group."""

    pattern: re.Pattern[str]
    mask: str
    accepts: Callable[[str], bool] = lambda _: True
    document: bool = False
    """Whether it recognizes a document or card number, distinctive enough to look for across what may be an escape."""

    def secrets_in(self, text: str) -> list[tuple[int, int]]:
        group = "secret" if "secret" in self.pattern.groupindex else 0
        return [
            match.span(group)
            for match in self.pattern.finditer(text)
            if self.accepts(match.group(group)) and not _MASK.fullmatch(match.group(group))
        ]


def _luhn_valid(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _cpf_valid(digits: str) -> bool:
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    for length in (9, 10):
        total = sum(int(d) * w for d, w in zip(digits[:length], range(length + 1, 1, -1), strict=True))
        if (total * 10) % 11 % 10 != int(digits[length]):
            return False
    return True


def _is_card(text: str) -> bool:
    digits = re.sub(r"\D", "", text)
    return 13 <= len(digits) <= 19 and _luhn_valid(digits)


_RULES: list[_Rule] = [
    # PEM private keys.
    _Rule(
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
        "[REDACTED:private_key]",
    ),
    # Credentials embedded in URLs: scheme://user:password@host (the password may itself contain '@').
    _Rule(re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:(?P<secret>[^\s/]+)@", re.IGNORECASE), "[REDACTED]"),
    # Authorization header: whatever the scheme, the rest of the value goes.
    _Rule(
        re.compile(r"""\bauthorization["']?\s*[:=]\s*(?P<secret>"[^"\n]*"|'[^'\n]*'|[^\r\n]+)""", re.IGNORECASE),
        "[REDACTED]",
    ),
    # Authorization schemes appearing anywhere else.
    _Rule(re.compile(r"\b(?:Bearer|Basic|Token)\s+(?P<secret>[A-Za-z0-9\-._~+/]+=*)", re.IGNORECASE), "[REDACTED]"),
    # Well-known token formats.
    _Rule(re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+"), "[REDACTED:jwt]"),
    _Rule(re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,})"), "[REDACTED:github_token]"),
    _Rule(re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED:aws_access_key]"),
    _Rule(re.compile(r"\b[rsp]k_(?:live|test)_[A-Za-z0-9]{8,}"), "[REDACTED:api_key]"),
    _Rule(re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), "[REDACTED:api_key]"),
    _Rule(re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), "[REDACTED:slack_token]"),
    _Rule(re.compile(r"\bAIza[\w-]{35}\b"), "[REDACTED:google_api_key]"),
    # key=value / key: value / "key": "value" where the key names a secret; quoted values go whole.
    _Rule(
        re.compile(
            rf"""["']?\b{_SECRET_KEY}["']?\s*[:=]\s*"""
            r"""(?P<secret>"(?!\[REDACTED)[^"\n]*"|'(?!\[REDACTED)[^'\n]*'|(?!\[REDACTED|(?:Bearer|Basic|Token)\s)[^\s"'&,;}]+)""",
            re.IGNORECASE,
        ),
        "[REDACTED]",
    ),
    # AWS secret access keys: 40 base64 characters mixing cases and digits (git SHAs are lowercase hex).
    _Rule(
        re.compile(
            r"(?<![A-Za-z0-9/+=])(?=[A-Za-z0-9/+=]*[A-Z])(?=[A-Za-z0-9/+=]*[a-z])(?=[A-Za-z0-9/+=]*\d)[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"
        ),
        "[REDACTED:aws_secret_key]",
    ),
    # PII.
    _Rule(re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), "[REDACTED:email]"),
    _Rule(re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), "[REDACTED:card]", _is_card, document=True),
    _Rule(re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"), "[REDACTED:cpf]", document=True),
    _Rule(re.compile(r"\b\d{11}\b"), "[REDACTED:cpf]", _cpf_valid, document=True),
    _Rule(re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b"), "[REDACTED:cnpj]", document=True),
    _Rule(
        re.compile(r"(?:\+\d{1,3}[\s.-]?)?\(?\b\d{2,3}\)?[\s.-]?\d{3,5}[\s.-]\d{4}\b"),
        "[REDACTED:phone]",
    ),
    _Rule(re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), "[REDACTED:ip]"),
    # IPv6, full or compressed (lowercase hex, so Ruby constants like Foo::Bar are left alone).
    _Rule(
        re.compile(
            r"(?<![\w:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}"
            r"|(?:[0-9a-f]{1,4}:)*[0-9a-f]{0,4}::(?:[0-9a-f]{1,4}:)*[0-9a-f]{1,4})(?![\w:])"
        ),
        "[REDACTED:ip]",
    ),
]


@dataclass(frozen=True)
class _Finding:
    """A span of the original text holding a secret, and the mask that replaces it."""

    start: int
    end: int
    mask: str


_DOCUMENT_RULES = [rule for rule in _RULES if rule.document]


def scrub(text: str) -> str:
    """Return `text` with every secret and piece of PII the rules recognize masked, and the rest exactly as received.

    Secrets hidden by percent-encoding, however many times, are recognized too: `email=jane%40example.com`.
    """
    # Again until nothing is found: a mask can bring out a secret next to it, and `contains_secret` must agree.
    while findings := _findings(text):
        pieces, position = [], 0
        for finding in findings:
            pieces += [text[position : finding.start], finding.mask]
            position = finding.end
        text = "".join([*pieces, text[position:]])
    return text


def contains_secret(text: str) -> bool:
    """Whether `scrub` would mask something in `text`. Text already masked does not count."""
    return bool(_findings(text))


def _findings(text: str) -> list[_Finding]:
    """What to mask in `text`, in order: the union of what the rules recognize in each of its readings."""
    found: list[_Finding] = []
    levels = list(readings(text))
    if len(levels) > 1:
        # What looks like an escape may not be one: `LIKE '%23456789173%'` holds a CPF, not a `#` and nine digits. The
        # other rules would take harmless text for a secret here: `%20123-4567` for the phone `20123-4567`.
        found += _findings_in(Reading.as_received(text), _DOCUMENT_RULES)
    for reading in levels:
        found += _findings_in(reading, _RULES)
    union: list[_Finding] = []
    for finding in sorted(found, key=lambda finding: finding.start):
        if not union or finding.start >= union[-1].end:
            union.append(finding)
            continue
        previous = union[-1]
        # The widest finding names the mask; of two equal ones, the one from the most decoded reading.
        widest = finding if finding.end - finding.start >= previous.end - previous.start else previous
        union[-1] = _Finding(previous.start, max(previous.end, finding.end), widest.mask)
    return union


def _findings_in(reading: Reading, rules: list[_Rule]) -> list[_Finding]:
    """What the rules recognize in one reading, each rule seeing what the ones before it masked."""
    found: list[_Finding] = []
    for rule in rules:
        if spans := rule.secrets_in(reading.text):
            found += [_Finding(*reading.origin(*span), rule.mask) for span in spans]
            reading = reading.replaced((*span, rule.mask) for span in spans)
    return found


def _names_a_secret(key: str) -> bool:
    return any(_SECRET_KEY_NAME.match(reading.text) for reading in readings(key))


def _scrub_value(value: Any) -> Any:
    """Scrub a metadata value, masking whole values held under keys that name a secret."""
    if isinstance(value, dict):
        return {
            scrub(str(key)): "[REDACTED]" if _names_a_secret(str(key)) else _scrub_value(item)
            for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [_scrub_value(item) for item in value]
    if isinstance(value, str):
        return scrub(value)
    if value is None or isinstance(value, bool):
        return value
    text = str(value)
    scrubbed = scrub(text)
    return value if scrubbed == text else scrubbed


class SanitizedIncident(BaseModel):
    """An Incident after secrets and PII were removed; the only form a language model may see."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    source: Literal["sentry", "custom_webhook"]
    environment: str
    service_name: str
    repository: str
    ref: str
    error_type: str
    error_message: str
    stack_trace: str
    frames: list[Frame]
    occurred_at: datetime
    metadata: dict[str, Any]


def incident_section(incident: SanitizedIncident) -> str:
    """The Sanitized Incident as a model prompt section."""
    return f"Incident:\n{incident.model_dump_json(indent=2)}"


def sanitize(alert: Alert) -> SanitizedIncident:
    """Turn an Alert into a Sanitized Incident. Pure and deterministic."""
    return SanitizedIncident(
        incident_id=alert.incident_id,
        source=alert.source,
        environment=alert.environment,
        service_name=alert.service_name,
        repository=alert.repository,
        ref=alert.ref,
        error_type=scrub(alert.error_type),
        error_message=scrub(alert.error_message),
        stack_trace=scrub(alert.stack_trace),
        frames=[
            frame.model_copy(
                update={
                    "filename": scrub(frame.filename),
                    "function": scrub(frame.function) if frame.function is not None else None,
                }
            )
            for frame in alert.frames
        ],
        occurred_at=alert.occurred_at,
        metadata={
            key: _scrub_value(value) for key, value in sorted(alert.metadata.items()) if key in METADATA_ALLOWLIST
        },
    )
