"""Deterministic removal of secrets and PII. No language model is involved.

Text is scrubbed by an ordered list of redaction rules; metadata is first filtered
by a key allowlist and its remaining values are scrubbed the same way.
"""

import re
from collections.abc import Callable
from datetime import datetime
from typing import Any, Literal
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict

from .alert import Alert, Frame

METADATA_ALLOWLIST: frozenset[str] = frozenset(
    {"route", "http_method", "controller", "action", "job_class", "release", "runtime", "host"}
)

_SECRET_KEY = (
    r"[\w.\[\]-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key(?:[_-]?id)?"
    r"|private[_-]?key|authorization|credentials?|session(?:[_-]?id)?|cookie)[\w.\[\]-]*"
)
_SECRET_KEY_NAME = re.compile(rf"^{_SECRET_KEY}$", re.IGNORECASE)

type Replacement = str | Callable[[re.Match[str]], str]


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


def _mask_card(match: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", match.group(0))
    return "[REDACTED:card]" if 13 <= len(digits) <= 19 and _luhn_valid(digits) else match.group(0)


def _mask_cpf(match: re.Match[str]) -> str:
    return "[REDACTED:cpf]" if _cpf_valid(match.group(0)) else match.group(0)


_RULES: list[tuple[re.Pattern[str], Replacement]] = [
    # PEM private keys.
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
        "[REDACTED:private_key]",
    ),
    # Credentials embedded in URLs: scheme://user:password@host (the password may itself contain '@').
    (re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s/]+(@)", re.IGNORECASE), r"\1[REDACTED]\2"),
    # Authorization header: whatever the scheme, the rest of the value goes.
    (
        re.compile(r"""(\bauthorization["']?\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\r\n]+)""", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    # Authorization schemes appearing anywhere else.
    (re.compile(r"\b(Bearer|Basic|Token)\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), r"\1 [REDACTED]"),
    # Well-known token formats.
    (re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+"), "[REDACTED:jwt]"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,})"), "[REDACTED:github_token]"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED:aws_access_key]"),
    (re.compile(r"\b[rsp]k_(?:live|test)_[A-Za-z0-9]{8,}"), "[REDACTED:api_key]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), "[REDACTED:api_key]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), "[REDACTED:slack_token]"),
    (re.compile(r"\bAIza[\w-]{35}\b"), "[REDACTED:google_api_key]"),
    # key=value / key: value / "key": "value" where the key names a secret; quoted values go whole.
    (
        re.compile(
            rf"""(?P<key>["']?\b{_SECRET_KEY}["']?\s*[:=]\s*)"""
            r"""(?:"(?!\[REDACTED)[^"\n]*"|'(?!\[REDACTED)[^'\n]*'|(?!\[REDACTED|(?:Bearer|Basic|Token)\s)[^\s"'&,;}]+)""",
            re.IGNORECASE,
        ),
        r"\g<key>[REDACTED]",
    ),
    # AWS secret access keys: 40 base64 characters mixing cases and digits (git SHAs are lowercase hex).
    (
        re.compile(
            r"(?<![A-Za-z0-9/+=])(?=[A-Za-z0-9/+=]*[A-Z])(?=[A-Za-z0-9/+=]*[a-z])(?=[A-Za-z0-9/+=]*\d)[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"
        ),
        "[REDACTED:aws_secret_key]",
    ),
    # PII.
    (re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), "[REDACTED:email]"),
    (re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), _mask_card),
    (re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"), "[REDACTED:cpf]"),
    (re.compile(r"\b\d{11}\b"), _mask_cpf),
    (re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b"), "[REDACTED:cnpj]"),
    (
        re.compile(r"(?:\+\d{1,3}[\s.-]?)?\(?\b\d{2,3}\)?[\s.-]?\d{3,5}[\s.-]\d{4}\b"),
        "[REDACTED:phone]",
    ),
    (re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), "[REDACTED:ip]"),
    # IPv6, full or compressed (lowercase hex, so Ruby constants like Foo::Bar are left alone).
    (
        re.compile(
            r"(?<![\w:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}"
            r"|(?:[0-9a-f]{1,4}:)*[0-9a-f]{0,4}::(?:[0-9a-f]{1,4}:)*[0-9a-f]{1,4})(?![\w:])"
        ),
        "[REDACTED:ip]",
    ),
]


def scrub(text: str) -> str:
    """Return `text` with every secret and piece of PII the rules recognize masked.

    Percent-encoded text is decoded first, so `email=jane%40example.com` cannot slip through.
    """
    text = unquote(text)
    for pattern, replacement in _RULES:
        text = pattern.sub(replacement, text)
    return text


def contains_secret(text: str) -> bool:
    """Whether any rule of `scrub` would mask something in `text`. Text already masked does not count."""
    decoded = unquote(text)
    return any(pattern.sub(replacement, decoded) != decoded for pattern, replacement in _RULES)


def _scrub_value(value: Any) -> Any:
    """Scrub a metadata value, masking whole values held under keys that name a secret."""
    if isinstance(value, dict):
        return {
            scrub(str(key)): "[REDACTED]" if _SECRET_KEY_NAME.match(str(key)) else _scrub_value(item)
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
