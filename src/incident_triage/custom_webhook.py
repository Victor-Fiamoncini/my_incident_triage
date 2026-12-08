"""The `custom_webhook` Alert source: the canonical Alert, signed with HMAC-SHA256 over the raw body."""

import hashlib
import hmac

from .alert import Alert

SIGNATURE_HEADER = "X-Signature-256"
_PREFIX = "sha256="


class InvalidSignature(Exception):
    """The Alert's signature is missing or does not match the body."""


def verify_signature(body: bytes, signature: str | None, secret: str) -> None:
    """Raise `InvalidSignature` unless `signature` is `sha256=<hex HMAC-SHA256 of body>` under `secret`."""
    if not signature or not signature.startswith(_PREFIX):
        raise InvalidSignature(f"The {SIGNATURE_HEADER} header is missing or malformed.")
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature.removeprefix(_PREFIX), expected):
        raise InvalidSignature(f"The {SIGNATURE_HEADER} header does not match the body.")


def parse_alert(body: bytes) -> Alert:
    """The Alert in a verified body; raises pydantic's `ValidationError` when it is not a canonical Alert."""
    return Alert.model_validate_json(body)
