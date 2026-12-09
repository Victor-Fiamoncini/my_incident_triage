"""The Decision on a Proposal and the signed, single-use token that protects the link to it."""

import base64
import binascii
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator

from .proposal import Action

DECISION_TOKEN_TTL = timedelta(hours=72)

type Verdict = Literal["approved", "rejected"]


class Decision(BaseModel):
    """The maintainer's verdict on a Proposal: `approved` with the chosen Action, or `rejected` without one."""

    model_config = ConfigDict(frozen=True)

    verdict: Verdict
    action: Action | None = None
    decided_at: datetime

    @model_validator(mode="after")
    def _action_only_when_approved(self) -> Decision:
        if (self.verdict == "approved") != (self.action is not None):
            raise ValueError("an approved Decision names its Action; a rejected one names none")
        return self

    @classmethod
    def approved(cls, action: Action, decided_at: datetime) -> Decision:
        return cls(verdict="approved", action=action, decided_at=decided_at)

    @classmethod
    def rejected(cls, decided_at: datetime) -> Decision:
        return cls(verdict="rejected", decided_at=decided_at)

    @property
    def incident_status(self) -> Literal["acting", "rejected"]:
        """Where the Decision leaves its Incident: an approved one is acted on, a rejected one ends it."""
        return "acting" if self.verdict == "approved" else "rejected"


class DecisionUnavailable(Exception):
    """A decision link that cannot be used (any more)."""


class UnknownDecisionLink(DecisionUnavailable):
    """The decision token is forged, altered or was never issued."""


class DecisionExpired(DecisionUnavailable):
    """The decision token expired; the Proposal counts as rejected and no Action will run."""


class AlreadyDecided(DecisionUnavailable):
    """The Incident is not awaiting a Decision any more: a decision token is single-use."""


class ActionNotAllowed(Exception):
    """The chosen Action is not allowed for this Proposal (a Pull Request without a valid, Critic-approved patch)."""


class DecisionTokens:
    """Issues and reads decision tokens: `<incident_id, base64url>.<nonce>.<HMAC-SHA256 of both>`.

    The signature lets a forged or altered link be refused before the store is read; the nonce makes each token
    unguessable. Only `hash_token` of a token is ever stored, so a leaked database holds no usable link.
    """

    def __init__(self, secret: str) -> None:
        self._key = secret.encode()

    def issue(self, incident_id: str) -> str:
        payload = f"{_encode(incident_id)}.{secrets.token_urlsafe(32)}"
        return f"{payload}.{self._sign(payload)}"

    def incident_id(self, token: str) -> str | None:
        """The Incident a validly signed token was issued for, or None for anything else."""
        payload, _, signature = token.rpartition(".")
        if not payload or not hmac.compare_digest(signature, self._sign(payload)):
            return None
        return _decode(payload.split(".", 1)[0])

    def _sign(self, payload: str) -> str:
        digest = hmac.new(self._key, payload.encode(), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _encode(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def _decode(text: str) -> str | None:
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode()
    except binascii.Error, UnicodeDecodeError:
        return None
