"""`DecisionLinks`: issues the signed link a Decision is taken through, and sends it to the maintainer."""

import hmac
import logging

from .decision import DecisionTokens, hash_token
from .incident import Incident, InvestigationResult
from .notifier import Notifier, ProposalNotification

logger = logging.getLogger(__name__)


class DecisionLinks:
    def __init__(self, *, notifier: Notifier, tokens: DecisionTokens, public_url: str) -> None:
        self._notifier = notifier
        self._tokens = tokens
        self._public_url = public_url.rstrip("/")

    def issue(self, incident_id: str) -> str:
        """A new token for the Incident; store only `hash_token` of it."""
        return self._tokens.issue(incident_id)

    def incident_id(self, token: str) -> str | None:
        """The Incident a validly signed token names, or None for a forged or altered one."""
        return self._tokens.incident_id(token)

    def matches(self, incident: Incident, token: str) -> bool:
        """Whether `token` is the one last issued for the Incident, by the hash stored with it."""
        stored = incident.decision_token_hash
        return stored is not None and hmac.compare_digest(stored, hash_token(token))

    def notify(self, result: InvestigationResult, token: str) -> None:
        """Send the maintainer the link; a failure is logged and the Proposal keeps awaiting its Decision."""
        notification = ProposalNotification.for_result(result, f"{self._public_url}/decisions/{token}")
        try:
            self._notifier.proposal_ready(notification)
        except Exception as error:
            # The type only: the message may carry the webhook URL, itself a credential.
            logger.warning("Notifying Incident %s failed: %s", result.incident_id, type(error).__name__)
