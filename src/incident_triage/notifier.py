"""The `Notifier` port, which tells the maintainer a Proposal awaits their Decision, and its structured-log adapter
for local use (the Discord adapter is in `discord.py`)."""

import logging
from typing import Protocol

from pydantic import BaseModel, ConfigDict

from .incident import InvestigationResult
from .triage import Severity


class ProposalNotification(BaseModel):
    """What the maintainer learns when a Proposal is ready: enough to decide whether to open the decision link."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    summary: str
    severity: Severity
    confidence_score: float
    decision_url: str

    @classmethod
    def for_result(cls, result: InvestigationResult, decision_url: str) -> ProposalNotification:
        """Only what helps decide whether to open the link: code readings and diffs stay behind the link."""
        return cls(
            incident_id=result.incident_id,
            summary=result.summary,
            severity=result.severity,
            confidence_score=result.proposal.proposed_fix.confidence_score,
            decision_url=decision_url,
        )


class Notifier(Protocol):
    def proposal_ready(self, notification: ProposalNotification) -> None: ...


class LogNotifier:
    """Logs each notification as one record whose `notification` attribute holds its fields."""

    def __init__(self, logger: logging.Logger | None = None) -> None:
        self._logger = logger if logger is not None else logging.getLogger("incident_triage.notifications")

    def proposal_ready(self, notification: ProposalNotification) -> None:
        self._logger.info(
            "Proposal for Incident %s awaits a Decision: %s",
            notification.incident_id,
            notification.decision_url,
            extra={"notification": notification.model_dump()},
        )
