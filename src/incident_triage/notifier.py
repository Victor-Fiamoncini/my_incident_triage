"""The `Notifier` port, which tells the maintainer a Proposal awaits their Decision, and its structured-log adapter
for local use (the Discord adapter is in `discord.py`)."""

import logging
from typing import Protocol

from pydantic import BaseModel, ConfigDict

from .triage import Severity


class ProposalNotification(BaseModel):
    """What the maintainer learns when a Proposal is ready: enough to decide whether to open the decision link."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    summary: str
    severity: Severity
    confidence_score: float
    decision_url: str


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
