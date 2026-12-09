"""The Incident record: one per `incident_id`, moving through Incident Status."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from .code_reading import CodeReading
from .decision import Decision
from .proposal import Proposal
from .sanitizer import SanitizedIncident
from .triage import Severity

type IncidentStatus = Literal[
    "received", "investigating", "awaiting_decision", "acting", "completed", "rejected", "expired", "failed"
]


class InvestigationResult(BaseModel):
    """What an Investigation produces for an Incident."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    severity: Severity
    summary: str
    code_reading: CodeReading
    proposal: Proposal


class Incident(BaseModel):
    """What the service keeps about an Incident. It holds the Sanitized Incident only, never the raw Alert."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    status: IncidentStatus
    sanitized_incident: SanitizedIncident
    investigation_result: InvestigationResult | None = None
    failure_reason: str | None = None
    decision_token_hash: str | None = None
    """The SHA-256 of the decision link's token; the token itself is only ever sent to the maintainer."""
    decision_expires_at: datetime | None = None
    decision: Decision | None = None
    github_output: str | None = None
    """The URL of the Issue or Pull Request the Action opened."""
    masked_at_publish: bool = False
    """Whether publish-time sanitization masked anything in the text the Action sent to the code host."""
