"""The `triage` node: Severity and summary for a Sanitized Incident."""

import re
from typing import Literal, get_args

from pydantic import BaseModel, Field

from .language_model import LanguageModel
from .sanitizer import SanitizedIncident

type Severity = Literal["low", "medium", "high", "critical"]

# Lowest to highest: the order of the Literal above is meaningful.
SEVERITY_ORDER: tuple[Severity, ...] = get_args(Severity.__value__)

PRODUCTION_ENVIRONMENTS = frozenset({"production", "prod"})

_SENSITIVE_ROUTE = re.compile(
    r"(?:^|[/_.-])(?:billing|payments?|checkout|invoices?|subscriptions?|charges?"
    r"|auth|oauth|login|logout|sign_?in|sign_?up|sign_?out|sessions?|passwords?|registrations?)(?:$|[/_.?-])",
    re.IGNORECASE,
)

SYSTEM_PROMPT = (
    "You triage production errors. Given an Incident, assign a Severity "
    "(low, medium, high or critical) and write a one or two sentence summary "
    "of what failed and where."
)


class TriageAssessment(BaseModel):
    """What the model answers for the `triage` node."""

    severity: Severity
    summary: str = Field(min_length=1)


def severity_floor(incident: SanitizedIncident) -> Severity:
    """The lowest Severity the Incident may get, whatever the model says."""
    locations = (str(incident.metadata.get(key, "")) for key in ("route", "controller"))
    if incident.environment.strip().lower() in PRODUCTION_ENVIRONMENTS and any(
        _SENSITIVE_ROUTE.search(location) for location in locations
    ):
        return "high"
    return "low"


def _at_least(severity: Severity, floor: Severity) -> Severity:
    return max(severity, floor, key=SEVERITY_ORDER.index)


def triage(incident: SanitizedIncident, language_model: LanguageModel) -> TriageAssessment:
    prompt = "Incident:\n" + incident.model_dump_json(indent=2)
    assessment = language_model.generate(
        task="triage", system=SYSTEM_PROMPT, prompt=prompt, output=TriageAssessment
    )
    return assessment.model_copy(
        update={"severity": _at_least(assessment.severity, severity_floor(incident))}
    )
