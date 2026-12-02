"""`IncidentService`: the application core every edge (CLI, HTTP, AWS handlers) drives."""

from dataclasses import dataclass

from .alert import Alert
from .investigation import build_investigation_graph
from .language_model import LanguageModel
from .triage import Severity


@dataclass(frozen=True)
class TriageResult:
    incident_id: str
    severity: Severity
    summary: str


class IncidentService:
    def __init__(self, language_model: LanguageModel) -> None:
        self._graph = build_investigation_graph(language_model)

    def triage_alert(self, alert: Alert) -> TriageResult:
        final_state = self._graph.invoke({"alert": alert})
        return TriageResult(
            incident_id=alert.incident_id,
            severity=final_state["severity"],
            summary=final_state["summary"],
        )
