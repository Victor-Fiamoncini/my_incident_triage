"""`IncidentService`: the application core every edge (CLI, HTTP, AWS handlers) drives."""

from dataclasses import dataclass

from .alert import Alert
from .code_host import CodeHost
from .code_reading import CodeReading
from .investigation import build_investigation_graph
from .language_model import LanguageModel
from .proposal import Proposal
from .triage import Severity


@dataclass(frozen=True)
class InvestigationResult:
    incident_id: str
    severity: Severity
    summary: str
    code_reading: CodeReading
    proposal: Proposal


class IncidentService:
    def __init__(self, language_model: LanguageModel, code_host: CodeHost) -> None:
        self._graph = build_investigation_graph(language_model, code_host)

    def investigate_alert(self, alert: Alert) -> InvestigationResult:
        final_state = self._graph.invoke({"alert": alert})
        return InvestigationResult(
            incident_id=alert.incident_id,
            severity=final_state["severity"],
            summary=final_state["summary"],
            code_reading=final_state["code_reading"],
            proposal=final_state["proposal"],
        )
