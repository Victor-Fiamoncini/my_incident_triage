"""`IncidentService`: the application core every edge (CLI, HTTP, AWS handlers) drives."""

from collections.abc import Collection

from pydantic import BaseModel, ConfigDict

from .alert import Alert
from .code_host import CodeHost
from .code_reading import CodeReading
from .investigation import build_investigation_graph
from .language_model import LanguageModel
from .proposal import Proposal
from .triage import Severity


class InvestigationResult(BaseModel):
    """What an Investigation returns to the edge that asked for it."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    severity: Severity
    summary: str
    code_reading: CodeReading
    proposal: Proposal


class NotATargetRepository(Exception):
    """The Alert names a repository that is not a Target Repository."""


class IncidentService:
    def __init__(
        self, language_model: LanguageModel, code_host: CodeHost, allowed_repositories: Collection[str]
    ) -> None:
        self._graph = build_investigation_graph(language_model, code_host)
        # GitHub treats owner and repository names case-insensitively.
        self._allowed_repositories = {repository.casefold() for repository in allowed_repositories}

    def investigate_alert(self, alert: Alert) -> InvestigationResult:
        """Investigate an Alert for a Target Repository; refuse any other repository before looking anything up."""
        if alert.repository.casefold() not in self._allowed_repositories:
            raise NotATargetRepository("The Alert's repository is not a Target Repository.")
        final_state = self._graph.invoke({"alert": alert})
        return InvestigationResult(
            incident_id=alert.incident_id,
            severity=final_state["severity"],
            summary=final_state["summary"],
            code_reading=final_state["code_reading"],
            proposal=final_state["proposal"],
        )
