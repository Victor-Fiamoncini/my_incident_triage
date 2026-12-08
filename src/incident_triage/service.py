"""`IncidentService`: the application core every edge (CLI, HTTP, AWS handlers) drives."""

import logging

from pydantic import BaseModel, ConfigDict

from .alert import Alert
from .code_host import CodeHost
from .incident import Incident, IncidentStatus, InvestigationResult
from .incident_store import IncidentStore
from .investigation import build_investigation_graph
from .language_model import LanguageModel
from .orchestrator import Orchestrator
from .sanitizer import SanitizedIncident, sanitize
from .target_repositories import TargetRepositories

__all__ = ["IncidentService", "InvestigationResult", "NotATargetRepository", "Receipt"]

logger = logging.getLogger(__name__)


class NotATargetRepository(Exception):
    """The Alert names a repository that is not a Target Repository."""


class Receipt(BaseModel):
    """The acknowledgement of a received Alert. A redelivery reports the Incident as it stands."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    status: IncidentStatus
    duplicate: bool


class IncidentService:
    """The core. Synchronous Investigations need only the model, the code host and the Target Repositories; the
    Incident lifecycle also needs an `IncidentStore` and an `Orchestrator`."""

    def __init__(
        self,
        language_model: LanguageModel,
        code_host: CodeHost,
        target_repositories: TargetRepositories,
        *,
        incident_store: IncidentStore | None = None,
        orchestrator: Orchestrator | None = None,
    ) -> None:
        self._graph = build_investigation_graph(language_model, code_host)
        self._target_repositories = target_repositories
        self._incident_store = incident_store
        self._orchestrator = orchestrator

    def investigate_alert(self, alert: Alert) -> InvestigationResult:
        """Investigate an Alert for a Target Repository; refuse any other repository before looking anything up."""
        self._refuse_unless_target_repository(alert)
        return self._investigate(sanitize(alert))

    def receive_alert(self, alert: Alert) -> Receipt:
        """Turn an Alert into a persisted Incident and start its Investigation in the background.

        A redelivered Alert (known `incident_id`) is acknowledged without starting a second Investigation.
        """
        self._refuse_unless_target_repository(alert)
        incident = Incident(incident_id=alert.incident_id, status="received", sanitized_incident=sanitize(alert))
        if not self._required_store.create_if_absent(incident):
            known = self._required_store.get(alert.incident_id)
            status: IncidentStatus = known.status if known is not None else "received"
            return Receipt(incident_id=alert.incident_id, status=status, duplicate=True)
        self._required_orchestrator.start_investigation(incident.incident_id)
        return Receipt(incident_id=incident.incident_id, status=incident.status, duplicate=False)

    def run_investigation(self, incident_id: str) -> None:
        """Investigate a received Incident and leave it `awaiting_decision` with its Proposal, or `failed`."""
        incident = self._required_store.get(incident_id)
        if incident is None:
            return
        investigating = incident.model_copy(update={"status": "investigating"})
        if not self._required_store.update(investigating, expected_status="received"):
            return
        try:
            result = self._investigate(incident.sanitized_incident)
            self._required_store.update(
                investigating.model_copy(update={"status": "awaiting_decision", "investigation_result": result}),
                expected_status="investigating",
            )
        except Exception as error:
            # The type only: an exception's message may carry a response body or a value from the Alert.
            logger.warning("Investigation of Incident %s failed: %s", incident_id, type(error).__name__)
            self._fail(investigating, f"The Investigation failed with {type(error).__name__}.")

    def time_out_investigation(self, incident_id: str, timeout_seconds: float) -> None:
        """Fail an Investigation still running after `timeout_seconds`; its late result is then discarded."""
        incident = self._required_store.get(incident_id)
        if incident is not None:
            self._fail(incident, f"The Investigation did not finish within {timeout_seconds:g} seconds.")

    def get_incident(self, incident_id: str) -> Incident | None:
        return self._required_store.get(incident_id)

    def _fail(self, incident: Incident, reason: str) -> None:
        failed = incident.model_copy(update={"status": "failed", "failure_reason": reason})
        for expected in ("received", "investigating"):
            if self._required_store.update(failed, expected_status=expected):
                return

    def _investigate(self, incident: SanitizedIncident) -> InvestigationResult:
        final_state = self._graph.invoke({"incident": incident, "iteration_count": 0})
        return InvestigationResult(
            incident_id=incident.incident_id,
            severity=final_state["severity"],
            summary=final_state["summary"],
            code_reading=final_state["code_reading"],
            proposal=final_state["proposal"],
        )

    def _refuse_unless_target_repository(self, alert: Alert) -> None:
        if alert.repository not in self._target_repositories:
            raise NotATargetRepository("The Alert's repository is not a Target Repository.")

    @property
    def _required_store(self) -> IncidentStore:
        if self._incident_store is None:
            raise RuntimeError("This IncidentService was built without an IncidentStore.")
        return self._incident_store

    @property
    def _required_orchestrator(self) -> Orchestrator:
        if self._orchestrator is None:
            raise RuntimeError("This IncidentService was built without an Orchestrator.")
        return self._orchestrator
