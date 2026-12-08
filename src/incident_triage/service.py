"""`IncidentService`: the application core every edge (CLI, HTTP, AWS handlers) drives."""

import hmac
import logging

from pydantic import BaseModel, ConfigDict

from .alert import Alert
from .clock import Clock, SystemClock
from .code_host import CodeHost
from .decision import DECISION_TOKEN_TTL, Decision, DecisionTokens, hash_token
from .incident import Incident, IncidentStatus, InvestigationResult
from .incident_store import IncidentStore
from .investigation import build_investigation_graph
from .language_model import LanguageModel
from .notifier import Notifier, ProposalNotification
from .orchestrator import Orchestrator
from .proposal import Action
from .sanitizer import SanitizedIncident, sanitize
from .target_repositories import TargetRepositories

__all__ = [
    "ActionNotAllowed",
    "AlreadyDecided",
    "DecisionExpired",
    "DecisionLinks",
    "IncidentService",
    "InvestigationResult",
    "NotATargetRepository",
    "Receipt",
    "UnknownDecisionLink",
]

logger = logging.getLogger(__name__)


class NotATargetRepository(Exception):
    """The Alert names a repository that is not a Target Repository."""


class UnknownDecisionLink(Exception):
    """The decision token is forged, altered or was never issued."""


class DecisionExpired(Exception):
    """The decision token expired; the Incident is `expired` and no Action will run."""


class AlreadyDecided(Exception):
    """The Incident is not awaiting a Decision any more: a decision token is single-use."""


class ActionNotAllowed(Exception):
    """The chosen Action is not allowed for this Proposal (a Pull Request without a valid, Critic-approved patch)."""


class Receipt(BaseModel):
    """The acknowledgement of a received Alert. A redelivery reports the Incident as it stands."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    status: IncidentStatus
    duplicate: bool


class DecisionLinks:
    """What the core needs to ask for a Decision: who to notify, how to sign the link and where it points."""

    def __init__(self, *, notifier: Notifier, tokens: DecisionTokens, public_url: str) -> None:
        self.notifier = notifier
        self.tokens = tokens
        self.public_url = public_url.rstrip("/")

    def url(self, token: str) -> str:
        return f"{self.public_url}/decisions/{token}"


class IncidentService:
    """The core. Synchronous Investigations need only the model, the code host and the Target Repositories; the
    Incident lifecycle also needs an `IncidentStore`, an `Orchestrator` and `DecisionLinks`."""

    def __init__(
        self,
        language_model: LanguageModel,
        code_host: CodeHost,
        target_repositories: TargetRepositories,
        *,
        incident_store: IncidentStore | None = None,
        orchestrator: Orchestrator | None = None,
        decision_links: DecisionLinks | None = None,
        clock: Clock | None = None,
    ) -> None:
        self._graph = build_investigation_graph(language_model, code_host)
        self._target_repositories = target_repositories
        self._incident_store = incident_store
        self._orchestrator = orchestrator
        self._decision_links = decision_links
        self._clock = clock if clock is not None else SystemClock()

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
        """Investigate a received Incident and leave it `awaiting_decision` with its Proposal, or `failed`.

        A Proposal awaiting a Decision gets a decision token, whose link only the maintainer's notification carries.
        """
        incident = self._required_store.get(incident_id)
        if incident is None:
            return
        investigating = incident.model_copy(update={"status": "investigating"})
        if not self._required_store.update(investigating, expected_status="received"):
            return
        links = self._required_decision_links
        try:
            result = self._investigate(incident.sanitized_incident)
            token = links.tokens.issue(incident_id)
            awaiting = investigating.model_copy(
                update={
                    "status": "awaiting_decision",
                    "investigation_result": result,
                    "decision_token_hash": hash_token(token),
                    "decision_expires_at": self._clock.now() + DECISION_TOKEN_TTL,
                }
            )
            if not self._required_store.update(awaiting, expected_status="investigating"):
                return
        except Exception as error:
            # The type only: an exception's message may carry a response body or a value from the Alert.
            logger.warning("Investigation of Incident %s failed: %s", incident_id, type(error).__name__)
            self._fail(investigating, f"The Investigation failed with {type(error).__name__}.")
            return
        self._notify(result, links.url(token))

    def _notify(self, result: InvestigationResult, decision_url: str) -> None:
        notification = ProposalNotification(
            incident_id=result.incident_id,
            summary=result.summary,
            severity=result.severity,
            confidence_score=result.proposal.proposed_fix.confidence_score,
            decision_url=decision_url,
        )
        try:
            self._required_decision_links.notifier.proposal_ready(notification)
        except Exception as error:
            # The Proposal stays awaiting its Decision; the type only, as the message may carry the webhook URL.
            logger.warning("Notifying Incident %s failed: %s", result.incident_id, type(error).__name__)

    def time_out_investigation(self, incident_id: str, timeout_seconds: float) -> None:
        """Fail an Investigation still running after `timeout_seconds`; its late result is then discarded."""
        incident = self._required_store.get(incident_id)
        if incident is not None:
            self._fail(incident, f"The Investigation did not finish within {timeout_seconds:g} seconds.")

    def get_incident(self, incident_id: str) -> Incident | None:
        return self._required_store.get(incident_id)

    def decision_view(self, token: str) -> InvestigationResult:
        """What the decision page shows for a token that may still be used."""
        incident = self._awaiting_decision(token)
        if incident.investigation_result is None:
            raise UnknownDecisionLink("No Proposal awaits a Decision at this link.")
        return incident.investigation_result

    def approve(self, token: str, action: Action) -> Decision:
        """Record an approved Decision with its Action; the Incident moves to `acting`. The token is used up."""
        incident = self._awaiting_decision(token)
        result = incident.investigation_result
        if action == "pull_request" and (result is None or not result.proposal.action_options.pull_request_allowed):
            raise ActionNotAllowed("A Pull Request is not allowed for this Proposal; open an Issue or reject it.")
        return self._decide(incident, Decision(verdict="approved", action=action, decided_at=self._clock.now()))

    def reject(self, token: str) -> Decision:
        """Record a rejected Decision; the Incident ends `rejected` and nothing is written to the code host."""
        incident = self._awaiting_decision(token)
        return self._decide(incident, Decision(verdict="rejected", decided_at=self._clock.now()))

    def _decide(self, incident: Incident, decision: Decision) -> Decision:
        status: IncidentStatus = "acting" if decision.verdict == "approved" else "rejected"
        decided = incident.model_copy(update={"status": status, "decision": decision})
        # Compare-and-set: of two submissions racing on one token, only the first is recorded.
        if not self._required_store.update(decided, expected_status="awaiting_decision"):
            raise AlreadyDecided("A Decision on this Proposal was already submitted.")
        return decision

    def _awaiting_decision(self, token: str) -> Incident:
        """The Incident a token may still decide; expire it instead once the token is past its expiry."""
        links = self._required_decision_links
        incident_id = links.tokens.incident_id(token)
        incident = self._required_store.get(incident_id) if incident_id is not None else None
        if (
            incident is None
            or incident.decision_token_hash is None
            or not hmac.compare_digest(incident.decision_token_hash, hash_token(token))
        ):
            raise UnknownDecisionLink("No Proposal awaits a Decision at this link.")
        if incident.status == "awaiting_decision" and incident.decision_expires_at is not None:
            if self._clock.now() >= incident.decision_expires_at:
                self._required_store.update(
                    incident.model_copy(update={"status": "expired"}), expected_status="awaiting_decision"
                )
                incident = self._required_store.get(incident.incident_id) or incident
        if incident.status == "expired":
            raise DecisionExpired("This decision link has expired; the Proposal counts as rejected.")
        if incident.status != "awaiting_decision":
            raise AlreadyDecided("A Decision on this Proposal was already submitted.")
        return incident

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
    def _required_decision_links(self) -> DecisionLinks:
        if self._decision_links is None:
            raise RuntimeError("This IncidentService was built without DecisionLinks.")
        return self._decision_links

    @property
    def _required_orchestrator(self) -> Orchestrator:
        if self._orchestrator is None:
            raise RuntimeError("This IncidentService was built without an Orchestrator.")
        return self._orchestrator
