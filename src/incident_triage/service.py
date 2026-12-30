"""`IncidentService`: the application core every edge (CLI, HTTP, AWS handlers) drives."""

import logging

from pydantic import BaseModel, ConfigDict

from .action_text import ActionText, issue_text, pull_request_text
from .alert import Alert
from .clock import Clock, SystemClock
from .code_host import CodeHost, PullRequest
from .decision import (
    DECISION_TOKEN_TTL,
    ActionNotAllowed,
    AlreadyDecided,
    Decision,
    DecisionExpired,
    UnknownDecisionLink,
    hash_token,
)
from .decision_links import DecisionLinks
from .incident import Incident, IncidentStatus, InvestigationResult
from .incident_store import IncidentStore
from .investigation import build_investigation_graph
from .language_model import LanguageModel
from .notifier import ActionFailedNotification, Notifier
from .orchestrator import Orchestrator
from .patch import patched_files
from .proposal import ACTION_NAMES, Action
from .sanitizer import SanitizedIncident, sanitize
from .target_repositories import TargetRepositories

__all__ = ["IncidentService", "InvestigationResult", "NotATargetRepository", "Receipt"]

logger = logging.getLogger(__name__)

DRILL_REF_PREFIX = "drill/"
DRILL_LABEL = "incident-drill"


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
    Incident lifecycle also needs an `IncidentStore`, an `Orchestrator` and `DecisionLinks`, and Actions a
    `Notifier`."""

    def __init__(
        self,
        language_model: LanguageModel,
        code_host: CodeHost,
        target_repositories: TargetRepositories,
        *,
        incident_store: IncidentStore | None = None,
        orchestrator: Orchestrator | None = None,
        decision_links: DecisionLinks | None = None,
        notifier: Notifier | None = None,
        clock: Clock | None = None,
    ) -> None:
        self._graph = build_investigation_graph(language_model, code_host)
        self._code_host = code_host
        self._target_repositories = target_repositories
        self._incident_store = incident_store
        self._orchestrator = orchestrator
        self._decision_links = decision_links
        self._notifier = notifier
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
            token = links.issue(incident_id)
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
        links.notify(result, token)

    def time_out_investigation(self, incident_id: str, timeout_seconds: float) -> None:
        """Fail an Investigation still running after `timeout_seconds`; its late result is then discarded."""
        incident = self._required_store.get(incident_id)
        if incident is not None:
            self._fail(incident, f"The Investigation did not finish within {timeout_seconds:g} seconds.")

    def get_incident(self, incident_id: str) -> Incident | None:
        return self._required_store.get(incident_id)

    def decision_view(self, token: str) -> InvestigationResult:
        """What the decision page shows for a token that may still be used. Read-only: link previews fetch it."""
        incident = self._awaiting_decision(token)
        if incident.investigation_result is None:
            raise UnknownDecisionLink("No Proposal awaits a Decision at this link.")
        return incident.investigation_result

    def approve(self, token: str, action: Action) -> Decision:
        """Record an approved Decision with its Action; the Incident moves to `acting` and the Action starts in the
        background. The token is used up."""
        incident = self._deciding(token)
        result = incident.investigation_result
        if action == "pull_request" and (result is None or not result.proposal.action_options.pull_request_allowed):
            raise ActionNotAllowed("A Pull Request is not allowed for this Proposal; open an Issue or reject it.")
        decision = self._decide(incident, Decision.approved(action, self._clock.now()))
        self._required_orchestrator.start_action(incident.incident_id)
        return decision

    def run_action(self, incident_id: str) -> None:
        """Carry out the approved Action of an `acting` Incident once, and leave it `completed` with the URL of what
        was opened, or `failed` with the maintainer notified. Never retried: a GitHub write is not repeated blindly.

        Every title, body and commit message is sanitized immediately before publishing.
        """
        incident = self._required_store.get(incident_id)
        if incident is None or incident.status != "acting" or incident.investigation_result is None:
            return
        if incident.decision is None or incident.decision.action is None:
            return
        action, result = incident.decision.action, incident.investigation_result
        repository = incident.sanitized_incident.repository
        acted = incident
        try:
            text = issue_text(result) if action == "issue" else pull_request_text(result)
            published = text.sanitized()
            acted = incident.model_copy(update={"masked_at_publish": text.needs_masking})
            if action == "issue":
                url = self._code_host.open_issue(repository, published.title, published.body)
                acted = acted.model_copy(update={"github_output": url})
            else:
                pull_request = self._open_pull_request(incident.sanitized_incident, result, published)
                acted = acted.model_copy(update={"github_output": pull_request.url})
                if incident.sanitized_incident.ref.startswith(DRILL_REF_PREFIX):
                    self._code_host.add_label(repository, pull_request, DRILL_LABEL)
        except Exception as error:
            # The type only: an exception's message may carry a response body or a credential.
            logger.warning("The Action for Incident %s failed: %s", incident_id, type(error).__name__)
            if acted.github_output is None:
                reason = f"The {ACTION_NAMES[action]} could not be opened: {type(error).__name__}."
            else:
                reason = (
                    f"The Pull Request {acted.github_output} was opened, but could not be labelled {DRILL_LABEL}: "
                    f"{type(error).__name__}."
                )
            if self._fail(acted, reason):
                self._notify_action_failed(ActionFailedNotification(incident_id=incident_id, failure_reason=reason))
            return
        completed = acted.model_copy(update={"status": "completed"})
        self._required_store.update(completed, expected_status="acting")

    def _open_pull_request(
        self, incident: SanitizedIncident, result: InvestigationResult, published: ActionText
    ) -> PullRequest:
        """Commit the patch on a new branch from the Ref and open a Pull Request from it, based on that Ref.

        The patch is applied to the files as they are on the new branch, not as the Investigation read them: the Ref
        may have moved since, and those changes must not be undone.

        Committed code is not masked, which would break it: a Pull Request needs the Critic's approval, which a fix
        with a secret in it never gets.
        """
        branch = f"fix/incident-{incident.incident_id}"
        replacements = result.proposal.proposed_fix.replacements_in_patch()
        self._code_host.create_branch(incident.repository, branch, incident.ref)
        files = {}
        for path in dict.fromkeys(block.path for block in replacements):
            content = self._code_host.read_file(incident.repository, branch, path)
            if content is not None:
                files[path] = content
        self._code_host.commit_files(incident.repository, branch, published.title, patched_files(replacements, files))
        return self._code_host.open_pull_request(
            incident.repository, branch, incident.ref, published.title, published.body
        )

    def reject(self, token: str) -> Decision:
        """Record a rejected Decision; the Incident ends `rejected` and nothing is written to the code host."""
        return self._decide(self._deciding(token), Decision.rejected(self._clock.now()))

    def expire_overdue_decisions(self) -> list[str]:
        """End every Incident whose decision link expired unused as `expired` (counted as rejected); return them."""
        expired = []
        for incident in self._required_store.with_status("awaiting_decision"):
            if self._overdue(incident) and self._expire(incident):
                expired.append(incident.incident_id)
        return expired

    def _decide(self, incident: Incident, decision: Decision) -> Decision:
        decided = incident.model_copy(update={"status": decision.incident_status, "decision": decision})
        # Compare-and-set: of two submissions racing on one token, only the first is recorded.
        if not self._required_store.update(decided, expected_status="awaiting_decision"):
            raise AlreadyDecided("A Decision on this Proposal was already submitted.")
        return decision

    def _deciding(self, token: str) -> Incident:
        """The Incident a submitted Decision is for; one submitted too late expires it on the spot."""
        try:
            return self._awaiting_decision(token)
        except DecisionExpired:
            incident = self._incident_for(token)
            if incident.status == "awaiting_decision":
                self._expire(incident)
            raise

    def _awaiting_decision(self, token: str) -> Incident:
        """The Incident a token may still decide, without changing anything."""
        incident = self._incident_for(token)
        if incident.status == "expired" or (incident.status == "awaiting_decision" and self._overdue(incident)):
            raise DecisionExpired("This decision link has expired; the Proposal counts as rejected.")
        if incident.status != "awaiting_decision":
            raise AlreadyDecided("A Decision on this Proposal was already submitted.")
        return incident

    def _incident_for(self, token: str) -> Incident:
        links = self._required_decision_links
        incident_id = links.incident_id(token)
        incident = self._required_store.get(incident_id) if incident_id is not None else None
        if incident is None or not links.matches(incident, token):
            raise UnknownDecisionLink("No Proposal awaits a Decision at this link.")
        return incident

    def _overdue(self, incident: Incident) -> bool:
        expires_at = incident.decision_expires_at
        return expires_at is not None and self._clock.now() >= expires_at

    def _expire(self, incident: Incident) -> bool:
        expired = incident.model_copy(update={"status": "expired"})
        return self._required_store.update(expired, expected_status="awaiting_decision")

    def _fail(self, incident: Incident, reason: str) -> bool:
        """Mark a running Incident `failed`; return whether it was still running."""
        failed = incident.model_copy(update={"status": "failed", "failure_reason": reason})
        expected: IncidentStatus
        for expected in ("received", "investigating", "acting"):
            if self._required_store.update(failed, expected_status=expected):
                return True
        return False

    def _notify_action_failed(self, notification: ActionFailedNotification) -> None:
        """A failure to notify is logged: the Incident already records why its Action failed."""
        if self._notifier is None:
            return
        try:
            self._notifier.action_failed(notification)
        except Exception as error:
            # The type only: the message may carry the webhook URL, itself a credential.
            logger.warning("Notifying Incident %s failed: %s", notification.incident_id, type(error).__name__)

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
