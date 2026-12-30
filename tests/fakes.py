"""Test doubles for the application's ports."""

import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from pydantic import BaseModel

from incident_triage.code_host import BranchAlreadyExists, PullRequest, RefNotFound
from incident_triage.critic import CriticReview
from incident_triage.diagnose import ProposalAnswer, SuggestedTest
from incident_triage.incident import Incident, IncidentStatus
from incident_triage.incident_store import IncidentStore
from incident_triage.language_model import LanguageModel
from incident_triage.notifier import ActionFailedNotification, ProposalNotification
from incident_triage.triage import TriageAssessment


@dataclass(frozen=True)
class RecordedCall:
    task: str
    system: str
    prompt: str


@dataclass
class ScriptedLanguageModel:
    """A `LanguageModel` that answers each task from a script and records every call.

    A task scripted with a sequence gets its answers in order, the last one repeating once the others are used.
    """

    script: dict[str, BaseModel | Sequence[BaseModel]]
    calls: list[RecordedCall] = field(default_factory=list)

    def generate[T: BaseModel](self, *, task: str, system: str, prompt: str, output: type[T]) -> T:
        answered = sum(1 for call in self.calls if call.task == task)
        self.calls.append(RecordedCall(task=task, system=system, prompt=prompt))
        scripted = self.script[task]
        response = scripted if isinstance(scripted, BaseModel) else scripted[min(answered, len(scripted) - 1)]
        return output.model_validate(response.model_dump())

    def prompts_for(self, task: str) -> list[str]:
        return [call.prompt for call in self.calls if call.task == task]

    def everything_received(self) -> str:
        return "\n".join(f"{c.task}\n{c.system}\n{c.prompt}" for c in self.calls)


@dataclass
class HeldLanguageModel:
    """Wraps a `LanguageModel` and holds every call until `release()` (or `hold_for` seconds as a safety net)."""

    inner: LanguageModel
    hold_for: float = 5
    _released: threading.Event = field(default_factory=threading.Event)

    def generate[T: BaseModel](self, *, task: str, system: str, prompt: str, output: type[T]) -> T:
        self._released.wait(self.hold_for)
        return self.inner.generate(task=task, system=system, prompt=prompt, output=output)

    def release(self) -> None:
        self._released.set()


@dataclass
class SlowLanguageModel:
    """Wraps a `LanguageModel` and takes `seconds` to answer each call."""

    inner: LanguageModel
    seconds: float

    def generate[T: BaseModel](self, *, task: str, system: str, prompt: str, output: type[T]) -> T:
        time.sleep(self.seconds)
        return self.inner.generate(task=task, system=system, prompt=prompt, output=output)


class ModelUnavailable(Exception):
    """What `FailingLanguageModel` raises."""


@dataclass
class FailingLanguageModel:
    """A `LanguageModel` whose every call fails with `message`."""

    message: str = "the model is unavailable"

    def generate[T: BaseModel](self, *, task: str, system: str, prompt: str, output: type[T]) -> T:
        raise ModelUnavailable(self.message)


class StoreUnavailable(Exception):
    """What `StoreFailingOn` raises."""


@dataclass
class StoreFailingOn:
    """Wraps an `IncidentStore`; raises instead of moving any Incident into `status`."""

    inner: IncidentStore
    status: IncidentStatus

    def create_if_absent(self, incident: Incident) -> bool:
        return self.inner.create_if_absent(incident)

    def get(self, incident_id: str) -> Incident | None:
        return self.inner.get(incident_id)

    def with_status(self, status: IncidentStatus) -> list[Incident]:
        return self.inner.with_status(status)

    def update(self, incident: Incident, *, expected_status: IncidentStatus) -> bool:
        if incident.status == self.status:
            raise StoreUnavailable("database is locked")
        return self.inner.update(incident, expected_status=expected_status)


@dataclass(frozen=True)
class RecordedRead:
    repository: str
    ref: str
    path: str


@dataclass(frozen=True)
class RecordedSearch:
    repository: str
    query: str


@dataclass(frozen=True)
class RecordedIssue:
    repository: str
    title: str
    body: str
    url: str


@dataclass(frozen=True)
class RecordedCommit:
    repository: str
    branch: str
    message: str
    files: dict[str, str]


@dataclass(frozen=True)
class RecordedPullRequest:
    repository: str
    branch: str
    base: str
    title: str
    body: str
    url: str


@dataclass
class InMemoryCodeHost:
    """A `CodeHost` holding one tree of files per Ref; records every read, search and write.

    `writes` names every write in the order it was attempted, refused ones included."""

    trees: dict[str, dict[str, str]] = field(default_factory=dict)
    default_branch: str = "master"
    reads: list[RecordedRead] = field(default_factory=list)
    searches: list[RecordedSearch] = field(default_factory=list)
    issues: list[RecordedIssue] = field(default_factory=list)
    commits: list[RecordedCommit] = field(default_factory=list)
    pull_requests: list[RecordedPullRequest] = field(default_factory=list)
    labels: dict[int, list[str]] = field(default_factory=dict)
    writes: list[str] = field(default_factory=list)

    def get_default_branch(self, repository: str) -> str:
        return self.default_branch

    def get_tree(self, repository: str, ref: str) -> list[str]:
        return sorted(self.trees.get(ref, {}))

    def read_file(self, repository: str, ref: str, path: str) -> str | None:
        self.reads.append(RecordedRead(repository=repository, ref=ref, path=path))
        return self.trees.get(ref, {}).get(path)

    def search_code(self, repository: str, query: str) -> list[str]:
        self.searches.append(RecordedSearch(repository=repository, query=query))
        files = self.trees.get(self.default_branch, {})
        return sorted(path for path, content in files.items() if query in content)

    def open_issue(self, repository: str, title: str, body: str) -> str:
        self.writes.append("open_issue")
        url = f"https://github.com/{repository}/issues/{len(self.issues) + 1}"
        self.issues.append(RecordedIssue(repository=repository, title=title, body=body, url=url))
        return url

    def create_branch(self, repository: str, branch: str, ref: str) -> None:
        self.writes.append("create_branch")
        if ref not in self.trees:
            raise RefNotFound("no such Ref")
        if branch in self.trees:
            raise BranchAlreadyExists("the branch exists")
        self.trees[branch] = dict(self.trees[ref])

    def commit_files(self, repository: str, branch: str, message: str, files: Mapping[str, str]) -> None:
        self.writes.append("commit_files")
        self.trees[branch].update(files)
        self.commits.append(RecordedCommit(repository=repository, branch=branch, message=message, files=dict(files)))

    def open_pull_request(self, repository: str, branch: str, base: str, title: str, body: str) -> PullRequest:
        self.writes.append("open_pull_request")
        number = len(self.pull_requests) + 1
        url = f"https://github.com/{repository}/pull/{number}"
        self.pull_requests.append(
            RecordedPullRequest(repository=repository, branch=branch, base=base, title=title, body=body, url=url)
        )
        return PullRequest(number=number, url=url)

    def add_label(self, repository: str, pull_request: PullRequest, label: str) -> None:
        self.writes.append("add_label")
        self.labels.setdefault(pull_request.number, []).append(label)


CRITIC_APPROVES = CriticReview(approved_by_critic=True, issues=[])


def scripted_model(
    triage: TriageAssessment | None = None,
    proposal: ProposalAnswer | Sequence[ProposalAnswer] | None = None,
    critic: CriticReview | Sequence[CriticReview] | None = None,
) -> ScriptedLanguageModel:
    """A `ScriptedLanguageModel` answering every Investigation node, with placeholder answers where not given.

    The Critic approves unless told otherwise.
    """
    return ScriptedLanguageModel(
        script={
            "triage": triage or TriageAssessment(severity="low", summary="x"),
            "diagnose_and_propose": proposal
            or ProposalAnswer(
                root_cause="x",
                confidence_score=0.5,
                explanation="x",
                replacements=[],
                suggested_test=SuggestedTest(path="spec/x_spec.rb", code="x", replacements=[]),
            ),
            "critic_review": critic or CRITIC_APPROVES,
        }
    )


@dataclass
class ManualClock:
    """A `Clock` that stands still until `advance()` moves it."""

    current: datetime = field(default_factory=lambda: datetime(2026, 12, 1, 9, 0, tzinfo=UTC))

    def now(self) -> datetime:
        return self.current

    def advance(self, by: timedelta) -> None:
        self.current += by


@dataclass
class RecordingNotifier:
    """A `Notifier` that records every notification instead of sending it."""

    notifications: list[ProposalNotification] = field(default_factory=list)
    failures: list[ActionFailedNotification] = field(default_factory=list)

    def proposal_ready(self, notification: ProposalNotification) -> None:
        self.notifications.append(notification)

    def action_failed(self, notification: ActionFailedNotification) -> None:
        self.failures.append(notification)
