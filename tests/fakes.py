"""Test doubles for the application's ports."""

from collections.abc import Sequence
from dataclasses import dataclass, field

from pydantic import BaseModel

from incident_triage.critic import CriticReview
from incident_triage.diagnose import ProposalAnswer, SuggestedTest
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


@dataclass(frozen=True)
class RecordedRead:
    repository: str
    ref: str
    path: str


@dataclass(frozen=True)
class RecordedSearch:
    repository: str
    query: str


@dataclass
class InMemoryCodeHost:
    """A read-only `CodeHost` holding one tree of files per Ref; records every read and search."""

    trees: dict[str, dict[str, str]] = field(default_factory=dict)
    default_branch: str = "master"
    reads: list[RecordedRead] = field(default_factory=list)
    searches: list[RecordedSearch] = field(default_factory=list)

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
