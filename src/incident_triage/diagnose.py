"""The `diagnose_and_propose` node: drafts the Proposal's root cause, confidence, explanation, fix and test."""

import json
from collections.abc import Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field

from .code_reading import CodeReading, CodeSnippet, code_reading_sections
from .language_model import LanguageModel
from .patch import Patch, Replacement, build_patch
from .sanitizer import SanitizedIncident, incident_section, scrub
from .triage import Severity

SYSTEM_PROMPT = (
    "You diagnose production errors in a Ruby on Rails application. Given an Incident and the files read from "
    "its repository at the Ref, find the root cause, rate your confidence between 0.0 and 1.0, explain your "
    "reasoning in plain language, and propose the smallest fix that addresses the root cause rather than masking "
    "the error. Express the fix as replacement blocks: each names a file you were shown, an `original` snippet "
    "copied exactly from it (whitespace included) that occurs exactly once in that file, and the `new` snippet "
    "replacing it. Never write a diff yourself. Also suggest a test that would have caught the error: give the "
    "path of the spec file it belongs in and the test code; when that spec file is among the files shown, also "
    "express the test as replacement blocks on it. Follow the repository's own conventions and vocabulary. "
    "When the Critic sent back your previous fix, address each of its issues."
)


class SuggestedTest(BaseModel):
    """A test that would have caught the error, for the spec file at `path`."""

    model_config = ConfigDict(frozen=True)

    path: str
    code: str
    replacements: list[Replacement] = Field(
        default_factory=list,
        description="The test as replacement blocks on the spec file at `path`, only when that file was shown.",
    )

    def is_change_to(self, files_read: Mapping[str, CodeSnippet]) -> bool:
        """Whether the test is expressed as replacement blocks on its spec file, and that file was read."""
        return (
            self.path in files_read
            and bool(self.replacements)
            and all(block.path == self.path for block in self.replacements)
        )


class ProposalAnswer(BaseModel):
    """What the model answers for the `diagnose_and_propose` node."""

    root_cause: str = Field(min_length=1)
    confidence_score: float = Field(ge=0.0, le=1.0)
    explanation: str = Field(min_length=1)
    replacements: list[Replacement]
    suggested_test: SuggestedTest


class ProposedFix(BaseModel):
    """What `diagnose_and_propose` drafts for the Critic to review: root cause, confidence, fix and generated diff."""

    model_config = ConfigDict(frozen=True)

    root_cause: str
    confidence_score: float
    explanation: str
    replacements: list[Replacement]
    suggested_test: SuggestedTest
    test_in_patch: bool
    """Whether the suggested test is part of the patch (as a change to its spec file) rather than kept as text."""
    test_problems: list[str]
    """Why a test expressed as a change to its spec file was kept as text instead."""
    patch: Patch
    """The diff generated from the fix's replacement blocks (and the test's, when they apply too); it has none when
    any block of the fix cannot be applied."""

    def has_patch(self) -> bool:
        return self.patch.unified_diff is not None

    def replacements_in_patch(self) -> list[Replacement]:
        """The blocks the patch was generated from: the fix's, and the test's when it is part of the patch."""
        return [*self.replacements, *(self.suggested_test.replacements if self.test_in_patch else [])]

    def describe(self) -> str:
        """The fix as text for a model prompt: what was proposed, and the diff or why there is none."""
        lines = [
            f"Root cause: {self.root_cause}",
            f"Confidence: {self.confidence_score:.2f}",
            f"Explanation: {self.explanation}",
        ]
        if self.has_patch():
            lines.append(f"Patch:\n{self.patch.unified_diff}")
        else:
            lines.append("Patch: none, the replacement blocks cannot be applied:")
            lines += [f"  {problem}" for problem in self.patch.problems]
        if not self.test_in_patch:
            lines.append(f"Suggested test ({self.suggested_test.path}):\n{self.suggested_test.code}")
        return "\n".join(lines)

    def model_written_text(self) -> list[tuple[str, str]]:
        """Every piece of text the model wrote, named, as opposed to what it copied from the files read."""
        blocks = [*self.replacements, *self.suggested_test.replacements]
        return [
            ("root cause", self.root_cause),
            ("explanation", self.explanation),
            ("suggested test", self.suggested_test.code),
            *((f"replacement for {block.path}", block.new) for block in blocks),
        ]


def diagnose_and_propose(
    incident: SanitizedIncident,
    severity: Severity,
    summary: str,
    code_reading: CodeReading,
    language_model: LanguageModel,
    *,
    previous_fix: ProposedFix | None = None,
    critic_issues: Sequence[str] = (),
) -> ProposedFix:
    """Draft a fix; when the Critic sent back an earlier one, the prompt carries it and the Critic's issues."""
    prompt = _prompt(incident, severity, summary, code_reading)
    if previous_fix is not None:
        prompt += "\n\n" + _critic_feedback(previous_fix, critic_issues)
    answer = language_model.generate(
        task="diagnose_and_propose",
        system=SYSTEM_PROMPT,
        prompt=prompt,
        output=ProposalAnswer,
    )
    files_read = {snippet.path: snippet for snippet in code_reading.code_snippets}
    test = answer.suggested_test
    patch = build_patch(answer.replacements, files_read)
    test_in_patch, test_problems = False, []
    if patch.unified_diff is not None and test.is_change_to(files_read):
        with_test = build_patch([*answer.replacements, *test.replacements], files_read)
        if with_test.unified_diff is not None:
            patch, test_in_patch = with_test, True
        else:
            test_problems = with_test.problems
    return ProposedFix(
        root_cause=answer.root_cause,
        confidence_score=answer.confidence_score,
        explanation=answer.explanation,
        replacements=answer.replacements,
        suggested_test=test,
        test_in_patch=test_in_patch,
        test_problems=test_problems,
        patch=patch,
    )


def _prompt(incident: SanitizedIncident, severity: Severity, summary: str, code_reading: CodeReading) -> str:
    triage = json.dumps({"severity": severity, "summary": summary}, indent=2)
    parts = [incident_section(incident), f"Triage:\n{triage}"]
    return "\n\n".join([*parts, *code_reading_sections(code_reading)])


def _critic_feedback(previous_fix: ProposedFix, issues: Sequence[str]) -> str:
    """The earlier fix and the Critic's issues, scrubbed: a fix sent back may hold a secret the model wrote."""
    listed = "".join(f"- {issue}\n" for issue in issues) or "- (none given)\n"
    return scrub(f"The Critic sent back your previous fix:\n{previous_fix.describe()}\n\nIssues:\n{listed}")
