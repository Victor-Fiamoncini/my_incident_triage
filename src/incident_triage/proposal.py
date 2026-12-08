"""The `diagnose_and_propose` node: root cause, confidence, explanation, suggested fix and test, as a Proposal."""

import json
from collections.abc import Mapping

from pydantic import BaseModel, ConfigDict, Field

from .code_reading import CodeReading, CodeSnippet
from .language_model import LanguageModel
from .patch import Patch, Replacement, build_patch
from .sanitizer import SanitizedIncident
from .triage import Severity

SYSTEM_PROMPT = (
    "You diagnose production errors in a Ruby on Rails application. Given an Incident and the files read from "
    "its repository at the Ref, find the root cause, rate your confidence between 0.0 and 1.0, explain your "
    "reasoning in plain language, and propose the smallest fix that addresses the root cause rather than masking "
    "the error. Express the fix as replacement blocks: each names a file you were shown, an `original` snippet "
    "copied exactly from it (whitespace included) that occurs exactly once in that file, and the `new` snippet "
    "replacing it. Never write a diff yourself. Also suggest a test that would have caught the error: give the "
    "path of the spec file it belongs in and the test code; when that spec file is among the files shown, also "
    "express the test as replacement blocks on it. Follow the repository's own conventions and vocabulary."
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


class Proposal(BaseModel):
    """The outcome of the Investigation so far: root cause, confidence, suggested fix and generated diff."""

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


def diagnose_and_propose(
    incident: SanitizedIncident,
    severity: Severity,
    summary: str,
    code_reading: CodeReading,
    language_model: LanguageModel,
) -> Proposal:
    answer = language_model.generate(
        task="diagnose_and_propose",
        system=SYSTEM_PROMPT,
        prompt=_prompt(incident, severity, summary, code_reading),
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
    return Proposal(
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
    parts = [f"Incident:\n{incident.model_dump_json(indent=2)}", f"Triage:\n{triage}"]
    parts += [_file_section("Repository context document", document) for document in code_reading.repository_context]
    parts += [_file_section("File", snippet) for snippet in code_reading.code_snippets]
    return "\n\n".join(parts)


def _file_section(kind: str, snippet: CodeSnippet) -> str:
    cut = "" if snippet.truncated_at is None else f" (truncated to {snippet.truncated_at} bytes)"
    content = snippet.content if snippet.content.endswith("\n") else f"{snippet.content}\n"
    return f"{kind} {snippet.path}{cut}:\n<<<\n{content}>>>"
