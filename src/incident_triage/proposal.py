"""The `diagnose_and_propose` node: root cause, confidence, explanation, suggested fix and test, as a Proposal."""

import json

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
    patch: Patch
    """The diff generated from every replacement block; it has none when any block cannot be applied."""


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
    test_in_patch = (
        test.path in files_read
        and bool(test.replacements)
        and all(block.path == test.path for block in test.replacements)
    )
    return Proposal(
        root_cause=answer.root_cause,
        confidence_score=answer.confidence_score,
        explanation=answer.explanation,
        replacements=answer.replacements,
        suggested_test=test,
        test_in_patch=test_in_patch,
        patch=build_patch([*answer.replacements, *(test.replacements if test_in_patch else [])], files_read),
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
