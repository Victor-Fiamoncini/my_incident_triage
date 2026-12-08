"""Command-line edge: `incident-triage triage <alert.json | ->`."""

import argparse
import sys
from pathlib import Path
from typing import TextIO

from pydantic import ValidationError

from .alert import Alert
from .code_host import CodeHost
from .code_reading import CodeSnippet
from .config import (
    ConfigurationError,
    code_host_from_environment,
    language_model_from_environment,
    target_repositories_from_environment,
)
from .diagnose import ProposedFix
from .language_model import LanguageModel
from .proposal import Action, Proposal
from .service import IncidentService, NotATargetRepository
from .target_repositories import TargetRepositories


def run(
    argv: list[str],
    *,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
    language_model: LanguageModel,
    code_host: CodeHost,
    target_repositories: TargetRepositories,
) -> int:
    parser = argparse.ArgumentParser(prog="incident-triage")
    commands = parser.add_subparsers(dest="command", required=True)
    triage_cmd = commands.add_parser("triage", help="Triage a canonical Alert given as JSON.")
    triage_cmd.add_argument("alert", help="Path to the Alert JSON file, or - for stdin.")
    args = parser.parse_args(argv)

    try:
        raw = stdin.read() if args.alert == "-" else Path(args.alert).read_text(encoding="utf-8")
    except OSError as error:
        stderr.write(f"Cannot read Alert from {args.alert}: {error.strerror}\n")
        return 2
    try:
        alert = Alert.model_validate_json(raw)
    except ValidationError as error:
        stderr.write(f"Invalid Alert:\n{describe_validation_error(error)}\n")
        return 2
    try:
        result = IncidentService(language_model, code_host, target_repositories).investigate_alert(alert)
    except NotATargetRepository as error:
        stderr.write(f"Refused: {error}\n")
        return 2
    stdout.write(f"Incident: {result.incident_id}\n")
    stdout.write(f"Severity: {result.severity}\n")
    stdout.write(f"Summary: {result.summary}\n")
    reading = result.code_reading
    _write_list(stdout, "Candidate files", reading.candidate_files)
    _write_list(stdout, "Read", [_describe_read(snippet) for snippet in reading.code_snippets])
    _write_list(stdout, "Repository context", [_describe_read(document) for document in reading.repository_context])
    _write_proposal(stdout, result.proposal)
    return 0


def _write_proposal(stdout: TextIO, proposal: Proposal) -> None:
    _write_proposed_fix(stdout, proposal.proposed_fix)
    reviews = f"{proposal.iteration_count} review{'s' if proposal.iteration_count != 1 else ''}"
    verdict = "rejected" if proposal.rejected_by_critic else "approved"
    stdout.write(f"Critic: {verdict} after {reviews}\n")
    for issue in proposal.critic_review.issues:
        stdout.write(f"  {issue}\n")
    options = proposal.action_options
    stdout.write(f"Default Action: {_ACTION_NAMES[options.default_action]}\n")
    stdout.write(f"Pull Request allowed: {'yes' if options.pull_request_allowed else 'no'}\n")


_ACTION_NAMES: dict[Action, str] = {"issue": "Issue", "pull_request": "Pull Request"}


def _write_proposed_fix(stdout: TextIO, fix: ProposedFix) -> None:
    stdout.write(f"Root cause: {fix.root_cause}\n")
    stdout.write(f"Confidence: {fix.confidence_score:.2f}\n")
    stdout.write(f"Explanation:\n{_indent(fix.explanation)}")
    test = fix.suggested_test
    if fix.test_in_patch:
        stdout.write(f"Suggested test: included in the patch as a change to {test.path}\n")
    else:
        stdout.write(f"Suggested test ({test.path}):\n{_indent(test.code)}")
        for problem in fix.test_problems:
            stdout.write(f"  kept as text: {problem}\n")
    if fix.patch.unified_diff is not None:
        stdout.write(f"Patch:\n{fix.patch.unified_diff}")
    else:
        stdout.write("Patch: none, the suggested fix cannot be applied\n")
        for problem in fix.patch.problems:
            stdout.write(f"  {problem}\n")


def _indent(text: str) -> str:
    return "".join(f"  {line}\n" for line in text.splitlines())


def _describe_read(snippet: CodeSnippet) -> str:
    if snippet.truncated_at is None:
        return snippet.path
    return f"{snippet.path} (truncated to {snippet.truncated_at} bytes)"


def _write_list(stdout: TextIO, title: str, items: list[str]) -> None:
    stdout.write(f"{title}:\n")
    for item in items or ["(none)"]:
        stdout.write(f"  {item}\n")


def describe_validation_error(error: ValidationError) -> str:
    """List what is wrong with each field, never echoing the submitted values (they may hold secrets)."""
    lines = []
    for problem in error.errors(include_input=False, include_url=False, include_context=False):
        location = ".".join(str(part) for part in problem["loc"]) or "(document)"
        lines.append(f"  - {location}: {problem['msg']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Entry point: wires the real adapters and refuses to start when they are misconfigured."""
    try:
        language_model = language_model_from_environment()
        code_host = code_host_from_environment()
        target_repositories = target_repositories_from_environment()
    except ConfigurationError as error:
        sys.stderr.write(f"Refusing to start: {error}\n")
        return 3
    return run(
        sys.argv[1:] if argv is None else argv,
        stdin=sys.stdin,
        stdout=sys.stdout,
        stderr=sys.stderr,
        language_model=language_model,
        code_host=code_host,
        target_repositories=target_repositories,
    )
