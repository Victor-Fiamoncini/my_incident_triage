"""Command-line edge: `incident-triage triage <alert.json | ->`."""

import argparse
import sys
from pathlib import Path
from typing import TextIO

from pydantic import ValidationError

from .alert import Alert
from .config import ConfigurationError, language_model_from_environment
from .language_model import LanguageModel
from .service import IncidentService


def run(
    argv: list[str],
    *,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
    language_model: LanguageModel,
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
    result = IncidentService(language_model).triage_alert(alert)
    stdout.write(f"Incident: {result.incident_id}\n")
    stdout.write(f"Severity: {result.severity}\n")
    stdout.write(f"Summary: {result.summary}\n")
    return 0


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
    except ConfigurationError as error:
        sys.stderr.write(f"Refusing to start: {error}\n")
        return 3
    return run(
        sys.argv[1:] if argv is None else argv,
        stdin=sys.stdin,
        stdout=sys.stdout,
        stderr=sys.stderr,
        language_model=language_model,
    )
