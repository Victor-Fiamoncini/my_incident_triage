"""The `critic_review` node: approves a Proposal or sends the work back to investigate or diagnose."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .code_reading import CodeReading, code_reading_sections
from .diagnose import ProposedFix
from .language_model import LanguageModel
from .sanitizer import SanitizedIncident, contains_secret, incident_section

type CriticNext = Literal["investigate", "diagnose"]

SYSTEM_PROMPT = (
    "You are the Critic: you review a proposed fix for a production error in a Ruby on Rails application before "
    "a human sees it. Check whether the fix addresses the root cause or only masks the error (rescuing, "
    "silencing, returning early without explaining why), whether it touches sensitive code (authentication, "
    "billing, database migrations), and whether it is likely to cause a regression. Approve it only when none of "
    "these is a concern. Otherwise list each issue in plain language and say where the work should go back to: "
    "`investigate` when the root cause cannot be settled without files that were not read (name them in "
    "`missing_files`, as repository paths), or `diagnose` when the reasoning or the fix itself is flawed."
)


class CriticReview(BaseModel):
    """The Critic's verdict on one fix; also what the model answers for the `critic_review` node."""

    model_config = ConfigDict(frozen=True)

    approved_by_critic: bool
    issues: list[str]
    next: CriticNext = Field(default="diagnose", description="Where the work goes back to when not approved.")
    missing_files: list[str] = Field(
        default_factory=list,
        description="Repository paths to read when the work goes back to `investigate`.",
    )


def critic_review(
    incident: SanitizedIncident,
    summary: str,
    code_reading: CodeReading,
    proposed_fix: ProposedFix,
    language_model: LanguageModel,
) -> CriticReview:
    """Review the fix. One holding a secret goes back to diagnose by the sanitizer's rules, unseen by the model."""
    leaks = [name for name, text in proposed_fix.model_written_text() if contains_secret(text)]
    if leaks:
        return CriticReview(
            approved_by_critic=False,
            issues=[f"{name}: contains text the sanitizer recognizes as a secret or personal data" for name in leaks],
            next="diagnose",
        )
    return language_model.generate(
        task="critic_review",
        system=SYSTEM_PROMPT,
        prompt=_prompt(incident, summary, code_reading, proposed_fix),
        output=CriticReview,
    )


def _prompt(incident: SanitizedIncident, summary: str, code_reading: CodeReading, fix: ProposedFix) -> str:
    parts = [incident_section(incident), f"Triage summary: {summary}", *code_reading_sections(code_reading)]
    return "\n\n".join([*parts, f"Proposed fix:\n{fix.describe()}"])
