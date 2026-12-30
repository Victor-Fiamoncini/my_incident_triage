"""The text of the Issue or Pull Request an approved Decision opens, sanitized immediately before publishing."""

import re

from pydantic import BaseModel, ConfigDict

from .critic import CriticReview
from .incident import InvestigationResult
from .sanitizer import contains_secret, scrub

MAX_TITLE_LENGTH = 256
"""GitHub refuses longer Issue and Pull Request titles."""


class ActionText(BaseModel):
    """The title and body of an Issue or a Pull Request."""

    model_config = ConfigDict(frozen=True)

    title: str
    body: str

    @property
    def needs_masking(self) -> bool:
        """Whether publish-time sanitization would mask anything in it."""
        return contains_secret(self.title) or contains_secret(self.body)

    def sanitized(self) -> ActionText:
        """The text with every secret and piece of PII the sanitizer recognizes masked: the only form published.

        The title is cut to GitHub's limit only afterwards: a secret cut short may no longer be recognized.
        """
        return ActionText(title=_cut(scrub(self.title)), body=scrub(self.body))


def issue_text(result: InvestigationResult) -> ActionText:
    """A detailed technical Issue: summary, Severity, root cause, explanation, confidence, Critic notes, diff and
    suggested test."""
    patch = result.proposal.proposed_fix.patch
    if patch.unified_diff is not None:
        diff = _fenced(patch.unified_diff, "diff")
    else:
        diff = f"No applicable patch:\n\n{_listed(patch.problems)}"
    return _action_text(
        result, [*_diagnosis(result), f"## Diff\n\n{diff}", _suggested_test(result, "included in the diff above")]
    )


def pull_request_text(result: InvestigationResult) -> ActionText:
    """The same diagnosis for a Pull Request, whose own changes show the diff; the suggested test is in the body only
    when it was not committed."""
    return _action_text(result, [*_diagnosis(result), _suggested_test(result, "included in this Pull Request")])


def _action_text(result: InvestigationResult, sections: list[str]) -> ActionText:
    footer = f"_Opened by incident-triage for Incident {result.incident_id} after the maintainer approved it._"
    title = " ".join(f"Incident {result.incident_id}: {result.summary}".split())
    return ActionText(title=title, body="\n\n".join([*sections, footer]))


def _diagnosis(result: InvestigationResult) -> list[str]:
    fix = result.proposal.proposed_fix
    return [
        result.summary,
        f"**Severity:** {result.severity} · **Confidence:** {fix.confidence_score:.2f}",
        f"## Root cause\n\n{fix.root_cause}",
        f"## Explanation\n\n{fix.explanation}",
        f"## Critic\n\n{_critic_notes(result.proposal.critic_review)}",
    ]


def _critic_notes(review: CriticReview) -> str:
    if not review.approved_by_critic:
        return f"Rejected by the Critic:\n\n{_listed(review.issues)}"
    if review.issues:
        return f"Approved by the Critic, with notes:\n\n{_listed(review.issues)}"
    return "Approved by the Critic."


def _suggested_test(result: InvestigationResult, where_in_patch: str) -> str:
    fix = result.proposal.proposed_fix
    test = fix.suggested_test
    text = f"`{test.path}`, {where_in_patch}." if fix.test_in_patch else f"`{test.path}`\n\n{_fenced(test.code)}"
    return f"## Suggested test\n\n{text}"


def _listed(items: list[str]) -> str:
    return "\n".join(f"- {item}" for item in items)


def _cut(title: str) -> str:
    return title if len(title) <= MAX_TITLE_LENGTH else title[: MAX_TITLE_LENGTH - 1] + "…"


def _fenced(text: str, language: str = "") -> str:
    """`text` in a code fence longer than any run of backticks inside it, so model-written text cannot close it."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{language}\n{text.rstrip(chr(10))}\n{fence}"
