"""The Issue an approved Decision with `action: issue` opens: its text, sanitized immediately before publishing."""

import re

from pydantic import BaseModel, ConfigDict

from .incident import InvestigationResult
from .sanitizer import contains_secret, scrub

MAX_TITLE_LENGTH = 256
"""GitHub refuses longer Issue titles."""


class IssueText(BaseModel):
    """The title and body of an Issue."""

    model_config = ConfigDict(frozen=True)

    title: str
    body: str

    @property
    def needs_masking(self) -> bool:
        """Whether publish-time sanitization would mask anything in it."""
        return contains_secret(self.title) or contains_secret(self.body)

    def sanitized(self) -> IssueText:
        """The text with every secret and piece of PII the sanitizer recognizes masked: the only form published.

        The title is cut to GitHub's limit only afterwards: a secret cut short may no longer be recognized.
        """
        return IssueText(title=_cut(scrub(self.title)), body=scrub(self.body))


def issue_text(result: InvestigationResult) -> IssueText:
    """A detailed technical Issue: summary, Severity, root cause, explanation, confidence, Critic notes, diff and
    suggested test."""
    fix = result.proposal.proposed_fix
    review = result.proposal.critic_review
    if review.approved_by_critic:
        critic = "Approved by the Critic."
    else:
        critic = "Rejected by the Critic:\n\n" + "\n".join(f"- {issue}" for issue in review.issues)
    if fix.patch.unified_diff is not None:
        diff = _fenced(fix.patch.unified_diff, "diff")
    else:
        diff = "No applicable patch:\n\n" + "\n".join(f"- {problem}" for problem in fix.patch.problems)
    test = fix.suggested_test
    if fix.test_in_patch:
        suggested_test = f"`{test.path}`, included in the diff above."
    else:
        suggested_test = f"`{test.path}`\n\n{_fenced(test.code)}"
    sections = [
        result.summary,
        f"**Severity:** {result.severity} · **Confidence:** {fix.confidence_score:.2f}",
        f"## Root cause\n\n{fix.root_cause}",
        f"## Explanation\n\n{fix.explanation}",
        f"## Critic\n\n{critic}",
        f"## Diff\n\n{diff}",
        f"## Suggested test\n\n{suggested_test}",
        f"_Opened by incident-triage for Incident {result.incident_id} after the maintainer approved it._",
    ]
    title = " ".join(f"Incident {result.incident_id}: {result.summary}".split())
    return IssueText(title=title, body="\n\n".join(sections))


def _cut(title: str) -> str:
    return title if len(title) <= MAX_TITLE_LENGTH else title[: MAX_TITLE_LENGTH - 1] + "…"


def _fenced(text: str, language: str = "") -> str:
    """`text` in a code fence longer than any run of backticks inside it, so model-written text cannot close it."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{language}\n{text.rstrip(chr(10))}\n{fence}"
