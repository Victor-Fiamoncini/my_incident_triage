"""The minimal decision page: everything needed to decide on a Proposal, and the three ways to decide.

Every value shown comes from a model or an Alert, so all of it is escaped.
"""

from html import escape

from .decision import Decision
from .incident import InvestigationResult
from .proposal import Action

ACTION_LABELS: dict[Action, str] = {"pull_request": "Open Pull Request", "issue": "Open Issue"}

STYLE = (
    "body{font-family:system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;line-height:1.5}"
    "pre{background:#f4f4f4;padding:1rem;overflow-x:auto}"
    "form{display:inline-block;margin-right:.5rem}"
    "button{font-size:1rem;padding:.5rem 1rem}button.default{font-weight:bold}"
)


def render_decision_page(result: InvestigationResult) -> str:
    proposal = result.proposal
    fix = proposal.proposed_fix
    review = proposal.critic_review
    options = proposal.action_options
    if review.approved_by_critic:
        critic_html = "<p>Approved by the Critic.</p>"
    else:
        issues = "".join(f"<li>{escape(issue)}</li>" for issue in review.issues)
        critic_html = f"<p>Rejected by the Critic.</p><ul>{issues}</ul>"
    if fix.patch.unified_diff is not None:
        diff_html = f"<pre>{escape(fix.patch.unified_diff)}</pre>"
    else:
        problems = "".join(f"<li>{escape(problem)}</li>" for problem in fix.patch.problems)
        diff_html = f"<p>No applicable patch.</p><ul>{problems}</ul>"

    def action_button(action: Action, allowed: bool = True) -> str:
        label = ACTION_LABELS[action]
        attributes = ' class="default" autofocus' if options.default_action == action else ""
        attributes += "" if allowed else " disabled"
        return f'<button type="submit" name="action" value="{action}"{attributes}>{label}</button>'

    return (
        "<!DOCTYPE html>"
        f'<html lang="en"><head><meta charset="utf-8"><title>Decision on Incident {escape(result.incident_id)}</title>'
        f'<meta name="referrer" content="no-referrer"><style>{STYLE}</style></head><body>'
        f"<h1>Incident {escape(result.incident_id)}</h1>"
        f"<p><strong>Severity:</strong> {escape(result.severity)} &middot; "
        f"<strong>Confidence:</strong> {fix.confidence_score:.2f}</p>"
        f"<p>{escape(result.summary)}</p>"
        f"<h2>Root cause</h2><p>{escape(fix.root_cause)}</p>"
        f"<h2>Explanation</h2><p>{escape(fix.explanation)}</p>"
        f"<h2>Critic</h2>{critic_html}"
        f"<h2>Diff</h2>{diff_html}"
        "<h2>Decision</h2>"
        '<form method="post"><input type="hidden" name="decision" value="approve">'
        f"{action_button('pull_request', options.pull_request_allowed)}"
        f"{action_button('issue')}</form>"
        '<form method="post"><button type="submit" name="decision" value="reject">Reject</button></form>'
        "</body></html>"
    )


def render_decision_recorded(decision: Decision) -> str:
    outcome = (
        f"Approved: {ACTION_LABELS[decision.action]}."
        if decision.action
        else "Rejected: nothing will be written to GitHub."
    )
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Decision recorded</title>'
        f"<style>{STYLE}</style></head><body><h1>Decision recorded</h1><p>{outcome}</p></body></html>"
    )
