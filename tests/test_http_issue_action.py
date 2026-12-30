"""The Issue Action: an approved Decision with `action: issue` opens a sanitized Issue (primary seam: the HTTP edge)."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from incident_triage.patch import Replacement
from incident_triage.triage import TriageAssessment

from .conftest import PUBLIC_URL, TARGET_REPOSITORY, deliver, serve, wait_for_status
from .drill import CONTROLLER, CONTROLLER_SOURCE, alert, answer, applied, host
from .fakes import InMemoryCodeHost, RecordingNotifier, scripted_model

GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
EMAIL = "jane.doe@example.com"

SUMMARY = "ProfilesController#show calls name on a nil profile."


def approve_issue(client: TestClient, notifier: RecordingNotifier) -> None:
    """Deliver the Drill Alert, wait for its Proposal and approve it as an Issue."""
    deliver(client, alert())
    wait_for_status(client, "inc-001", "awaiting_decision")
    path = notifier.notifications[-1].decision_url.removeprefix(PUBLIC_URL)
    response = client.post(path, data={"decision": "approve", "action": "issue"})
    assert response.status_code == 200


def test_an_approved_issue_decision_opens_a_detailed_issue_and_completes_the_incident(tmp_path: Path) -> None:
    notifier, code_host = RecordingNotifier(), host()
    model = scripted_model(triage=TriageAssessment(severity="medium", summary=SUMMARY), proposal=answer())

    with serve(tmp_path / "incidents.sqlite3", model, code_host, notifier=notifier) as client:
        approve_issue(client, notifier)
        incident = wait_for_status(client, "inc-001", "completed")

    [issue] = code_host.issues
    assert issue.repository == TARGET_REPOSITORY
    assert issue.title == f"Incident inc-001: {SUMMARY}"
    for expected in (
        SUMMARY,
        "**Severity:** medium",
        "**Confidence:** 0.80",
        "## Root cause\n\nProfile.find_by returns nil for an unknown id.",
        "## Explanation\n\nThe view calls display_name on a nil profile.",
        "## Critic\n\nApproved by the Critic.",
        "-    @profile = Profile.find_by(id: params[:id])\n+    @profile = Profile.find(params[:id])",
        "## Suggested test\n\n`spec/requests/profiles_spec.rb`",
        'it "returns 404 for an unknown profile"',
    ):
        assert expected in issue.body
    assert incident["github_output"] == issue.url
    assert incident["masked_at_publish"] is False


def test_a_secret_that_slipped_into_a_proposal_is_masked_before_the_issue_is_published(tmp_path: Path) -> None:
    notifier, code_host = RecordingNotifier(), host()
    # The Critic catches the token on its own and sends the fix back until MAX_ITERATIONS: the Proposal keeps it and
    # is limited to an Issue. The triage summary is never checked by the Critic at all.
    leaky = answer().model_copy(update={"explanation": f"The deploy used {GITHUB_TOKEN} to fetch the profile."})
    model = scripted_model(
        triage=TriageAssessment(severity="high", summary=f"{SUMMARY} Reported by {EMAIL}."), proposal=leaky
    )

    with serve(tmp_path / "incidents.sqlite3", model, code_host, notifier=notifier) as client:
        approve_issue(client, notifier)
        incident = wait_for_status(client, "inc-001", "completed")

    [issue] = code_host.issues
    for secret in (GITHUB_TOKEN, EMAIL):
        assert secret not in issue.title
        assert secret not in issue.body
    assert "The deploy used [REDACTED:github_token] to fetch the profile." in issue.body
    assert issue.title == f"Incident inc-001: {SUMMARY} Reported by [REDACTED:email]."
    assert incident["masked_at_publish"] is True


class IssuesDisabled(Exception):
    pass


class CodeHostRefusingIssues(InMemoryCodeHost):
    """Reads like the Drill host; every Issue is refused, with a message holding the token it was sent with."""

    attempts: int = 0

    def open_issue(self, repository: str, title: str, body: str) -> str:
        self.attempts += 1
        raise IssuesDisabled(f"410 Issues are disabled; Authorization: Bearer {GITHUB_TOKEN}")


def test_a_failed_action_marks_the_incident_failed_and_notifies_without_retrying(tmp_path: Path) -> None:
    notifier, code_host = RecordingNotifier(), CodeHostRefusingIssues(trees=host().trees)

    with serve(tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), code_host, notifier=notifier) as c:
        approve_issue(c, notifier)
        incident = wait_for_status(c, "inc-001", "failed")

    assert code_host.attempts == 1
    assert incident["github_output"] is None
    assert incident["failure_reason"] == "The Issue could not be opened: IssuesDisabled."
    [failure] = notifier.failures
    assert failure.incident_id == "inc-001"
    assert failure.failure_reason == incident["failure_reason"]
    assert GITHUB_TOKEN not in failure.model_dump_json()


def test_a_long_title_is_cut_only_after_its_secrets_are_masked(tmp_path: Path) -> None:
    notifier, code_host = RecordingNotifier(), host()
    # "Incident inc-001: " is 18 characters, so the token starts at 240 and a cut at 256 would keep only "ghp_" and 12
    # of its characters: too short for the sanitizer to recognize, and published as is.
    summary = "x" * 221 + " " + GITHUB_TOKEN
    model = scripted_model(triage=TriageAssessment(severity="low", summary=summary), proposal=answer())

    with serve(tmp_path / "incidents.sqlite3", model, code_host, notifier=notifier) as client:
        approve_issue(client, notifier)
        wait_for_status(client, "inc-001", "completed")

    [issue] = code_host.issues
    assert GITHUB_TOKEN[:16] not in issue.title
    # Masked, the title runs to 263 characters, so it is cut to GitHub's 256 after masking.
    assert issue.title == "Incident inc-001: " + "x" * 221 + " [REDACTED:githu…"
    assert len(issue.title) == 256


def test_a_diff_with_percent_encoded_text_is_published_unchanged_and_applies(tmp_path: Path) -> None:
    source = CONTROLLER_SOURCE.replace("render :show", 'redirect_to "/a%20b%2Fc%25?q=caf%E9"')
    notifier, code_host = RecordingNotifier(), host({CONTROLLER: source})
    fix = Replacement(path=CONTROLLER, original="Profile.find_by(id: params[:id])", new='Profile.at("/x%20y%2Fz")')

    with serve(
        tmp_path / "incidents.sqlite3", scripted_model(proposal=answer([fix])), code_host, notifier=notifier
    ) as client:
        approve_issue(client, notifier)
        incident = wait_for_status(client, "inc-001", "completed")

    [issue] = code_host.issues
    diff = issue.body.split("```diff\n", 1)[1].split("```", 1)[0]
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    assert applied(diff, {CONTROLLER: source}, checkout)[CONTROLLER] == (
        "class ProfilesController < ApplicationController\n"
        "  def show\n"
        '    @profile = Profile.at("/x%20y%2Fz")\n'
        '    redirect_to "/a%20b%2Fc%25?q=caf%E9"\n'
        "  end\n"
        "end\n"
    )
    assert incident["masked_at_publish"] is False


def published(database: Path, summary: str) -> tuple[str, bool]:
    """The summary as published in the Issue title, and `masked_at_publish`."""
    notifier, code_host = RecordingNotifier(), host()
    model = scripted_model(triage=TriageAssessment(severity="low", summary=summary), proposal=answer())
    with serve(database, model, code_host, notifier=notifier) as client:
        approve_issue(client, notifier)
        incident = wait_for_status(client, "inc-001", "completed")
    [issue] = code_host.issues
    return issue.title.removeprefix("Incident inc-001: "), incident["masked_at_publish"]


@pytest.mark.parametrize(
    ("summary", "expected"),
    [
        ("postgres://app:p%2FwSECRET@db/prod", "postgres://app:[REDACTED]@db/prod"),
        ("password=abc%26defSECRET", "password=[REDACTED]"),
        ("password=abc%20defSECRET", "password=[REDACTED]"),
        ("jane%2540example.com", "[REDACTED:email]"),
        ("access_token%253Dzz9QxW7pLm2Rt5Yv8Kb", "access_token%253D[REDACTED]"),
        ("a%20b?email=jane%40example.com&next=%2Fhome", "a%20b?email=[REDACTED:email]&next=%2Fhome"),
    ],
)
def test_masked_at_publish_agrees_with_what_is_masked_in_percent_encoded_text(
    tmp_path: Path, summary: str, expected: str
) -> None:
    assert published(tmp_path / "secret.sqlite3", summary) == (expected, True)
    assert published(tmp_path / "already-masked.sqlite3", expected) == (expected, False)
