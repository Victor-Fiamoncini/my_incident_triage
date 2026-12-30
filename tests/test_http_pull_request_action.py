"""The Pull Request Action: an approved Decision with `action: pull_request` commits the patch on an isolated branch
and opens a sanitized Pull Request against the Ref (primary seam: the HTTP edge)."""

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from incident_triage.code_host import PullRequest
from incident_triage.critic import CriticReview
from incident_triage.diagnose import SuggestedTest
from incident_triage.patch import Replacement
from incident_triage.triage import TriageAssessment

from .conftest import PUBLIC_URL, TARGET_REPOSITORY, deliver, serve, wait_for_status
from .drill import CONTROLLER, CONTROLLER_SOURCE, DRILL_REF, SPEC, SPEC_SOURCE, alert, answer, host
from .fakes import InMemoryCodeHost, RecordingNotifier, scripted_model

SUMMARY = "ProfilesController#show calls name on a nil profile."
GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
BRANCH = "fix/incident-inc-001"
FIXED_CONTROLLER = (
    "class ProfilesController < ApplicationController\n"
    "  def show\n"
    "    @profile = Profile.find(params[:id])\n"
    "    render :show\n"
    "  end\n"
    "end\n"
)


def await_decision(client: TestClient, notifier: RecordingNotifier, delivered: dict[str, object] | None = None) -> str:
    """Deliver an Alert (the Drill's by default), wait for its Proposal and return the decision link's path."""
    deliver(client, delivered if delivered is not None else alert())
    wait_for_status(client, "inc-001", "awaiting_decision")
    return notifier.notifications[-1].decision_url.removeprefix(PUBLIC_URL)


def approve_pull_request(client: TestClient, path: str) -> None:
    response = client.post(path, data={"decision": "approve", "action": "pull_request"})
    assert response.status_code == 200


def test_an_approved_pull_request_decision_opens_it_against_the_ref_and_completes_the_incident(tmp_path: Path) -> None:
    notifier, code_host = RecordingNotifier(), host()
    model = scripted_model(triage=TriageAssessment(severity="medium", summary=SUMMARY), proposal=answer())

    with serve(tmp_path / "incidents.sqlite3", model, code_host, notifier=notifier) as client:
        approve_pull_request(client, await_decision(client, notifier))
        incident = wait_for_status(client, "inc-001", "completed")

    [pull_request] = code_host.pull_requests
    assert pull_request.repository == TARGET_REPOSITORY
    assert pull_request.base == "drill/nil-profile"
    assert pull_request.branch == BRANCH
    assert pull_request.title == f"Incident inc-001: {SUMMARY}"
    for expected in (
        SUMMARY,
        "**Severity:** medium",
        "**Confidence:** 0.80",
        "## Root cause\n\nProfile.find_by returns nil for an unknown id.",
        "## Explanation\n\nThe view calls display_name on a nil profile.",
        "## Critic\n\nApproved by the Critic.",
        "## Suggested test\n\n`spec/requests/profiles_spec.rb`",
        'it "returns 404 for an unknown profile"',
    ):
        assert expected in pull_request.body
    [commit] = code_host.commits
    assert commit.branch == BRANCH
    assert commit.files == {CONTROLLER: FIXED_CONTROLLER}
    assert code_host.trees[DRILL_REF] == {CONTROLLER: CONTROLLER_SOURCE}
    assert code_host.labels == {1: ["incident-drill"]}
    # Exactly these writes: nothing merges, and nothing is written to the Ref itself.
    assert code_host.writes == ["create_branch", "commit_files", "open_pull_request", "add_label"]
    assert incident["github_output"] == pull_request.url
    assert incident["masked_at_publish"] is False


def test_the_suggested_test_is_committed_when_it_is_a_change_to_a_spec_file_that_was_read(tmp_path: Path) -> None:
    notifier, code_host = RecordingNotifier(), host({CONTROLLER: CONTROLLER_SOURCE, SPEC: SPEC_SOURCE})
    code = '  it "returns 404 for an unknown profile"\n'
    test = SuggestedTest(
        path=SPEC, code=code, replacements=[Replacement(path=SPEC, original="end\n", new=f"{code}end\n")]
    )
    model = scripted_model(proposal=answer(suggested_test=test))

    with serve(tmp_path / "incidents.sqlite3", model, code_host, notifier=notifier) as client:
        approve_pull_request(client, await_decision(client, notifier, alert(CONTROLLER, SPEC)))
        wait_for_status(client, "inc-001", "completed")

    [commit] = code_host.commits
    assert commit.files == {
        CONTROLLER: FIXED_CONTROLLER,
        SPEC: 'RSpec.describe "Profiles" do\n  it "returns 404 for an unknown profile"\nend\n',
    }
    [pull_request] = code_host.pull_requests
    assert "`spec/requests/profiles_spec.rb`, included in this Pull Request." in pull_request.body
    assert "returns 404" not in pull_request.body


def test_a_pull_request_for_another_ref_targets_it_without_the_drill_label(tmp_path: Path) -> None:
    notifier, code_host = RecordingNotifier(), InMemoryCodeHost(trees={"master": {CONTROLLER: CONTROLLER_SOURCE}})

    with serve(
        tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), code_host, notifier=notifier
    ) as client:
        approve_pull_request(client, await_decision(client, notifier, alert() | {"ref": "master"}))
        wait_for_status(client, "inc-001", "completed")

    [pull_request] = code_host.pull_requests
    assert pull_request.base == "master"
    assert code_host.labels == {}


def test_secrets_are_masked_in_the_pull_request_and_the_commit_message_and_critic_notes_are_kept(
    tmp_path: Path,
) -> None:
    notifier, code_host = RecordingNotifier(), host()
    model = scripted_model(
        triage=TriageAssessment(severity="high", summary=f"{SUMMARY} Reported by jane.doe@example.com."),
        proposal=answer(),
        critic=CriticReview(approved_by_critic=True, issues=["Ask bob@example.com about the 404 page."]),
    )

    with serve(tmp_path / "incidents.sqlite3", model, code_host, notifier=notifier) as client:
        approve_pull_request(client, await_decision(client, notifier))
        incident = wait_for_status(client, "inc-001", "completed")

    [pull_request], [commit] = code_host.pull_requests, code_host.commits
    masked_title = f"Incident inc-001: {SUMMARY} Reported by [REDACTED:email]."
    assert pull_request.title == masked_title
    assert commit.message == masked_title
    assert "- Ask [REDACTED:email] about the 404 page." in pull_request.body
    assert "@example.com" not in pull_request.body
    assert incident["masked_at_publish"] is True


def test_changes_pushed_to_the_ref_while_awaiting_the_decision_are_kept(tmp_path: Path) -> None:
    notifier, code_host = RecordingNotifier(), host()

    with serve(
        tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), code_host, notifier=notifier
    ) as client:
        path = await_decision(client, notifier)
        code_host.trees[DRILL_REF][CONTROLLER] = f"# frozen_string_literal: true\n\n{CONTROLLER_SOURCE}"
        approve_pull_request(client, path)
        wait_for_status(client, "inc-001", "completed")

    [commit] = code_host.commits
    assert commit.files == {CONTROLLER: f"# frozen_string_literal: true\n\n{FIXED_CONTROLLER}"}


def failed_action(database: Path, code_host: InMemoryCodeHost, before_decision: dict[str, Any]) -> dict[str, Any]:
    """The Incident after an approved Pull Request failed on trees changed to `before_decision` since its Proposal."""
    notifier = RecordingNotifier()
    with serve(database, scripted_model(proposal=answer()), code_host, notifier=notifier) as client:
        path = await_decision(client, notifier)
        code_host.trees = before_decision
        approve_pull_request(client, path)
        incident = wait_for_status(client, "inc-001", "failed")
    [failure] = notifier.failures
    assert failure.incident_id == "inc-001"
    assert failure.failure_reason == incident["failure_reason"]
    return incident


def test_an_existing_branch_fails_the_incident_and_is_left_alone(tmp_path: Path) -> None:
    code_host = host()
    trees = {DRILL_REF: {CONTROLLER: CONTROLLER_SOURCE}, BRANCH: {"README.md": "mine\n"}}

    incident = failed_action(tmp_path / "incidents.sqlite3", code_host, trees)

    assert incident["failure_reason"] == "The Pull Request could not be opened: BranchAlreadyExists."
    assert incident["github_output"] is None
    assert code_host.writes == ["create_branch"]
    assert code_host.trees[BRANCH] == {"README.md": "mine\n"}


def test_a_deleted_ref_fails_the_incident(tmp_path: Path) -> None:
    code_host = host()

    incident = failed_action(tmp_path / "incidents.sqlite3", code_host, {"master": {}})

    assert incident["failure_reason"] == "The Pull Request could not be opened: RefNotFound."
    assert code_host.writes == ["create_branch"]


def test_a_patch_that_no_longer_applies_at_the_ref_fails_the_incident_without_committing(tmp_path: Path) -> None:
    code_host = host()

    incident = failed_action(tmp_path / "incidents.sqlite3", code_host, {DRILL_REF: {CONTROLLER: FIXED_CONTROLLER}})

    assert incident["failure_reason"] == "The Pull Request could not be opened: PatchNotApplicable."
    assert code_host.commits == []
    assert code_host.pull_requests == []


def test_an_insertion_already_made_at_the_ref_is_not_made_twice(tmp_path: Path) -> None:
    notifier, code_host = RecordingNotifier(), host()
    line = "    render :show\n"
    fix = Replacement(path=CONTROLLER, original=line, new=f"    return head(:not_found) unless @profile\n{line}")

    with serve(
        tmp_path / "incidents.sqlite3", scripted_model(proposal=answer([fix])), code_host, notifier=notifier
    ) as client:
        path = await_decision(client, notifier)
        code_host.trees[DRILL_REF][CONTROLLER] = CONTROLLER_SOURCE.replace(line, fix.new)
        approve_pull_request(client, path)
        incident = wait_for_status(client, "inc-001", "failed")

    assert incident["failure_reason"] == "The Pull Request could not be opened: PatchNotApplicable."
    assert code_host.commits == []


class LabelsRefused(Exception):
    pass


class CodeHostRefusingLabels(InMemoryCodeHost):
    def add_label(self, repository: str, pull_request: PullRequest, label: str) -> None:
        raise LabelsRefused(f"403; Authorization: Bearer {GITHUB_TOKEN}")


def test_a_pull_request_that_could_not_be_labelled_is_still_recorded_on_the_failed_incident(tmp_path: Path) -> None:
    code_host = CodeHostRefusingLabels(trees=host().trees)

    incident = failed_action(tmp_path / "incidents.sqlite3", code_host, host().trees)

    [pull_request] = code_host.pull_requests
    assert incident["github_output"] == pull_request.url
    assert incident["failure_reason"] == (
        f"The Pull Request {pull_request.url} was opened, but could not be labelled incident-drill: LabelsRefused."
    )


def test_a_file_that_is_not_utf8_gets_no_patch_so_its_bytes_are_never_rewritten(tmp_path: Path) -> None:
    # `read_file` replaces undecodable bytes with U+FFFD; committing that text back would corrupt the file.
    notifier, code_host = RecordingNotifier(), host({CONTROLLER: f"# caf\ufffd\n{CONTROLLER_SOURCE}"})

    with serve(
        tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), code_host, notifier=notifier
    ) as client:
        path = await_decision(client, notifier)
        response = client.post(path, data={"decision": "approve", "action": "pull_request"})

    assert response.status_code == 422
    assert code_host.writes == []
