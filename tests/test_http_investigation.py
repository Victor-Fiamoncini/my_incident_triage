"""The synchronous HTTP Investigation endpoint (primary seam: the HTTP edge)."""

from pathlib import Path

from incident_triage.critic import CriticReview
from incident_triage.triage import TriageAssessment

from .conftest import PostAlert, sample_alert
from .fakes import InMemoryCodeHost, scripted_model
from .test_cli_proposal import CONTROLLER, CONTROLLER_SOURCE, alert, answer, applied, host


def test_alert_is_investigated_and_the_result_returned_as_json(post_alert: PostAlert) -> None:
    model = scripted_model(
        TriageAssessment(severity="high", summary="Profile page crashes for missing profiles"),
        critic=CriticReview(approved_by_critic=False, issues=["The fix masks the error"]),
    )

    response = post_alert(sample_alert(), model)

    assert response.status_code == 200
    body = response.json()
    assert body["incident_id"] == "inc-001"
    assert body["severity"] == "high"
    assert body["summary"] == "Profile page crashes for missing profiles"
    assert body["proposal"]["rejected_by_critic"] is True
    assert body["proposal"]["critic_review"]["issues"] == ["The fix masks the error"]
    assert body["proposal"]["action_options"] == {"default_action": "issue", "pull_request_allowed": False}


def test_result_carries_the_root_cause_and_a_diff_that_applies(post_alert: PostAlert, tmp_path: Path) -> None:
    response = post_alert(alert(), scripted_model(proposal=answer()), code_host=host())

    assert response.status_code == 200
    fix = response.json()["proposal"]["proposed_fix"]
    assert fix["root_cause"] == "Profile.find_by returns nil for an unknown id."
    assert fix["confidence_score"] == 0.8
    patched = applied("Patch:\n" + fix["patch"]["unified_diff"], {CONTROLLER: CONTROLLER_SOURCE}, tmp_path)
    assert patched[CONTROLLER] == (
        "class ProfilesController < ApplicationController\n"
        "  def show\n"
        "    @profile = Profile.find(params[:id])\n"
        "    render :show\n"
        "  end\n"
        "end\n"
    )


def test_alert_for_a_repository_outside_the_allowlist_is_refused_before_any_lookup(post_alert: PostAlert) -> None:
    model = scripted_model()
    code_host = InMemoryCodeHost(trees={"drill/nil-profile": {"app/models/profile.rb": "class Profile\nend\n"}})

    response = post_alert(sample_alert(repository="someone-else/their_app"), model, code_host=code_host)

    assert response.status_code == 403
    assert "not a Target Repository" in response.json()["detail"]
    assert model.calls == []
    assert code_host.reads == []


def test_allowlist_ignores_letter_case_like_github_does(post_alert: PostAlert) -> None:
    response = post_alert(sample_alert(repository="victor-fiamoncini/My_Linktree"), scripted_model())

    assert response.status_code == 200


def test_alert_without_ref_is_refused_naming_the_field(post_alert: PostAlert) -> None:
    alert = sample_alert()
    del alert["ref"]
    model = scripted_model()

    response = post_alert(alert, model)

    assert response.status_code == 422
    assert response.json() == {"detail": [{"field": "ref", "problem": "Field required"}]}
    assert model.calls == []


def test_frame_problems_name_the_nested_field(post_alert: PostAlert) -> None:
    response = post_alert(sample_alert(frames=[{"function": "show", "lineno": 3}]), scripted_model())

    assert response.status_code == 422
    assert {"field": "frames.0.filename", "problem": "Field required"} in response.json()["detail"]


def test_invalid_json_is_refused(post_alert: PostAlert) -> None:
    response = post_alert("{not json", scripted_model())

    assert response.status_code == 422
    assert response.json()["detail"][0]["problem"].startswith("JSON decode error")


def test_refusal_never_echoes_submitted_values(post_alert: PostAlert) -> None:
    secret = "ghp_aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"

    response = post_alert(sample_alert(occurred_at=f"not-a-date {secret}", source=secret), scripted_model())

    assert response.status_code == 422
    assert secret not in response.text
