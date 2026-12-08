"""Asynchronous Alert intake and the persisted Incident lifecycle (primary seam: the HTTP edge)."""

import json
from pathlib import Path

import pytest

from incident_triage.incident_store import IncidentStore

from .conftest import deliver, sample_alert, serve, sign, wait_for_status
from .drill import alert, answer, host
from .fakes import FailingLanguageModel, HeldLanguageModel, SlowLanguageModel, StoreFailingOn, scripted_model


def test_signed_alert_is_accepted_and_investigated_in_the_background(tmp_path: Path) -> None:
    with serve(tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), host()) as client:
        response = deliver(client, alert())

        assert response.status_code == 202
        assert response.json() == {"incident_id": "inc-001", "status": "received", "duplicate": False}
        incident = wait_for_status(client, "inc-001", "awaiting_decision")

    proposal = incident["investigation_result"]["proposal"]
    assert proposal["proposed_fix"]["root_cause"] == "Profile.find_by returns nil for an unknown id."
    assert incident["failure_reason"] is None


def test_incident_is_investigating_while_the_investigation_runs(tmp_path: Path) -> None:
    model = HeldLanguageModel(scripted_model(proposal=answer()))

    with serve(tmp_path / "incidents.sqlite3", model, host()) as client:
        deliver(client, alert())
        incident = wait_for_status(client, "inc-001", "investigating")
        assert incident["investigation_result"] is None
        model.release()
        wait_for_status(client, "inc-001", "awaiting_decision")


def test_investigation_error_fails_the_incident_with_a_reason_that_names_no_secret(tmp_path: Path) -> None:
    secret = "ghp_aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"

    with serve(tmp_path / "incidents.sqlite3", FailingLanguageModel(f"throttled for {secret}"), host()) as client:
        deliver(client, alert())
        incident = wait_for_status(client, "inc-001", "failed")

    assert incident["failure_reason"] == "The Investigation failed with ModelUnavailable."
    assert incident["investigation_result"] is None


def test_investigation_running_past_the_timeout_fails_and_its_late_result_is_discarded(tmp_path: Path) -> None:
    database = tmp_path / "incidents.sqlite3"
    scripted = scripted_model(proposal=answer())
    model = HeldLanguageModel(scripted)

    with serve(database, model, host(), timeout_seconds=0.2) as client:
        deliver(client, alert())
        incident = wait_for_status(client, "inc-001", "failed")
        assert incident["failure_reason"] == "The Investigation did not finish within 0.2 seconds."
        model.release()
    # Leaving `serve` waited for the late Investigation to finish; a restarted service still sees it failed.

    with serve(database, scripted_model()) as client:
        incident = client.get("/incidents/inc-001").json()

    assert incident["status"] == "failed"
    assert incident["investigation_result"] is None
    assert len(scripted.prompts_for("critic_review")) == 1


def test_redelivered_alert_is_acknowledged_without_a_second_investigation(tmp_path: Path) -> None:
    model = scripted_model(proposal=answer())

    with serve(tmp_path / "incidents.sqlite3", model, host()) as client:
        deliver(client, alert())
        wait_for_status(client, "inc-001", "awaiting_decision")
        response = deliver(client, alert())

    assert response.status_code == 202
    assert response.json() == {"incident_id": "inc-001", "status": "awaiting_decision", "duplicate": True}
    assert len(model.prompts_for("triage")) == 1


def test_alert_redelivered_while_investigating_does_not_start_a_second_investigation(tmp_path: Path) -> None:
    scripted = scripted_model(proposal=answer())
    model = HeldLanguageModel(scripted)

    with serve(tmp_path / "incidents.sqlite3", model, host()) as client:
        deliver(client, alert())
        wait_for_status(client, "inc-001", "investigating")
        response = deliver(client, alert())
        model.release()
        wait_for_status(client, "inc-001", "awaiting_decision")

    assert response.json() == {"incident_id": "inc-001", "status": "investigating", "duplicate": True}
    assert len(scripted.prompts_for("triage")) == 1


def test_incident_outlives_the_process_that_received_it(tmp_path: Path) -> None:
    database = tmp_path / "incidents.sqlite3"
    with serve(database, scripted_model(proposal=answer()), host()) as client:
        deliver(client, alert())
        wait_for_status(client, "inc-001", "awaiting_decision")

    with serve(database, scripted_model()) as client:
        response = client.get("/incidents/inc-001")

    assert response.status_code == 200
    assert response.json()["status"] == "awaiting_decision"


def test_unknown_incident_is_not_found(tmp_path: Path) -> None:
    with serve(tmp_path / "incidents.sqlite3", scripted_model()) as client:
        response = client.get("/incidents/inc-404")

    assert response.status_code == 404


def test_alert_without_a_signature_is_refused_and_nothing_is_recorded(tmp_path: Path) -> None:
    model = scripted_model()

    with serve(tmp_path / "incidents.sqlite3", model, host()) as client:
        response = deliver(client, alert(), signed=False)
        stored = client.get("/incidents/inc-001")

    assert response.status_code == 401
    assert "X-Signature-256" in response.json()["detail"]
    assert stored.status_code == 404
    assert model.calls == []


def test_alert_signed_with_another_secret_is_refused(tmp_path: Path) -> None:
    body = json.dumps(alert()).encode()

    with serve(tmp_path / "incidents.sqlite3", scripted_model(), host()) as client:
        response = deliver(client, alert(), sign(body, secret="not-the-webhook-secret"))
        stored = client.get("/incidents/inc-001")

    assert response.status_code == 401
    assert stored.status_code == 404


def test_alert_changed_after_signing_is_refused(tmp_path: Path) -> None:
    signature = sign(json.dumps(alert()).encode())
    tampered = alert() | {"environment": "production"}

    with serve(tmp_path / "incidents.sqlite3", scripted_model(), host()) as client:
        response = deliver(client, tampered, signature)

    assert response.status_code == 401


@pytest.mark.parametrize("signature", ["", "sha256=", "md5=abc", "deadbeef"])
def test_malformed_signature_is_refused(tmp_path: Path, signature: str) -> None:
    with serve(tmp_path / "incidents.sqlite3", scripted_model(), host()) as client:
        response = deliver(client, alert(), signature)

    assert response.status_code == 401


def test_signed_alert_for_a_repository_outside_the_allowlist_is_refused_and_not_recorded(tmp_path: Path) -> None:
    model = scripted_model()

    with serve(tmp_path / "incidents.sqlite3", model, host()) as client:
        response = deliver(client, sample_alert(repository="someone-else/their_app"))
        stored = client.get("/incidents/inc-001")

    assert response.status_code == 403
    assert stored.status_code == 404
    assert model.calls == []


def test_malformed_signed_alert_is_refused_naming_the_field_never_its_value(tmp_path: Path) -> None:
    secret = "ghp_aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"
    malformed = sample_alert(occurred_at=f"not-a-date {secret}")
    del malformed["ref"]

    with serve(tmp_path / "incidents.sqlite3", scripted_model(), host()) as client:
        response = deliver(client, malformed)
        invalid_json = deliver(client, "{not json")

    assert response.status_code == 422
    fields = {problem["field"] for problem in response.json()["detail"]}
    assert fields == {"ref", "occurred_at"}
    assert secret not in response.text
    assert invalid_json.status_code == 422


def test_stored_incident_holds_the_sanitized_alert_only(tmp_path: Path) -> None:
    database = tmp_path / "incidents.sqlite3"
    secret = "ghp_aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"
    planted = alert()
    planted["error_message"] = f"GitHub refused the PAT {secret}"
    planted["metadata"] = {"route": "/profiles/42", "session_cookie": secret}

    with serve(database, scripted_model(proposal=answer()), host()) as client:
        deliver(client, planted)
        incident = wait_for_status(client, "inc-001", "awaiting_decision")

    assert incident["sanitized_incident"]["error_message"] == "GitHub refused the PAT [REDACTED:github_token]"
    assert incident["sanitized_incident"]["metadata"] == {"route": "/profiles/42"}
    assert secret.encode() not in database.read_bytes()


def test_incident_whose_proposal_cannot_be_stored_ends_failed(tmp_path: Path) -> None:
    def failing_on_awaiting_decision(store: IncidentStore) -> IncidentStore:
        return StoreFailingOn(store, "awaiting_decision")

    with serve(
        tmp_path / "incidents.sqlite3",
        scripted_model(proposal=answer()),
        host(),
        wrap_store=failing_on_awaiting_decision,
    ) as client:
        deliver(client, alert())
        incident = wait_for_status(client, "inc-001", "failed")

    assert incident["failure_reason"] == "The Investigation failed with StoreUnavailable."


def test_signature_matches_a_worked_example(tmp_path: Path) -> None:
    # openssl dgst -sha256 -hmac custom-webhook-test-secret -hex <<< '{"incident_id":"inc-777"}' (no trailing newline)
    signature = "sha256=c59f3c420ee7bf82d65ed46f302eab3dc6a494c12777234bbd228f1406fb4edd"

    with serve(tmp_path / "incidents.sqlite3", scripted_model()) as client:
        accepted = deliver(client, '{"incident_id":"inc-777"}', signature)
        refused = deliver(client, '{"incident_id":"inc-778"}', signature)

    assert accepted.status_code == 422  # signature accepted; the body is then refused as an incomplete Alert
    assert refused.status_code == 401


def test_alerts_beyond_the_concurrency_limit_wait_their_turn_as_received(tmp_path: Path) -> None:
    model = HeldLanguageModel(scripted_model(proposal=answer()))

    with serve(tmp_path / "incidents.sqlite3", model, host(), max_concurrent_investigations=1) as client:
        deliver(client, alert() | {"incident_id": "inc-001"})
        deliver(client, alert() | {"incident_id": "inc-002"})
        wait_for_status(client, "inc-001", "investigating")
        assert client.get("/incidents/inc-002").json()["status"] == "received"
        model.release()
        wait_for_status(client, "inc-001", "awaiting_decision")
        wait_for_status(client, "inc-002", "awaiting_decision")


def test_time_waiting_for_a_turn_does_not_count_towards_the_timeout(tmp_path: Path) -> None:
    # Each Investigation takes about 0.09 s (three model calls); the sixth waits about 0.45 s for its turn.
    model = SlowLanguageModel(scripted_model(proposal=answer()), seconds=0.03)
    incident_ids = [f"inc-{number:03}" for number in range(1, 7)]

    with serve(
        tmp_path / "incidents.sqlite3", model, host(), timeout_seconds=0.3, max_concurrent_investigations=1
    ) as client:
        for incident_id in incident_ids:
            deliver(client, alert() | {"incident_id": incident_id})
        for incident_id in incident_ids:
            wait_for_status(client, incident_id, "awaiting_decision")
