"""The Decision flow: notification, decision page, approve or reject (primary seam: the HTTP edge)."""

import time
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from incident_triage.critic import CriticReview
from incident_triage.decision import DecisionTokens
from incident_triage.notifier import ActionFailedNotification, ProposalNotification
from incident_triage.triage import TriageAssessment

from .conftest import DECISION_TOKEN_SECRET, PUBLIC_URL, deliver, serve, wait_for_status
from .drill import alert, answer, host
from .fakes import InMemoryCodeHost, ManualClock, RecordingNotifier, scripted_model

SUMMARY = "ProfilesController#show calls name on a nil profile."


def test_ready_proposal_notifies_the_maintainer_with_a_decision_link(tmp_path: Path) -> None:
    notifier = RecordingNotifier()
    model = scripted_model(triage=TriageAssessment(severity="medium", summary=SUMMARY), proposal=answer())

    with serve(tmp_path / "incidents.sqlite3", model, host(), notifier=notifier) as client:
        deliver(client, alert())
        wait_for_status(client, "inc-001", "awaiting_decision")

    [notification] = notifier.notifications
    assert notification.incident_id == "inc-001"
    assert notification.summary == SUMMARY
    assert notification.severity == "medium"
    assert notification.confidence_score == 0.8
    assert notification.decision_url.startswith(f"{PUBLIC_URL}/decisions/")


def decision_path(notifier: RecordingNotifier) -> str:
    """The path of the decision link the maintainer was sent last."""
    return notifier.notifications[-1].decision_url.removeprefix(PUBLIC_URL)


def awaiting_decision(client: TestClient, notifier: RecordingNotifier) -> str:
    """Deliver the Drill Alert, wait for its Proposal and return the decision link's path."""
    deliver(client, alert())
    wait_for_status(client, "inc-001", "awaiting_decision")
    return decision_path(notifier)


def test_decision_page_shows_the_proposal_and_suggests_a_pull_request(tmp_path: Path) -> None:
    notifier = RecordingNotifier()

    with serve(tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), host(), notifier=notifier) as client:
        page = client.get(awaiting_decision(client, notifier))

    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    assert "Profile.find_by returns nil for an unknown id." in page.text
    assert "The view calls display_name on a nil profile." in page.text
    assert "Approved by the Critic" in page.text
    assert "-    @profile = Profile.find_by(id: params[:id])" in page.text
    assert "+    @profile = Profile.find(params[:id])" in page.text
    assert '<button type="submit" name="action" value="pull_request" class="default" autofocus>' in page.text
    assert '<button type="submit" name="action" value="issue">' in page.text
    assert '<button type="submit" name="decision" value="reject">' in page.text


def test_approving_as_a_pull_request_records_the_decision_and_its_action(tmp_path: Path) -> None:
    notifier = RecordingNotifier()

    with serve(tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), host(), notifier=notifier) as client:
        response = client.post(
            awaiting_decision(client, notifier), data={"decision": "approve", "action": "pull_request"}
        )
        incident = wait_for_status(client, "inc-001", "completed")

    assert response.status_code == 200
    assert "Open Pull Request" in response.text
    assert incident["decision"] == {
        "verdict": "approved",
        "action": "pull_request",
        "decided_at": "2026-12-01T09:00:00Z",
    }


def host_calls(code_host: InMemoryCodeHost) -> int:
    return len(code_host.reads) + len(code_host.searches)


def test_rejecting_ends_the_incident_without_touching_the_code_host(tmp_path: Path) -> None:
    notifier, code_host = RecordingNotifier(), host()

    with serve(tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), code_host, notifier=notifier) as c:
        path = awaiting_decision(c, notifier)
        calls_before_decision = host_calls(code_host)
        response = c.post(path, data={"decision": "reject"})
        incident = c.get("/incidents/inc-001").json()

    assert response.status_code == 200
    assert "Rejected" in response.text
    assert incident["status"] == "rejected"
    assert incident["decision"] == {"verdict": "rejected", "action": None, "decided_at": "2026-12-01T09:00:00Z"}
    assert host_calls(code_host) == calls_before_decision


def test_a_second_submission_is_refused_and_the_first_decision_stands(tmp_path: Path) -> None:
    notifier = RecordingNotifier()

    with serve(tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), host(), notifier=notifier) as c:
        path = awaiting_decision(c, notifier)
        c.post(path, data={"decision": "approve", "action": "issue"})
        second = c.post(path, data={"decision": "reject"})
        page = c.get(path)
        incident = wait_for_status(c, "inc-001", "completed")

    assert second.status_code == 409
    assert page.status_code == 409
    assert incident["decision"]["action"] == "issue"


def test_opening_the_page_decides_nothing(tmp_path: Path) -> None:
    notifier = RecordingNotifier()

    with serve(tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), host(), notifier=notifier) as c:
        path = awaiting_decision(c, notifier)
        c.get(path)
        c.get(path)
        incident = c.get("/incidents/inc-001").json()
        response = c.post(path, data={"decision": "approve", "action": "issue"})

    assert incident["status"] == "awaiting_decision"
    assert incident["decision"] is None
    assert response.status_code == 200


def test_a_decision_after_72_hours_is_refused_and_the_incident_expires(tmp_path: Path) -> None:
    notifier, clock, code_host = RecordingNotifier(), ManualClock(), host()

    with serve(
        tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), code_host, notifier=notifier, clock=clock
    ) as c:
        path = awaiting_decision(c, notifier)
        calls_before_decision = host_calls(code_host)
        clock.advance(timedelta(hours=72))
        response = c.post(path, data={"decision": "approve", "action": "pull_request"})
        page = c.get(path)
        incident = c.get("/incidents/inc-001").json()

    assert response.status_code == 410
    assert page.status_code == 410
    assert incident["status"] == "expired"
    assert incident["decision"] is None
    assert host_calls(code_host) == calls_before_decision


def test_an_expired_page_is_refused_without_changing_the_incident(tmp_path: Path) -> None:
    notifier, clock = RecordingNotifier(), ManualClock()

    with serve(
        tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), host(), notifier=notifier, clock=clock
    ) as c:
        path = awaiting_decision(c, notifier)
        clock.advance(timedelta(hours=73))
        page = c.get(path)
        incident = c.get("/incidents/inc-001").json()

    assert page.status_code == 410
    assert incident["status"] == "awaiting_decision"


def test_an_unopened_link_expires_the_incident_after_72_hours(tmp_path: Path) -> None:
    notifier, clock, code_host = RecordingNotifier(), ManualClock(), host()

    with serve(
        tmp_path / "incidents.sqlite3",
        scripted_model(proposal=answer()),
        code_host,
        notifier=notifier,
        clock=clock,
        expiry_sweep_seconds=0.01,
    ) as c:
        awaiting_decision(c, notifier)
        calls_before_expiry = host_calls(code_host)
        clock.advance(timedelta(hours=71, minutes=59))
        time.sleep(0.05)  # several sweeps run; none may expire a Decision that is not overdue
        assert c.get("/incidents/inc-001").json()["status"] == "awaiting_decision"
        clock.advance(timedelta(minutes=1))
        incident = wait_for_status(c, "inc-001", "expired")

    assert incident["decision"] is None
    assert host_calls(code_host) == calls_before_expiry


def test_an_incident_left_overdue_while_the_service_was_down_expires_at_startup(tmp_path: Path) -> None:
    database, notifier, clock = tmp_path / "incidents.sqlite3", RecordingNotifier(), ManualClock()
    with serve(database, scripted_model(proposal=answer()), host(), notifier=notifier, clock=clock) as c:
        awaiting_decision(c, notifier)

    clock.advance(timedelta(days=4))
    with serve(database, scripted_model(), clock=clock) as c:
        wait_for_status(c, "inc-001", "expired")


def test_a_decision_just_before_the_expiry_is_recorded(tmp_path: Path) -> None:
    notifier, clock = RecordingNotifier(), ManualClock()

    with serve(
        tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), host(), notifier=notifier, clock=clock
    ) as c:
        path = awaiting_decision(c, notifier)
        clock.advance(timedelta(hours=71, minutes=59))
        response = c.post(path, data={"decision": "reject"})

    assert response.status_code == 200


def test_pull_request_is_disabled_and_refused_without_an_applicable_patch(tmp_path: Path) -> None:
    notifier, code_host = RecordingNotifier(), host()
    model = scripted_model(proposal=answer(replacements=[]))

    with serve(tmp_path / "incidents.sqlite3", model, code_host, notifier=notifier) as c:
        path = awaiting_decision(c, notifier)
        page = c.get(path)
        response = c.post(path, data={"decision": "approve", "action": "pull_request"})
        incident = c.get("/incidents/inc-001").json()

    assert '<button type="submit" name="action" value="pull_request" disabled>' in page.text
    assert '<button type="submit" name="action" value="issue" class="default" autofocus>' in page.text
    assert "No applicable patch." in page.text
    assert response.status_code == 422
    assert incident["status"] == "awaiting_decision"
    assert code_host.writes == []


def test_page_marks_a_proposal_rejected_by_the_critic_and_lists_its_issues(tmp_path: Path) -> None:
    notifier = RecordingNotifier()
    critic = CriticReview(approved_by_critic=False, issues=["It rescues the error instead of fixing it."])
    model = scripted_model(proposal=answer(), critic=critic)

    with serve(tmp_path / "incidents.sqlite3", model, host(), notifier=notifier) as c:
        path = awaiting_decision(c, notifier)
        page = c.get(path)
        response = c.post(path, data={"decision": "approve", "action": "pull_request"})

    assert response.status_code == 422
    assert "Rejected by the Critic." in page.text
    assert "It rescues the error instead of fixing it." in page.text
    assert '<button type="submit" name="action" value="pull_request" disabled>' in page.text


def test_page_escapes_model_written_text(tmp_path: Path) -> None:
    notifier = RecordingNotifier()
    model = scripted_model(proposal=answer().model_copy(update={"root_cause": "<script>alert(1)</script>"}))

    with serve(tmp_path / "incidents.sqlite3", model, host(), notifier=notifier) as c:
        page = c.get(awaiting_decision(c, notifier))

    assert "<script>" not in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text


@pytest.mark.parametrize("form", [{}, {"decision": "approve"}, {"decision": "approve", "action": "merge"}])
def test_an_incomplete_decision_is_refused_and_decides_nothing(tmp_path: Path, form: dict[str, str]) -> None:
    notifier = RecordingNotifier()

    with serve(tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), host(), notifier=notifier) as c:
        response = c.post(awaiting_decision(c, notifier), data=form)
        incident = c.get("/incidents/inc-001").json()

    assert response.status_code == 422
    assert incident["status"] == "awaiting_decision"


def other_last_character(text: str) -> str:
    return text[:-1] + ("B" if text.endswith("A") else "A")


def test_forged_or_altered_links_are_refused_without_echoing_the_token(tmp_path: Path) -> None:
    notifier = RecordingNotifier()

    with serve(tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), host(), notifier=notifier) as c:
        path = awaiting_decision(c, notifier)
        token = path.removeprefix("/decisions/")
        payload, _, signature = token.rpartition(".")
        incident_part, _, nonce = payload.partition(".")
        altered = [
            f"{incident_part}.{other_last_character(nonce)}.{signature}",  # another nonce, old signature
            f"{incident_part}.{nonce}.{other_last_character(signature)}",  # another signature
            "not-a-token",
        ]
        responses = [c.get(f"/decisions/{bad}") for bad in altered]
        responses += [c.post(f"/decisions/{bad}", data={"decision": "reject"}) for bad in altered]
        incident = c.get("/incidents/inc-001").json()

    assert [response.status_code for response in responses] == [404] * 6
    for bad, response in zip(altered * 2, responses, strict=True):
        assert bad not in response.text
    assert incident["status"] == "awaiting_decision"


def test_another_incidents_link_does_not_decide_this_one(tmp_path: Path) -> None:
    notifier = RecordingNotifier()

    with serve(tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), host(), notifier=notifier) as c:
        deliver(c, alert() | {"incident_id": "inc-001"})
        wait_for_status(c, "inc-001", "awaiting_decision")
        first_link = decision_path(notifier)
        deliver(c, alert() | {"incident_id": "inc-002"})
        wait_for_status(c, "inc-002", "awaiting_decision")
        c.post(first_link, data={"decision": "reject"})

        assert c.get("/incidents/inc-001").json()["status"] == "rejected"
        assert c.get("/incidents/inc-002").json()["status"] == "awaiting_decision"


def test_only_the_tokens_hash_is_stored(tmp_path: Path) -> None:
    database, notifier = tmp_path / "incidents.sqlite3", RecordingNotifier()

    with serve(database, scripted_model(proposal=answer()), host(), notifier=notifier) as c:
        token = awaiting_decision(c, notifier).removeprefix("/decisions/")

    stored = database.read_bytes()
    assert token.encode() not in stored
    assert token.rpartition(".")[2].encode() not in stored  # nor its signature
    assert token.split(".")[1].encode() not in stored  # nor its nonce


class UnreachableNotifier:
    def proposal_ready(self, notification: ProposalNotification) -> None:
        raise ConnectionError("discord.com unreachable")

    def action_failed(self, notification: ActionFailedNotification) -> None:
        raise ConnectionError("discord.com unreachable")


def test_a_failed_notification_leaves_the_proposal_awaiting_its_decision(tmp_path: Path) -> None:
    with serve(
        tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), host(), notifier=UnreachableNotifier()
    ) as c:
        deliver(c, alert())
        incident = wait_for_status(c, "inc-001", "awaiting_decision")

    assert incident["failure_reason"] is None


def test_a_signed_token_that_was_never_issued_is_refused(tmp_path: Path) -> None:
    notifier = RecordingNotifier()

    with serve(tmp_path / "incidents.sqlite3", scripted_model(proposal=answer()), host(), notifier=notifier) as c:
        awaiting_decision(c, notifier)
        minted = DecisionTokens(DECISION_TOKEN_SECRET).issue("inc-001")
        response = c.post(f"/decisions/{minted}", data={"decision": "reject"})

    assert response.status_code == 404
