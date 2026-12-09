"""Notifier adapters: the mapping from a notification to Discord's webhook and to a log record (secondary seam)."""

import json
import logging

import httpx
import pytest

from incident_triage.discord import DiscordError, DiscordNotifier
from incident_triage.notifier import ActionFailedNotification, LogNotifier, ProposalNotification

WEBHOOK_URL = "https://discord.com/api/webhooks/123/webhook-token-secret"
NOTIFICATION = ProposalNotification(
    incident_id="inc-001",
    summary="ProfilesController#show calls name on a nil profile.",
    severity="high",
    confidence_score=0.8,
    decision_url="https://triage.example.test/decisions/abc.def.ghi",
)
FAILURE = ActionFailedNotification(incident_id="inc-001", failure_reason="The Issue could not be opened: GitHubError.")


def test_discord_receives_summary_severity_confidence_and_link_without_mentions() -> None:
    requests: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(204)

    DiscordNotifier(webhook_url=WEBHOOK_URL, transport=httpx.MockTransport(respond)).proposal_ready(NOTIFICATION)

    [request] = requests
    assert request.method == "POST"
    assert str(request.url) == WEBHOOK_URL
    assert json.loads(request.content) == {
        "content": "**Proposal ready for Incident inc-001**\n"
        "Severity: high · Confidence: 0.80\n"
        "ProfilesController#show calls name on a nil profile.\n"
        "Decide: <https://triage.example.test/decisions/abc.def.ghi>",
        "allowed_mentions": {"parse": []},
    }


def test_discord_refusal_raises_without_naming_the_webhook_url() -> None:
    notifier = DiscordNotifier(
        webhook_url=WEBHOOK_URL, transport=httpx.MockTransport(lambda request: httpx.Response(401))
    )

    with pytest.raises(DiscordError) as raised:
        notifier.proposal_ready(NOTIFICATION)

    assert "401" in str(raised.value)
    assert "webhook-token-secret" not in str(raised.value)


def test_log_notifier_writes_one_structured_record(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="incident_triage.notifications"):
        LogNotifier().proposal_ready(NOTIFICATION)

    [record] = caplog.records
    assert record.getMessage() == (
        "Proposal for Incident inc-001 awaits a Decision: https://triage.example.test/decisions/abc.def.ghi"
    )
    assert record.__dict__["notification"] == {
        "incident_id": "inc-001",
        "summary": "ProfilesController#show calls name on a nil profile.",
        "severity": "high",
        "confidence_score": 0.8,
        "decision_url": "https://triage.example.test/decisions/abc.def.ghi",
    }


def test_discord_receives_a_failed_action_without_mentions() -> None:
    requests: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(204)

    DiscordNotifier(webhook_url=WEBHOOK_URL, transport=httpx.MockTransport(respond)).action_failed(FAILURE)

    [request] = requests
    assert json.loads(request.content) == {
        "content": "**Action failed for Incident inc-001**\n"
        "The Issue could not be opened: GitHubError.\n"
        "It will not be retried.",
        "allowed_mentions": {"parse": []},
    }


def test_log_notifier_writes_a_failed_action_as_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="incident_triage.notifications"):
        LogNotifier().action_failed(FAILURE)

    [record] = caplog.records
    assert record.levelno == logging.WARNING
    assert record.getMessage() == "Action for Incident inc-001 failed: The Issue could not be opened: GitHubError."
    assert record.__dict__["notification"] == {
        "incident_id": "inc-001",
        "failure_reason": "The Issue could not be opened: GitHubError.",
    }
