"""Discord webhook adapter for the `Notifier` port."""

import httpx

from .notifier import ActionFailedNotification, ProposalNotification


class DiscordError(Exception):
    """Discord answered a webhook post with an unexpected status."""


class DiscordNotifier:
    def __init__(
        self, *, webhook_url: str, transport: httpx.BaseTransport | None = None, timeout_seconds: float = 10.0
    ) -> None:
        self._webhook_url = webhook_url
        self._client = httpx.Client(transport=transport, timeout=timeout_seconds)

    def proposal_ready(self, notification: ProposalNotification) -> None:
        content = (
            f"**Proposal ready for Incident {notification.incident_id}**\n"
            f"Severity: {notification.severity} · Confidence: {notification.confidence_score:.2f}\n"
            f"{notification.summary}\n"
            f"Decide: <{notification.decision_url}>"
        )
        # The angle brackets keep Discord from previewing the link.
        self._post(content)

    def action_failed(self, notification: ActionFailedNotification) -> None:
        self._post(
            f"**Action failed for Incident {notification.incident_id}**\n"
            f"{notification.failure_reason}\n"
            "It will not be retried."
        )

    def _post(self, content: str) -> None:
        # No mentions: notifications carry model-written text.
        response = self._client.post(self._webhook_url, json={"content": content, "allowed_mentions": {"parse": []}})
        if not response.is_success:
            # Never the URL: a Discord webhook URL is itself the credential.
            raise DiscordError(f"Discord answered {response.status_code} to the webhook post")
