import hashlib
import hmac
import io
import json
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient

from incident_triage import api, cli
from incident_triage.clock import Clock
from incident_triage.code_host import CodeHost
from incident_triage.custom_webhook import SIGNATURE_HEADER
from incident_triage.incident_store import IncidentStore
from incident_triage.language_model import LanguageModel
from incident_triage.notifier import Notifier
from incident_triage.sqlite_incident_store import SqliteIncidentStore
from incident_triage.target_repositories import TargetRepositories

from .fakes import InMemoryCodeHost, ManualClock, RecordingNotifier

TARGET_REPOSITORY = "Victor-Fiamoncini/my_linktree"
TARGET_REPOSITORIES = TargetRepositories([TARGET_REPOSITORY])
WEBHOOK_SECRET = "custom-webhook-test-secret"
DECISION_TOKEN_SECRET = "decision-token-test-secret"
PUBLIC_URL = "https://triage.example.test"


def sample_alert(**overrides: Any) -> dict[str, Any]:
    alert: dict[str, Any] = {
        "incident_id": "inc-001",
        "source": "custom_webhook",
        "environment": "staging",
        "service_name": "my_linktree",
        "repository": TARGET_REPOSITORY,
        "ref": "drill/nil-profile",
        "error_type": "NoMethodError",
        "error_message": "undefined method `name' for nil:NilClass",
        "stack_trace": "app/controllers/profiles_controller.rb:12:in `show'",
        "frames": [
            {
                "filename": "app/controllers/profiles_controller.rb",
                "function": "show",
                "lineno": 12,
                "in_app": True,
            }
        ],
        "occurred_at": "2026-11-30T12:00:00Z",
        "metadata": {"route": "/profiles/42", "http_method": "GET"},
    }
    alert.update(overrides)
    return alert


type RunCli = Callable[..., tuple[int, str, str]]


@pytest.fixture
def run_cli() -> RunCli:
    """Run the CLI with an Alert on stdin, a LanguageModel and a CodeHost; return (exit code, stdout, stderr)."""

    def run(
        alert: dict[str, Any] | str,
        language_model: LanguageModel,
        argv: list[str] | None = None,
        code_host: CodeHost | None = None,
    ) -> tuple[int, str, str]:
        raw = alert if isinstance(alert, str) else json.dumps(alert)
        stdout, stderr = io.StringIO(), io.StringIO()
        code = cli.run(
            argv if argv is not None else ["triage", "-"],
            stdin=io.StringIO(raw),
            stdout=stdout,
            stderr=stderr,
            language_model=language_model,
            code_host=code_host if code_host is not None else InMemoryCodeHost(),
            target_repositories=TARGET_REPOSITORIES,
        )
        return code, stdout.getvalue(), stderr.getvalue()

    return run


type PostAlert = Callable[..., httpx2.Response]


@pytest.fixture
def post_alert(tmp_path: Path) -> PostAlert:
    """POST an Alert to the HTTP Investigation endpoint with a LanguageModel and a CodeHost; return the response."""

    def post(
        alert: dict[str, Any] | str,
        language_model: LanguageModel,
        code_host: CodeHost | None = None,
    ) -> httpx2.Response:
        app = api.create_app(
            language_model=language_model,
            code_host=code_host if code_host is not None else InMemoryCodeHost(),
            target_repositories=TARGET_REPOSITORIES,
            incident_store=SqliteIncidentStore(tmp_path / "incidents.sqlite3"),
            webhook_secret=WEBHOOK_SECRET,
            notifier=RecordingNotifier(),
            decision_token_secret=DECISION_TOKEN_SECRET,
            public_url=PUBLIC_URL,
        )
        raw = alert if isinstance(alert, str) else json.dumps(alert)
        with TestClient(app) as client:
            return client.post("/investigations", content=raw, headers={"Content-Type": "application/json"})

    return post


@contextmanager
def serve(
    database: Path,
    language_model: LanguageModel,
    code_host: CodeHost | None = None,
    timeout_seconds: float = 300,
    wrap_store: Callable[[IncidentStore], IncidentStore] | None = None,
    max_concurrent_investigations: int = 2,
    notifier: Notifier | None = None,
    clock: Clock | None = None,
    expiry_sweep_seconds: float = 60,
) -> Iterator[TestClient]:
    """Serve the HTTP API on the real SQLite store at `database`; leaving waits for background Investigations."""
    store: IncidentStore = SqliteIncidentStore(database)
    app = api.create_app(
        language_model=language_model,
        code_host=code_host if code_host is not None else InMemoryCodeHost(),
        target_repositories=TARGET_REPOSITORIES,
        incident_store=wrap_store(store) if wrap_store is not None else store,
        webhook_secret=WEBHOOK_SECRET,
        timeout_seconds=timeout_seconds,
        max_concurrent_investigations=max_concurrent_investigations,
        notifier=notifier if notifier is not None else RecordingNotifier(),
        clock=clock if clock is not None else ManualClock(),
        decision_token_secret=DECISION_TOKEN_SECRET,
        public_url=PUBLIC_URL,
        expiry_sweep_seconds=expiry_sweep_seconds,
    )
    with TestClient(app) as client:
        yield client


def sign(body: bytes, secret: str = WEBHOOK_SECRET) -> str:
    """The signature header value the Rails error subscriber sends: HMAC-SHA256 of the raw body."""
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def deliver(
    client: TestClient, alert: dict[str, Any] | str, signature: str | None = None, *, signed: bool = True
) -> httpx2.Response:
    """POST an Alert to the `custom_webhook` intake, signed with the test secret unless told otherwise."""
    body = (alert if isinstance(alert, str) else json.dumps(alert)).encode()
    headers = {"Content-Type": "application/json"}
    if signed:
        headers[SIGNATURE_HEADER] = signature if signature is not None else sign(body)
    return client.post("/alerts/custom_webhook", content=body, headers=headers)


def wait_for_status(client: TestClient, incident_id: str, status: str, timeout: float = 5) -> dict[str, Any]:
    """Poll the Incident until it reaches `status`; return it."""
    deadline = time.monotonic() + timeout
    while True:
        response = client.get(f"/incidents/{incident_id}")
        incident: dict[str, Any] = response.json()
        if response.status_code == 200 and incident["status"] == status:
            return incident
        if time.monotonic() > deadline:
            raise AssertionError(f"Incident {incident_id} never reached {status}; last seen: {incident}")
        time.sleep(0.01)
