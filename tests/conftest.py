import io
import json
from collections.abc import Callable, Collection
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient

from incident_triage import api, cli
from incident_triage.code_host import CodeHost
from incident_triage.language_model import LanguageModel

from .fakes import InMemoryCodeHost

ALLOWED_REPOSITORY = "Victor-Fiamoncini/my_linktree"


def sample_alert(**overrides: Any) -> dict[str, Any]:
    alert: dict[str, Any] = {
        "incident_id": "inc-001",
        "source": "custom_webhook",
        "environment": "staging",
        "service_name": "my_linktree",
        "repository": ALLOWED_REPOSITORY,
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
        allowed_repositories: Collection[str] = (ALLOWED_REPOSITORY,),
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
            allowed_repositories=allowed_repositories,
        )
        return code, stdout.getvalue(), stderr.getvalue()

    return run


type PostAlert = Callable[..., httpx2.Response]


@pytest.fixture
def post_alert() -> PostAlert:
    """POST an Alert to the HTTP Investigation endpoint with a LanguageModel and a CodeHost; return the response."""

    def post(
        alert: dict[str, Any] | str,
        language_model: LanguageModel,
        code_host: CodeHost | None = None,
        allowed_repositories: Collection[str] = (ALLOWED_REPOSITORY,),
    ) -> httpx2.Response:
        app = api.create_app(
            language_model=language_model,
            code_host=code_host if code_host is not None else InMemoryCodeHost(),
            allowed_repositories=allowed_repositories,
        )
        raw = alert if isinstance(alert, str) else json.dumps(alert)
        with TestClient(app) as client:
            return client.post("/investigations", content=raw, headers={"Content-Type": "application/json"})

    return post
