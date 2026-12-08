"""HTTP edge: asynchronous Alert intake per source, the Incident's state, and the local synchronous Investigation
endpoint from Slice 1.

Serve it with `uvicorn --factory incident_triage.api:app_from_environment` (binds to 127.0.0.1 by default).
"""

import asyncio
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from .alert import Alert
from .code_host import CodeHost
from .config import (
    code_host_from_environment,
    incident_store_from_environment,
    language_model_from_environment,
    max_concurrent_investigations_from_environment,
    target_repositories_from_environment,
    timeout_seconds_from_environment,
    webhook_secret_from_environment,
)
from .custom_webhook import InvalidSignature, parse_alert, verify_signature
from .incident import Incident
from .incident_store import IncidentStore
from .language_model import LanguageModel
from .orchestrator import MAX_CONCURRENT_INVESTIGATIONS, TIMEOUT_SECONDS, LocalOrchestrator
from .service import IncidentService, InvestigationResult, NotATargetRepository, Receipt
from .target_repositories import TargetRepositories


def create_app(
    *,
    language_model: LanguageModel,
    code_host: CodeHost,
    target_repositories: TargetRepositories,
    incident_store: IncidentStore,
    webhook_secret: str,
    timeout_seconds: float = TIMEOUT_SECONDS,
    max_concurrent_investigations: int = MAX_CONCURRENT_INVESTIGATIONS,
) -> FastAPI:
    orchestrator = LocalOrchestrator(
        investigate=lambda incident_id: service.run_investigation(incident_id),
        time_out=lambda incident_id: service.time_out_investigation(incident_id, timeout_seconds),
        timeout_seconds=timeout_seconds,
        max_concurrent=max_concurrent_investigations,
    )
    service = IncidentService(
        language_model,
        code_host,
        target_repositories,
        incident_store=incident_store,
        orchestrator=orchestrator,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        yield
        await asyncio.to_thread(orchestrator.wait)

    app = FastAPI(title="Incident Triage", lifespan=lifespan)

    @app.exception_handler(RequestValidationError)
    async def refuse_malformed_alert(request: Request, error: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": describe_problems(error.errors())},
        )

    @app.post("/investigations")
    def investigate(alert: Alert) -> InvestigationResult:
        """Run an Investigation on a canonical Alert and return its result once it is done."""
        try:
            return service.investigate_alert(alert)
        except NotATargetRepository as error:
            raise HTTPException(status.HTTP_403_FORBIDDEN, str(error)) from error

    @app.post("/alerts/custom_webhook", status_code=status.HTTP_202_ACCEPTED)
    async def receive_custom_webhook_alert(
        request: Request, x_signature_256: Annotated[str | None, Header()] = None
    ) -> Receipt:
        """Accept a signed canonical Alert; its Investigation runs in the background."""
        body = await request.body()
        try:
            verify_signature(body, x_signature_256, webhook_secret)
        except InvalidSignature as error:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(error)) from error
        try:
            alert = parse_alert(body)
        except ValidationError as error:
            problems = describe_problems(error.errors(include_input=False, include_url=False, include_context=False))
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, problems) from error
        try:
            # Off the event loop: receiving an Alert writes to the IncidentStore.
            return await asyncio.to_thread(service.receive_alert, alert)
        except NotATargetRepository as error:
            raise HTTPException(status.HTTP_403_FORBIDDEN, str(error)) from error

    @app.get("/incidents/{incident_id}")
    def get_incident(incident_id: str) -> Incident:
        incident = service.get_incident(incident_id)
        if incident is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No Incident has this incident_id.")
        return incident

    return app


def app_from_environment() -> FastAPI:
    """Wire the real adapters; raises `ConfigurationError` so the server refuses to start when misconfigured."""
    language_model = language_model_from_environment()
    code_host = code_host_from_environment()
    target_repositories = target_repositories_from_environment()
    webhook_secret = webhook_secret_from_environment()
    timeout_seconds = timeout_seconds_from_environment()
    max_concurrent_investigations = max_concurrent_investigations_from_environment()
    # Last: opening the store creates its file, which a refused start should not leave behind.
    return create_app(
        language_model=language_model,
        code_host=code_host,
        target_repositories=target_repositories,
        incident_store=incident_store_from_environment(),
        webhook_secret=webhook_secret,
        timeout_seconds=timeout_seconds,
        max_concurrent_investigations=max_concurrent_investigations,
    )


def describe_problems(errors: Sequence[Any]) -> list[dict[str, str]]:
    """Name each malformed field and what is wrong with it, never echoing the submitted values (secrets)."""
    problems = []
    for problem in errors:
        # FastAPI prefixes body fields with "body"; a JSON syntax error is located by character offset instead.
        location = problem["loc"][1:] if problem["loc"][:1] == ("body",) else problem["loc"]
        if problem["type"] == "json_invalid":
            location = ()
        field = ".".join(str(part) for part in location) or "(document)"
        problems.append({"field": field, "problem": problem["msg"]})
    return problems
