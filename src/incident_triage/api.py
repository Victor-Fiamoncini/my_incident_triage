"""HTTP edge: asynchronous Alert intake per source, the Incident's state, and the local synchronous Investigation
endpoint from Slice 1.

Serve it with `uvicorn --factory incident_triage.api:app_from_environment` (binds to 127.0.0.1 by default).
"""

import asyncio
import logging
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from typing import Annotated, Any
from urllib.parse import parse_qs

from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import ValidationError

from .alert import Alert
from .clock import Clock
from .code_host import CodeHost
from .config import (
    code_host_from_environment,
    decision_token_secret_from_environment,
    incident_store_from_environment,
    language_model_from_environment,
    max_concurrent_investigations_from_environment,
    notifier_from_environment,
    public_url_from_environment,
    target_repositories_from_environment,
    timeout_seconds_from_environment,
    webhook_secret_from_environment,
)
from .custom_webhook import InvalidSignature, parse_alert, verify_signature
from .decision import (
    ActionNotAllowed,
    AlreadyDecided,
    DecisionExpired,
    DecisionTokens,
    DecisionUnavailable,
    UnknownDecisionLink,
)
from .decision_links import DecisionLinks
from .decision_page import render_decision_page, render_decision_recorded
from .incident import Incident
from .incident_store import IncidentStore
from .language_model import LanguageModel
from .notifier import Notifier
from .orchestrator import MAX_CONCURRENT_INVESTIGATIONS, TIMEOUT_SECONDS, LocalOrchestrator
from .proposal import parse_action
from .service import IncidentService, InvestigationResult, NotATargetRepository, Receipt
from .target_repositories import TargetRepositories

logger = logging.getLogger(__name__)

EXPIRY_SWEEP_SECONDS = 60
"""How often the local server expires decision links that were never used."""


def create_app(
    *,
    language_model: LanguageModel,
    code_host: CodeHost,
    target_repositories: TargetRepositories,
    incident_store: IncidentStore,
    webhook_secret: str,
    notifier: Notifier,
    decision_token_secret: str,
    public_url: str,
    clock: Clock | None = None,
    timeout_seconds: float = TIMEOUT_SECONDS,
    max_concurrent_investigations: int = MAX_CONCURRENT_INVESTIGATIONS,
    expiry_sweep_seconds: float = EXPIRY_SWEEP_SECONDS,
) -> FastAPI:
    orchestrator = LocalOrchestrator(
        investigate=lambda incident_id: service.run_investigation(incident_id),
        act=lambda incident_id: service.run_action(incident_id),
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
        decision_links=DecisionLinks(
            notifier=notifier, tokens=DecisionTokens(decision_token_secret), public_url=public_url
        ),
        notifier=notifier,
        clock=clock,
    )

    async def expire_overdue_decisions() -> None:
        """At startup, then every `expiry_sweep_seconds`: links that expired unused count as rejected."""
        while True:
            try:
                await asyncio.to_thread(service.expire_overdue_decisions)
            except Exception as error:
                logger.warning("Expiring overdue Decisions failed: %s", type(error).__name__)
            await asyncio.sleep(expiry_sweep_seconds)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        sweep = asyncio.create_task(expire_overdue_decisions())
        try:
            yield
        finally:
            sweep.cancel()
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

    @app.get("/decisions/{token}", response_class=HTMLResponse)
    def decision_page(token: str) -> HTMLResponse:
        """Read-only: link previews may fetch it, so it never changes anything."""
        try:
            result = service.decision_view(token)
        except DecisionUnavailable as error:
            raise decision_refusal(error) from error
        return HTMLResponse(render_decision_page(result), headers=NO_STORE)

    @app.post("/decisions/{token}", response_class=HTMLResponse)
    async def submit_decision(request: Request, token: str) -> HTMLResponse:
        """Record the Decision posted by the decision page's form: `decision=approve&action=issue|pull_request`
        or `decision=reject`."""
        form = parse_qs((await request.body()).decode("utf-8", errors="replace"))
        choice, action = _single(form, "decision"), parse_action(_single(form, "action"))
        try:
            if choice == "reject":
                decision = await asyncio.to_thread(service.reject, token)
            elif choice == "approve" and action is not None:
                decision = await asyncio.to_thread(service.approve, token, action)
            else:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_CONTENT,
                    "Submit decision=reject, or decision=approve with action=issue or action=pull_request.",
                )
        except DecisionUnavailable as error:
            raise decision_refusal(error) from error
        except ActionNotAllowed as error:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(error), headers=NO_STORE) from error
        return HTMLResponse(render_decision_recorded(decision), headers=NO_STORE)

    return app


def _single(form: dict[str, list[str]], field: str) -> str | None:
    values = form.get(field, [])
    return values[0] if len(values) == 1 else None


NO_STORE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


REFUSAL_STATUS: dict[type[DecisionUnavailable], int] = {
    UnknownDecisionLink: status.HTTP_404_NOT_FOUND,
    DecisionExpired: status.HTTP_410_GONE,
    AlreadyDecided: status.HTTP_409_CONFLICT,
}


def decision_refusal(error: DecisionUnavailable) -> HTTPException:
    """Why a decision link cannot be used; the message never repeats the token."""
    return HTTPException(REFUSAL_STATUS[type(error)], str(error), headers=NO_STORE)


def app_from_environment() -> FastAPI:
    """Wire the real adapters; raises `ConfigurationError` so the server refuses to start when misconfigured."""
    language_model = language_model_from_environment()
    code_host = code_host_from_environment()
    target_repositories = target_repositories_from_environment()
    webhook_secret = webhook_secret_from_environment()
    decision_token_secret = decision_token_secret_from_environment()
    public_url = public_url_from_environment()
    notifier = notifier_from_environment()
    timeout_seconds = timeout_seconds_from_environment()
    max_concurrent_investigations = max_concurrent_investigations_from_environment()
    # Last: opening the store creates its file, which a refused start should not leave behind.
    return create_app(
        language_model=language_model,
        code_host=code_host,
        target_repositories=target_repositories,
        incident_store=incident_store_from_environment(),
        webhook_secret=webhook_secret,
        notifier=notifier,
        decision_token_secret=decision_token_secret,
        public_url=public_url,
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
