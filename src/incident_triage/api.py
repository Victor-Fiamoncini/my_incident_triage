"""HTTP edge: a local, synchronous Investigation endpoint for Slice 1.

Serve it with `uvicorn --factory incident_triage.api:app_from_environment` (binds to 127.0.0.1 by default).
"""

from collections.abc import Collection, Sequence
from typing import Any

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .alert import Alert
from .code_host import CodeHost
from .config import allowed_repositories_from_environment, code_host_from_environment, language_model_from_environment
from .language_model import LanguageModel
from .service import IncidentService, InvestigationResult, NotATargetRepository


def create_app(
    *,
    language_model: LanguageModel,
    code_host: CodeHost,
    allowed_repositories: Collection[str],
) -> FastAPI:
    service = IncidentService(language_model, code_host, allowed_repositories)
    app = FastAPI(title="Incident Triage")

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

    return app


def app_from_environment() -> FastAPI:
    """Wire the real adapters; raises `ConfigurationError` so the server refuses to start when misconfigured."""
    return create_app(
        language_model=language_model_from_environment(),
        code_host=code_host_from_environment(),
        allowed_repositories=allowed_repositories_from_environment(),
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
