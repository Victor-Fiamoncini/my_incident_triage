"""The canonical Alert contract."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Frame(BaseModel):
    """One structured stack frame."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    filename: str = Field(min_length=1)
    function: str | None = None
    lineno: int | None = Field(default=None, ge=0)
    in_app: bool = False


class Alert(BaseModel):
    """An Alert in the canonical shape every Alert source maps to."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: str = Field(min_length=1)
    source: Literal["sentry", "custom_webhook"]
    environment: str = Field(min_length=1)
    service_name: str = Field(min_length=1)
    repository: str = Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    ref: str = Field(min_length=1)
    error_type: str = Field(min_length=1)
    error_message: str
    stack_trace: str
    frames: list[Frame] = Field(default_factory=list)
    occurred_at: datetime
    metadata: dict[str, Any] = Field(default_factory=dict)
