"""The `IncidentStore` port: where Incidents are kept between steps, so no process waits on a human (ADR 0001)."""

from typing import Protocol

from .incident import Incident, IncidentStatus


class IncidentStore(Protocol):
    def create_if_absent(self, incident: Incident) -> bool:
        """Store a new Incident; return False, changing nothing, when its `incident_id` is already known."""
        ...

    def get(self, incident_id: str) -> Incident | None: ...

    def with_status(self, status: IncidentStatus) -> list[Incident]:
        """Every Incident currently in `status`."""
        ...

    def update(self, incident: Incident, *, expected_status: IncidentStatus) -> bool:
        """Replace the Incident only while it is still in `expected_status`; return whether it was replaced."""
        ...
