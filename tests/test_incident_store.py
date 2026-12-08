"""The `IncidentStore` contract (secondary seam: the store adapters). Every adapter must pass it."""

from collections.abc import Callable
from pathlib import Path

import pytest

from incident_triage.alert import Alert
from incident_triage.incident import Incident
from incident_triage.incident_store import IncidentStore
from incident_triage.sanitizer import sanitize
from incident_triage.sqlite_incident_store import SqliteIncidentStore

from .conftest import sample_alert

STORES: dict[str, Callable[[Path], IncidentStore]] = {
    "sqlite": lambda directory: SqliteIncidentStore(directory / "incidents.sqlite3"),
}


@pytest.fixture(params=list(STORES))
def store(request: pytest.FixtureRequest, tmp_path: Path) -> IncidentStore:
    return STORES[request.param](tmp_path)


def received(incident_id: str = "inc-001") -> Incident:
    alert = Alert.model_validate(sample_alert(incident_id=incident_id))
    return Incident(incident_id=incident_id, status="received", sanitized_incident=sanitize(alert))


def test_created_incident_can_be_read_back(store: IncidentStore) -> None:
    incident = received()

    assert store.create_if_absent(incident) is True
    assert store.get("inc-001") == incident


def test_unknown_incident_is_absent(store: IncidentStore) -> None:
    assert store.get("inc-404") is None


def test_a_known_incident_id_is_not_created_twice(store: IncidentStore) -> None:
    store.create_if_absent(received())
    store.update(received().model_copy(update={"status": "investigating"}), expected_status="received")

    assert store.create_if_absent(received()) is False
    assert store.get("inc-001") == received().model_copy(update={"status": "investigating"})


def test_update_replaces_the_incident_while_it_is_in_the_expected_status(store: IncidentStore) -> None:
    store.create_if_absent(received())
    failed = received().model_copy(update={"status": "failed", "failure_reason": "The Investigation timed out."})

    assert store.update(failed, expected_status="received") is True
    assert store.get("inc-001") == failed


def test_update_changes_nothing_when_the_incident_moved_on(store: IncidentStore) -> None:
    store.create_if_absent(received())
    failed = received().model_copy(update={"status": "failed", "failure_reason": "The Investigation timed out."})
    store.update(failed, expected_status="received")

    late = received().model_copy(update={"status": "awaiting_decision"})

    assert store.update(late, expected_status="investigating") is False
    assert store.get("inc-001") == failed


def test_update_of_an_unknown_incident_changes_nothing(store: IncidentStore) -> None:
    assert store.update(received(), expected_status="received") is False
    assert store.get("inc-001") is None


def test_incidents_are_kept_apart(store: IncidentStore) -> None:
    store.create_if_absent(received("inc-001"))
    store.create_if_absent(received("inc-002"))
    store.update(received("inc-002").model_copy(update={"status": "investigating"}), expected_status="received")

    first, second = store.get("inc-001"), store.get("inc-002")

    assert first is not None and first.status == "received"
    assert second is not None and second.status == "investigating"
