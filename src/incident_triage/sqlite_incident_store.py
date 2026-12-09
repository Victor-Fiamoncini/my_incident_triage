"""SQLite adapter for the `IncidentStore` port, for running locally."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from .incident import Incident, IncidentStatus


class SqliteIncidentStore:
    """One row per Incident: its status in a column (for compare-and-set) and the record as JSON."""

    def __init__(self, path: Path | str) -> None:
        self._path = str(path)
        with self._connection() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS incidents "
                "(incident_id TEXT PRIMARY KEY, status TEXT NOT NULL, record TEXT NOT NULL)"
            )

    def create_if_absent(self, incident: Incident) -> bool:
        with self._connection() as connection:
            cursor = connection.execute(
                "INSERT OR IGNORE INTO incidents (incident_id, status, record) VALUES (?, ?, ?)",
                (incident.incident_id, incident.status, incident.model_dump_json()),
            )
            return cursor.rowcount == 1

    def get(self, incident_id: str) -> Incident | None:
        with self._connection() as connection:
            row = connection.execute("SELECT record FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
        return None if row is None else Incident.model_validate_json(row[0])

    def with_status(self, status: IncidentStatus) -> list[Incident]:
        with self._connection() as connection:
            rows = connection.execute("SELECT record FROM incidents WHERE status = ?", (status,)).fetchall()
        return [Incident.model_validate_json(row[0]) for row in rows]

    def update(self, incident: Incident, *, expected_status: IncidentStatus) -> bool:
        with self._connection() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET status = ?, record = ? WHERE incident_id = ? AND status = ?",
                (incident.status, incident.model_dump_json(), incident.incident_id, expected_status),
            )
            return cursor.rowcount == 1

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        # One connection per operation keeps the store safe to use from the Orchestrator's threads.
        with closing(sqlite3.connect(self._path, timeout=30)) as connection, connection:
            yield connection
