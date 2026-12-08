"""The `Orchestrator` port, which runs Investigations away from the request that received the Alert, and its local
in-process adapter."""

import threading
from collections.abc import Callable
from typing import Protocol

TIMEOUT_SECONDS = 300


class Orchestrator(Protocol):
    def start_investigation(self, incident_id: str) -> None:
        """Run the Investigation of a received Incident in the background; return at once."""
        ...


class LocalOrchestrator:
    """Runs each Investigation on its own thread, and times it out after `timeout_seconds`.

    A timed-out thread cannot be killed; it runs on, and the Incident Status check in the core keeps its late result
    from overwriting the `failed` Incident.
    """

    def __init__(
        self,
        *,
        investigate: Callable[[str], None],
        time_out: Callable[[str], None],
        timeout_seconds: float = TIMEOUT_SECONDS,
    ) -> None:
        self._investigate = investigate
        self._time_out = time_out
        self._timeout_seconds = timeout_seconds
        self._supervisors: list[threading.Thread] = []
        self._lock = threading.Lock()

    def start_investigation(self, incident_id: str) -> None:
        worker = threading.Thread(target=self._investigate, args=(incident_id,), daemon=True)
        supervisor = threading.Thread(target=self._supervise, args=(worker, incident_id), daemon=True)
        with self._lock:
            self._supervisors = [thread for thread in self._supervisors if thread.is_alive()]
            self._supervisors.append(supervisor)
        worker.start()
        supervisor.start()

    def wait(self) -> None:
        """Wait until every Investigation started so far has finished or timed out."""
        with self._lock:
            supervisors = list(self._supervisors)
        for supervisor in supervisors:
            supervisor.join()

    def _supervise(self, worker: threading.Thread, incident_id: str) -> None:
        worker.join(self._timeout_seconds)
        if worker.is_alive():
            self._time_out(incident_id)
