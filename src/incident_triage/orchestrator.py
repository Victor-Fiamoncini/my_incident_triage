"""The `Orchestrator` port, which runs Investigations away from the request that received the Alert, and its local
in-process adapter."""

import threading
from collections.abc import Callable
from typing import Protocol

TIMEOUT_SECONDS = 300
MAX_CONCURRENT_INVESTIGATIONS = 2


class Orchestrator(Protocol):
    def start_investigation(self, incident_id: str) -> None:
        """Run the Investigation of a received Incident in the background; return at once."""
        ...


class LocalOrchestrator:
    """Runs each Investigation on its own thread, at most `max_concurrent` at a time, and times it out after
    `timeout_seconds`. An Investigation waiting for its turn stays `received`; its timeout starts with its turn.

    A timed-out thread cannot be killed; it runs on, keeping its turn until it ends, and the Incident Status check in
    the core keeps its late result from overwriting the `failed` Incident.
    """

    def __init__(
        self,
        *,
        investigate: Callable[[str], None],
        time_out: Callable[[str], None],
        timeout_seconds: float = TIMEOUT_SECONDS,
        max_concurrent: int = MAX_CONCURRENT_INVESTIGATIONS,
    ) -> None:
        self._investigate = investigate
        self._time_out = time_out
        self._timeout_seconds = timeout_seconds
        self._turns = threading.BoundedSemaphore(max_concurrent)
        self._supervisors: list[threading.Thread] = []
        self._lock = threading.Lock()

    def start_investigation(self, incident_id: str) -> None:
        started = threading.Event()
        worker = threading.Thread(target=self._take_turn, args=(incident_id, started), daemon=True)
        supervisor = threading.Thread(target=self._supervise, args=(worker, started, incident_id), daemon=True)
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

    def _take_turn(self, incident_id: str, started: threading.Event) -> None:
        with self._turns:
            started.set()
            self._investigate(incident_id)

    def _supervise(self, worker: threading.Thread, started: threading.Event, incident_id: str) -> None:
        started.wait()
        worker.join(self._timeout_seconds)
        if worker.is_alive():
            self._time_out(incident_id)
