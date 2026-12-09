"""The `Orchestrator` port, which runs Investigations away from the request that received the Alert and Actions away
from the request that approved them, and its local in-process adapter."""

import threading
from collections.abc import Callable
from typing import Protocol

TIMEOUT_SECONDS = 300
MAX_CONCURRENT_INVESTIGATIONS = 2


class Orchestrator(Protocol):
    def start_investigation(self, incident_id: str) -> None:
        """Run the Investigation of a received Incident in the background; return at once."""
        ...

    def start_action(self, incident_id: str) -> None:
        """Run the Action of an approved Decision in the background, once and without retry; return at once."""
        ...


class LocalOrchestrator:
    """Runs each Investigation on its own thread, at most `max_concurrent` at a time, and times it out after
    `timeout_seconds`. An Investigation waiting for its turn stays `received`; its timeout starts with its turn.

    A timed-out thread cannot be killed; it runs on, keeping its turn until it ends, and the Incident Status check in
    the core keeps its late result from overwriting the `failed` Incident.

    Each Action runs on its own thread, with neither a turn nor a timeout: it is a few code host calls.
    """

    def __init__(
        self,
        *,
        investigate: Callable[[str], None],
        act: Callable[[str], None],
        time_out: Callable[[str], None],
        timeout_seconds: float = TIMEOUT_SECONDS,
        max_concurrent: int = MAX_CONCURRENT_INVESTIGATIONS,
    ) -> None:
        self._investigate = investigate
        self._act = act
        self._time_out = time_out
        self._timeout_seconds = timeout_seconds
        self._turns = threading.BoundedSemaphore(max_concurrent)
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()

    def start_investigation(self, incident_id: str) -> None:
        started = threading.Event()
        worker = threading.Thread(target=self._take_turn, args=(incident_id, started), daemon=True)
        supervisor = threading.Thread(target=self._supervise, args=(worker, started, incident_id), daemon=True)
        self._track(supervisor)
        worker.start()
        supervisor.start()

    def start_action(self, incident_id: str) -> None:
        action = threading.Thread(target=self._act, args=(incident_id,), daemon=True)
        self._track(action)
        action.start()

    def wait(self) -> None:
        """Wait until every Investigation started so far has finished or timed out, and every Action has ended."""
        with self._lock:
            threads = list(self._threads)
        for thread in threads:
            thread.join()

    def _track(self, thread: threading.Thread) -> None:
        with self._lock:
            # A thread not started yet (no ident) is not alive either, but must still be waited for.
            self._threads = [known for known in self._threads if known.is_alive() or known.ident is None]
            self._threads.append(thread)

    def _take_turn(self, incident_id: str, started: threading.Event) -> None:
        with self._turns:
            started.set()
            self._investigate(incident_id)

    def _supervise(self, worker: threading.Thread, started: threading.Event, incident_id: str) -> None:
        started.wait()
        worker.join(self._timeout_seconds)
        if worker.is_alive():
            self._time_out(incident_id)
