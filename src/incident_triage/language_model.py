"""The `LanguageModel` port: structured-output calls, one per graph node."""

from typing import Protocol

from pydantic import BaseModel


class LanguageModel(Protocol):
    def generate[T: BaseModel](
        self, *, task: str, system: str, prompt: str, output: type[T]
    ) -> T:
        """Ask the model for `task` and return its answer parsed as `output`."""
        ...
