"""Test doubles for the application's ports."""

from dataclasses import dataclass, field

from pydantic import BaseModel


@dataclass(frozen=True)
class RecordedCall:
    task: str
    system: str
    prompt: str


@dataclass
class ScriptedLanguageModel:
    """A `LanguageModel` that answers each task from a script and records every call."""

    script: dict[str, BaseModel]
    calls: list[RecordedCall] = field(default_factory=list)

    def generate[T: BaseModel](
        self, *, task: str, system: str, prompt: str, output: type[T]
    ) -> T:
        self.calls.append(RecordedCall(task=task, system=system, prompt=prompt))
        response = self.script[task]
        return output.model_validate(response.model_dump())

    def everything_received(self) -> str:
        return "\n".join(f"{c.task}\n{c.system}\n{c.prompt}" for c in self.calls)
