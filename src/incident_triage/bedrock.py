"""Amazon Bedrock adapter for the `LanguageModel` port."""

from collections.abc import Mapping
from typing import Any

from langchain_aws import ChatBedrockConverse
from pydantic import BaseModel


class BedrockLanguageModel:
    """Structured-output calls on Bedrock's Converse API, with one model ID per task."""

    def __init__(self, *, region: str, models: Mapping[str, str], max_tokens: int) -> None:
        self._region = region
        self._models = dict(models)
        self._max_tokens = max_tokens
        self._clients: dict[str, ChatBedrockConverse] = {}

    def model_for(self, task: str) -> str:
        try:
            return self._models[task]
        except KeyError:
            raise ValueError(f"No Bedrock model configured for task {task!r}.") from None

    def generate[T: BaseModel](self, *, task: str, system: str, prompt: str, output: type[T]) -> T:
        structured: Any = self.client_for(task).with_structured_output(output, method="json_schema")
        answer = structured.invoke([("system", system), ("human", prompt)])
        return output.model_validate(answer)

    def client_for(self, task: str) -> ChatBedrockConverse:
        """The Converse client for `task`: its own model ID, and every call capped at `max_tokens`."""
        if task not in self._clients:
            self._clients[task] = ChatBedrockConverse(
                model_id=self.model_for(task),
                region_name=self._region,
                max_tokens=self._max_tokens,
            )
        return self._clients[task]
