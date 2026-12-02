"""Opt-in: calls real Amazon Bedrock. Run with `uv run pytest -m live`."""

import pytest

from incident_triage.config import language_model_from_environment
from incident_triage.triage import TriageAssessment

pytestmark = pytest.mark.live


def test_bedrock_answers_the_triage_task_in_the_expected_shape() -> None:
    model = language_model_from_environment()

    answer = model.generate(
        task="triage",
        system="Classify the error. Answer with a Severity and a one sentence summary.",
        prompt="NoMethodError: undefined method `name' for nil in ProfilesController#show (staging).",
        output=TriageAssessment,
    )

    assert answer.severity in {"low", "medium", "high", "critical"}
    assert answer.summary
