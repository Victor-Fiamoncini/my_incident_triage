"""Opt-in: calls real Amazon Bedrock. Run with `uv run pytest -m live`."""

import pytest

from incident_triage.config import language_model_from_environment
from incident_triage.proposal import ProposalAnswer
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


def test_bedrock_answers_the_diagnose_and_propose_task_in_the_expected_shape() -> None:
    model = language_model_from_environment()

    answer = model.generate(
        task="diagnose_and_propose",
        system="Diagnose the error and propose a fix as replacement blocks on the file shown.",
        prompt=(
            "NoMethodError: undefined method `display_name' for nil in ProfilesController#show.\n\n"
            "File app/controllers/profiles_controller.rb:\n<<<\nclass ProfilesController\n  def show\n"
            "    @profile = Profile.find_by(id: params[:id])\n  end\nend\n>>>"
        ),
        output=ProposalAnswer,
    )

    assert 0.0 <= answer.confidence_score <= 1.0
    assert answer.root_cause
