"""The Critic reviews every Proposal and may send the work back; the Proposal carries its verdict and Action rule."""

from pathlib import Path

import pytest

from incident_triage.critic import CriticReview
from incident_triage.diagnose import SuggestedTest
from incident_triage.patch import Replacement

from .conftest import RunCli
from .drill import CONTROLLER, CONTROLLER_SOURCE, DRILL_REF, alert, answer, applied, host, printed_patch
from .fakes import RecordedRead, scripted_model

REPOSITORY = "Victor-Fiamoncini/my_linktree"


def test_a_proposal_approved_at_the_first_review_defaults_to_a_pull_request(run_cli: RunCli) -> None:
    model = scripted_model(proposal=answer(), critic=CriticReview(approved_by_critic=True, issues=[]))

    code, out, _ = run_cli(alert(), model, code_host=host())

    assert code == 0
    assert "Critic: approved after 1 review\n" in out
    assert "Default Action: Pull Request\nPull Request allowed: yes\n" in out
    assert len(model.prompts_for("diagnose_and_propose")) == 1
    assert len(model.prompts_for("critic_review")) == 1


MODEL_FILE = "app/models/profile.rb"
MODEL_SOURCE = "class Profile < ApplicationRecord\n  validates :display_name, presence: true\nend\n"


def test_the_critic_sends_the_work_back_to_investigate_the_files_it_names_then_approves(run_cli: RunCli) -> None:
    code_host = host({CONTROLLER: CONTROLLER_SOURCE, MODEL_FILE: MODEL_SOURCE})
    model = scripted_model(
        proposal=answer(),
        critic=[
            CriticReview(
                approved_by_critic=False,
                issues=["The root cause assumes how Profile is validated without reading the model."],
                next="investigate",
                missing_files=[MODEL_FILE, "app/models/missing.rb"],
            ),
            CriticReview(approved_by_critic=True, issues=[]),
        ],
    )

    code, out, _ = run_cli(alert(), model, code_host=code_host)

    assert code == 0
    assert RecordedRead(REPOSITORY, DRILL_REF, MODEL_FILE) in code_host.reads
    assert all(read.path != "app/models/missing.rb" for read in code_host.reads)
    first, second = model.prompts_for("diagnose_and_propose")
    assert MODEL_SOURCE not in first
    assert MODEL_SOURCE in second
    assert "The root cause assumes how Profile is validated without reading the model." in second
    assert len(model.prompts_for("critic_review")) == 2
    assert "Critic: approved after 2 reviews\n" in out
    assert "Default Action: Pull Request\nPull Request allowed: yes\n" in out


def test_a_proposal_still_unapproved_after_max_iterations_is_rejected_by_the_critic_and_limited_to_an_issue(
    run_cli: RunCli, tmp_path: Path
) -> None:
    rejection = CriticReview(
        approved_by_critic=False,
        issues=["The fix rescues the error instead of handling the missing profile."],
        next="diagnose",
    )
    model = scripted_model(proposal=answer(), critic=rejection)

    code, out, _ = run_cli(alert(), model, code_host=host())

    assert code == 0
    assert len(model.prompts_for("diagnose_and_propose")) == 2
    assert len(model.prompts_for("critic_review")) == 2
    assert (
        "Critic: rejected after 2 reviews\n"
        "  The fix rescues the error instead of handling the missing profile.\n"
        "Default Action: Issue\n"
        "Pull Request allowed: no\n"
    ) in out
    patch = printed_patch(out.split("Critic:", 1)[0])
    assert applied(patch, {CONTROLLER: CONTROLLER_SOURCE}, tmp_path)[CONTROLLER] == (
        "class ProfilesController < ApplicationController\n"
        "  def show\n"
        "    @profile = Profile.find(params[:id])\n"
        "    render :show\n"
        "  end\n"
        "end\n"
    )


@pytest.mark.parametrize(
    ("confidence", "replacements", "expected"),
    [
        pytest.param(0.7, None, "Default Action: Pull Request\nPull Request allowed: yes\n", id="confidence at 0.7"),
        pytest.param(0.69, None, "Default Action: Issue\nPull Request allowed: yes\n", id="confidence below 0.7"),
        pytest.param(0.9, [], "Default Action: Issue\nPull Request allowed: no\n", id="approved without a patch"),
    ],
)
def test_the_default_action_needs_a_patch_and_enough_confidence(
    run_cli: RunCli, confidence: float, replacements: list[Replacement] | None, expected: str
) -> None:
    proposed = answer(replacements=replacements).model_copy(update={"confidence_score": confidence})

    _, out, _ = run_cli(alert(), scripted_model(proposal=proposed), code_host=host())

    assert "Critic: approved after 1 review\n" in out
    assert expected in out


GITHUB_TOKEN = "ghp_aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"


def test_a_secret_in_the_proposed_fix_is_caught_by_the_sanitizer_rules_and_sent_back_to_diagnose(
    run_cli: RunCli,
) -> None:
    leaky = answer().model_copy(update={"explanation": f"The deploy uses token {GITHUB_TOKEN} to fetch profiles."})
    model = scripted_model(proposal=[leaky, answer()], critic=CriticReview(approved_by_critic=True, issues=[]))

    code, out, _ = run_cli(alert(), model, code_host=host())

    assert code == 0
    first, second = model.prompts_for("diagnose_and_propose")
    assert "The Critic sent back your previous fix" in second
    assert "explanation: contains text the sanitizer recognizes as a secret or personal data" in second
    assert GITHUB_TOKEN not in second
    assert len(model.prompts_for("critic_review")) == 1, "the fix holding a secret never reaches the Critic's model"
    assert all(GITHUB_TOKEN not in prompt for prompt in model.prompts_for("critic_review"))
    assert "Critic: approved after 2 reviews\n" in out


def test_a_secret_in_every_proposed_fix_leaves_the_proposal_rejected_by_the_critic(run_cli: RunCli) -> None:
    secret_test = SuggestedTest(path="spec/requests/profiles_spec.rb", code=f'TOKEN = "{GITHUB_TOKEN}"')
    leaky = answer(suggested_test=secret_test)

    _, out, _ = run_cli(alert(), scripted_model(proposal=leaky), code_host=host())

    assert (
        "Critic: rejected after 2 reviews\n"
        "  suggested test: contains text the sanitizer recognizes as a secret or personal data\n"
        "Default Action: Issue\n"
        "Pull Request allowed: no\n"
    ) in out
