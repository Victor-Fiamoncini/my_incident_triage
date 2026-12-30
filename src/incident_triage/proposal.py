"""The Proposal: the reviewed outcome of an Investigation, with the Critic's verdict and the Action rule."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError, computed_field

from .critic import CriticReview
from .diagnose import ProposedFix

type Action = Literal["issue", "pull_request"]

ACTION_NAMES: dict[Action, str] = {"issue": "Issue", "pull_request": "Pull Request"}

CONFIDENCE_THRESHOLD = 0.7

_ACTION: TypeAdapter[Action] = TypeAdapter(Action)


def parse_action(value: str | None) -> Action | None:
    """The Action `value` names, or None when it names none."""
    try:
        return _ACTION.validate_python(value)
    except ValidationError:
        return None


class ActionOptions(BaseModel):
    """The Action suggested by default for the Decision, and whether a Pull Request may be chosen at all."""

    model_config = ConfigDict(frozen=True)

    default_action: Action
    pull_request_allowed: bool


class Proposal(BaseModel):
    """What awaits a Decision: the last fix drafted and the Critic's verdict on it."""

    model_config = ConfigDict(frozen=True)

    proposed_fix: ProposedFix
    critic_review: CriticReview
    iteration_count: int
    """How many times the Critic reviewed a fix during the Investigation."""
    action_options: ActionOptions

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rejected_by_critic(self) -> bool:
        return not self.critic_review.approved_by_critic


def action_options(proposed_fix: ProposedFix, critic_review: CriticReview) -> ActionOptions:
    """A Pull Request needs a valid patch and the Critic's approval; it is the default only with enough confidence."""
    pull_request_allowed = proposed_fix.has_patch() and critic_review.approved_by_critic
    confident = proposed_fix.confidence_score >= CONFIDENCE_THRESHOLD
    return ActionOptions(
        default_action="pull_request" if pull_request_allowed and confident else "issue",
        pull_request_allowed=pull_request_allowed,
    )


def finalise_proposal(proposed_fix: ProposedFix, critic_review: CriticReview, iteration_count: int) -> Proposal:
    return Proposal(
        proposed_fix=proposed_fix,
        critic_review=critic_review,
        iteration_count=iteration_count,
        action_options=action_options(proposed_fix, critic_review),
    )
