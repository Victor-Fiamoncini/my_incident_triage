"""The Drill every Proposal test investigates: a nil profile on `drill/nil-profile`, and how to check a patch for it."""

import subprocess
from pathlib import Path

from incident_triage.diagnose import ProposalAnswer, SuggestedTest
from incident_triage.patch import Replacement

from .conftest import sample_alert
from .fakes import InMemoryCodeHost

DRILL_REF = "drill/nil-profile"
CONTROLLER = "app/controllers/profiles_controller.rb"
CONTROLLER_SOURCE = (
    "class ProfilesController < ApplicationController\n"
    "  def show\n"
    "    @profile = Profile.find_by(id: params[:id])\n"
    "    render :show\n"
    "  end\n"
    "end\n"
)
SPEC = "spec/requests/profiles_spec.rb"
SPEC_SOURCE = 'RSpec.describe "Profiles" do\nend\n'


def frame(filename: str) -> dict[str, object]:
    return {"filename": filename, "function": "show", "lineno": 3, "in_app": True}


def host(files: dict[str, str] | None = None) -> InMemoryCodeHost:
    return InMemoryCodeHost(trees={DRILL_REF: files if files is not None else {CONTROLLER: CONTROLLER_SOURCE}})


def alert(*paths: str) -> dict[str, object]:
    return sample_alert(ref=DRILL_REF, frames=[frame(path) for path in paths or (CONTROLLER,)], metadata={})


def answer(
    replacements: list[Replacement] | None = None,
    suggested_test: SuggestedTest | None = None,
) -> ProposalAnswer:
    return ProposalAnswer(
        root_cause="Profile.find_by returns nil for an unknown id.",
        confidence_score=0.8,
        explanation="The view calls display_name on a nil profile.",
        replacements=replacements
        if replacements is not None
        else [
            Replacement(
                path=CONTROLLER,
                original="Profile.find_by(id: params[:id])",
                new="Profile.find(params[:id])",
            )
        ],
        suggested_test=suggested_test
        or SuggestedTest(path=SPEC, code='it "returns 404 for an unknown profile"', replacements=[]),
    )


def printed_patch(out: str) -> str:
    """The patch the CLI printed last."""
    return out.split("Patch:\n", 1)[1]


def applied(patch: str, files: dict[str, str], directory: Path) -> dict[str, str]:
    """The files after `git apply` of `patch` on `files`: proof the diff applies, not just reads right."""
    for path, content in files.items():
        (directory / path).parent.mkdir(parents=True, exist_ok=True)
        (directory / path).write_bytes(content.encode("utf-8"))
    subprocess.run(["git", "apply", "-"], input=patch.encode("utf-8"), cwd=directory, check=True)
    return {path: (directory / path).read_bytes().decode("utf-8") for path in files}
