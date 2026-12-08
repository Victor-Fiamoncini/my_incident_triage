"""The Investigation produces a Proposal: root cause, a generated diff from replacement blocks, a suggested test."""

import subprocess
from pathlib import Path

import pytest

from incident_triage.patch import Replacement
from incident_triage.proposal import ProposalAnswer, SuggestedTest

from .conftest import RunCli, sample_alert
from .fakes import InMemoryCodeHost, scripted_model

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


def applied(out: str, files: dict[str, str], directory: Path) -> dict[str, str]:
    """The files after `git apply` of the patch the CLI printed last: proof the diff applies, not just reads right."""
    for path, content in files.items():
        (directory / path).parent.mkdir(parents=True, exist_ok=True)
        (directory / path).write_bytes(content.encode("utf-8"))
    patch = out.split("Patch:\n", 1)[1]
    subprocess.run(["git", "apply", "-"], input=patch.encode("utf-8"), cwd=directory, check=True)
    return {path: (directory / path).read_bytes().decode("utf-8") for path in files}


def test_prints_the_root_cause_and_the_generated_diff_of_an_applicable_patch(run_cli: RunCli, tmp_path: Path) -> None:
    code, out, _ = run_cli(alert(), scripted_model(proposal=answer()), code_host=host())

    assert code == 0
    assert "Root cause: Profile.find_by returns nil for an unknown id.\n" in out
    assert "Confidence: 0.80\n" in out
    assert "Explanation:\n  The view calls display_name on a nil profile.\n" in out
    assert (
        "Patch:\n"
        "--- a/app/controllers/profiles_controller.rb\n"
        "+++ b/app/controllers/profiles_controller.rb\n"
        "@@ -1,6 +1,6 @@\n"
        " class ProfilesController < ApplicationController\n"
        "   def show\n"
        "-    @profile = Profile.find_by(id: params[:id])\n"
        "+    @profile = Profile.find(params[:id])\n"
        "     render :show\n"
        "   end\n"
        " end\n"
    ) in out
    assert applied(out, {CONTROLLER: CONTROLLER_SOURCE}, tmp_path)[CONTROLLER] == (
        "class ProfilesController < ApplicationController\n"
        "  def show\n"
        "    @profile = Profile.find(params[:id])\n"
        "    render :show\n"
        "  end\n"
        "end\n"
    )


def test_a_snippet_that_occurs_twice_leaves_the_proposal_without_a_patch(run_cli: RunCli) -> None:
    ambiguous = answer(replacements=[Replacement(path=CONTROLLER, original="end\n", new="end # show\n")])

    code, out, _ = run_cli(alert(), scripted_model(proposal=ambiguous), code_host=host())

    assert code == 0
    assert "Root cause: Profile.find_by returns nil for an unknown id.\n" in out
    assert (
        "Patch: none, the suggested fix cannot be applied\n"
        "  app/controllers/profiles_controller.rb: the original snippet occurs 2 times in the file\n"
    ) in out
    assert "--- a/" not in out


def test_a_missing_snippet_leaves_the_proposal_without_a_patch_even_if_other_blocks_apply(run_cli: RunCli) -> None:
    blocks = [
        Replacement(path=CONTROLLER, original="Profile.find_by(id: params[:id])", new="Profile.find(params[:id])"),
        Replacement(path=CONTROLLER, original="render :index", new="render :show"),
    ]

    _, out, _ = run_cli(alert(), scripted_model(proposal=answer(replacements=blocks)), code_host=host())

    assert (
        "Patch: none, the suggested fix cannot be applied\n"
        "  app/controllers/profiles_controller.rb: the original snippet does not occur in the file\n"
    ) in out
    assert "--- a/" not in out


def test_a_block_on_a_file_that_was_not_read_leaves_the_proposal_without_a_patch(run_cli: RunCli) -> None:
    blocks = [Replacement(path="app/models/profile.rb", original="class Profile", new="class Profile # x")]

    _, out, _ = run_cli(alert(), scripted_model(proposal=answer(replacements=blocks)), code_host=host())

    assert "  app/models/profile.rb: the file was not read during the Investigation\n" in out


SPEC_CHANGE = SuggestedTest(
    path=SPEC,
    code='it "returns 404 for an unknown profile"',
    replacements=[
        Replacement(
            path=SPEC,
            original='RSpec.describe "Profiles" do\n',
            new='RSpec.describe "Profiles" do\n  it "returns 404 for an unknown profile"\n',
        )
    ],
)


def test_when_the_spec_file_was_read_the_suggested_test_is_a_change_to_it_in_the_patch(
    run_cli: RunCli, tmp_path: Path
) -> None:
    files = {CONTROLLER: CONTROLLER_SOURCE, SPEC: SPEC_SOURCE}

    _, out, _ = run_cli(
        alert(CONTROLLER, SPEC),
        scripted_model(proposal=answer(suggested_test=SPEC_CHANGE)),
        code_host=host(files),
    )

    assert f"Suggested test: included in the patch as a change to {SPEC}\n" in out
    assert (
        "--- a/spec/requests/profiles_spec.rb\n"
        "+++ b/spec/requests/profiles_spec.rb\n"
        "@@ -1,2 +1,3 @@\n"
        ' RSpec.describe "Profiles" do\n'
        '+  it "returns 404 for an unknown profile"\n'
        " end\n"
    ) in out
    assert "--- a/app/controllers/profiles_controller.rb\n" in out
    assert applied(out, files, tmp_path)[SPEC] == (
        'RSpec.describe "Profiles" do\n  it "returns 404 for an unknown profile"\nend\n'
    )


def test_when_the_spec_file_was_not_read_the_suggested_test_is_kept_as_text(run_cli: RunCli) -> None:
    files = {CONTROLLER: CONTROLLER_SOURCE, SPEC: SPEC_SOURCE}

    _, out, _ = run_cli(
        alert(CONTROLLER), scripted_model(proposal=answer(suggested_test=SPEC_CHANGE)), code_host=host(files)
    )

    assert f'Suggested test ({SPEC}):\n  it "returns 404 for an unknown profile"\n' in out
    assert "--- a/spec/" not in out
    assert "--- a/app/controllers/profiles_controller.rb\n" in out


def test_the_diff_splits_lines_only_on_newlines(run_cli: RunCli) -> None:
    source = 'PAGE_BREAK = "\f"\nSEPARATOR = " "\nLIMIT = 10\n'
    blocks = [Replacement(path=CONTROLLER, original="LIMIT = 10", new="LIMIT = 20")]

    _, out, _ = run_cli(
        alert(), scripted_model(proposal=answer(replacements=blocks)), code_host=host({CONTROLLER: source})
    )

    assert ('@@ -1,3 +1,3 @@\n PAGE_BREAK = "\f"\n SEPARATOR = " "\n-LIMIT = 10\n+LIMIT = 20\n') in out
    assert "No newline at end of file" not in out


def test_a_fix_without_any_change_says_why_there_is_no_patch(run_cli: RunCli) -> None:
    _, out, _ = run_cli(alert(), scripted_model(proposal=answer(replacements=[])), code_host=host())

    assert "Patch: none, the suggested fix cannot be applied\n  the suggested fix changes nothing\n" in out


def test_a_test_change_that_cannot_be_applied_keeps_the_fix_and_the_test_as_text(run_cli: RunCli) -> None:
    files = {CONTROLLER: CONTROLLER_SOURCE, SPEC: SPEC_SOURCE}
    unanchored = SuggestedTest(
        path=SPEC,
        code='it "returns 404 for an unknown profile"',
        replacements=[Replacement(path=SPEC, original="describe ProfilesController", new="x")],
    )

    _, out, _ = run_cli(
        alert(CONTROLLER, SPEC),
        scripted_model(proposal=answer(suggested_test=unanchored)),
        code_host=host(files),
    )

    assert (
        f"Suggested test ({SPEC}):\n"
        '  it "returns 404 for an unknown profile"\n'
        "  kept as text: spec/requests/profiles_spec.rb: the original snippet does not occur in the file\n"
    ) in out
    assert "Patch:\n--- a/app/controllers/profiles_controller.rb\n" in out
    assert "--- a/spec/" not in out


@pytest.mark.parametrize(
    ("source", "blocks", "expected"),
    [
        pytest.param(
            "a = 1\nb = 2",
            [Replacement(path=CONTROLLER, original="b = 2", new="b = 3")],
            "a = 1\nb = 3",
            id="last line without newline changed",
        ),
        pytest.param(
            "a = 1\nb = 2",
            [Replacement(path=CONTROLLER, original="a = 1", new="a = 0")],
            "a = 0\nb = 2",
            id="other line of a file without newline changed",
        ),
        pytest.param(
            "a = 1\nb = 2",
            [Replacement(path=CONTROLLER, original="b = 2", new="b = 2\n")],
            "a = 1\nb = 2\n",
            id="final newline added",
        ),
        pytest.param(
            "a = 1\r\nb = 2\r\n",
            [Replacement(path=CONTROLLER, original="b = 2", new="b = 3")],
            "a = 1\r\nb = 3\r\n",
            id="CRLF file",
        ),
        pytest.param(
            'PAGE_BREAK = "\f"\nCR = "\r"\nSEPARATOR = "\u2028"\nLIMIT = 10\n',
            [Replacement(path=CONTROLLER, original="LIMIT = 10", new="LIMIT = 20")],
            'PAGE_BREAK = "\f"\nCR = "\r"\nSEPARATOR = "\u2028"\nLIMIT = 20\n',
            id="characters str.splitlines treats as line breaks",
        ),
        pytest.param(
            "".join(f"line_{n} = {n}\n" for n in range(20)),
            [
                Replacement(path=CONTROLLER, original="line_1 = 1\n", new="line_1 = 100\n"),
                Replacement(path=CONTROLLER, original="line_18 = 18\n", new=""),
            ],
            "line_0 = 0\nline_1 = 100\n" + "".join(f"line_{n} = {n}\n" for n in range(2, 18)) + "line_19 = 19\n",
            id="two blocks far apart in one file",
        ),
    ],
)
def test_the_generated_diff_applies_with_git(
    run_cli: RunCli, tmp_path: Path, source: str, blocks: list[Replacement], expected: str
) -> None:
    _, out, _ = run_cli(
        alert(), scripted_model(proposal=answer(replacements=blocks)), code_host=host({CONTROLLER: source})
    )

    assert applied(out, {CONTROLLER: source}, tmp_path)[CONTROLLER] == expected
