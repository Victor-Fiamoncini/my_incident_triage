"""The Investigation reads code from the Target Repository at the Incident's Ref."""

from incident_triage.triage import TriageAssessment

from .conftest import RunCli, sample_alert
from .fakes import InMemoryCodeHost, RecordedRead, ScriptedLanguageModel

REPOSITORY = "Victor-Fiamoncini/my_linktree"
DRILL_REF = "drill/nil-profile"


def model() -> ScriptedLanguageModel:
    return ScriptedLanguageModel(script={"triage": TriageAssessment(severity="low", summary="x")})


def frame(filename: str, in_app: bool = True) -> dict[str, object]:
    return {"filename": filename, "function": "show", "lineno": 1, "in_app": in_app}


def test_reads_the_in_app_frame_files_at_the_ref(run_cli: RunCli) -> None:
    host = InMemoryCodeHost(
        trees={
            DRILL_REF: {
                "app/controllers/profiles_controller.rb": "class ProfilesController\nend\n",
                "app/views/profiles/show.html.erb": "<%= @profile.display_name %>\n",
            },
            "master": {"app/controllers/profiles_controller.rb": "# master version\n"},
        }
    )
    alert = sample_alert(
        ref=DRILL_REF,
        frames=[
            frame("app/controllers/profiles_controller.rb"),
            frame("/usr/lib/ruby/gems/actionpack/metal.rb", in_app=False),
            frame("app/views/profiles/show.html.erb"),
        ],
    )

    code, out, _ = run_cli(alert, model(), code_host=host)

    assert code == 0
    assert host.reads == [
        RecordedRead(REPOSITORY, DRILL_REF, "app/controllers/profiles_controller.rb"),
        RecordedRead(REPOSITORY, DRILL_REF, "app/views/profiles/show.html.erb"),
    ]
    assert "Read:\n  app/controllers/profiles_controller.rb\n  app/views/profiles/show.html.erb\n" in out


def drill_tree() -> dict[str, str]:
    return {
        "app/controllers/profiles_controller.rb": "class ProfilesController\nend\n",
        "app/models/profile.rb": "class Profile\n  def display_name; end\nend\n",
        "app/models/user.rb": "class User\nend\n",
        "app/views/profiles/show.html.erb": "<%= @profile.display_name %>\n",
        "app/services/billing/charge_runner.rb": "module Billing\n  class ChargeRunner\n  end\nend\n",
        "README.md": "display_name\n",
    }


def test_on_a_drill_ref_finds_files_by_rails_naming_and_never_uses_code_search(run_cli: RunCli) -> None:
    host = InMemoryCodeHost(trees={DRILL_REF: drill_tree(), "master": drill_tree()})
    alert = sample_alert(
        ref=DRILL_REF,
        error_message="undefined method `display_name' for nil:NilClass in Billing::ChargeRunner",
        frames=[],
        metadata={"route": "/profiles/42", "controller": "ProfilesController"},
    )

    _, out, _ = run_cli(alert, model(), code_host=host)

    assert host.searches == []
    assert {read.ref for read in host.reads} == {DRILL_REF}
    assert (
        "Candidate files:\n"
        "  app/services/billing/charge_runner.rb\n"
        "  app/controllers/profiles_controller.rb\n"
        "  app/views/profiles/show.html.erb\n"
        "  app/models/profile.rb\n"
    ) in out


def test_frames_come_before_symbols_found_by_path(run_cli: RunCli) -> None:
    host = InMemoryCodeHost(trees={DRILL_REF: drill_tree()})
    alert = sample_alert(
        ref=DRILL_REF,
        error_message="undefined method `display_name' for nil:NilClass",
        frames=[frame("app/models/user.rb")],
        metadata={"controller": "ProfilesController"},
    )

    _, out, _ = run_cli(alert, model(), code_host=host)

    assert "Candidate files:\n  app/models/user.rb\n  app/controllers/profiles_controller.rb\n" in out


def test_on_the_default_branch_code_search_finds_the_method_after_frames_and_paths(run_cli: RunCli) -> None:
    host = InMemoryCodeHost(trees={"master": drill_tree()})
    alert = sample_alert(
        ref="master",
        error_message="undefined method `display_name' for nil:NilClass",
        frames=[frame("app/models/user.rb")],
        metadata={},
    )

    _, out, _ = run_cli(alert, model(), code_host=host)

    assert [search.query for search in host.searches] == ["display_name"]
    assert (
        "Candidate files:\n"
        "  app/models/user.rb\n"
        "  README.md\n"
        "  app/models/profile.rb\n"
        "  app/views/profiles/show.html.erb\n"
    ) in out
    assert {read.ref for read in host.reads} == {"master"}


def test_reads_at_most_eight_files_but_lists_every_candidate(run_cli: RunCli) -> None:
    files = {f"app/models/model_{n:02}.rb": f"class Model{n}\nend\n" for n in range(12)}
    host = InMemoryCodeHost(trees={"master": files})
    alert = sample_alert(ref="master", frames=[frame(path) for path in files])

    _, out, _ = run_cli(alert, model(), code_host=host)

    assert len(host.reads) == 8
    assert all(f"  {path}\n" in out.split("Read:")[0] for path in files)
    assert out.split("Read:\n")[1].count("  app/models/") == 8
    assert host.searches == []


def test_a_large_file_is_read_only_up_to_the_size_cap(run_cli: RunCli) -> None:
    big = "x = 1\n" * 10_000
    host = InMemoryCodeHost(trees={DRILL_REF: {"app/models/big.rb": big, "app/models/small.rb": "ok\n"}})
    alert = sample_alert(ref=DRILL_REF, frames=[frame("app/models/big.rb"), frame("app/models/small.rb")])

    _, out, _ = run_cli(alert, model(), code_host=host)

    assert "Read:\n  app/models/big.rb (truncated to 16384 bytes)\n  app/models/small.rb\n" in out


def test_reads_the_context_documents_capped_and_outside_the_file_budget(run_cli: RunCli) -> None:
    files = {f"app/models/model_{n:02}.rb": "class M\nend\n" for n in range(10)}
    files |= {
        "AGENTS.md": "Use service objects.\n",
        "GLOSSARY.md": "**Profile**: a public page.\n" * 500,
        "docs/CLAUDE.md": "not at the root\n",
    }
    host = InMemoryCodeHost(trees={DRILL_REF: files})
    alert = sample_alert(ref=DRILL_REF, frames=[frame(f"app/models/model_{n:02}.rb") for n in range(10)])

    _, out, _ = run_cli(alert, model(), code_host=host)

    assert "Repository context:\n  AGENTS.md\n  GLOSSARY.md (truncated to 4096 bytes)\n" in out
    assert out.split("Read:\n")[1].split("Repository context:")[0].count("  app/models/") == 8
    assert "docs/CLAUDE.md" not in out
    assert RecordedRead(REPOSITORY, DRILL_REF, "CLAUDE.md") not in host.reads


def test_absolute_and_relative_frame_paths_are_matched_to_the_tree(run_cli: RunCli) -> None:
    host = InMemoryCodeHost(trees={DRILL_REF: drill_tree()})
    alert = sample_alert(
        ref=DRILL_REF,
        frames=[frame("/rails/app/models/user.rb"), frame("./app/models/profile.rb")],
        metadata={},
    )

    _, out, _ = run_cli(alert, model(), code_host=host)

    assert "Candidate files:\n  app/models/user.rb\n  app/models/profile.rb\n" in out
