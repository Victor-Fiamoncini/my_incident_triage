import json
from pathlib import Path

from incident_triage.triage import TriageAssessment

from .conftest import RunCli, sample_alert
from .fakes import ScriptedLanguageModel, scripted_model


def model() -> ScriptedLanguageModel:
    return scripted_model(TriageAssessment(severity="low", summary="x"))


def test_alert_without_ref_is_refused_before_any_model_call(run_cli: RunCli) -> None:
    alert = sample_alert()
    del alert["ref"]
    fake = model()

    code, out, err = run_cli(alert, fake)

    assert code == 2
    assert out == ""
    assert "ref" in err
    assert fake.calls == []


def test_alert_with_default_branch_instead_of_ref_is_refused(run_cli: RunCli) -> None:
    alert = sample_alert()
    alert["default_branch"] = alert.pop("ref")

    code, _, err = run_cli(alert, model())

    assert code == 2
    assert "default_branch" in err


def test_unknown_source_is_refused(run_cli: RunCli) -> None:
    code, _, err = run_cli(sample_alert(source="cloudwatch"), model())

    assert code == 2
    assert "source" in err


def test_frame_without_filename_is_refused(run_cli: RunCli) -> None:
    code, _, err = run_cli(sample_alert(frames=[{"function": "show", "lineno": 3}]), model())

    assert code == 2
    assert "filename" in err


def test_alert_without_frames_is_accepted(run_cli: RunCli) -> None:
    alert = sample_alert()
    del alert["frames"]

    code, _, _ = run_cli(alert, model())

    assert code == 0


def test_invalid_json_is_refused(run_cli: RunCli) -> None:
    code, _, err = run_cli("{not json", model())

    assert code == 2
    assert "Invalid Alert" in err


def test_alert_can_be_read_from_a_file(run_cli: RunCli, tmp_path: Path) -> None:
    path = tmp_path / "alert.json"
    path.write_text(json.dumps(sample_alert()))

    code, out, _ = run_cli("", model(), argv=["triage", str(path)])

    assert code == 0
    assert "Severity: low" in out


def test_refusal_message_never_echoes_submitted_values(run_cli: RunCli) -> None:
    secret = "ghp_aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"
    alert = sample_alert(occurred_at=f"not-a-date {secret}", source=secret)

    code, _, err = run_cli(alert, model())

    assert code == 2
    assert secret not in err


def test_missing_alert_file_is_reported_without_a_traceback(run_cli: RunCli, tmp_path: Path) -> None:
    code, _, err = run_cli("", model(), argv=["triage", str(tmp_path / "nope.json")])

    assert code == 2
    assert "Cannot read Alert" in err


def test_alert_for_a_repository_outside_the_allowlist_is_refused(run_cli: RunCli) -> None:
    fake = model()

    code, out, err = run_cli(sample_alert(repository="someone-else/their_app"), fake)

    assert code == 2
    assert out == ""
    assert "not a Target Repository" in err
    assert fake.calls == []
