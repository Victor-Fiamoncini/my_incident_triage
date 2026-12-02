from incident_triage.triage import Severity, TriageAssessment

from .conftest import RunCli, sample_alert
from .fakes import ScriptedLanguageModel


def scripted(severity: Severity = "medium", summary: str = "Profile lookup returns nil.") -> ScriptedLanguageModel:
    return ScriptedLanguageModel(script={"triage": TriageAssessment(severity=severity, summary=summary)})


def test_prints_severity_and_summary_for_an_alert(run_cli: RunCli) -> None:
    model = scripted(severity="medium", summary="Profile lookup returns nil.")

    code, out, _ = run_cli(sample_alert(), model)

    assert code == 0
    assert "Severity: medium" in out
    assert "Summary: Profile lookup returns nil." in out


def test_production_billing_route_is_at_least_high_even_if_the_model_says_low(run_cli: RunCli) -> None:
    alert = sample_alert(environment="production", metadata={"route": "/billing/checkout", "http_method": "POST"})

    _, out, _ = run_cli(alert, scripted(severity="low"))

    assert "Severity: high" in out


def test_production_auth_route_is_at_least_high(run_cli: RunCli) -> None:
    alert = sample_alert(environment="production", metadata={"route": "/users/sign_in", "http_method": "POST"})

    _, out, _ = run_cli(alert, scripted(severity="medium"))

    assert "Severity: high" in out


def test_floor_never_lowers_the_model_severity(run_cli: RunCli) -> None:
    alert = sample_alert(environment="production", metadata={"route": "/session", "http_method": "DELETE"})

    _, out, _ = run_cli(alert, scripted(severity="critical"))

    assert "Severity: critical" in out


def test_billing_route_outside_production_keeps_the_model_severity(run_cli: RunCli) -> None:
    alert = sample_alert(environment="staging", metadata={"route": "/billing/checkout"})

    _, out, _ = run_cli(alert, scripted(severity="low"))

    assert "Severity: low" in out


def test_ordinary_production_route_keeps_the_model_severity(run_cli: RunCli) -> None:
    alert = sample_alert(environment="production", metadata={"route": "/profiles/42"})

    _, out, _ = run_cli(alert, scripted(severity="low"))

    assert "Severity: low" in out


def test_floor_recognizes_production_spelled_differently(run_cli: RunCli) -> None:
    alert = sample_alert(environment="Prod", metadata={"route": "/billing"})

    _, out, _ = run_cli(alert, scripted(severity="low"))

    assert "Severity: high" in out
