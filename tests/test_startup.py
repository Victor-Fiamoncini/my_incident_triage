"""Startup fails closed without Bedrock credentials (secondary seam: the real entry point)."""

from pathlib import Path

import pytest

from incident_triage import cli
from incident_triage.bedrock import BedrockLanguageModel
from incident_triage.config import ConfigurationError, language_model_from_environment

AWS_ENV_VARS = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_BEARER_TOKEN_BEDROCK",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
]


@pytest.fixture
def no_aws_credentials(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in AWS_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "missing-credentials"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "missing-config"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_REGION", "us-east-1")


@pytest.mark.usefixtures("no_aws_credentials")
def test_cli_refuses_to_start_without_bedrock_credentials(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    alert = tmp_path / "alert.json"
    alert.write_text("{}")

    code = cli.main(["triage", str(alert)])

    assert code == 3
    assert "Bedrock credentials" in capsys.readouterr().err


@pytest.mark.usefixtures("no_aws_credentials")
def test_language_model_cannot_be_built_without_credentials() -> None:
    with pytest.raises(ConfigurationError, match="Bedrock credentials"):
        language_model_from_environment()


@pytest.mark.usefixtures("no_aws_credentials")
def test_language_model_is_built_when_credentials_are_present(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    monkeypatch.setenv("BEDROCK_TRIAGE_MODEL_ID", "global.anthropic.claude-haiku-5-5")

    model = language_model_from_environment()

    assert isinstance(model, BedrockLanguageModel)
    assert model.model_for("triage") == "global.anthropic.claude-haiku-5-5"


@pytest.mark.usefixtures("no_aws_credentials")
def test_missing_region_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    monkeypatch.delenv("AWS_REGION")
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)

    with pytest.raises(ConfigurationError, match="AWS_REGION"):
        language_model_from_environment()
