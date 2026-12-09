"""Startup fails closed without Bedrock or GitHub credentials (secondary seam: the real entry point)."""

from pathlib import Path

import pytest

from incident_triage import api, cli
from incident_triage.bedrock import BedrockLanguageModel
from incident_triage.config import (
    ConfigurationError,
    code_host_from_environment,
    language_model_from_environment,
    notifier_from_environment,
    target_repositories_from_environment,
)
from incident_triage.discord import DiscordNotifier
from incident_triage.github import GitHubCodeHost
from incident_triage.notifier import LogNotifier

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
def test_cli_refuses_to_start_without_bedrock_credentials(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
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
def test_diagnose_and_propose_uses_its_own_mid_size_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")

    assert language_model_from_environment().model_for("diagnose_and_propose") == "global.anthropic.claude-sonnet-5-5"

    monkeypatch.setenv("BEDROCK_DIAGNOSIS_MODEL_ID", "global.anthropic.claude-opus-5-5")

    assert language_model_from_environment().model_for("diagnose_and_propose") == "global.anthropic.claude-opus-5-5"


@pytest.mark.usefixtures("no_aws_credentials")
def test_critic_review_uses_its_own_small_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")

    assert language_model_from_environment().model_for("critic_review") == "global.anthropic.claude-haiku-5-5"

    monkeypatch.setenv("BEDROCK_CRITIC_MODEL_ID", "global.anthropic.claude-sonnet-5-5")

    assert language_model_from_environment().model_for("critic_review") == "global.anthropic.claude-sonnet-5-5"


@pytest.mark.usefixtures("no_aws_credentials")
def test_missing_region_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    monkeypatch.delenv("AWS_REGION")
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)

    with pytest.raises(ConfigurationError, match="AWS_REGION"):
        language_model_from_environment()


@pytest.fixture
def bedrock_credentials_only(no_aws_credentials: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)


@pytest.mark.usefixtures("bedrock_credentials_only")
def test_cli_refuses_to_start_without_github_credentials(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    alert = tmp_path / "alert.json"
    alert.write_text("{}")

    code = cli.main(["triage", str(alert)])

    assert code == 3
    assert "GITHUB_TOKEN" in capsys.readouterr().err


@pytest.mark.usefixtures("bedrock_credentials_only")
def test_blank_github_token_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "   ")

    with pytest.raises(ConfigurationError, match="GITHUB_TOKEN"):
        code_host_from_environment()


@pytest.mark.usefixtures("bedrock_credentials_only")
def test_code_host_is_built_when_a_github_token_is_present(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "github_pat_example")

    assert isinstance(code_host_from_environment(), GitHubCodeHost)


@pytest.fixture
def credentials_without_allowlist(bedrock_credentials_only: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "github_pat_example")
    monkeypatch.delenv("ALLOWED_REPOSITORIES", raising=False)


@pytest.mark.usefixtures("credentials_without_allowlist")
def test_cli_refuses_to_start_without_allowed_repositories(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    alert = tmp_path / "alert.json"
    alert.write_text("{}")

    code = cli.main(["triage", str(alert)])

    assert code == 3
    assert "ALLOWED_REPOSITORIES" in capsys.readouterr().err


@pytest.mark.usefixtures("credentials_without_allowlist")
def test_http_api_refuses_to_start_without_allowed_repositories(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLOWED_REPOSITORIES", " , ")

    with pytest.raises(ConfigurationError, match="ALLOWED_REPOSITORIES"):
        api.app_from_environment()


@pytest.mark.usefixtures("credentials_without_allowlist")
def test_allowed_repositories_are_a_comma_separated_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLOWED_REPOSITORIES", "Victor-Fiamoncini/my_linktree, Victor-Fiamoncini/other_app")

    target_repositories = target_repositories_from_environment()

    assert "Victor-Fiamoncini/my_linktree" in target_repositories
    assert "Victor-Fiamoncini/other_app" in target_repositories
    assert "Victor-Fiamoncini/my_linktree, Victor-Fiamoncini/other_app" not in target_repositories


@pytest.fixture
def credentials_without_webhook_secret(
    credentials_without_allowlist: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("ALLOWED_REPOSITORIES", "Victor-Fiamoncini/my_linktree")
    monkeypatch.setenv("INCIDENT_DATABASE", str(tmp_path / "incidents.sqlite3"))
    monkeypatch.delenv("CUSTOM_WEBHOOK_SECRET", raising=False)
    monkeypatch.setenv("DECISION_TOKEN_SECRET", "decision-token-secret")
    monkeypatch.delenv("PUBLIC_URL", raising=False)
    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)


@pytest.mark.usefixtures("credentials_without_webhook_secret")
def test_http_api_refuses_to_start_without_the_custom_webhook_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CUSTOM_WEBHOOK_SECRET", "  ")

    with pytest.raises(ConfigurationError, match="CUSTOM_WEBHOOK_SECRET"):
        api.app_from_environment()


@pytest.mark.usefixtures("credentials_without_webhook_secret")
def test_http_api_is_built_when_configuration_is_complete(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CUSTOM_WEBHOOK_SECRET", "webhook-secret")

    api.app_from_environment()

    assert (tmp_path / "incidents.sqlite3").exists()


@pytest.mark.usefixtures("credentials_without_webhook_secret")
def test_http_api_refuses_to_start_without_the_decision_token_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CUSTOM_WEBHOOK_SECRET", "webhook-secret")
    monkeypatch.setenv("DECISION_TOKEN_SECRET", " ")

    with pytest.raises(ConfigurationError, match="DECISION_TOKEN_SECRET"):
        api.app_from_environment()


@pytest.mark.usefixtures("credentials_without_webhook_secret")
@pytest.mark.parametrize("value", ["triage.example.test", "ftp://triage.example.test"])
def test_public_url_must_be_an_http_url(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("CUSTOM_WEBHOOK_SECRET", "webhook-secret")
    monkeypatch.setenv("PUBLIC_URL", value)

    with pytest.raises(ConfigurationError, match="PUBLIC_URL"):
        api.app_from_environment()


def test_notifications_go_to_discord_when_its_webhook_is_configured() -> None:
    notifier = notifier_from_environment({"DISCORD_WEBHOOK_URL": "https://discord.com/api/webhooks/1/abc"})

    assert isinstance(notifier, DiscordNotifier)


def test_notifications_go_to_the_log_without_a_discord_webhook() -> None:
    assert isinstance(notifier_from_environment({"DISCORD_WEBHOOK_URL": " "}), LogNotifier)


@pytest.mark.usefixtures("credentials_without_webhook_secret")
@pytest.mark.parametrize("value", ["0", "-5", "soon"])
def test_timeout_must_be_a_positive_number_of_seconds(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("CUSTOM_WEBHOOK_SECRET", "webhook-secret")
    monkeypatch.setenv("TIMEOUT_SECONDS", value)

    with pytest.raises(ConfigurationError, match="TIMEOUT_SECONDS"):
        api.app_from_environment()


@pytest.mark.usefixtures("credentials_without_webhook_secret")
@pytest.mark.parametrize("value", ["0", "many"])
def test_concurrency_limit_must_be_a_positive_integer(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("CUSTOM_WEBHOOK_SECRET", "webhook-secret")
    monkeypatch.setenv("MAX_CONCURRENT_INVESTIGATIONS", value)

    with pytest.raises(ConfigurationError, match="MAX_CONCURRENT_INVESTIGATIONS"):
        api.app_from_environment()


@pytest.mark.usefixtures("bedrock_credentials_only")
def test_every_model_call_is_capped_at_max_tokens_per_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MAX_TOKENS_PER_CALL", "1234")

    model = language_model_from_environment()

    for task in ("triage", "diagnose_and_propose", "critic_review"):
        assert model.client_for(task).max_tokens == 1234


@pytest.mark.usefixtures("bedrock_credentials_only")
def test_max_tokens_per_call_defaults_to_4096() -> None:
    assert language_model_from_environment().client_for("triage").max_tokens == 4096


@pytest.mark.usefixtures("bedrock_credentials_only")
@pytest.mark.parametrize("value", ["0", "lots"])
def test_max_tokens_per_call_must_be_a_positive_integer(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("MAX_TOKENS_PER_CALL", value)

    with pytest.raises(ConfigurationError, match="MAX_TOKENS_PER_CALL"):
        language_model_from_environment()
