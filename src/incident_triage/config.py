"""Configuration read from the environment. Startup fails closed when something required is missing."""

import os
from collections.abc import Mapping

import boto3

from .bedrock import BedrockLanguageModel
from .discord import DiscordNotifier
from .github import GitHubCodeHost
from .notifier import LogNotifier, Notifier
from .orchestrator import MAX_CONCURRENT_INVESTIGATIONS, TIMEOUT_SECONDS
from .sqlite_incident_store import SqliteIncidentStore
from .target_repositories import TargetRepositories

DEFAULT_TRIAGE_MODEL_ID = "global.anthropic.claude-haiku-5-5"
DEFAULT_DIAGNOSIS_MODEL_ID = "global.anthropic.claude-sonnet-5-5"
DEFAULT_CRITIC_MODEL_ID = "global.anthropic.claude-haiku-5-5"
# Room for a Proposal with its replacement blocks and suggested test.
DEFAULT_MAX_TOKENS_PER_CALL = 4096
DEFAULT_INCIDENT_DATABASE = "incidents.sqlite3"
DEFAULT_PUBLIC_URL = "http://127.0.0.1:8000"


class ConfigurationError(Exception):
    """The service cannot start safely with the current configuration."""


def language_model_from_environment(environ: Mapping[str, str] | None = None) -> BedrockLanguageModel:
    """Build the Bedrock `LanguageModel`, refusing when region or credentials are missing."""
    env = os.environ if environ is None else environ
    region = env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION")
    if not region:
        raise ConfigurationError("AWS_REGION is not set; cannot reach Amazon Bedrock.")

    has_bedrock_api_key = bool(env.get("AWS_BEARER_TOKEN_BEDROCK"))
    if not has_bedrock_api_key and boto3.Session(region_name=region).get_credentials() is None:
        raise ConfigurationError(
            "Bedrock credentials are missing: configure AWS credentials "
            "(environment, shared profile or role) or AWS_BEARER_TOKEN_BEDROCK."
        )

    try:
        max_tokens = int(env.get("MAX_TOKENS_PER_CALL", DEFAULT_MAX_TOKENS_PER_CALL))
    except ValueError as error:
        raise ConfigurationError("MAX_TOKENS_PER_CALL must be an integer.") from error
    if max_tokens < 1:
        raise ConfigurationError("MAX_TOKENS_PER_CALL must be a positive integer.")

    return BedrockLanguageModel(
        region=region,
        models={
            "triage": env.get("BEDROCK_TRIAGE_MODEL_ID", DEFAULT_TRIAGE_MODEL_ID),
            "diagnose_and_propose": env.get("BEDROCK_DIAGNOSIS_MODEL_ID", DEFAULT_DIAGNOSIS_MODEL_ID),
            "critic_review": env.get("BEDROCK_CRITIC_MODEL_ID", DEFAULT_CRITIC_MODEL_ID),
        },
        max_tokens=max_tokens,
    )


def code_host_from_environment(environ: Mapping[str, str] | None = None) -> GitHubCodeHost:
    """Build the GitHub `CodeHost`, refusing when the fine-grained PAT is missing."""
    env = os.environ if environ is None else environ
    token = env.get("GITHUB_TOKEN", "").strip()
    if not token:
        raise ConfigurationError(
            "GITHUB_TOKEN is not set; a fine-grained PAT scoped to the Target Repository is required."
        )
    return GitHubCodeHost(token=token)


def target_repositories_from_environment(environ: Mapping[str, str] | None = None) -> TargetRepositories:
    """Read the Target Repositories (`owner/name`, comma-separated) from `ALLOWED_REPOSITORIES`; refuse none."""
    env = os.environ if environ is None else environ
    repositories = TargetRepositories(env.get("ALLOWED_REPOSITORIES", "").split(","))
    if not repositories:
        raise ConfigurationError("ALLOWED_REPOSITORIES is not set; name at least one Target Repository as owner/name.")
    return repositories


def webhook_secret_from_environment(environ: Mapping[str, str] | None = None) -> str:
    """The HMAC secret `custom_webhook` Alerts are signed with; refuse to accept unsigned intake without one."""
    env = os.environ if environ is None else environ
    secret = env.get("CUSTOM_WEBHOOK_SECRET", "").strip()
    if not secret:
        raise ConfigurationError("CUSTOM_WEBHOOK_SECRET is not set; custom_webhook Alerts cannot be verified.")
    return secret


def decision_token_secret_from_environment(environ: Mapping[str, str] | None = None) -> str:
    """The HMAC secret decision links are signed with; refuse to hand out unsigned links without one."""
    env = os.environ if environ is None else environ
    secret = env.get("DECISION_TOKEN_SECRET", "").strip()
    if not secret:
        raise ConfigurationError("DECISION_TOKEN_SECRET is not set; decision links cannot be signed.")
    return secret


def public_url_from_environment(environ: Mapping[str, str] | None = None) -> str:
    """Where the maintainer reaches this service, for decision links: `PUBLIC_URL` (default http://127.0.0.1:8000)."""
    env = os.environ if environ is None else environ
    url = env.get("PUBLIC_URL", "").strip() or DEFAULT_PUBLIC_URL
    if not url.startswith(("http://", "https://")):
        raise ConfigurationError("PUBLIC_URL must be an http:// or https:// URL.")
    return url.rstrip("/")


def notifier_from_environment(environ: Mapping[str, str] | None = None) -> Notifier:
    """Discord when `DISCORD_WEBHOOK_URL` is set; otherwise notifications go to the log."""
    env = os.environ if environ is None else environ
    webhook_url = env.get("DISCORD_WEBHOOK_URL", "").strip()
    return DiscordNotifier(webhook_url=webhook_url) if webhook_url else LogNotifier()


def incident_store_from_environment(environ: Mapping[str, str] | None = None) -> SqliteIncidentStore:
    """The SQLite `IncidentStore` at `INCIDENT_DATABASE` (default `incidents.sqlite3` in the working directory)."""
    env = os.environ if environ is None else environ
    return SqliteIncidentStore(env.get("INCIDENT_DATABASE", "").strip() or DEFAULT_INCIDENT_DATABASE)


def timeout_seconds_from_environment(environ: Mapping[str, str] | None = None) -> float:
    """How long an Investigation may run, from `TIMEOUT_SECONDS` (default 300)."""
    env = os.environ if environ is None else environ
    try:
        timeout = float(env.get("TIMEOUT_SECONDS", TIMEOUT_SECONDS))
    except ValueError as error:
        raise ConfigurationError("TIMEOUT_SECONDS must be a number.") from error
    if timeout <= 0:
        raise ConfigurationError("TIMEOUT_SECONDS must be positive.")
    return timeout


def max_concurrent_investigations_from_environment(environ: Mapping[str, str] | None = None) -> int:
    """How many Investigations may run at once, from `MAX_CONCURRENT_INVESTIGATIONS` (default 2)."""
    env = os.environ if environ is None else environ
    try:
        limit = int(env.get("MAX_CONCURRENT_INVESTIGATIONS", MAX_CONCURRENT_INVESTIGATIONS))
    except ValueError as error:
        raise ConfigurationError("MAX_CONCURRENT_INVESTIGATIONS must be an integer.") from error
    if limit < 1:
        raise ConfigurationError("MAX_CONCURRENT_INVESTIGATIONS must be at least 1.")
    return limit
