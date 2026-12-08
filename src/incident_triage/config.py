"""Configuration read from the environment. Startup fails closed when something required is missing."""

import os
from collections.abc import Mapping

import boto3

from .bedrock import BedrockLanguageModel
from .github import GitHubCodeHost
from .target_repositories import TargetRepositories

DEFAULT_TRIAGE_MODEL_ID = "global.anthropic.claude-haiku-5-5"
DEFAULT_DIAGNOSIS_MODEL_ID = "global.anthropic.claude-sonnet-5-5"
DEFAULT_CRITIC_MODEL_ID = "global.anthropic.claude-haiku-5-5"
# Room for a Proposal with its replacement blocks and suggested test.
DEFAULT_MAX_TOKENS_PER_CALL = 4096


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
