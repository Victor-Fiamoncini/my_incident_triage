"""No secret or PII planted in an Alert may reach the language model."""

import pytest

from incident_triage.triage import TriageAssessment

from .conftest import RunCli, sample_alert
from .fakes import ScriptedLanguageModel

GITHUB_TOKEN = "ghp_aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
BEARER = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
STRIPE_KEY = "sk_live_51HxQwErTyUiOpAsDfGhJkL"
PASSWORD = "hunter2-correct-horse"
EMAIL = "jane.doe@example.com"
CPF = "123.456.789-09"
PHONE = "+55 11 91234-5678"
CARD = "4111 1111 1111 1111"
IP = "203.0.113.42"
DB_PASSWORD = "s3cr3tDbPass"

SECRETS = [GITHUB_TOKEN, AWS_KEY, AWS_SECRET, BEARER, STRIPE_KEY, PASSWORD, EMAIL, CPF, PHONE, CARD, IP, DB_PASSWORD]


def alert_with_planted_secrets() -> dict[str, object]:
    return sample_alert(
        error_message=(
            f"PG::ConnectionBad: postgres://app:{DB_PASSWORD}@db.internal:5432/prod failed "
            f"for user {EMAIL} with password={PASSWORD}"
        ),
        stack_trace="\n".join(
            [
                "app/controllers/profiles_controller.rb:12:in `show'",
                f"Authorization: Bearer {BEARER}",
                f"token={GITHUB_TOKEN} aws_access_key_id={AWS_KEY}",
                f"aws_secret_access_key: {AWS_SECRET}",
                f"api_key='{STRIPE_KEY}' card {CARD} cpf {CPF} phone {PHONE} from {IP}",
            ]
        ),
        frames=[
            {
                "filename": "app/controllers/profiles_controller.rb",
                "function": f"show_{EMAIL}",
                "lineno": 12,
                "in_app": True,
            }
        ],
        metadata={
            "route": f"/profiles?email={EMAIL}&token={GITHUB_TOKEN}",
            "http_method": "GET",
            "user_agent": f"curl Bearer {BEARER}",
            "authorization": f"Bearer {BEARER}",
            "password": PASSWORD,
            "request_ip": IP,
            "user_email": EMAIL,
            "headers": {"Authorization": f"Bearer {BEARER}", "X-Api-Key": STRIPE_KEY},
        },
    )


def test_no_planted_secret_reaches_the_language_model(run_cli: RunCli) -> None:
    model = ScriptedLanguageModel(script={"triage": TriageAssessment(severity="medium", summary="DB down.")})

    code, _, _ = run_cli(alert_with_planted_secrets(), model)

    assert code == 0
    assert model.calls, "the language model was never called"
    received = model.everything_received()
    leaked = [secret for secret in SECRETS if secret in received]
    assert leaked == []


def test_the_model_still_sees_the_useful_parts_of_the_error(run_cli: RunCli) -> None:
    model = ScriptedLanguageModel(script={"triage": TriageAssessment(severity="medium", summary="DB down.")})

    run_cli(alert_with_planted_secrets(), model)

    received = model.everything_received()
    assert "PG::ConnectionBad" in received
    assert "app/controllers/profiles_controller.rb:12" in received
    assert "/profiles" in received
    assert "GET" in received


def test_metadata_keys_outside_the_allowlist_are_dropped(run_cli: RunCli) -> None:
    model = ScriptedLanguageModel(script={"triage": TriageAssessment(severity="low", summary="x")})

    run_cli(sample_alert(metadata={"route": "/a", "internal_note": "do-not-forward-xyz"}), model)

    received = model.everything_received()
    assert "internal_note" not in received
    assert "do-not-forward-xyz" not in received


SECRETS_IN_CONTEXT = [
    (f"git clone failed with {GITHUB_TOKEN}", GITHUB_TOKEN),
    (f"credentials {AWS_KEY} were rejected", AWS_KEY),
    (f"AWS_SECRET_ACCESS_KEY={AWS_SECRET}", AWS_SECRET),
    (f"Authorization: Bearer {BEARER}", BEARER),
    (f"jwt {BEARER} expired", BEARER),
    (f"charge failed using {STRIPE_KEY}", STRIPE_KEY),
    (f'login with {{"password": "{PASSWORD}"}}', PASSWORD),
    (f"user[password]={PASSWORD}&commit=Save", PASSWORD),
    (f"mailer could not deliver to {EMAIL}", EMAIL),
    (f"invalid document {CPF}", CPF),
    (f"SMS to {PHONE} bounced", PHONE),
    (f"card {CARD} declined", CARD),
    ("card 4111-1111-1111-1111 declined", "4111-1111-1111-1111"),
    (f"blocked request from {IP}", IP),
    (f"could not connect to mysql2://root:{DB_PASSWORD}@localhost/app", DB_PASSWORD),
    ("could not connect to postgres://app:p@ss-w0rd@db/prod", "p@ss-w0rd"),
    ('params {"password": "hunter two words"}', "hunter two words"),
    ('password="p@ss,word" rejected', "p@ss,word"),
    ("token: 'abc def ghi'", "abc def ghi"),
    ('Authorization: Digest username="bob", response="abc123secret"', "abc123secret"),
    (f"aws_secret_access_key {AWS_SECRET}", AWS_SECRET),
    (
        "anthropic call failed with sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz012345",
        "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    ),
    ("openai call failed with sk-proj-AbCdEfGhIjKlMnOpQrStUvWx", "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx"),
    ("GET /callback?access_token%3Dzz9QxW7pLm2Rt5Yv8Kb", "zz9QxW7pLm2Rt5Yv8Kb"),
    ("GET /users?email=jane%40example.com", "jane"),
    ("invalid document 12345678909", "12345678909"),
    ("SMS to 555-123-4567 bounced", "555-123-4567"),
    ("blocked request from 2001:db8:85a3::8a2e:370:7334", "2001:db8:85a3::8a2e:370:7334"),
]


@pytest.mark.parametrize(("message", "secret"), SECRETS_IN_CONTEXT)
def test_each_secret_kind_is_masked_in_the_error_message(run_cli: RunCli, message: str, secret: str) -> None:
    model = ScriptedLanguageModel(script={"triage": TriageAssessment(severity="low", summary="x")})

    run_cli(sample_alert(error_message=message), model)

    assert secret not in model.everything_received()


def test_secrets_nested_in_allowlisted_metadata_are_masked(run_cli: RunCli) -> None:
    model = ScriptedLanguageModel(script={"triage": TriageAssessment(severity="low", summary="x")})

    run_cli(
        sample_alert(
            metadata={
                "route": {"path": "/a", "password": "hunter2-nested", "api_key": 98765432},
                "release": 4111111111111111,
            }
        ),
        model,
    )

    received = model.everything_received()
    assert "hunter2-nested" not in received
    assert "98765432" not in received
    assert "4111111111111111" not in received
    assert "/a" in received


def test_ordinary_numbers_and_words_survive(run_cli: RunCli) -> None:
    model = ScriptedLanguageModel(script={"triage": TriageAssessment(severity="low", summary="x")})

    run_cli(
        sample_alert(
            error_message="Timeout after 30000 ms on line 1234 of password reset flow, retry 3 of 5",
            stack_trace=(
                "ActiveRecord::RecordNotFound at 12:00:05 in Profiles::ShowController "
                "commit 9fceb02d0ae598e95dc970b74767f19372d61af8 id 1700000000000"
            ),
        ),
        model,
    )

    received = model.everything_received()
    assert "Timeout after 30000 ms on line 1234 of password reset flow, retry 3 of 5" in received
    assert "ActiveRecord::RecordNotFound at 12:00:05 in Profiles::ShowController" in received
    assert "9fceb02d0ae598e95dc970b74767f19372d61af8" in received
    assert "1700000000000" in received
