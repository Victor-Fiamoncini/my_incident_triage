# Incident Triage

An event-driven agent that receives production error Alerts, investigates the affected repository's code on GitHub, and proposes a fix — which only becomes a GitHub Issue or Pull Request after a human approves it. It never merges.

> **Status:** early development. The spec is [issue #1](https://github.com/Victor-Fiamoncini/my_incident_triage/issues/1); work is tracked in its sub-issues.

## How it works

1. An **Alert** arrives (Rails error subscriber, Sentry, or CLI/HTTP) and becomes exactly one **Incident**, refused unless it targets an allowed **Target Repository**.
2. The Incident is **sanitized deterministically** — no secrets or PII ever reach a language model.
3. An **Investigation** (LangGraph on Amazon Bedrock) triages, reads code at the Incident's **Ref**, diagnoses, and lets a **Critic** send the work back up to `MAX_ITERATIONS` times, producing a **Proposal** with a generated diff.
4. The maintainer is notified on Discord and submits a **Decision** on a minimal decision page.
5. On approval, an **Action** opens an Issue or a Pull Request on `fix/incident-<incident_id>` against the Ref. Rejection or expiry changes nothing.

Every Investigation is traced in Langfuse with the `incident_id` as trace id.

Vocabulary lives in [GLOSSARY.md](GLOSSARY.md); architectural decisions in [docs/adr/](docs/adr/).

## Build order

1. **Slice 1 — Core Investigation:** local CLI/HTTP, read-only.
2. **Slice 2 — Decision, Action, tracing, real Alert sources.**
3. **Slice 3 — AWS:** API Gateway + Lambda, SQS/DLQ, Step Functions, ECS Fargate, DynamoDB, Terraform.

## Stack

Python 3.14 · uv · pydantic · FastAPI · LangGraph · Amazon Bedrock · Langfuse · Terraform · AWS (Lambda, SQS, Step Functions, ECS Fargate, DynamoDB, SSM).

## Getting started

```sh
mise install          # Python, uv and Terraform at the pinned versions
uv tool install pre-commit
pre-commit install    # hooks: commitlint, ruff, mypy, pytest
```

### Triage an Alert from the CLI

```sh
uv sync
export AWS_REGION=us-east-1                 # plus AWS credentials with Bedrock access
export GITHUB_TOKEN=github_pat_...          # fine-grained PAT for the Target Repository: contents, issues and pull requests read/write
export ALLOWED_REPOSITORIES=Victor-Fiamoncini/my_linktree   # comma-separated Target Repositories
uv run incident-triage triage examples/alert.json   # or `-` to read the Alert from stdin
```

The CLI prints the Severity and summary, the candidate files, the files read at the Alert's Ref (at most 8, each capped at 16 KB) and the Target Repository's `AGENTS.md`/`CLAUDE.md`/`GLOSSARY.md` (capped at 4 KB each). Candidates come from in-app stack frames, then from the tree at the Ref searched by Rails naming for constants in the error, and only on the default branch from GitHub code search.

It then prints the Proposal: root cause, confidence (0.0–1.0), explanation, the suggested test and the patch. The model proposes the fix as replacement blocks (path, exact original snippet, new snippet); the service accepts a block only if its original snippet occurs exactly once in the file as read (whole files only) and generates the unified diff itself. If any block cannot be applied, the Proposal carries no patch and the CLI lists why. When the suggested test's spec file was read, the test is part of the patch as a change to that file; otherwise, or when its change cannot be applied (the fix's patch is kept), it is printed as text.

Every fix is reviewed by the **Critic** before the CLI prints it. A fix where the model wrote anything the sanitizer recognizes as a secret or personal data is sent back to the diagnose step by those deterministic rules, without reaching the Critic's model. Otherwise the Critic's model checks whether the fix addresses the root cause or only masks the error, whether it touches sensitive code (authentication, billing, migrations), and whether it may regress. It approves the fix or sends the work back, either to code investigation (reading the files it names, when they exist at the Ref) or to the diagnose step (with its issues). After `MAX_ITERATIONS` (2) reviews the Proposal is final either way, and an unapproved one is printed as rejected by the Critic. The CLI then prints the Action rule: a Pull Request is allowed only with an applicable patch and the Critic's approval, and it is the default Action only when the confidence is also at least 0.7. Otherwise the default is an Issue. Nothing is written to GitHub.

An Alert for a repository outside `ALLOWED_REPOSITORIES` (compared case-insensitively, like GitHub) is refused before anything is looked up.

The CLI and the HTTP API refuse to start when Bedrock credentials, the region, `GITHUB_TOKEN` or `ALLOWED_REPOSITORIES` are missing. Optional settings:

| Variable | Default | Purpose |
|---|---|---|
| `BEDROCK_TRIAGE_MODEL_ID` | `global.anthropic.claude-haiku-5-5` | Model used by the `triage` node |
| `BEDROCK_DIAGNOSIS_MODEL_ID` | `global.anthropic.claude-sonnet-5-5` | Model used by the `diagnose_and_propose` node |
| `BEDROCK_CRITIC_MODEL_ID` | `global.anthropic.claude-haiku-5-5` | Model used by the `critic_review` node |
| `MAX_TOKENS_PER_CALL` | `4096` | Output cap applied to every model call |

### Receive Alerts over HTTP

The HTTP API needs the CLI's environment plus the secret `custom_webhook` Alerts are signed with and the secret decision links are signed with. It refuses to start without either:

```sh
export CUSTOM_WEBHOOK_SECRET=...            # shared with the Rails error subscriber
export DECISION_TOKEN_SECRET=...            # signs decision links; known only to this service
uv run uvicorn --factory incident_triage.api:app_from_environment   # listens on 127.0.0.1:8000
```

| Variable | Default | Purpose |
|---|---|---|
| `INCIDENT_DATABASE` | `incidents.sqlite3` | SQLite file where Incidents are kept |
| `TIMEOUT_SECONDS` | `300` | How long an Investigation may run before its Incident is `failed` |
| `MAX_CONCURRENT_INVESTIGATIONS` | `2` | Investigations run at once; later Incidents wait as `received`, and their timeout starts with their turn |
| `PUBLIC_URL` | `http://127.0.0.1:8000` | Where the maintainer reaches this service; decision links start with it |
| `DISCORD_WEBHOOK_URL` | (unset) | Discord webhook that receives notifications; unset, they are logged instead |

`POST /alerts/custom_webhook` takes a canonical Alert signed with an `X-Signature-256: sha256=<hex>` header, where `<hex>` is the HMAC-SHA256 of the raw body under `CUSTOM_WEBHOOK_SECRET`:

```sh
signature=$(openssl dgst -sha256 -hmac "$CUSTOM_WEBHOOK_SECRET" -hex < examples/alert.json | sed 's/^.* //')
curl -s -X POST localhost:8000/alerts/custom_webhook -H 'Content-Type: application/json' \
  -H "X-Signature-256: sha256=$signature" --data-binary @examples/alert.json
```

It answers `202` with `{"incident_id", "status", "duplicate"}` and does not wait for the Investigation. The Alert becomes an Incident, stored with its sanitized fields only, whose Investigation runs in the background. Its Incident Status goes from `received` to `investigating`, then to `awaiting_decision` with the Proposal. If the Investigation raises, or runs longer than `TIMEOUT_SECONDS`, it goes to `failed` with a reason instead. A timed-out Investigation cannot be stopped locally: its thread runs to the end and its result is discarded. Follow it with `GET /incidents/<incident_id>`. A redelivered Alert (an `incident_id` already known) is acknowledged with `"duplicate": true` and the Incident's current status, and starts no second Investigation. A missing or wrong signature gets `401`, a repository outside `ALLOWED_REPOSITORIES` gets `403`, and a malformed Alert gets `422`. In all three cases nothing is stored.

### Decide on a Proposal

When an Incident reaches `awaiting_decision`, the maintainer is notified with the summary, Severity, confidence and a decision link, `<PUBLIC_URL>/decisions/<token>`. The notification goes to Discord when `DISCORD_WEBHOOK_URL` is set. Otherwise it is logged under `incident_triage.notifications`, and that log line holds the live link, so keep the log as private as the link. The token is signed with `DECISION_TOKEN_SECRET`, expires after 72 hours and can be used once; the service stores only its SHA-256. If the notification fails, the failure is logged and the Proposal keeps awaiting its Decision until it expires.

Opening the link (`GET`) shows the root cause, explanation, the Critic's verdict and the diff, with **Open Pull Request**, **Open Issue** and **Reject**. The Action rule picks the default, and **Open Pull Request** is disabled without an applicable, Critic-approved patch. Opening the page changes nothing, so link previews are harmless. Only the page's `POST` (`decision=approve` with `action=issue|pull_request`, or `decision=reject`) records the Decision:

- approved: the Incident moves to `acting` with the Decision and its Action, which runs in the background. **Open Issue** opens a detailed technical Issue on the Target Repository (summary, Severity, root cause, explanation, confidence, Critic notes, the diff if any and the suggested test); the Incident ends `completed` with the Issue's URL as `github_output`. The title and body go through the sanitizer immediately before publishing, and `masked_at_publish` records whether it masked anything. Only the secrets are replaced: percent-encoded text without one (`%20` in a diff) is published as is, and a secret hidden by percent-encoding is still found. **Open Pull Request** creates `fix/incident-<incident_id>` from the Ref, commits the patch there (with the suggested test when it is a change to a spec file that was read) and opens a Pull Request based on that Ref, never on another branch. The patch is applied to the files as they are when the Decision is made, so changes pushed to the Ref in the meantime are kept. The body carries the same diagnosis, confidence and Critic notes, sanitized the same way along with the commit message, plus the suggested test when it was not committed. Pull Requests for a `drill/*` Ref are labelled `incident-drill`. If the branch already exists, the Ref is gone, the patch no longer applies or GitHub refuses, the Incident ends `failed` with a `failure_reason` and the maintainer is notified; the Action is never retried, and a branch it already created is left for the maintainer to delete. The service has no merge operation;
- rejected: the Incident ends `rejected`;
- not decided within 72 hours: the Incident ends `expired`, which counts as rejected. The server checks for overdue Decisions when it starts and every minute after, so this happens even if the link is never opened. A submission after the expiry also expires the Incident at once.

Neither rejection nor expiry calls GitHub. An expired link answers `410`, a second submission gets `409`, a Pull Request that is not allowed gets `422`, and a forged, altered or unknown link gets `404`.

### Investigate an Alert synchronously over HTTP

With the same environment, the local Slice 1 endpoint runs a whole Investigation within the request:

```sh
curl -s -X POST localhost:8000/investigations -H 'Content-Type: application/json' -d @examples/alert.json
```

The request waits for the whole Investigation and answers `200` with the result as JSON: `incident_id`, `severity`, `summary`, `code_reading` and `proposal` (the fix with its patch, the Critic's review and the Action rule's `action_options`). A repository outside `ALLOWED_REPOSITORIES` gets `403`; a malformed Alert gets `422` with one `{"field", "problem"}` entry per problem, never echoing the submitted values. Nothing is written to GitHub.

### Tests

```sh
uv run pytest          # fast suite, no network
uv run pytest -m live  # opt-in: calls real Amazon Bedrock and GitHub (needs GITHUB_TOKEN)
uv run mypy
uv run ruff check && uv run ruff format --check
```

CI (`.github/workflows/ci.yml`) runs the same checks on every pull request and on `master`.

## Contributing

- All code, docs and commit messages are in English (see [AGENTS.md](AGENTS.md)).
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/), enforced by commitlint locally and in CI.

## License

[MIT](LICENSE)
