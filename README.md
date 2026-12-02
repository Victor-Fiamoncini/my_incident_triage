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
pre-commit install    # commit-msg hook (commitlint)
```

Usage instructions will be added as Slice 1 lands.

## Contributing

- All code, docs and commit messages are in English (see [AGENTS.md](AGENTS.md)).
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/), enforced by commitlint locally and in CI.

## License

[MIT](LICENSE)
