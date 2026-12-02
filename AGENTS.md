# Agent instructions

## Language

All project artifacts are written in **English**, regardless of the language the user converses in. This covers code, identifiers, comments, commit messages, PR/issue text, docs (`GLOSSARY.md`, ADRs, specs, tickets, README), agent/skill files, logs, and any text the service itself produces (Issues, Pull Requests, notifications).

Reply to the user in the language they write in; only the files and outputs are in English.

## Agent skills

### Issue tracker

Issues and specs live in GitHub Issues on `Victor-Fiamoncini/my_incident_triage`, managed with the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-role vocabulary: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.

## Commits

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/) (`type(scope): subject`, e.g. `feat(investigation): read code at the Ref`), always in English, enforced by commitlint (`.commitlintrc.yaml`) through a `commit-msg` pre-commit hook locally and a GitHub Actions check on pushes and pull requests. Install the hooks once with `pre-commit install`. Never bypass them with `--no-verify`.
