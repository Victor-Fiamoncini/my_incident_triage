# Coding standards

Read during review. Formatting, imports, typing and tests are enforced by ruff, mypy and pytest (see `.github/workflows/ci.yml`); this file holds only the judgement calls those tools cannot make.

## Testing

- **Test at the highest seam.** Behaviour is tested through the application's real edges (the CLI today, the HTTP API later) with fakes for the ports: `ScriptedLanguageModel` and `InMemoryCodeHost` in `tests/fakes.py`. Assert on observable outcomes: CLI output, exit codes, what the fakes recorded. A test that imports a private helper or a graph node directly is testing internals.
- **Adapters get secondary-seam tests only.** An adapter test (`GitHubCodeHost`, `BedrockLanguageModel`) checks the mapping between the port and the external API: URLs, headers, status handling. It carries no business rules; those belong in the core and its seam tests.
- **External services are opt-in.** Tests that reach a real service are marked `live` and stay out of the default run.
- **Expected values come from the spec or a worked example**, never recomputed the way the code computes them.
- **A generated diff is checked by applying it.** Tests that receive a patch, from any edge, also run it through `git apply` (`applied()` in `tests/drill.py`) and compare the resulting files with hand-written content.

## Domain and structure

- **Glossary terms in code.** Names for domain concepts use `GLOSSARY.md` terms and avoid its _Avoid_ list (`Alert`, not `event`; `Ref`, not `base_branch`).
- **One model per graph node output.** A node of the Investigation graph adds one pydantic model to the state (e.g. `code_reading: CodeReading`), and results carry that model through rather than copying its fields one by one. The same holds inside a node's model: it holds the models it is built from (e.g. `Proposal.patch: Patch`) instead of repeating their fields.
- **Ports describe the domain, adapters absorb the API.** A port method speaks in Repository and Ref; pagination, Ref resolution (branch, tag or SHA) and response shapes stay inside the adapter.
- **Best-effort lookups degrade, required ones fail.** A last-resort lookup (code search) that is rate-limited or unavailable yields nothing and the Investigation goes on; a required one (the tree or a file at the Ref) raises.

## Safety

- **Only Sanitized Incidents leave the process.** Model prompts, GitHub queries and anything else sent to an external service are built from the Sanitized Incident, never from the raw Alert.
- **Errors never echo secrets.** Exception messages and CLI errors name the field or request, never the submitted value, token or response body. Framework defaults count: FastAPI's 422 carries each field's `input`, so `api.py` replaces it with field and problem only. Every edge that refuses input has a test submitting a secret and asserting it never comes back (e.g. `test_refusal_never_echoes_submitted_values`).
