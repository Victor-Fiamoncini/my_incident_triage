# The pause for a human Decision lives outside the agent graph

The flow is split into two independent graphs, Investigation (sanitize → triage → investigate → diagnose → critic, producing a Proposal) and Action (execute_github_action), instead of a single LangGraph graph paused with `interrupt()` and a checkpointer. Waiting for the Decision is the orchestrator's job: in Slice 2, a Proposal persisted in SQLite awaiting the approve/reject endpoints; in Slice 3, AWS Step Functions' `waitForTaskToken`. This keeps a single source of truth for the Decision, no process (or Fargate task) stays alive waiting on a human, and the Action can be triggered by a fresh execution.

## Considered Options

- **LangGraph `interrupt()` + checkpointer**: idiomatic locally, but would duplicate the waiting state with Step Functions in Slice 3 and require a checkpointer shared (Postgres) across Fargate tasks.
