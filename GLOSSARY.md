# Incident Triage

A service that receives production errors, investigates the affected repository's source code, and proposes a fix that only becomes a GitHub action after a human decision.

## Intake

**Alert**:
An error event received from an external source (Sentry, CloudWatch, our own webhook), in the shape it arrived in.
_Avoid_: event, notification, IncidentAlert

**Incident**:
The unit of work triaged exactly once, identified by `incident_id`. Today each Alert produces exactly one Incident; redeliveries with the same `incident_id` are ignored.
_Avoid_: ticket, case, issue

**Incident Status**:
The phase an Incident is in: `received`, `investigating`, `awaiting_decision`, `acting`, and finally `completed`, `rejected`, `expired` or `failed`.
_Avoid_: state, stage, step

**Sanitized Incident**:
The Incident after secrets and PII have been removed; the only form of an Incident a language model may see.
_Avoid_: clean alert, redacted payload

**Target Repository**:
A GitHub repository explicitly authorized to receive Investigations; Alerts for any other repository are refused.
_Avoid_: project, app, service

**Ref**:
The code reference (branch) where the error happened; it is where the Investigation reads code and the base of any Pull Request.
_Avoid_: base branch; default_branch when the Ref is meant (that is the Default Branch)

**Default Branch**:
The Target Repository's main line of development, where production code lives. An Incident's Ref may be the Default Branch or a Drill branch; it is never assumed to be the Default Branch.
_Avoid_: main branch, Ref (when the main line is meant)

**Drill**:
An Incident provoked on purpose from a bug planted on a `drill/*` branch of the Target Repository, never on its default branch.
_Avoid_: test incident, fake alert, chaos

**Severity**:
An informational label (`low | medium | high | critical`) assigned during triage; it does not change the flow.
_Avoid_: priority, urgency

## Investigation

**Investigation**:
The automatic phase that goes from a Sanitized Incident to a Proposal, including the Critic's review cycles.
_Avoid_: run, analysis, pipeline

**Proposal**:
The outcome of an Investigation: root cause, confidence, suggested fix and the Critic's verdict, awaiting a Decision. _Diagnose_ names the Investigation step that drafts it (`diagnose_and_propose`, its model `BEDROCK_DIAGNOSIS_MODEL_ID`); the Proposal itself is never called a diagnosis.
_Avoid_: diagnosis, suggestion, draft

**Critic**:
The automatic reviewer that approves a Proposal or sends it back before it reaches a human.
_Avoid_: reviewer, validator, judge

## Decision and action

**Decision**:
The human verdict on a Proposal: `approved` (with the chosen Action) or `rejected`.
_Avoid_: approval, review, human_decision

**Action**:
The only GitHub side effect allowed after an approved Decision: opening an Issue **or** a Pull Request on an isolated branch. Never a merge.
_Avoid_: remediation, fix, execution
