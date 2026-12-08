"""The Investigation graph: `sanitize` (pure code) -> `triage` (language model) -> `investigate_codebase` (reads
code at the Ref) -> `diagnose_and_propose` (language model, then the patch builder) -> `critic_review` (language
model, after a deterministic secret check), which sends the work back to `investigate_codebase` or
`diagnose_and_propose` until it approves or `MAX_ITERATIONS` reviews are done -> `finalise_proposal` (pure code)."""

from typing import Literal, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from .alert import Alert
from .code_host import CodeHost
from .code_reading import CodeReading, read_code
from .critic import CriticReview, critic_review
from .diagnose import ProposedFix, diagnose_and_propose
from .language_model import LanguageModel
from .proposal import Proposal, finalise_proposal
from .sanitizer import SanitizedIncident, sanitize
from .triage import Severity, triage

MAX_ITERATIONS = 2


class InvestigationState(TypedDict, total=False):
    alert: Alert
    incident: SanitizedIncident
    severity: Severity
    summary: str
    code_reading: CodeReading
    proposed_fix: ProposedFix
    critic_review: CriticReview
    iteration_count: int
    proposal: Proposal


def build_investigation_graph(
    language_model: LanguageModel,
    code_host: CodeHost,
) -> CompiledStateGraph[InvestigationState, None, InvestigationState, InvestigationState]:
    def sanitize_node(state: InvestigationState) -> InvestigationState:
        return {"incident": sanitize(state["alert"]), "iteration_count": 0}

    def triage_node(state: InvestigationState) -> InvestigationState:
        assessment = triage(state["incident"], language_model)
        return {"severity": assessment.severity, "summary": assessment.summary}

    def investigate_codebase_node(state: InvestigationState) -> InvestigationState:
        review = state.get("critic_review")
        requested = review.missing_files if review is not None else []
        return {"code_reading": read_code(state["incident"], code_host, requested_files=requested)}

    def diagnose_and_propose_node(state: InvestigationState) -> InvestigationState:
        review = state.get("critic_review")
        proposed_fix = diagnose_and_propose(
            state["incident"],
            state["severity"],
            state["summary"],
            state["code_reading"],
            language_model,
            previous_fix=state.get("proposed_fix") if review is not None else None,
            critic_issues=review.issues if review is not None else (),
        )
        return {"proposed_fix": proposed_fix}

    def critic_review_node(state: InvestigationState) -> InvestigationState:
        review = critic_review(
            state["incident"], state["summary"], state["code_reading"], state["proposed_fix"], language_model
        )
        return {"critic_review": review, "iteration_count": state["iteration_count"] + 1}

    def finalise_proposal_node(state: InvestigationState) -> InvestigationState:
        return {"proposal": finalise_proposal(state["proposed_fix"], state["critic_review"], state["iteration_count"])}

    def after_critic_review(
        state: InvestigationState,
    ) -> Literal["investigate_codebase", "diagnose_and_propose", "finalise_proposal"]:
        review = state["critic_review"]
        if review.approved_by_critic or state["iteration_count"] >= MAX_ITERATIONS:
            return "finalise_proposal"
        return "investigate_codebase" if review.next == "investigate" else "diagnose_and_propose"

    graph = StateGraph(InvestigationState)
    graph.add_node("sanitize", sanitize_node)
    graph.add_node("triage", triage_node)
    graph.add_node("investigate_codebase", investigate_codebase_node)
    graph.add_node("diagnose_and_propose", diagnose_and_propose_node)
    graph.add_node("critic_review", critic_review_node)
    graph.add_node("finalise_proposal", finalise_proposal_node)
    graph.add_edge(START, "sanitize")
    graph.add_edge("sanitize", "triage")
    graph.add_edge("triage", "investigate_codebase")
    graph.add_edge("investigate_codebase", "diagnose_and_propose")
    graph.add_edge("diagnose_and_propose", "critic_review")
    graph.add_conditional_edges("critic_review", after_critic_review)
    graph.add_edge("finalise_proposal", END)
    return graph.compile()
