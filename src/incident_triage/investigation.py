"""The Investigation graph. For now: `sanitize` (pure code) -> `triage` (language model)
-> `investigate_codebase` (reads code at the Ref) -> `diagnose_and_propose` (language model, then the patch builder)."""

from typing import TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from .alert import Alert
from .code_host import CodeHost
from .code_reading import CodeReading, read_code
from .language_model import LanguageModel
from .proposal import Proposal, diagnose_and_propose
from .sanitizer import SanitizedIncident, sanitize
from .triage import Severity, triage


class InvestigationState(TypedDict, total=False):
    alert: Alert
    incident: SanitizedIncident
    severity: Severity
    summary: str
    code_reading: CodeReading
    proposal: Proposal


def build_investigation_graph(
    language_model: LanguageModel,
    code_host: CodeHost,
) -> CompiledStateGraph[InvestigationState, None, InvestigationState, InvestigationState]:
    def sanitize_node(state: InvestigationState) -> InvestigationState:
        return {"incident": sanitize(state["alert"])}

    def triage_node(state: InvestigationState) -> InvestigationState:
        assessment = triage(state["incident"], language_model)
        return {"severity": assessment.severity, "summary": assessment.summary}

    def investigate_codebase_node(state: InvestigationState) -> InvestigationState:
        return {"code_reading": read_code(state["incident"], code_host)}

    def diagnose_and_propose_node(state: InvestigationState) -> InvestigationState:
        proposal = diagnose_and_propose(
            state["incident"], state["severity"], state["summary"], state["code_reading"], language_model
        )
        return {"proposal": proposal}

    graph = StateGraph(InvestigationState)
    graph.add_node("sanitize", sanitize_node)
    graph.add_node("triage", triage_node)
    graph.add_node("investigate_codebase", investigate_codebase_node)
    graph.add_node("diagnose_and_propose", diagnose_and_propose_node)
    graph.add_edge(START, "sanitize")
    graph.add_edge("sanitize", "triage")
    graph.add_edge("triage", "investigate_codebase")
    graph.add_edge("investigate_codebase", "diagnose_and_propose")
    graph.add_edge("diagnose_and_propose", END)
    return graph.compile()
