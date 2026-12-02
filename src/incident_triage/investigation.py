"""The Investigation graph. For now: `sanitize` (pure code) -> `triage` (language model)."""

from typing import TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from .alert import Alert
from .language_model import LanguageModel
from .sanitizer import SanitizedIncident, sanitize
from .triage import Severity, triage


class InvestigationState(TypedDict, total=False):
    alert: Alert
    incident: SanitizedIncident
    severity: Severity
    summary: str


def build_investigation_graph(
    language_model: LanguageModel,
) -> CompiledStateGraph[InvestigationState, None, InvestigationState, InvestigationState]:
    def sanitize_node(state: InvestigationState) -> InvestigationState:
        return {"incident": sanitize(state["alert"])}

    def triage_node(state: InvestigationState) -> InvestigationState:
        assessment = triage(state["incident"], language_model)
        return {"severity": assessment.severity, "summary": assessment.summary}

    graph = StateGraph(InvestigationState)
    graph.add_node("sanitize", sanitize_node)
    graph.add_node("triage", triage_node)
    graph.add_edge(START, "sanitize")
    graph.add_edge("sanitize", "triage")
    graph.add_edge("triage", END)
    return graph.compile()
