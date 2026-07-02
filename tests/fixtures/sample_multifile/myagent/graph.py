"""LangGraph agent using the imported-TOOLS / imported-model idiom.

Ground truth: 1 langgraph agent that (after cross-file linkage) grants
[search_web, delete_record] and talks to claude-fable-5. delete_record has
the `delete` capability and there is no human-in-the-loop, so AGENT-001
(destructive tools without approval) must fire against this agent.
"""

from langgraph.graph import StateGraph
from langgraph.prebuilt import ToolNode

from .llm import model
from .tools import TOOLS


def call_model(state: dict) -> dict:
    bound = model.bind_tools(TOOLS)
    return {"messages": [bound.invoke(state["messages"])]}


builder = StateGraph(dict)
builder.add_node("agent", call_model)
builder.add_node("tools", ToolNode(TOOLS))
builder.add_edge("tools", "agent")
graph = builder.compile()
