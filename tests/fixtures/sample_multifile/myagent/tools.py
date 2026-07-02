"""Tools module — imported by graph.py. Ground truth: 2 tools.

Exercises cross-file linkage: the agent lives in graph.py and only sees
`TOOLS` via `from .tools import TOOLS`.
"""

from langchain_core.tools import tool


@tool
def search_web(query: str) -> str:
    """Search the web for a query."""
    return f"results for {query}"


@tool
def delete_record(record_id: str) -> str:
    """Delete a record from the database."""
    return f"deleted {record_id}"


TOOLS = [search_web, delete_record]
