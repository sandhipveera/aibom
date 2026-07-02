"""A representative LangChain agent — the kind of code we must detect.

Ground truth for this file:
  - 1 model: anthropic / claude-3-5-sonnet-latest (langchain)
  - 3 tools: search_web(network), delete_record(delete/database), read_file(filesystem)
  - 1 agent: AgentExecutor, no human-in-loop, holds all 3 tools
  - 1 hardcoded secret: anthropic key
"""

from langchain_anthropic import ChatAnthropic
from langchain.agents import AgentExecutor, create_tool_calling_agent
from langchain.tools import tool

# Intentional bad practice for the secret detector to catch.
API_KEY = "sk-ant-api03-abc123def456ghi789jkl012mno345pqr678"

llm = ChatAnthropic(model="claude-3-5-sonnet-latest", temperature=0)


@tool
def search_web(query: str) -> str:
    """Search the web and return results via an HTTP request."""
    return "..."


@tool
def delete_record(record_id: str) -> str:
    """Delete a record from the production database."""
    return "deleted"


@tool
def read_file(path: str) -> str:
    """Read a file from the local filesystem."""
    with open(path) as fh:
        return fh.read()


tools = [search_web, delete_record, read_file]

agent = create_tool_calling_agent(llm, tools, prompt=None)
executor = AgentExecutor(agent=agent, tools=tools, verbose=True)
