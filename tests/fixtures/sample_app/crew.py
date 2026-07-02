"""A representative CrewAI setup.

Ground truth:
  - 1 model: openai / gpt-4o (direct-sdk, via the OpenAI client)
  - 2 tools: run_shell(exec), send_email(email)
  - 1 agent: researcher (crewai), no human-in-loop
"""

from crewai import Agent
from crewai.tools import Tool
from openai import OpenAI

client = OpenAI(model="gpt-4o")

run_shell = Tool(name="run_shell", description="Execute a shell command")
send_email = Tool(name="send_email", description="Send an email via SMTP")

researcher = Agent(
    role="researcher",
    goal="investigate",
    tools=[run_shell, send_email],
    llm=client,
)
