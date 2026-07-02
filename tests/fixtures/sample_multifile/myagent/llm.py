"""Model module — imported by graph.py. Ground truth: 1 model."""

from langchain.chat_models import init_chat_model

model = init_chat_model("claude-fable-5", model_provider="anthropic")
