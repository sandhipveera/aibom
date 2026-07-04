import { Agent } from "@mastra/core/agent";
import { anthropic } from "@ai-sdk/anthropic";

export const support = new Agent({
  name: "support-agent",
  instructions: "Help customers with their questions.",
  model: anthropic("claude-3-5-sonnet-latest"),
});
