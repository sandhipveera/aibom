// AI SDK v5 gateway/registry idiom: namespaced model IDs + streamText agent loop.
import { streamText, stepCountIs } from "ai";
import { gateway } from "@ai-sdk/gateway";

export const AVAILABLE = [
  { id: "openai/gpt-4o" },
  { id: "xai/grok-2" },
];

export async function chat(prompt: string, tools: Record<string, unknown>) {
  return streamText({
    model: gateway.languageModel("anthropic/claude-3-5-sonnet"),
    tools,
    stopWhen: stepCountIs(5),
    prompt,
  });
}
