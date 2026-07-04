// Vercel AI SDK agent with a destructive tool and no approval gate.
import { openai } from "@ai-sdk/openai";
import { generateText, tool } from "ai";
import { z } from "zod";

const deleteUser = tool({
  description: "Delete a user account permanently",
  parameters: z.object({ id: z.string() }),
  execute: async ({ id }) => `deleted ${id}`,
});

const searchDocs = tool({
  description: "Search the docs",
  parameters: z.object({ q: z.string() }),
  execute: async ({ q }) => `results for ${q}`,
});

export async function run(prompt: string) {
  return generateText({
    model: openai("gpt-4o"),
    tools: { deleteUser, searchDocs },
    maxSteps: 5,
    prompt,
  });
}
