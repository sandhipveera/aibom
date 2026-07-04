import { ChatOpenAI } from "@langchain/openai";
import { createReactAgent } from "@langchain/langgraph/prebuilt";
import { DynamicStructuredTool } from "@langchain/core/tools";
import { z } from "zod";

const model = new ChatOpenAI({ model: "gpt-4o-mini", temperature: 0 });

const getWeather = new DynamicStructuredTool({
  name: "get_weather",
  description: "Get the weather",
  schema: z.object({ city: z.string() }),
  func: async ({ city }) => `sunny in ${city}`,
});

export const agent = createReactAgent({ llm: model, tools: [getWeather] });
