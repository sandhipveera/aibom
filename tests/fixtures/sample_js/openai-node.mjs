import OpenAI from "openai";

const client = new OpenAI();

export async function ask(q) {
  const res = await client.chat.completions.create({
    model: "gpt-4o",
    messages: [{ role: "user", content: q }],
  });
  return res.choices[0].message.content;
}
