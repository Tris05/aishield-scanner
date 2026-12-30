// Benign LLM server: AIShield should not report prompt-injection findings here.
import OpenAI from "openai";

const client = new OpenAI();
const SYSTEM_PROMPT = "You are a gardening assistant. Answer only questions about plants.";
const WORDS = /([a-z]+)/;

export async function handler(req, res) {
  const first = WORDS.exec(req.body.message);
  const result = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: SYSTEM_PROMPT },
      { role: "user", content: req.body.message },
    ],
  });
  res.json({ first, answer: result.choices[0].message.content });
}
