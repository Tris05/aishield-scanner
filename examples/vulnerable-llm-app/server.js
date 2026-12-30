// Intentionally insecure LLM server for testing AIShield. Never deploy this example.
import express from "express";
import OpenAI from "openai";
import { exec } from "child_process";

const app = express();
const client = new OpenAI();

app.post("/chat", async (req, res) => {
  const style = req.body.style;
  const result = await client.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: `You are a travel assistant for Example Tours. Style: ${style}` },
      { role: "user", content: req.body.message },
    ],
  });
  const answer = result.choices[0].message.content;
  document.getElementById("answer").innerHTML = answer;
  exec(answer);
});

app.post("/news", async (req, res) => {
  const page = await (await fetch("https://example.com/news")).text();
  await client.responses.create({ model: "gpt-4o-mini", instructions: `Answer using this page: ${page}`, input: "Summarize" });
});
