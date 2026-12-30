"""Benign LLM application: AIShield should not report prompt-injection findings here."""
import html

from flask import Flask, request
from openai import OpenAI

app = Flask(__name__)
client = OpenAI()
SYSTEM_PROMPT = "You are a cooking assistant. Answer only questions about recipes, in plain text."


@app.post("/chat")
def chat():
    question = str(request.json["message"])[:2000]
    result = client.chat.completions.create(
        model="gpt-4o-mini",
        max_tokens=400,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": question},
        ],
    )
    answer = html.escape(result.choices[0].message.content)
    return f"<p>{answer}</p>"
