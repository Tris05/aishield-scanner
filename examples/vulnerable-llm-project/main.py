"""Intentionally insecure LLM application, split into files. For testing AIShield; never deploy it."""
from fastapi import FastAPI
from pydantic import BaseModel

from bank import reports
from bank.services import Assistant

app = FastAPI()
assistant = Assistant()


class ChatRequest(BaseModel):
    message: str
    style: str


@app.post("/chat")
def chat(request: ChatRequest):
    return {"answer": assistant.reply(request.message, request.style)}


@app.post("/report")
def report(request: ChatRequest):
    return {"rows": reports.run(assistant.write_query(request.message))}
