"""FastAPI passes user input as function parameters."""
import httpx
import requests
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse

app = FastAPI()
router = app.router
REPORTS = {"monthly": "/srv/reports/monthly.pdf"}


@app.get("/file/{name:path}")
def file(name: str):
    return FileResponse("/srv/files/" + name)  # expect: CWE-22


@app.get("/read")
async def read(name: str = "a"):
    with open(f"/srv/files/{name}") as handle:  # expect: CWE-22
        return handle.read()


@app.get("/fetch")
async def fetch(url: str):
    async with httpx.AsyncClient() as client:
        return (await client.get(url)).text  # expect: CWE-918


@app.post("/hook")
async def hook(request: Request):
    body = await request.json()
    return requests.post(body["callback"], json={}, timeout=5).status_code  # expect: CWE-918


@app.get("/go")
def go(target: str):
    return RedirectResponse(target)  # expect: CWE-601


@app.get("/safe/report")
def safe_report(kind: str):
    if kind not in REPORTS:
        raise HTTPException(404)
    return FileResponse(REPORTS[kind])


@app.get("/safe/item")
async def safe_item(number: int):
    async with httpx.AsyncClient() as client:
        return (await client.get(f"https://api.example.com/items/{number}")).json()


@app.get("/safe/go")
def safe_go(number: int):
    return RedirectResponse(f"/items/{number}")
