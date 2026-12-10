import json
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from engine import NightWatchEngine

app = FastAPI(title="Night Watch Rule Engine")
engine = NightWatchEngine()


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/decide")
async def decide(request: Request):
    try:
        raw_bytes = await request.body()
        payload = json.loads(raw_bytes)
    except Exception:
        return JSONResponse(status_code=400, content={"error": "MALFORMED_JSON"})

    status, body = await engine.handle_event(payload)
    return JSONResponse(status_code=status, content=body)