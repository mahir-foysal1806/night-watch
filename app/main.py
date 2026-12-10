import json
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.models import ApiError, validate_event
from app.session import SessionManager

app = FastAPI()
manager = SessionManager()


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/decide")
async def decide(request: Request):
    raw = await request.body()
    try:
        data = json.loads(raw)
    except Exception:
        return JSONResponse(status_code=400, content={"error": "MALFORMED_JSON"})

    try:
        validate_event(data)
        status, body = await manager.handle_event(data)
        return JSONResponse(status_code=status, content=body)
    except ApiError as err:
        return JSONResponse(status_code=err.status, content={"error": err.code})
