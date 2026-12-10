# Night Watch

Real-time fraud rule engine for Byte City Bank (RUET CSE Fest 2K27 — Mission 01).

## Tech Stack

- Python 3.12+
- FastAPI
- Uvicorn

## Setup & Run

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Or with Docker:

```bash
docker build -t night-watch .
docker run -p 8000:8000 night-watch
```

## Endpoints

- `GET /health` — returns `{"status": "ok"}` with HTTP 200.
- `POST /decide` — validates events, orders out-of-order deliveries per session, compiles English fraud rulesets, evaluates facts/features, and updates account balances/holds/freezes.

## Credits & AI Tools

- Frameworks: FastAPI, Uvicorn, pytest, httpx.
- AI coding assistant used during development for implementation and test verification.
