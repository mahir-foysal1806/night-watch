# Night Watch

Real-time fraud rule engine for Byte City Bank (RUET CSE Fest 2K27 preliminary).

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## Endpoints

- `GET /health`
- `POST /decide`
