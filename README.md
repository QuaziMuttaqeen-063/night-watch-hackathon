# Night Watch — Real-Time Fraud Rule Engine

Real-time banking fraud rule engine for Byte City Bank (RUET CSE Fest 2K27 AI Hackathon — Mission 01).

## Architecture
- **FastAPI + Uvicorn (`--workers 1`)**: Asynchronous HTTP server exposing `GET /health` and `POST /decide`.
- **`validator.py`**: Strict request schema and field validation returning exact 400 error codes without mutating session state.
- **`compiler.py`**: Deterministic natural-English rule compiler with in-memory AST caching.
- **`features.py`**: Computes all 8 built-in facts and every windowed/latest/time-since feature from the Keyword Table.
- **`rule_engine.py`**: Priority-sorted rule evaluator with strict JSON typing, Unicode NFC `contains_any`, and early `stop` handling.
- **`engine.py`**: Per-session isolated state machine handling out-of-order `seq` buffering (`gap_timeout_ms`), idempotency, conflict checks (`409`), rush-hour concurrency, hourly hold capacity, freezes, and `ANALYST_VERDICT` resolution.

## Run Locally
```bash
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1