import asyncio
import json
from pathlib import Path
from fastapi.testclient import TestClient
import httpx
import pytest

from app.main import app


def test_health():
    client = TestClient(app)
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


@pytest.mark.anyio
async def test_night_0_exact_replay():
    night0_path = Path(__file__).resolve().parents[1] / "problem_set" / "Night_Watch_Night_0.json"
    data = json.loads(night0_path.read_text())
    deliveries = data["deliveries"]

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # seq 1 alone
        d0 = deliveries[0]
        r0 = await client.post("/decide", json=d0["event"])
        assert r0.status_code == d0["status"]
        assert r0.json() == d0["body"]

        # seq 2
        d1 = deliveries[1]
        r1 = await client.post("/decide", json=d1["event"])
        assert r1.status_code == d1["status"]
        assert r1.json() == d1["body"]

        # OOO wave: seq 4 then seq 3 concurrently
        d4 = deliveries[3]
        d3 = deliveries[2]
        assert d4["event"]["seq"] == 4
        assert d3["event"]["seq"] == 3

        async def send_delayed(d, delay):
            await asyncio.sleep(delay)
            return await client.post("/decide", json=d["event"])

        r4, r3 = await asyncio.gather(
            send_delayed(d4, 0.0),
            send_delayed(d3, 0.05),
        )
        assert r4.status_code == d4["status"]
        assert r4.json() == d4["body"]
        assert r3.status_code == d3["status"]
        assert r3.json() == d3["body"]

        # Remaining sequential deliveries: seq 5, 6, 7
        for d in deliveries[4:]:
            resp = await client.post("/decide", json=d["event"])
            assert resp.status_code == d["status"]
            body = resp.json()
            expected = d["body"]
            for key in ("decision", "reason_codes", "matched_rules", "actions"):
                assert body[key] == expected[key]
            if "balance_after" in expected:
                assert body["balance_after"] == expected["balance_after"]
            if "facts" in expected:
                assert body["facts"] == expected["facts"]
