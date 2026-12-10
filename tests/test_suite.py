import asyncio
from fastapi.testclient import TestClient
import httpx
import pytest

from app.main import app
from app.parser import compile_rule


def make_start(session_id="S-TEST", gap_ms=200, cap=2, rules=None):
    return {
        "session_id": session_id,
        "seq": 1,
        "type": "SESSION_START",
        "ts": "2026-12-10T22:00:00+06:00",
        "received_at": "2026-12-10T22:00:00+06:00",
        "config": {
            "night_start": "2026-12-10T22:00:00+06:00",
            "night_end": "2026-12-11T04:00:00+06:00",
            "hold_capacity_per_hour": cap,
            "gap_timeout_ms": gap_ms,
            "accounts": [
                {"account_id": "A-1", "customer_id": "C-1", "balance": 50000},
                {"account_id": "A-2", "customer_id": "C-2", "balance": 10000},
            ],
            "rules": rules or {
                "version": "R-1",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [],
            },
        },
    }


def make_cust(cid="C-1"):
    return {
        "id": cid,
        "segment": "ELDERLY",
        "age_band": "60+",
        "account_age_days": 500,
        "last_active_days": 2,
        "avg_monthly_out": 20000,
        "home_geo": "Dhaka",
    }


def make_transfer(session_id="S-TEST", seq=2, ts="2026-12-10T22:05:00+06:00", amount=5000, rail="NPSB", cp_acc="X-1", memo="gift", first_seen=None):
    return {
        "session_id": session_id,
        "seq": seq,
        "type": "TRANSFER",
        "ts": ts,
        "received_at": ts,
        "customer": make_cust("C-1"),
        "account_id": "A-1",
        "amount": amount,
        "rail": rail,
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {
            "account_id": cp_acc,
            "bank": "Sonali Bank",
            "name": "Test Payee",
            "first_seen": first_seen,
        },
        "memo": memo,
    }


def test_validation_errors():
    client = TestClient(app)

    r = client.post("/decide", content=b"not json", headers={"Content-Type": "application/json"})
    assert r.status_code == 400 and r.json() == {"error": "MALFORMED_JSON"}

    r = client.post("/decide", json=[1, 2, 3])
    assert r.status_code == 400 and r.json() == {"error": "MALFORMED_JSON"}

    r = client.post("/decide", json={"session_id": "S-VAL", "seq": 1})
    assert r.status_code == 400 and r.json() == {"error": "MISSING_FIELD"}

    r = client.post("/decide", json={
        "session_id": "S-VAL", "seq": 1, "type": "BOGUS",
        "ts": "2026-12-10T22:00:00+06:00", "received_at": "2026-12-10T22:00:00+06:00"
    })
    assert r.status_code == 400 and r.json() == {"error": "UNKNOWN_TYPE"}

    r = client.post("/decide", json=make_transfer(session_id="NO-SUCH-SESSION", seq=2))
    assert r.status_code == 400 and r.json() == {"error": "UNKNOWN_SESSION"}

    r = client.post("/decide", json=make_start("S-VAL"))
    assert r.status_code == 200

    # Invalid 400 should not consume seq 2
    bad_tr = make_transfer("S-VAL", seq=2, amount=-10)
    r = client.post("/decide", json=bad_tr)
    assert r.status_code == 400 and r.json() == {"error": "INVALID_FIELD"}

    # Unknown account
    unk_acc = make_transfer("S-VAL", seq=2)
    unk_acc["account_id"] = "A-999"
    r = client.post("/decide", json=unk_acc)
    assert r.status_code == 400 and r.json() == {"error": "UNKNOWN_ACCOUNT"}

    # Valid seq 2 still works!
    r = client.post("/decide", json=make_transfer("S-VAL", seq=2))
    assert r.status_code == 200 and r.json()["decision"] == "APPROVE"


def test_idempotency_and_payload_mismatch():
    client = TestClient(app)
    client.post("/decide", json=make_start("S-IDEM"))
    ev2 = make_transfer("S-IDEM", seq=2, amount=1000)
    r1 = client.post("/decide", json=ev2)
    assert r1.status_code == 200

    # Duplicate returns exact same response
    r2 = client.post("/decide", json=ev2)
    assert r2.status_code == 200 and r2.json() == r1.json()

    # Different payload for seq 2 -> 409 PAYLOAD_MISMATCH
    ev2_diff = make_transfer("S-IDEM", seq=2, amount=2000)
    r3 = client.post("/decide", json=ev2_diff)
    assert r3.status_code == 409 and r3.json() == {"error": "PAYLOAD_MISMATCH"}


@pytest.mark.anyio
async def test_gap_timeout_and_stale_seq():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        await client.post("/decide", json=make_start("S-GAP", gap_ms=150))

        # Send seq 3 without seq 2 -> waits 150ms then processes seq 3
        ev3 = make_transfer("S-GAP", seq=3, amount=1000)
        r3 = await client.post("/decide", json=ev3)
        assert r3.status_code == 200 and r3.json()["balance_after"] == 49000

        # Late seq 2 arrives -> 409 STALE_SEQ
        ev2 = make_transfer("S-GAP", seq=2, amount=1000)
        r2 = await client.post("/decide", json=ev2)
        assert r2.status_code == 409 and r2.json() == {"error": "STALE_SEQ"}


@pytest.mark.anyio
async def test_rush_hour_concurrency_and_ledger():
    rules = {
        "version": "R-1",
        "default": {"decision": "APPROVE", "reason": "NONE"},
        "rules": [
            {
                "id": "R-HOLD-MEMO",
                "priority": 10,
                "enabled": True,
                "text": 'If the memo contains any of these, ignoring case: "lottery", "prize", then hold it for the analysts as a social engineering scam, and keep checking the rest.',
            }
        ],
    }
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        await client.post("/decide", json=make_start("S-RUSH", gap_ms=500, cap=1, rules=rules))

        # Send 6 transfers of 10000 simultaneously (starting balance 50000 -> 5 succeed, 1 INSUFFICIENT_FUNDS)
        # First one with memo="Lottery" gets HOLD (cap=1), second with memo="Prize" gets APPROVE (HOLD_CAPACITY_EXCEEDED)
        reqs = []
        for i in range(6):
            memo = "Lottery" if i == 0 else ("Prize" if i == 1 else "normal")
            ev = make_transfer("S-RUSH", seq=2 + i, ts=f"2026-12-10T22:0{i}:00+06:00", amount=10000, rail="INTERNAL", cp_acc="A-2", memo=memo)
            reqs.append(client.post("/decide", json=ev))

        resps = await asyncio.gather(*reqs)
        bodies = [r.json() for r in resps]
        assert bodies[0]["decision"] == "HOLD"
        assert bodies[1]["decision"] == "APPROVE"
        assert bodies[1]["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
        assert bodies[4]["decision"] == "APPROVE"
        assert bodies[4]["balance_after"] == 0
        assert bodies[5]["decision"] == "DECLINE"
        assert bodies[5]["reason_codes"] == ["INSUFFICIENT_FUNDS"]

        # Analyst verdict FRAUD on seq 2 releases 10000 back to A-1
        v = {
            "session_id": "S-RUSH", "seq": 8, "type": "ANALYST_VERDICT",
            "ts": "2026-12-10T22:10:00+06:00", "received_at": "2026-12-10T22:10:00+06:00",
            "ref_seq": 2, "verdict": "FRAUD",
        }
        rv = await client.post("/decide", json=v)
        assert rv.status_code == 200 and rv.json()["decision"] == "ACK"

        # Now A-1 has 10000 again
        ev9 = make_transfer("S-RUSH", seq=9, ts="2026-12-10T22:11:00+06:00", amount=5000)
        r9 = await client.post("/decide", json=ev9)
        assert r9.status_code == 200 and r9.json()["balance_after"] == 5000


def test_parser_variants():
    r1 = compile_rule({
        "id": "R1", "priority": 1, "enabled": True,
        "text": 'If it is not the case that the merchant\'s country is one of these: "BD", "SG", and the amount is more than 10000 Taka, then decline it as card testing and freeze the account, and don\'t check any further rules.'
    })
    assert r1["when"] == {
        "all": [
            {"not": {"fact": "event.merchant.country", "op": "in", "value": ["BD", "SG"]}},
            {"fact": "event.amount", "op": "gt", "value": 10000},
        ]
    }
    assert r1["then"] == {"decision": "DECLINE", "reason": "CARD_TESTING", "freeze": True}
    assert r1["stop"] is True

    r2 = compile_rule({
        "id": "R2", "priority": 2, "enabled": True,
        "text": 'Approve it with no fraud reason when all of an empty list of conditions are met, which is always true. Keep checking the rest.'
    })
    assert r2["when"] == {"all": []}
    assert r2["then"] == {"decision": "APPROVE", "reason": "NONE"}
    assert r2["stop"] is False

    r3 = compile_rule({
        "id": "R3", "priority": 3, "enabled": True,
        "text": 'If whether the payee is new equals the number 1, then hold it for the analysts as mule activity, and keep checking the rest.'
    })
    assert r3["when"] == {"fact": "counterparty.is_new", "op": "eq", "value": 1}

    r4 = compile_rule({
        "id": "R4", "priority": 4, "enabled": True,
        "text": 'If the risk score is 80 or more, then decline it as account takeover, and don\'t check any further rules.'
    })
    assert r4["when"] == {"fact": "__unknown__", "op": "gte", "value": 80}


def test_facts_echo_and_type_mismatch():
    rules = {
        "version": "R-1",
        "default": {"decision": "APPROVE", "reason": "NONE"},
        "rules": [
            {
                "id": "R-TYPE",
                "priority": 1,
                "enabled": True,
                "text": "If whether the payee is new equals the number 1, then decline it as account takeover, and don't check any further rules.",
            },
            {
                "id": "R-DISABLED",
                "priority": 2,
                "enabled": False,
                "text": "If the customer's SIM was swapped 60 minutes ago or less, then hold it for the analysts as account takeover, and keep checking the rest.",
            },
            {
                "id": "R-UNK",
                "priority": 3,
                "enabled": True,
                "text": "If the risk score is 80 or more, then decline it as account takeover, and don't check any further rules.",
            },
        ],
    }
    client = TestClient(app)
    client.post("/decide", json=make_start("S-FACTS", rules=rules))
    r = client.post("/decide", json=make_transfer("S-FACTS", seq=2, amount=1000))
    assert r.status_code == 200
    body = r.json()
    # Type mismatch (bool vs int 1) must NOT match, unknown fact must NOT match
    assert body["decision"] == "APPROVE"
    assert body["matched_rules"] == []
    # Only enabled rule's known non-event fact should be echoed
    assert body["facts"] == {"counterparty.is_new": True}
