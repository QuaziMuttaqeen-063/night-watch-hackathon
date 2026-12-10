import asyncio
import json
import sys
import httpx

BASE_URL = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:8000"


def assert_eq(actual, expected, label):
    if actual != expected:
        raise AssertionError(
            f"\n[FAIL] {label}\n  Expected: {json.dumps(expected, indent=2)}\n  Actual:   {json.dumps(actual, indent=2)}"
        )


async def post_raw(client: httpx.AsyncClient, raw_text: str):
    return await client.post(
        f"{BASE_URL}/decide",
        content=raw_text.encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )


async def post_event(client: httpx.AsyncClient, event: dict):
    return await client.post(f"{BASE_URL}/decide", json=event)


async def test_health(client: httpx.AsyncClient):
    r = await client.get(f"{BASE_URL}/health")
    assert_eq(r.status_code, 200, "GET /health status")
    assert_eq(r.json(), {"status": "ok"}, "GET /health body")
    print("[PASS] 1. Health check")


async def test_night_0(client: httpx.AsyncClient):
    with open("Night_Watch_Night_0.json", "r", encoding="utf-8") as f:
        data = json.load(f)

    # Use a fresh session_id suffix so re-running the test on a running server works cleanly
    import uuid
    sid = f"S-014-{uuid.uuid4().hex[:6]}"
    deliveries = data["deliveries"]
    for d in deliveries:
        d["event"]["session_id"] = sid

    # Build wave order from Night 0 (deliveries 0, 1 sequentially; 2 & 3 as OOO [4, 3]; rest sequentially)
    by_seq = {d["event"]["seq"]: d for d in deliveries}

    async def send_and_check(d):
        r = await post_event(client, d["event"])
        seq = d["event"]["seq"]
        assert_eq(r.status_code, d["status"], f"Night 0 seq={seq} status")
        actual = r.json()
        expected = d["body"]
        for key in ("decision", "reason_codes", "matched_rules", "actions", "balance_after", "facts"):
            if key in expected:
                assert_eq(actual.get(key), expected[key], f"Night 0 seq={seq} field '{key}'")
        if "explanation" in expected:
            assert isinstance(actual.get("explanation"), str) and len(actual["explanation"]) > 0, (
                f"Night 0 seq={seq} missing explanation"
            )

    # seq 1, seq 2
    await send_and_check(by_seq[1])
    await send_and_check(by_seq[2])

    # OOO wave: send seq 4 FIRST, wait 50ms, then send seq 3
    async def send_delayed(d, delay):
        await asyncio.sleep(delay)
        await send_and_check(d)

    await asyncio.gather(
        send_delayed(by_seq[4], 0.0),
        send_delayed(by_seq[3], 0.05),
    )

    # seq 5, 6, 7
    await send_and_check(by_seq[5])
    await send_and_check(by_seq[6])
    await send_and_check(by_seq[7])

    print("[PASS] 2. Night_Watch_Night_0.json (including OOO wave [4, 3] & exact facts)")


async def test_validation(client: httpx.AsyncClient):
    # MALFORMED_JSON
    r = await post_raw(client, "{bad json")
    assert_eq(r.status_code, 400, "MALFORMED_JSON status")
    assert_eq(r.json(), {"error": "MALFORMED_JSON"}, "MALFORMED_JSON body")

    # UNKNOWN_TYPE
    r = await post_event(client, {
        "session_id": "S-VAL",
        "seq": 1,
        "type": "BOGUS_TYPE",
        "ts": "2026-12-10T22:30:00+06:00",
        "received_at": "2026-12-10T22:30:00+06:00",
    })
    assert_eq(r.status_code, 400, "UNKNOWN_TYPE status")
    assert_eq(r.json(), {"error": "UNKNOWN_TYPE"}, "UNKNOWN_TYPE body")

    # UNKNOWN_SESSION
    r = await post_event(client, {
        "session_id": "S-NEVER-STARTED",
        "seq": 2,
        "type": "SESSION_END",
        "ts": "2026-12-10T22:35:00+06:00",
        "received_at": "2026-12-10T22:35:00+06:00",
    })
    assert_eq(r.status_code, 400, "UNKNOWN_SESSION status")
    assert_eq(r.json(), {"error": "UNKNOWN_SESSION"}, "UNKNOWN_SESSION body")

    # MISSING_FIELD (missing ts)
    r = await post_event(client, {
        "session_id": "S-VAL",
        "seq": 1,
        "type": "SESSION_START",
        "received_at": "2026-12-10T22:30:00+06:00",
    })
    assert_eq(r.status_code, 400, "MISSING_FIELD status")
    assert_eq(r.json(), {"error": "MISSING_FIELD"}, "MISSING_FIELD body")

    print("[PASS] 3. Validation (400 error codes)")


async def test_idempotency_gap_and_stale(client: httpx.AsyncClient):
    import uuid
    sid = f"S-GAP-{uuid.uuid4().hex[:6]}"
    start_ev = {
        "session_id": sid,
        "seq": 1,
        "type": "SESSION_START",
        "ts": "2026-12-10T22:30:00+06:00",
        "received_at": "2026-12-10T22:30:00+06:00",
        "config": {
            "night_start": "2026-12-10T22:30:00+06:00",
            "night_end": "2026-12-11T04:00:00+06:00",
            "hold_capacity_per_hour": 1,
            "gap_timeout_ms": 1500,
            "accounts": [
                {"account_id": "A-1", "customer_id": "C-1", "balance": 10000},
                {"account_id": "A-2", "customer_id": "C-2", "balance": 5000},
            ],
            "rules": {
                "version": "R-1",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [],
            },
        },
    }
    r = await post_event(client, start_ev)
    assert_eq(r.status_code, 200, "gap session start")

    # Duplicate seq 1 -> identical ACK
    r_dup = await post_event(client, start_ev)
    assert_eq(r_dup.status_code, 200, "duplicate seq 1 status")

    # Payload mismatch on seq 1 -> 409 PAYLOAD_MISMATCH
    bad_dup = json.loads(json.dumps(start_ev))
    bad_dup["ts"] = "2026-12-10T22:31:00+06:00"
    r_mis = await post_event(client, bad_dup)
    assert_eq(r_mis.status_code, 409, "PAYLOAD_MISMATCH status")
    assert_eq(r_mis.json(), {"error": "PAYLOAD_MISMATCH"}, "PAYLOAD_MISMATCH body")

    # Skip seq 2 completely; send seq 3 -> waits ~1.5s then succeeds
    ev3 = {
        "session_id": sid,
        "seq": 3,
        "type": "SALARY_CREDIT",
        "ts": "2026-12-10T22:40:00+06:00",
        "received_at": "2026-12-10T22:40:00+06:00",
        "customer": {
            "id": "C-1", "segment": "SALARIED", "age_band": "26-35",
            "account_age_days": 100, "last_active_days": 1,
            "avg_monthly_out": 10000, "home_geo": "Dhaka",
        },
        "account_id": "A-1",
        "amount": 2000,
        "source": "ACME Corp",
    }
    r3 = await post_event(client, ev3)
    assert_eq(r3.status_code, 200, "seq 3 after gap timeout")
    assert_eq(r3.json()["balance_after"], 12000, "seq 3 balance_after")

    # Late seq 2 arrives -> 409 STALE_SEQ
    ev2_late = {
        "session_id": sid,
        "seq": 2,
        "type": "SIM_SWAP",
        "ts": "2026-12-10T22:35:00+06:00",
        "received_at": "2026-12-10T22:45:00+06:00",
        "customer": {
            "id": "C-1", "segment": "SALARIED", "age_band": "26-35",
            "account_age_days": 100, "last_active_days": 1,
            "avg_monthly_out": 10000, "home_geo": "Dhaka",
        },
    }
    r2 = await post_event(client, ev2_late)
    assert_eq(r2.status_code, 409, "STALE_SEQ status")
    assert_eq(r2.json(), {"error": "STALE_SEQ"}, "STALE_SEQ body")

    print("[PASS] 4. Idempotency, PAYLOAD_MISMATCH, 1500ms gap timeout & STALE_SEQ")


async def test_rush_hour_and_mechanics(client: httpx.AsyncClient):
    import uuid
    sid = f"S-RUSH-{uuid.uuid4().hex[:6]}"
    cust = {
        "id": "C-1", "segment": "SALARIED", "age_band": "26-35",
        "account_age_days": 100, "last_active_days": 1,
        "avg_monthly_out": 10000, "home_geo": "Dhaka",
    }
    # Start with balance 5000, hold_capacity_per_hour=1
    await post_event(client, {
        "session_id": sid,
        "seq": 1,
        "type": "SESSION_START",
        "ts": "2026-12-10T22:30:00+06:00",
        "received_at": "2026-12-10T22:30:00+06:00",
        "config": {
            "night_start": "2026-12-10T22:30:00+06:00",
            "night_end": "2026-12-11T04:00:00+06:00",
            "hold_capacity_per_hour": 1,
            "gap_timeout_ms": 1500,
            "accounts": [
                {"account_id": "A-1", "customer_id": "C-1", "balance": 5000},
                {"account_id": "A-2", "customer_id": "C-2", "balance": 0},
            ],
            "rules": {
                "version": "R-1",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [
                    {
                        "id": "R-HOLD-1",
                        "priority": 10,
                        "enabled": True,
                        "text": "If the amount is 1500 Taka or more, hold it for the analysts as mule activity, and keep checking the rest.",
                    }
                ],
            },
        },
    })

    # seq 2: INTERNAL transfer of 2000 -> HOLD (uses 1/1 capacity), balance_after=3000, A-2 still 0
    r2 = await post_event(client, {
        "session_id": sid, "seq": 2, "type": "TRANSFER",
        "ts": "2026-12-10T22:31:00+06:00", "received_at": "2026-12-10T22:31:00+06:00",
        "customer": cust, "account_id": "A-1", "amount": 2000, "rail": "INTERNAL",
        "device_id": "D-1", "geo": "Dhaka",
        "counterparty": {"account_id": "A-2", "bank": "Byte City Bank", "name": "Bob", "first_seen": None},
    })
    assert_eq(r2.json()["decision"], "HOLD", "seq 2 first hold")
    assert_eq(r2.json()["balance_after"], 3000, "seq 2 balance reserved")

    # seq 3: another transfer of 2000 in same hour -> HOLD capacity exceeded -> APPROVE!
    r3 = await post_event(client, {
        "session_id": sid, "seq": 3, "type": "TRANSFER",
        "ts": "2026-12-10T22:32:00+06:00", "received_at": "2026-12-10T22:32:00+06:00",
        "customer": cust, "account_id": "A-1", "amount": 2000, "rail": "NPSB",
        "device_id": "D-1", "geo": "Dhaka",
        "counterparty": {"account_id": "X-9", "bank": "Other", "name": "Eve", "first_seen": None},
    })
    assert_eq(r3.json()["decision"], "APPROVE", "seq 3 hold capacity overflow -> APPROVE")
    assert_eq(r3.json()["reason_codes"], ["HOLD_CAPACITY_EXCEEDED"], "seq 3 reason code")
    assert_eq(r3.json()["matched_rules"], ["R-HOLD-1"], "seq 3 keeps matched_rules")
    assert_eq(r3.json()["balance_after"], 1000, "seq 3 balance after debit")

    # seq 4: ANALYST_VERDICT LEGIT on seq 2 -> credits A-2 with 2000
    r4 = await post_event(client, {
        "session_id": sid, "seq": 4, "type": "ANALYST_VERDICT",
        "ts": "2026-12-10T22:33:00+06:00", "received_at": "2026-12-10T22:33:00+06:00",
        "ref_seq": 2, "verdict": "LEGIT",
    })
    assert_eq(r4.status_code, 200, "seq 4 analyst verdict")

    # Rush hour: 10 concurrent BILL_PAY requests of 200 each from A-1 (balance=1000 -> 5 APPROVE, 5 INSUFFICIENT_FUNDS)
    tasks = []
    for i in range(10):
        seq_num = 5 + i
        ev = {
            "session_id": sid, "seq": seq_num, "type": "BILL_PAY",
            "ts": f"2026-12-10T22:34:{10 + i:02d}+06:00",
            "received_at": f"2026-12-10T22:34:{10 + i:02d}+06:00",
            "customer": cust, "account_id": "A-1", "amount": 200, "biller_category": "ELECTRICITY",
        }
        tasks.append(post_event(client, ev))
    results = await asyncio.gather(*tasks)
    decisions = [r.json()["decision"] for r in results]
    assert_eq(decisions.count("APPROVE"), 5, "rush hour exact 5 approvals")
    assert_eq(decisions.count("DECLINE"), 5, "rush hour exact 5 declines")
    assert_eq(results[-1].json()["balance_after"], 0, "rush hour final balance is 0")

    print("[PASS] 5. Rush hour concurrency, Hold capacity overflow & INTERNAL ANALYST_VERDICT")


async def main():
    print(f"Testing Night Watch service at: {BASE_URL}\n")
    async with httpx.AsyncClient(timeout=15.0) as client:
        await test_health(client)
        await test_night_0(client)
        await test_validation(client)
        await test_idempotency_gap_and_stale(client)
        await test_rush_hour_and_mechanics(client)
    print("\nALL TESTS PASSED!")


if __name__ == "__main__":
    asyncio.run(main())