from datetime import datetime, date, timezone, timedelta
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

DHAKA_TZ = timezone(timedelta(hours=6))

MONEY_OUT_TYPES = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}

BUILTIN_FACT_NAMES = {
    "account.balance",
    "txn.hour",
    "txn.geo_is_home",
    "txn.amount_pct_of_monthly_avg",
    "counterparty.is_new",
    "counterparty.first_seen_days",
    "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
}


def get_nested(obj: Dict[str, Any], path: str) -> Any:
    """Resolve a dotted path inside an event dict. Returns None if absent or null."""
    cur: Any = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
        if cur is None:
            return None
    return cur


def _key_account(ev: Dict[str, Any]) -> Any:
    return ev.get("account_id")


def _key_customer(ev: Dict[str, Any]) -> Any:
    return get_nested(ev, "customer.id")


def _key_card(ev: Dict[str, Any]) -> Any:
    return ev.get("card_id")


def _key_device(ev: Dict[str, Any]) -> Any:
    return ev.get("device_id")


def _key_cp_account(ev: Dict[str, Any]) -> Any:
    return get_nested(ev, "counterparty.account_id")


def _is_strict_int(val: Any) -> bool:
    return type(val) is int


def _is_failed_login(ev: Dict[str, Any]) -> bool:
    return ev.get("success") is False


def _is_success_login(ev: Dict[str, Any]) -> bool:
    return ev.get("success") is True


def _is_big_10000(ev: Dict[str, Any]) -> bool:
    amt = ev.get("amount")
    return _is_strict_int(amt) and amt >= 10000


def _is_small_100(ev: Dict[str, Any]) -> bool:
    amt = ev.get("amount")
    return _is_strict_int(amt) and amt <= 100


def _is_new_cp_transfer(ev: Dict[str, Any]) -> bool:
    return get_nested(ev, "counterparty.first_seen") is None


# Feature specification dict:
# kind: "count" | "sum" | "max" | "distinct" | "latest_field" | "mins_since"
FEATURE_SPECS: Dict[str, Dict[str, Any]] = {
    "f.agents_90m": {
        "kind": "distinct",
        "field": "agent_id",
        "types": {"MFS_CASHOUT"},
        "key": _key_account,
        "window": 90,
        "include_current": True,
    },
    "f.bills_20m": {
        "kind": "count",
        "types": {"BILL_PAY"},
        "key": _key_account,
        "window": 20,
        "include_current": False,
    },
    "f.card_30m": {
        "kind": "count",
        "types": {"CARD_TXN"},
        "key": _key_card,
        "window": 30,
        "include_current": False,
    },
    "f.card_cnt_5m": {
        "kind": "count",
        "types": {"CARD_TXN"},
        "key": _key_card,
        "window": 5,
        "include_current": False,
    },
    "f.card_count_10m": {
        "kind": "count",
        "types": {"CARD_TXN"},
        "key": _key_card,
        "window": 10,
        "include_current": False,
    },
    "f.card_max_120m": {
        "kind": "max",
        "field": "amount",
        "types": {"CARD_TXN"},
        "key": _key_card,
        "window": 120,
        "include_current": True,
    },
    "f.card_max_30m": {
        "kind": "max",
        "field": "amount",
        "types": {"CARD_TXN"},
        "key": _key_card,
        "window": 30,
        "include_current": False,
    },
    "f.card_txn_15m": {
        "kind": "count",
        "types": {"CARD_TXN"},
        "key": _key_card,
        "window": 15,
        "include_current": False,
    },
    "f.cash_count_60m": {
        "kind": "count",
        "types": {"MFS_CASHOUT"},
        "key": _key_customer,
        "window": 60,
        "include_current": False,
    },
    "f.cash_max_45m": {
        "kind": "max",
        "field": "amount",
        "types": {"MFS_CASHOUT"},
        "key": _key_account,
        "window": 45,
        "include_current": False,
    },
    "f.cashouts_10m": {
        "kind": "count",
        "types": {"MFS_CASHOUT"},
        "key": _key_account,
        "window": 10,
        "include_current": False,
    },
    "f.cp_senders_30m": {
        "kind": "distinct",
        "field": "account_id",
        "types": {"TRANSFER"},
        "key": _key_cp_account,
        "window": 30,
        "include_current": True,
    },
    "f.cust_amt_60m": {
        "kind": "sum",
        "field": "amount",
        "types": {"TRANSFER", "LOGIN"},
        "key": _key_customer,
        "window": 60,
        "include_current": False,
    },
    "f.dev_big_60m": {
        "kind": "count",
        "types": {"TRANSFER", "MFS_CASHOUT"},
        "key": _key_device,
        "window": 60,
        "filter": _is_big_10000,
        "include_current": False,
    },
    "f.dev_fail_30m": {
        "kind": "count",
        "types": {"LOGIN"},
        "key": _key_device,
        "window": 30,
        "filter": _is_failed_login,
        "include_current": False,
    },
    "f.dev_people_60m": {
        "kind": "distinct",
        "field": "customer.id",
        "types": {"LOGIN", "TRANSFER"},
        "key": _key_device,
        "window": 60,
        "include_current": False,
    },
    "f.devices_60m": {
        "kind": "distinct",
        "field": "device_id",
        "types": {"LOGIN"},
        "key": _key_customer,
        "window": 60,
        "include_current": False,
    },
    "f.failed_25m": {
        "kind": "count",
        "types": {"LOGIN"},
        "key": _key_customer,
        "window": 25,
        "filter": _is_failed_login,
        "include_current": False,
    },
    "f.last_memo": {
        "kind": "latest_field",
        "field": "memo",
        "types": {"TRANSFER"},
        "key": _key_account,
    },
    "f.last_out_memo": {
        "kind": "latest_field",
        "field": "memo",
        "types": {"TRANSFER", "MFS_CASHOUT"},
        "key": _key_account,
    },
    "f.last_reset_method": {
        "kind": "latest_field",
        "field": "method",
        "types": {"PASSWORD_RESET"},
        "key": _key_customer,
    },
    "f.mins_since_device_change": {
        "kind": "mins_since",
        "types": {"DEVICE_CHANGE"},
        "key": _key_customer,
    },
    "f.mins_since_fail": {
        "kind": "mins_since",
        "types": {"LOGIN"},
        "key": _key_customer,
        "filter": _is_failed_login,
    },
    "f.mins_since_login": {
        "kind": "mins_since",
        "types": {"LOGIN"},
        "key": _key_customer,
        "filter": _is_success_login,
    },
    "f.mins_since_out": {
        "kind": "mins_since",
        "types": MONEY_OUT_TYPES,
        "key": _key_account,
    },
    "f.mins_since_reset": {
        "kind": "mins_since",
        "types": {"PASSWORD_RESET"},
        "key": _key_customer,
    },
    "f.mins_since_sim_swap": {
        "kind": "mins_since",
        "types": {"SIM_SWAP"},
        "key": _key_customer,
    },
    "f.new_device": {
        "kind": "latest_field",
        "field": "new_device_id",
        "types": {"DEVICE_CHANGE"},
        "key": _key_customer,
    },
    "f.out_cnt_60m": {
        "kind": "count",
        "types": MONEY_OUT_TYPES,
        "key": _key_account,
        "window": 60,
        "include_current": False,
    },
    "f.out_new_sum_90m": {
        "kind": "sum",
        "field": "amount",
        "types": {"TRANSFER"},
        "key": _key_account,
        "window": 90,
        "filter": _is_new_cp_transfer,
        "include_current": False,
    },
    "f.out_sum_30m_inc": {
        "kind": "sum",
        "field": "amount",
        "types": MONEY_OUT_TYPES,
        "key": _key_account,
        "window": 30,
        "include_current": True,
    },
    "f.payers_60m": {
        "kind": "distinct",
        "field": "account_id",
        "types": {"TRANSFER"},
        "key": _key_cp_account,
        "window": 60,
        "include_current": False,
    },
    "f.senders_15m": {
        "kind": "distinct",
        "field": "account_id",
        "types": {"TRANSFER"},
        "key": _key_cp_account,
        "window": 15,
        "include_current": True,
    },
    "f.senders_to_cp_60m": {
        "kind": "distinct",
        "field": "account_id",
        "types": {"TRANSFER"},
        "key": _key_cp_account,
        "window": 60,
        "include_current": True,
    },
    "f.small_card_10m": {
        "kind": "count",
        "types": {"CARD_TXN"},
        "key": _key_card,
        "window": 10,
        "filter": _is_small_100,
        "include_current": False,
    },
    "f.tr_max_60m": {
        "kind": "max",
        "field": "amount",
        "types": {"TRANSFER"},
        "key": _key_account,
        "window": 60,
        "include_current": False,
    },
}

# Add parameterized window families from the Keyword Table
for _n in (20, 30, 45, 60):
    FEATURE_SPECS[f"f.failed_logins_{_n}m"] = {
        "kind": "count",
        "types": {"LOGIN"},
        "key": _key_customer,
        "window": _n,
        "filter": _is_failed_login,
        "include_current": False,
    }

for _n in (10, 15, 20, 25, 30):
    FEATURE_SPECS[f"f.out_count_{_n}m"] = {
        "kind": "count",
        "types": MONEY_OUT_TYPES,
        "key": _key_account,
        "window": _n,
        "include_current": False,
    }

for _n in (15, 30, 60, 90):
    FEATURE_SPECS[f"f.out_sum_{_n}m"] = {
        "kind": "sum",
        "field": "amount",
        "types": MONEY_OUT_TYPES,
        "key": _key_account,
        "window": _n,
        "include_current": False,
    }


def is_known_fact_or_feature(name: str) -> bool:
    return name in BUILTIN_FACT_NAMES or name in FEATURE_SPECS


def compute_builtin_fact(
    name: str,
    event: Dict[str, Any],
    ev_ts: datetime,
    available_balance: Optional[int],
    confirmed_fraud_payees: Set[str],
    history: List[Tuple[datetime, Dict[str, Any]]],
) -> Any:
    ev_type = event.get("type")

    if name == "account.balance":
        if ev_type not in MONEY_OUT_TYPES:
            return None
        return available_balance

    if name == "txn.hour":
        if ev_type not in MONEY_OUT_TYPES:
            return None
        return ev_ts.astimezone(DHAKA_TZ).hour

    if name == "txn.geo_is_home":
        if ev_type not in MONEY_OUT_TYPES:
            return None
        geo = event.get("geo")
        home_geo = get_nested(event, "customer.home_geo")
        if geo is None or home_geo is None:
            return None
        return geo == home_geo

    if name == "txn.amount_pct_of_monthly_avg":
        if ev_type not in MONEY_OUT_TYPES:
            return None
        amount = event.get("amount")
        avg_out = get_nested(event, "customer.avg_monthly_out")
        if not _is_strict_int(amount) or not _is_strict_int(avg_out):
            return None
        return (amount * 100) // max(1, avg_out)

    if name == "counterparty.is_new":
        if ev_type != "TRANSFER":
            return None
        cp = event.get("counterparty")
        if not isinstance(cp, dict) or "first_seen" not in cp:
            return None
        return cp["first_seen"] is None

    if name == "counterparty.first_seen_days":
        if ev_type != "TRANSFER":
            return None
        first_seen = get_nested(event, "counterparty.first_seen")
        if first_seen is None:
            return None
        first_date = date.fromisoformat(first_seen)
        ev_date = ev_ts.astimezone(DHAKA_TZ).date()
        return (ev_date - first_date).days

    if name == "counterparty.confirmed_fraud":
        if ev_type != "TRANSFER":
            return None
        cp_acc = get_nested(event, "counterparty.account_id")
        if cp_acc is None:
            return None
        return cp_acc in confirmed_fraud_payees

    if name == "counterparty.mins_since_beneficiary_add":
        if ev_type != "TRANSFER":
            return None
        cust_id = _key_customer(event)
        cp_acc = _key_cp_account(event)
        if cust_id is None or cp_acc is None:
            return None
        latest_ts: Optional[datetime] = None
        for past_ts, past_ev in reversed(history):
            if (
                past_ev.get("type") == "BENEFICIARY_ADD"
                and _key_customer(past_ev) == cust_id
                and get_nested(past_ev, "beneficiary.account_id") == cp_acc
            ):
                latest_ts = past_ts
                break
        if latest_ts is None:
            return None
        return int((ev_ts - latest_ts).total_seconds()) // 60

    return None


def compute_feature(
    name: str,
    event: Dict[str, Any],
    ev_ts: datetime,
    history: List[Tuple[datetime, Dict[str, Any]]],
) -> Any:
    spec = FEATURE_SPECS.get(name)
    if spec is None:
        return None

    key_fn: Callable[[Dict[str, Any]], Any] = spec["key"]
    cur_key = key_fn(event)
    if cur_key is None:
        # Spec §1.6 item 3: if current event has no value at feature's key, feature is missing
        return None

    allowed_types: Set[str] = spec["types"]
    filter_fn: Optional[Callable[[Dict[str, Any]], bool]] = spec.get("filter")
    kind: str = spec["kind"]

    if kind == "latest_field":
        field = spec["field"]
        for _, past_ev in reversed(history):
            if past_ev.get("type") not in allowed_types:
                continue
            if key_fn(past_ev) != cur_key:
                continue
            if filter_fn and not filter_fn(past_ev):
                continue
            return get_nested(past_ev, field)
        return None

    if kind == "mins_since":
        for past_ts, past_ev in reversed(history):
            if past_ev.get("type") not in allowed_types:
                continue
            if key_fn(past_ev) != cur_key:
                continue
            if filter_fn and not filter_fn(past_ev):
                continue
            return int((ev_ts - past_ts).total_seconds()) // 60
        return None

    # Windowed aggregations: [t - W*60, t] inclusive
    window_sec = spec["window"] * 60
    include_current: bool = spec.get("include_current", False)

    candidates: List[Dict[str, Any]] = []
    for past_ts, past_ev in history:
        if past_ev.get("type") not in allowed_types:
            continue
        if key_fn(past_ev) != cur_key:
            continue
        diff = (ev_ts - past_ts).total_seconds()
        if diff < 0 or diff > window_sec:
            continue
        if filter_fn and not filter_fn(past_ev):
            continue
        candidates.append(past_ev)

    if include_current:
        if event.get("type") in allowed_types:
            if not filter_fn or filter_fn(event):
                candidates.append(event)

    if kind == "count":
        return len(candidates)

    if kind == "sum":
        field = spec["field"]
        total = 0
        for ev in candidates:
            v = get_nested(ev, field)
            if _is_strict_int(v):
                total += v
        return total

    if kind == "max":
        field = spec["field"]
        best: Optional[int] = None
        for ev in candidates:
            v = get_nested(ev, field)
            if _is_strict_int(v):
                if best is None or v > best:
                    best = v
        return best

    if kind == "distinct":
        field = spec["field"]
        seen: Set[Tuple[type, Any]] = set()
        for ev in candidates:
            v = get_nested(ev, field)
            if v is not None:
                seen.add((type(v), v))
        return len(seen)

    return None


def compute_fact_value(
    fact_name: str,
    event: Dict[str, Any],
    ev_ts: datetime,
    available_balance: Optional[int],
    confirmed_fraud_payees: Set[str],
    history: List[Tuple[datetime, Dict[str, Any]]],
) -> Any:
    if fact_name.startswith("event."):
        return get_nested(event, fact_name[len("event."):])
    if fact_name in BUILTIN_FACT_NAMES:
        return compute_builtin_fact(
            fact_name, event, ev_ts, available_balance, confirmed_fraud_payees, history
        )
    if fact_name in FEATURE_SPECS:
        return compute_feature(fact_name, event, ev_ts, history)
    # Anything not in the keyword table counts as missing
    return None