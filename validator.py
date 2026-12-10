import re
from datetime import datetime, date
from typing import Any, Dict, Optional, Set, Tuple

VALID_EVENT_TYPES = {
    "ANALYST_VERDICT",
    "BENEFICIARY_ADD",
    "BILL_PAY",
    "CARD_TXN",
    "DEVICE_CHANGE",
    "LOGIN",
    "MFS_CASHOUT",
    "PASSWORD_RESET",
    "REMITTANCE_IN",
    "RULES_UPDATE",
    "SALARY_CREDIT",
    "SESSION_END",
    "SESSION_START",
    "SIM_SWAP",
    "TRANSFER",
}

MONEY_IN_TYPES = {"SALARY_CREDIT", "REMITTANCE_IN"}
MONEY_OUT_TYPES = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}
MONEY_TYPES = MONEY_IN_TYPES | MONEY_OUT_TYPES

VALID_SEGMENTS = {"STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"}
VALID_AGE_BANDS = {"18-25", "26-35", "36-45", "46-59", "60+"}
VALID_RAILS = {"NPSB", "BEFTN", "RTGS", "INTERNAL"}
VALID_ENTRY_MODES = {"ONLINE", "POS"}
VALID_VERDICTS = {"FRAUD", "LEGIT"}

TS_REGEX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:\d{2}|Z)$")
DATE_REGEX = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class ValidationError(Exception):
    def __init__(self, status: int, code: str):
        self.status = status
        self.code = code


def is_strict_int(val: Any) -> bool:
    return type(val) is int


def is_strict_bool(val: Any) -> bool:
    return type(val) is bool


def parse_ts(val: Any) -> datetime:
    if not isinstance(val, str) or not TS_REGEX.match(val):
        raise ValidationError(400, "INVALID_FIELD")
    try:
        iso_val = val[:-1] + "+00:00" if val.endswith("Z") else val
        return datetime.fromisoformat(iso_val)
    except ValueError:
        raise ValidationError(400, "INVALID_FIELD")


def parse_date(val: Any) -> date:
    if not isinstance(val, str) or not DATE_REGEX.match(val):
        raise ValidationError(400, "INVALID_FIELD")
    try:
        return date.fromisoformat(val)
    except ValueError:
        raise ValidationError(400, "INVALID_FIELD")


def _require(obj: Dict[str, Any], key: str) -> Any:
    if key not in obj or obj[key] is None:
        raise ValidationError(400, "MISSING_FIELD")
    return obj[key]


def _require_str(obj: Dict[str, Any], key: str) -> str:
    val = _require(obj, key)
    if not isinstance(val, str):
        raise ValidationError(400, "INVALID_FIELD")
    return val


def _require_int(obj: Dict[str, Any], key: str, min_val: Optional[int] = None) -> int:
    val = _require(obj, key)
    if not is_strict_int(val):
        raise ValidationError(400, "INVALID_FIELD")
    if min_val is not None and val < min_val:
        raise ValidationError(400, "INVALID_FIELD")
    return val


def _require_enum(obj: Dict[str, Any], key: str, allowed: Set[str]) -> str:
    val = _require_str(obj, key)
    if val not in allowed:
        raise ValidationError(400, "INVALID_FIELD")
    return val


def _require_dict(obj: Dict[str, Any], key: str) -> Dict[str, Any]:
    val = _require(obj, key)
    if not isinstance(val, dict):
        raise ValidationError(400, "INVALID_FIELD")
    return val


def _validate_customer(event: Dict[str, Any]) -> None:
    cust = _require_dict(event, "customer")
    _require_str(cust, "id")
    _require_enum(cust, "segment", VALID_SEGMENTS)
    _require_enum(cust, "age_band", VALID_AGE_BANDS)
    _require_int(cust, "account_age_days", min_val=0)
    _require_int(cust, "last_active_days", min_val=0)
    _require_int(cust, "avg_monthly_out", min_val=0)
    _require_str(cust, "home_geo")


def _validate_optional_memo(event: Dict[str, Any]) -> None:
    if "memo" in event and event["memo"] is not None:
        if not isinstance(event["memo"], str):
            raise ValidationError(400, "INVALID_FIELD")


def _validate_counterparty(event: Dict[str, Any]) -> Dict[str, Any]:
    cp = _require_dict(event, "counterparty")
    _require_str(cp, "account_id")
    _require_str(cp, "bank")
    _require_str(cp, "name")
    # Spec: first_seen key is required, value may be YYYY-MM-DD or null
    if "first_seen" not in cp:
        raise ValidationError(400, "MISSING_FIELD")
    if cp["first_seen"] is not None:
        parse_date(cp["first_seen"])
    return cp


def _validate_beneficiary(event: Dict[str, Any]) -> None:
    ben = _require_dict(event, "beneficiary")
    _require_str(ben, "account_id")
    _require_str(ben, "bank")
    _require_str(ben, "name")


def _validate_merchant(event: Dict[str, Any]) -> None:
    m = _require_dict(event, "merchant")
    _require_str(m, "id")
    _require_str(m, "category")
    _require_str(m, "country")


def _validate_config(event: Dict[str, Any]) -> None:
    cfg = _require_dict(event, "config")
    parse_ts(_require(cfg, "night_start"))
    parse_ts(_require(cfg, "night_end"))
    _require_int(cfg, "hold_capacity_per_hour", min_val=0)
    _require_int(cfg, "gap_timeout_ms", min_val=0)
    accounts = _require(cfg, "accounts")
    if not isinstance(accounts, list):
        raise ValidationError(400, "INVALID_FIELD")
    for acc in accounts:
        if not isinstance(acc, dict):
            raise ValidationError(400, "INVALID_FIELD")
        _require_str(acc, "account_id")
        _require_str(acc, "customer_id")
        _require_int(acc, "balance", min_val=0)
    _require_dict(cfg, "rules")


def validate_event(
    event: Any, known_sessions: Dict[str, Set[str]]
) -> Tuple[str, int, str, datetime]:
    """
    Validates an incoming event payload.
    known_sessions maps session_id -> set of valid account_ids for that session.
    Returns (session_id, seq, event_type, parsed_ts) or raises ValidationError.
    """
    if not isinstance(event, dict):
        raise ValidationError(400, "MALFORMED_JSON")

    # 1. Envelope validation
    session_id = _require_str(event, "session_id")
    if session_id == "":
        raise ValidationError(400, "INVALID_FIELD")

    seq = _require_int(event, "seq", min_val=1)

    ev_type = _require(event, "type")
    if not isinstance(ev_type, str):
        raise ValidationError(400, "INVALID_FIELD")
    if ev_type not in VALID_EVENT_TYPES:
        raise ValidationError(400, "UNKNOWN_TYPE")

    ts = parse_ts(_require(event, "ts"))
    parse_ts(_require(event, "received_at"))

    # 2. Session existence check
    if ev_type != "SESSION_START" and session_id not in known_sessions:
        raise ValidationError(400, "UNKNOWN_SESSION")

    # 3. Type-specific fields validation
    if ev_type == "SESSION_START":
        if seq != 1:
            raise ValidationError(400, "INVALID_FIELD")
        _validate_config(event)

    elif ev_type == "SESSION_END":
        pass

    elif ev_type == "RULES_UPDATE":
        _require_dict(event, "rules")

    elif ev_type == "ANALYST_VERDICT":
        _require_int(event, "ref_seq", min_val=1)
        _require_enum(event, "verdict", VALID_VERDICTS)

    elif ev_type == "SIM_SWAP":
        _validate_customer(event)

    elif ev_type == "LOGIN":
        _validate_customer(event)
        _require_str(event, "device_id")
        _require_str(event, "geo")
        success = _require(event, "success")
        if not is_strict_bool(success):
            raise ValidationError(400, "INVALID_FIELD")

    elif ev_type == "DEVICE_CHANGE":
        _validate_customer(event)
        _require_str(event, "old_device_id")
        _require_str(event, "new_device_id")

    elif ev_type == "PASSWORD_RESET":
        _validate_customer(event)
        _require_str(event, "device_id")
        _require_str(event, "method")

    elif ev_type == "BENEFICIARY_ADD":
        _validate_customer(event)
        _validate_beneficiary(event)

    elif ev_type == "TRANSFER":
        _validate_customer(event)
        account_id = _require_str(event, "account_id")
        _require_int(event, "amount", min_val=1)
        rail = _require_enum(event, "rail", VALID_RAILS)
        _require_str(event, "device_id")
        _require_str(event, "geo")
        cp = _validate_counterparty(event)
        _validate_optional_memo(event)

        accounts = known_sessions[session_id]
        if account_id not in accounts:
            raise ValidationError(400, "UNKNOWN_ACCOUNT")
        if rail == "INTERNAL" and cp["account_id"] not in accounts:
            raise ValidationError(400, "UNKNOWN_ACCOUNT")

    elif ev_type == "MFS_CASHOUT":
        _validate_customer(event)
        account_id = _require_str(event, "account_id")
        _require_int(event, "amount", min_val=1)
        _require_str(event, "agent_id")
        _require_str(event, "geo")
        _validate_optional_memo(event)

        if account_id not in known_sessions[session_id]:
            raise ValidationError(400, "UNKNOWN_ACCOUNT")

    elif ev_type == "CARD_TXN":
        _validate_customer(event)
        account_id = _require_str(event, "account_id")
        _require_int(event, "amount", min_val=1)
        _require_str(event, "card_id")
        _validate_merchant(event)
        _require_enum(event, "entry_mode", VALID_ENTRY_MODES)

        if account_id not in known_sessions[session_id]:
            raise ValidationError(400, "UNKNOWN_ACCOUNT")

    elif ev_type == "BILL_PAY":
        _validate_customer(event)
        account_id = _require_str(event, "account_id")
        _require_int(event, "amount", min_val=1)
        _require_str(event, "biller_category")

        if account_id not in known_sessions[session_id]:
            raise ValidationError(400, "UNKNOWN_ACCOUNT")

    elif ev_type == "SALARY_CREDIT":
        _validate_customer(event)
        account_id = _require_str(event, "account_id")
        _require_int(event, "amount", min_val=1)
        _require_str(event, "source")

        if account_id not in known_sessions[session_id]:
            raise ValidationError(400, "UNKNOWN_ACCOUNT")

    elif ev_type == "REMITTANCE_IN":
        _validate_customer(event)
        account_id = _require_str(event, "account_id")
        _require_int(event, "amount", min_val=1)
        _require_str(event, "source_country")

        if account_id not in known_sessions[session_id]:
            raise ValidationError(400, "UNKNOWN_ACCOUNT")

    return session_id, seq, ev_type, ts