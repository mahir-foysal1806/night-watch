from datetime import date, datetime
from typing import Any

EVENT_TYPES = {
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

SEGMENTS = {"STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"}
AGE_BANDS = {"18-25", "26-35", "36-45", "46-59", "60+"}
RAILS = {"NPSB", "BEFTN", "RTGS", "INTERNAL"}
ENTRY_MODES = {"ONLINE", "POS"}
VERDICTS = {"FRAUD", "LEGIT"}


class ApiError(Exception):
    def __init__(self, status: int, code: str):
        self.status = status
        self.code = code
        super().__init__(code)


def is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def parse_ts(val: Any) -> datetime:
    if not isinstance(val, str) or "T" not in val:
        raise ApiError(400, "INVALID_FIELD")
    try:
        dt = datetime.fromisoformat(val)
    except ValueError:
        raise ApiError(400, "INVALID_FIELD")
    if dt.tzinfo is None:
        raise ApiError(400, "INVALID_FIELD")
    return dt


def parse_date(val: Any) -> date:
    if not isinstance(val, str) or len(val) != 10:
        raise ApiError(400, "INVALID_FIELD")
    try:
        return date.fromisoformat(val)
    except ValueError:
        raise ApiError(400, "INVALID_FIELD")


def require_field(obj: dict, key: str) -> Any:
    if key not in obj or obj[key] is None:
        raise ApiError(400, "MISSING_FIELD")
    return obj[key]


def require_str(obj: dict, key: str, non_empty: bool = False) -> str:
    val = require_field(obj, key)
    if not isinstance(val, str):
        raise ApiError(400, "INVALID_FIELD")
    if non_empty and not val:
        raise ApiError(400, "INVALID_FIELD")
    return val


def require_int(obj: dict, key: str, min_val: int | None = None) -> int:
    val = require_field(obj, key)
    if not is_int(val):
        raise ApiError(400, "INVALID_FIELD")
    if min_val is not None and val < min_val:
        raise ApiError(400, "INVALID_FIELD")
    return val


def require_bool(obj: dict, key: str) -> bool:
    val = require_field(obj, key)
    if not isinstance(val, bool):
        raise ApiError(400, "INVALID_FIELD")
    return val


def require_enum(obj: dict, key: str, allowed: set[str]) -> str:
    val = require_str(obj, key)
    if val not in allowed:
        raise ApiError(400, "INVALID_FIELD")
    return val


def validate_customer(raw: Any) -> None:
    if not isinstance(raw, dict):
        raise ApiError(400, "INVALID_FIELD")
    require_str(raw, "id", non_empty=True)
    require_enum(raw, "segment", SEGMENTS)
    require_enum(raw, "age_band", AGE_BANDS)
    require_int(raw, "account_age_days", min_val=0)
    require_int(raw, "last_active_days", min_val=0)
    require_int(raw, "avg_monthly_out", min_val=0)
    require_str(raw, "home_geo")


def validate_ruleset(raw: Any) -> None:
    if not isinstance(raw, dict):
        raise ApiError(400, "INVALID_FIELD")
    require_str(raw, "version")
    default = require_field(raw, "default")
    if not isinstance(default, dict):
        raise ApiError(400, "INVALID_FIELD")
    require_str(default, "decision")
    require_str(default, "reason")
    rules = require_field(raw, "rules")
    if not isinstance(rules, list):
        raise ApiError(400, "INVALID_FIELD")
    for r in rules:
        if not isinstance(r, dict):
            raise ApiError(400, "INVALID_FIELD")
        require_str(r, "id")
        require_int(r, "priority")
        require_bool(r, "enabled")
        require_str(r, "text")


def validate_event(data: Any) -> datetime:
    if not isinstance(data, dict):
        raise ApiError(400, "MALFORMED_JSON")

    require_str(data, "session_id", non_empty=True)
    require_int(data, "seq", min_val=1)
    ev_type = require_str(data, "type", non_empty=True)
    ts = parse_ts(require_field(data, "ts"))
    recv = parse_ts(require_field(data, "received_at"))
    if recv < ts:
        raise ApiError(400, "INVALID_FIELD")

    if ev_type not in EVENT_TYPES:
        raise ApiError(400, "UNKNOWN_TYPE")

    if ev_type == "SESSION_START":
        cfg = require_field(data, "config")
        if not isinstance(cfg, dict):
            raise ApiError(400, "INVALID_FIELD")
        parse_ts(require_field(cfg, "night_start"))
        parse_ts(require_field(cfg, "night_end"))
        require_int(cfg, "hold_capacity_per_hour", min_val=0)
        require_int(cfg, "gap_timeout_ms", min_val=0)
        accounts = require_field(cfg, "accounts")
        if not isinstance(accounts, list):
            raise ApiError(400, "INVALID_FIELD")
        for acc in accounts:
            if not isinstance(acc, dict):
                raise ApiError(400, "INVALID_FIELD")
            require_str(acc, "account_id", non_empty=True)
            require_str(acc, "customer_id", non_empty=True)
            require_int(acc, "balance", min_val=0)
        validate_ruleset(require_field(cfg, "rules"))

    elif ev_type == "RULES_UPDATE":
        validate_ruleset(require_field(data, "rules"))

    elif ev_type == "SESSION_END":
        pass

    elif ev_type == "ANALYST_VERDICT":
        require_int(data, "ref_seq", min_val=1)
        require_enum(data, "verdict", VERDICTS)

    elif ev_type == "SIM_SWAP":
        validate_customer(require_field(data, "customer"))

    elif ev_type == "LOGIN":
        validate_customer(require_field(data, "customer"))
        require_str(data, "device_id")
        require_str(data, "geo")
        require_bool(data, "success")

    elif ev_type == "DEVICE_CHANGE":
        validate_customer(require_field(data, "customer"))
        require_str(data, "old_device_id")
        require_str(data, "new_device_id")

    elif ev_type == "PASSWORD_RESET":
        validate_customer(require_field(data, "customer"))
        require_str(data, "device_id")
        require_str(data, "method")

    elif ev_type == "BENEFICIARY_ADD":
        validate_customer(require_field(data, "customer"))
        ben = require_field(data, "beneficiary")
        if not isinstance(ben, dict):
            raise ApiError(400, "INVALID_FIELD")
        require_str(ben, "account_id")
        require_str(ben, "bank")
        require_str(ben, "name")

    elif ev_type == "TRANSFER":
        validate_customer(require_field(data, "customer"))
        require_str(data, "account_id", non_empty=True)
        require_int(data, "amount", min_val=1)
        require_enum(data, "rail", RAILS)
        require_str(data, "device_id")
        require_str(data, "geo")
        cp = require_field(data, "counterparty")
        if not isinstance(cp, dict):
            raise ApiError(400, "INVALID_FIELD")
        require_str(cp, "account_id", non_empty=True)
        require_str(cp, "bank")
        require_str(cp, "name")
        if "first_seen" not in cp:
            raise ApiError(400, "MISSING_FIELD")
        if cp["first_seen"] is not None:
            parse_date(cp["first_seen"])
        if "memo" in data and data["memo"] is not None and not isinstance(data["memo"], str):
            raise ApiError(400, "INVALID_FIELD")

    elif ev_type == "MFS_CASHOUT":
        validate_customer(require_field(data, "customer"))
        require_str(data, "account_id", non_empty=True)
        require_int(data, "amount", min_val=1)
        require_str(data, "agent_id")
        require_str(data, "geo")
        if "memo" in data and data["memo"] is not None and not isinstance(data["memo"], str):
            raise ApiError(400, "INVALID_FIELD")

    elif ev_type == "CARD_TXN":
        validate_customer(require_field(data, "customer"))
        require_str(data, "account_id", non_empty=True)
        require_int(data, "amount", min_val=1)
        require_str(data, "card_id")
        merch = require_field(data, "merchant")
        if not isinstance(merch, dict):
            raise ApiError(400, "INVALID_FIELD")
        require_str(merch, "id")
        require_str(merch, "category")
        require_str(merch, "country")
        require_enum(data, "entry_mode", ENTRY_MODES)

    elif ev_type == "BILL_PAY":
        validate_customer(require_field(data, "customer"))
        require_str(data, "account_id", non_empty=True)
        require_int(data, "amount", min_val=1)
        require_str(data, "biller_category")

    elif ev_type in MONEY_IN_TYPES:
        validate_customer(require_field(data, "customer"))
        require_str(data, "account_id", non_empty=True)
        require_int(data, "amount", min_val=1)
        if ev_type == "SALARY_CREDIT":
            require_str(data, "source")
        else:
            require_str(data, "source_country")

    return ts
