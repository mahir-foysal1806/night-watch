import re
from typing import Any

REASON_PHRASES = [
    ("account takeover", "ACCOUNT_TAKEOVER"),
    ("mule activity", "MULE_ACTIVITY"),
    ("social engineering scam", "SOCIAL_ENGINEERING_SCAM"),
    ("card testing", "CARD_TESTING"),
    ("dormant reactivation", "DORMANT_REACTIVATION"),
    ("no fraud reason", "NONE"),
]

EVENT_TYPE_WORDS = {
    "transfer": "TRANSFER",
    "transfers": "TRANSFER",
    "mfs cash-out": "MFS_CASHOUT",
    "mfs cashout": "MFS_CASHOUT",
    "mfs cash-outs": "MFS_CASHOUT",
    "card payment": "CARD_TXN",
    "card payments": "CARD_TXN",
    "bill payment": "BILL_PAY",
    "bill payments": "BILL_PAY",
    "login": "LOGIN",
    "device change": "DEVICE_CHANGE",
    "sim swap": "SIM_SWAP",
    "password reset": "PASSWORD_RESET",
    "beneficiary add": "BENEFICIARY_ADD",
    "salary credit": "SALARY_CREDIT",
    "incoming remittance": "REMITTANCE_IN",
    "analyst verdict": "ANALYST_VERDICT",
}

SEGMENT_WORDS = {
    "student": "STUDENT",
    "salaried": "SALARIED",
    "business": "BUSINESS",
    "elderly": "ELDERLY",
    "expat family": "EXPAT_FAMILY",
    "expat_family": "EXPAT_FAMILY",
    "general": "GENERAL",
}

AGE_BAND_WORDS = {
    "18-25": "18-25",
    "26-35": "26-35",
    "36-45": "36-45",
    "46-59": "46-59",
    "60+": "60+",
    "aged 60 or more": "60+",
    "60 or older": "60+",
}

RAIL_WORDS = {"npsb": "NPSB", "beftn": "BEFTN", "rtgs": "RTGS", "internal": "INTERNAL"}
ENTRY_MODE_WORDS = {"online": "ONLINE", "pos": "POS", "point of sale": "POS"}
VERDICT_WORDS = {"fraud": "FRAUD", "legit": "LEGIT"}


def _mask_quotes(text: str) -> tuple[str, list[str]]:
    quotes: list[str] = []

    def repl(m: re.Match) -> str:
        idx = len(quotes)
        quotes.append(m.group(1))
        return f"\x00Q{idx}\x00"

    masked = re.sub(r'"([^"]*)"', repl, text)
    return masked, quotes


def _unmask_str(s: str, quotes: list[str]) -> str:
    return re.sub(r"\x00Q(\d+)\x00", lambda m: quotes[int(m.group(1))], s)


def _extract_outcome_and_cond(text: str) -> tuple[str, dict, bool]:
    t = text.strip()
    stop: bool | None = None

    # Extract stop clause
    stop_patterns = [
        (r"(?:,?\s*and\s+|\.\s*|,\s*)(?:once that matches,?\s*)?(?:don't|do not)\s+check\s+any\s+further\s+rules\.?", True),
        (r"(?:,?\s*and\s+|\.\s*|,\s*)(?:once that matches,?\s*)?keep\s+checking\s+the\s+rest\.?", False),
    ]
    for pat, val in stop_patterns:
        m = re.search(pat, t, re.IGNORECASE)
        if m:
            stop = val
            t = (t[: m.start()] + " " + t[m.end() :]).strip()
            break

    if stop is None:
        raise ValueError("Missing stop clause")

    t = re.sub(r"\s+", " ", t).strip().rstrip(".")

    # Check if condition starts with "If " / "When " and outcome is after ", then " or ", "
    cond_part = None
    outcome_part = None

    m_then = re.match(r"^(?:if|when)\s+(.+?),\s*then\s+(.+)$", t, re.IGNORECASE)
    if m_then:
        cond_part, outcome_part = m_then.group(1), m_then.group(2)
    else:
        # Outcome first: "<outcome> when/if <cond>"
        m_first = re.match(
            r"^((?:approve|hold|decline)\b.+?)\s+(?:when|if)\s+(.+)$",
            t,
            re.IGNORECASE,
        )
        if m_first:
            outcome_part, cond_part = m_first.group(1), m_first.group(2)
        else:
            # Fallback: "If <cond>, <approve|hold|decline ...>"
            m_if = re.match(
                r"^(?:if|when)\s+(.+),\s*((?:approve|hold|decline)\b.+)$",
                t,
                re.IGNORECASE,
            )
            if m_if:
                cond_part, outcome_part = m_if.group(1), m_if.group(2)

    if not cond_part or not outcome_part:
        raise ValueError(f"Cannot split condition and outcome: {text}")

    out_low = outcome_part.lower()
    if re.search(r"\bapprove\b", out_low):
        decision = "APPROVE"
    elif re.search(r"\bhold\b", out_low):
        decision = "HOLD"
    elif re.search(r"\bdecline\b", out_low):
        decision = "DECLINE"
    else:
        raise ValueError(f"Unknown decision in outcome: {outcome_part}")

    reason = None
    for phrase, code in REASON_PHRASES:
        if phrase in out_low:
            reason = code
            break
    if reason is None:
        raise ValueError(f"Unknown reason in outcome: {outcome_part}")

    freeze = decision == "DECLINE" and "freeze the account" in out_low

    then_obj: dict[str, Any] = {"decision": decision, "reason": reason}
    if decision == "DECLINE":
        then_obj["freeze"] = freeze

    return cond_part.strip(), then_obj, stop


def _split_top_level(s: str, sep_word: str) -> list[str]:
    # Split by `sep_word` ("and" or "or") at paren depth 0, not inside "both...and" / "either...or"
    # We tokenize by words/parens/commas.
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    # Also track "both" / "either" nesting so their matching "and" / "or" isn't split at top level
    both_depth = 0
    either_depth = 0

    tokens = re.split(r"(\s+|,|\(|\)|:)", s)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if tok == "(":
            depth += 1
            buf.append(tok)
        elif tok == ")":
            depth = max(0, depth - 1)
            buf.append(tok)
        elif depth == 0:
            if low == "both":
                both_depth += 1
                buf.append(tok)
            elif low == "either":
                either_depth += 1
                buf.append(tok)
            elif low == "and" and sep_word == "and":
                if both_depth > 0:
                    both_depth -= 1
                    buf.append(tok)
                else:
                    parts.append("".join(buf).strip(" ,"))
                    buf = []
            elif low == "or" and sep_word == "or":
                next_word = ""
                for j in range(i + 1, len(tokens)):
                    if tokens[j].strip():
                        next_word = tokens[j].lower()
                        break
                prev_word = ""
                for j in range(i - 1, -1, -1):
                    if tokens[j].strip():
                        prev_word = tokens[j].lower()
                        break
                if next_word in ("more", "less", "null", "logins", "mfs") or prev_word in ("transfers", "missing"):
                    buf.append(tok)
                elif either_depth > 0:
                    either_depth -= 1
                    buf.append(tok)
                else:
                    parts.append("".join(buf).strip(" ,"))
                    buf = []
            else:
                buf.append(tok)
        else:
            buf.append(tok)
        i += 1

    tail = "".join(buf).strip(" ,")
    if tail:
        parts.append(tail)
    return [p for p in parts if p]


def _split_list_items(s: str) -> list[str]:
    # Split comma-separated list with final ", and " / " and " / ", or " / " or "
    parts = _split_top_level(s, "and")
    if len(parts) == 1:
        parts = _split_top_level(s, "or")
    out: list[str] = []
    for p in parts:
        # Split on top-level commas
        sub = re.split(r",(?![^\(]*\))", p)
        for item in sub:
            cleaned = item.strip()
            if cleaned:
                out.append(cleaned)
    return out


def _parse_value_token(raw: str, quotes: list[str], fact: str | None = None) -> Any:
    s = raw.strip().rstrip(".")
    low = s.lower()

    m_str = re.match(r"^(?:the\s+string\s+)?\x00Q(\d+)\x00$", s, re.IGNORECASE)
    if m_str:
        return quotes[int(m_str.group(1))]

    m_num = re.match(r"^(?:the\s+number\s+)?(-?\d+)(?:\s+(?:taka|minutes?|days?|times?|percent|%))?$", low)
    if m_num:
        return int(m_num.group(1))

    if low == "true":
        return True
    if low == "false":
        return False
    if low == "null":
        return None

    if low in RAIL_WORDS:
        return RAIL_WORDS[low]
    if low in SEGMENT_WORDS:
        return SEGMENT_WORDS[low]
    if low in AGE_BAND_WORDS:
        return AGE_BAND_WORDS[low]
    if low in ENTRY_MODE_WORDS:
        return ENTRY_MODE_WORDS[low]
    if low in VERDICT_WORDS:
        return VERDICT_WORDS[low]
    if low in EVENT_TYPE_WORDS:
        return EVENT_TYPE_WORDS[low]

    # Check if unmasked string
    unmasked = _unmask_str(s, quotes)
    if unmasked != s:
        return unmasked
    return s


def _parse_value_list(raw: str, quotes: list[str]) -> list[Any]:
    s = raw.strip().rstrip(".")
    if "empty list" in s.lower():
        return []
    # Split by commas and "and" / "or"
    items = re.split(r"\s*,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+", s)
    return [_parse_value_token(it, quotes) for it in items if it.strip()]


def _resolve_fact_phrase(phrase: str) -> str:
    p = re.sub(r"\s+", " ", phrase.lower()).strip()

    # Check window features first
    m_win = re.search(r"(?:in|over)\s+the\s+(\d+)\s+minutes?\s+before\s+this", p)
    if not m_win:
        m_win = re.search(r"(\d+)\s+minutes?\s+ago\s+or\s+less", p)
    win = int(m_win.group(1)) if m_win else None

    # Mins since
    if "sim" in p and "swap" in p:
        return "f.mins_since_sim_swap"
    if "device change" in p or "changed" in p and "device" in p:
        if "new device" in p:
            return "f.new_device"
        return "f.mins_since_device_change"
    if "password reset" in p or "reset" in p and "password" in p:
        if "method" in p:
            return "f.last_reset_method"
        return "f.mins_since_reset"
    if "beneficiary" in p and ("added" in p or "add" in p):
        return "counterparty.mins_since_beneficiary_add"

    if "failed" in p and "log" in p:
        if "device" in p and win == 30:
            return "f.dev_fail_30m"
        if "minutes" in p and win is None:
            return "f.mins_since_fail"
        if win == 25:
            return "f.failed_25m"
        if win in (20, 30, 45, 60):
            return f"f.failed_logins_{win}m"

    if "outgoing payment" in p or ("transfers" in p and "mfs cash-outs" in p and "card payments" in p):
        if "sum" in p or "total" in p:
            if "including" in p or "also counts" in p:
                return "f.out_sum_30m_inc"
            if win in (15, 30, 60, 90):
                return f"f.out_sum_{win}m"
        if win == 60:
            return "f.out_cnt_60m"
        if win in (10, 15, 20, 25, 30):
            return f"f.out_count_{win}m"
        if "minutes" in p and win is None:
            return "f.mins_since_out"

    if "different" in p and "agent" in p and win == 90:
        return "f.agents_90m"
    if "bill payment" in p and win == 20:
        return "f.bills_20m"
    if "card payment" in p or "card_txn" in p:
        if "100" in p and win == 10:
            return "f.small_card_10m"
        if "largest" in p or "max" in p:
            if win == 120:
                return "f.card_max_120m"
            if win == 30:
                return "f.card_max_30m"
        if win == 5:
            return "f.card_cnt_5m"
        if win == 10:
            return "f.card_count_10m"
        if win == 15:
            return "f.card_txn_15m"
        if win == 30:
            return "f.card_30m"
    if "10000" in p and win == 60:
        return "f.dev_big_60m"
    if "mfs cash-out" in p or "cash-out" in p:
        if "largest" in p or "max" in p:
            return "f.cash_max_45m"
        if win == 60:
            return "f.cash_count_60m"
        if win == 10:
            return "f.cashouts_10m"
    if "different" in p and ("sender" in p or "payer" in p or ("account" in p and "payee" in p)):
        if win == 30:
            return "f.cp_senders_30m"
        if win == 15:
            return "f.senders_15m"
        if win == 60:
            if "including" in p or "also counts" in p:
                return "f.senders_to_cp_60m"
            return "f.payers_60m"
    if ("different customers" in p or "different people" in p) and win == 60:
        return "f.dev_people_60m"
    if ("different devices" in p or ("different" in p and "device" in p)) and win == 60:
        return "f.devices_60m"
    if "sum" in p and "never paid before" in p and win == 90:
        return "f.out_new_sum_90m"
    if "sum" in p and ("transfers or logins" in p or "customer" in p) and win == 60:
        return "f.cust_amt_60m"
    if ("largest" in p or "max" in p) and "transfer" in p and win == 60:
        return "f.tr_max_60m"
    if "last" in p and "memo" in p:
        if "mfs" in p or "outgoing" in p:
            return "f.last_out_memo"
        return "f.last_memo"
    if "minutes" in p and "login" in p and "succeeded" in p:
        return "f.mins_since_login"

    # Built-in facts
    if "available balance" in p or "account balance" in p:
        return "account.balance"
    if "hour" in p and "dhaka" in p:
        return "txn.hour"
    if "home" in p and ("city" in p or "district" in p or "geo" in p) and ("same" in p or "is" in p or "matches" in p):
        return "txn.geo_is_home"
    if ("percent" in p or "percentage" in p or "%" in p or "pct" in p) and ("monthly" in p or "average" in p):
        return "txn.amount_pct_of_monthly_avg"
    if "never paid before" in p or ("payee" in p and "new" in p):
        return "counterparty.is_new"
    if "first paid" in p and "days" in p:
        return "counterparty.first_seen_days"
    if "confirmed" in p and "fraud" in p:
        return "counterparty.confirmed_fraud"

    # Event fields
    if "event type" in p or "type of event" in p:
        return "event.type"
    if "amount" in p and "monthly" not in p:
        return "event.amount"
    if "rail" in p:
        return "event.rail"
    if "memo" in p:
        return "event.memo"
    if "segment" in p:
        return "event.customer.segment"
    if "age band" in p or "age" in p:
        return "event.customer.age_band"
    if "account age" in p or "opened" in p:
        return "event.customer.account_age_days"
    if "last active" in p or "inactive" in p:
        return "event.customer.last_active_days"
    if "average monthly" in p:
        return "event.customer.avg_monthly_out"
    if "home" in p and ("city" in p or "district" in p or "geo" in p):
        return "event.customer.home_geo"
    if "device" in p:
        if "old" in p:
            return "event.old_device_id"
        if "new" in p:
            return "event.new_device_id"
        return "event.device_id"
    if "merchant" in p:
        if "category" in p or "sells" in p:
            return "event.merchant.category"
        if "country" in p:
            return "event.merchant.country"
        return "event.merchant.id"
    if "entry mode" in p or "card was used" in p:
        return "event.entry_mode"
    if "biller" in p or "kind of bill" in p:
        return "event.biller_category"
    if "source country" in p or "remittance came from" in p:
        return "event.source_country"
    if "salary" in p and "paid" in p:
        return "event.source"
    if "payee" in p or "counterparty" in p:
        if "bank" in p:
            return "event.counterparty.bank"
        if "name" in p:
            return "event.counterparty.name"
        if "first_seen" in p or "first seen" in p:
            return "event.counterparty.first_seen"
        return "event.counterparty.account_id"
    if "agent" in p:
        return "event.agent_id"
    if "card" in p:
        return "event.card_id"
    if "geo" in p or "city" in p or "district" in p or "place" in p:
        return "event.geo"
    if "account" in p:
        return "event.account_id"

    return "__unknown__"


def _parse_leaf(clause: str, quotes: list[str]) -> dict:
    s = re.sub(r"\s+", " ", clause.strip()).strip(" .")
    low = s.lower()

    # Special idiomatic shorthands
    if re.search(r"payee\s+(?:they|this customer|the customer)\s+(?:have|has)\s+never\s+paid\s+before", low):
        return {"fact": "counterparty.is_new", "op": "eq", "value": True}

    m_ago = re.search(r"^(.+?)\s+(-?\d+)\s+minutes?\s+ago\s+or\s+(less|more)$", s, re.IGNORECASE)
    if m_ago:
        op = "lte" if m_ago.group(3).lower() == "less" else "gte"
        return {"fact": _resolve_fact_phrase(m_ago.group(1)), "op": op, "value": int(m_ago.group(2))}

    if "confirmed" in low and "fraudster" in low:
        return {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": True}

    if re.search(r"(?:sent\s+by|rail\s+is)\s+(npsb|beftn|rtgs|internal)\b", low):
        m = re.search(r"\b(npsb|beftn|rtgs|internal)\b", low)
        return {"fact": "event.rail", "op": "eq", "value": m.group(1).upper()}

    if re.search(r"aged?\s+60\s+or\s+more", low):
        return {"fact": "event.customer.age_band", "op": "eq", "value": "60+"}

    if re.search(r"\b(?:is|are)\s+elderly\b|\belderly\s+customer", low):
        return {"fact": "event.customer.segment", "op": "eq", "value": "ELDERLY"}

    if "is missing or null" in low:
        subj = re.sub(r"\s+is\s+missing\s+or\s+null.*$", "", s, flags=re.IGNORECASE)
        return {"fact": _resolve_fact_phrase(subj), "op": "is_missing", "value": None}

    m_ca = re.search(r"^(.+?)\s+contains\s+any\s+of\s+these(?:,\s*ignoring\s+case)?\s*:\s*(.+)$", s, re.IGNORECASE)
    if m_ca:
        fact = _resolve_fact_phrase(m_ca.group(1))
        vals = _parse_value_list(m_ca.group(2), quotes)
        return {"fact": fact, "op": "contains_any", "value": vals}

    m_in = re.search(r"^(.+?)\s+is\s+(one|none)\s+of(?:\s+these)?\s*:?\s*(.+)$", s, re.IGNORECASE)
    if m_in:
        fact = _resolve_fact_phrase(m_in.group(1))
        op = "in" if m_in.group(2).lower() == "one" else "not_in"
        vals = _parse_value_list(m_in.group(3), quotes)
        return {"fact": fact, "op": op, "value": vals}

    m_neq = re.search(r"^(.+?)\s+(?:is\s+not\s+equal\s+to|is\s+something\s+other\s+than|does\s+not\s+equal)\s+(.+)$", s, re.IGNORECASE)
    if m_neq:
        fact = _resolve_fact_phrase(m_neq.group(1))
        val = _parse_value_token(m_neq.group(2), quotes, fact)
        return {"fact": fact, "op": "neq", "value": val}

    # Numeric comparisons: match trailing comparison first ("... is 3 or more", "... is at least 2")
    m_num_post = re.search(r"^(.+)\s+(-?\d+)(?:\s+(?:taka|minutes?|days?|times?|%))?\s+or\s+(more|less)$", s, re.IGNORECASE)
    if not m_num_post:
        m_num_post = re.search(r"^(.+?)\s+(-?\d+)(?:\s+(?:taka|minutes?|days?|times?|%))?\s+or\s+(more|less)(.*)$", s, re.IGNORECASE)
    if m_num_post:
        tail = m_num_post.group(4) if m_num_post.lastindex == 4 else ""
        fact = _resolve_fact_phrase(m_num_post.group(1) + " " + tail)
        op = "gte" if m_num_post.group(3).lower() == "more" else "lte"
        return {"fact": fact, "op": op, "value": int(m_num_post.group(2))}

    m_num_pre = re.search(
        r"^(.+)\s+(at\s+least|no\s+more\s+than|at\s+most|more\s+than|greater\s+than|less\s+than|fewer\s+than)\s+(-?\d+)(?:\s+(?:taka|minutes?|days?|times?|%))?$",
        s,
        re.IGNORECASE,
    )
    if not m_num_pre:
        m_num_pre = re.search(
            r"^(.+?)\s+(at\s+least|no\s+more\s+than|at\s+most|more\s+than|greater\s+than|less\s+than|fewer\s+than)\s+(-?\d+)(?:\s+(?:taka|minutes?|days?|times?|%))?(.*)$",
            s,
            re.IGNORECASE,
        )
    if m_num_pre:
        tail = m_num_pre.group(4) if m_num_pre.lastindex == 4 else ""
        phrase = m_num_pre.group(1) + " " + tail
        kw = re.sub(r"\s+", " ", m_num_pre.group(2).lower())
        op_map = {
            "at least": "gte",
            "no more than": "lte",
            "at most": "lte",
            "more than": "gt",
            "greater than": "gt",
            "less than": "lt",
            "fewer than": "lt",
        }
        return {"fact": _resolve_fact_phrase(phrase), "op": op_map[kw], "value": int(m_num_pre.group(3))}

    m_eq = re.search(r"^(.+?)\s+(?:is\s+equal\s+to|equals)\s+(.+)$", s, re.IGNORECASE)
    if not m_eq:
        m_eq = re.search(r"^(.+?)\s+(?:is|was)\s+(.+)$", s, re.IGNORECASE)
    if m_eq:
        fact = _resolve_fact_phrase(m_eq.group(1))
        val = _parse_value_token(m_eq.group(2), quotes, fact)
        return {"fact": fact, "op": "eq", "value": val}

    raise ValueError(f"Cannot parse leaf condition: {s}")


def _parse_cond(s: str, quotes: list[str]) -> dict:
    s = s.strip().strip(",")
    low = s.lower()

    if "empty list of conditions" in low:
        if low.startswith("all"):
            return {"all": []}
        return {"any": []}

    # Strip outer parens if they wrap the whole string
    if s.startswith("(") and s.endswith(")"):
        depth = 0
        wraps = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(s) - 1:
                    wraps = False
                    break
        if wraps:
            return _parse_cond(s[1:-1], quotes)

    # Spoken group headers: "three things come together: ..." / "all of these: ..." / "any one of these: ..."
    m_hdr = re.match(
        r"^(?:(all|any(?:\s+one)?)\s+of\s+(?:these|the\s+following)|(?:two|three|four|five|\d+)\s+things(?:\s+come\s+together)?)\s*:\s*(.+)$",
        s,
        re.IGNORECASE,
    )
    if m_hdr:
        kind = "any" if (m_hdr.group(1) and m_hdr.group(1).lower().startswith("any")) else "all"
        items = _split_list_items(m_hdr.group(2))
        return {kind: [_parse_cond(it, quotes) for it in items]}

    # Top-level "and"
    and_parts = _split_top_level(s, "and")
    if len(and_parts) > 1:
        cleaned = [re.sub(r"^on\s+top\s+of\s+both\s+of\s+those\s+", "", p, flags=re.IGNORECASE) for p in and_parts]
        return {"all": [_parse_cond(p, quotes) for p in cleaned]}

    # Top-level "or"
    or_parts = _split_top_level(s, "or")
    if len(or_parts) > 1:
        return {"any": [_parse_cond(p, quotes) for p in or_parts]}

    if low.startswith("it is not the case that "):
        return {"not": _parse_cond(s[len("it is not the case that ") :], quotes)}

    # "both A and B"
    m_both = re.match(r"^both\s+(.+)$", s, re.IGNORECASE)
    if m_both:
        parts = _split_top_level(m_both.group(1), "and")
        if len(parts) > 1:
            return {"all": [_parse_cond(p, quotes) for p in parts]}

    # "either A or B"
    m_either = re.match(r"^either\s+(.+)$", s, re.IGNORECASE)
    if m_either:
        parts = _split_top_level(m_either.group(1), "or")
        if len(parts) > 1:
            return {"any": [_parse_cond(p, quotes) for p in parts]}

    return _parse_leaf(s, quotes)


def compile_rule(raw: dict) -> dict:
    masked, quotes = _mask_quotes(raw["text"])
    cond_text, then_obj, stop = _extract_outcome_and_cond(masked)
    when = _parse_cond(cond_text, quotes)
    return {
        "id": raw["id"],
        "priority": raw["priority"],
        "enabled": raw["enabled"],
        "when": when,
        "then": then_obj,
        "stop": stop,
    }


def compile_ruleset(raw: dict) -> dict:
    compiled_rules = []
    for r in raw["rules"]:
        compiled_rules.append(compile_rule(r))
    return {
        "version": raw["version"],
        "default": raw["default"],
        "rules": compiled_rules,
    }
