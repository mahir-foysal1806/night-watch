from datetime import date, datetime, timedelta, timezone
from typing import Any
import unicodedata

from app.models import MONEY_IN_TYPES, MONEY_OUT_TYPES, is_int, parse_ts
from app.parser import compile_ruleset

DHAKA_TZ = timezone(timedelta(hours=6))

DECISION_RANK = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}

ALL_BUILTIN_FACTS = {
    "account.balance",
    "txn.hour",
    "txn.geo_is_home",
    "txn.amount_pct_of_monthly_avg",
    "counterparty.is_new",
    "counterparty.first_seen_days",
    "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
}


def _same_type_eq(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if is_int(a) or is_int(b):
        return is_int(a) and is_int(b) and a == b
    return type(a) is type(b) and a == b


def _get_event_field(ev: dict, path: str) -> Any:
    cur: Any = ev
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _eval_op(fact_val: Any, op: str, target: Any) -> bool:
    if op == "is_missing":
        return fact_val is None
    if fact_val is None:
        return False
    if op == "eq":
        return _same_type_eq(fact_val, target)
    if op == "neq":
        return not _same_type_eq(fact_val, target)
    if op in ("gt", "gte", "lt", "lte"):
        if not (is_int(fact_val) and is_int(target)):
            return False
        if op == "gt":
            return fact_val > target
        if op == "gte":
            return fact_val >= target
        if op == "lt":
            return fact_val < target
        return fact_val <= target
    if op == "in":
        if not isinstance(target, list):
            return False
        return any(_same_type_eq(fact_val, x) for x in target)
    if op == "not_in":
        if not isinstance(target, list):
            return False
        return not any(_same_type_eq(fact_val, x) for x in target)
    if op == "contains_any":
        if not isinstance(fact_val, str) or not isinstance(target, list):
            return False
        norm_fact = unicodedata.normalize("NFC", fact_val).lower()
        for item in target:
            if isinstance(item, str):
                if unicodedata.normalize("NFC", item).lower() in norm_fact:
                    return True
        return False
    return False


def _eval_cond(cond: dict, facts_ctx: dict[str, Any], ev: dict) -> bool:
    if "all" in cond:
        return all(_eval_cond(c, facts_ctx, ev) for c in cond["all"])
    if "any" in cond:
        return any(_eval_cond(c, facts_ctx, ev) for c in cond["any"])
    if "not" in cond:
        return not _eval_cond(cond["not"], facts_ctx, ev)

    fact_name = cond["fact"]
    if fact_name.startswith("event."):
        val = _get_event_field(ev, fact_name[6:])
    else:
        val = facts_ctx.get(fact_name)
    return _eval_op(val, cond["op"], cond["value"])


def _collect_rule_facts(cond: dict, out: set[str]) -> None:
    if "all" in cond:
        for c in cond["all"]:
            _collect_rule_facts(c, out)
    elif "any" in cond:
        for c in cond["any"]:
            _collect_rule_facts(c, out)
    elif "not" in cond:
        _collect_rule_facts(cond["not"], out)
    elif "fact" in cond:
        f = cond["fact"]
        if not f.startswith("event."):
            out.add(f)


class EngineSession:
    def __init__(self, config: dict):
        self.hold_capacity_per_hour: int = config["hold_capacity_per_hour"]
        self.accounts: dict[str, int] = {}
        self.customer_to_account: dict[str, str] = {}
        for acc in config["accounts"]:
            self.accounts[acc["account_id"]] = acc["balance"]
            self.customer_to_account[acc["customer_id"]] = acc["account_id"]

        self.frozen_accounts: set[str] = set()
        self.confirmed_fraud_payees: set[str] = set()
        self.holds_used_by_hour: dict[datetime, int] = {}
        self.open_holds: dict[int, dict] = {}
        self.events_by_seq: dict[int, dict] = {}
        self.history: list[tuple[datetime, dict]] = []
        self.ruleset: dict | None = None

    def _default_ruleset(self, raw_rules: dict) -> dict:
        return {
            "version": raw_rules["version"],
            "default": raw_rules["default"],
            "rules": [],
        }

    def process(self, ev: dict) -> tuple[int, dict]:
        ev_type = ev["type"]
        ts = parse_ts(ev["ts"]).astimezone(DHAKA_TZ)
        seq = ev["seq"]

        if ev_type == "SESSION_START":
            raw_rules = ev["config"]["rules"]
            try:
                self.ruleset = compile_ruleset(raw_rules)
            except ValueError:
                self.ruleset = self._default_ruleset(raw_rules)
                self.events_by_seq[seq] = ev
                self.history.append((ts, ev))
                return 422, {"error": "COMPILATION_FAILED"}
            self.events_by_seq[seq] = ev
            self.history.append((ts, ev))
            return 200, self._ack()

        if ev_type == "RULES_UPDATE":
            try:
                self.ruleset = compile_ruleset(ev["rules"])
            except ValueError:
                self.events_by_seq[seq] = ev
                self.history.append((ts, ev))
                return 422, {"error": "COMPILATION_FAILED"}
            self.events_by_seq[seq] = ev
            self.history.append((ts, ev))
            return 200, self._ack()

        if ev_type == "ANALYST_VERDICT":
            self._handle_verdict(ev)
            self.events_by_seq[seq] = ev
            self.history.append((ts, ev))
            return 200, self._ack()

        if ev_type in MONEY_IN_TYPES:
            acc_id = ev["account_id"]
            self.accounts[acc_id] += ev["amount"]
            bal = self.accounts[acc_id]
            self.events_by_seq[seq] = ev
            self.history.append((ts, ev))
            return 200, {
                "decision": "APPROVE",
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
                "balance_after": bal,
                "explanation": f"APPROVE {ev_type} credit of {ev['amount']}.",
            }

        if ev_type in MONEY_OUT_TYPES:
            resp = self._process_money_out(ev, ts)
            self.events_by_seq[seq] = ev
            self.history.append((ts, ev))
            return 200, resp

        self.events_by_seq[seq] = ev
        self.history.append((ts, ev))
        return 200, self._ack()

    def _ack(self) -> dict:
        return {
            "decision": "ACK",
            "reason_codes": ["NONE"],
            "matched_rules": [],
            "actions": [],
        }

    def _handle_verdict(self, ev: dict) -> None:
        ref_seq = ev["ref_seq"]
        verdict = ev["verdict"]

        ref_ev = self.events_by_seq.get(ref_seq)
        if ref_ev is not None and ref_ev["type"] == "TRANSFER" and verdict == "FRAUD":
            self.confirmed_fraud_payees.add(ref_ev["counterparty"]["account_id"])

        hold = self.open_holds.pop(ref_seq, None)
        if hold is not None:
            if verdict == "FRAUD":
                self.accounts[hold["account_id"]] += hold["amount"]
            elif verdict == "LEGIT":
                if hold["internal_dest"] is not None:
                    self.accounts[hold["internal_dest"]] += hold["amount"]

    def _process_money_out(self, ev: dict, ts: datetime) -> dict:
        acc_id = ev["account_id"]
        amount = ev["amount"]
        bal = self.accounts[acc_id]

        if acc_id in self.frozen_accounts:
            return {
                "decision": "DECLINE",
                "reason_codes": ["ACCOUNT_FROZEN"],
                "matched_rules": [],
                "actions": [],
                "balance_after": bal,
                "explanation": "DECLINE: account is frozen (ACCOUNT_FROZEN).",
            }

        if bal < amount:
            return {
                "decision": "DECLINE",
                "reason_codes": ["INSUFFICIENT_FUNDS"],
                "matched_rules": [],
                "actions": [],
                "balance_after": bal,
                "explanation": "DECLINE: insufficient funds (INSUFFICIENT_FUNDS).",
            }

        ruleset = self.ruleset or {"default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []}
        enabled_rules = [r for r in ruleset["rules"] if r["enabled"]]
        enabled_rules.sort(key=lambda r: (r["priority"], r["id"]))

        needed_facts: set[str] = set()
        for r in enabled_rules:
            _collect_rule_facts(r["when"], needed_facts)

        facts_ctx = self._compute_facts(ev, ts, needed_facts)

        matched_rules: list[str] = []
        matched_reasons: list[str] = []
        final_decision: str | None = None
        should_freeze = False

        for r in enabled_rules:
            if _eval_cond(r["when"], facts_ctx, ev):
                matched_rules.append(r["id"])
                then = r["then"]
                dec = then["decision"]
                if final_decision is None or DECISION_RANK[dec] > DECISION_RANK[final_decision]:
                    final_decision = dec
                reason = then["reason"]
                if reason != "NONE" and reason not in matched_reasons:
                    matched_reasons.append(reason)
                if dec == "DECLINE" and then.get("freeze"):
                    should_freeze = True
                if r["stop"]:
                    break

        if not matched_rules:
            final_decision = ruleset["default"]["decision"]
            def_reason = ruleset["default"]["reason"]
            reason_codes = [def_reason] if def_reason else ["NONE"]
        else:
            reason_codes = matched_reasons if matched_reasons else ["NONE"]

        if final_decision == "HOLD":
            hour_bucket = ts.replace(minute=0, second=0, microsecond=0)
            used = self.holds_used_by_hour.get(hour_bucket, 0)
            if used >= self.hold_capacity_per_hour:
                final_decision = "APPROVE"
                reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
            else:
                self.holds_used_by_hour[hour_bucket] = used + 1

        actions = []
        if final_decision == "DECLINE" and should_freeze:
            actions = [{"type": "FREEZE", "account_id": acc_id}]
            self.frozen_accounts.add(acc_id)

        internal_dest = None
        if ev["type"] == "TRANSFER" and ev["rail"] == "INTERNAL":
            internal_dest = ev["counterparty"]["account_id"]

        if final_decision == "APPROVE":
            self.accounts[acc_id] -= amount
            if internal_dest is not None:
                self.accounts[internal_dest] += amount
        elif final_decision == "HOLD":
            self.accounts[acc_id] -= amount
            self.open_holds[ev["seq"]] = {
                "account_id": acc_id,
                "amount": amount,
                "internal_dest": internal_dest,
            }

        bal_after = self.accounts[acc_id]

        # Only echo known keywords in facts.
        graded_facts = {k: v for k, v in facts_ctx.items() if k != "__unknown__"}
        fact_str = ", ".join(
            f"{k}={'null' if v is None else ('true' if v is True else ('false' if v is False else v))}"
            for k, v in graded_facts.items()
        )
        rules_str = ", ".join(matched_rules) if matched_rules else "default"
        reasons_str = ", ".join(reason_codes)
        explanation = f"{final_decision} by {rules_str} ({reasons_str})"
        if fact_str:
            explanation += f"; facts: {fact_str}."

        return {
            "decision": final_decision,
            "reason_codes": reason_codes,
            "matched_rules": matched_rules,
            "actions": actions,
            "balance_after": bal_after,
            "facts": graded_facts,
            "explanation": explanation,
        }

    def _compute_facts(self, ev: dict, ts: datetime, needed: set[str]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for name in needed:
            if name in ALL_BUILTIN_FACTS:
                out[name] = self._compute_builtin(ev, ts, name)
            elif name.startswith("f."):
                val, known = self._compute_feature(ev, ts, name)
                if known:
                    out[name] = val
        return out

    def _compute_builtin(self, ev: dict, ts: datetime, name: str) -> Any:
        ev_type = ev["type"]
        if name == "account.balance":
            return self.accounts[ev["account_id"]]
        if name == "txn.hour":
            return ts.hour
        if name == "txn.geo_is_home":
            if "geo" not in ev or ev["geo"] is None:
                return None
            return ev["geo"] == ev["customer"]["home_geo"]
        if name == "txn.amount_pct_of_monthly_avg":
            avg = max(1, ev["customer"]["avg_monthly_out"])
            return (ev["amount"] * 100) // avg
        if ev_type != "TRANSFER":
            return None
        cp = ev["counterparty"]
        if name == "counterparty.is_new":
            return cp["first_seen"] is None
        if name == "counterparty.first_seen_days":
            if cp["first_seen"] is None:
                return None
            fs_date = date.fromisoformat(cp["first_seen"])
            return (ts.date() - fs_date).days
        if name == "counterparty.confirmed_fraud":
            return cp["account_id"] in self.confirmed_fraud_payees
        if name == "counterparty.mins_since_beneficiary_add":
            cust_id = ev["customer"]["id"]
            cp_acc = cp["account_id"]
            latest_ts: datetime | None = None
            for h_ts, h_ev in self.history:
                if h_ev["type"] == "BENEFICIARY_ADD":
                    if h_ev["customer"]["id"] == cust_id and h_ev["beneficiary"]["account_id"] == cp_acc:
                        latest_ts = h_ts
            if latest_ts is None:
                return None
            return int((ts - latest_ts).total_seconds() // 60)
        return None

    def _compute_feature(self, ev: dict, ts: datetime, name: str) -> tuple[Any, bool]:
        # Returns (value, is_known_feature)
        if name == "f.agents_90m":
            key = ev.get("account_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 90, {"MFS_CASHOUT"}, "account_id", key, include_current=ev)
            distinct = {_get_event_field(e, "agent_id") for e in vals if _get_event_field(e, "agent_id") is not None}
            return len(distinct), True

        if name == "f.bills_20m":
            key = ev.get("account_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 20, {"BILL_PAY"}, "account_id", key)
            return len(vals), True

        if name in ("f.card_30m", "f.card_cnt_5m", "f.card_count_10m", "f.card_txn_15m"):
            win = {"f.card_30m": 30, "f.card_cnt_5m": 5, "f.card_count_10m": 10, "f.card_txn_15m": 15}[name]
            key = ev.get("card_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, win, {"CARD_TXN"}, "card_id", key)
            return len(vals), True

        if name == "f.card_max_120m":
            key = ev.get("card_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 120, {"CARD_TXN"}, "card_id", key, include_current=ev)
            amts = [e["amount"] for e in vals if "amount" in e]
            return (max(amts) if amts else None), True

        if name == "f.card_max_30m":
            key = ev.get("card_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 30, {"CARD_TXN"}, "card_id", key)
            amts = [e["amount"] for e in vals if "amount" in e]
            return (max(amts) if amts else None), True

        if name == "f.cash_count_60m":
            key = _get_event_field(ev, "customer.id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 60, {"MFS_CASHOUT"}, "customer.id", key)
            return len(vals), True

        if name == "f.cash_max_45m":
            key = ev.get("account_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 45, {"MFS_CASHOUT"}, "account_id", key)
            amts = [e["amount"] for e in vals if "amount" in e]
            return (max(amts) if amts else None), True

        if name == "f.cashouts_10m":
            key = ev.get("account_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 10, {"MFS_CASHOUT"}, "account_id", key)
            return len(vals), True

        if name in ("f.cp_senders_30m", "f.payers_60m", "f.senders_15m", "f.senders_to_cp_60m"):
            win, inc = {
                "f.cp_senders_30m": (30, True),
                "f.payers_60m": (60, False),
                "f.senders_15m": (15, True),
                "f.senders_to_cp_60m": (60, True),
            }[name]
            key = _get_event_field(ev, "counterparty.account_id")
            if key is None:
                return None, True
            vals = self._window_events(
                ts, win, {"TRANSFER"}, "counterparty.account_id", key,
                include_current=ev if inc else None
            )
            distinct = {e["account_id"] for e in vals if "account_id" in e}
            return len(distinct), True

        if name == "f.cust_amt_60m":
            key = _get_event_field(ev, "customer.id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 60, {"TRANSFER", "LOGIN"}, "customer.id", key)
            return sum(e["amount"] for e in vals if "amount" in e and is_int(e["amount"])), True

        if name == "f.dev_big_60m":
            key = ev.get("device_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 60, {"TRANSFER", "MFS_CASHOUT"}, "device_id", key)
            return sum(1 for e in vals if e.get("amount", 0) >= 10000), True

        if name == "f.dev_fail_30m":
            key = ev.get("device_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 30, {"LOGIN"}, "device_id", key)
            return sum(1 for e in vals if e.get("success") is False), True

        if name == "f.dev_people_60m":
            key = ev.get("device_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 60, {"LOGIN", "TRANSFER"}, "device_id", key)
            distinct = {_get_event_field(e, "customer.id") for e in vals if _get_event_field(e, "customer.id") is not None}
            return len(distinct), True

        if name == "f.devices_60m":
            key = _get_event_field(ev, "customer.id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 60, {"LOGIN"}, "customer.id", key)
            distinct = {e["device_id"] for e in vals if e.get("device_id") is not None}
            return len(distinct), True

        if name in ("f.failed_25m", "f.failed_logins_20m", "f.failed_logins_30m", "f.failed_logins_45m", "f.failed_logins_60m"):
            win = {
                "f.failed_25m": 25,
                "f.failed_logins_20m": 20,
                "f.failed_logins_30m": 30,
                "f.failed_logins_45m": 45,
                "f.failed_logins_60m": 60,
            }[name]
            key = _get_event_field(ev, "customer.id")
            if key is None:
                return None, True
            vals = self._window_events(ts, win, {"LOGIN"}, "customer.id", key)
            return sum(1 for e in vals if e.get("success") is False), True

        if name == "f.last_memo":
            key = ev.get("account_id")
            if key is None:
                return None, True
            latest = self._latest_event({"TRANSFER"}, "account_id", key)
            return (latest.get("memo") if latest else None), True

        if name == "f.last_out_memo":
            key = ev.get("account_id")
            if key is None:
                return None, True
            latest = self._latest_event({"TRANSFER", "MFS_CASHOUT"}, "account_id", key)
            return (latest.get("memo") if latest else None), True

        if name == "f.last_reset_method":
            key = _get_event_field(ev, "customer.id")
            if key is None:
                return None, True
            latest = self._latest_event({"PASSWORD_RESET"}, "customer.id", key)
            return (latest.get("method") if latest else None), True

        if name == "f.new_device":
            key = _get_event_field(ev, "customer.id")
            if key is None:
                return None, True
            latest = self._latest_event({"DEVICE_CHANGE"}, "customer.id", key)
            return (latest.get("new_device_id") if latest else None), True

        if name == "f.mins_since_device_change":
            return self._mins_since(ts, ev, {"DEVICE_CHANGE"}, "customer.id"), True

        if name == "f.mins_since_fail":
            return self._mins_since(ts, ev, {"LOGIN"}, "customer.id", pred=lambda e: e.get("success") is False), True

        if name == "f.mins_since_login":
            return self._mins_since(ts, ev, {"LOGIN"}, "customer.id", pred=lambda e: e.get("success") is True), True

        if name == "f.mins_since_out":
            return self._mins_since(ts, ev, MONEY_OUT_TYPES, "account_id"), True

        if name == "f.mins_since_reset":
            return self._mins_since(ts, ev, {"PASSWORD_RESET"}, "customer.id"), True

        if name == "f.mins_since_sim_swap":
            return self._mins_since(ts, ev, {"SIM_SWAP"}, "customer.id"), True

        if name in ("f.out_cnt_60m", "f.out_count_10m", "f.out_count_15m", "f.out_count_20m", "f.out_count_25m", "f.out_count_30m"):
            win = {
                "f.out_cnt_60m": 60,
                "f.out_count_10m": 10,
                "f.out_count_15m": 15,
                "f.out_count_20m": 20,
                "f.out_count_25m": 25,
                "f.out_count_30m": 30,
            }[name]
            key = ev.get("account_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, win, MONEY_OUT_TYPES, "account_id", key)
            return len(vals), True

        if name == "f.out_new_sum_90m":
            key = ev.get("account_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 90, {"TRANSFER"}, "account_id", key)
            return sum(
                e["amount"] for e in vals
                if _get_event_field(e, "counterparty.first_seen") is None and "amount" in e
            ), True

        if name in ("f.out_sum_30m_inc", "f.out_sum_15m", "f.out_sum_30m", "f.out_sum_60m", "f.out_sum_90m"):
            win, inc = {
                "f.out_sum_30m_inc": (30, True),
                "f.out_sum_15m": (15, False),
                "f.out_sum_30m": (30, False),
                "f.out_sum_60m": (60, False),
                "f.out_sum_90m": (90, False),
            }[name]
            key = ev.get("account_id")
            if key is None:
                return None, True
            vals = self._window_events(
                ts, win, MONEY_OUT_TYPES, "account_id", key,
                include_current=ev if inc else None
            )
            return sum(e["amount"] for e in vals if "amount" in e), True

        if name == "f.small_card_10m":
            key = ev.get("card_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 10, {"CARD_TXN"}, "card_id", key)
            return sum(1 for e in vals if e.get("amount", 0) <= 100), True

        if name == "f.tr_max_60m":
            key = ev.get("account_id")
            if key is None:
                return None, True
            vals = self._window_events(ts, 60, {"TRANSFER"}, "account_id", key)
            amts = [e["amount"] for e in vals if "amount" in e]
            return (max(amts) if amts else None), True

        return None, False

    def _window_events(
        self,
        ts: datetime,
        minutes: int,
        types: set[str],
        key_path: str,
        key_val: Any,
        include_current: dict | None = None,
    ) -> list[dict]:
        start = ts - timedelta(minutes=minutes)
        res = []
        for h_ts, h_ev in self.history:
            if h_ev["type"] in types and start <= h_ts <= ts:
                if _get_event_field(h_ev, key_path) == key_val:
                    res.append(h_ev)
        if include_current is not None and include_current["type"] in types:
            if _get_event_field(include_current, key_path) == key_val:
                res.append(include_current)
        return res

    def _latest_event(self, types: set[str], key_path: str, key_val: Any) -> dict | None:
        for _, h_ev in reversed(self.history):
            if h_ev["type"] in types and _get_event_field(h_ev, key_path) == key_val:
                return h_ev
        return None

    def _mins_since(
        self,
        ts: datetime,
        ev: dict,
        types: set[str],
        key_path: str,
        pred=None,
    ) -> int | None:
        key_val = _get_event_field(ev, key_path)
        if key_val is None:
            return None
        for h_ts, h_ev in reversed(self.history):
            if h_ev["type"] in types and _get_event_field(h_ev, key_path) == key_val:
                if pred is None or pred(h_ev):
                    return int((ts - h_ts).total_seconds() // 60)
        return None
