import unicodedata
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from features import compute_fact_value, is_known_fact_or_feature

DECISION_SEVERITY = {
    "APPROVE": 1,
    "HOLD": 2,
    "DECLINE": 3,
}


def _strict_eq(a: Any, b: Any) -> bool:
    return type(a) is type(b) and a == b


def collect_referenced_facts(cond: Dict[str, Any], out: List[str]) -> None:
    """Collect all fact names referenced in a condition tree, preserving first-seen order."""
    if not isinstance(cond, dict):
        return
    if "fact" in cond:
        fact_name = cond["fact"]
        if isinstance(fact_name, str) and fact_name not in out:
            out.append(fact_name)
    elif "all" in cond and isinstance(cond["all"], list):
        for child in cond["all"]:
            collect_referenced_facts(child, out)
    elif "any" in cond and isinstance(cond["any"], list):
        for child in cond["any"]:
            collect_referenced_facts(child, out)
    elif "not" in cond and isinstance(cond["not"], dict):
        collect_referenced_facts(cond["not"], out)


def evaluate_leaf(fact_val: Any, op: str, target_val: Any) -> bool:
    if op == "is_missing":
        return fact_val is None

    # Every other operator is false when the fact is missing/null
    if fact_val is None:
        return False

    if op == "eq":
        return _strict_eq(fact_val, target_val)

    if op == "neq":
        # Type mismatch returns False (not True) per Rule Language §1.4
        if type(fact_val) is not type(target_val):
            return False
        return fact_val != target_val

    if op in ("gt", "gte", "lt", "lte"):
        # Strict integer check (rejects booleans!)
        if type(fact_val) is not int or type(target_val) is not int:
            return False
        if op == "gt":
            return fact_val > target_val
        if op == "gte":
            return fact_val >= target_val
        if op == "lt":
            return fact_val < target_val
        if op == "lte":
            return fact_val <= target_val

    if op == "in":
        if not isinstance(target_val, list):
            return False
        return any(_strict_eq(fact_val, elem) for elem in target_val)

    if op == "not_in":
        if not isinstance(target_val, list):
            return False
        return not any(_strict_eq(fact_val, elem) for elem in target_val)

    if op == "contains_any":
        if not isinstance(fact_val, str) or not isinstance(target_val, list):
            return False
        norm_fact = unicodedata.normalize("NFC", fact_val).lower()
        for elem in target_val:
            if isinstance(elem, str):
                norm_elem = unicodedata.normalize("NFC", elem).lower()
                if norm_elem in norm_fact:
                    return True
        return False

    return False


def evaluate_condition(cond: Dict[str, Any], fact_cache: Dict[str, Any]) -> bool:
    if "fact" in cond:
        fact_name = cond["fact"]
        op = cond.get("op", "")
        target_val = cond.get("value")
        fact_val = fact_cache.get(fact_name)
        return evaluate_leaf(fact_val, op, target_val)

    if "all" in cond:
        children = cond["all"]
        return all(evaluate_condition(c, fact_cache) for c in children)

    if "any" in cond:
        children = cond["any"]
        return any(evaluate_condition(c, fact_cache) for c in children)

    if "not" in cond:
        return not evaluate_condition(cond["not"], fact_cache)

    return False


def evaluate_ruleset(
    compiled_ruleset: Dict[str, Any],
    event: Dict[str, Any],
    ev_ts: datetime,
    available_balance: Optional[int],
    confirmed_fraud_payees: Set[str],
    history: List[Tuple[datetime, Dict[str, Any]]],
) -> Dict[str, Any]:
    """
    Evaluates the compiled ruleset against a money-out event.
    Returns dict with: decision, reason_codes, matched_rules, freeze, facts
    """
    default_cfg = compiled_ruleset.get("default", {"decision": "APPROVE", "reason": "NONE"})
    rules = compiled_ruleset.get("rules", [])

    # Keep only enabled rules, sorted by (priority ASC, id ASC code-point order)
    enabled_rules = sorted(
        [r for r in rules if r.get("enabled", True)],
        key=lambda r: (r["priority"], r["id"]),
    )

    # 1. Gather all fact names read by any enabled rule
    all_referenced: List[str] = []
    for r in enabled_rules:
        collect_referenced_facts(r["when"], all_referenced)

    # 2. Compute all referenced facts once
    fact_cache: Dict[str, Any] = {}
    response_facts: Dict[str, Any] = {}
    for fname in all_referenced:
        val = compute_fact_value(
            fname, event, ev_ts, available_balance, confirmed_fraud_payees, history
        )
        fact_cache[fname] = val
        # Response facts only include known built-in facts and f.* features (never event.*)
        if is_known_fact_or_feature(fname):
            response_facts[fname] = val

    # 3. Evaluate enabled rules in order
    matched_rules: List[str] = []
    matched_rule_objs: List[Dict[str, Any]] = []

    for r in enabled_rules:
        if evaluate_condition(r["when"], fact_cache):
            matched_rules.append(r["id"])
            matched_rule_objs.append(r)
            if r.get("stop", False):
                break

    # 4. Combine matched rules into final decision, reason_codes, and freeze flag
    if not matched_rule_objs:
        decision = default_cfg.get("decision", "APPROVE")
        def_reason = default_cfg.get("reason", "NONE")
        reason_codes = [def_reason] if def_reason else ["NONE"]
        freeze = False
    else:
        decision = max(
            (r["then"]["decision"] for r in matched_rule_objs),
            key=lambda d: DECISION_SEVERITY.get(d, 0),
        )
        reason_codes = []
        for r in matched_rule_objs:
            reason = r["then"].get("reason", "NONE")
            if reason != "NONE" and reason not in reason_codes:
                reason_codes.append(reason)
        if not reason_codes:
            reason_codes = ["NONE"]

        freeze = decision == "DECLINE" and any(
            r["then"]["decision"] == "DECLINE" and r["then"].get("freeze", False)
            for r in matched_rule_objs
        )

    return {
        "decision": decision,
        "reason_codes": reason_codes,
        "matched_rules": matched_rules,
        "freeze": freeze,
        "facts": response_facts,
    }