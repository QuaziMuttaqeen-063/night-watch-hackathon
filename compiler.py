import re
from typing import Any, Dict, List, Optional, Tuple


class CompilationError(Exception):
    pass


# In-memory cache: rule text -> compiled (when, then, stop)
_RULE_CACHE: Dict[str, Tuple[Dict[str, Any], Dict[str, Any], bool]] = {}

REASON_PATTERNS = [
    (r"account\s+takeover", "ACCOUNT_TAKEOVER"),
    (r"mule\s+activity", "MULE_ACTIVITY"),
    (r"social\s+engineering\s+scam", "SOCIAL_ENGINEERING_SCAM"),
    (r"card\s+testing", "CARD_TESTING"),
    (r"dormant\s+reactivation", "DORMANT_REACTIVATION"),
    (r"no\s+fraud\s+reason", "NONE"),
]

EVENT_TYPE_WORDS = [
    (r"\bsalary\s+credit(?:s)?\b", "SALARY_CREDIT"),
    (r"\bincoming\s+remittance(?:s)?\b|\bremittance(?:s)?\b", "REMITTANCE_IN"),
    (r"\bmfs\s+cash[\s-]?out(?:s)?\b", "MFS_CASHOUT"),
    (r"\bcard\s+payment(?:s)?\b|\bcard\s+transaction(?:s)?\b", "CARD_TXN"),
    (r"\bbill\s+payment(?:s)?\b", "BILL_PAY"),
    (r"\bbeneficiary\s+add(?:s|ition)?\b", "BENEFICIARY_ADD"),
    (r"\bdevice\s+change(?:s)?\b", "DEVICE_CHANGE"),
    (r"\bpassword\s+reset(?:s)?\b", "PASSWORD_RESET"),
    (r"\bsim\s+swap(?:s)?\b", "SIM_SWAP"),
    (r"\banalyst\s+verdict(?:s)?\b", "ANALYST_VERDICT"),
    (r"\blogin(?:s)?\b", "LOGIN"),
    (r"\btransfer(?:s)?\b", "TRANSFER"),
]

SEGMENT_WORDS = [
    (r"\bexpat[\s_]+family\b|\bexpat\s+families\b", "EXPAT_FAMILY"),
    (r"\bstudent(?:s)?\b", "STUDENT"),
    (r"\bsalaried\b", "SALARIED"),
    (r"\bbusiness(?:es)?\b", "BUSINESS"),
    (r"\belderly\b", "ELDERLY"),
    (r"\bgeneral\b", "GENERAL"),
]

AGE_BAND_WORDS = [
    (r"\b18\s*[-–]\s*25\b", "18-25"),
    (r"\b26\s*[-–]\s*35\b", "26-35"),
    (r"\b36\s*[-–]\s*45\b", "36-45"),
    (r"\b46\s*[-–]\s*59\b", "46-59"),
    (r"\b60\+\b|\baged\s+60\s+or\s+more\b|\b60\s+or\s+older\b", "60+"),
]

RAIL_WORDS = [
    (r"\bnpsb\b", "NPSB"),
    (r"\bbeftn\b", "BEFTN"),
    (r"\brtgs\b", "RTGS"),
    (r"\binternal\b", "INTERNAL"),
]

ENTRY_MODE_WORDS = [
    (r"\bonline\b", "ONLINE"),
    (r"\bpos\b|\bpoint\s+of\s+sale\b", "POS"),
]

VERDICT_WORDS = [
    (r"\bfraud\b", "FRAUD"),
    (r"\blegit(?:imate)?\b", "LEGIT"),
]


def _extract_quoted_strings(text: str) -> List[str]:
    return [m.replace('\\"', '"') for m in re.findall(r'"((?:[^"\\]|\\.)*)"', text)]


def _mask_quoted(text: str) -> Tuple[str, List[str]]:
    quotes: List[str] = []

    def repl(m: re.Match) -> str:
        idx = len(quotes)
        quotes.append(m.group(0))
        return f"__Q{idx}__"

    masked = re.sub(r'"(?:[^"\\]|\\.)*"', repl, text)
    return masked, quotes


def _unmask_quoted(text: str, quotes: List[str]) -> str:
    for idx, q in enumerate(quotes):
        text = text.replace(f"__Q{idx}__", q)
    return text


def _extract_outcome_and_condition(text: str) -> Tuple[str, Dict[str, Any], bool]:
    masked, quotes = _mask_quoted(text.strip())

    # 1. Extract stop flag from anywhere in the rule
    if re.search(
        r"don['’]?t\s+check\s+any\s+further\s+rules|do\s+not\s+check\s+any\s+further\s+rules",
        masked,
        re.I,
    ):
        stop = True
    else:
        stop = False

    # Remove stop clauses (trailing or mid-sentence inside outcome)
    cleaned = re.sub(
        r"(?:[.!]\s*)?(?:once\s+that\s+matches,\s*|after\s+that,\s*|if\s+it\s+matches,\s*|when\s+it\s+matches,\s*)?(?:,?\s*and\s+)?(?:don['’]?t\s+check\s+any\s+further\s+rules|do\s+not\s+check\s+any\s+further\s+rules|keep\s+checking\s+the\s+rest)\.?",
        "",
        masked,
        flags=re.I,
    ).strip(" ,.")

    # 2. Extract decision, reason, freeze
    outcome_re = re.compile(r"\b(approve|hold|decline)\s+it\b", re.I)
    matches = list(outcome_re.finditer(cleaned))
    if not matches:
        outcome_re2 = re.compile(r"\b(approve|hold|decline)\b", re.I)
        matches = list(outcome_re2.finditer(cleaned))
    if not matches:
        raise CompilationError(f"Could not find decision in rule: {text}")

    first_m = matches[0]
    last_m = matches[-1]

    if first_m.start() < 25:
        split_m = re.search(r"\b(?:when|if)\b", cleaned[first_m.end():], re.I)
        if not split_m:
            outcome_part = cleaned
            cond_part = ""
        else:
            split_idx = first_m.end() + split_m.start()
            outcome_part = cleaned[:split_idx].strip(" ,.;:")
            cond_part = cleaned[first_m.end() + split_m.end():].strip(" .")
    else:
        prefix = cleaned[:last_m.start()]
        prefix = re.sub(r"(?:,?\s*\bthen\b\s*|,\s*|\.\s*)$", "", prefix, flags=re.I)
        cond_part = re.sub(r"^(?:if|when)\s+", "", prefix.strip(), flags=re.I).strip(" ,.")
        outcome_part = cleaned[last_m.start():].strip(" .")

    dec_m = re.search(r"\b(approve|hold|decline)\b", outcome_part, re.I)
    if not dec_m:
        raise CompilationError(f"Could not extract decision from outcome: {outcome_part}")
    decision = dec_m.group(1).upper()

    reason = "NONE"
    for pat, code in REASON_PATTERNS:
        if re.search(pat, outcome_part, re.I):
            reason = code
            break

    freeze = decision == "DECLINE" and bool(re.search(r"freeze\s+the\s+account", outcome_part, re.I))

    then_dict: Dict[str, Any] = {
        "decision": decision,
        "reason": reason,
        "freeze": freeze,
    }

    cond_text = _unmask_quoted(cond_part, quotes).strip()
    return cond_text, then_dict, stop


def _parse_typed_value(raw: str, fact_name: str) -> Any:
    s = raw.strip(" .,;:")

    # Explicit typed wrappers: "the number 1", "the string \"7000\""
    m_num = re.match(r"^(?:the\s+)?number\s+(-?\d+)$", s, re.I)
    if m_num:
        return int(m_num.group(1))

    m_str = re.match(r'^(?:the\s+)?string\s+"((?:[^"\\]|\\.)*)"$', s, re.I)
    if m_str:
        return m_str.group(1).replace('\\"', '"')

    # Double-quoted string
    m_q = re.match(r'^"((?:[^"\\]|\\.)*)"$', s)
    if m_q:
        return m_q.group(1).replace('\\"', '"')

    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low == "null":
        return None

    # Enum checks before integers
    if fact_name == "event.customer.age_band":
        for pat, val in AGE_BAND_WORDS:
            if re.search(pat, s, re.I):
                return val

    if fact_name == "event.customer.segment":
        for pat, val in SEGMENT_WORDS:
            if re.search(pat, s, re.I):
                return val

    if fact_name == "event.rail":
        for pat, val in RAIL_WORDS:
            if re.search(pat, s, re.I):
                return val

    if fact_name == "event.entry_mode":
        for pat, val in ENTRY_MODE_WORDS:
            if re.search(pat, s, re.I):
                return val

    if fact_name == "event.verdict":
        for pat, val in VERDICT_WORDS:
            if re.search(pat, s, re.I):
                return val

    if fact_name == "event.type":
        for pat, val in EVENT_TYPE_WORDS:
            if re.search(pat, s, re.I):
                return val

    # Integer with optional unit
    m_int = re.match(
        r"^(-?\d+)(?:\s*(?:taka|bdt|minutes?|mins?|days?|times?|hours?|%|percent))?$",
        s,
        re.I,
    )
    if m_int:
        return int(m_int.group(1))

    qs = _extract_quoted_strings(s)
    if qs:
        return qs[0]

    m_any_int = re.search(r"(-?\d+)", s)
    if m_any_int:
        return int(m_any_int.group(1))

    return s


def _parse_list_values(raw: str, fact_name: str) -> List[Any]:
    if re.search(r"empty\s+list", raw, re.I):
        return []

    s = re.sub(r"^(?:these|the\s+following)\s*:?\s*", "", raw.strip(), flags=re.I)

    masked, quotes = _mask_quoted(s)
    parts = re.split(r"\s*,\s*(?:or\s+|and\s+)?|\s+\bor\b\s+|\s+\band\b\s+", masked)
    values: List[Any] = []
    for p in parts:
        p = _unmask_quoted(p, quotes).strip(" .,;:")
        if not p:
            continue
        values.append(_parse_typed_value(p, fact_name))
    return values


def _extract_window_minutes(clause: str) -> Optional[int]:
    m = re.search(
        r"(?:in\s+the|over\s+the|within\s+the|during\s+the|last|past)\s+(\d+)\s+minutes?",
        clause,
        re.I,
    )
    if m:
        return int(m.group(1))
    return None


def _identify_fact(clause: str) -> str:
    masked, _ = _mask_quoted(clause)
    low = masked.lower()
    win = _extract_window_minutes(low)
    includes_cur = bool(
        re.search(
            r"includ(?:ing|es?)\s+(?:this|the\s+current)|current\s+event\s+also\s+counts|counting\s+(?:this|the\s+current)",
            low,
        )
    )

    # --- 1. "Minutes since" features & built-in ---
    if re.search(r"beneficiar", low) and re.search(r"minute|ago|since|added|saved", low):
        return "counterparty.mins_since_beneficiary_add"

    if re.search(r"\bsim\b", low) and re.search(r"swap|replac", low):
        return "f.mins_since_sim_swap"

    if re.search(r"device\s+(?:was\s+)?chang|changed\s+(?:their|the|his|her)?\s*device", low):
        if re.search(r"new\s+device|latest.*device", low) and not re.search(r"minute|ago|since", low):
            return "f.new_device"
        return "f.mins_since_device_change"

    if re.search(r"password\s+(?:was\s+)?reset|reset\s+(?:their|the|his|her)?\s*password|reset\s+method", low):
        if re.search(r"method|how\s+the\s+password", low):
            if re.search(r"latest|last|earlier|previous", low):
                return "f.last_reset_method"
            return "event.method"
        return "f.mins_since_reset"

    # --- 2. Built-in counterparty facts ---
    if re.search(r"confirmed\s+fraud|confirmed.*fraudster|analyst.*confirmed.*payee", low):
        return "counterparty.confirmed_fraud"
    if re.search(r"first\s+paid|first\s+seen", low):
        if re.search(r"days?\s+ago|how\s+many\s+days", low):
            return "counterparty.first_seen_days"
        if re.search(r"date", low):
            return "event.counterparty.first_seen"
        return "counterparty.is_new"
    if re.search(r"never\s+paid\s+before|new\s+payee|payee\s+is\s+new|whether\s+the\s+payee\s+is\s+new", low):
        if re.search(r"sum|total", low) and win is not None:
            return "f.out_new_sum_90m" if win == 90 else f"unknown.out_new_sum_{win}m"
        return "counterparty.is_new"

    # --- 3. Built-in txn & account facts ---
    if re.search(r"percent(?:age)?\s+of.*monthly|monthly\s+average|pct\s+of\s+monthly", low):
        return "txn.amount_pct_of_monthly_avg"
    if re.search(r"hour\b.*dhaka|dhaka.*hour|hour\s+of\s+(?:the\s+)?(?:day|event|transaction)|clock\s+in\s+dhaka", low):
        return "txn.hour"
    if re.search(r"home\s+(?:city|district|geo|location)", low):
        if re.search(
            r"is\s+(?:the\s+)?(?:customer'?s?\s+)?home|matches?\s+.*home|same\s+as\s+.*home|outside\s+.*home|away\s+from\s+.*home|from\s+.*home",
            low,
        ):
            return "txn.geo_is_home"
        return "event.customer.home_geo"
    if re.search(r"available\s+balance|could\s+still\s+spend|account(?:'s)?\s+balance|balance\s+(?:just\s+)?before", low):
        return "account.balance"

    # --- 4. Latest-value features ---
    if re.search(r"(?:latest|last|previous|earlier).*memo", low):
        if re.search(r"mfs|cash[\s-]?out", low):
            return "f.last_out_memo"
        return "f.last_memo"
    if re.search(r"new\s+device.*(?:latest|last|earlier|device\s+change)", low):
        return "f.new_device"

    # --- 5. Windowed features ---
    if re.search(r"failed\s+(?:to\s+log\s*in|login)|login\s+failed|unsuccessful\s+login", low) or (
        re.search(r"log\s*in", low) and re.search(r"fail|success\s+equals\s+false", low)
    ):
        if re.search(r"same\s+device|this\s+device|on\s+the\s+device", low):
            return "f.dev_fail_30m" if win == 30 else f"unknown.dev_fail_{win}m"
        if win is None and re.search(r"minute|ago|since", low):
            return "f.mins_since_fail"
        if win == 25:
            return "f.failed_25m"
        if win in (20, 30, 45, 60):
            return f"f.failed_logins_{win}m"
        return f"unknown.failed_logins_{win}m"

    if re.search(r"different\s+(?:customer|people|user)|distinct\s+(?:customer|people|user)", low) and re.search(
        r"device", low
    ):
        return "f.dev_people_60m" if win == 60 else f"unknown.dev_people_{win}m"
    if re.search(r"different\s+device|distinct\s+device", low) and re.search(r"log\s*in", low):
        return "f.devices_60m" if win == 60 else f"unknown.devices_{win}m"
    if (
        re.search(
            r"(?:since|ago).*(?:successful\s+)?log\s*in|logged\s+in.*(?:minute|ago)|(?:successful\s+)?login.*(?:minute|ago)",
            low,
        )
        and win is None
    ):
        return "f.mins_since_login"

    is_outgoing_group = bool(
        re.search(r"outgoing\s+payment", low)
        or (
            re.search(r"transfer", low)
            and re.search(r"mfs|cash", low)
            and re.search(r"card", low)
            and re.search(r"bill", low)
        )
    )
    if is_outgoing_group:
        if win is None and re.search(r"minute|ago|since", low):
            return "f.mins_since_out"
        if re.search(r"sum|total\s+amount|total\s+value|combined\s+amount|spent", low):
            if win == 30 and includes_cur:
                return "f.out_sum_30m_inc"
            if win in (15, 30, 60, 90):
                return f"f.out_sum_{win}m"
            return f"unknown.out_sum_{win}m"
        if win == 60:
            return "f.out_cnt_60m"
        if win in (10, 15, 20, 25, 30):
            return f"f.out_count_{win}m"
        return f"unknown.out_count_{win}m"

    if re.search(r"different.*agent|distinct.*agent", low):
        return "f.agents_90m" if win == 90 else f"unknown.agents_{win}m"

    if re.search(r"different.*(?:account|sender|payer)|distinct.*(?:account|sender|payer)", low) and re.search(
        r"payee|counterparty|same\s+payee", low
    ):
        if win == 15:
            return "f.senders_15m"
        if win == 30:
            return "f.cp_senders_30m"
        if win == 60:
            return "f.senders_to_cp_60m" if includes_cur else "f.payers_60m"
        return f"unknown.senders_{win}m"

    if re.search(r"same\s+device|this\s+device", low) and re.search(r"10000", low):
        return "f.dev_big_60m" if win == 60 else f"unknown.dev_big_{win}m"

    if re.search(r"sum|total", low) and re.search(r"transfer", low) and re.search(r"login", low):
        return "f.cust_amt_60m" if win == 60 else f"unknown.cust_amt_{win}m"

    if re.search(r"card\s+payment|card\s+transaction|same\s+card", low) and win is not None:
        if re.search(r"largest|max(?:imum)?|biggest|highest", low):
            if win == 30:
                return "f.card_max_30m"
            if win == 120:
                return "f.card_max_120m"
            return f"unknown.card_max_{win}m"
        if re.search(r"at\s+most\s+100|100\s+(?:taka\s+)?or\s+less|no\s+more\s+than\s+100|small", low):
            return "f.small_card_10m" if win == 10 else f"unknown.small_card_{win}m"
        if win == 5:
            return "f.card_cnt_5m"
        if win == 10:
            return "f.card_count_10m"
        if win == 15:
            return "f.card_txn_15m"
        if win == 30:
            return "f.card_30m"
        return f"unknown.card_count_{win}m"

    if re.search(r"mfs\s+cash[\s-]?out|cash[\s-]?out", low) and win is not None:
        if re.search(r"largest|max(?:imum)?|biggest|highest", low):
            return "f.cash_max_45m" if win == 45 else f"unknown.cash_max_{win}m"
        if win == 10:
            return "f.cashouts_10m"
        if win == 60:
            return "f.cash_count_60m"
        return f"unknown.cashout_{win}m"

    if re.search(r"bill\s+payment", low) and win is not None:
        return "f.bills_20m" if win == 20 else f"unknown.bills_{win}m"

    if re.search(r"transfer", low) and win is not None:
        if re.search(r"largest|max(?:imum)?|biggest|highest", low):
            return "f.tr_max_60m" if win == 60 else f"unknown.tr_max_{win}m"
        if re.search(r"sum|total", low) and re.search(r"first_seen|missing|null|new\s+payee|never\s+paid", low):
            return "f.out_new_sum_90m" if win == 90 else f"unknown.out_new_sum_{win}m"

    # --- 6. Event fields (event.*) ---
    if re.search(r"\bmemo\b", low):
        return "event.memo"
    if re.search(
        r"\brail\b|\bsent\s+(?:by|via|over)\s+(?:npsb|beftn|rtgs|internal)\b|\b(?:npsb|beftn|rtgs|internal)\b",
        low,
    ):
        return "event.rail"
    if re.search(r"\bentry\s+mode\b|\bpoint\s+of\s+sale\b|\bpos\b|\bonline\b", low):
        return "event.entry_mode"
    if re.search(r"\bmerchant(?:'s)?\s+country\b", low):
        return "event.merchant.country"
    if re.search(r"\bmerchant(?:'s)?\s+category\b|what\s+the\s+merchant\s+sells", low):
        return "event.merchant.category"
    if re.search(r"\bmerchant(?:'s)?\s+id\b|\bthe\s+merchant\b", low):
        return "event.merchant.id"
    if re.search(r"\bbiller\s+category\b|kind\s+of\s+bill", low):
        return "event.biller_category"
    if re.search(r"\bsource\s+country\b|remittance\s+came\s+from", low):
        return "event.source_country"
    if re.search(r"\bsalary\s+source\b|who\s+paid\s+the\s+salary", low):
        return "event.source"
    if re.search(r"\bagent(?:'s)?\s+id\b|\bmfs\s+agent\b|\bthe\s+agent\b", low):
        return "event.agent_id"
    if re.search(r"\bcard(?:'s)?\s+id\b|\bcard\s+used\b", low):
        return "event.card_id"
    if re.search(r"\bpayee(?:'s)?\s+bank\b|\bcounterparty(?:'s)?\s+bank\b", low):
        return "event.counterparty.bank"
    if re.search(r"\bpayee(?:'s)?\s+name\b|\bcounterparty(?:'s)?\s+name\b", low):
        return "event.counterparty.name"
    if re.search(r"\bpayee(?:'s)?\s+account\b|\bcounterparty(?:'s)?\s+account\b", low):
        return "event.counterparty.account_id"
    if re.search(r"\bbeneficiary(?:'s)?\s+bank\b", low):
        return "event.beneficiary.bank"
    if re.search(r"\bbeneficiary(?:'s)?\s+name\b", low):
        return "event.beneficiary.name"
    if re.search(r"\bbeneficiary(?:'s)?\s+account\b", low):
        return "event.beneficiary.account_id"
    if re.search(r"\baccount\s+age\b|days\s+since\s+the\s+account\s+was\s+opened|opened.*days", low):
        return "event.customer.account_age_days"
    if re.search(r"\blast\s+active\b|days\s+since.*last\s+active|inactive\s+for|dormant\s+for", low):
        return "event.customer.last_active_days"
    if re.search(r"\baverage\s+monthly\s+outgoing\b|\bmonthly\s+outgoing\b", low):
        return "event.customer.avg_monthly_out"
    if re.search(r"\bage\s+band\b|\baged\s+|\b(?:18-25|26-35|36-45|46-59|60\+)\b", low):
        return "event.customer.age_band"
    if re.search(r"\bsegment\b|\b(?:student|salaried|business|elderly|expat\s+family|general)\b", low):
        return "event.customer.segment"
    if re.search(r"\bcustomer(?:'s)?\s+id\b", low):
        return "event.customer.id"
    if re.search(r"\bold\s+device\b", low):
        return "event.old_device_id"
    if re.search(r"\bnew\s+device\b", low):
        return "event.new_device_id"
    if re.search(r"\bdevice(?:'s)?\s+id\b|\bdevice\s+used\b", low):
        return "event.device_id"
    if re.search(r"\b(?:location|city|district|geo)\b|where\s+this\s+event\s+was\s+made", low):
        return "event.geo"
    if re.search(r"\baccount(?:'s)?\s+id\b", low):
        return "event.account_id"
    if re.search(r"\bamount\b|\btaka\b", low):
        return "event.amount"
    if re.search(
        r"\bevent\s+type\b|it(?:'s|\s+is)\s+(?:a|an)\s+(?:transfer|mfs|card|bill|salary|remittance|login|sim|device|password|beneficiary|analyst)",
        low,
    ):
        return "event.type"

    return "unknown.fact"


def _strip_feature_internal_numbers(text: str, fact: str) -> str:
    """Remove window phrases and internal filter thresholds (e.g. >= 10000, <= 100) before reading comparator."""
    out = re.sub(
        r"(?:in\s+the|over\s+the|within\s+the|during\s+the|last|past)\s+\d+\s+minutes?(?:\s+before\s+(?:this|the)\s+(?:event|one))?",
        "",
        text,
        flags=re.I,
    )
    out = re.sub(r"\([^)]*\)", "", out)
    if fact == "f.dev_big_60m":
        out = re.sub(
            r"(?:whose|with)\s+(?:the\s+)?amount\s+(?:is\s+)?(?:at\s+least\s+10000|10000\s*(?:taka)?\s*or\s+more)",
            "",
            out,
            flags=re.I,
        )
    elif fact == "f.small_card_10m":
        out = re.sub(
            r"(?:whose|with)\s+(?:the\s+)?amount\s+(?:is\s+)?(?:at\s+most\s+100|no\s+more\s+than\s+100|100\s*(?:taka)?\s*or\s+less)",
            "",
            out,
            flags=re.I,
        )
    return out


def _parse_atomic_clause(clause: str) -> Dict[str, Any]:
    s = clause.strip(" .,;:")

    if re.search(r"all\s+of\s+an\s+empty\s+list\s+of\s+conditions", s, re.I):
        return {"all": []}
    if re.search(r"(?:any(?:\s+one)?|one)\s+of\s+an\s+empty\s+list\s+of\s+conditions", s, re.I):
        return {"any": []}

    fact = _identify_fact(s)

    # 1. is_missing
    if re.search(r"\bis\s+missing\s+or\s+null\b|\bmissing\s+or\s+null\b", s, re.I):
        return {"fact": fact, "op": "is_missing", "value": None}

    # 2. contains_any
    m = re.search(r"contains?\s+any\s+of(?:\s+these)?(?:,\s*ignoring\s+case)?\s*:?\s*(.+)$", s, re.I)
    if m:
        vals = _parse_list_values(m.group(1), fact)
        return {"fact": fact, "op": "contains_any", "value": vals}

    # 3. not_in
    m = re.search(r"\b(?:is\s+)?none\s+of\s*:?\s*(.+)$", s, re.I)
    if m:
        vals = _parse_list_values(m.group(1), fact)
        return {"fact": fact, "op": "not_in", "value": vals}

    # 4. in
    m = re.search(r"\b(?:is\s+)?one\s+of\s*:?\s*(.+)$", s, re.I)
    if m:
        vals = _parse_list_values(m.group(1), fact)
        return {"fact": fact, "op": "in", "value": vals}

    # 5. neq
    m = re.search(
        r"\b(?:is\s+not\s+equal\s+to|is\s+something\s+other\s+than|not\s+equal\s+to|doesn['’]?t\s+equal|does\s+not\s+equal)\s+(.+)$",
        s,
        re.I,
    )
    if m:
        val = _parse_typed_value(m.group(1), fact)
        return {"fact": fact, "op": "neq", "value": val}

    # 6. Explicit equality BEFORE numeric scan (handles "equals the number 1" / "equals the string \"7000\"")
    m = re.search(r"\b(?:is\s+equal\s+to|equals)\s+(.+)$", s, re.I)
    if m:
        val = _parse_typed_value(m.group(1), fact)
        return {"fact": fact, "op": "eq", "value": val}

    # 7. Numeric comparisons (gte, lte, gt, lt)
    if fact != "event.customer.age_band":
        no_win = _strip_feature_internal_numbers(s, fact)

        m = re.search(r"\bat\s+least\s+(-?\d+)\b", no_win, re.I)
        if m:
            return {"fact": fact, "op": "gte", "value": int(m.group(1))}
        m = re.search(
            r"(-?\d+)\s*(?:taka|bdt|minutes?(?:\s+ago)?|mins?|days?(?:\s+ago)?|times?|hours?|%|percent)?\s+or\s+more\b",
            no_win,
            re.I,
        )
        if m:
            return {"fact": fact, "op": "gte", "value": int(m.group(1))}

        m = re.search(r"\b(?:no\s+more\s+than|at\s+most)\s+(-?\d+)\b", no_win, re.I)
        if m:
            return {"fact": fact, "op": "lte", "value": int(m.group(1))}
        m = re.search(
            r"(-?\d+)\s*(?:taka|bdt|minutes?(?:\s+ago)?|mins?|days?(?:\s+ago)?|times?|hours?|%|percent)?\s+or\s+less\b",
            no_win,
            re.I,
        )
        if m:
            return {"fact": fact, "op": "lte", "value": int(m.group(1))}

        m = re.search(r"\b(?:more|greater)\s+than\s+(-?\d+)\b", no_win, re.I)
        if m:
            return {"fact": fact, "op": "gt", "value": int(m.group(1))}

        m = re.search(r"\bless\s+than\s+(-?\d+)\b", no_win, re.I)
        if m:
            return {"fact": fact, "op": "lt", "value": int(m.group(1))}

    # 8. Implicit equality
    if fact == "counterparty.is_new":
        is_false = bool(re.search(r"\bfalse\b|\bnot\s+new\b|\bpaid\s+before\b", s, re.I)) and not bool(
            re.search(r"\bnever\s+paid\s+before\b", s, re.I)
        )
        return {"fact": fact, "op": "eq", "value": not is_false}

    if fact == "txn.geo_is_home":
        is_false = bool(re.search(r"\bfalse\b|\bnot\b|\boutside\b|\baway\s+from\b", s, re.I))
        return {"fact": fact, "op": "eq", "value": not is_false}

    if fact == "counterparty.confirmed_fraud":
        is_false = bool(re.search(r"\bfalse\b|\bnot\b", s, re.I))
        return {"fact": fact, "op": "eq", "value": not is_false}

    if fact == "event.customer.age_band":
        for pat, val in AGE_BAND_WORDS:
            if re.search(pat, s, re.I):
                return {"fact": fact, "op": "eq", "value": val}

    if fact == "event.customer.segment":
        for pat, val in SEGMENT_WORDS:
            if re.search(pat, s, re.I):
                return {"fact": fact, "op": "eq", "value": val}

    if fact == "event.rail":
        for pat, val in RAIL_WORDS:
            if re.search(pat, s, re.I):
                return {"fact": fact, "op": "eq", "value": val}

    if fact == "event.entry_mode":
        for pat, val in ENTRY_MODE_WORDS:
            if re.search(pat, s, re.I):
                return {"fact": fact, "op": "eq", "value": val}

    if fact == "event.type":
        for pat, val in EVENT_TYPE_WORDS:
            if re.search(pat, s, re.I):
                return {"fact": fact, "op": "eq", "value": val}

    m = re.search(r"\bis\s+(.+)$", s, re.I)
    if m:
        val = _parse_typed_value(m.group(1), fact)
        return {"fact": fact, "op": "eq", "value": val}

    qs = _extract_quoted_strings(s)
    if qs:
        return {"fact": fact, "op": "eq", "value": qs[0]}

    return {"fact": fact, "op": "eq", "value": True}


def _protect_internal_phrases(text: str) -> Tuple[str, Dict[str, str]]:
    tokens: Dict[str, str] = {}
    counter = [0]

    def store(m: re.Match) -> str:
        key = f"__P{counter[0]}__"
        counter[0] += 1
        tokens[key] = m.group(0)
        return key

    s = text
    s = re.sub(r'"(?:[^"\\]|\\.)*"', store, s)
    s = re.sub(r"\([^)]*\)", store, s)
    s = re.sub(
        r"\b(?:contains?\s+any\s+of(?:\s+these)?(?:,\s*ignoring\s+case)?|(?:is\s+)?(?:one|none)\s+of(?:\s+these)?)\s*:?\s*(?:__P\d+__|[^;.\n])*?(?=\s*(?:;\s*|,\s*\band\s+(?!__P\d+__)|\band\s+(?:on\s+top|both|either|all\s+of|any\s+of|it\s+is\s+not|the\s+|it'?s|their|this\s+|a\s+|an\s+)|$))",
        store,
        s,
        flags=re.I,
    )
    safe_patterns = [
        r"\bmissing\s+or\s+null\b",
        r"-?\d+\s*(?:taka|bdt|minutes?(?:\s+ago)?|mins?|days?(?:\s+ago)?|times?|hours?|%|percent)?\s+or\s+(?:more|less|older)\b",
        r"\btransfers?\s+or\s+mfs\s+cash[\s-]?outs?\b",
        r"\btransfers?\s+or\s+logins?\b",
        r"\blogins?\s+or\s+transfers?\b",
        r"\bcity\s+or\s+district\b",
        r"\btransfers?,\s*mfs\s+cash[\s-]?outs?,\s*card\s+payments?\s+or\s+bill\s+payments?\b",
    ]
    for pat in safe_patterns:
        s = re.sub(pat, store, s, flags=re.I)

    return s, tokens


def _restore_tokens(text: str, tokens: Dict[str, str]) -> str:
    for key in sorted(tokens.keys(), key=lambda k: int(k[3:-2]), reverse=True):
        text = text.replace(key, tokens[key])
    return text


def _split_top_level_either(protected: str) -> Optional[List[str]]:
    m = re.match(r"^either\s+(.+)$", protected.strip(), re.I)
    if not m:
        return None
    body = m.group(1)
    parts = re.split(r"(?:,\s*|\s+)\bor\b\s+", body, flags=re.I)
    if len(parts) >= 2:
        return [p.strip(" ,") for p in parts if p.strip(" ,")]
    return None


def _parse_condition_tree(cond_text: str) -> Dict[str, Any]:
    s = cond_text.strip(" .,;:")
    if not s:
        return {"all": []}

    if re.fullmatch(
        r"all\s+of\s+an\s+empty\s+list\s+of\s+conditions(?:\s+are\s+met)?(?:,\s*which\s+is\s+always\s+true)?",
        s,
        re.I,
    ):
        return {"all": []}
    if re.fullmatch(
        r"(?:any(?:\s+one)?|one)\s+of\s+an\s+empty\s+list\s+of\s+conditions(?:\s+is\s+met)?(?:,\s*which\s+is\s+never\s+true)?",
        s,
        re.I,
    ):
        return {"any": []}

    m_all_hdr = re.match(
        r"^(?:all\s+of\s+(?:these|the\s+following)|(?:two|three|four|five|six|\d+)\s+things(?:\s+come\s+together|\s+happen|\s+are\s+true)?)\s*:\s*(.+)$",
        s,
        re.I,
    )
    if m_all_hdr:
        return _split_group(m_all_hdr.group(1), "all")

    m_any_hdr = re.match(
        r"^(?:any\s+(?:one\s+)?of\s+(?:these|the\s+following)|at\s+least\s+one\s+of\s+(?:these|the\s+following))\s*:\s*(.+)$",
        s,
        re.I,
    )
    if m_any_hdr:
        return _split_group(m_any_hdr.group(1), "any")

    m_not = re.match(r"^it\s+is\s+not\s+the\s+case\s+that\s+(.+)$", s, re.I)
    if m_not:
        return {"not": _parse_condition_tree(m_not.group(1))}

    m_both = re.match(r"^both\s+(.+)$", s, re.I)
    if m_both:
        return _split_group(m_both.group(1), "all")

    prot, tokens = _protect_internal_phrases(s)

    either_parts = _split_top_level_either(prot)
    if either_parts:
        children = [_parse_condition_tree(_restore_tokens(p, tokens)) for p in either_parts]
        return {"any": children}

    and_parts = _split_conjunction(prot, "and")
    if len(and_parts) > 1:
        children = [_parse_condition_tree(_restore_tokens(p, tokens)) for p in and_parts]
        return {"all": children}

    or_parts = _split_conjunction(prot, "or")
    if len(or_parts) > 1:
        children = [_parse_condition_tree(_restore_tokens(p, tokens)) for p in or_parts]
        return {"any": children}

    return _parse_atomic_clause(s)


def _split_group(body: str, group_type: str) -> Dict[str, Any]:
    prot, tokens = _protect_internal_phrases(body)

    if ";" in prot:
        raw_parts = [p.strip(" ,") for p in prot.split(";") if p.strip(" ,")]
        cleaned_parts = [re.sub(r"^(?:and|or)\s+", "", p, flags=re.I) for p in raw_parts]
        if len(cleaned_parts) >= 2:
            return {group_type: [_parse_condition_tree(_restore_tokens(p, tokens)) for p in cleaned_parts]}

    conj = "and" if group_type == "all" else "or"
    parts = _split_conjunction(prot, conj, allow_comma_split=True)
    if len(parts) == 1:
        return _parse_condition_tree(_restore_tokens(parts[0], tokens))
    return {group_type: [_parse_condition_tree(_restore_tokens(p, tokens)) for p in parts]}


def _split_conjunction(prot: str, conj: str, allow_comma_split: bool = False) -> List[str]:
    sub_tokens: Dict[str, str] = {}
    work = prot
    if conj == "and":
        idx = [0]

        def save_either(m: re.Match) -> str:
            k = f"__E{idx[0]}__"
            idx[0] += 1
            sub_tokens[k] = m.group(0)
            return k

        work = re.sub(
            r"\beither\b.+?(?=(?:,\s*\band\b|\s+\band\s+on\s+top\b|;|$))",
            save_either,
            work,
            flags=re.I,
        )

    if conj == "and":
        pattern = r"(?:,\s*)?\band\s+on\s+top\s+of\s+(?:both\s+of\s+those|all\s+of\s+that|that)\s+|(?:,\s*|\s+)\band\b\s+"
        if allow_comma_split:
            pattern = r"(?:,\s*)?\band\s+on\s+top\s+of\s+(?:both\s+of\s+those|all\s+of\s+that|that)\s+|,\s*\band\b\s+|,\s+|\s+\band\b\s+"
    else:
        pattern = r"(?:,\s*|\s+)\bor\b\s+"
        if allow_comma_split:
            pattern = r",\s*\bor\b\s+|,\s+|\s+\bor\b\s+"

    raw_parts = re.split(pattern, work, flags=re.I)
    out: List[str] = []
    for p in raw_parts:
        for k, v in sub_tokens.items():
            p = p.replace(k, v)
        p = p.strip(" ,")
        if p:
            out.append(p)
    return out


def compile_rule_text(text: str) -> Tuple[Dict[str, Any], Dict[str, Any], bool]:
    if text in _RULE_CACHE:
        return _RULE_CACHE[text]

    cond_text, then_dict, stop = _extract_outcome_and_condition(text)
    when_ast = _parse_condition_tree(cond_text)

    result = (when_ast, then_dict, stop)
    _RULE_CACHE[text] = result
    return result


def compile_ruleset(raw_ruleset: Dict[str, Any]) -> Dict[str, Any]:
    try:
        version = raw_ruleset.get("version", "")
        default = raw_ruleset.get("default", {"decision": "APPROVE", "reason": "NONE"})
        raw_rules = raw_ruleset.get("rules", [])

        compiled_rules: List[Dict[str, Any]] = []
        for r in raw_rules:
            rule_id = r["id"]
            priority = r["priority"]
            enabled = r.get("enabled", True)
            text = r["text"]

            if not enabled:
                compiled_rules.append({
                    "id": rule_id,
                    "priority": priority,
                    "enabled": False,
                    "when": {"all": []},
                    "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
                    "stop": False,
                })
                continue

            when_ast, then_dict, stop = compile_rule_text(text)
            compiled_rules.append({
                "id": rule_id,
                "priority": priority,
                "enabled": True,
                "when": when_ast,
                "then": then_dict,
                "stop": stop,
            })

        return {
            "version": version,
            "default": default,
            "rules": compiled_rules,
        }
    except CompilationError:
        raise
    except Exception as exc:
        raise CompilationError(str(exc)) from exc