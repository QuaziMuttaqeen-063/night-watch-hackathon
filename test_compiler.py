from compiler import compile_rule_text

CASES = [
    (
        "Small card testing",
        "If the number of earlier card payments of the same card whose amount is at most 100 in the 10 minutes before this event is 3 or more, decline it as card testing, freeze the account, and don't check any further rules.",
        {"fact": "f.small_card_10m", "op": "gte", "value": 3},
        {"decision": "DECLINE", "reason": "CARD_TESTING", "freeze": True},
        True,
    ),
    (
        "Device big transactions",
        "Hold it for the analysts as mule activity when the number of earlier transfers or MFS cash-outs of the same device whose amount is at least 10000 in the 60 minutes before this event is 2 or more, and keep checking the rest.",
        {"fact": "f.dev_big_60m", "op": "gte", "value": 2},
        {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        False,
    ),
    (
        "Strict type mismatch (number 1)",
        "If whether the payee is new equals the number 1, decline it as an account takeover, and don't check any further rules.",
        {"fact": "counterparty.is_new", "op": "eq", "value": 1},
        {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        True,
    ),
    (
        "Contains any with Bangla + amount",
        'If the memo contains any of these, ignoring case: "lottery", "বিকাশ", "urgent", and the amount is 20000 Taka or more, hold it for the analysts as a social engineering scam, and keep checking the rest.',
        {
            "all": [
                {"fact": "event.memo", "op": "contains_any", "value": ["lottery", "বিকাশ", "urgent"]},
                {"fact": "event.amount", "op": "gte", "value": 20000},
            ]
        },
        {"decision": "HOLD", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False},
        False,
    ),
    (
        "Not-in single element list",
        'If the merchant\'s country is none of these: "BD", hold it for the analysts as card testing, and keep checking the rest.',
        {"fact": "event.merchant.country", "op": "not_in", "value": ["BD"]},
        {"decision": "HOLD", "reason": "CARD_TESTING", "freeze": False},
        False,
    ),
    (
        "Elderly + dormant + RTGS",
        "If the customer is elderly and days since the customer was last active before tonight is 180 or more and it is sent by RTGS, decline it as a dormant reactivation, freeze the account, and don't check any further rules.",
        {
            "all": [
                {"fact": "event.customer.segment", "op": "eq", "value": "ELDERLY"},
                {"fact": "event.customer.last_active_days", "op": "gte", "value": 180},
                {"fact": "event.rail", "op": "eq", "value": "RTGS"},
            ]
        },
        {"decision": "DECLINE", "reason": "DORMANT_REACTIVATION", "freeze": True},
        True,
    ),
    (
        "Empty all group",
        "If all of an empty list of conditions are met, which is always true, approve it with no fraud reason, and keep checking the rest.",
        {"all": []},
        {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        False,
    ),
    (
        "Inclusive senders_to_cp_60m",
        "If the number of different accounts sending transfers to the same payee in the 60 minutes before this event, including this transfer, is 3 or more, hold it as mule activity, and keep checking the rest.",
        {"fact": "f.senders_to_cp_60m", "op": "gte", "value": 3},
        {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        False,
    ),
    (
        "Undefined window maps to unknown (missing)",
        "If the customer has failed to log in 2 or more times in the 7 minutes before this event, decline it as an account takeover, and keep checking the rest.",
        {"fact": "unknown.failed_logins_7m", "op": "gte", "value": 2},
        {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        False,
    ),
    (
        "Negation (not)",
        'If it is not the case that the merchant\'s country is "BD", hold it as card testing, and keep checking the rest.',
        {"not": {"fact": "event.merchant.country", "op": "eq", "value": "BD"}},
        {"decision": "HOLD", "reason": "CARD_TESTING", "freeze": False},
        False,
    ),
]

for name, text, exp_when, exp_then, exp_stop in CASES:
    when, then, stop = compile_rule_text(text)
    assert when == exp_when, f"\n[FAIL] {name} (when)\n  Expected: {exp_when}\n  Actual:   {when}"
    assert then == exp_then, f"\n[FAIL] {name} (then)\n  Expected: {exp_then}\n  Actual:   {then}"
    assert stop == exp_stop, f"\n[FAIL] {name} (stop)\n  Expected: {exp_stop}\n  Actual:   {stop}"
    print(f"[PASS] {name}")

print("\nALL 10 COMPILER STRESS TESTS PASSED!")