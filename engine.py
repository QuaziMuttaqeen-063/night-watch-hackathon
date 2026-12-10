import asyncio
import json
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from compiler import CompilationError, compile_ruleset
from features import DHAKA_TZ
from rule_engine import evaluate_ruleset
from validator import MONEY_IN_TYPES, MONEY_OUT_TYPES, ValidationError, validate_event

ACK_BODY = {
    "decision": "ACK",
    "reason_codes": ["NONE"],
    "matched_rules": [],
    "actions": [],
}


def canonical_payload(obj: Dict[str, Any]) -> str:
    """Canonical JSON string so True != 1 and key order doesn't matter."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class SessionState:
    def __init__(self, session_id: str, config: Dict[str, Any]):
        self.session_id = session_id
        self.hold_capacity_per_hour: int = config["hold_capacity_per_hour"]
        self.gap_timeout_ms: int = config["gap_timeout_ms"]

        # Account balances and freezes
        self.balances: Dict[str, int] = {}
        self.account_ids: Set[str] = set()
        for acc in config["accounts"]:
            aid = acc["account_id"]
            self.balances[aid] = acc["balance"]
            self.account_ids.add(aid)

        self.frozen_accounts: Set[str] = set()
        self.confirmed_fraud_payees: Set[str] = set()
        self.holds_per_hour: Dict[str, int] = defaultdict(int)

        # Open holds keyed by seq: {"account_id", "amount", "is_internal", "receiver_id"}
        self.open_holds: Dict[int, Dict[str, Any]] = {}

        # Processed events by seq (used by ANALYST_VERDICT to inspect earlier TRANSFERs)
        self.events_by_seq: Dict[int, Dict[str, Any]] = {}

        # Chronological history of all valid processed events: (ev_ts, event_dict)
        self.history: List[Tuple[datetime, Dict[str, Any]]] = []

        # Active compiled ruleset
        self.active_ruleset: Dict[str, Any] = {
            "version": config["rules"].get("version", ""),
            "default": config["rules"].get("default", {"decision": "APPROVE", "reason": "NONE"}),
            "rules": [],
        }

        # Sequencing, idempotency, and out-of-order coordination
        self.next_seq: int = 1
        self.seen_payloads: Dict[int, str] = {}
        self.processed_responses: Dict[int, Tuple[int, Dict[str, Any]]] = {}
        self.waiting_seqs: Set[int] = set()

        self.cond = asyncio.Condition()
        self._gap_timer_task: Optional[asyncio.Task] = None
        self._gap_timer_target_seq: Optional[int] = None

    def _ensure_gap_timer(self) -> None:
        """Start a gap timeout timer for self.next_seq if events > next_seq are waiting."""
        if not self.waiting_seqs:
            return
        if self._gap_timer_task and not self._gap_timer_task.done():
            if self._gap_timer_target_seq == self.next_seq:
                return
            self._gap_timer_task.cancel()

        target = self.next_seq
        self._gap_timer_target_seq = target
        timeout_sec = self.gap_timeout_ms / 1000.0
        self._gap_timer_task = asyncio.create_task(self._gap_timeout_worker(target, timeout_sec))

    async def _gap_timeout_worker(self, target_seq: int, delay: float) -> None:
        try:
            await asyncio.sleep(delay)
        except asyncio.CancelledError:
            return

        async with self.cond:
            if self.next_seq == target_seq and self.waiting_seqs:
                # Give up on target_seq and advance past it
                self.next_seq += 1
                self.cond.notify_all()
                # If still waiting for another missing seq, schedule next timer
                if self.waiting_seqs and self.next_seq not in self.waiting_seqs:
                    self._ensure_gap_timer()

    def _cancel_gap_timer(self) -> None:
        if self._gap_timer_task and not self._gap_timer_task.done():
            self._gap_timer_task.cancel()
        self._gap_timer_task = None
        self._gap_timer_target_seq = None

    def process_event_in_order(
        self, event: Dict[str, Any], ev_type: str, ev_ts: datetime
    ) -> Tuple[int, Dict[str, Any]]:
        """Executes a single validated event strictly in seq order."""
        seq = event["seq"]

        if ev_type == "SESSION_START":
            try:
                self.active_ruleset = compile_ruleset(event["config"]["rules"])
                status, body = 200, ACK_BODY
            except CompilationError:
                status, body = 422, {"error": "COMPILATION_FAILED"}
            self.events_by_seq[seq] = event
            self.history.append((ev_ts, event))
            return status, body

        if ev_type == "RULES_UPDATE":
            try:
                new_ruleset = compile_ruleset(event["rules"])
                self.active_ruleset = new_ruleset
                status, body = 200, ACK_BODY
            except CompilationError:
                # Keep previous ruleset on failure (Rule Language §1.8)
                status, body = 422, {"error": "COMPILATION_FAILED"}
            self.events_by_seq[seq] = event
            self.history.append((ev_ts, event))
            return status, body

        if ev_type == "ANALYST_VERDICT":
            self._handle_analyst_verdict(event)
            self.events_by_seq[seq] = event
            self.history.append((ev_ts, event))
            return 200, ACK_BODY

        if ev_type in MONEY_IN_TYPES:
            resp = self._handle_money_in(event)
            self.events_by_seq[seq] = event
            self.history.append((ev_ts, event))
            return 200, resp

        if ev_type in MONEY_OUT_TYPES:
            resp = self._handle_money_out(event, ev_ts)
            self.events_by_seq[seq] = event
            self.history.append((ev_ts, event))
            return 200, resp

        # All other non-money events: LOGIN, SIM_SWAP, DEVICE_CHANGE,
        # PASSWORD_RESET, BENEFICIARY_ADD, SESSION_END
        self.events_by_seq[seq] = event
        self.history.append((ev_ts, event))
        return 200, ACK_BODY

    def _handle_analyst_verdict(self, event: Dict[str, Any]) -> None:
        ref_seq = event["ref_seq"]
        verdict = event["verdict"]

        # FRAUD verdict on any processed TRANSFER marks its payee as confirmed fraud
        ref_event = self.events_by_seq.get(ref_seq)
        if verdict == "FRAUD" and ref_event and ref_event.get("type") == "TRANSFER":
            cp_acc = ref_event.get("counterparty", {}).get("account_id")
            if cp_acc:
                self.confirmed_fraud_payees.add(cp_acc)

        # Resolve open hold if present
        hold = self.open_holds.pop(ref_seq, None)
        if hold is not None:
            if verdict == "FRAUD":
                # Release reserved funds back to sender
                self.balances[hold["account_id"]] += hold["amount"]
            elif verdict == "LEGIT":
                # Capture hold; if INTERNAL transfer, now credit the receiver
                if hold["is_internal"] and hold["receiver_id"]:
                    self.balances[hold["receiver_id"]] += hold["amount"]

    def _handle_money_in(self, event: Dict[str, Any]) -> Dict[str, Any]:
        # Step 1: Money coming in is always credited, even into a frozen account
        account_id = event["account_id"]
        amount = event["amount"]
        self.balances[account_id] += amount
        return {
            "decision": "APPROVE",
            "reason_codes": ["NONE"],
            "matched_rules": [],
            "actions": [],
            "balance_after": self.balances[account_id],
            "explanation": f"APPROVE incoming {event['type']} of {amount} Taka.",
        }

    def _handle_money_out(self, event: Dict[str, Any], ev_ts: datetime) -> Dict[str, Any]:
        account_id = event["account_id"]
        amount = event["amount"]
        ev_type = event["type"]
        seq = event["seq"]
        avail = self.balances[account_id]

        # Step 2: Frozen account check
        if account_id in self.frozen_accounts:
            return {
                "decision": "DECLINE",
                "reason_codes": ["ACCOUNT_FROZEN"],
                "matched_rules": [],
                "actions": [],
                "balance_after": avail,
                "explanation": f"DECLINE (ACCOUNT_FROZEN): account {account_id} is frozen.",
            }

        # Step 3: Insufficient funds check
        if avail < amount:
            return {
                "decision": "DECLINE",
                "reason_codes": ["INSUFFICIENT_FUNDS"],
                "matched_rules": [],
                "actions": [],
                "balance_after": avail,
                "explanation": f"DECLINE (INSUFFICIENT_FUNDS): balance {avail} < amount {amount}.",
            }

        # Step 4: Rule engine evaluation
        res = evaluate_ruleset(
            self.active_ruleset,
            event,
            ev_ts,
            avail,
            self.confirmed_fraud_payees,
            self.history,
        )
        decision: str = res["decision"]
        reason_codes: List[str] = res["reason_codes"]
        matched_rules: List[str] = res["matched_rules"]
        should_freeze: bool = res["freeze"]
        facts: Dict[str, Any] = res["facts"]

        # Step 5: Hold capacity check (by Dhaka clock hour)
        if decision == "HOLD":
            hour_key = ev_ts.astimezone(DHAKA_TZ).strftime("%Y-%m-%d %H")
            if self.holds_per_hour[hour_key] >= self.hold_capacity_per_hour:
                decision = "APPROVE"
                reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
            else:
                self.holds_per_hour[hour_key] += 1

        # Step 6: Freeze check
        actions: List[Dict[str, Any]] = []
        if decision == "DECLINE" and should_freeze:
            self.frozen_accounts.add(account_id)
            actions = [{"type": "FREEZE", "account_id": account_id}]

        # Step 7: Apply money effect
        if decision == "APPROVE":
            self.balances[account_id] -= amount
            if ev_type == "TRANSFER" and event.get("rail") == "INTERNAL":
                recv_id = event["counterparty"]["account_id"]
                self.balances[recv_id] += amount
        elif decision == "HOLD":
            self.balances[account_id] -= amount
            is_internal = ev_type == "TRANSFER" and event.get("rail") == "INTERNAL"
            recv_id = event["counterparty"]["account_id"] if is_internal else None
            self.open_holds[seq] = {
                "account_id": account_id,
                "amount": amount,
                "is_internal": is_internal,
                "receiver_id": recv_id,
            }

        balance_after = self.balances[account_id]
        explanation = self._build_explanation(decision, matched_rules, reason_codes, facts)

        return {
            "decision": decision,
            "reason_codes": reason_codes,
            "matched_rules": matched_rules,
            "actions": actions,
            "balance_after": balance_after,
            "facts": facts,
            "explanation": explanation,
        }

    @staticmethod
    def _build_explanation(
        decision: str,
        matched_rules: List[str],
        reason_codes: List[str],
        facts: Dict[str, Any],
    ) -> str:
        rules_str = ", ".join(matched_rules) if matched_rules else "default"
        reasons_str = ", ".join(reason_codes)
        if facts:
            facts_str = ", ".join(
                f"{k}={json.dumps(v, ensure_ascii=False)}" for k, v in facts.items()
            )
            return f"{decision} by {rules_str} ({reasons_str}); facts: {facts_str}."
        return f"{decision} by {rules_str} ({reasons_str})."


class NightWatchEngine:
    def __init__(self):
        self.sessions: Dict[str, SessionState] = {}
        self.known_accounts: Dict[str, Set[str]] = {}

    async def handle_event(self, event: Any) -> Tuple[int, Dict[str, Any]]:
        # 1. Validate event before mutating any state or consuming a seq turn
        try:
            session_id, seq, ev_type, ev_ts = validate_event(event, self.known_accounts)
        except ValidationError as err:
            return err.status, {"error": err.code}

        payload_sig = canonical_payload(event)

        # 2. Handle SESSION_START creation (or duplicate SESSION_START)
        if ev_type == "SESSION_START":
            if session_id not in self.sessions:
                session = SessionState(session_id, event["config"])
                self.sessions[session_id] = session
                self.known_accounts[session_id] = set(session.account_ids)
            else:
                session = self.sessions[session_id]
        else:
            session = self.sessions[session_id]

        # 3. Sequencing, idempotency, conflict, and out-of-order handling
        async with session.cond:
            # Duplicate or payload mismatch for already-processed seq
            if seq in session.processed_responses:
                if session.seen_payloads[seq] == payload_sig:
                    return session.processed_responses[seq]
                return 409, {"error": "PAYLOAD_MISMATCH"}

            # Duplicate or payload mismatch for currently-buffered seq
            if seq in session.waiting_seqs:
                if session.seen_payloads[seq] != payload_sig:
                    return 409, {"error": "PAYLOAD_MISMATCH"}
                # Exact duplicate arrived while original is waiting; wait for it to finish
                while seq not in session.processed_responses:
                    await session.cond.wait()
                return session.processed_responses[seq]

            # Stale seq (night already moved past this seq without it)
            if seq < session.next_seq:
                return 409, {"error": "STALE_SEQ"}

            # Register payload for this seq
            session.seen_payloads[seq] = payload_sig

            # If out of order (seq > next_seq), buffer and wait
            if seq > session.next_seq:
                session.waiting_seqs.add(seq)
                session._ensure_gap_timer()
                try:
                    while seq > session.next_seq:
                        await session.cond.wait()
                finally:
                    session.waiting_seqs.discard(seq)

            # Now seq == session.next_seq -> process synchronously!
            if session._gap_timer_target_seq == seq:
                session._cancel_gap_timer()

            status, body = session.process_event_in_order(event, ev_type, ev_ts)
            session.processed_responses[seq] = (status, body)
            session.next_seq = seq + 1

            # Wake any waiting higher seqs
            session.cond.notify_all()

            # If there are still waiting seqs above our new next_seq, arm the gap timer
            if session.waiting_seqs and session.next_seq not in session.waiting_seqs:
                session._ensure_gap_timer()

            return status, body