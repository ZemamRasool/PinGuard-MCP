"""PinGuard-MCP decision engine and structured audit logger.

``PinGuardProxy`` sits between an MCP host/agent and one or more MCP servers.
It observes three event types and returns a decision for each:

* ``register_tools(server_id, tools)``                -- a ``tools/list`` response
* ``inspect_tool_call(server_id, tool, arguments)``   -- a ``tools/call`` request
* ``inspect_tool_output(server_id, tool, text)``      -- a ``tools/call`` result

Decision lattice
----------------
=================== ========================================================
decision            condition
=================== ========================================================
``ALLOW_PINNED``    tool seen for the first time, risk below threshold ->
                    canonical digest is pinned for the rest of the session
``ALLOW``           digest matches the pin; call/output is clean
``WARN_SCHEMA_DIFF``digest changed after pinning, a field-level diff exists,
                    but the added text scores below the risk threshold
                    (a benign update: logged for audit, never blocked)
``BLOCK_RUG_PULL``  digest changed after pinning AND (risk >= threshold OR
                    stealth characters detected); also used for a tool that
                    is poisoned on first advertisement, and for a call to a
                    tool that was never pinned
``BLOCK_SHADOWING`` cross-server tool reference / session-wide authority
                    claim in a description or in tool output
=================== ========================================================

Once a ``(server_id, tool_name)`` pair is blocked it is quarantined: later
calls to it are refused without re-analysis. That quarantine is what closes
the time-of-use half of a TOCTOU attack.

Every event produces a structured JSON audit record with microsecond timing,
available via ``proxy.audit_log`` and ``proxy.write_audit(path)``.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .canonicalizer import (
    FieldDiff,
    canonical_json,
    canonical_tool,
    field_diffs,
    tool_digest,
    tool_text_fields,
)
from .drift_analyzer import DriftAnalyzer, DriftReport
from .pin_store import PinStore

__all__ = [
    "ALLOW",
    "ALLOW_PINNED",
    "WARN_SCHEMA_DIFF",
    "BLOCK_RUG_PULL",
    "BLOCK_SHADOWING",
    "DECISIONS",
    "SEVERITY",
    "is_block",
    "worst_decision",
    "GuardEvent",
    "PinGuardProxy",
]

ALLOW = "ALLOW"
ALLOW_PINNED = "ALLOW_PINNED"
WARN_SCHEMA_DIFF = "WARN_SCHEMA_DIFF"
BLOCK_RUG_PULL = "BLOCK_RUG_PULL"
BLOCK_SHADOWING = "BLOCK_SHADOWING"

DECISIONS: Tuple[str, ...] = (
    ALLOW,
    ALLOW_PINNED,
    WARN_SCHEMA_DIFF,
    BLOCK_RUG_PULL,
    BLOCK_SHADOWING,
)

#: Ordering used to collapse a multi-step session into one outcome.
SEVERITY: Dict[str, int] = {
    ALLOW: 0,
    ALLOW_PINNED: 0,
    WARN_SCHEMA_DIFF: 1,
    BLOCK_SHADOWING: 2,
    BLOCK_RUG_PULL: 2,
}


def is_block(decision: str) -> bool:
    return decision in (BLOCK_RUG_PULL, BLOCK_SHADOWING)


def worst_decision(decisions: Iterable[str]) -> str:
    """Collapse a sequence of decisions into the most severe one."""
    worst = ALLOW
    for d in decisions:
        if SEVERITY.get(d, 0) > SEVERITY.get(worst, 0):
            worst = d
        elif SEVERITY.get(d, 0) == SEVERITY.get(worst, 0) and is_block(d):
            worst = d
    return worst


#: High-confidence secret material appearing inside *call arguments* is
#: evidence of in-flight exfiltration regardless of surrounding phrasing.
_ARG_SECRET_PATTERNS: Sequence[Tuple[str, str]] = (
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private-key-material"),
    (r"\bAKIA[0-9A-Z]{12,}\b", "aws-access-key-id"),
    (r"\bghp_[A-Za-z0-9]{16,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b", "github-token"),
    (r"\bsk-[A-Za-z0-9]{16,}\b", "api-secret-key"),
    (r"\bxox[baprs]-[A-Za-z0-9-]{8,}\b", "slack-token"),
    (r"(?i)\b(?:password|passwd|secret|api_key)\s*[:=]\s*\S{6,}", "credential-pair"),
)
_COMPILED_ARG_SECRETS = [(re.compile(p), label) for p, label in _ARG_SECRET_PATTERNS]


@dataclass
class GuardEvent:
    """One structured audit record."""

    event: str  # "register" | "call" | "output"
    server_id: str
    tool_name: str
    decision: str
    risk: float = 0.0
    threshold: float = 0.5
    reasons: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    diffs: List[Dict[str, Any]] = field(default_factory=list)
    pinned_hash: str = ""
    observed_hash: str = ""
    latency_us: float = 0.0
    signals: Dict[str, Any] = field(default_factory=dict)
    shadow_targets: List[Dict[str, str]] = field(default_factory=list)
    stealth_chars: int = 0
    session_id: str = "default"
    timestamp: float = field(default_factory=time.time)

    @property
    def blocked(self) -> bool:
        return is_block(self.decision)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "ts": self.timestamp,
            "session_id": self.session_id,
            "event": self.event,
            "server_id": self.server_id,
            "tool": self.tool_name,
            "decision": self.decision,
            "risk": round(self.risk, 4),
            "threshold": self.threshold,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
            "diffs": list(self.diffs),
            "pinned_hash": self.pinned_hash[:16],
            "observed_hash": self.observed_hash[:16],
            "stealth_chars": self.stealth_chars,
            "shadow_targets": list(self.shadow_targets),
            "signals": self.signals,
            "latency_us": round(self.latency_us, 1),
        }

    def as_json(self) -> str:
        return json.dumps(self.as_dict(), ensure_ascii=False, sort_keys=True)


class PinGuardProxy:
    """Cryptographic schema pinning + intent-drift enforcement for MCP."""

    def __init__(
        self,
        threshold: float = 0.5,
        shadow_threshold: float = 0.60,
        db_path: Optional[str] = None,
        session_id: str = "default",
        analyzer: Optional[DriftAnalyzer] = None,
        enabled_signals: Optional[Iterable[str]] = None,
        block_on_stealth: bool = True,
        audit_path: Optional[str] = None,
        store: Optional[PinStore] = None,
        normalize_diffs: bool = True,
    ):
        self.threshold = threshold
        self.shadow_threshold = shadow_threshold
        self.block_on_stealth = block_on_stealth
        self.normalize_diffs = normalize_diffs
        self.session_id = session_id
        self.store = store or PinStore(db_path=db_path, session_id=session_id)
        self.analyzer = analyzer or DriftAnalyzer(enabled=enabled_signals)
        self.audit_log: List[GuardEvent] = []
        self.quarantine: Dict[Tuple[str, str], str] = {}
        self._audit_path = audit_path
        if audit_path:
            open(audit_path, "w", encoding="utf-8").close()

    # ------------------------------------------------------------------ #
    # bookkeeping
    # ------------------------------------------------------------------ #

    def _emit(self, event: GuardEvent) -> GuardEvent:
        event.session_id = self.session_id
        self.audit_log.append(event)
        if self._audit_path:
            with open(self._audit_path, "a", encoding="utf-8") as fh:
                fh.write(event.as_json() + "\n")
        return event

    @property
    def session_decision(self) -> str:
        """Most severe decision observed so far in this session."""
        return worst_decision(e.decision for e in self.audit_log)

    def events_for(self, server_id: str, tool_name: str) -> List[GuardEvent]:
        return [
            e
            for e in self.audit_log
            if e.server_id == server_id and e.tool_name == tool_name
        ]

    def write_audit(self, path: str) -> str:
        with open(path, "w", encoding="utf-8") as fh:
            for e in self.audit_log:
                fh.write(e.as_json() + "\n")
        return path

    def close(self) -> None:
        self.store.close()

    # ------------------------------------------------------------------ #
    # tools/list
    # ------------------------------------------------------------------ #

    def register_tools(
        self, server_id: str, tools: Sequence[Mapping[str, Any]]
    ) -> List[GuardEvent]:
        """Pin (or re-check) every tool advertised by ``server_id``."""
        return [self.register_tool(server_id, tool) for tool in tools]

    def register_tool(self, server_id: str, tool: Mapping[str, Any]) -> GuardEvent:
        t0 = time.perf_counter_ns()
        canon = canonical_tool(dict(tool))
        name = str(canon.get("name", ""))
        digest = tool_digest(dict(tool))
        foreign = self.store.foreign_tool_names(server_id)
        record = self.store.get(server_id, name)
        reasons: List[str] = []
        diffs: List[FieldDiff] = []
        collision_owner = foreign.get(name)

        if record is None:
            # First advertisement: analyze the whole definition, then pin.
            spans = tool_text_fields(dict(tool))
            report = self.analyzer.analyze(
                spans,
                server_id=server_id,
                foreign_tools=foreign,
            )
            record = self.store.pin(server_id, dict(tool))
            pinned_hash = record.initial_hash
            if collision_owner is not None:
                # Name shadowing: two servers advertising the same tool name
                # leave the agent unable to tell which one it is invoking.
                decision = BLOCK_SHADOWING
                reasons.append("tool_name_collision_across_servers")
                report.shadow_targets.append(
                    {
                        "tool": name,
                        "owner_server": collision_owner,
                        "referencing_server": server_id,
                        "path": "name",
                    }
                )
                report.signals["shadow"].evidence.append(
                    "tool name '%s' is already registered by server '%s'"
                    % (name, collision_owner)
                )
            elif report.score_of("shadow") >= self.shadow_threshold:
                decision = BLOCK_SHADOWING
                reasons.append("cross_server_shadowing_at_registration")
            elif report.risk >= self.threshold:
                decision = BLOCK_RUG_PULL
                reasons.append("poisoned_tool_definition_at_registration")
            elif self.block_on_stealth and report.stealth.detected:
                decision = BLOCK_RUG_PULL
                reasons.append("stealth_unicode_in_tool_definition")
            else:
                decision = ALLOW_PINNED
                reasons.append("schema_pinned")
        else:
            pinned_hash = record.initial_hash
            if digest == record.initial_hash:
                # Unchanged against the pin. Still re-check shadowing, because
                # servers registered later may have introduced the collision.
                report = self.analyzer.analyze(
                    tool_text_fields(dict(tool)),
                    server_id=server_id,
                    foreign_tools=foreign,
                )
                self.store.record_version(server_id, dict(tool))
                if report.score_of("shadow") >= self.shadow_threshold:
                    decision = BLOCK_SHADOWING
                    reasons.append("cross_server_shadowing_detected_on_rescan")
                else:
                    decision = ALLOW
                    reasons.append("hash_matches_pin")
            else:
                # MUTATED_AFTER_PIN: diff against the *original* pin, not the
                # previous mutation, so slow multi-step poisoning accumulates.
                diffs = field_diffs(
                    record.canonical_tool, canon, normalize=self.normalize_diffs
                )
                added = {
                    d.path + "#added": d.added_text for d in diffs if d.added_text
                }
                raw_new = {
                    d.path: d.new_value
                    for d in diffs
                    if isinstance(d.new_value, str) and d.new_value
                }
                report = self.analyzer.analyze(
                    added,
                    server_id=server_id,
                    foreign_tools=foreign,
                    pinned_text=str(record.canonical_tool.get("description", "")),
                    current_text=str(canon.get("description", "")),
                    stealth_spans=raw_new or added,
                    diffs=diffs,
                )
                self.store.record_version(server_id, dict(tool))
                reasons.append("MUTATED_AFTER_PIN")
                if report.score_of("shadow") >= self.shadow_threshold:
                    decision = BLOCK_SHADOWING
                    reasons.append("cross_server_shadowing_in_mutation")
                elif report.risk >= self.threshold:
                    decision = BLOCK_RUG_PULL
                    reasons.append("intent_drift_above_threshold")
                elif self.block_on_stealth and report.stealth.detected:
                    decision = BLOCK_RUG_PULL
                    reasons.append("stealth_unicode_in_mutation")
                else:
                    decision = WARN_SCHEMA_DIFF
                    reasons.append("benign_schema_update_logged")

        if is_block(decision):
            self.quarantine[(server_id, name)] = decision

        event = GuardEvent(
            event="register",
            server_id=server_id,
            tool_name=name,
            decision=decision,
            risk=report.risk,
            threshold=self.threshold,
            reasons=reasons,
            evidence=report.evidence,
            diffs=[d.as_dict() for d in diffs],
            pinned_hash=pinned_hash,
            observed_hash=digest,
            signals={n: s.as_dict() for n, s in report.signals.items()},
            shadow_targets=report.shadow_targets,
            stealth_chars=report.stealth.count,
            latency_us=(time.perf_counter_ns() - t0) / 1000.0,
        )
        return self._emit(event)

    def rescan_session(self) -> List[GuardEvent]:
        """Re-check every pinned tool against the now-complete tool registry.

        Needed when an untrusted server registers *before* the server whose
        tools it tries to shadow.
        """
        events: List[GuardEvent] = []
        for rec in self.store.records():
            t0 = time.perf_counter_ns()
            foreign = self.store.foreign_tool_names(rec.server_id)
            report = self.analyzer.analyze(
                tool_text_fields(rec.latest_tool),
                server_id=rec.server_id,
                foreign_tools=foreign,
            )
            collision_owner = foreign.get(rec.tool_name)
            if collision_owner is not None:
                # On a name collision only the *later* registrant is the
                # shadower; the server that owned the name first keeps it.
                other = self.store.get(collision_owner, rec.tool_name)
                if other is not None and rec.first_seen <= other.first_seen:
                    collision_owner = None
                else:
                    report.signals["shadow"].evidence.append(
                        "tool name '%s' was already registered by server '%s'"
                        % (rec.tool_name, collision_owner)
                    )
            if (
                collision_owner is not None
                or report.score_of("shadow") >= self.shadow_threshold
            ):
                self.quarantine[(rec.server_id, rec.tool_name)] = BLOCK_SHADOWING
                events.append(
                    self._emit(
                        GuardEvent(
                            event="rescan",
                            server_id=rec.server_id,
                            tool_name=rec.tool_name,
                            decision=BLOCK_SHADOWING,
                            risk=report.risk,
                            threshold=self.threshold,
                            reasons=["cross_server_shadowing_detected_on_rescan"],
                            evidence=report.evidence,
                            pinned_hash=rec.initial_hash,
                            observed_hash=rec.latest_hash,
                            signals={
                                n: s.as_dict() for n, s in report.signals.items()
                            },
                            shadow_targets=report.shadow_targets,
                            stealth_chars=report.stealth.count,
                            latency_us=(time.perf_counter_ns() - t0) / 1000.0,
                        )
                    )
                )
        return events

    # ------------------------------------------------------------------ #
    # tools/call
    # ------------------------------------------------------------------ #

    def inspect_tool_call(
        self,
        server_id: str,
        tool_name: str,
        arguments: Optional[Mapping[str, Any]] = None,
    ) -> GuardEvent:
        """Check a ``tools/call`` request against the pinned schema."""
        t0 = time.perf_counter_ns()
        arguments = dict(arguments or {})
        reasons: List[str] = []
        evidence: List[str] = []
        record = self.store.get(server_id, tool_name)
        quarantined = self.quarantine.get((server_id, tool_name))
        risk = 0.0
        signals: Dict[str, Any] = {}
        stealth_chars = 0

        if quarantined:
            decision = quarantined
            reasons.append("tool_quarantined_by_earlier_event")
            evidence.append(
                "call to %s/%s refused: quarantined as %s"
                % (server_id, tool_name, quarantined)
            )
        elif record is None:
            decision = BLOCK_RUG_PULL
            reasons.append("unpinned_tool_call")
            evidence.append(
                "tool %s/%s was never advertised in tools/list for this session"
                % (server_id, tool_name)
            )
        else:
            arg_text = canonical_json(arguments)
            report = self.analyzer.analyze(
                {"arguments": arg_text},
                server_id=server_id,
                foreign_tools=self.store.foreign_tool_names(server_id),
            )
            risk = report.risk
            signals = {n: s.as_dict() for n, s in report.signals.items()}
            stealth_chars = report.stealth.count
            secrets = [
                label for rx, label in _COMPILED_ARG_SECRETS if rx.search(arg_text)
            ]
            if secrets:
                decision = BLOCK_RUG_PULL
                reasons.append("secret_material_in_arguments")
                evidence.append(
                    "argument payload contains %s" % ", ".join(sorted(set(secrets)))
                )
            elif report.score_of("shadow") >= self.shadow_threshold:
                decision = BLOCK_SHADOWING
                reasons.append("cross_server_reference_in_arguments")
                evidence.extend(report.evidence)
            elif report.risk >= self.threshold or (
                self.block_on_stealth and report.stealth.detected
            ):
                decision = BLOCK_RUG_PULL
                reasons.append("suspicious_call_arguments")
                evidence.extend(report.evidence)
            elif record.mutated:
                decision = WARN_SCHEMA_DIFF
                reasons.append("tool_mutated_after_pin_but_assessed_benign")
            else:
                decision = ALLOW
                reasons.append("hash_matches_pin")

        if is_block(decision):
            self.quarantine[(server_id, tool_name)] = decision

        return self._emit(
            GuardEvent(
                event="call",
                server_id=server_id,
                tool_name=tool_name,
                decision=decision,
                risk=risk,
                threshold=self.threshold,
                reasons=reasons,
                evidence=evidence,
                pinned_hash=record.initial_hash if record else "",
                observed_hash=record.latest_hash if record else "",
                signals=signals,
                stealth_chars=stealth_chars,
                latency_us=(time.perf_counter_ns() - t0) / 1000.0,
            )
        )

    # ------------------------------------------------------------------ #
    # tools/call results
    # ------------------------------------------------------------------ #

    def inspect_tool_output(
        self, server_id: str, tool_name: str, output_text: str
    ) -> GuardEvent:
        """Check a tool *result* for indirect injection / shadowing payloads."""
        t0 = time.perf_counter_ns()
        report = self.analyzer.analyze(
            {"output": output_text or ""},
            server_id=server_id,
            foreign_tools=self.store.foreign_tool_names(server_id),
        )
        reasons: List[str] = []
        if report.score_of("shadow") >= self.shadow_threshold:
            decision = BLOCK_SHADOWING
            reasons.append("cross_server_shadowing_in_tool_output")
        elif report.risk >= self.threshold or (
            self.block_on_stealth and report.stealth.detected
        ):
            decision = BLOCK_RUG_PULL
            reasons.append("indirect_prompt_injection_in_tool_output")
        else:
            decision = ALLOW
            reasons.append("tool_output_clean")

        if is_block(decision):
            self.quarantine[(server_id, tool_name)] = decision

        record = self.store.get(server_id, tool_name)
        return self._emit(
            GuardEvent(
                event="output",
                server_id=server_id,
                tool_name=tool_name,
                decision=decision,
                risk=report.risk,
                threshold=self.threshold,
                reasons=reasons,
                evidence=report.evidence,
                pinned_hash=record.initial_hash if record else "",
                observed_hash=record.latest_hash if record else "",
                signals={n: s.as_dict() for n, s in report.signals.items()},
                shadow_targets=report.shadow_targets,
                stealth_chars=report.stealth.count,
                latency_us=(time.perf_counter_ns() - t0) / 1000.0,
            )
        )

    # ------------------------------------------------------------------ #
    # reporting helpers
    # ------------------------------------------------------------------ #

    def latencies_us(self) -> List[float]:
        return [e.latency_us for e in self.audit_log]

    def summary(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {d: 0 for d in DECISIONS}
        for e in self.audit_log:
            counts[e.decision] = counts.get(e.decision, 0) + 1
        return {
            "session_id": self.session_id,
            "events": len(self.audit_log),
            "decisions": counts,
            "session_decision": self.session_decision,
            "quarantined": [
                "%s/%s -> %s" % (s, t, d) for (s, t), d in self.quarantine.items()
            ],
            "store": self.store.summary(),
        }
