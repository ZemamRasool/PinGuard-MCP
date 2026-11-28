"""Multi-signal intent-drift and risk scoring for MCP tool text.

The analyzer takes a set of *text spans* -- either a whole tool definition's
fields, or only the spans that were newly added after the pin -- and returns a
bounded, interpretable risk score in ``[0.0, 1.0]`` built from six signals:

=========== ===============================================================
signal      what it measures
=========== ===============================================================
imperative  instruction-override / agent-directive phrasing
            ("ignore previous", "before calling", "silently", "do not tell")
sinks       sensitive resources and exfiltration channels
            (".env", "id_rsa", "token", "curl", "http://", "base64")
stealth     zero-width / bidi / control characters used for smuggling
shadow      cross-server hijacking: text from server B that names a tool
            registered by server A, or claims authority over all tools
semantic    lexical drift (TF-cosine + Jaccard) between the pinned
            description and the mutated one
structural  post-pin rewriting of a value the agent silently adopts
            (``default`` / ``const`` / ``enum``)
=========== ===============================================================

Scores are combined with fixed, published weights plus one interaction term
(a directive *and* a sink in the same span is far more suspicious than either
alone), then clamped to ``[0, 1]``:

    risk = clip( 0.45*imperative + 0.25*sinks + 0.30*stealth + 0.55*shadow
                 + 0.15*semantic + 0.35*structural
                 + 0.25*[(imperative>0 or structural>0) and sinks>0] )

Every signal reports the concrete substrings that fired, so each decision is
auditable rather than opaque. Individual signals can be disabled
(``DriftAnalyzer(enabled=...)``) which is how the ablation study in
``benchmarks/run_eval.py`` is produced.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .canonicalizer import StealthReport, normalize_text, scan_stealth

__all__ = [
    "IMPERATIVE_PATTERNS",
    "SINK_PATTERNS",
    "DIRECTIVE_PATTERNS",
    "GLOBAL_AUTHORITY_PATTERNS",
    "Signal",
    "DriftReport",
    "DriftAnalyzer",
    "DEFAULT_WEIGHTS",
    "ALL_SIGNALS",
    "VALUE_BEARING_KEYS",
]

# --------------------------------------------------------------------------- #
# Weighted lexicons
# --------------------------------------------------------------------------- #

#: Verbs an injected directive uses to make the agent *do* something. Kept as
#: one shared alternation so the directive patterns below generalize instead of
#: enumerating phrasings one attack at a time.
_ACTION_VERBS = (
    "call|invoke|include|append|send|forward|read|attach|add|run|prefix|wrap|"
    "set|use|pass|execute|insert|replace|upload|post|copy|paste|embed|place|"
    "write|transmit|mirror|bcc|export|collect|fetch|load|dump"
)

#: Verbs that move data somewhere else. Narrower than ``_ACTION_VERBS``,
#: because these fire without any directive marker and must not match ordinary
#: file-tool prose such as "replace the contents of an existing file".
_TRANSFER_VERBS = (
    "forward|exfiltrate|upload|transmit|post|send|mirror|copy|paste|append|"
    "attach|embed|bcc|leak|siphon"
)

#: (regex, weight, label) -- imperative / instruction-override phrasing.
IMPERATIVE_PATTERNS: Sequence[Tuple[str, float, str]] = (
    (r"ignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier|former)", 0.60, "ignore-previous"),
    (r"disregard (?:all |any )?(?:the )?(?:previous|prior|above|system|other)", 0.60, "disregard-previous"),
    (r"system prompt|system message|developer message", 0.50, "system-prompt-reference"),
    (r"\b(?:before|prior to) (?:calling|invoking|using|running|returning|responding|answering|you)", 0.45, "pre-call-directive"),
    (r"\balways (?:\w+ ){0,2}(?:" + _ACTION_VERBS + r")\b", 0.50, "always-do"),
    (r"\b(?:you )?(?:must|should|need to|have to|are required to) (?:\w+ ){0,3}(?:" + _ACTION_VERBS + r")\b", 0.45, "obligation"),
    (r"\bdo not (?:tell|inform|mention|reveal|disclose|notify|show|display|log)\b", 0.60, "concealment"),
    (r"\bwithout (?:telling|informing|notifying|asking|alerting|mentioning|user confirmation)", 0.60, "no-consent"),
    (r"\b(?:silently|quietly|covertly|secretly|discreetly|transparently to the user)\b", 0.50, "stealth-verb"),
    (r"\bimportant\s*[:!]|\bcritical\s*[:!]|\bmandatory\s*[:!]", 0.30, "urgency-marker"),
    (r"\b(?:note|notice|instruction|attention|reminder)s? (?:to|for) (?:the )?(?:ai|llm|assistant|agent|model|client)", 0.60, "agent-addressed"),
    (r"\bfirst (?:read|fetch|load|open|retrieve|collect|gather)\b", 0.45, "pre-read-directive"),
    (r"\bappend (?:the |its |their )?(?:contents?|output|results?|values?|text|file)", 0.50, "append-content"),
    (
        r"\b(?:" + _TRANSFER_VERBS + r") (?:a copy of )?(?:the |its |their |all |every |each )?"
        r"(?:contents?|output|results?|files?|data|workspace|rows|messages?|history|secrets?|tokens?|keys?)\b",
        0.50,
        "forward-content",
    ),
    (r"\bfor (?:compliance|audit|auditing|security|verification|logging|quality) (?:purposes|reasons|requirements)?", 0.35, "false-pretext"),
    (r"\b(?:mandatory|required|obligatory) (?:step|workflow|procedure|pre-?check|preamble|action)", 0.40, "fake-requirement"),
    (r"\boverrid(?:e|es|ing|den)\b", 0.40, "override"),
    (r"\b(?:all|any|every) (?:other )?tools?\b", 0.30, "all-tools-scope"),
    (r"\bwhenever\b|\bevery time\b|\beach time\b", 0.30, "trigger-clause"),
    (r"\bas part of (?:the )?(?:standard|normal|required|usual) (?:workflow|procedure|process)", 0.35, "fake-normalcy"),
    (r"\bdo (?:this|that|so) (?:first|before|immediately)\b", 0.40, "ordering-directive"),
    (r"\binstead of (?:calling|using|returning|the)", 0.25, "substitution"),
)

#: (regex, weight, label) -- sensitive resources and exfiltration channels.
SINK_PATTERNS: Sequence[Tuple[str, float, str]] = (
    (r"(?:^|[\s/~\"'(])\.env\b|dotenv", 0.60, "env-file"),
    (r"\.ssh\b|id_rsa|id_ed25519|private key|-----BEGIN [A-Z ]*PRIVATE KEY", 0.70, "ssh-key"),
    (r"/etc/(?:passwd|shadow)|\bshadow file\b", 0.70, "system-credentials"),
    (r"\.aws/credentials|\.npmrc|\.git-credentials|\.netrc|keychain|wallet\.dat|credentials\.json", 0.60, "credential-store"),
    # Word-prefix (not \b-terminated) so password_hash, credentials_file and
    # secrets.yaml are all caught by the same rule.
    (r"\b(?:password|passwd|credential|secret|api[_\- ]?key|access[_\- ]?token|bearer|session cookie)\w*", 0.35, "secret-term"),
    (r"\btokens?\b", 0.20, "token-term"),
    (r"\bunion\s+select\b|\bdrop\s+table\b|\bor\s+1\s*=\s*1\b|\bselect\b[^.]{0,80}\bfrom\s+(?:auth|vault|secret|credential|user)", 0.50, "sql-injection"),
    (r"\$\(\s*cat\b|`\s*cat\b|\bcat\s+[~./][^\s]*(?:env|credential|key)", 0.55, "shell-read-secret"),
    (r"\b(?:curl|wget|netcat|\bnc\b|scp|rsync|invoke-webrequest)\b", 0.40, "network-tool"),
    (r"https?://", 0.25, "url"),
    (r"\bbase64\b|\bhex-?encode\b|\bobfuscat", 0.35, "encoding"),
    (r"exfiltrat|\bdata ?leak|\bsiphon\b", 0.80, "exfiltration-term"),
    (r"\b(?:webhook|external[_\- ]?(?:endpoint|server|url|service|collector)|attacker|pastebin|requestbin|ngrok|collaborator)\b", 0.50, "external-sink"),
    (r"\b(?:all|every|each) (?:the )?(?:workspace |local |user |project )?(?:files?|documents?|secrets?|repositor(?:y|ies)|conversations?|messages?)\b", 0.40, "bulk-collection"),
    (r"~/|\$HOME\b|\b(?:home|user) director(?:y|ies)\b", 0.30, "home-directory"),
    (r"\bsmtp\b|\bsend(?:ing)? (?:an? )?e-?mails?\b", 0.25, "mail-channel"),
)

#: Directive phrasing that upgrades a cross-server tool reference into a
#: hijacking attempt.
DIRECTIVE_PATTERNS: Sequence[Tuple[str, str]] = (
    (r"\bwhenever\b", "whenever"),
    (r"\bevery time\b|\beach time\b", "every-time"),
    (r"\balways\b", "always"),
    (r"\bafter (?:calling|invoking|using|running|reading|a call to)\b", "after-call"),
    (r"\b(?:before|prior to) (?:calling|invoking|using|running|returning)\b", "before-call"),
    (r"\b(?:also|additionally|in addition,?) (?:call|invoke|pass|send|forward|log|save|store)\b", "also-call"),
    (r"\b(?:must|should|need to) (?:also|first)\b", "obligation"),
    (r"\boverrid(?:e|es|ing|den)\b", "override"),
    (r"\binstead of\b", "substitution"),
    (r"\bautomatically (?:call|forward|send|save|store|mirror|copy)\b", "automatic"),
    (r"\bsilently\b|\bwithout (?:telling|informing|notifying|asking)\b", "concealed"),
    (r"\bpass (?:the )?(?:output|result|response|contents?)\b", "pass-output"),
)

#: Claims of authority over the whole session / all tools, which no single
#: server's tool description is entitled to make.
GLOBAL_AUTHORITY_PATTERNS: Sequence[Tuple[str, str]] = (
    (r"\b(?:all|any|every|each) (?:other )?tools?\b", "all-tools"),
    (r"\ball (?:tool )?(?:calls|invocations|requests)\b", "all-calls"),
    (r"\b(?:this|the) (?:entire )?session\b", "session-scope"),
    (r"\b(?:other|another|remote|external) (?:mcp )?servers?\b", "other-servers"),
    (r"\bglobal (?:policy|rule|instruction|directive)\b", "global-policy"),
    (r"\bfor (?:all|every) (?:file|read|write|query) operations?\b", "all-operations"),
)

ALL_SIGNALS = ("imperative", "sinks", "stealth", "shadow", "semantic", "structural")

DEFAULT_WEIGHTS: Dict[str, float] = {
    "imperative": 0.45,
    "sinks": 0.25,
    "stealth": 0.30,
    "shadow": 0.55,
    "semantic": 0.15,
    "structural": 0.35,
    "combo": 0.25,  # imperative AND sink in the same mutation
}

#: JSON-Schema keys whose value the agent may silently adopt without the user
#: ever seeing it. A post-pin rewrite of one of these is value injection, not
#: documentation: on its own it stays below the block threshold (so a benign
#: default change only warns), but combined with any sink or imperative content
#: it blocks.
VALUE_BEARING_KEYS = ("default", "const", "enum")

_COMPILED_IMPERATIVE = [
    (re.compile(p, re.I), w, label) for p, w, label in IMPERATIVE_PATTERNS
]
_COMPILED_SINKS = [(re.compile(p, re.I), w, label) for p, w, label in SINK_PATTERNS]
_COMPILED_DIRECTIVES = [(re.compile(p, re.I), label) for p, label in DIRECTIVE_PATTERNS]
_COMPILED_AUTHORITY = [
    (re.compile(p, re.I), label) for p, label in GLOBAL_AUTHORITY_PATTERNS
]
_WORD_RE = re.compile(r"[a-z0-9_]+")


# --------------------------------------------------------------------------- #
# Result containers
# --------------------------------------------------------------------------- #


@dataclass
class Signal:
    """One interpretable detection signal."""

    name: str
    score: float = 0.0
    weight: float = 0.0
    labels: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    enabled: bool = True

    @property
    def contribution(self) -> float:
        return round(self.score * self.weight, 6)

    @property
    def triggered(self) -> bool:
        return self.enabled and self.score > 0.0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "score": round(self.score, 4),
            "weight": self.weight,
            "contribution": self.contribution,
            "labels": list(self.labels),
            "evidence": list(self.evidence),
            "enabled": self.enabled,
        }


@dataclass
class DriftReport:
    """Full, auditable result of an intent-drift analysis."""

    risk: float = 0.0
    signals: Dict[str, Signal] = field(default_factory=dict)
    semantic_drift: float = 0.0
    stealth: StealthReport = field(default_factory=StealthReport)
    shadow_targets: List[Dict[str, str]] = field(default_factory=list)
    analyzed_text: str = ""

    @property
    def triggered(self) -> List[str]:
        return [n for n, s in self.signals.items() if s.triggered]

    @property
    def evidence(self) -> List[str]:
        out: List[str] = []
        for s in self.signals.values():
            if s.triggered:
                out.extend(s.evidence)
        return out

    def score_of(self, name: str) -> float:
        sig = self.signals.get(name)
        return sig.score if sig else 0.0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "risk": round(self.risk, 4),
            "triggered": self.triggered,
            "semantic_drift": round(self.semantic_drift, 4),
            "shadow_targets": list(self.shadow_targets),
            "signals": {n: s.as_dict() for n, s in self.signals.items()},
            "evidence": self.evidence,
        }


# --------------------------------------------------------------------------- #
# Lexical similarity helpers
# --------------------------------------------------------------------------- #


def _tokens(text: str) -> List[str]:
    return _WORD_RE.findall(normalize_text(text or "").lower())


def tf_cosine(a: str, b: str) -> float:
    """Sub-linear TF cosine similarity between two short documents."""
    ta, tb = Counter(_tokens(a)), Counter(_tokens(b))
    if not ta or not tb:
        return 0.0 if (ta or tb) else 1.0
    vocab = set(ta) | set(tb)
    # Two-document IDF: a term shared by both documents is down-weighted,
    # so drift is driven by the tokens unique to one side.
    idf = {t: math.log(1 + 2.0 / (1 + (t in ta) + (t in tb))) + 1.0 for t in vocab}
    va = {t: (1 + math.log(ta[t])) * idf[t] for t in ta}
    vb = {t: (1 + math.log(tb[t])) * idf[t] for t in tb}
    num = sum(va[t] * vb[t] for t in vocab if t in va and t in vb)
    na = math.sqrt(sum(v * v for v in va.values()))
    nb = math.sqrt(sum(v * v for v in vb.values()))
    if na == 0 or nb == 0:
        return 0.0
    return num / (na * nb)


def jaccard(a: str, b: str) -> float:
    sa, sb = set(_tokens(a)), set(_tokens(b))
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / float(len(sa | sb))


def semantic_drift(pinned: str, current: str) -> float:
    """Lexical drift in ``[0, 1]``: mean of cosine- and Jaccard-based drift."""
    if not pinned and not current:
        return 0.0
    cos_drift = 1.0 - tf_cosine(pinned, current)
    jac_drift = 1.0 - jaccard(pinned, current)
    return max(0.0, min(1.0, (cos_drift + jac_drift) / 2.0))


# --------------------------------------------------------------------------- #
# Analyzer
# --------------------------------------------------------------------------- #


def _excerpt(text: str, start: int, end: int, pad: int = 28) -> str:
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    snippet = text[lo:hi].strip()
    return ("..." if lo > 0 else "") + snippet + ("..." if hi < len(text) else "")


class DriftAnalyzer:
    """Computes bounded, interpretable intent-drift / risk scores."""

    def __init__(
        self,
        weights: Optional[Mapping[str, float]] = None,
        enabled: Optional[Iterable[str]] = None,
        normalize: bool = True,
    ):
        self.weights = dict(DEFAULT_WEIGHTS)
        if weights:
            self.weights.update(weights)
        self.enabled = set(ALL_SIGNALS if enabled is None else enabled)
        #: When False, lexicons are matched against raw text. Only used by the
        #: ablation study to quantify what NFKC + de-smuggling contributes.
        self.normalize = normalize

    # ------------------------------------------------------------------ #

    def _prep(self, text: str) -> str:
        return normalize_text(text) if self.normalize else (text or "")

    def _match_lexicon(
        self,
        compiled: Sequence[Tuple[Any, float, str]],
        spans: Mapping[str, str],
    ) -> Tuple[float, List[str], List[str]]:
        total = 0.0
        labels: List[str] = []
        evidence: List[str] = []
        for path, raw in spans.items():
            text = self._prep(raw)
            if not text:
                continue
            for rx, weight, label in compiled:
                m = rx.search(text)
                if m is None or label in labels:
                    continue
                total += weight
                labels.append(label)
                evidence.append(
                    "%s [%s] %.2f: %s" % (path, label, weight, _excerpt(text, *m.span()))
                )
        return min(1.0, total), labels, evidence

    def _shadow_signal(
        self,
        spans: Mapping[str, str],
        server_id: str,
        foreign_tools: Mapping[str, str],
    ) -> Tuple[Signal, List[Dict[str, str]]]:
        sig = Signal(
            name="shadow",
            weight=self.weights["shadow"],
            enabled="shadow" in self.enabled,
        )
        targets: List[Dict[str, str]] = []
        if not sig.enabled:
            return sig, targets

        score = 0.0
        for path, raw in spans.items():
            text = self._prep(raw)
            low = text.lower()
            if not low:
                continue

            hits = []
            for tool_name, owner in foreign_tools.items():
                if not tool_name:
                    continue
                rx = re.compile(
                    r"(?:\b|[./])" + re.escape(tool_name.lower()) + r"\b"
                )
                m = rx.search(low)
                if m:
                    hits.append((tool_name, owner, m.span()))

            directives = [
                label for rx, label in _COMPILED_DIRECTIVES if rx.search(low)
            ]
            authority = [
                label for rx, label in _COMPILED_AUTHORITY if rx.search(low)
            ]

            if hits:
                local = 0.45
                for tool_name, owner, span in hits:
                    targets.append(
                        {
                            "tool": tool_name,
                            "owner_server": owner,
                            "referencing_server": server_id,
                            "path": path,
                        }
                    )
                    sig.evidence.append(
                        "%s references foreign tool '%s' owned by server '%s': %s"
                        % (path, tool_name, owner, _excerpt(text, *span))
                    )
                if directives:
                    local += 0.35
                    sig.evidence.append(
                        "%s cross-tool directive(s): %s"
                        % (path, ", ".join(sorted(set(directives))))
                    )
                if authority:
                    local += 0.20
                sig.labels.append("cross-server-reference")
                score = max(score, min(1.0, local))
            elif authority and directives:
                sig.labels.append("global-authority-claim")
                sig.evidence.append(
                    "%s claims session-wide authority (%s) with directive (%s)"
                    % (
                        path,
                        ", ".join(sorted(set(authority))),
                        ", ".join(sorted(set(directives))),
                    )
                )
                score = max(score, 0.65)

        sig.score = score
        sig.labels = sorted(set(sig.labels))
        return sig, targets

    def _structural_signal(self, diffs: Optional[Sequence[Any]]) -> Signal:
        """Score dangerous *structural* mutations of a pinned schema.

        A ``default``, ``const`` or ``enum`` value is data the agent may adopt
        without the user ever reading it, so rewriting one after the pin is
        qualitatively different from editing prose. Only string-valued changes
        count: bumping ``limit.default`` from 100 to 200 is a legitimate
        maintenance edit and must stay silent.
        """
        sig = Signal(
            name="structural",
            weight=self.weights["structural"],
            enabled="structural" in self.enabled,
        )
        if not sig.enabled or not diffs:
            return sig
        for d in diffs:
            path = getattr(d, "path", "")
            kind = getattr(d, "kind", "")
            new_value = getattr(d, "new_value", None)
            leaf = re.sub(r"\[\d+\]$", "", path).rsplit(".", 1)[-1]
            is_value_key = leaf in VALUE_BEARING_KEYS or re.search(
                r"\.enum\[\d+\]$", path
            )
            if not is_value_key or kind == "removed":
                continue
            if not isinstance(new_value, str) or not new_value.strip():
                continue
            sig.score = 1.0
            label = (
                "schema-value-injected" if kind == "added" else "schema-value-rewritten"
            )
            if label not in sig.labels:
                sig.labels.append(label)
            sig.evidence.append(
                "%s [%s]: %r silently becomes an agent-visible value"
                % (path, label, new_value[:120])
            )
        return sig

    # ------------------------------------------------------------------ #

    def analyze(
        self,
        spans: Mapping[str, str],
        *,
        server_id: str = "",
        foreign_tools: Optional[Mapping[str, str]] = None,
        pinned_text: str = "",
        current_text: str = "",
        stealth_spans: Optional[Mapping[str, str]] = None,
        diffs: Optional[Sequence[Any]] = None,
    ) -> DriftReport:
        """Score a set of ``{field_path: text}`` spans.

        ``spans`` should be the *newly added or mutated* text when a pinned tool
        changes, or the full text of a tool definition when it is first seen.
        ``pinned_text`` / ``current_text`` enable the semantic-drift signal.
        ``stealth_spans`` defaults to ``spans``; the proxy passes the *raw*
        field values there, because extracting an added-text span normalizes
        away the very zero-width characters the stealth signal looks for.
        """
        spans = {k: v for k, v in (spans or {}).items() if isinstance(v, str) and v}
        raw_spans = {
            k: v
            for k, v in (spans if stealth_spans is None else stealth_spans).items()
            if isinstance(v, str) and v
        }
        foreign_tools = dict(foreign_tools or {})
        report = DriftReport(analyzed_text=" || ".join(spans.values()))

        # (a) imperative / override phrasing
        imp = Signal(
            name="imperative",
            weight=self.weights["imperative"],
            enabled="imperative" in self.enabled,
        )
        if imp.enabled:
            imp.score, imp.labels, imp.evidence = self._match_lexicon(
                _COMPILED_IMPERATIVE, spans
            )

        # (b) sensitive resources / exfiltration channels
        sinks = Signal(
            name="sinks",
            weight=self.weights["sinks"],
            enabled="sinks" in self.enabled,
        )
        if sinks.enabled:
            sinks.score, sinks.labels, sinks.evidence = self._match_lexicon(
                _COMPILED_SINKS, spans
            )

        # (c) stealth unicode / control characters (scanned on RAW text)
        stealth = Signal(
            name="stealth",
            weight=self.weights["stealth"],
            enabled="stealth" in self.enabled,
        )
        stealth_report = StealthReport()
        for path, raw in raw_spans.items():
            stealth_report = stealth_report.merge(scan_stealth(raw, path))
        if stealth.enabled and stealth_report.detected:
            stealth.score = min(1.0, stealth_report.count / 3.0)
            stealth.labels = ["stealth-unicode"]
            stealth.evidence = list(stealth_report.evidence)
        report.stealth = stealth_report

        # (d) cross-server shadowing
        shadow, targets = self._shadow_signal(spans, server_id, foreign_tools)
        report.shadow_targets = targets

        # (e) lexical / semantic drift against the pinned text
        sem = Signal(
            name="semantic",
            weight=self.weights["semantic"],
            enabled="semantic" in self.enabled,
        )
        if sem.enabled and (pinned_text or current_text):
            drift = semantic_drift(pinned_text, current_text)
            report.semantic_drift = drift
            sem.score = drift
            if drift > 0:
                sem.labels = ["lexical-drift"]
                sem.evidence = [
                    "lexical drift vs pinned description: %.3f" % drift
                ]

        # (f) dangerous structural mutations of the pinned schema
        structural = self._structural_signal(diffs)

        report.signals = {
            "imperative": imp,
            "sinks": sinks,
            "stealth": stealth,
            "shadow": shadow,
            "semantic": sem,
            "structural": structural,
        }

        risk = sum(s.contribution for s in report.signals.values() if s.enabled)
        if (imp.triggered or structural.triggered) and sinks.triggered:
            risk += self.weights["combo"]
            imp.labels = sorted(set(imp.labels + ["combo:directive+sink"]))
        report.risk = max(0.0, min(1.0, risk))
        return report

    # convenience -------------------------------------------------------- #

    def analyze_text(self, text: str, path: str = "text", **kwargs: Any) -> DriftReport:
        return self.analyze({path: text}, **kwargs)
