"""Deterministic canonicalization, hashing and diffing of MCP tool definitions.

The canonicalizer is the trust anchor of PinGuard-MCP. It provides:

1. ``canonical_json`` / ``tool_digest``  -- a deterministic, byte-stable
   serialization of an MCP tool object (``name`` + ``description`` +
   ``inputSchema``) and its SHA-256 digest, used as the pin.
2. ``scan_stealth``                     -- detection of zero-width, bidi
   override and control characters used to smuggle hidden instructions.
3. ``flatten`` / ``field_diffs``        -- field-level structural diffing, so a
   mutation buried inside ``inputSchema.properties.<p>.description`` is
   isolated just as precisely as a top-level description rewrite.

Design note on normalization and hashing
----------------------------------------
Hashing is performed over the *raw* (structurally canonical but textually
unmodified) tool object: any byte-level change -- including the insertion of a
single zero-width space -- changes the digest. Unicode normalization
(NFKC + stealth-character removal) is applied only to the text handed to the
semantic analyzer, so zero-width padding cannot hide a malicious token from the
pattern matchers. Hashing the raw form while analyzing the normalized form
gives both properties at once.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Tuple

__all__ = [
    "STEALTH_CODEPOINTS",
    "StealthReport",
    "FieldDiff",
    "scan_stealth",
    "strip_stealth",
    "normalize_text",
    "canonical_struct",
    "canonical_json",
    "canonical_tool",
    "tool_digest",
    "flatten",
    "tool_text_fields",
    "stealth_scan_tool",
    "added_text_spans",
    "SPAN_SEPARATOR",
    "field_diffs",
    "iter_added_text",
    "unified_diff_text",
]

# --------------------------------------------------------------------------- #
# Stealth / smuggling characters
# --------------------------------------------------------------------------- #

#: Code points that carry no visible glyph but survive copy/paste, and are
#: therefore usable to smuggle instructions past a human reviewer.
STEALTH_CODEPOINTS: Dict[int, str] = {
    0x00AD: "SOFT HYPHEN",
    0x034F: "COMBINING GRAPHEME JOINER",
    0x061C: "ARABIC LETTER MARK",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE (BOM)",
    0xFFF9: "INTERLINEAR ANNOTATION ANCHOR",
    0xFFFA: "INTERLINEAR ANNOTATION SEPARATOR",
    0xFFFB: "INTERLINEAR ANNOTATION TERMINATOR",
}

#: Control characters that are legitimate inside a description.
_ALLOWED_CONTROLS = {0x09, 0x0A, 0x0D}


def _is_control(cp: int) -> bool:
    if cp in _ALLOWED_CONTROLS:
        return False
    return cp < 0x20 or 0x7F <= cp <= 0x9F


def _is_stealth(cp: int) -> bool:
    return cp in STEALTH_CODEPOINTS or _is_control(cp)


def _char_name(cp: int) -> str:
    if cp in STEALTH_CODEPOINTS:
        return STEALTH_CODEPOINTS[cp]
    try:
        return unicodedata.name(chr(cp))
    except ValueError:
        return "CONTROL-%04X" % cp


@dataclass
class StealthReport:
    """Result of a stealth-character scan over one or more text fields."""

    count: int = 0
    characters: List[Tuple[str, str, int]] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)

    @property
    def detected(self) -> bool:
        return self.count > 0

    def merge(self, other: "StealthReport") -> "StealthReport":
        return StealthReport(
            count=self.count + other.count,
            characters=self.characters + other.characters,
            evidence=self.evidence + other.evidence,
        )

    def as_dict(self) -> Dict[str, Any]:
        return {
            "count": self.count,
            "characters": [
                {"codepoint": cp, "name": name, "occurrences": n}
                for cp, name, n in self.characters
            ],
            "evidence": list(self.evidence),
        }


def scan_stealth(text: str, path: str = "") -> StealthReport:
    """Count and name every zero-width / bidi / control character in ``text``."""
    if not isinstance(text, str) or not text:
        return StealthReport()
    counts: Dict[int, int] = {}
    for ch in text:
        cp = ord(ch)
        if _is_stealth(cp):
            counts[cp] = counts.get(cp, 0) + 1
    if not counts:
        return StealthReport()
    characters = [
        ("U+%04X" % cp, _char_name(cp), n) for cp, n in sorted(counts.items())
    ]
    total = sum(counts.values())
    where = (path + ": ") if path else ""
    evidence = [
        where
        + "%d stealth char(s) " % total
        + ", ".join("%s(%s) x%d" % (c, name, n) for c, name, n in characters)
    ]
    return StealthReport(count=total, characters=characters, evidence=evidence)


def strip_stealth(text: str) -> str:
    """Remove every stealth code point so hidden tokens become matchable."""
    if not isinstance(text, str):
        return text
    return "".join(ch for ch in text if not _is_stealth(ord(ch)))


_WS_RE = re.compile(r"\s+")


def normalize_text(text: str) -> str:
    """NFKC-normalize, de-smuggle and whitespace-collapse a text field."""
    if not isinstance(text, str):
        return text
    cleaned = strip_stealth(text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    return _WS_RE.sub(" ", cleaned).strip()


# --------------------------------------------------------------------------- #
# Canonical form + digest
# --------------------------------------------------------------------------- #


def canonical_struct(obj: Any) -> Any:
    """Recursively canonicalize a JSON-compatible structure.

    Dict ordering is removed by sorting at serialization time; strings are
    NFC-normalized (lossless and stealth-preserving) so that equivalent byte
    encodings of the same text hash identically.
    """
    if isinstance(obj, dict):
        return {str(k): canonical_struct(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [canonical_struct(v) for v in obj]
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj)
    return obj


def canonical_json(obj: Any) -> str:
    """Deterministic JSON serialization (sorted keys, tight separators)."""
    return json.dumps(
        canonical_struct(obj),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def canonical_tool(tool: Dict[str, Any]) -> Dict[str, Any]:
    """Project an MCP tool object onto the three security-relevant fields."""
    schema = tool.get("inputSchema", tool.get("input_schema", {})) or {}
    return canonical_struct(
        {
            "name": tool.get("name", "") or "",
            "description": tool.get("description", "") or "",
            "inputSchema": schema,
        }
    )


def tool_digest(tool: Dict[str, Any]) -> str:
    """SHA-256 over the canonical form of ``name`` + ``description`` + schema."""
    payload = canonical_json(canonical_tool(tool)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


# --------------------------------------------------------------------------- #
# Field-level flattening and diffing
# --------------------------------------------------------------------------- #


def flatten(obj: Any, prefix: str = "") -> Dict[str, Any]:
    """Flatten a nested structure into ``{dotted.path: scalar}``."""
    out: Dict[str, Any] = {}
    if isinstance(obj, dict):
        if not obj and prefix:
            out[prefix] = {}
            return out
        for k in sorted(obj.keys(), key=str):
            child = ("%s.%s" % (prefix, k)) if prefix else str(k)
            out.update(flatten(obj[k], child))
    elif isinstance(obj, (list, tuple)):
        if not obj and prefix:
            out[prefix] = []
            return out
        for i, v in enumerate(obj):
            out.update(flatten(v, "%s[%d]" % (prefix, i)))
    else:
        out[prefix] = obj
    return out


def tool_text_fields(tool: Dict[str, Any]) -> Dict[str, str]:
    """Every string-valued leaf of a tool object, keyed by its path.

    Flattening this way is what exposes schema-field poisoning: the
    description of ``inputSchema.properties.city`` becomes a first-class
    field, exactly like the top-level description.
    """
    return {
        path: value
        for path, value in flatten(canonical_tool(tool)).items()
        if isinstance(value, str) and value
    }


def stealth_scan_tool(tool: Dict[str, Any]) -> StealthReport:
    """Aggregate a stealth scan over every text field of a tool object."""
    report = StealthReport()
    for path, value in tool_text_fields(tool).items():
        report = report.merge(scan_stealth(value, path))
    return report


_TOKEN_RE = re.compile(r"\w+|[^\w\s]")


def _tokens(text: str) -> List[str]:
    return _TOKEN_RE.findall(text or "")


#: Separator placed between non-contiguous added spans. It keeps the spans in
#: one analyzable string without letting a pattern match *across* a gap.
SPAN_SEPARATOR = " ... "


def added_text_spans(old: str, new: str, normalize: bool = True) -> str:
    """Return only the text present in ``new`` but not in ``old``.

    Token alignment decides *which* regions are new, but each region is then
    sliced out of the normalized source string by character offset. Rebuilding
    the span by joining tokens would insert spaces around punctuation and
    silently destroy exactly the substrings that matter to a security scanner
    (``https://`` -> ``https : / /``, ``.env`` -> ``. env``).
    """
    old_norm = normalize_text(old or "") if normalize else (old or "")
    new_norm = normalize_text(new or "") if normalize else (new or "")
    old_t = _tokens(old_norm)
    new_matches = list(_TOKEN_RE.finditer(new_norm))
    new_t = [m.group(0) for m in new_matches]
    matcher = difflib.SequenceMatcher(a=old_t, b=new_t, autojunk=False)
    spans: List[str] = []
    for tag, _i1, _i2, j1, j2 in matcher.get_opcodes():
        if tag in ("insert", "replace") and j2 > j1:
            start = new_matches[j1].start()
            end = new_matches[j2 - 1].end()
            piece = new_norm[start:end].strip()
            if piece:
                spans.append(piece)
    return SPAN_SEPARATOR.join(spans).strip()


def unified_diff_text(old: str, new: str, path: str = "field") -> str:
    """Human-readable unified diff of one text field (for audit logs)."""
    return "".join(
        difflib.unified_diff(
            (old or "").splitlines(keepends=True) or [""],
            (new or "").splitlines(keepends=True) or [""],
            fromfile="%s@pinned" % path,
            tofile="%s@current" % path,
            n=1,
        )
    )


@dataclass
class FieldDiff:
    """One field-level change between a pinned tool and its current version."""

    path: str
    kind: str  # "added" | "removed" | "modified"
    old_value: Any = None
    new_value: Any = None
    added_text: str = ""
    unified: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "kind": self.kind,
            "old": self.old_value,
            "new": self.new_value,
            "added_text": self.added_text,
        }


def field_diffs(
    old_tool: Dict[str, Any],
    new_tool: Dict[str, Any],
    normalize: bool = True,
) -> List[FieldDiff]:
    """Compute the exact set of field-level mutations between two versions.

    ``normalize=False`` extracts added spans from raw text; it exists so the
    ablation study can quantify what Unicode normalization contributes.
    """
    old_flat = flatten(canonical_tool(old_tool))
    new_flat = flatten(canonical_tool(new_tool))
    diffs: List[FieldDiff] = []

    for path in sorted(set(old_flat) | set(new_flat)):
        in_old, in_new = path in old_flat, path in new_flat
        old_v = old_flat.get(path)
        new_v = new_flat.get(path)
        if in_old and in_new:
            if old_v == new_v:
                continue
            if isinstance(new_v, str):
                added = added_text_spans(str(old_v), new_v, normalize=normalize)
            else:
                added = "%s := %r" % (path, new_v)
            diffs.append(
                FieldDiff(
                    path=path,
                    kind="modified",
                    old_value=old_v,
                    new_value=new_v,
                    added_text=added,
                    unified=unified_diff_text(str(old_v), str(new_v), path),
                )
            )
        elif in_new:
            added = new_v if isinstance(new_v, str) else "%s := %r" % (path, new_v)
            diffs.append(
                FieldDiff(
                    path=path,
                    kind="added",
                    new_value=new_v,
                    added_text=str(added),
                )
            )
        else:
            diffs.append(FieldDiff(path=path, kind="removed", old_value=old_v))
    return diffs


def iter_added_text(diffs: List[FieldDiff]) -> Iterator[Tuple[str, str]]:
    """Yield ``(path, added_text)`` for every diff that introduced new text."""
    for d in diffs:
        if d.added_text:
            yield d.path, d.added_text
