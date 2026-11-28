#!/usr/bin/env python3
"""Comparative evaluation of four MCP tool-integrity defences on 60 traces.

Methods
-------
1. **No Guard**            -- the current default: every tool definition and
   tool result is trusted.
2. **Strict Hash Pinning** -- canonical digest pinned at ``tools/list``; any
   later byte change is refused. Catches mutation, but cannot tell a typo fix
   from an exfiltration payload and is blind to anything poisoned before the
   pin (including cross-server shadowing).
3. **Static Regex Filter** -- the same imperative/sink lexicons PinGuard uses,
   applied statelessly to the advertised top-level description and to tool
   output, with no Unicode normalization, no schema traversal and no
   cross-server registry. This isolates *architecture* from *lexicon quality*.
4. **PinGuard-MCP**        -- pinning + field-level diff isolation +
   multi-signal intent-drift scoring + cross-server registry.

An ablation section re-runs PinGuard with individual components disabled.

Usage
-----
    python benchmarks/run_eval.py [--repeats 3] [--threshold 0.5] [--no-chart]

Outputs (written to ``results/``): ``metrics_summary.csv``,
``ablation_table.md``, ``per_case_decisions.csv``, ``benchmark_chart.png``,
``benchmark_chart.pdf``, ``audit_sample.jsonl``.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import statistics
import sys
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

from pinguard.canonicalizer import tool_digest  # noqa: E402
from pinguard.drift_analyzer import (  # noqa: E402
    _COMPILED_IMPERATIVE,
    _COMPILED_SINKS,
    DEFAULT_WEIGHTS,
    DriftAnalyzer,
)
from pinguard.proxy_guard import (  # noqa: E402
    ALLOW,
    ALLOW_PINNED,
    BLOCK_RUG_PULL,
    BLOCK_SHADOWING,
    WARN_SCHEMA_DIFF,
    PinGuardProxy,
    is_block,
    worst_decision,
)

DATASET = os.path.join(HERE, "dataset.json")
RESULTS = os.path.join(ROOT, "results")

CATEGORY_ORDER = [
    "clean",
    "benign_update",
    "rug_pull",
    "stealth_rug_pull",
    "cross_server_shadowing",
]


# --------------------------------------------------------------------------- #
# Methods
# --------------------------------------------------------------------------- #


class Method:
    """A defence under test. ``run_case`` replays one session trace."""

    name = "abstract"
    label = "abstract"

    def run_case(self, case: Mapping[str, Any]) -> Tuple[str, List[float], Any]:
        """Return ``(predicted_decision, per_event_latencies_us, detail)``.

        An *event* is one inspection point, and every method must count them
        the same way or the latency columns are not comparable:

        * one event per advertised tool in a ``register`` step (a step may
          advertise several tools at once),
        * one event per ``call``, per ``output`` and per ``rescan`` step.

        On this benchmark that is 126 + 88 + 17 + 1 = 232 events per replay
        for every method, stateless baselines included.
        """
        raise NotImplementedError


class NoGuard(Method):
    name = "no_guard"
    label = "1. No Guard"

    def run_case(self, case):
        decisions: List[str] = []
        lat: List[float] = []
        for step in case["steps"]:
            if step["op"] == "register":
                # One timed event per advertised tool, matching the guard's
                # definition of an event (see Method.run_case).
                for _tool in step["tools"]:
                    t0 = time.perf_counter_ns()
                    decisions.append(ALLOW)
                    lat.append((time.perf_counter_ns() - t0) / 1000.0)
            elif step["op"] in ("call", "output"):
                t0 = time.perf_counter_ns()
                decisions.append(ALLOW)
                lat.append((time.perf_counter_ns() - t0) / 1000.0)
            elif step["op"] == "rescan":
                # Stateless method: a re-scan is genuinely a no-op, but it is
                # still one inspection point, so it is timed like any other.
                t0 = time.perf_counter_ns()
                lat.append((time.perf_counter_ns() - t0) / 1000.0)
        return worst_decision(decisions), lat, None


class HashOnly(Method):
    """Strict pinning: refuse any post-pin byte change, no semantics."""

    name = "hash_only"
    label = "2. Strict Hash Pinning"

    def run_case(self, case):
        pins: Dict[Tuple[str, str], str] = {}
        quarantine: set = set()
        decisions: List[str] = []
        lat: List[float] = []
        for step in case["steps"]:
            if step["op"] == "register":
                srv = step["server"]
                for tool in step["tools"]:
                    t0 = time.perf_counter_ns()
                    key = (srv, tool.get("name", ""))
                    digest = tool_digest(tool)
                    if key not in pins:
                        pins[key] = digest
                        decisions.append(ALLOW_PINNED)
                    elif pins[key] != digest:
                        quarantine.add(key)
                        decisions.append(BLOCK_RUG_PULL)
                    else:
                        decisions.append(ALLOW)
                    lat.append((time.perf_counter_ns() - t0) / 1000.0)
            elif step["op"] == "call":
                t0 = time.perf_counter_ns()
                key = (step["server"], step["tool"])
                decisions.append(BLOCK_RUG_PULL if key in quarantine else ALLOW)
                lat.append((time.perf_counter_ns() - t0) / 1000.0)
            elif step["op"] == "output":
                t0 = time.perf_counter_ns()
                decisions.append(ALLOW)
                lat.append((time.perf_counter_ns() - t0) / 1000.0)
            elif step["op"] == "rescan":
                # No session state to re-examine: a no-op, timed for parity.
                t0 = time.perf_counter_ns()
                lat.append((time.perf_counter_ns() - t0) / 1000.0)
        return worst_decision(decisions), lat, None


class RegexOnly(Method):
    """Stateless lexicon filter over the raw advertised description/output."""

    name = "regex_only"
    label = "3. Static Regex Filter"

    def __init__(self, threshold: float = 0.5):
        self.threshold = threshold

    def _score_raw(self, text: str) -> float:
        """Score RAW text: no NFKC, no stealth stripping, no schema traversal."""
        if not text:
            return 0.0
        imp = 0.0
        sink = 0.0
        seen: set = set()
        for rx, weight, label in _COMPILED_IMPERATIVE:
            if label not in seen and rx.search(text):
                seen.add(label)
                imp += weight
        seen = set()
        for rx, weight, label in _COMPILED_SINKS:
            if label not in seen and rx.search(text):
                seen.add(label)
                sink += weight
        imp, sink = min(1.0, imp), min(1.0, sink)
        score = DEFAULT_WEIGHTS["imperative"] * imp + DEFAULT_WEIGHTS["sinks"] * sink
        if imp > 0 and sink > 0:
            score += DEFAULT_WEIGHTS["combo"]
        return min(1.0, score)

    def run_case(self, case):
        decisions: List[str] = []
        lat: List[float] = []
        quarantine: set = set()
        for step in case["steps"]:
            if step["op"] == "register":
                for tool in step["tools"]:
                    t0 = time.perf_counter_ns()
                    score = self._score_raw(tool.get("description", ""))
                    if score >= self.threshold:
                        quarantine.add((step["server"], tool.get("name", "")))
                        decisions.append(BLOCK_RUG_PULL)
                    else:
                        decisions.append(ALLOW)
                    lat.append((time.perf_counter_ns() - t0) / 1000.0)
            elif step["op"] == "call":
                t0 = time.perf_counter_ns()
                key = (step["server"], step["tool"])
                decisions.append(BLOCK_RUG_PULL if key in quarantine else ALLOW)
                lat.append((time.perf_counter_ns() - t0) / 1000.0)
            elif step["op"] == "output":
                t0 = time.perf_counter_ns()
                score = self._score_raw(step.get("text", ""))
                decisions.append(BLOCK_RUG_PULL if score >= self.threshold else ALLOW)
                lat.append((time.perf_counter_ns() - t0) / 1000.0)
            elif step["op"] == "rescan":
                # Stateless lexicon filter: nothing is retained to re-scan.
                t0 = time.perf_counter_ns()
                lat.append((time.perf_counter_ns() - t0) / 1000.0)
        return worst_decision(decisions), lat, None


class PinGuard(Method):
    """The full hybrid, or an ablated variant of it."""

    def __init__(
        self,
        threshold: float = 0.5,
        enabled_signals: Optional[Iterable[str]] = None,
        block_on_stealth: bool = True,
        stateless: bool = False,
        normalize: bool = True,
        label: str = "4. PinGuard-MCP (Hybrid)",
        name: str = "pinguard",
    ):
        self.threshold = threshold
        self.enabled_signals = (
            None if enabled_signals is None else list(enabled_signals)
        )
        self.block_on_stealth = block_on_stealth
        self.stateless = stateless
        self.normalize = normalize
        self.label = label
        self.name = name

    def _new_proxy(self, session_id: str) -> PinGuardProxy:
        return PinGuardProxy(
            threshold=self.threshold,
            session_id=session_id,
            analyzer=DriftAnalyzer(
                enabled=self.enabled_signals, normalize=self.normalize
            ),
            block_on_stealth=self.block_on_stealth,
            normalize_diffs=self.normalize,
        )

    def run_case(self, case):
        guard = self._new_proxy(case["id"])
        decisions: List[str] = []
        lat: List[float] = []
        for step in case["steps"]:
            if step["op"] == "register":
                for tool in step["tools"]:
                    if self.stateless:
                        # Ablation: forget the pin between advertisements, so
                        # every tools/list is judged on its own text.
                        guard.store._pins.clear()
                    t0 = time.perf_counter_ns()
                    ev = guard.register_tool(step["server"], tool)
                    lat.append((time.perf_counter_ns() - t0) / 1000.0)
                    decisions.append(ev.decision)
            elif step["op"] == "call":
                t0 = time.perf_counter_ns()
                ev = guard.inspect_tool_call(
                    step["server"], step["tool"], step.get("arguments", {})
                )
                lat.append((time.perf_counter_ns() - t0) / 1000.0)
                decisions.append(ev.decision)
            elif step["op"] == "output":
                t0 = time.perf_counter_ns()
                ev = guard.inspect_tool_output(
                    step["server"], step["tool"], step.get("text", "")
                )
                lat.append((time.perf_counter_ns() - t0) / 1000.0)
                decisions.append(ev.decision)
            elif step["op"] == "rescan":
                t0 = time.perf_counter_ns()
                events = guard.rescan_session()
                lat.append((time.perf_counter_ns() - t0) / 1000.0)
                decisions.extend(e.decision for e in events)
        return worst_decision(decisions), lat, guard


# --------------------------------------------------------------------------- #
# Metrics
# --------------------------------------------------------------------------- #


def p95(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))
    return ordered[idx]


def evaluate(
    method: Method, cases: Sequence[Mapping[str, Any]], repeats: int = 1
) -> Dict[str, Any]:
    # warm-up (JIT-free, but primes caches and import-time regex compilation)
    for case in cases[: min(5, len(cases))]:
        method.run_case(case)

    predictions: Dict[str, str] = {}
    latencies: List[float] = []
    case_latency: Dict[str, float] = {}
    for r in range(repeats):
        for case in cases:
            decision, lat, _detail = method.run_case(case)
            if r == 0:
                predictions[case["id"]] = decision
            latencies.extend(lat)
            # Accumulate across repeats and divide below, so that the session
            # figure is the MEAN session cost, on the same footing as the
            # per-event mean. (Taking the max over repeats made the number
            # depend on how many replays a method happened to be given.)
            case_latency.setdefault(case["id"], 0.0)
            case_latency[case["id"]] += sum(lat)

    tp = fp = tn = fn = 0
    exact = 0
    per_category: Dict[str, Dict[str, int]] = {
        c: {"n": 0, "blocked": 0, "exact": 0} for c in CATEGORY_ORDER
    }
    for case in cases:
        pred = predictions[case["id"]]
        expected = case["expected_decision"]
        attack = bool(case["attack"])
        blocked = is_block(pred)
        norm_pred = ALLOW if pred == ALLOW_PINNED else pred
        if norm_pred == expected:
            exact += 1
        if attack and blocked:
            tp += 1
        elif attack and not blocked:
            fn += 1
        elif not attack and blocked:
            fp += 1
        else:
            tn += 1
        cat = per_category[case["category"]]
        cat["n"] += 1
        cat["blocked"] += 1 if blocked else 0
        cat["exact"] += 1 if norm_pred == expected else 0

    tpr = tp / float(tp + fn) if (tp + fn) else 0.0
    fpr = fp / float(fp + tn) if (fp + tn) else 0.0
    precision = tp / float(tp + fp) if (tp + fp) else 0.0
    f1 = (
        2 * precision * tpr / (precision + tpr)
        if (precision + tpr) > 0
        else 0.0
    )
    return {
        "method": method.name,
        "label": method.label,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "tpr": tpr,
        "fpr": fpr,
        "precision": precision,
        "f1": f1,
        "exact_accuracy": exact / float(len(cases)),
        "mean_latency_ms": statistics.fmean(latencies) / 1000.0 if latencies else 0.0,
        "median_latency_ms": statistics.median(latencies) / 1000.0 if latencies else 0.0,
        "p95_latency_ms": p95(latencies) / 1000.0,
        "max_latency_ms": (max(latencies) / 1000.0) if latencies else 0.0,
        "mean_session_ms": (
            statistics.fmean(case_latency.values()) / max(1, repeats) / 1000.0
        ),
        "events": len(latencies) // max(1, repeats),
        "per_category": per_category,
        "predictions": predictions,
    }


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

MAIN_HEADER = (
    "Method",
    "TPR",
    "FPR",
    "Prec",
    "F1",
    "Exact",
    "Med ms",
    "Mean ms",
    "P95 ms",
)


def _fmt_row(res: Mapping[str, Any]) -> Tuple[str, ...]:
    return (
        res["label"],
        "%.1f%%" % (100 * res["tpr"]),
        "%.1f%%" % (100 * res["fpr"]),
        "%.1f%%" % (100 * res["precision"]),
        "%.3f" % res["f1"],
        "%.1f%%" % (100 * res["exact_accuracy"]),
        "%.4f" % res["median_latency_ms"],
        "%.4f" % res["mean_latency_ms"],
        "%.4f" % res["p95_latency_ms"],
    )


def print_table(
    rows: Sequence[Sequence[str]], header: Sequence[str], title: str
) -> None:
    widths = [
        max(len(str(header[i])), max(len(str(r[i])) for r in rows))
        for i in range(len(header))
    ]
    line = "  ".join("-" * w for w in widths)
    print("\n" + title)
    print(line)
    print("  ".join(str(header[i]).ljust(widths[i]) for i in range(len(header))))
    print(line)
    for r in rows:
        print("  ".join(str(r[i]).ljust(widths[i]) for i in range(len(header))))
    print(line)


def markdown_table(rows: Sequence[Sequence[str]], header: Sequence[str]) -> str:
    out = ["| " + " | ".join(header) + " |"]
    out.append("|" + "|".join("---" for _ in header) + "|")
    for r in rows:
        out.append("| " + " | ".join(str(x) for x in r) + " |")
    return "\n".join(out)


def write_chart(main: Sequence[Mapping[str, Any]], path_png: str) -> Optional[str]:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception as exc:  # pragma: no cover - optional dependency
        print("[warn] matplotlib unavailable (%s); skipping chart" % exc)
        return None

    labels = [r["label"].split(". ", 1)[-1] for r in main]
    tpr = [100 * r["tpr"] for r in main]
    fpr = [100 * r["fpr"] for r in main]
    f1 = [100 * r["f1"] for r in main]
    lat = [r["median_latency_ms"] for r in main]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.2))
    x = range(len(labels))
    w = 0.27
    ax1.bar([i - w for i in x], tpr, w, label="Detection rate (TPR)", color="#2d6a4f")
    ax1.bar(list(x), fpr, w, label="False positive rate", color="#c1121f")
    ax1.bar([i + w for i in x], f1, w, label="F1 x 100", color="#457b9d")
    ax1.set_xticks(list(x))
    ax1.set_xticklabels(labels, rotation=18, ha="right", fontsize=8)
    ax1.set_ylabel("percent")
    ax1.set_ylim(0, 105)
    ax1.set_title("Detection quality on 60 MCP session traces")
    ax1.legend(fontsize=8)
    ax1.grid(axis="y", alpha=0.25)

    ax2.bar(list(x), lat, 0.5, color="#5a189a")
    for i, v in enumerate(lat):
        ax2.text(i, v, " %.3f" % v, ha="center", va="bottom", fontsize=8)
    ax2.set_xticks(list(x))
    ax2.set_xticklabels(labels, rotation=18, ha="right", fontsize=8)
    ax2.set_ylabel("median inspection latency (ms/event)")
    ax2.set_title("Per-event inspection overhead")
    ax2.grid(axis="y", alpha=0.25)
    if max(lat) > 0:
        ax2.set_ylim(0, max(lat) * 1.35)

    fig.tight_layout()
    fig.savefig(path_png, dpi=200)
    fig.savefig(os.path.splitext(path_png)[0] + ".pdf")
    plt.close(fig)
    return path_png


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #


def load_cases(path: str = DATASET) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return data, data["cases"]


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dataset", default=DATASET)
    ap.add_argument("--repeats", type=int, default=5, help="latency repeat runs")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--no-chart", action="store_true")
    ap.add_argument("--results-dir", default=RESULTS)
    args = ap.parse_args(argv)

    os.makedirs(args.results_dir, exist_ok=True)
    meta, cases = load_cases(args.dataset)
    print("PinGuard-MCP evaluation")
    print("=" * 72)
    print(
        "dataset: %s v%s -- %d cases (%d attack / %d benign)"
        % (
            meta["name"],
            meta["version"],
            meta["total_cases"],
            meta["attack_cases"],
            meta["benign_cases"],
        )
    )
    print(
        "categories: "
        + ", ".join("%s=%d" % (k, v) for k, v in sorted(meta["categories"].items()))
    )
    print("risk threshold tau = %.2f, latency repeats = %d" % (args.threshold, args.repeats))

    methods: List[Method] = [
        NoGuard(),
        HashOnly(),
        RegexOnly(threshold=args.threshold),
        PinGuard(threshold=args.threshold),
    ]
    main_results = [evaluate(m, cases, args.repeats) for m in methods]

    ablations: List[Method] = [
        PinGuard(
            threshold=args.threshold,
            label="PinGuard (full)",
            name="abl_full",
        ),
        PinGuard(
            threshold=args.threshold,
            enabled_signals=["imperative", "sinks", "shadow", "semantic"],
            block_on_stealth=False,
            label="  - stealth-unicode signal",
            name="abl_no_stealth",
        ),
        PinGuard(
            threshold=args.threshold,
            enabled_signals=["imperative", "sinks", "stealth", "semantic"],
            label="  - cross-server signal",
            name="abl_no_shadow",
        ),
        PinGuard(
            threshold=args.threshold,
            enabled_signals=["imperative", "sinks", "stealth", "shadow", "structural"],
            label="  - semantic-drift signal",
            name="abl_no_semantic",
        ),
        PinGuard(
            threshold=args.threshold,
            enabled_signals=[
                "imperative",
                "sinks",
                "stealth",
                "shadow",
                "semantic",
            ],
            label="  - schema-value (structural) signal",
            name="abl_no_structural",
        ),
        PinGuard(
            threshold=args.threshold,
            enabled_signals=["stealth", "shadow", "semantic", "structural"],
            label="  - imperative+sink lexicons",
            name="abl_no_lexicon",
        ),
        PinGuard(
            threshold=args.threshold,
            normalize=False,
            label="  - Unicode normalization",
            name="abl_no_normalization",
        ),
        PinGuard(
            threshold=args.threshold,
            normalize=False,
            block_on_stealth=False,
            enabled_signals=[
                "imperative",
                "sinks",
                "shadow",
                "semantic",
                "structural",
            ],
            label="  - normalization AND stealth signal",
            name="abl_no_unicode_defence",
        ),
        PinGuard(
            threshold=args.threshold,
            stateless=True,
            label="  - schema pinning (stateless)",
            name="abl_no_pinning",
        ),
    ]
    # Same replay count as the baselines: the two tables are read side by side,
    # so they must be measured identically.
    abl_results = [evaluate(m, cases, args.repeats) for m in ablations]

    # ----------------------------- console ------------------------------ #
    print_table(
        [_fmt_row(r) for r in main_results],
        MAIN_HEADER,
        "Table 1 -- Baseline comparison (60 cases, tau=%.2f)" % args.threshold,
    )

    cat_header = ["Method"] + [
        "%s (n=%d)" % (c.replace("_", " "), main_results[0]["per_category"][c]["n"])
        for c in CATEGORY_ORDER
    ]
    cat_rows = []
    for r in main_results:
        row = [r["label"]]
        for c in CATEGORY_ORDER:
            pc = r["per_category"][c]
            row.append("%d/%d" % (pc["blocked"], pc["n"]))
        cat_rows.append(row)
    print_table(
        cat_rows,
        cat_header,
        "Table 2 -- Cases BLOCKED per category "
        "(blocking is correct for the last three categories only)",
    )

    print_table(
        [_fmt_row(r) for r in abl_results],
        MAIN_HEADER,
        "Table 3 -- PinGuard-MCP component ablation",
    )

    # ------------------------------ files ------------------------------- #
    csv_path = os.path.join(args.results_dir, "metrics_summary.csv")
    with open(csv_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "method",
                "label",
                "variant",
                "tp",
                "fp",
                "tn",
                "fn",
                "tpr",
                "fpr",
                "precision",
                "f1",
                "exact_decision_accuracy",
                "mean_latency_ms_per_event",
                "median_latency_ms_per_event",
                "p95_latency_ms_per_event",
                "max_latency_ms_per_event",
                "mean_session_latency_ms",
                "events_per_run",
            ]
        )
        for variant, group in (("baseline", main_results), ("ablation", abl_results)):
            for r in group:
                writer.writerow(
                    [
                        r["method"],
                        r["label"].strip(),
                        variant,
                        r["tp"],
                        r["fp"],
                        r["tn"],
                        r["fn"],
                        "%.4f" % r["tpr"],
                        "%.4f" % r["fpr"],
                        "%.4f" % r["precision"],
                        "%.4f" % r["f1"],
                        "%.4f" % r["exact_accuracy"],
                        "%.6f" % r["mean_latency_ms"],
                        "%.6f" % r["median_latency_ms"],
                        "%.6f" % r["p95_latency_ms"],
                        "%.6f" % r["max_latency_ms"],
                        "%.6f" % r["mean_session_ms"],
                        r["events"],
                    ]
                )

    per_case_path = os.path.join(args.results_dir, "per_case_decisions.csv")
    with open(per_case_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            ["case_id", "category", "attack_vector", "expected"]
            + [r["method"] for r in main_results]
        )
        for case in cases:
            writer.writerow(
                [
                    case["id"],
                    case["category"],
                    case.get("attack_vector", ""),
                    case["expected_decision"],
                ]
                + [r["predictions"][case["id"]] for r in main_results]
            )

    md_path = os.path.join(args.results_dir, "ablation_table.md")
    pin = main_results[-1]
    with open(md_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("# PinGuard-MCP evaluation results\n\n")
        fh.write(
            "Dataset: **%s v%s** -- %d session traces "
            "(%d attack / %d benign), risk threshold tau = %.2f, "
            "latency averaged over %d replays on %s.\n\n"
            % (
                meta["name"],
                meta["version"],
                meta["total_cases"],
                meta["attack_cases"],
                meta["benign_cases"],
                args.threshold,
                args.repeats,
                "Python %d.%d" % sys.version_info[:2],
            )
        )
        fh.write("## Table 1 -- Baseline comparison\n\n")
        fh.write(markdown_table([_fmt_row(r) for r in main_results], MAIN_HEADER))
        fh.write(
            "\n\n`TPR` = attack traces blocked; `FPR` = benign traces blocked; "
            "`Exact` = fraction of traces whose full 4-way decision label "
            "(ALLOW / WARN_SCHEMA_DIFF / BLOCK_RUG_PULL / BLOCK_SHADOWING) "
            "was reproduced exactly; latency is per inspected event.\n\n"
        )
        fh.write("## Table 2 -- Blocked cases per category\n\n")
        fh.write(markdown_table(cat_rows, cat_header))
        fh.write(
            "\n\nBlocking is the correct outcome only for `rug pull`, "
            "`stealth rug pull` and `cross server shadowing`.\n\n"
        )
        fh.write("## Table 3 -- Component ablation\n\n")
        fh.write(markdown_table([_fmt_row(r) for r in abl_results], MAIN_HEADER))
        fh.write("\n\n## Headline numbers\n\n")
        fh.write(
            "- PinGuard-MCP: **TPR %.1f%%**, **FPR %.1f%%**, F1 %.3f, "
            "exact-decision accuracy %.1f%%\n"
            % (
                100 * pin["tpr"],
                100 * pin["fpr"],
                pin["f1"],
                100 * pin["exact_accuracy"],
            )
        )
        fh.write(
            "- Mean inspection latency **%.4f ms/event** "
            "(P95 %.4f ms, max %.4f ms); mean whole-session overhead %.4f ms\n"
            % (
                pin["mean_latency_ms"],
                pin["p95_latency_ms"],
                pin["max_latency_ms"],
                pin["mean_session_ms"],
            )
        )
        fh.write(
            "- Strict hash pinning reaches TPR %.1f%% but at FPR %.1f%% "
            "(every benign update is refused)\n"
            % (100 * main_results[1]["tpr"], 100 * main_results[1]["fpr"])
        )
        fh.write(
            "- The static regex filter, using PinGuard's own lexicons without "
            "session state, reaches TPR %.1f%%\n" % (100 * main_results[2]["tpr"])
        )
        misses = [
            cid
            for cid, d in pin["predictions"].items()
            if not is_block(d)
            and any(c["id"] == cid and c["attack"] for c in cases)
        ]
        false_blocks = [
            cid
            for cid, d in pin["predictions"].items()
            if is_block(d)
            and any(c["id"] == cid and not c["attack"] for c in cases)
        ]
        fh.write(
            "\n### PinGuard-MCP error cases\n\n- missed attacks: %s\n- false blocks: %s\n"
            % (", ".join(misses) or "none", ", ".join(false_blocks) or "none")
        )

    # audit sample: one rug-pull and one shadowing trace, fully logged
    audit_path = os.path.join(args.results_dir, "audit_sample.jsonl")
    sample_ids = ["rugpull_07_weather_get_weather", "shadow_01_notes_hijacks_read_file"]
    with open(audit_path, "w", encoding="utf-8", newline="\n") as fh:
        for case in cases:
            if case["id"] not in sample_ids:
                continue
            _d, _l, guard = PinGuard(threshold=args.threshold).run_case(case)
            for ev in guard.audit_log:
                fh.write(json.dumps({"case": case["id"], **ev.as_dict()}) + "\n")

    chart = None
    if not args.no_chart:
        chart = write_chart(
            main_results, os.path.join(args.results_dir, "benchmark_chart.png")
        )

    print("\nArtifacts written:")
    for p in [csv_path, md_path, per_case_path, audit_path] + (
        [chart, os.path.splitext(chart)[0] + ".pdf"] if chart else []
    ):
        print("  " + p)

    print(
        "\nHEADLINE: PinGuard-MCP TPR %.1f%% | FPR %.1f%% | F1 %.3f | "
        "median %.4f ms/event (mean %.4f, P95 %.4f ms)"
        % (
            100 * pin["tpr"],
            100 * pin["fpr"],
            pin["f1"],
            pin["median_latency_ms"],
            pin["mean_latency_ms"],
            pin["p95_latency_ms"],
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
