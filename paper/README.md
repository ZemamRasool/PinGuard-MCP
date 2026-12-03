# Preprint source

`pinguard_mcp.tex` is an IEEE two-column draft (`IEEEtran`, conference option) whose tables and headline numbers are generated from the benchmark rather than transcribed.

## Build

```bash
python benchmarks/run_eval.py     # refresh results/
python paper/make_tables.py       # writes paper/tables.tex from results/metrics_summary.csv
```

Then either compile locally (`pdflatex pinguard_mcp && pdflatex pinguard_mcp`, `IEEEtran.cls` required) or upload the `paper/` folder plus `results/benchmark_chart.pdf` to Overleaf and set `pinguard_mcp.tex` as the main document. The figure is included as `../results/benchmark_chart.pdf`; on Overleaf either upload the whole repository or copy that PDF next to the `.tex` and drop the `../results/` prefix.

`tables.tex` is generated — never edit it by hand; re-run `make_tables.py` after any benchmark change. It recomputes F1 from the integer confusion matrix rather than reading the rounded CSV column, so the paper and `results/ablation_table.md` agree to three decimals (the cross-server ablation is 52/61 = 0.852, not 0.853).

## Before you submit

The prose is complete, the numbers are real, and every field is filled in. No `[[FILL IN: ...]]` placeholder remains, so nothing should appear in the PDF in double brackets:

| Where | What | Status |
| --- | --- | --- |
| `\author{...}` | Barani Institute of Information Technology (BIIT), PMAS-Arid Agriculture University, Rawalpindi, Pakistan | done |
| `\author{...}` | `zemamrasool@gmail.com` | done |
| `\author{...}` | ORCID | none on file — a commented line is ready if you register one |
| Conclusion | `https://github.com/ZemamRasool/PinGuard-MCP` | done — **create the repository at this exact path**, or change both this and `CITATION.cff` |
| Conclusion | `https://doi.org/10.5281/zenodo.24773050` | done |

The affiliation is the author's own institute, BIIT, which awards the PMAS-AAUR-affiliated BSSE degree. `CITATION.cff` at the repository root carries the same fields — keep the two in step.

### References

Every bibliography entry was checked against the live arXiv or publisher listing while this draft was written. Two still need your eyes:

- **`invariant`** — the post and its date (1 Apr 2025) are confirmed at `invariantlabs.ai/blog/mcp-security-notification`, but the individual author byline could not be confirmed from the public page, so the entry uses the institutional author. Open the post and add names if you want them.
- **`sharelock`** — the author surnames (Liu, Han, Liu, Dong, Ruan) are confirmed; their initials are not. Open arXiv:2606.27027 and complete them to IEEE style.

Re-check version numbers at submission time. `mcpguard`, `mcpsecbench` and `mcptox` are live arXiv entries revised more than once, and two now have peer-reviewed versions (ACL Findings 2026 and AAAI 2026) that you may prefer to cite in place of the preprint.

### Keep the claims matched to `results/`

The abstract and Section VI both state that the corpus and the detector share an author, and that two adaptive-paraphrase attacks evade the policy (scoring 0.075 and 0.061, reported as `WARN_SCHEMA_DIFF`). Section VI also records the ShareLock threshold-splitting evasion and the trust-on-first-use gap. All of these are reproducible from this repository, and a reviewer will check.

Section V documents the measurement protocol: an event is one inspection point, counted identically for every method (232 per replay), and the per-session figure is the mean over replays. Do not quote latency numbers from an older run — the accounting changed.

## Getting a DOI

**Zenodo, through a GitHub release.** Push the repository to GitHub, then at `zenodo.org` sign in with GitHub, enable the toggle for this repository under *Settings → GitHub*, and publish a `v1.0.0` release. Zenodo archives the tagged tarball and mints a DOI automatically.

Zenodo reads `CITATION.cff` for the metadata, which is why this repository deliberately ships **no** `.zenodo.json`: when both files exist, Zenodo ignores the CFF.

Two DOIs are issued — a *concept DOI* that always resolves to the newest version, and a *version DOI* for `v1.0.0` alone. Cite the version DOI in the paper and put the concept DOI in the root `README.md`.

That loop is now closed: the repository URL and the DOI are both in the paper, and the DOI is in `README.md` and `CITATION.cff`. Re-export the PDF after any further edit so the archived artefact keeps carrying both.

> **IEEE TechRxiv is not a route right now.** It is reported to have closed submissions temporarily while migrating to a new platform, with existing DOIs still resolving. The notice's date could not be confirmed, so check `techrxiv.org` directly before counting on it either way. Zenodo is the route that works today.
