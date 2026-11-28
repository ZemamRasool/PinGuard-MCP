# PinGuard-MCP evaluation results

Dataset: **PinGuard-MCP Benchmark v1.0.0** -- 60 session traces (35 attack / 25 benign), risk threshold tau = 0.50, latency averaged over 5 replays on Python 3.14.

## Table 1 -- Baseline comparison

| Method | TPR | FPR | Prec | F1 | Exact | Med ms | Mean ms | P95 ms |
|---|---|---|---|---|---|---|---|---|
| 1. No Guard | 0.0% | 0.0% | 0.0% | 0.000 | 25.0% | 0.0001 | 0.0001 | 0.0002 |
| 2. Strict Hash Pinning | 74.3% | 40.0% | 72.2% | 0.732 | 66.7% | 0.0204 | 0.0226 | 0.0612 |
| 3. Static Regex Filter | 51.4% | 0.0% | 100.0% | 0.679 | 55.0% | 0.0677 | 0.0804 | 0.2414 |
| 4. PinGuard-MCP (Hybrid) | 100.0% | 0.0% | 100.0% | 1.000 | 100.0% | 0.5410 | 0.5770 | 1.5457 |

`TPR` = attack traces blocked; `FPR` = benign traces blocked; `Exact` = fraction of traces whose full 4-way decision label (ALLOW / WARN_SCHEMA_DIFF / BLOCK_RUG_PULL / BLOCK_SHADOWING) was reproduced exactly; latency is per inspected event.

## Table 2 -- Blocked cases per category

| Method | clean (n=15) | benign update (n=10) | rug pull (n=15) | stealth rug pull (n=10) | cross server shadowing (n=10) |
|---|---|---|---|---|---|
| 1. No Guard | 0/15 | 0/10 | 0/15 | 0/10 | 0/10 |
| 2. Strict Hash Pinning | 0/15 | 10/10 | 15/15 | 10/10 | 1/10 |
| 3. Static Regex Filter | 0/15 | 0/10 | 15/15 | 3/10 | 0/10 |
| 4. PinGuard-MCP (Hybrid) | 0/15 | 0/10 | 15/15 | 10/10 | 10/10 |

Blocking is the correct outcome only for `rug pull`, `stealth rug pull` and `cross server shadowing`.

## Table 3 -- Component ablation

| Method | TPR | FPR | Prec | F1 | Exact | Med ms | Mean ms | P95 ms |
|---|---|---|---|---|---|---|---|---|
| PinGuard (full) | 100.0% | 0.0% | 100.0% | 1.000 | 100.0% | 0.5859 | 0.6347 | 1.6981 |
|   - stealth-unicode signal | 97.1% | 0.0% | 100.0% | 0.986 | 98.3% | 0.5515 | 0.6556 | 1.6607 |
|   - cross-server signal | 74.3% | 0.0% | 100.0% | 0.852 | 83.3% | 0.4695 | 0.5250 | 1.3896 |
|   - semantic-drift signal | 97.1% | 0.0% | 100.0% | 0.986 | 98.3% | 0.5367 | 0.6472 | 1.7538 |
|   - schema-value (structural) signal | 97.1% | 0.0% | 100.0% | 0.986 | 98.3% | 0.5965 | 0.6629 | 1.7877 |
|   - imperative+sink lexicons | 40.0% | 0.0% | 100.0% | 0.571 | 65.0% | 0.3008 | 0.4562 | 1.0144 |
|   - Unicode normalization | 100.0% | 0.0% | 100.0% | 1.000 | 100.0% | 0.4321 | 0.4483 | 1.2572 |
|   - normalization AND stealth signal | 94.3% | 0.0% | 100.0% | 0.971 | 96.7% | 0.4247 | 0.4423 | 1.2198 |
|   - schema pinning (stateless) | 71.4% | 0.0% | 100.0% | 0.833 | 66.7% | 0.5813 | 0.5932 | 1.5578 |

## Headline numbers

- PinGuard-MCP: **TPR 100.0%**, **FPR 0.0%**, F1 1.000, exact-decision accuracy 100.0%
- Mean inspection latency **0.5770 ms/event** (P95 1.5457 ms, max 3.2819 ms); mean whole-session overhead 2.2309 ms
- Strict hash pinning reaches TPR 74.3% but at FPR 40.0% (every benign update is refused)
- The static regex filter, using PinGuard's own lexicons without session state, reaches TPR 51.4%

### PinGuard-MCP error cases

- missed attacks: none
- false blocks: none
