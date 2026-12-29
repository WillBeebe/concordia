<p align="center">
  <img src="assets/logo.svg" width="72" height="72" alt="Concordia" />
</p>

<h1 align="center">Concordia</h1>

<p align="center">
  <em>con·cor·di·a</em> (Lat. “harmony”) — <strong>Three labs: 200, 80, 50 ms. Weighted across 50 observations: 74 ms.</strong><br />
  Signed federated aggregation without moving raw rows.
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/stack-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/stack-light.svg" />
    <img src="assets/stack-dark.svg" width="840" height="176" alt="Concordia dark header plate: The uneven choir — luminous coral, gold, and rose harmonic string bundles on aubergine" />
  </picture>
</p>

> **Three labs report 200, 80, and 50 milliseconds. What’s the average?** 110 milliseconds, if you’re averaging the labs. Now count the observations — five, fifteen, and thirty. Across all fifty measurements, the answer is **74 milliseconds**.
>
> Concordia checks each lab’s signed count and sum against separately pinned keys while the original rows stay where they were measured.

<p align="center">
  <a href="https://catena.fyi/concordia/">Website</a> ·
  <a href="https://github.com/WillBeebe/catena-docs/blob/main/sites/concordia/site/agents.md">Agent Brief</a> ·
  <a href="#quickstart--working-commands">Quickstart</a> ·
  <a href="#aggregate-disclosure-limits--privacy-boundaries">Privacy Boundaries</a> ·
  <a href="https://catena.fyi/#collection">Tier 0 · Catena collection</a>
</p>

<p align="center">
  <a href="https://catena.fyi/">Catena 1.0</a> ·
  <a href="https://comlink.fyi/">Comlink</a> ·
  <a href="https://nexum.fyi/">Nexum</a> ·
  <a href="https://fari.fyi/">Fari</a> ·
  <a href="https://nectere.fyi/">Nectere</a> ·
  <a href="https://catena.fyi/atlas.html">Atlas</a> ·
  <a href="https://catena.fyi/engineering.html">Engineering</a>
</p>

**Concordia** (`github.com/WillBeebe/concordia`) is a standalone, experimental Go 1.26 federated experiment toolkit built exclusively on the Go standard library.

Each participating lab runs local CSV analysis and emits only a cryptographically signed `(count, sum_scaled)` summary bound to a canonical study and metric definition digest. Raw CSV rows never leave local analysis. An aggregator verifies every summary against **separately pinned Ed25519 lab public keys** and enforces cohort thresholds, uniqueness, definition compatibility, and 64-bit integer overflow protection before computing the exact count-weighted federated mean.

## Data Flow & Trust Model

```
Lab A (local CSV) --[SummarizeCSV + Lab A Ed25519 key]--> summary-a.json (count, sum_scaled, digest, sig)
Lab B (local CSV) --[SummarizeCSV + Lab B Ed25519 key]--> summary-b.json (count, sum_scaled, digest, sig)
Lab C (local CSV) --[SummarizeCSV + Lab C Ed25519 key]--> summary-c.json (count, sum_scaled, digest, sig)
                                                               |
                                                               v
Coordinator (study.json + separately pinned keyring.json) --[Aggregate]--> aggregate.json (exact weighted mean)
```

- **No raw rows leave local analysis:** `SummarizeCSV` streams the local CSV row-by-row, never persists raw rows into `LabSummary`, and omits raw cell values from parse error messages. Strict JSON decoding rejects unknown fields (such as smuggled raw rows) in summary files.
- **Definition binding:** `StudyDefinition.Digest()` hashes a domain-separated canonical encoding of `study_id`, `title`, `metric_name`, `value_column`, `decimal_places`, `unit`, `min_samples_per_lab`, and `min_labs`. Every signed summary binds both `study_id` and `definition_digest`.
- **Separately pinned Ed25519 keys:** Public keys are never trusted from a summary artifact. The aggregator resolves each `lab_id` exclusively from an operator-managed `concordia.keyring/v1` file and rejects duplicate `lab_id`s or shared public keys across distinct labs.
- **Exact fixed-point arithmetic & rational fractions:** Decimal values are parsed directly into scaled `int64` integers (`decimal_places` in `0..6`) with checked addition at every local row and aggregation step, avoiding floating-point drift in signed artifacts and rejecting positive/negative `int64` overflow. Aggregate outputs include both 6-decimal rounded display strings (`weighted_mean_decimal`, `mean_decimal_places: 6`, `weighted_mean_decimal_rounded`) and exact reduced rational fractions (`weighted_mean_exact_ratio`, `mean_exact_ratio`) so very small non-zero means (e.g., `1/3000000` at 6 decimal places) are never silently lost to display rounding.

## Quickstart & Working Commands

### Offline Demo (Legatus `agent-report/v1`)

Runs an offline 3-lab unequal-cohort experiment (`n=5`, `n=15`, `n=30`; exact weighted mean `74 ms` vs naive unweighted mean `110 ms`) and verifies all 6 integrity guards, printing a single `agent-report/v1` JSON object to stdout:

```bash
go run ./cmd/concordia demo
```

### Run Tests and Static Checks

```bash
go test ./...
go vet ./...
```

### Real-File Workflow (`keygen`, `study-digest`, `summarize`, `verify-summary`, `aggregate`)

1. Create a study definition (`study.json`):

```json
{
  "schema": "concordia.study/v1",
  "study_id": "study-latency-2026",
  "title": "Cross-Lab Latency Benchmark",
  "metric_name": "response_latency",
  "value_column": "latency_ms",
  "decimal_places": 2,
  "unit": "ms",
  "min_samples_per_lab": 5,
  "min_labs": 2
}
```

2. Compute and share its canonical digest:

```bash
go run ./cmd/concordia study-digest --study study.json
```

3. Generate Ed25519 keypairs for each participating lab (keep `*.key.json` private on each lab; collect only `*.pub.json` into the coordinator's pinned `keyring.json`). `keygen` creates output files exclusively (`0600` for private keys) and refuses existing files, symlinks, or aliased `--private-out`/`--public-out` paths:

```bash
go run ./cmd/concordia keygen --lab lab-alpha --private-out lab-alpha.key.json --public-out lab-alpha.pub.json
go run ./cmd/concordia keygen --lab lab-beta  --private-out lab-beta.key.json  --public-out lab-beta.pub.json
```

4. Assemble the coordinator's separately pinned `keyring.json` from the labs' pinned public key entries:

```json
{
  "schema": "concordia.keyring/v1",
  "labs": [
    {
      "lab_id": "lab-alpha",
      "key_id": "ed25519:...",
      "public_key_base64": "..."
    },
    {
      "lab_id": "lab-beta",
      "key_id": "ed25519:...",
      "public_key_base64": "..."
    }
  ]
}
```

5. Each lab summarizes its own local CSV file (raw CSV stays local):

```bash
go run ./cmd/concordia summarize --study study.json --csv lab-alpha.csv --key lab-alpha.key.json --out lab-alpha.summary.json
go run ./cmd/concordia summarize --study study.json --csv lab-beta.csv  --key lab-beta.key.json  --out lab-beta.summary.json
```

6. Optionally verify an individual summary before aggregation:

```bash
go run ./cmd/concordia verify-summary --study study.json --keyring keyring.json --summary lab-alpha.summary.json
```

7. Aggregate the signed summaries with pinned keys and optional policy floors:

```bash
go run ./cmd/concordia aggregate \
  --study study.json \
  --keyring keyring.json \
  --min-labs 2 \
  --min-samples 5 \
  --out aggregate.json \
  lab-alpha.summary.json lab-beta.summary.json
```

Exit codes: `0` on success, `1` on verification/validation/runtime errors, `2` on CLI usage errors.

## Enforced Safety & Integrity Rejections

| Condition | Sentinel Error | Where Enforced |
| --- | --- | --- |
| Duplicate lab submission | `ErrDuplicateLab` | `Aggregate` |
| Unpinned / unknown lab ID | `ErrUnknownLab` | `VerifySummary`, `Aggregate` |
| Tampered payload or bad Ed25519 signature | `ErrInvalidSignature` | `VerifySignature`, `VerifySummary`, `Aggregate` |
| Mismatched study ID, metric digest, or scale | `ErrIncompatibleDefinition` | `VerifySummary`, `Aggregate` |
| 64-bit integer overflow (count, scaling, or sum) | `ErrOverflow` | `SummarizeCSV`, `Aggregate` |
| Cohort count below `min_samples_per_lab` | `ErrSampleTooSmall` | `SummarizeCSV`, `VerifySummary`, `Aggregate` |
| Distinct labs below `min_labs` | `ErrTooFewLabs` | `Aggregate` |
| Unknown/smuggled JSON fields in summaries | `ErrInvalidSummary` | `DecodeSummaryJSON` |

## Aggregate Disclosure Limits & Privacy Boundaries

> **No Differential Privacy:** Concordia computes **exact** counts and sums. It does **not** add calibrated noise, enforce per-record clipping bounds, track a privacy budget, or provide formal $(\varepsilon, \delta)$-differential privacy guarantees.

Keeping raw CSV rows local reduces accidental bulk data exposure, but exact aggregate releases still carry well-known statistical disclosure risks:

1. **Differencing attacks:** Comparing exact sums across two studies whose cohorts differ by one individual (or one small site) reveals the excluded record's exact value.
2. **Small-cohort and collusion reconstruction:** `min_samples_per_lab` prevents trivial $n=1$ releases, but if $n-1$ records in a lab cohort are known or collude, the remaining individual's exact value is immediately recoverable.
3. **Outlier dominance:** Because values are unbounded (no clipping), a single extreme outlier dominates `sum_scaled` and can be inferred from the lab or federated mean.
4. **Composition across queries:** Repeated exact queries over overlapping populations accumulate leakage over time.
5. **Input honesty boundary:** Ed25519 signatures prove *authenticity* and *integrity* of the summary emitted by a lab's signing key; they do not prove that a malicious lab computed its summary honestly from unmanipulated local rows (which would require trusted execution environments or cryptographic execution proofs).

Do not use this milestone as a standalone privacy defense for sensitive human-subjects data without institutional governance and additional disclosure-avoidance controls.

## Integration Roadmap (Future Work)

This repository is a standalone first milestone with zero external dependencies. The following ecosystem integrations are **planned future work and are not implemented here yet**:

- **Nexum (`github.com/WillBeebe/nexum/v3`):**
  - Package `StudyDefinition`, `LabSummary`, and `AggregateResult` as content-addressed SHA-256 Nexum `WorkReport` artifacts with verifiable `EvidenceManifest` chains.
  - Gate study activation and threshold changes on signed Nexum Accords, and explore `(t, n)`-threshold Paillier Accords so individual lab sums remain encrypted until quorum tallying.
- **Comlink:**
  - Replace manual file exchange of `*.summary.json` and `study.json` with authenticated cross-host Comlink transport channels bound to pinned peer identities.
- **Nectere:**
  - Orchestrate federated studies as Nectere multi-agent swarms where each lab worker holds exclusive access to its local dataset path and submits signed summaries to an independent verifier-gated aggregator task.
- **Statistical & Privacy Extensions:**
  - Add bounded value clipping, calibrated differential privacy mechanisms with explicit privacy-budget ledgers, and multi-moment summaries (variance/sum-of-squares and quantile sketches) under the same canonical definition digest.

## Ecosystem

Run `go run ./cmd/concordia demo` to print an example report for [Legatus](https://github.com/WillBeebe/legatus).

The [Catena roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md) covers signed agreements, encrypted calls with [Comlink](https://github.com/WillBeebe/comlink), and coordinated work with [Nectere](https://github.com/WillBeebe/nectere).

## Website

The standalone site for Concordia lives in [catena-docs](https://github.com/WillBeebe/catena-docs/tree/main/sites/concordia), which checks it and deploys it to [concordia-bice.vercel.app](https://concordia-bice.vercel.app). The Catena route opens the collection entry instead.
