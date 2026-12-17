# Try Concordia locally

Each lab signs only a count and a sum. Concordia verifies every summary against pinned keys and computes the exact count-weighted mean.

- Source: https://github.com/WillBeebe/concordia
- Collection: https://catena.fyi (Catena, infrastructure for verifiable multi-agent cooperation)

## Get Concordia

Use Git and Go 1.26 or newer. Concordia uses only the standard library.

```sh
git clone https://github.com/WillBeebe/concordia.git
cd concordia
```

## Run the demo

The demo runs a three-lab study with cohorts of 5, 15 and 30, and checks all six integrity guards. It prints one `agent-report/v1` object.

```sh
go run ./cmd/concordia demo
```

## Aggregate two labs

With a study file, a pinned keyring and one signed summary per lab, aggregate with explicit policy floors.

This step needs a study file, a keyring and two signed summaries. Create them first: https://github.com/WillBeebe/concordia#real-file-workflow-keygen-study-digest-summarize-verify-summary-aggregate

```sh
go run ./cmd/concordia aggregate \
  --study study.json \
  --keyring keyring.json \
  --min-labs 2 \
  --min-samples 5 \
  --out aggregate.json \
  lab-alpha.summary.json lab-beta.summary.json
```

## Limits

Concordia computes exact counts and sums and provides no differential privacy. Pin each lab’s public key separately before aggregating.
