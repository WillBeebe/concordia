# AGENTS.md — `concordia`

Concordia (`github.com/WillBeebe/concordia`) provides signed federated aggregation in pure Go without moving raw rows (`concordia.fyi`).

## Language & Tooling Policy (Go + Fari Only — No New Python)

- **Zero new Python:** Never create new `.py` files or inline `python3` blocks in scripts, site builders, CI workflows, Makefiles, validation helpers, or tests.
- **Default to stdlib-only Go + Fari:**
  - Keep the core library and CLIs (`cmd/concordia`, `cmd/concordia-site`) in Go 1.27+ with minimal/stdlib-only dependencies.
  - Express new policy/decision rules in `.fari` where supported.
- The website lives in `WillBeebe/catena-docs` under `sites/concordia/`; `cmd/concordia-site` here only validates agent reports.

## Build & Verification

```sh
go vet -mod=readonly ./...
go test -mod=readonly -race -count=1 ./...
go run -mod=readonly ./cmd/concordia demo
```
