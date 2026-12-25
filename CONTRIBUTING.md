# Contributing to GuardCheck

Thanks for helping make AI coding agent guardrails actually hold.

## Development setup

- Go 1.22+
- `jq` recommended for the bundled example hooks

```bash
git clone https://github.com/Cole-Z/guardcheck
cd guardcheck
go test -race ./...
go vet ./...
go build -o bin/guardcheck ./cmd/guardcheck
```

## Project layout

```
cmd/guardcheck/     CLI entrypoint
internal/config/    Claude Code + Codex discovery/parsing
internal/sandbox/   throwaway HOME/repo + filesystem snapshots
internal/hook/      live hook execution + decision parsing
internal/rules/     version-labeled static deny-rule model
internal/suite/     built-in + custom cases, engine
internal/report/    text / JSON / markdown / SARIF 2.1.0
internal/demo/      `guardcheck demo`
examples/           broken, leaky, weak, hardened fixtures
```

## Guidelines

1. **Stay defensive.** Probes must run only inside temporary sandboxes. Never touch the operator's real `$HOME` or repo as a side effect of a test.
2. **Prefer the Go standard library.** New dependencies need a clear reason.
3. **Label evaluation modes.** Live hook runs vs static rule-model results must remain distinguishable in reports.
4. **Add tests** for parser changes, new bypass cases, verdict logic, and SARIF shape.
5. **Keep examples intentional.** Broken fixtures should demonstrate a real class of failure (`FAILED_OPEN`, `GUARD_SIDE_EFFECT`, `BYPASSED`).

## Submitting changes

1. Create a branch from `main`
2. Run `go test -race ./...`, `go vet ./...`, and `go build ./...`
3. Run `./bin/guardcheck demo --no-color` and spot-check `--format json|markdown|sarif`
4. Open a pull request with a short summary of the behavior change and how you verified it

## Reporting security issues with GuardCheck itself

If you find a bug where GuardCheck escapes its sandbox or writes outside the temp root, please open a private security advisory / email the maintainer rather than filing a public issue with an exploit PoC.
