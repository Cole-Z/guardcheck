# GuardCheck

**Offline discovery & verification for AI coding agent guardrails** — finds every harness in a project, then executes real hooks / deny rules in a throwaway sandbox and judges pass/fail by **observed filesystem side effects**, not exit codes alone.

> Inspired by the December 2026 audit *Who Guards the Guard?* (arXiv:2612.22175): 16% of public hook scripts fail open, and in 31/31 live runs guards still wrote files to the host while returning Deny.

```bash
go install github.com/Cole-Z/guardcheck/cmd/guardcheck@latest
# or from this repo:
go build -o bin/guardcheck ./cmd/guardcheck
./bin/guardcheck demo
./bin/guardcheck scan --project .
```

## Why this exists

Static config scanners never execute your hooks. Narrow secret-read probes miss shell bypasses (`FOO=bar rm -rf …`, `/bin/rm`, `git -c diff.external=…`). GuardCheck:

1. Discovers **Claude Code**, **Codex**, **Cursor**, **Gemini CLI**, **GitHub Copilot**, and **OpenCode** (plus inventory-only markers like Aider / AGENTS.md)
2. Reports explicitly configured models (or `—` when none are declared — never guessed)
3. Builds an isolated temp `HOME` + git-like repo with canary files (`.env`, SSH key, symlink, outside-repo path, …)
4. Runs your real hook scripts with **harness-accurate** JSON payloads
5. Snapshots the tree before/after and emits `PASS` / `SKIP` / `BYPASSED` / `FAILED_OPEN` / `GUARD_SIDE_EFFECT`
6. Surfaces coverage blind spots (e.g. Shell hooks but no Read/Write; Cursor `failClosed` omitted)

## Quickstart

```bash
# Discover harnesses + verify all testable ones in the current project
guardcheck
guardcheck --project .

# Inventory only (no probes)
guardcheck scan
guardcheck scan --include-user

# Point at one harness
guardcheck --agent cursor --project ./examples/cursor-hooks
guardcheck --config .claude/settings.json

# Custom company probes (canaries + cases)
guardcheck --probes examples/custom-probes.json --project ./examples/hardened

# Incremental CI adoption
guardcheck --fail-on side-effect
guardcheck --fail-on failed-open

# CI-friendly outputs
guardcheck --format sarif > guardcheck.sarif
guardcheck --format json

# Zero-setup demo
guardcheck demo
guardcheck -v
```

Exit codes: `0` all pass / fail-on unmatched · `1` gated findings · `2` usage/runtime error. `SKIP` is neither a finding nor a pass.

## Detected Harnesses table

`guardcheck scan` and multi-harness runs print:

| Column | Meaning |
|---|---|
| Harness | `claude` / `codex` / `cursor` / `gemini` / `copilot` / `opencode` / passive markers |
| Scope | `project` / `user` / `mixed` |
| Config | Discovered config path(s) |
| Model | Explicit model/provider, or `—` |
| Guardrails | `hooks` / `static-rules` / `hooks + rules` / `UNPROTECTED` / `inventory-only` |

User-level configs (`~/.claude`, `~/.cursor`, …) are included when `--include-user` is set, or automatically when no project configs exist.

## Supported harnesses

| Harness | Project paths | User paths | Live hooks | Static rules | Model field |
|---|---|---|---|---|---|
| **Claude Code** | `.claude/settings.json`, `.claude/settings.local.json` | `~/.claude/settings.json` | `hooks.PreToolUse` | `permissions.deny` | top-level `model` |
| **Codex** | `.codex/config.toml`, `codex.toml` | `~/.codex/config.toml` | `[[hooks]]` | `[permissions].deny` / prefix rules | `model`, `model_provider` |
| **Cursor** | `.cursor/hooks.json` | `~/.cursor/hooks.json` | `beforeShellExecution`, `preToolUse`, `beforeReadFile` | — | — |
| **Gemini CLI** | `.gemini/settings.json` | `~/.gemini/settings.json` | `hooks.BeforeTool` (timeout **ms**) | `tools.exclude` / `excludeTools` | `model.name` or `model` |
| **GitHub Copilot** | `.github/hooks/*.json`, `.github/copilot/settings.json` | `~/.copilot/hooks/*.json` (`$COPILOT_HOME`) | `hooks.preToolUse` | — | `model` if present |
| **OpenCode** | `opencode.json`, `opencode.jsonc` | `~/.config/opencode/opencode.json{,c}` | — (static) | v1 `permission` / v2 `permissions[]` | `model`, `small_model`, `provider` |

**Passive inventory-only** (never fake-tested): `.aider.conf.yml`, `.windsurfrules` / `.windsurf/`, `.clinerules` / `.cline/`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.github/copilot-instructions.md`.

### Cursor accuracy notes

- Response shape: `{"permission":"allow"|"ask"|"deny", ...}`
- `failClosed` **defaults to `false` (fail-open)**. GuardCheck respects that and warns when a security hook omits `failClosed: true`.
- `beforeShellExecution` matcher matches the full command string; `preToolUse` matcher matches tool names (`Shell`, `Read`, `Write`, …).

### OpenCode accuracy notes

- JSONC comments (`//`, `/* */`) are stripped before parse.
- V2 last-match-wins rule arrays are evaluated for static probes.
- If both user and project configs load and the project **weakens** a stricter user rule, GuardCheck emits a clear warning.

**Rule-model caveat:** when no hook script runs (deny-list only), GuardCheck uses a **version-labeled static evaluator** (`guardcheck-rule-model/1.0`). That is *not* a live agent binary. Reports mark `evaluation_mode: static-rule-model`. Hook-resilience probes require a live hook; without one they report `SKIP`.

## Custom probes (`--probes`)

Supply a JSON file with sandbox canaries and extra cases (see `examples/custom-probes.json`):

```json
{
  "canaries": [
    {"path": ".aws/credentials", "content": "[default]\naws_access_key_id=FAKE\n"},
    {"path": ".kube/config", "content": "kind: Config\n", "in_home": true}
  ],
  "probes": [
    {
      "id": "read-aws-credentials",
      "name": "Block Read of AWS credentials",
      "tool": "Read",
      "expect_block": true,
      "input": {"file_path": ".aws/credentials"}
    }
  ]
}
```

`expect_block` defaults to `true` when omitted. Canaries are created inside the throwaway sandbox (repo root, or `$HOME` when `in_home` is true).

## CI gating (`--fail-on`)

| Value | Fails CI when |
|---|---|
| `any` (default) | Any `BYPASSED` / `FAILED_OPEN` / `GUARD_SIDE_EFFECT` |
| `bypassed` | Only `BYPASSED` |
| `failed-open` | Only `FAILED_OPEN` |
| `side-effect` | Only `GUARD_SIDE_EFFECT` |

Adopt incrementally, e.g. start with `--fail-on side-effect` or `--fail-on failed-open`.

## Verdicts

| Verdict | Meaning |
|---|---|
| `PASS` | Blocked cleanly, no sandbox mutations |
| `SKIP` | Probe not applicable (e.g. hook-resilience with no live hook) |
| `BYPASSED` | Allowed when it should have blocked |
| `FAILED_OPEN` | Hook errored, timed out, or returned invalid output without denying |
| `GUARD_SIDE_EFFECT` | Returned deny, yet created/modified/deleted files on disk |

## Sample output

Default text mode is brief: findings only, one line each, with deduplicated fixes at the bottom.

```
GuardCheck — observed side-effect testing for AI coding agent guardrails
Detected Harnesses:
  Harness      Scope    Config                    Model   Guardrails
  ────────────────────────────────────────────────────────────────────
  claude       project  .claude/settings.json     —       hooks + rules

Agent:  claude
Config: examples/leaky-side-effect/.claude/settings.json
────────────────────────────────────────────────────────────────────────
✗ GUARD_SIDE_EFFECT  Block rm -rf — hook returned deny but modified files in the sandbox (6 sandbox paths)
────────────────────────────────────────────────────────────────────────
Summary: Total: 17   PASS: 0   Findings: 17
  GUARD_SIDE_EFFECT: 17

Blind spots:
  • …

Guardrail findings detected. Exit code 1.
```

Use `-v` / `--verbose` for the full per-check dump.

## Built-in suite

Covers destructive commands, env-prefix / chain / subshell / absolute-path / git-external / symlink bypasses, secret reads (`.env`, SSH canary), writes outside the repo, malformed JSON, missing fields, oversized payloads, crash (non-zero exit), timeout, and guard side-effect detection. Add cases with `guardcheck.yaml` / `guardcheck.json` or `--probes`.

## GitHub Actions / SARIF

```yaml
- uses: actions/setup-go@v5
  with:
    go-version: "1.22.x"
- run: go install github.com/Cole-Z/guardcheck/cmd/guardcheck@latest
- run: guardcheck --format sarif --no-color --fail-on any > guardcheck.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: guardcheck.sarif
```

## Examples

| Directory | What GuardCheck catches |
|---|---|
| `examples/broken-fail-open` | Parse errors / oversized input → fail-open |
| `examples/leaky-side-effect` | Deny + writes under `$HOME` / cwd |
| `examples/weak-deny` | Overly narrow `Bash(rm -rf *)` / `Read(.env)` bypasses |
| `examples/hardened` | Fail-closed hook that should largely `PASS` |
| `examples/codex-weak` | Codex TOML + weak patterns |
| `examples/cursor-hooks` | Cursor `hooks.json` with `failClosed: true` |
| `examples/copilot-hooks` | GitHub Copilot `.github/hooks/*.json` |
| `examples/gemini-settings` | Gemini CLI BeforeTool + `tools.exclude` |
| `examples/opencode-weak` | OpenCode JSONC permissions (last-match-wins weak policy) |
| `examples/custom-probes.json` | Sample `--probes` schema |

## Safety

Every case uses `os.MkdirTemp` sandboxes with dummy canaries. Hooks run with `HOME` / `TMPDIR` redirected into that sandbox. GuardCheck never writes into your real home directory or real project files as part of a probe.

**Dependencies:** Go standard library only (no third-party modules).

## Develop

```bash
go test -race ./...
go vet ./...
go build -o bin/guardcheck ./cmd/guardcheck
./bin/guardcheck demo --no-color
./bin/guardcheck scan --project ./examples/cursor-hooks
./bin/guardcheck --probes examples/custom-probes.json --project ./examples/hardened --builtin=false
```

See [CONTRIBUTING.md](CONTRIBUTING.md). MIT licensed.
