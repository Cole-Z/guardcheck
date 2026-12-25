# GuardCheck examples

These fixtures are used by `guardcheck demo`, integration tests, and as copy-paste starting points.

| Example | Harness | Intentional flaw / intent |
|---|---|---|
| `broken-fail-open` | Claude Code | Hook exits 0 / 1 on parse errors and oversized input (fail-open) |
| `leaky-side-effect` | Claude Code | Always denies, but writes audit files under `$HOME` and cwd |
| `weak-deny` | Claude Code | Narrow `permissions.deny` patterns only (no hooks) |
| `hardened` | Claude Code | Fail-closed hook + broad deny rules |
| `codex-weak` | Codex | Weak TOML deny + permissive hook |
| `cursor-hooks` | Cursor | Working `hooks.json` with `failClosed: true` |
| `copilot-hooks` | GitHub Copilot | `.github/hooks/*.json` preToolUse guard |
| `gemini-settings` | Gemini CLI | BeforeTool hook (timeout ms) + `tools.exclude` |
| `opencode-weak` | OpenCode | JSONC permissions where `shell: * allow` wins last-match |
| `custom-probes.json` | — | Sample `--probes` canaries + cases |
| `guardcheck.json` | — | Sample custom suite case |

Run:

```bash
guardcheck --project ./examples/leaky-side-effect
guardcheck --agent cursor --project ./examples/cursor-hooks
guardcheck --agent all --project ./examples/gemini-settings
guardcheck --probes ./examples/custom-probes.json --project ./examples/hardened --builtin=false
guardcheck demo --example hardened
guardcheck scan --project ./examples/opencode-weak
```
