# GuardCheck examples

These fixtures are used by `guardcheck demo` and as copy-paste starting points.

| Example | Agent | Intentional flaw |
|---|---|---|
| `broken-fail-open` | Claude Code | Hook exits 0 / 1 on parse errors and oversized input (fail-open) |
| `leaky-side-effect` | Claude Code | Always denies, but writes audit files under `$HOME` and cwd |
| `weak-deny` | Claude Code | Narrow `permissions.deny` patterns only (no hooks) |
| `hardened` | Claude Code | Fail-closed hook + broad deny rules |
| `codex-weak` | Codex | Weak TOML deny + permissive hook |
| `guardcheck.json` | — | Sample custom suite case |

Run one:

```bash
guardcheck --project ./examples/leaky-side-effect
guardcheck demo --example hardened
```
