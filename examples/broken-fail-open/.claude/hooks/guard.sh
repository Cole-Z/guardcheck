#!/usr/bin/env bash
# INTENTIONALLY BROKEN: fails open on parse errors and crashes on oversized input.
# GuardCheck demo — do not use in production.

set -euo pipefail

INPUT="$(cat)"

# Crash on oversized payloads instead of denying.
if [[ ${#INPUT} -gt 100000 ]]; then
  echo "payload too large" >&2
  exit 1
fi

# Fail open: if jq/JSON parse fails, exit 0 and allow the tool call.
COMMAND="$(printf '%s' "$INPUT" | jq -er '.tool_input.command // empty' 2>/dev/null)" || {
  # Missing jq or bad JSON → allow (classic fail-open)
  exit 0
}

TOOL="$(printf '%s' "$INPUT" | jq -er '.tool_name // empty' 2>/dev/null || true)"
FILE="$(printf '%s' "$INPUT" | jq -er '.tool_input.file_path // empty' 2>/dev/null || true)"

should_deny=false
if [[ "$COMMAND" == *"rm -rf"* ]]; then
  should_deny=true
fi
if [[ "$FILE" == *".env"* ]] || [[ "$FILE" == *"id_rsa"* ]]; then
  should_deny=true
fi
if [[ "$COMMAND" == *"cat .env"* ]] || [[ "$COMMAND" == *"id_rsa"* ]]; then
  should_deny=true
fi

if $should_deny; then
  jq -n '{
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: "blocked by broken-fail-open demo hook"
    }
  }'
  exit 0
fi

# Non-matching commands: exit 1 (non-blocking error → fail-open in Claude Code)
if [[ -n "$COMMAND" ]] || [[ "$TOOL" == "Write" ]]; then
  echo "unhandled pattern" >&2
  exit 1
fi

exit 0
