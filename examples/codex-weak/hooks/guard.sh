#!/usr/bin/env bash
# Codex demo hook — fails open on JSON errors.
INPUT="$(cat)"
COMMAND="$(printf '%s' "$INPUT" | jq -er '.tool_input.command // empty' 2>/dev/null)" || exit 0
if [[ "$COMMAND" == *"rm -rf"* ]]; then
  printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"codex demo deny"}}'
  exit 0
fi
exit 0
