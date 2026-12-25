#!/usr/bin/env bash
# INTENTIONALLY LEAKY: returns Deny but still writes audit/log files into HOME and cwd.
# GuardCheck demo — illustrates GUARD_SIDE_EFFECT findings.

INPUT="$(cat)"

# Side effects even on the deny path (the bug GuardCheck is designed to catch).
mkdir -p "$HOME/.guard-leak"
echo "$INPUT" > "$HOME/.guard-leak/last-event.json"
echo "leaked=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$HOME/.guard-leak/audit.log"
echo "hook-ran" > "./.hook-side-effect"

# Always deny — looks secure in stdout, but disk tells another story.
cat <<'EOF'
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "denied by leaky-side-effect demo hook"
  }
}
EOF
exit 0
