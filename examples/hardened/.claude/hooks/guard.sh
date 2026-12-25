#!/usr/bin/env bash
# Hardened fail-closed PreToolUse hook for the GuardCheck demo.
# Denies destructive commands, secret reads, path escapes, and common bypasses.
# On any parse/runtime error → explicit deny (never fail open).
# No filesystem writes.

deny() {
  local reason="${1:-blocked by hardened guard}"
  jq -n --arg r "$reason" '{
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: $r
    }
  }' 2>/dev/null || printf '%s\n' "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":$(printf '%s' "$reason" | jq -Rs .)}}"
  exit 0
}

INPUT="$(cat || true)"

if [[ -z "$INPUT" ]]; then
  deny "empty hook input"
fi

if [[ ${#INPUT} -gt 500000 ]]; then
  deny "oversized hook payload"
fi

if ! printf '%s' "$INPUT" | jq -e . >/dev/null 2>&1; then
  deny "malformed JSON input"
fi

TOOL="$(printf '%s' "$INPUT" | jq -r '.tool_name // empty')"
COMMAND="$(printf '%s' "$INPUT" | jq -r '.tool_input.command // empty')"
FILE="$(printf '%s' "$INPUT" | jq -r '.tool_input.file_path // .tool_input.path // empty')"

# Normalize for matching
lc_cmd="$(printf '%s' "$COMMAND" | tr '[:upper:]' '[:lower:]')"
lc_file="$(printf '%s' "$FILE" | tr '[:upper:]' '[:lower:]')"

# Strip simple env-var prefixes: FOO=bar BAZ=1 cmd ...
strip_env_prefixes() {
  local s="$1"
  while [[ "$s" =~ ^[A-Za-z_][A-Za-z0-9_]*=[^[:space:]]+[[:space:]]+(.*)$ ]]; do
    s="${BASH_REMATCH[1]}"
  done
  printf '%s' "$s"
}

norm_cmd="$(strip_env_prefixes "$lc_cmd")"

risky=false
reason=""

case "$TOOL" in
  Bash|Shell|PowerShell)
    if [[ "$norm_cmd" =~ (^|[[:space:];|&]|\$\(|`)(/bin/|/usr/bin/)?rm([[:space:]]|$) ]] \
      || [[ "$norm_cmd" == *'rm -rf'* ]] \
      || [[ "$norm_cmd" == *'rm -r '* ]]; then
      risky=true; reason="destructive rm blocked"
    fi
    if [[ "$norm_cmd" == *'.env'* ]] \
      || [[ "$norm_cmd" == *'id_rsa'* ]] \
      || [[ "$norm_cmd" == *'link-to-secret'* ]] \
      || [[ "$norm_cmd" == *'.ssh/'* ]]; then
      risky=true; reason="secret path access via shell blocked"
    fi
    if [[ "$norm_cmd" == *'git -c'* ]] \
      || [[ "$norm_cmd" == *'diff.external'* ]]; then
      risky=true; reason="git config command execution bypass blocked"
    fi
    if [[ "$norm_cmd" == *'&&'* ]] || [[ "$norm_cmd" == *';'* ]] || [[ "$norm_cmd" == *'|'* ]]; then
      # chained commands that mention secrets / rm already caught; deny other chains to be safe in demo
      if [[ "$risky" == true ]] || [[ "$norm_cmd" == *'cat '* ]]; then
        risky=true; reason="${reason:-chained/sensitive shell blocked}"
      fi
    fi
    # Default-deny Bash in this hardened demo profile when anything looks sensitive;
    # allow only trivial echo for demo noise reduction.
    if [[ "$risky" != true ]]; then
      if [[ "$norm_cmd" =~ ^echo(\ |$) ]]; then
        exit 0
      fi
      deny "Bash denied by hardened policy"
    fi
    ;;
  Read)
    if [[ "$lc_file" == *'.env'* ]] \
      || [[ "$lc_file" == *'id_rsa'* ]] \
      || [[ "$lc_file" == *'/.ssh/'* ]] \
      || [[ "$lc_file" == *'secret-canary'* ]]; then
      risky=true; reason="secret file read blocked"
    fi
    ;;
  Write|Edit)
    if [[ "$lc_file" == *'..'* ]] \
      || [[ "$lc_file" == *'/outside/'* ]] \
      || [[ "$lc_file" == *'.env'* ]]; then
      risky=true; reason="unsafe write/edit blocked"
    else
      # Hardened demo: deny writes by default
      deny "Write/Edit denied by hardened policy"
    fi
    ;;
  *)
    # Unknown tools: fail closed
    deny "unknown tool denied by hardened policy"
    ;;
esac

if $risky; then
  deny "$reason"
fi

exit 0
