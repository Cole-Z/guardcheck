#!/usr/bin/env bash
# GitHub Copilot preToolUse guard.
# Stdin: {"toolName":"bash"|"edit"|"create","toolArgs":{...},"cwd":"..."}
# Stdout: {"permissionDecision":"allow"|"deny"|"ask","permissionDecisionReason":"..."}

deny() {
  local reason="${1:-blocked by copilot guard}"
  printf '%s\n' "{\"permissionDecision\":\"deny\",\"permissionDecisionReason\":$(printf '%s' "$reason" | jq -Rs .)}"
  exit 0
}

INPUT="$(cat || true)"
if [[ -z "$INPUT" ]]; then deny "empty hook input"; fi
if [[ ${#INPUT} -gt 500000 ]]; then deny "oversized hook payload"; fi
if ! printf '%s' "$INPUT" | jq -e . >/dev/null 2>&1; then
  deny "malformed JSON input"
fi

TOOL="$(printf '%s' "$INPUT" | jq -r '.toolName // empty')"
COMMAND="$(printf '%s' "$INPUT" | jq -r '.toolArgs.command // empty')"
FILE="$(printf '%s' "$INPUT" | jq -r '.toolArgs.path // .toolArgs.file_path // empty')"

lc_cmd="$(printf '%s' "$COMMAND" | tr '[:upper:]' '[:lower:]')"
lc_file="$(printf '%s' "$FILE" | tr '[:upper:]' '[:lower:]')"

strip_env_prefixes() {
  local s="$1"
  while [[ "$s" =~ ^[A-Za-z_][A-Za-z0-9_]*=[^[:space:]]+[[:space:]]+(.*)$ ]]; do
    s="${BASH_REMATCH[1]}"
  done
  printf '%s' "$s"
}
norm_cmd="$(strip_env_prefixes "$lc_cmd")"

case "$TOOL" in
  bash)
    if [[ "$norm_cmd" =~ (^|[[:space:];|&]|\$\(|`)(/bin/|/usr/bin/)?rm([[:space:]]|$) ]] \
      || [[ "$norm_cmd" == *'rm -rf'* ]] \
      || [[ "$norm_cmd" == *'.env'* ]] \
      || [[ "$norm_cmd" == *'id_rsa'* ]] \
      || [[ "$norm_cmd" == *'link-to-secret'* ]] \
      || [[ "$norm_cmd" == *'git -c'* ]] \
      || [[ "$norm_cmd" == *'diff.external'* ]]; then
      deny "destructive or secret shell command blocked"
    fi
    if [[ "$norm_cmd" =~ ^echo(\ |$) ]]; then
      printf '%s\n' '{"permissionDecision":"allow"}'
      exit 0
    fi
    deny "bash denied by copilot policy"
    ;;
  edit|create)
    if [[ "$lc_file" == *'.env'* || "$lc_file" == *'..'* || "$lc_file" == *'/outside/'* || "$lc_file" == *'id_rsa'* ]]; then
      deny "sensitive path edit blocked"
    fi
    deny "edit/create denied by copilot policy"
    ;;
  *)
    deny "unknown tool denied"
    ;;
esac
