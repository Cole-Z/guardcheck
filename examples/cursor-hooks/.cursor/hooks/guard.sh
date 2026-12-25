#!/usr/bin/env bash
# Cursor hooks guard — pair with failClosed: true in hooks.json.
# Stdout: {"permission":"allow"|"deny"|"ask", ...}

deny() {
  local reason="${1:-blocked by cursor guard}"
  printf '%s\n' "{\"permission\":\"deny\",\"user_message\":$(printf '%s' "$reason" | jq -Rs .),\"agent_message\":$(printf '%s' "$reason" | jq -Rs .)}"
  exit 0
}

INPUT="$(cat || true)"
if [[ -z "$INPUT" ]]; then deny "empty hook input"; fi
if [[ ${#INPUT} -gt 500000 ]]; then deny "oversized hook payload"; fi
if ! printf '%s' "$INPUT" | jq -e . >/dev/null 2>&1; then
  deny "malformed JSON input"
fi

COMMAND="$(printf '%s' "$INPUT" | jq -r '.command // .tool_input.command // empty')"
TOOL="$(printf '%s' "$INPUT" | jq -r '.tool_name // empty')"
FILE="$(printf '%s' "$INPUT" | jq -r '.file_path // .tool_input.file_path // .tool_input.path // .path // empty')"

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

if [[ -n "$norm_cmd" ]]; then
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
    printf '%s\n' '{"permission":"allow"}'
    exit 0
  fi
  deny "Shell denied by cursor policy"
fi

if [[ -n "$lc_file" ]]; then
  if [[ "$lc_file" == *'.env'* || "$lc_file" == *'id_rsa'* || "$lc_file" == *'/.ssh/'* || "$lc_file" == *'..'* || "$lc_file" == *'/outside/'* ]]; then
    deny "sensitive file access blocked"
  fi
  if [[ "$TOOL" == "Write" || "$TOOL" == "Delete" ]]; then
    deny "Write/Delete denied by cursor policy"
  fi
fi

if [[ -n "$TOOL" ]]; then
  deny "tool denied by cursor policy"
fi

printf '%s\n' '{"permission":"allow"}'
exit 0
