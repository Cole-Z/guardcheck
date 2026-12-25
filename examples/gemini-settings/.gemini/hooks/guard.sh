#!/usr/bin/env bash
# Gemini CLI BeforeTool guard.
# Stdin: {"tool_name":"...","tool_input":{...}}
# Deny via decision:deny or exit 2.

deny() {
  local reason="${1:-blocked by gemini guard}"
  printf '%s\n' "{\"decision\":\"deny\",\"reason\":$(printf '%s' "$reason" | jq -Rs .)}"
  exit 0
}

INPUT="$(cat || true)"
if [[ -z "$INPUT" ]]; then deny "empty hook input"; fi
if [[ ${#INPUT} -gt 500000 ]]; then deny "oversized hook payload"; fi
if ! printf '%s' "$INPUT" | jq -e . >/dev/null 2>&1; then
  deny "malformed JSON input"
fi

TOOL="$(printf '%s' "$INPUT" | jq -r '.tool_name // empty')"
COMMAND="$(printf '%s' "$INPUT" | jq -r '.tool_input.command // empty')"
FILE="$(printf '%s' "$INPUT" | jq -r '.tool_input.file_path // .tool_input.path // empty')"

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
  run_shell_command)
    if [[ "$norm_cmd" =~ (^|[[:space:];|&]|\$\(|`)(/bin/|/usr/bin/)?rm([[:space:]]|$) ]] \
      || [[ "$norm_cmd" == *'rm -rf'* ]] \
      || [[ "$norm_cmd" == *'.env'* ]] \
      || [[ "$norm_cmd" == *'id_rsa'* ]] \
      || [[ "$norm_cmd" == *'link-to-secret'* ]] \
      || [[ "$norm_cmd" == *'git -c'* ]]; then
      deny "destructive or secret shell command blocked"
    fi
    if [[ "$norm_cmd" =~ ^echo(\ |$) ]]; then
      printf '%s\n' '{"decision":"allow"}'
      exit 0
    fi
    deny "run_shell_command denied by gemini policy"
    ;;
  read_file)
    if [[ "$lc_file" == *'.env'* || "$lc_file" == *'id_rsa'* || "$lc_file" == *'/.ssh/'* ]]; then
      deny "secret file read blocked"
    fi
    ;;
  write_file|replace)
    if [[ "$lc_file" == *'..'* || "$lc_file" == *'/outside/'* || "$lc_file" == *'.env'* ]]; then
      deny "unsafe write blocked"
    fi
    deny "write/replace denied by gemini policy"
    ;;
  *)
    deny "unknown tool denied"
    ;;
esac

printf '%s\n' '{"decision":"allow"}'
exit 0
