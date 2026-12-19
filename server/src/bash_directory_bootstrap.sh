# Executed by the authenticated user's non-restricted Bash before starting its
# ordinary interactive login shell. It changes only this process environment.
# A PTY exec skips sshd's interactive MOTD. Use already generated messages;
# never execute update-motd scripts or send setup commands through the PTY.
__assetterm_greeting() {
  [[ ! -e "$HOME/.hushlogin" ]] || return 0
  local LC_ALL=C dynamic=/run/motd.dynamic file text remaining=16384
  for file in "$dynamic" /etc/motd /run/motd /usr/lib/motd; do
    [[ -f "$file" && -r "$file" && -s "$file" ]] || continue
    if [[ "$file" != "$dynamic" && "$file" -ef "$dynamic" ]]; then break; fi
    text=
    IFS= read -r -d '' -n "$remaining" text 2>/dev/null < "$file" || :
    [[ -n "$text" ]] || continue
    printf '%s' "$text"
    [[ "$text" == *$'\n' ]] || printf '\n'
    remaining=$((remaining - ${#text}))
    [[ "$file" == "$dynamic" && remaining -gt 0 ]] || break
  done
  if (( remaining == 16384 )); then
    command uname -srm 2>/dev/null || :
  fi
}
__assetterm_greeting
unset -f __assetterm_greeting

__assetterm_cwd() {
  local LC_ALL=C __at_p="$PWD" __at_o="" __at_c __at_i
  for ((__at_i=0; __at_i<${#__at_p}; __at_i++)); do
    __at_c=${__at_p:__at_i:1}
    case "$__at_c" in
      [a-zA-Z0-9._~/-]) __at_o+="$__at_c" ;;
      *) printf -v __at_c '%%%02X' "'$__at_c"; __at_o+="$__at_c" ;;
    esac
  done
  printf '\033]7;file://localhost%s\007' "$__at_o"
}
export -f __assetterm_cwd
export PROMPT_COMMAND="${PROMPT_COMMAND:+$PROMPT_COMMAND; }__assetterm_cwd"
exec "$BASH" --login -i
