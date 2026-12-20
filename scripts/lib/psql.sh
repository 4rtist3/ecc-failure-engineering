# Shared psql lookup — sourced, not executed.
#
# The same lookup used to be written three different ways (scripts/backend/smoke.sh, scripts/e2e/dapp.sh,
# scripts/doctor/doctor.sh), and two of them built an absolute path from `$(brew --prefix libpq)` even where
# brew does not exist: the prefix expands to nothing, the path becomes `/bin/psql`, and the operator is told
# "/bin/psql: No such file or directory" instead of "psql is not installed". One resolver, one message.
#
# Prints the path of a usable psql on stdout and returns 0; prints the reason on stderr and returns 127 when
# neither psql nor a Homebrew libpq is present.
lab_psql() {
  if command -v psql >/dev/null 2>&1; then
    command -v psql
    return 0
  fi
  local brew_psql=""
  if command -v brew >/dev/null 2>&1; then
    brew_psql="$(brew --prefix libpq 2>/dev/null)/bin/psql"
  fi
  if [ -n "$brew_psql" ] && [ -x "$brew_psql" ]; then
    printf '%s\n' "$brew_psql"
    return 0
  fi
  echo "psql not found: install the PostgreSQL client (apt install postgresql-client, or brew install libpq)" >&2
  return 127
}
