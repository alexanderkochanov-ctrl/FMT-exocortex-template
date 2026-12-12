#!/usr/bin/env bash
# The newer connector token store supersedes a stale legacy refresh token.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
export HOME="$TMP/home"
mkdir -p "$HOME/.secrets" "$HOME/.config/google-calendar-mcp" "$TMP/bin"

printf 'GOOGLE_REFRESH_TOKEN=stale-refresh\nGOOGLE_CLIENT_ID=fake-client\nGOOGLE_CLIENT_SECRET=fake-secret\n' \
  > "$HOME/.secrets/google-calendar"
printf '{"personal":{"refresh_token":"fresh-refresh","access_token":"fake-access"}}\n' \
  > "$HOME/.config/google-calendar-mcp/tokens.json"
printf 'calendar_ids:\n  - primary\n' > "$TMP/config.yaml"

cat > "$TMP/bin/curl" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$CURL_CALLS"
for arg in "$@"; do
  if [[ "$arg" == *oauth2.googleapis.com/token* ]]; then
    printf '{"access_token":"fake-token"}\n'
    exit 0
  fi
done
printf '{"items":[]}\n'
SH
chmod +x "$TMP/bin/curl"
export CURL_CALLS="$TMP/curl-calls"

run_calendar() {
  local config="$TMP/config.yaml"
  if command -v cygpath >/dev/null 2>&1; then
    config=$(cygpath -m "$config")
  fi
  PATH="$TMP/bin:$PATH" PYTHONUTF8=1 PYTHONIOENCODING=utf-8 \
    bash "$ROOT/scripts/server-calendar.sh" --json 2026-12-12 "$config"
}

touch -d '2026-12-11 00:00:00' "$HOME/.secrets/google-calendar"
out=$(run_calendar || true)
if ! grep -q 'refresh_token=fresh-refresh' "$CURL_CALLS"; then
  printf 'missing fresh token in calls:\n' >&2
  cat "$CURL_CALLS" >&2
  printf 'output: %s\n' "$out" >&2
  exit 1
fi
! grep -q 'refresh_token=stale-refresh' "$CURL_CALLS"
! grep -q 'OAuth error' <<< "$out"
! grep -q '"status": "pending"' <<< "$out"
echo 'PASS: newer connector token replaces the stale legacy token'

: > "$CURL_CALLS"
touch -d '2026-12-10 00:00:00' "$HOME/.config/google-calendar-mcp/tokens.json"
touch -d '2026-12-12 00:00:00' "$HOME/.secrets/google-calendar"
out=$(run_calendar || true)
grep -q 'refresh_token=stale-refresh' "$CURL_CALLS"
! grep -q 'refresh_token=fresh-refresh' "$CURL_CALLS"
! grep -q 'OAuth error' <<< "$out"
! grep -q '"status": "pending"' <<< "$out"
echo 'PASS: older connector token does not override a newer legacy file'
