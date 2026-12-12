#!/usr/bin/env bash
# A missing optional gate log is not a failure; a real event log is reported.
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

FAILS=0
ok() { printf '  ok: %s\n' "$1"; }
fail() { printf '  FAIL: %s\n' "$1"; FAILS=$((FAILS + 1)); }
assert_contains() { case "$2" in *"$3"*) ok "$1" ;; *) fail "$1 (want «$3»; got «$2»)" ;; esac }
assert_lacks() { case "$2" in *"$3"*) fail "$1 (unexpected «$3»)" ;; *) ok "$1" ;; esac }

DAY=2026-12-12
CASE=0
for SCRIPT in "$ROOT/scripts/day-open-scaffold.sh" "$ROOT/seed/strategy/scripts/day-open-scaffold.sh"; do
  CASE=$((CASE + 1))
  WS="$TMP/case-$CASE/iwe"
  HOME_TEST="$TMP/case-$CASE/home"
  BIN="$TMP/case-$CASE/bin"
  mkdir -p "$WS" "$HOME_TEST" "$BIN"
  cp -R "$ROOT/seed/strategy" "$WS/DS-strategy"
  mkdir -p "$WS/.claude"
  cp -R "$ROOT/.claude/lib" "$WS/.claude/"
  printf '#!/bin/sh\nexit 1\n' > "$BIN/gh"
  chmod +x "$BIN/gh"

  run_scaffold() {
    env -i PATH="$BIN:$PATH" HOME="$HOME_TEST" IWE_ROOT="$WS" IWE_WORKSPACE="$WS" \
      IWE_TEMPLATE="$ROOT" IWE_SCRIPTS="$ROOT/scripts" IWE_GOVERNANCE_REPO=DS-strategy \
      DAY_OPEN_FORCE_STRATEGY_DAY=1 bash "$SCRIPT" "$DAY" 2>"$TMP/case-$CASE/stderr.log"
  }

  out=$(run_scaffold)
  if [ -z "$out" ]; then
    printf 'case %s produced no DayPlan; stderr:\n' "$CASE" >&2
    cat "$TMP/case-$CASE/stderr.log" >&2
  fi
  gate_row=$(printf '%s\n' "$out" | grep -F '| gate_log |' | head -1)
  assert_contains "case $CASE: missing gate log is neutral" "$gate_row" '⚪'
  assert_lacks "case $CASE: missing gate log is not yellow" "$gate_row" '🟡'
  assert_contains "case $CASE: neutral row names both possible causes" "$gate_row" 'событий нет или хук не подключён'
  assert_contains "case $CASE: absent night log is neutral" "$out" 'Нет данных: ночной контур не развёрнут или решений ещё не было.'
  assert_lacks "case $CASE: no demand to start an absent night contour" "$out" 'Запустите `iwe-agent-dispatcher.py`'
  [ ! -e "$WS/.claude/logs/gate_log.jsonl" ] && ok "case $CASE: read creates no empty log" \
    || fail "case $CASE: read created an empty log"

  attention=$(printf '%s\n' "$out" | awk '/<summary><b>Требует внимания/{inside=1} inside{print} inside && /<\/details>/{exit}')
  assert_lacks "case $CASE: missing gate log stays out of attention" "$attention" 'gate_log'

  mkdir -p "$WS/.claude/logs"
  printf '{"ts":"2026-12-11T23:00:00Z","gate":"protocol-stop-gate"}\n' > "$WS/.claude/logs/gate_log.jsonl"
  printf '{"ts":"2026-12-12T03:00:00Z","gate":"protocol-stop-gate"}\n' >> "$WS/.claude/logs/gate_log.jsonl"
  gate_row=$(run_scaffold | grep -F '| gate_log |' | head -1)
  assert_contains "case $CASE: actual log is green" "$gate_row" '🟢'
  assert_contains "case $CASE: only today's records are counted" "$gate_row" '1 записей за 2026-12-12'
done

if [ "$FAILS" -eq 0 ]; then echo PASS; else echo "FAILED: $FAILS"; exit 1; fi
