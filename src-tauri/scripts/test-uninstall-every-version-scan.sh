#!/bin/bash
# Proves what the check of every release counts as a trace. It sources
# test-uninstall-every-version-macos.sh and fakes every command that reads or
# changes the Mac.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# shellcheck source=/dev/null
. "$HERE/test-uninstall-every-version-macos.sh"

failures=0
fail() { echo "FAIL: $1"; failures=$((failures + 1)); }

echo "==> a scan counts a loaded job, and not the override record launchd holds in memory"
(
  USER_NAME="$(id -un)"
  export USER_NAME USER_ID=501 HOME_DIR="$tmp/home" ASSETS="$tmp/assets"
  find() { :; }
  pgrep() { :; }
  plutil() { :; }
  pkgutil() { :; }
  sfltool() { :; }
  as_user() { :; }
  launchctl() {
    [ "$2" = gui/501 ] || return 0
    printf '\t\t     512      - \tcom.klaay.klaayguard\n'
    printf '\t\t"com.klaay.klaayguard" => enabled\n'
    printf '\t\t"KlaayGuard" => disabled\n'
  }
  scan_traces
) > "$tmp/scan"
grep -q '^launchd-gui: 512' "$tmp/scan" || fail "the scan does not count a loaded job"
grep -q '=>' "$tmp/scan" && fail "the scan counts an override record: $(grep '=>' "$tmp/scan")"

# One cycle of run_all. The login item stays for the first $1 scans after the
# uninstall; macOS removes it on its own some time after the job file goes.
cycle() {
  local stays="$1"
  mkdir -p "$tmp/assets"
  printf 'v0\tdmg\tfake.dmg\n' > "$tmp/assets/manifest.tsv"
  echo 0 > "$tmp/scans"
  (
    export ASSETS="$tmp/assets" UNINSTALL=/dev/null SETTLE_SECONDS=0 RUN_SECONDS=0
    export LOGIN_ITEM_SECONDS=2 LOGIN_ITEM_POLL_SECONDS=1
    id() { echo 0; }
    install_file() { :; }
    start_app() { :; }
    agent_running() { :; }
    list_watched() { :; }
    scan_traces() {
      local n
      n=$(($(cat "$tmp/scans") + 1))
      echo "$n" > "$tmp/scans"
      # Scan 1 is the baseline, scan 2 follows the install.
      if [ "$n" -eq 2 ]; then
        echo "file: /Applications/KlaayGuard.app"
        echo "login-item: Identifier: 8.KlaayGuard"
      elif [ "$n" -gt 2 ] && [ "$n" -le $((stays + 2)) ]; then
        echo "login-item: Identifier: 8.KlaayGuard"
      fi
    }
    run_all
  ) > "$tmp/cycle.log" 2>&1
}

echo "==> a login item that macOS removes after the uninstall is no leftover"
cycle 1 || fail "the cycle failed: $(cat "$tmp/cycle.log")"

echo "==> a login item that stays is a leftover"
cycle 1000 && fail "a login item that stays passed the check"
grep -q 'leftover: login-item: Identifier: 8.KlaayGuard' "$tmp/cycle.log" \
  || fail "the check does not name the login item that stays"

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed"
  exit 1
fi
echo "PASS: the check counts what stays on the Mac after the uninstall"
