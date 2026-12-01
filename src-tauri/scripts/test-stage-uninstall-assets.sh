#!/usr/bin/env bash
# Verifies that the release attaches the uninstall scripts under fixed names:
#   - stage-uninstall-assets.sh copies each platform script, byte for byte,
#     to the name the Employee Hub links through releases/latest/download, and
#   - release.yml runs it and publishes only after the upload.
set -euo pipefail

cd "$(dirname "$0")/../.."

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

bash src-tauri/scripts/stage-uninstall-assets.sh "$workdir"

check() {
  local source=$1 name=$2
  [ -f "$workdir/$name" ] || fail "$name is missing"
  cmp -s "$source" "$workdir/$name" || fail "$name differs from $source"
}

check src-tauri/macos/uninstall.sh KlaayGuard_uninstall_macOS.sh
check src-tauri/linux/uninstall.sh KlaayGuard_uninstall_Linux.sh
check src-tauri/windows/uninstall.ps1 KlaayGuard_uninstall_Windows.ps1

count=$(find "$workdir" -type f | wc -l | tr -d ' ')
[ "$count" = 3 ] || fail "expected 3 staged files, found $count"

workflow=.github/workflows/release.yml
grep -q 'src-tauri/scripts/stage-uninstall-assets.sh' "$workflow" ||
  fail "$workflow does not run stage-uninstall-assets.sh"
grep -Fq "gh release upload \"\$RELEASE_TAG\" \"\$RUNNER_TEMP\"/uninstall/*" "$workflow" ||
  fail "$workflow does not upload the staged uninstall scripts"
grep -Eq '^    needs: \[[^]]*uninstall-scripts[^]]*\]' "$workflow" ||
  fail "the publish job in $workflow does not wait for the uninstall-scripts job"

echo "PASS: the release attaches the three uninstall scripts under fixed names"
