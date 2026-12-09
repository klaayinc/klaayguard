#!/usr/bin/env bash
# Copies the uninstall scripts into <outdir> under the fixed names that each
# release attaches. The names carry no version, so
# releases/latest/download/<name> always serves the newest script.
set -euo pipefail

outdir=${1:?usage: stage-uninstall-assets.sh <outdir>}
root="$(cd "$(dirname "$0")/../.." && pwd)"

mkdir -p "$outdir"
cp "$root/src-tauri/macos/uninstall.sh" "$outdir/KlaayGuard_uninstall_macOS.sh"
cp "$root/src-tauri/linux/uninstall.sh" "$outdir/KlaayGuard_uninstall_Linux.sh"
cp "$root/src-tauri/windows/uninstall.ps1" "$outdir/KlaayGuard_uninstall_Windows.ps1"
