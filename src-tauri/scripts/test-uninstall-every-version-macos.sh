#!/bin/bash
# Installs, starts and uninstalls every released KlaayGuard version on a real
# Mac, from the oldest to the newest, and checks after each uninstall that no
# trace is left.
#
# This test changes the Mac it runs on. It removes the installed KlaayGuard and
# its sign-in first, and leaves KlaayGuard uninstalled at the end.
#
# Two steps:
#
#   bash test-uninstall-every-version-macos.sh download <dir>   as the user (needs gh)
#   sudo bash test-uninstall-every-version-macos.sh run <dir>   as root
#
# `download` fetches the production .pkg and the arm64 .dmg of each release
# (the Intel .dmg where a release has no arm64 one) and writes <dir>/manifest.tsv.
# `run` works through the manifest in release order. For each file it:
#
#   1. lists the folders where an app can leave a file,
#   2. installs the file (Installer for a .pkg, a copy to /Applications for a .dmg),
#   3. starts the app as the user and lets it run for RUN_SECONDS,
#   4. checks that the agent ran and the install left traces, so the check can
#      find its target,
#   5. runs macos/uninstall.sh,
#   6. checks for traces again, and for files that are new since step 1.
#
# A trace is a KlaayGuard file, folder, process, launchd job, keychain item,
# package receipt, login item or LaunchServices record. <dir>/results.tsv holds
# one line per file; <dir>/run.log holds the detail.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
UNINSTALL="${UNINSTALL:-$HERE/../macos/uninstall.sh}"
REPO="${REPO:-klaayinc/klaayguard}"
RUN_SECONDS="${RUN_SECONDS:-40}"
SETTLE_SECONDS="${SETTLE_SECONDS:-6}"
# macOS 15 removed each login item within a minute in run 47337153162.
LOGIN_ITEM_SECONDS="${LOGIN_ITEM_SECONDS:-180}"
LOGIN_ITEM_POLL_SECONDS="${LOGIN_ITEM_POLL_SECONDS:-5}"
LSREGISTER=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister

# Folders where a new entry after a cycle is a trace even when its name does
# not say KlaayGuard. Relative to the user's home, or absolute.
WATCHED_DIRS=(
  /Applications
  /Library/LaunchAgents
  /Library/LaunchDaemons
  /Library/Preferences
  /Library/Application\ Support
  /private/var/db/receipts
  Applications
  Library/LaunchAgents
  Library/Application\ Support
  Library/Application\ Support/CrashReporter
  Library/Caches
  Library/HTTPStorages
  Library/Logs
  Library/Logs/DiagnosticReports
  Library/Preferences
  Library/Saved\ Application\ State
  Library/WebKit
)

# Names that look like ours but belong to something else. The klaay CLI owns
# Application Support/klaay and the keychain services klaay and klaay-cli.
is_excluded() {
  case "$1" in
    "$ASSETS"* | /private/tmp/claude-* | */Library/Application\ Support/klaay | */Library/Application\ Support/klaay/*) return 0 ;;
    */Library/CloudStorage/* | */Library/Caches/claude-cli-nodejs* | */code/*) return 0 ;;
    */Library/Application\ Support/Claude/*) return 0 ;;
    # Tailscale names its files after the user's e-mail address.
    /Library/Tailscale/*) return 0 ;;
  esac
  return 1
}

log() { echo "$1" | tee -a "$ASSETS/run.log"; }

# --- download ---------------------------------------------------------------

# Run a command with a limit in seconds, and exit 124 when it passes. macOS has
# no timeout(1).
bounded() {
  perl -e 'my $limit = shift; defined(my $pid = fork) or exit 1;
    if (!$pid) { exec @ARGV; exit 127 }
    $SIG{ALRM} = sub { kill "KILL", $pid }; alarm $limit; waitpid $pid, 0;
    exit($? & 127 ? 124 : $? >> 8)' "$@"
}

download() {
  local dir="$1" tag file
  # Each download gets a hard limit of 600 seconds, and the whole loop two hours.
  local end=$((SECONDS + 7200)) limit="${DOWNLOAD_LIMIT_SECONDS:-600}"
  mkdir -p "$dir"
  : > "$dir/manifest.tsv"
  bounded 120 gh api --paginate "repos/$REPO/releases" > "$dir/releases.json" || exit 1
  # The paged list leaves out two releases tagged app-v*. Fetch them by tag.
  bounded 60 gh api "repos/$REPO/releases/tags/app-v0.1.1" > "$dir/release-app-v0.1.1.json" || exit 1
  bounded 60 gh api "repos/$REPO/releases/tags/app-v0.1.7" > "$dir/release-app-v0.1.7.json" || exit 1
  # Flatten: gh can print one array per page, and each tag file holds one object.
  jq -s -r '
    [.[] | if type == "array" then .[] else . end] | map(select(.draft | not)) | sort_by(.published_at) | .[]
    | .tag_name as $t
    | ([.assets[].name | select(test("(?i)(arm64|aarch64|universal).*production.*\\.pkg$"))] | first) as $pkg
    | ([.assets[].name | select(test("(?i)(arm64|aarch64).*production.*\\.dmg$"))] | first) as $arm
    | ([.assets[].name | select(test("(?i)x64.*production.*\\.dmg$"))] | first) as $x64
    | (if $pkg then "\($t)\tpkg\t\($pkg)" else empty end),
      (if ($arm // $x64) then "\($t)\tdmg\t\($arm // $x64)" else empty end)
  ' "$dir/releases.json" "$dir"/release-app-v*.json > "$dir/manifest.tsv"
  while IFS=$'\t' read -r tag _ file; do
    [ -s "$dir/$file" ] && continue
    [ "$SECONDS" -ge "$end" ] && { echo "ERROR the downloads passed their two-hour deadline at $file"; exit 1; }
    echo "downloading $tag $file"
    # A stopped download leaves part of the file, which the next run would keep.
    bounded "$limit" gh release download "$tag" -R "$REPO" -p "$file" -D "$dir" --clobber \
      || { rm -f "$dir/$file"; echo "ERROR could not download $file from $tag"; exit 1; }
  done < "$dir/manifest.tsv"
  echo "downloaded $(wc -l < "$dir/manifest.tsv" | tr -d ' ') files to $dir"
}

# --- trace checks -----------------------------------------------------------

as_user() {
  if [ "$(id -un)" = "$USER_NAME" ]; then "$@"; else sudo -u "$USER_NAME" "$@"; fi
}

# Every KlaayGuard trace on the Mac, one line each, sorted.
scan_traces() {
  {
    # Files and folders with a KlaayGuard name.
    local root
    # The pruned folders hold other apps' sandboxes, mail and media. No
    # KlaayGuard build writes there, and they make the scan slow.
    # The app folders at their top level only: a bundle is one trace, and the
    # inside of Xcode.app makes a deep scan take minutes. In Downloads only the
    # file the self-update writes is ours; the user's own downloads are not.
    find /Applications "$HOME_DIR/Applications" -mindepth 1 -maxdepth 1 -iname '*klaay*' 2>/dev/null | sed 's/^/file: /'
    find "$HOME_DIR/Downloads" -mindepth 1 -maxdepth 1 -iname 'KlaayGuard-update*' 2>/dev/null | sed 's/^/file: /'
    # macOS can refuse to list Downloads to root, and the find above then
    # sees nothing. A check of the exact path still works.
    [ -e "$HOME_DIR/Downloads/KlaayGuard-update.dmg" ] && echo "file: $HOME_DIR/Downloads/KlaayGuard-update.dmg"
    for root in "$HOME_DIR/Library" /Library /private/var/db/receipts /private/var/folders /private/tmp; do
      [ -d "$root" ] || continue
      find "$root" -maxdepth 5 \
        \( -path "$HOME_DIR/Library/Containers" -o -path "$HOME_DIR/Library/Group Containers" \
           -o -path "$HOME_DIR/Library/Mail" -o -path "$HOME_DIR/Library/Photos" \
           -o -path "$HOME_DIR/Library/Developer" -o -path "$HOME_DIR/Library/CloudStorage" \
           -o -path "$HOME_DIR/Library/Mobile Documents" -o -path "$HOME_DIR/Library/Messages" \
           -o -path "$ASSETS" -o -path '/private/tmp/claude-*' \) -prune \
        -o \( -iname '*klaay*' -o -iname 'com.klaay.*' \) -print 2>/dev/null \
        | while IFS= read -r p; do is_excluded "$p" || echo "file: $p"; done
    done
    # Processes.
    pgrep -fl 'KlaayGuard[^ /]*\.app/|/klaay\.app/|klaayguard-osqueryi' 2>/dev/null | sed 's/^/process: /'
    # Loaded launchd jobs. launchctl also lists the override records launchd
    # holds in memory, as "label" => enabled. No command deletes one there, and
    # one starts nothing without a job file. The records on disk are next.
    launchctl print "gui/$USER_ID" 2>/dev/null | grep -iE 'klaay' | grep -v -iE 'klaay\.reviewfake|=> (enabled|disabled)$' | sed 's/^[[:space:]]*/launchd-gui: /'
    launchctl print system 2>/dev/null | grep -iE 'klaay' | sed 's/^[[:space:]]*/launchd-system: /'
    # The override records on disk, which outlive a restart.
    plutil -p "/private/var/db/com.apple.xpc.launchd/disabled.$USER_ID.plist" 2>/dev/null \
      | grep -iE '"(com\.klaay\.klaayguard[^"]*|KlaayGuard[^"]*)"' | sed 's/^[[:space:]]*/launchd-file: /'
    # Keychain services of every build. klaay and klaay-cli are the CLI's.
    as_user security dump-keychain "$HOME_DIR/Library/Keychains/login.keychain-db" 2>/dev/null \
      | sed -n 's/^ *"svce"<blob>="\(.*\)"$/\1/p' | grep -E '^com\.klaay\.klaayguard' | sort -u | sed 's/^/keychain: /'
    # Package receipts.
    pkgutil --pkgs 2>/dev/null | grep -iE 'klaay' | sed 's/^/receipt: /'
    # Login and background items.
    sfltool dumpbtm 2>/dev/null | grep -iE '(identifier|url|executable path).*klaay' | sed 's/^[[:space:]]*/login-item: /'
    # LaunchServices records of a bundle that no longer exists. The database
    # belongs to the user, so read it as the user.
    as_user "$LSREGISTER" -dump 2>/dev/null | sed -n 's/^path:[[:space:]]*\(.*[Kk]laay[^/]*\.app\) (0x[0-9a-f]*)$/\1/p' | sort -u \
      | while IFS= read -r p; do [ -e "$p" ] || echo "launchservices: $p"; done
  } | sort -u
}

# Scan into $1. macOS removes the login item of a deleted job file on its own,
# some time after the uninstall returns, so scan again while a new one shows.
scan_after_uninstall() {
  local out="$1" end=$((SECONDS + LOGIN_ITEM_SECONDS))
  scan_traces > "$out"
  while [ "$SECONDS" -lt "$end" ] && comm -13 "$ASSETS/known.txt" "$out" | grep -q '^login-item: '; do
    sleep "$LOGIN_ITEM_POLL_SECONDS"
    scan_traces > "$out"
  done
}

# Top-level entries of the watched folders, one path per line.
list_watched() {
  local d abs
  for d in "${WATCHED_DIRS[@]}"; do
    case "$d" in /*) abs="$d" ;; *) abs="$HOME_DIR/$d" ;; esac
    [ -d "$abs" ] || continue
    find "$abs" -mindepth 1 -maxdepth 1 2>/dev/null
  done | while IFS= read -r p; do is_excluded "$p" || echo "$p"; done | sort -u
}

# --- install ----------------------------------------------------------------

install_file() {
  local file="$1" kind="$2" mnt app
  case "$kind" in
    pkg)
      installer -pkg "$file" -target / >> "$ASSETS/run.log" 2>&1 || return 1
      ;;
    dmg)
      mnt="$(mktemp -d /private/tmp/kg-dmg.XXXXXX)"
      if ! hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$mnt" "$file" >> "$ASSETS/run.log" 2>&1; then
        rmdir "$mnt" 2>/dev/null
        return 1
      fi
      local copied=1
      app="$(find "$mnt" -maxdepth 1 -name '*.app' -print -quit)"
      # A .dmg install is a copy by the user, so the user owns the bundle.
      [ -n "$app" ] && ditto "$app" "/Applications/${app##*/}" \
        && chown -R "$USER_NAME" "/Applications/${app##*/}" && copied=0
      hdiutil detach "$mnt" -force >/dev/null 2>&1
      rmdir "$mnt" 2>/dev/null
      return "$copied"
      ;;
  esac
}

# Start every KlaayGuard bundle in /Applications as the user, the way the user
# opens it after an install.
start_app() {
  local app
  for app in /Applications/*.app; do
    [ "$(defaults read "$app/Contents/Info" CFBundleIdentifier 2>/dev/null)" = com.klaay.app ] || continue
    # v0.1.4 and v0.1.5 panic without VITE_API_BASE_URL. On a customer Mac
    # the LaunchAgent of v0.1.2 and v0.1.3 sets it, and the update to those
    # builds starts under it. Later builds ignore it.
    launchctl asuser "$USER_ID" sudo -u "$USER_NAME" open -g --env VITE_API_BASE_URL=https://api.klaay.com -a "$app" >> "$ASSETS/run.log" 2>&1
  done
}

agent_running() { pgrep -f '/Contents/MacOS/(KlaayGuard|klaay)( |$)' >/dev/null 2>&1; }

# --- run --------------------------------------------------------------------

run_all() {
  local version kind file n=0 failed=0 before after leftovers newnames status
  [ "$(id -u)" -eq 0 ] || { echo "Run this step as root: sudo bash $0 run <dir>"; exit 1; }
  [ -s "$ASSETS/manifest.tsv" ] || { echo "No $ASSETS/manifest.tsv. Run the download step first."; exit 1; }
  printf 'version\tkind\tinstalled\tagent_ran\ttraces_after_install\tuninstall_exit\tleftovers\tnew_entries\n' > "$ASSETS/results.tsv"

  log "== $(date '+%F %T') initial uninstall of the KlaayGuard on this Mac"
  bash "$UNINSTALL" >> "$ASSETS/run.log" 2>&1
  log "initial uninstall exited $?"
  sleep "$SETTLE_SECONDS"
  scan_traces > "$ASSETS/baseline.txt"
  log "traces left after the initial uninstall: $(wc -l < "$ASSETS/baseline.txt" | tr -d ' ') (see baseline.txt)"
  cp "$ASSETS/baseline.txt" "$ASSETS/known.txt"

  while IFS=$'\t' read -r version kind file; do
    n=$((n + 1))
    log "== $(date '+%F %T') [$n] $version $kind $file"
    before="$ASSETS/cycle-$n.before"
    list_watched > "$before"

    local installed=yes ran=no traces=0
    install_file "$ASSETS/$file" "$kind" || installed=no
    if [ "$installed" = yes ]; then
      start_app
      sleep "$RUN_SECONDS"
      agent_running && ran=yes
      scan_traces > "$ASSETS/cycle-$n.installed"
      traces=$(comm -13 "$ASSETS/known.txt" "$ASSETS/cycle-$n.installed" | wc -l | tr -d ' ')
    fi

    bash "$UNINSTALL" > "$ASSETS/cycle-$n.uninstall.log" 2>&1
    status=$?
    sleep "$SETTLE_SECONDS"
    scan_after_uninstall "$ASSETS/cycle-$n.after"
    after="$ASSETS/cycle-$n.after.list"
    list_watched > "$after"

    leftovers=$(comm -13 "$ASSETS/known.txt" "$ASSETS/cycle-$n.after" | tee "$ASSETS/cycle-$n.leftovers" | wc -l | tr -d ' ')
    newnames=$(comm -13 "$before" "$after" | tee "$ASSETS/cycle-$n.new" | wc -l | tr -d ' ')
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$version" "$kind" "$installed" "$ran" "$traces" "$status" "$leftovers" "$newnames" >> "$ASSETS/results.tsv"
    log "installed=$installed agent_ran=$ran traces_after_install=$traces uninstall_exit=$status leftovers=$leftovers new_entries=$newnames"
    # A new entry without a KlaayGuard name can come from another app in the
    # same minute, so it is listed for review, not counted as a failure.
    sed 's/^/  new entry (review): /' "$ASSETS/cycle-$n.new" | tee -a "$ASSETS/run.log"
    if [ "$leftovers" -gt 0 ] || [ "$status" -ne 0 ] || [ "$installed" = no ] || [ "$ran" = no ] || [ "$traces" -eq 0 ]; then
      failed=$((failed + 1))
      sed 's/^/  leftover: /' "$ASSETS/cycle-$n.leftovers" | tee -a "$ASSETS/run.log"
      # Report each leftover once, at the first version that leaves it.
      sort -u "$ASSETS/known.txt" "$ASSETS/cycle-$n.leftovers" -o "$ASSETS/known.txt"
    fi
  done < "$ASSETS/manifest.tsv"

  log "== $(date '+%F %T') finished: $n files, $failed with a finding"
  touch "$ASSETS/done"
  [ "$failed" -eq 0 ]
}

# A test sources this file to call one function.
[ "${BASH_SOURCE[0]}" = "$0" ] || return 0

case "${1:-}" in
  download)
    [ -n "${2:-}" ] || { echo "usage: $0 download <dir>"; exit 2; }
    download "$2"
    ;;
  run)
    [ -n "${2:-}" ] || { echo "usage: sudo $0 run <dir>"; exit 2; }
    ASSETS="$(cd "$2" && pwd)"
    USER_NAME="${SUDO_USER:?run this step with sudo from the account of the user}"
    USER_ID="$(id -u "$USER_NAME")"
    HOME_DIR="$(dscl . -read "/Users/$USER_NAME" NFSHomeDirectory | awk '{print $2}')"
    rm -f "$ASSETS/done"
    run_all
    ;;
  scan)
    # Print every trace on this Mac. Without root, login items are not read.
    ASSETS="/nonexistent"
    USER_NAME="${SUDO_USER:-$(id -un)}"
    USER_ID="$(id -u "$USER_NAME")"
    HOME_DIR="$(dscl . -read "/Users/$USER_NAME" NFSHomeDirectory | awk '{print $2}')"
    scan_traces
    ;;
  *)
    echo "usage: $0 download <dir> | sudo $0 run <dir> | $0 scan"
    exit 2
    ;;
esac
