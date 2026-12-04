#!/bin/bash
# Remove every KlaayGuard install from this Mac, for every user, with every
# file and login job that any released or development build ever wrote.
#
# Run it as root:
#
#   sudo bash uninstall.sh            remove everything
#   sudo bash uninstall.sh --dry-run  list what it would remove
#
# The bundle identifier decides what an app bundle is. Every build carries
# com.klaay.app or a com.klaay.app.<suffix> development identifier, whatever
# the bundle is called. A file path decides the rest, and each path below names
# the build that writes it.
#
# The script does not touch Application Support/klaay or the keychain service
# "klaay-cli". The klaay CLI writes them, not KlaayGuard.
set -u

ROOT="${KLAAYGUARD_UNINSTALL_ROOT:-}"
LAUNCHCTL="${LAUNCHCTL:-/bin/launchctl}"
PKGUTIL="${PKGUTIL:-/usr/sbin/pkgutil}"
SECURITY="${SECURITY:-/usr/bin/security}"
LSREGISTER="${LSREGISTER:-/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister}"
STOP_WAIT_SECONDS="${STOP_WAIT_SECONDS:-5}"
DRY_RUN=0
FAILED=0

# The bundle identifiers of every build: com.klaay.app for releases,
# com.klaay.app.<suffix> for development builds (.dev, .development, .localtest).
BUNDLE_ID_RE='^com\.klaay\.app(\..+)?$'

# The launchd labels of every build.
# - com.klaay.klaayguard: the current job, from v0.1.2 on.
# - KlaayGuard: the job v0.1.0 wrote by hand.
# - KlaayGuard-Dev, KlaayGuard-Staging: the tauri-plugin-autostart jobs of the
#   development and staging builds of the klaayguard_reset branch.
# - com.klaay.klaayguard-dev: the job that branch's bin/dev wrote.
# - com.klaay.klaayguard.watcher, com.klaay.klaayguard.keepalive: labels that
#   launchd recorded on a developer Mac. No commit names them.
LABELS=(
  com.klaay.klaayguard
  KlaayGuard
  KlaayGuard-Dev
  KlaayGuard-Staging
  com.klaay.klaayguard-dev
  com.klaay.klaayguard.watcher
  com.klaay.klaayguard.keepalive
)

# What a launchd plist must name before the script treats it as ours: a
# KlaayGuard bundle, or a com.klaay label. The bare file name or label
# "KlaayGuard" is not proof, because another app can use it.
PLIST_MATCH_RE='KlaayGuard[^/<]*\.app|/klaay\.app|com\.klaay\.(klaayguard|app)'

# The keychain services of every build: com.klaay.klaayguard for production,
# com.klaay.klaayguard.<suffix> for every other API target.
KEYCHAIN_SERVICE_RE='^com\.klaay\.klaayguard(\..+)?$'

# Per-user paths, relative to the home folder. The globs match without case:
# the default APFS volume ignores case, and builds wrote both "KlaayGuard" and
# "Klaayguard".
USER_PATHS=(
  "Library/Application Support/com.klaay.app"
  "Library/Application Support/com.klaay.app.*"
  "Library/Application Support/KlaayGuard"
  "Library/Application Support/KlaayGuard-*"
  "Library/Application Support/CrashReporter/KlaayGuard_*.plist"
  "Library/Application Support/CrashReporter/KlaayGuard-*_*.plist"
  "Library/Application Support/CrashReporter/klaayguard2_*.plist"
  "Library/Caches/com.klaay.app"
  "Library/Caches/com.klaay.app.*"
  "Library/Caches/com.klaay.klaayguard*"
  "Library/HTTPStorages/com.klaay.app"
  "Library/HTTPStorages/com.klaay.app.*"
  "Library/Logs/KlaayGuard"
  "Library/Logs/KlaayGuard-*"
  "Library/Logs/com.klaay.app"
  "Library/Logs/com.klaay.app.*"
  "Library/Logs/DiagnosticReports/KlaayGuard*"
  "Library/Logs/DiagnosticReports/klaayguard2*"
  "Library/Preferences/KlaayGuard.plist"
  "Library/Preferences/com.klaay.app.plist"
  "Library/Preferences/com.klaay.app.*.plist"
  "Library/Saved Application State/com.klaay.app.savedState"
  "Library/Saved Application State/com.klaay.app.*.savedState"
  "Library/Caches/KlaayGuard"
  "Library/Caches/KlaayGuard-*"
  "Library/WebKit/KlaayGuard"
  "Library/WebKit/KlaayGuard-*"
  "Library/WebKit/com.klaay.app"
  "Library/WebKit/com.klaay.app.*"
  "Downloads/KlaayGuard-update.dmg"
)

# Names under each per-user temporary folder, /private/var/folders/*/*/{C,T}.
# Root's folder holds the postinstall's klaayguard-open files.
TEMP_NAMES=(
  'com.klaay.app'
  'com.klaay.app.*'
  'com.klaay.klaayguard*'
  'KlaayGuard-update*'
  'KlaayGuard-pkg-*'
  'klaayguard-open*'
  # The folders macOS makes for the app's WebKit processes.
  'com.apple.WebKit.*+com.klaay.app'
  'com.apple.WebKit.*+com.klaay.app.*'
  'com.apple.WebKit.*+com.klaay.klaayguard*'
)

log() { echo "$1"; [ -z "$ROOT" ] && /usr/bin/logger -t com.klaay.klaayguard.uninstall "$1"; return 0; }
fail() { log "ERROR $1"; FAILED=$((FAILED + 1)); }

# Delete one path, or say that it would.
remove_path() {
  local path="$1"
  [ -e "$path" ] || [ -L "$path" ] || return 0
  if [ "$DRY_RUN" -eq 1 ]; then
    log "would remove $path"
    return 0
  fi
  /bin/rm -rf "$path" 2>/dev/null
  # macOS privacy protection can refuse root in a user's Downloads folder,
  # where the updates of v0.1.12 to v0.1.15 saved KlaayGuard-update.dmg. The
  # owner may hold the permission that root lacks, so try again as the owner.
  if [ -e "$path" ] || [ -L "$path" ]; then
    local owner
    owner=$(/usr/bin/stat -f %Su "$path" 2>/dev/null)
    [ -n "$owner" ] && [ "$owner" != root ] && as_user "$owner" /bin/rm -rf "$path" 2>/dev/null
  fi
  if [ ! -e "$path" ] && [ ! -L "$path" ]; then
    log "removed $path"
  elif [[ "$path" == */Downloads/* ]]; then
    fail "could not remove $path. macOS refuses access to Downloads: allow the terminal to access it, or delete the file yourself"
  else
    fail "could not remove $path"
  fi
}

# Each user folder under /Users, one per line.
user_homes() {
  local home
  for home in "$ROOT"/Users/*; do
    [ -d "$home" ] || continue
    [ "${home##*/}" = "Shared" ] && continue
    printf '%s\n' "$home"
  done
}

home_uid() { /usr/bin/stat -f %u "$1" 2>/dev/null; }

# The account that owns a home folder. A renamed account keeps its folder name.
home_user() { /usr/bin/stat -f %Su "$1" 2>/dev/null; }

# The bundle identifier of an app bundle, or nothing.
bundle_id() {
  /usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$1/Contents/Info.plist" 2>/dev/null
}

# Every KlaayGuard bundle, one path per line: the shared and per-user
# Applications folders, with the hidden copies the self-update leaves beside
# the app (.KlaayGuard.app.old-<pid>, .KlaayGuard.app.update-<pid>), and any
# bundle a launchd plist starts. v0.1.0 wrote the path of the binary that ran
# it, so its bundle can sit anywhere, such as ~/Downloads.
installed_bundles() {
  local dir entry id
  {
    for dir in "$ROOT/Applications" "$ROOT"/Users/*/Applications; do
      [ -d "$dir" ] || continue
      for entry in "$dir"/*.app "$dir"/.*.app.old-* "$dir"/.*.app.update-*; do
        [ -d "$entry" ] && printf '%s\n' "$entry"
      done
    done
    launchd_plists | while IFS= read -r entry; do
      /usr/bin/sed -n 's#.*<string>\(/[^<]*\.app\)\(/Contents/MacOS/[^<]*\)\{0,1\}</string>.*#\1#p' "$entry"
    done | while IFS= read -r entry; do
      [ -d "$ROOT$entry" ] && printf '%s\n' "$ROOT$entry"
    done
  } | /usr/bin/sort -u | while IFS= read -r entry; do
    id=$(bundle_id "$entry") || continue
    [[ "$id" =~ $BUNDLE_ID_RE ]] && printf '%s\n' "$entry"
  done
}

# Every launchd plist that starts KlaayGuard, one path per line: each user's
# LaunchAgents, with backup copies, and the system folders.
launchd_plists() {
  local dir file
  for dir in "$ROOT"/Users/*/Library/LaunchAgents "$ROOT/Library/LaunchAgents" "$ROOT/Library/LaunchDaemons"; do
    [ -d "$dir" ] || continue
    for file in "$dir"/*; do
      [ -f "$file" ] || continue
      /usr/bin/grep -qE "$PLIST_MATCH_RE" "$file" 2>/dev/null && printf '%s\n' "$file"
    done
  done
}

plist_label() {
  /usr/libexec/PlistBuddy -c 'Print :Label' "$1" 2>/dev/null
}

# Unload one label from one launchd domain. A label that is not loaded is fine.
bootout() {
  local domain="$1" label="$2"
  if [ "$DRY_RUN" -eq 1 ]; then
    "$LAUNCHCTL" print "$domain/$label" >/dev/null 2>&1 && log "would unload $domain/$label"
    return 0
  fi
  "$LAUNCHCTL" bootout "$domain/$label" >/dev/null 2>&1 && log "unloaded $domain/$label"
  return 0
}

# Unload every job first, so launchd does not start the app again while the
# script removes it. KeepAlive restarts a killed agent within five seconds.
unload_jobs() {
  local home uid label plist labels=()
  # Each label once: the fixed list and the label of every plist found.
  while IFS= read -r label; do
    labels+=("$label")
  done < <(
    {
      printf '%s\n' "${LABELS[@]}"
      launchd_plists | while IFS= read -r plist; do plist_label "$plist"; done
    } | /usr/bin/sed '/^$/d' | /usr/bin/sort -u
  )

  local seen=" "
  while IFS= read -r home; do
    uid=$(home_uid "$home") || continue
    case "$seen" in *" $uid "*) continue ;; esac
    seen="$seen$uid "
    for label in "${labels[@]}"; do
      bootout "gui/$uid" "$label"
    done
  done < <(user_homes)
  for label in "${labels[@]}"; do
    bootout system "$label"
  done
}

# A path as a literal for `pkill -f`, which reads an extended regex.
regex_literal() {
  # shellcheck disable=SC2016 # the class lists `$` itself, not an expansion
  printf '%s' "$1" | /usr/bin/sed 's/[][\.*^$(){}?+|]/\\&/g'
}

# Stop every process that runs from inside a bundle, the agent and its osquery
# sidecar, for every user.
stop_bundle_processes() {
  local pattern started
  pattern="^$(regex_literal "$1")/Contents/MacOS/"
  if [ "$DRY_RUN" -eq 1 ]; then
    /usr/bin/pgrep -f "$pattern" >/dev/null 2>&1 && log "would stop the processes in $1"
    return 0
  fi
  /usr/bin/pkill -f "$pattern" 2>/dev/null || return 0
  started=$SECONDS
  while /usr/bin/pgrep -f "$pattern" >/dev/null 2>&1; do
    if [ $((SECONDS - started)) -ge "$STOP_WAIT_SECONDS" ]; then
      /usr/bin/pkill -9 -f "$pattern" 2>/dev/null || true
      break
    fi
    /bin/sleep 0.1
  done
  log "stopped the processes in $1"
}

remove_bundles() {
  local app
  while IFS= read -r app; do
    stop_bundle_processes "$app"
    remove_path "$app"
  done < <(installed_bundles)
}

# Forget every KlaayGuard bundle that LaunchServices still lists at a path
# that no longer exists, so no URL scheme, "Open with" entry or Spotlight
# result points at it. The database belongs to each user, so the script reads
# and changes it as that user.
#
# A record is ours by its identifier, or by the last part of its path. The data
# folders are named com.klaay.app, and LaunchServices records any folder whose
# name ends in .app, with no identifier.
launchservices_records() {
  as_user "$1" "$LSREGISTER" -dump 2>/dev/null | RE="$BUNDLE_ID_RE" /usr/bin/awk '
    BEGIN { re = ENVIRON["RE"] }
    function ours_by_name(p,   base) {
      base = tolower(p); sub(/.*\//, "", base)
      return base ~ /^(com\.klaay\.app.*|klaayguard.*\.app|klaay\.app)$/
    }
    /^path:/ {
      if (path != "" && ours_by_name(path)) print path
      sub(/^path:[ \t]*/, ""); sub(/ \(0x[0-9a-f]+\)$/, ""); path = $0
    }
    /^identifier:/ { if ($2 ~ re && path != "") print path; path = "" }
    END { if (path != "" && ours_by_name(path)) print path }
  ' | /usr/bin/sort -u
}

remove_launchservices_records() {
  local home user path
  [ -n "$ROOT" ] && return 0
  while IFS= read -r home; do
    user=$(home_user "$home") || continue
    id -u "$user" >/dev/null 2>&1 || continue
    while IFS= read -r path; do
      [ -e "$path" ] && continue
      if [ "$DRY_RUN" -eq 1 ]; then
        log "would forget the LaunchServices record of $path for $user"
      elif as_user "$user" "$LSREGISTER" -u "$path" >/dev/null 2>&1 \
        || ! launchservices_records "$user" | /usr/bin/grep -qxF "$path"; then
        # lsregister -u can report an error for a record it has removed, or
        # that went with the bundle. Judge by the database, not the exit code.
        log "forgot the LaunchServices record of $path for $user"
      else
        fail "could not forget the LaunchServices record of $path for $user"
      fi
    done < <(launchservices_records "$user")
  done < <(user_homes)
}

remove_launchd_plists() {
  local plist
  while IFS= read -r plist; do
    remove_path "$plist"
  done < <(launchd_plists)
}

remove_user_files() {
  local home rel path old_ifs="$IFS"
  shopt -s nullglob nocaseglob
  while IFS= read -r home; do
    for rel in "${USER_PATHS[@]}"; do
      # The glob must expand here, so `rel` stays unquoted after the home. An
      # empty IFS keeps "Application Support" in one piece.
      IFS=
      for path in "$home"/$rel; do
        IFS="$old_ifs"
        remove_path "$path"
      done
      IFS="$old_ifs"
    done
  done < <(user_homes)
  shopt -u nullglob nocaseglob
}

remove_temp_files() {
  local dir name path
  shopt -s nullglob
  # The launchd logs of v0.1.0 to v0.1.12 (/tmp/klaayguard.log,
  # /tmp/klaayguard.error.log) and of the klaayguard_reset branch's bin/dev
  # (/tmp/klaayguard-dev-launchd.log).
  for path in "$ROOT"/private/tmp/klaayguard*.log; do
    remove_path "$path"
  done
  # The socket of tauri-plugin-single-instance in v0.1.6 to v0.1.12, named
  # after the bundle identifier: /tmp/com_klaay_app_si.sock.
  for path in "$ROOT"/private/tmp/com_klaay_app*_si.sock; do
    remove_path "$path"
  done
  for dir in "$ROOT"/private/var/folders/*/*/C "$ROOT"/private/var/folders/*/*/T; do
    for name in "${TEMP_NAMES[@]}"; do
      # shellcheck disable=SC2206
      for path in "$dir"/$name; do
        remove_path "$path"
      done
    done
  done
  shopt -u nullglob
}

# Run a command as one user. A dry run by that same user needs no sudo. A dry
# run without root skips every other user, so sudo never asks for a password.
as_user() {
  local user="$1"
  shift
  if [ "$(/usr/bin/id -un)" = "$user" ]; then
    "$@"
  elif [ "$(/usr/bin/id -u)" -eq 0 ]; then
    /usr/bin/sudo -u "$user" "$@"
  else
    return 1
  fi
}

# The KlaayGuard services in one user's login keychain, one per line.
keychain_services() {
  local user="$1" keychain="$2"
  as_user "$user" "$SECURITY" dump-keychain "$keychain" 2>/dev/null \
    | /usr/bin/sed -n 's/^ *"svce"<blob>="\(.*\)"$/\1/p' \
    | /usr/bin/sort -u \
    | while IFS= read -r svc; do
        [[ "$svc" =~ $KEYCHAIN_SERVICE_RE ]] && printf '%s\n' "$svc"
      done
}

# Delete the sign-in token and the device identity of every build. Each
# service holds up to two items (auth_token, device_identity), so delete until
# none is left. A keychain that is locked, because its user is not logged in,
# keeps its items, and the script says so.
remove_keychain_items() {
  local home user uid keychain svc deleted
  [ -n "$ROOT" ] && return 0
  while IFS= read -r home; do
    user=$(home_user "$home") || continue
    uid=$(home_uid "$home") || continue
    keychain="$home/Library/Keychains/login.keychain-db"
    [ -f "$keychain" ] || continue
    while IFS= read -r svc; do
      if [ "$DRY_RUN" -eq 1 ]; then
        log "would delete the keychain items of $svc for $user"
        continue
      fi
      deleted=0
      while "$LAUNCHCTL" asuser "$uid" /usr/bin/sudo -u "$user" \
        "$SECURITY" delete-generic-password -s "$svc" "$keychain" >/dev/null 2>&1; do
        deleted=$((deleted + 1))
        [ "$deleted" -ge 10 ] && break
      done
      if [ "$deleted" -gt 0 ]; then
        log "deleted $deleted keychain item(s) of $svc for $user"
      else
        fail "could not delete the keychain items of $svc for $user; the keychain is locked. Run this script again while $user is logged in."
      fi
    done < <(keychain_services "$user" "$keychain")
  done < <(user_homes)
}

# Delete our labels from launchd's per-user override file. `launchctl enable`
# and the `disable` of older builds write a record there for each label, and
# no launchctl command deletes one. launchd reads the file at start-up, so the
# records it holds in memory stay until the next restart.
remove_launchd_overrides() {
  local home uid file label seen=" "
  while IFS= read -r home; do
    uid=$(home_uid "$home") || continue
    case "$seen" in *" $uid "*) continue ;; esac
    seen="$seen$uid "
    file="$ROOT/private/var/db/com.apple.xpc.launchd/disabled.$uid.plist"
    [ -f "$file" ] || continue
    for label in "${LABELS[@]}"; do
      /usr/libexec/PlistBuddy -c "Print :$label" "$file" >/dev/null 2>&1 || continue
      if [ "$DRY_RUN" -eq 1 ]; then
        log "would delete the launchd override record $label from $file"
        continue
      fi
      /usr/libexec/PlistBuddy -c "Delete :$label" "$file" >/dev/null 2>&1
      # PlistBuddy exits 0 when macOS refuses the write, so read the file back.
      if /usr/libexec/PlistBuddy -c "Print :$label" "$file" >/dev/null 2>&1; then
        # Not a failure: the record starts nothing once the job file is gone,
        # and no supported tool removes it.
        log "NOTE macOS kept the launchd override record $label in $file; it starts nothing without the job file"
      else
        log "deleted the launchd override record $label from $file"
      fi
    done
  done < <(user_homes)
}

forget_receipts() {
  local pkg
  [ -n "$ROOT" ] && return 0
  while IFS= read -r pkg; do
    case "$pkg" in
      com.klaay.klaayguard | com.klaay.app | com.klaay.app.*) ;;
      *) continue ;;
    esac
    if [ "$DRY_RUN" -eq 1 ]; then
      log "would forget the package receipt $pkg"
    elif "$PKGUTIL" --forget "$pkg" >/dev/null 2>&1; then
      log "forgot the package receipt $pkg"
    else
      fail "could not forget the package receipt $pkg"
    fi
  done < <("$PKGUTIL" --pkgs 2>/dev/null)
}

main() {
  case "${1:-}" in
    --dry-run) DRY_RUN=1 ;;
    "") ;;
    *)
      echo "usage: sudo bash $0 [--dry-run]" >&2
      exit 2
      ;;
  esac

  if [ "$DRY_RUN" -eq 0 ] && [ -z "$ROOT" ] && [ "$(/usr/bin/id -u)" -ne 0 ]; then
    echo "Run this script as root: sudo bash $0" >&2
    exit 1
  fi

  unload_jobs
  remove_bundles
  remove_launchd_plists
  remove_user_files
  remove_temp_files
  remove_keychain_items
  remove_launchservices_records
  remove_launchd_overrides
  forget_receipts

  if [ "$FAILED" -gt 0 ]; then
    log "KlaayGuard uninstall finished with $FAILED error(s)"
    exit 1
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    log "KlaayGuard uninstall dry run finished; nothing was removed"
  else
    log "KlaayGuard is removed from this Mac"
  fi
}

# Run when bash executes this file or reads it from a pipe, never when a test
# sources it. A pipe leaves BASH_SOURCE empty.
if [ "${BASH_SOURCE[0]:-$0}" = "$0" ]; then
  main "$@"
fi
