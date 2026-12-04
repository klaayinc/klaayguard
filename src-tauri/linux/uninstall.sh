#!/bin/sh
# Remove every KlaayGuard install from this Linux machine, for every user, with
# every file, login entry and package source that any build ever wrote.
#
# Run it as root:
#
#   sudo sh uninstall.sh            remove everything
#   sudo sh uninstall.sh --dry-run  list what it would remove
#
# The package is klaay-guard. The package before the rename is klaay. The
# package manager removes their files, and the package's postrm stops the agent
# and removes Klaay's package repository. This script also removes what no
# package owns: AppImages, the login entries, the per-user data, the stored
# sign-in, and the rpm signing key that dnf imported.
#
# The script leaves /etc/klaay/no-repo. An administrator writes that file to
# keep a future install off the package repository.
set -u

ROOT="${KLAAYGUARD_UNINSTALL_ROOT:-}"
STOP_WAIT_SECONDS="${STOP_WAIT_SECONDS:-5}"
DRY_RUN=0
FAILED=0

# The rpm signing key, as docs/PRIVACY_DATASHEET.md names it.
RPM_KEY=gpg-pubkey-dbdf659e

# The keyring services of every build: com.klaay.klaayguard for production,
# com.klaay.klaayguard.<suffix> for every other API target.
KEYRING_SERVICE_RE='^com\.klaay\.klaayguard(\..+)?$'

log() { echo "$1"; [ -z "$ROOT" ] && logger -t klaayguard.uninstall "$1" 2>/dev/null; return 0; }
fail() { log "ERROR $1"; FAILED=$((FAILED + 1)); }

remove_path() {
  [ -e "$1" ] || [ -L "$1" ] || return 0
  if [ "$DRY_RUN" -eq 1 ]; then
    log "would remove $1"
    return 0
  fi
  if rm -rf "$1" && [ ! -e "$1" ]; then
    log "removed $1"
  else
    fail "could not remove $1"
  fi
}

# Each user as "name:uid:home", one per line: every account with a home under
# /home, root, and every other person's account (uid 1000 or more, not
# nobody), such as a home in /var/home on Fedora Silverblue.
users() {
  if [ -n "$ROOT" ]; then
    for home in "$ROOT"/home/* "$ROOT"/root; do
      [ -d "$home" ] && echo "${home##*/}:$(id -u):$home"
    done
    return 0
  fi
  {
    getent passwd | while IFS=: read -r name _ uid _ _ home _; do
      [ -d "$home" ] || continue
      case "$home" in
        /home/* | /root) echo "$name:$uid:$home" ;;
        *) [ "$uid" -ge 1000 ] 2>/dev/null && [ "$uid" -ne 65534 ] && echo "$name:$uid:$home" ;;
      esac
    done
    # A directory service need not list its users, so take each folder under
    # /home too, with its owner.
    for home in /home/*; do
      [ -d "$home" ] && stat -c '%U:%u:%n' "$home"
    done
  } | sort -s -t: -u -k3
}

# --- Packages ---------------------------------------------------------------

remove_packages() {
  for pkg in klaay-guard klaay; do
    # Every state but not-installed: also config-files (removed, not purged)
    # and the states a stopped upgrade leaves, such as unpacked.
    status=""
    command -v dpkg-query >/dev/null 2>&1 \
      && status=$(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null)
    if [ -n "$status" ] && [ "$status" != not-installed ]; then
      # `klaay` is the pre-rename KlaayGuard package only when Klaay made it.
      dpkg-query -W -f='${Maintainer}' "$pkg" 2>/dev/null | grep -qi klaay || continue
      if [ "$DRY_RUN" -eq 1 ]; then
        log "would purge the package $pkg"
      elif DEBIAN_FRONTEND=noninteractive dpkg --purge "$pkg" >/dev/null 2>&1; then
        log "purged the package $pkg"
      else
        fail "could not purge the package $pkg"
      fi
    fi
    if command -v rpm >/dev/null 2>&1 && rpm -q "$pkg" >/dev/null 2>&1; then
      rpm -q --qf '%{VENDOR} %{PACKAGER} %{URL}' "$pkg" 2>/dev/null | grep -qi klaay \
        || [ "$pkg" = klaay-guard ] || continue
      if [ "$DRY_RUN" -eq 1 ]; then
        log "would erase the package $pkg"
      elif rpm -e "$pkg" >/dev/null 2>&1; then
        log "erased the package $pkg"
      else
        fail "could not erase the package $pkg"
      fi
    fi
  done
}

# --- Processes --------------------------------------------------------------

# Every KlaayGuard process: the package binary, deleted or not, the pre-rename
# binary once its package is gone, and an AppImage, which runs from its own
# `.mount_*` folder. Only processes whose root is ours, as in postrm.sh.
agent_pids() {
  for proc in /proc/[0-9]*; do
    [ "$(readlink "$proc/root" 2>/dev/null)" = "/" ] || continue
    exe=$(readlink "$proc/exe" 2>/dev/null) || continue
    case "$exe" in
      /usr/bin/KlaayGuard | "/usr/bin/KlaayGuard (deleted)" | "/usr/bin/klaay (deleted)" \
        | */.mount_*/usr/bin/KlaayGuard | */.mount_*/usr/bin/klaay \
        | */.mount_*/usr/bin/klaayguard-osqueryi* | /usr/bin/klaayguard-osqueryi*)
        echo "${proc#/proc/}"
        ;;
    esac
  done
}

stop_agents() {
  [ -n "$ROOT" ] && return 0
  pids=$(agent_pids | tr '\n' ' ')
  pids="${pids% }"
  [ -n "$pids" ] || return 0
  if [ "$DRY_RUN" -eq 1 ]; then
    log "would stop the KlaayGuard processes $pids"
    return 0
  fi
  for pid in $pids; do kill "$pid" 2>/dev/null || true; done
  # A cap on the clock, never on a tick count. dash has no $SECONDS.
  end=$(($(date +%s) + STOP_WAIT_SECONDS))
  until [ -z "$(agent_pids)" ] || [ "$(date +%s)" -ge "$end" ]; do sleep 0.1; done
  for pid in $(agent_pids); do kill -9 "$pid" 2>/dev/null || true; done
  if [ -n "$(agent_pids)" ]; then
    fail "a KlaayGuard process still runs: $(agent_pids)"
  else
    log "stopped the KlaayGuard processes $pids"
  fi
}

# --- Per-user files ---------------------------------------------------------

# Whether a .desktop file starts KlaayGuard. The file name alone is not proof.
starts_klaayguard() {
  # Without case: v0.1.6 wrote "Exec=klaayguard %U".
  grep -qiE '^Exec=.*(klaayguard|/klaay( |$)|klaay\.appimage)' "$1" 2>/dev/null
}

remove_user_files() {
  # A here-document, not a pipe: a pipe runs the loop in a subshell, and the
  # failures it counts would never reach the exit code.
  user_list=$(users)
  while IFS=: read -r name uid home; do
    [ -n "$home" ] || continue
    # Whether this user ran KlaayGuard, so a sign-in the script cannot reach is
    # worth a note.
    had_klaayguard=0
    for dir in "$home"/.local/share/com.klaay.app* "$home"/.config/autostart/klaayguard.desktop; do
      [ -e "$dir" ] && had_klaayguard=1
    done
    # The login entries: klaayguard.desktop from the agent, and the
    # <product name>.desktop entries tauri-plugin-autostart wrote for
    # development builds (KlaayGuard-Dev, KlaayGuard-Staging). Any entry whose
    # Exec starts KlaayGuard goes, whatever its name.
    for entry in "$home"/.config/autostart/*.desktop "$home"/.local/share/applications/*.desktop; do
      [ -f "$entry" ] || continue
      case "${entry##*/}" in
        klaayguard.desktop) remove_path "$entry" ;;
        *) starts_klaayguard "$entry" && remove_path "$entry" ;;
      esac
    done
    # The klaayguard:// handler that the early desktop file declared. The
    # desktop file goes with the package; a user's default-app choice stays.
    for list in "$home"/.config/mimeapps.list "$home"/.local/share/applications/mimeapps.list; do
      grep -q '^x-scheme-handler/klaayguard=' "$list" 2>/dev/null || continue
      if [ "$DRY_RUN" -eq 1 ]; then
        log "would remove the klaayguard:// handler from $list"
      # GNU sed -i keeps the file's owner when root runs it.
      elif sed -i '/^x-scheme-handler\/klaayguard=/d' "$list"; then
        log "removed the klaayguard:// handler from $list"
      else
        fail "could not remove the klaayguard:// handler from $list"
      fi
    done
    # The data folder: logs, the lock, the credential fallback, staged updates.
    # v0.1.6 to v0.1.19 wrote the early log to the macOS path on every OS.
    for dir in "$home"/Library/Logs/com.klaay.app \
      "$home"/.local/share/com.klaay.app "$home"/.local/share/com.klaay.app.* \
      "$home"/.config/com.klaay.app "$home"/.config/com.klaay.app.* \
      "$home"/.cache/com.klaay.app "$home"/.cache/com.klaay.app.* \
      "$home"/.local/share/KlaayGuard "$home"/.config/KlaayGuard "$home"/.cache/KlaayGuard; do
      remove_path "$dir"
    done
    # AppImages in the usual download and install folders.
    for img in "$home"/Applications/KlaayGuard*.AppImage "$home"/Downloads/KlaayGuard*.AppImage \
      "$home"/.local/bin/KlaayGuard*.AppImage "$home"/Applications/klaay*.AppImage \
      "$home"/Downloads/klaay*.AppImage "$home"/.local/bin/klaay*.AppImage; do
      remove_path "$img"
    done
    remove_keyring_items "$name" "$uid" "$had_klaayguard"
  done <<EOF
$user_list
EOF
}

# Delete the sign-in token and device identity from the user's Secret Service.
# It answers only inside a running session, so a user who is not logged in
# keeps the items, and the script says so.
remove_keyring_items() {
  name="$1"
  uid="$2"
  had_klaayguard="$3"
  [ -n "$ROOT" ] && return 0
  bus="/run/user/$uid/bus"
  if ! command -v secret-tool >/dev/null 2>&1 || [ ! -S "$bus" ]; then
    [ "$had_klaayguard" = 1 ] \
      && log "NOTE the stored KlaayGuard sign-in of $name stays until this script runs again while $name is logged in"
    return 0
  fi
  services=$(
    for acct in auth_token device_identity; do
      runuser -u "$name" -- env DBUS_SESSION_BUS_ADDRESS="unix:path=$bus" \
        secret-tool search --all username "$acct" 2>/dev/null \
        | sed -n 's/^attribute\.service = //p'
    done | sort -u | grep -E "$KEYRING_SERVICE_RE"
  )
  for svc in $services; do
    if [ "$DRY_RUN" -eq 1 ]; then
      log "would delete the keyring items of $svc for $name"
    elif runuser -u "$name" -- env DBUS_SESSION_BUS_ADDRESS="unix:path=$bus" \
      secret-tool clear service "$svc" >/dev/null 2>&1; then
      log "deleted the keyring items of $svc for $name"
    else
      fail "could not delete the keyring items of $svc for $name"
    fi
  done
}

# --- System files -----------------------------------------------------------

remove_system_files() {
  # The package repository. The package's postrm removes these on a removal;
  # a machine where the package is already gone may still hold them.
  for f in /etc/apt/sources.list.d/klaay.list /usr/share/keyrings/klaay.gpg \
    /etc/yum.repos.d/klaay.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-klaay \
    /usr/share/klaay-guard; do
    remove_path "$ROOT$f"
  done
  [ -n "$ROOT" ] && return 0
  # dnf imported the repository key into rpm's own keyring, and no package
  # removal takes it out (postinst.sh says why).
  if command -v rpm >/dev/null 2>&1 && rpm -q "$RPM_KEY" >/dev/null 2>&1; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log "would remove the rpm signing key $RPM_KEY"
    elif rpm -e "$RPM_KEY" >/dev/null 2>&1; then
      log "removed the rpm signing key $RPM_KEY"
    else
      fail "could not remove the rpm signing key $RPM_KEY"
    fi
  fi
}

main() {
  case "${1:-}" in
    --dry-run) DRY_RUN=1 ;;
    "") ;;
    *)
      echo "usage: sudo sh $0 [--dry-run]" >&2
      exit 2
      ;;
  esac
  if [ "$DRY_RUN" -eq 0 ] && [ -z "$ROOT" ] && [ "$(id -u)" -ne 0 ]; then
    echo "Run this script as root: sudo sh $0" >&2
    exit 1
  fi

  remove_packages
  stop_agents
  remove_user_files
  remove_system_files

  if [ "$FAILED" -gt 0 ]; then
    log "KlaayGuard uninstall finished with $FAILED error(s)"
    exit 1
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    log "KlaayGuard uninstall dry run finished; nothing was removed"
  else
    log "KlaayGuard is removed from this machine"
  fi
}

# The test sources the functions with KLAAYGUARD_UNINSTALL_SOURCED=1.
[ "${KLAAYGUARD_UNINSTALL_SOURCED:-0}" = 1 ] || main "$@"
