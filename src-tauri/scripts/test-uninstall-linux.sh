#!/usr/bin/env bash
# Verifies the Linux uninstall script removes every KlaayGuard install and every
# file, login entry and package source an earlier build wrote, and spares what
# is not ours. Runs in containers: Debian for the .deb, Fedora for the .rpm.
#
# The package is a stand-in: a copy of `sleep` at /usr/bin/KlaayGuard with the
# real linux/postrm.sh. The real app needs a desktop session the containers
# lack, and the uninstall script is what this test is about.
#
# Needs: docker. Runs as an ordinary user (rootless docker works).
# Usage: test-uninstall-linux.sh [image ...]
set -euo pipefail

cd "$(dirname "$0")/.."
SRC_TAURI="$(pwd)"

IMAGES=("$@")
if [ "${#IMAGES[@]}" -eq 0 ]; then
  IMAGES=(debian:12 fedora:42)
fi

failures=0
for image in "${IMAGES[@]}"; do
  echo "==> $image"
  # SYS_PTRACE: docker drops it, and root without it reads an empty
  # /proc/<pid>/exe for another user's process. Root on a real machine has it.
  if ! docker run --rm -i --cap-add SYS_PTRACE \
    -v "$SRC_TAURI/linux/uninstall.sh:/w/uninstall.sh:ro" \
    -v "$SRC_TAURI/linux/postrm.sh:/w/postrm.sh:ro" \
    "$image" bash -euo pipefail <<'IN_CONTAINER'
fail() { echo "FAIL: $1"; failed=$((failed + 1)); }
failed=0

# --- The stand-in package --------------------------------------------------
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  pkg=/tmp/pkg
  mkdir -p "$pkg/DEBIAN" "$pkg/usr/bin"
  cp /bin/sleep "$pkg/usr/bin/KlaayGuard"
  printf 'Package: klaay-guard\nVersion: 0.1.70\nArchitecture: all\nMaintainer: Klaay <support@klaay.com>\nDescription: KlaayGuard test stand-in\n' > "$pkg/DEBIAN/control"
  cp /w/postrm.sh "$pkg/DEBIAN/postrm"
  chmod 755 "$pkg/DEBIAN/postrm"
  dpkg-deb --build "$pkg" /tmp/klaay-guard.deb >/dev/null
  dpkg -i /tmp/klaay-guard.deb >/dev/null
  # An upgrade that stopped half way leaves the package unpacked.
  dpkg --unpack /tmp/klaay-guard.deb >/dev/null
  installed() { dpkg-query -W -f='${Status}' klaay-guard 2>/dev/null | grep -qvE ' not-installed$'; }
  mkdir -p /etc/apt/sources.list.d /usr/share/keyrings
  echo "deb [signed-by=/usr/share/keyrings/klaay.gpg] https://pkg.klaay.com/apt stable main" > /etc/apt/sources.list.d/klaay.list
  echo key > /usr/share/keyrings/klaay.gpg
else
  dnf install -y -q rpm-build util-linux >/dev/null
  mkdir -p /root/rpmbuild/SPECS
  cat > /root/rpmbuild/SPECS/klaay-guard.spec <<'SPEC'
Name: klaay-guard
Version: 0.1.70
Release: 1
Summary: KlaayGuard test stand-in
License: GPL-3.0-or-later
Vendor: Klaay
%global debug_package %{nil}
%description
KlaayGuard test stand-in
%install
mkdir -p %{buildroot}/usr/bin
cp /bin/sleep %{buildroot}/usr/bin/KlaayGuard
%files
/usr/bin/KlaayGuard
%postun -p /bin/sh
SPEC
  cat /w/postrm.sh >> /root/rpmbuild/SPECS/klaay-guard.spec
  rpmbuild -bb /root/rpmbuild/SPECS/klaay-guard.spec >/tmp/rpmbuild.log 2>&1 \
    || { cat /tmp/rpmbuild.log; echo "FAIL: rpmbuild failed"; exit 1; }
  rpm -i /root/rpmbuild/RPMS/*/klaay-guard-0.1.70-1.*.rpm
  installed() { rpm -q klaay-guard >/dev/null 2>&1; }
  mkdir -p /etc/yum.repos.d /etc/pki/rpm-gpg
  printf '[klaay]\nbaseurl=https://pkg.klaay.com/rpm\n' > /etc/yum.repos.d/klaay.repo
  echo key > /etc/pki/rpm-gpg/RPM-GPG-KEY-klaay
fi
installed || { echo "FAIL: the stand-in package did not install"; exit 1; }

# --- A user who ran KlaayGuard --------------------------------------------
useradd -m alice
home=/home/alice
ours=(
  "$home/.config/autostart/klaayguard.desktop"
  "$home/.config/autostart/KlaayGuard.desktop"
  "$home/.local/share/applications/appimagekit_0123-KlaayGuard.desktop"
  "$home/.local/share/applications/klaayguard-handler.desktop"
  "$home/.local/share/com.klaay.app"
  "$home/.local/share/com.klaay.app.development"
  "$home/.cache/com.klaay.app"
  "$home/Downloads/KlaayGuard_0.1.70_Linux_x86_64_production.AppImage"
  "$home/.config/autostart/KlaayGuard-Staging.desktop"
  "$home/Library/Logs/com.klaay.app"
  "/usr/share/klaay-guard"
  "/home/directory-user/.local/share/com.klaay.app"
)
theirs=(
  "$home/.config/autostart/other.desktop"
  "$home/.config/autostart/KlaayGuard-lookalike.desktop"
  "$home/.local/share/klaay/cache.json"
  "/etc/klaay/no-repo"
)
mkdir -p "$home/.config/autostart" "$home/.local/share/applications" \
  "$home/.local/share/com.klaay.app/logs" "$home/.local/share/com.klaay.app/credentials" \
  "$home/.local/share/com.klaay.app.development" "$home/.cache/com.klaay.app" \
  "$home/Downloads" "$home/.local/share/klaay" /etc/klaay /usr/share/klaay-guard
printf '[Desktop Entry]\nExec=/usr/bin/KlaayGuard\n' > "$home/.config/autostart/klaayguard.desktop"
printf '[Desktop Entry]\nExec=/usr/bin/KlaayGuard\n' > "$home/.config/autostart/KlaayGuard.desktop"
printf '[Desktop Entry]\nExec=%s/Downloads/KlaayGuard_0.1.70.AppImage\n' "$home" > "$home/.local/share/applications/appimagekit_0123-KlaayGuard.desktop"
printf '[Desktop Entry]\nExec=/usr/bin/other\n' > "$home/.config/autostart/other.desktop"
printf '[Desktop Entry]\nExec=klaayguard %%U\nMimeType=x-scheme-handler/klaayguard;\n' > "$home/.local/share/applications/klaayguard-handler.desktop"
printf '[Desktop Entry]\nExec=/usr/bin/KlaayGuard-Staging\n' > "$home/.config/autostart/KlaayGuard-Staging.desktop"
mkdir -p "$home/Library/Logs/com.klaay.app"
echo log > "$home/Library/Logs/com.klaay.app/KlaayGuard.log"
printf '[Default Applications]\nx-scheme-handler/klaayguard=KlaayGuard.desktop\nx-scheme-handler/https=firefox.desktop\n' > "$home/.config/mimeapps.list"
printf '[Desktop Entry]\nExec=/opt/elsewhere/tool\n' > "$home/.config/autostart/KlaayGuard-lookalike.desktop"
echo log > "$home/.local/share/com.klaay.app/logs/KlaayGuard.log"
echo token > "$home/.local/share/com.klaay.app/credentials/auth_token"
echo x > "$home/.local/share/com.klaay.app.development/status.json"
echo x > "$home/.cache/com.klaay.app/x"
echo x > "$home/Downloads/KlaayGuard_0.1.70_Linux_x86_64_production.AppImage"
echo x > "$home/.local/share/klaay/cache.json"
touch /etc/klaay/no-repo
chown -R alice: "$home"
# A directory-service user: a home under /home that getent passwd does not list.
mkdir -p /home/directory-user/.local/share/com.klaay.app
echo log > /home/directory-user/.local/share/com.klaay.app/KlaayGuard.log
chown -R 54321:54321 /home/directory-user

# The package agent, and an AppImage agent from its own mount folder.
runuser -u alice -- /usr/bin/KlaayGuard infinity &
mkdir -p /tmp/.mount_KlaayGabc/usr/bin
cp /bin/sleep /tmp/.mount_KlaayGabc/usr/bin/KlaayGuard
runuser -u alice -- /tmp/.mount_KlaayGabc/usr/bin/KlaayGuard infinity &
# A process another app owns.
cp /bin/sleep /usr/bin/other
/usr/bin/other infinity &
other_pid=$!

klaay_pids() {
  for proc in /proc/[0-9]*; do
    case "$(readlink "$proc/exe" 2>/dev/null)" in
      */KlaayGuard | */KlaayGuard" (deleted)") echo "${proc#/proc/}" ;;
    esac
  done
}
end=$((SECONDS + 5))
until [ "$(klaay_pids | wc -l)" -ge 2 ] || [ $SECONDS -ge $end ]; do sleep 0.1; done
[ "$(klaay_pids | wc -l)" -ge 2 ] || { echo "FAIL: the stand-in agents did not start"; exit 1; }

echo "--> a dry run removes nothing"
sh /w/uninstall.sh --dry-run
installed || fail "the dry run removed the package"
for p in "${ours[@]}"; do [ -e "$p" ] || fail "the dry run removed $p"; done
[ -n "$(klaay_pids)" ] || fail "the dry run stopped the agent"

echo "--> the uninstall removes every KlaayGuard trace"
out=$(sh /w/uninstall.sh 2>&1) || fail "the uninstall exited $?"
echo "$out"
# The container runs no session bus, so the script cannot reach alice's
# Secret Service and must say so.
echo "$out" | grep -q '^NOTE the stored KlaayGuard sign-in of alice stays' \
  || fail "the uninstall did not report the sign-in it could not reach"
[ "$(stat -c %U "$home/.config/mimeapps.list")" = alice ] \
  || fail "the uninstall left mimeapps.list owned by $(stat -c %U "$home/.config/mimeapps.list")"
installed && fail "the package klaay-guard is still installed"
for p in "${ours[@]}"; do [ -e "$p" ] && fail "$p survived the uninstall"; done
for p in "${theirs[@]}"; do [ -e "$p" ] || fail "the uninstall removed $p, which is not KlaayGuard's"; done
grep -q '^x-scheme-handler/klaayguard=' "$home/.config/mimeapps.list" && fail "the klaayguard:// handler survived in mimeapps.list"
grep -q '^x-scheme-handler/https=firefox.desktop$' "$home/.config/mimeapps.list" || fail "the uninstall removed another app's handler from mimeapps.list"
for f in /etc/apt/sources.list.d/klaay.list /usr/share/keyrings/klaay.gpg /etc/yum.repos.d/klaay.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-klaay; do
  [ -e "$f" ] && fail "$f survived the uninstall"
done
end=$((SECONDS + 5))
until [ -z "$(klaay_pids)" ] || [ $SECONDS -ge $end ]; do sleep 0.1; done
[ -z "$(klaay_pids)" ] || fail "a KlaayGuard process still runs: $(klaay_pids)"
kill -0 "$other_pid" 2>/dev/null || fail "the uninstall stopped a process another app owns"

echo "--> a second run on a clean machine is a no-op that succeeds"
out=$(sh /w/uninstall.sh 2>&1) || fail "the second run failed: $out"
echo "$out" | grep -qE '^(removed|purged|erased|stopped)' && fail "the second run changed something: $out"

[ "$failed" -eq 0 ] || { echo "$failed check(s) failed"; exit 1; }
echo "PASS"
IN_CONTAINER
  then
    failures=$((failures + 1))
  fi
done

if [ "$failures" -gt 0 ]; then
  echo "FAIL: $failures image(s) failed"
  exit 1
fi
echo "PASS: the Linux uninstall removes every KlaayGuard trace on ${IMAGES[*]}"
