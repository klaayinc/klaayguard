#!/usr/bin/env bash
# Verifies the macOS uninstall script removes every KlaayGuard install and
# every file and login job an earlier build wrote, and spares what is not ours.
#
# The test builds a fake Mac in a temp directory and points the script at it
# with KLAAYGUARD_UNINSTALL_ROOT. It never touches the real /Applications, and
# it replaces launchctl with a recorder. The keychain and the package receipts
# are real system stores, so the script skips them under a fake root.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1

UNINSTALL="macos/uninstall.sh"
test -f "$UNINSTALL" || { echo "FAIL: $UNINSTALL not found"; exit 1; }
test -x "$UNINSTALL" || { echo "FAIL: $UNINSTALL is not executable"; exit 1; }

# Refuse to run with an empty workdir: every path below would then resolve to
# the real root.
workdir="$(mktemp -d)" || { echo "FAIL: mktemp -d failed; refusing to run with an empty workdir"; exit 1; }
cleanup() {
  pkill -f "^$workdir/" 2>/dev/null || true
  rm -rf "$workdir"
}
trap cleanup EXIT

mac="$workdir/mac"

# A real Mach-O binary, because the stop anchors on the executable's own path,
# and a script's command line starts with its interpreter.
printf '#include <unistd.h>\nint main(void){for(;;)pause();return 0;}\n' > "$workdir/idle.c"
cc -o "$workdir/idle" "$workdir/idle.c" || { echo "FAIL: could not build the fake agent"; exit 1; }
make_bundle() {
  local app="$1" id="$2" exe="$3"
  mkdir -p "$app/Contents/MacOS"
  cp "$workdir/idle" "$app/Contents/MacOS/$exe"
  cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>$id</string>
    <key>CFBundleExecutable</key>
    <string>$exe</string>
</dict>
</plist>
PLIST
}
make_job() {
  local file="$1" label="$2" program="$3"
  mkdir -p "$(dirname "$file")"
  cat > "$file" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>$program</string></array></dict></plist>
PLIST
}
make_file() { mkdir -p "$(dirname "$1")"; echo x > "$1"; }

# --- What the script must remove --------------------------------------------
ours=(
  "$mac/Applications/KlaayGuard.app"
  "$mac/Applications/klaay.app"
  "$mac/Applications/KlaayGuard (1).app"
  "$mac/Applications/KlaayGuard-Dev.app"
  "$mac/Applications/KlaayGuard-Staging.app"
  "$mac/Applications/.KlaayGuard.app.old-4242"
  "$mac/Applications/.KlaayGuard.app.update-4243"
  "$mac/Users/alice/Applications/KlaayGuard.app"
)
make_bundle "$mac/Applications/KlaayGuard.app" com.klaay.app KlaayGuard
make_bundle "$mac/Applications/klaay.app" com.klaay.app klaay
make_bundle "$mac/Applications/KlaayGuard (1).app" com.klaay.app KlaayGuard
make_bundle "$mac/Applications/KlaayGuard-Dev.app" com.klaay.app.dev KlaayGuard
make_bundle "$mac/Applications/KlaayGuard-Staging.app" com.klaay.app.staging KlaayGuard-Staging
make_bundle "$mac/Applications/.KlaayGuard.app.old-4242" com.klaay.app KlaayGuard
make_bundle "$mac/Applications/.KlaayGuard.app.update-4243" com.klaay.app KlaayGuard
make_bundle "$mac/Users/alice/Applications/KlaayGuard.app" com.klaay.app KlaayGuard

agents="$mac/Users/alice/Library/LaunchAgents"
make_job "$agents/com.klaay.klaayguard.plist" com.klaay.klaayguard /usr/bin/open
# A plist that names the app only in its arguments.
sed -i '' 's#</array>#<string>/Applications/KlaayGuard.app</string></array>#' "$agents/com.klaay.klaayguard.plist"
make_job "$agents/com.klaay.klaayguard.plist.bak-20260907-140435" com.klaay.klaayguard /Applications/KlaayGuard.app
# v0.1.0 wrote the path of the binary that ran it, so its bundle can sit
# outside the Applications folders.
make_bundle "$mac/Users/alice/Downloads/KlaayGuard.app" com.klaay.app KlaayGuard
ours+=("$mac/Users/alice/Downloads/KlaayGuard.app")
make_job "$agents/KlaayGuard.plist" KlaayGuard /Users/alice/Downloads/KlaayGuard.app/Contents/MacOS/KlaayGuard
make_job "$agents/KlaayGuard-Dev.plist" KlaayGuard-Dev /Applications/KlaayGuard-Dev.app/Contents/MacOS/KlaayGuard
make_job "$mac/Library/LaunchAgents/com.klaay.klaayguard.keepalive.plist" com.klaay.klaayguard.keepalive /Applications/KlaayGuard.app
make_job "$agents/com.klaay.klaayguard-dev.plist" com.klaay.klaayguard-dev /Applications/KlaayGuard-Dev.app/Contents/MacOS/KlaayGuard
# No plist for KlaayGuard-Staging: launchd can hold a job whose file is gone,
# so the fixed label list alone must unload it.
make_file "$mac/private/tmp/klaayguard.log"
make_file "$mac/private/tmp/klaayguard-dev-launchd-error.log"
make_file "$mac/private/tmp/com_klaay_app_si.sock"
ours+=(
  "$mac/private/tmp/com_klaay_app_si.sock"
  "$agents/com.klaay.klaayguard-dev.plist"
  "$mac/private/tmp/klaayguard.log"
  "$mac/private/tmp/klaayguard-dev-launchd-error.log"
  "$agents/com.klaay.klaayguard.plist"
  "$agents/com.klaay.klaayguard.plist.bak-20260907-140435"
  "$agents/KlaayGuard.plist"
  "$agents/KlaayGuard-Dev.plist"
  "$mac/Library/LaunchAgents/com.klaay.klaayguard.keepalive.plist"
)

lib="$mac/Users/alice/Library"
for rel in \
  "Application Support/com.klaay.app/agent.lock" \
  "Application Support/com.klaay.app/credentials/auth_token" \
  "Application Support/com.klaay.app.development/status.json" \
  "Application Support/Klaayguard/development/session" \
  "Application Support/CrashReporter/KlaayGuard_9082C1CD.plist" \
  "Application Support/CrashReporter/klaayguard2_9082C1CD.plist" \
  "Caches/com.klaay.app/Cache.db" \
  "Caches/com.klaay.klaayguard2/Cache.db" \
  "HTTPStorages/com.klaay.app/httpstorages.sqlite" \
  "Logs/KlaayGuard/klaayguard.log" \
  "Logs/com.klaay.app/KlaayGuard.log" \
  "Logs/com.klaay.app.localtest/KlaayGuard.log" \
  "Logs/KlaayGuard-Staging/x.log" \
  "WebKit/KlaayGuard-Dev/WebsiteData/x" \
  "Application Support/KlaayGuard-Staging/x" \
  "Logs/DiagnosticReports/KlaayGuard-2026-09-01.ips" \
  "Preferences/KlaayGuard.plist" \
  "Preferences/com.klaay.app.plist" \
  "Saved Application State/com.klaay.app.savedState/data.data" \
  "WebKit/KlaayGuard/WebsiteData/x" \
  "WebKit/com.klaay.app/WebsiteData/x"; do
  make_file "$lib/$rel"
  top="${rel%%/*}"
  rest="${rel#*/}"
  case "$top" in
    "Application Support" | Caches | HTTPStorages | Logs | "Saved Application State" | WebKit)
      if [ "${rest%%/*}" = "DiagnosticReports" ] || [ "${rest%%/*}" = "CrashReporter" ]; then
        ours+=("$lib/$rel")
      else
        ours+=("$lib/$top/${rest%%/*}")
      fi
      ;;
    *) ours+=("$lib/$rel") ;;
  esac
done
make_file "$mac/Users/alice/Downloads/KlaayGuard-update.dmg"
ours+=("$mac/Users/alice/Downloads/KlaayGuard-update.dmg")

folders="$mac/private/var/folders/ab/cdef/C"
temps="$mac/private/var/folders/ab/cdef/T"
make_file "$folders/com.klaay.app/x"
make_file "$folders/com.klaay.klaayguard.dev/x"
make_file "$temps/KlaayGuard-pkg-123/x"
make_file "$temps/klaayguard-open.AbCd"
ours+=("$folders/com.klaay.app" "$folders/com.klaay.klaayguard.dev" "$temps/KlaayGuard-pkg-123" "$temps/klaayguard-open.AbCd")
# The folders macOS makes for the app's WebKit processes.
for dir in "$folders" "$temps"; do
  for name in com.apple.WebKit.Networking+com.klaay.app com.apple.WebKit.WebContent+com.klaay.app; do
    make_file "$dir/$name/x"
    ours+=("$dir/$name")
  done
  make_file "$dir/com.apple.WebKit.Networking+com.other.app/x"
done
for name in com.apple.WebKit.GPU+com.klaay.app.development com.apple.WebKit.GPU+com.klaay.klaayguard.dev; do
  make_file "$temps/$name/x"
  ours+=("$temps/$name")
done

# --- What the script must leave ---------------------------------------------
theirs=(
  "$mac/Applications/Other.app"
  "$lib/Application Support/klaay/openapi-cache.json"
  "$lib/LaunchAgents/com.other.agent.plist"
  "$lib/Logs/Other/other.log"
  "$folders/com.other.app/x"
  "$folders/com.apple.WebKit.Networking+com.other.app/x"
  "$temps/com.apple.WebKit.Networking+com.other.app/x"
  "$mac/Users/bob/Library/LaunchAgents/KlaayGuard.plist"
)
make_bundle "$mac/Applications/Other.app" com.other.app Other
make_file "$lib/Application Support/klaay/openapi-cache.json"
make_job "$lib/LaunchAgents/com.other.agent.plist" com.other.agent /opt/other/agent
make_file "$lib/Logs/Other/other.log"
make_file "$folders/com.other.app/x"
make_job "$mac/Users/bob/Library/LaunchAgents/KlaayGuard.plist" KlaayGuard /opt/elsewhere/tool

# launchd's override records for the user: two of ours, one of another app.
overrides="$mac/private/var/db/com.apple.xpc.launchd/disabled.$(id -u).plist"
mkdir -p "$(dirname "$overrides")"
cat > "$overrides" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.klaay.klaayguard</key><false/>
<key>KlaayGuard</key><true/>
<key>com.other.agent</key><false/>
</dict></plist>
PLIST

alive() { kill -0 "$1" 2>/dev/null; }
seen() {
  local end=$((SECONDS + 2))
  until pgrep -f "^$1" >/dev/null 2>&1 || [ $SECONDS -ge $end ]; do sleep 0.1; done
  pgrep -f "^$1" >/dev/null 2>&1
}
gone() {
  local end=$((SECONDS + 2))
  until ! alive "$1" || [ $SECONDS -ge $end ]; do sleep 0.1; done
  ! alive "$1"
}

agent="$mac/Applications/KlaayGuard.app/Contents/MacOS/KlaayGuard"
backup="$mac/Applications/.KlaayGuard.app.old-4242/Contents/MacOS/KlaayGuard"
downloaded="$mac/Users/alice/Downloads/KlaayGuard.app/Contents/MacOS/KlaayGuard"
other="$mac/Applications/Other.app/Contents/MacOS/Other"
"$agent" & agent_pid=$!
"$backup" & backup_pid=$!
"$downloaded" & downloaded_pid=$!
"$other" & other_pid=$!
for exe in "$agent" "$backup" "$downloaded" "$other"; do
  seen "$exe" || { echo "FAIL: the fake process $exe did not start"; exit 1; }
done

launchctl_log="$workdir/launchctl.log"
printf '#!/bin/bash\necho "$*" >> %q\nexit 1\n' "$launchctl_log" > "$workdir/launchctl"
chmod +x "$workdir/launchctl"

failures=0
fail() { echo "FAIL: $1"; failures=$((failures + 1)); }
run() {
  KLAAYGUARD_UNINSTALL_ROOT="$mac" LAUNCHCTL="$workdir/launchctl" STOP_WAIT_SECONDS=2 \
    bash "$UNINSTALL" "$@" 2>&1
}

echo "==> a dry run lists everything and removes nothing"
out=$(run --dry-run)
status=$?
echo "$out"
[ "$status" -eq 0 ] || fail "the dry run exited $status"
for path in "${ours[@]}"; do
  [ -e "$path" ] || fail "the dry run removed $path"
  # The default APFS volume ignores case, so the listed name can differ in case.
  grep -qiF "would remove $path" <<<"$out" || fail "the dry run does not list $path"
done
alive "$agent_pid" || fail "the dry run stopped the agent"

echo "==> the uninstall removes every KlaayGuard trace"
out=$(run)
status=$?
echo "$out"
[ "$status" -eq 0 ] || fail "the uninstall exited $status"
for path in "${ours[@]}"; do
  [ -e "$path" ] && fail "$path survived the uninstall"
done
for path in "${theirs[@]}"; do
  [ -e "$path" ] || fail "the uninstall removed $path, which is not KlaayGuard's"
done
gone "$agent_pid" || fail "the agent still runs from the deleted bundle"
gone "$backup_pid" || fail "a process in the self-update copy still runs"
gone "$downloaded_pid" || fail "the agent a launchd plist started from ~/Downloads still runs"
alive "$other_pid" || fail "the uninstall stopped a process another app owns"
for label in com.klaay.klaayguard KlaayGuard KlaayGuard-Dev KlaayGuard-Staging com.klaay.klaayguard-dev \
  com.klaay.klaayguard.keepalive com.klaay.klaayguard.watcher; do
  grep -q "^bootout gui/[0-9]*/$label\$" "$launchctl_log" || fail "the uninstall did not unload gui/<uid>/$label"
done
grep -q '^bootout system/com.klaay.klaayguard.keepalive$' "$launchctl_log" \
  || fail "the uninstall did not unload the system job"
grep -q 'com.other.agent' "$launchctl_log" && fail "the uninstall unloaded a job another app owns"
for label in com.klaay.klaayguard KlaayGuard; do
  /usr/libexec/PlistBuddy -c "Print :$label" "$overrides" >/dev/null 2>&1 \
    && fail "the launchd override record $label survived"
done
/usr/libexec/PlistBuddy -c "Print :com.other.agent" "$overrides" >/dev/null 2>&1 \
  || fail "the uninstall deleted the launchd override record of another app"
# alice and bob share the test's uid, so each label unloads once for both.
[ "$(grep -c '^bootout ' "$launchctl_log")" -eq "$(sort -u "$launchctl_log" | grep -c '^bootout ')" ] \
  || fail "the uninstall unloaded one label twice in one domain"

kill "$other_pid" 2>/dev/null || true

echo "==> a second run on a clean Mac is a no-op that succeeds"
out=$(run)
status=$?
[ "$status" -eq 0 ] || fail "the uninstall fails on a Mac with nothing left: $out"
grep -q '^removed ' <<<"$out" && fail "the second run removed something: $out"

echo "==> a home folder not named after its account still loses the sign-in"
# The folder name is "renamed", and the account that owns it is the test's.
renamed="$workdir/renamed"
make_file "$renamed/Library/Keychains/login.keychain-db"
security_log="$workdir/security.log"
cat > "$workdir/security" <<'STUB'
#!/bin/bash
[ "$1" = dump-keychain ] && echo '    "svce"<blob>="com.klaay.klaayguard"'
exit 0
STUB
cat > "$workdir/lsregister" <<STUB
#!/bin/bash
[ "\$1" = -dump ] && printf 'path:       /gone/KlaayGuard.app (0x1)\nidentifier: com.klaay.app\n'
[ "\$1" = -u ] && echo "\$2" >> "$workdir/forgotten.log"
exit 0
STUB
# Deletes the one item, then reports that none is left.
cat > "$workdir/launchctl-keychain" <<STUB
#!/bin/bash
[ -e "$security_log" ] && exit 1
echo "\$*" > "$security_log"
STUB
chmod +x "$workdir/security" "$workdir/lsregister" "$workdir/launchctl-keychain"
out=$(SECURITY="$workdir/security" LSREGISTER="$workdir/lsregister" LAUNCHCTL="$workdir/launchctl-keychain" \
  bash -c ". '$UNINSTALL'; user_homes() { echo '$renamed'; }; remove_keychain_items; remove_launchservices_records" 2>&1)
echo "$out"
grep -q " -u $(id -un) .* delete-generic-password -s com.klaay.klaayguard " "$security_log" 2>/dev/null \
  || fail "the uninstall kept the sign-in of a user whose home folder has another name"
grep -qx /gone/KlaayGuard.app "$workdir/forgotten.log" 2>/dev/null \
  || fail "the uninstall kept the LaunchServices record of a user whose home folder has another name"

echo "==> sourcing the script runs nothing"
bash -c ". '$UNINSTALL'; echo sourced" | grep -qx sourced || fail "sourcing the script ran main"

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed"
  exit 1
fi
echo "PASS: the uninstall removes every KlaayGuard bundle, job and file, and spares what is not ours"
