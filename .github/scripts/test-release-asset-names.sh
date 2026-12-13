#!/usr/bin/env bash
# A customer saves the installer under its release name, so a production name
# carries no environment. Staging and development names keep theirs. This runs
# the upload steps of the Linux and Windows release jobs as they are written,
# with a stand-in for gh.
#
# Run from the repository root: bash .github/scripts/test-release-asset-names.sh
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }

repo="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/bin"
cat > "$work/bin/gh" <<'STUB'
#!/bin/bash
# gh release upload <tag> <file>... --repo <repo> --clobber
shift 3
for arg in "$@"; do
  [ "$arg" = "--repo" ] && break
  echo "$arg" >> "$UPLOADS"
done
STUB
chmod +x "$work/bin/gh"

# uploads <workflow> <job> <build> -> the file names the job uploads
uploads() {
  local tree="$work/tree"
  rm -rf "$tree"

  mkdir -p "$tree/.github/scripts"
  local validator
  for validator in validate-linux-deb.sh validate-linux-rpm.sh; do
    printf '#!/bin/bash\nexit 0\n' > "$tree/.github/scripts/$validator"
    chmod +x "$tree/.github/scripts/$validator"
  done

  local linux="$tree/src-tauri/target/release/bundle"
  mkdir -p "$linux/appimage" "$linux/deb" "$linux/rpm"
  printf '#!/bin/bash\necho type2-runtime\n' > "$linux/appimage/KlaayGuard.AppImage"
  touch "$linux/deb/KlaayGuard.deb" "$linux/rpm/KlaayGuard.rpm"

  local windows="$tree/src-tauri/target/x86_64-pc-windows-msvc/release/bundle/nsis"
  mkdir -p "$windows"
  touch "$windows/KlaayGuard-setup.exe"

  ruby -ryaml -e '
    job = YAML.load_file(ARGV[0]).dig("jobs", ARGV[1])
    matrix = job.dig("strategy", "matrix", "include").find { |row| row["build"] == ARGV[2] }
    step = job["steps"].find { |s| s["run"].to_s.include?("gh release upload") }
    print step["run"].gsub(/\$\{\{ *matrix\.(\w+) *\}\}/) { matrix.fetch(Regexp.last_match(1)) }
  ' "$repo/.github/workflows/$1" "$2" "$3" > "$work/step.sh"

  : > "$work/uploads"
  (
    cd "$tree"
    env PATH="$work/bin:$PATH" UPLOADS="$work/uploads" \
      VERSION=9.9.9 RELEASE_TAG=v9.9.9 GITHUB_REPOSITORY=klaayinc/klaayguard \
      bash "$work/step.sh"
  ) > "$work/log" 2>&1 || { cat "$work/log" >&2; fail "the upload step of $1 ($3) failed"; }
  cat "$work/uploads"
}

# check <build> <the name suffix of that build>
check() {
  local got want
  got="$(uploads release-linux.yml build-upload-linux-x86_64 "$1")"
  want="$(printf 'KlaayGuard_9.9.9_Linux_x86_64%s.%s\n' "$2" AppImage "$2" deb "$2" rpm)"
  [ "$got" = "$want" ] || fail "the Linux $1 job uploads: $(echo $got)"

  got="$(uploads release-windows.yml build-upload-windows-x64 "$1")"
  [ "$got" = "KlaayGuard_9.9.9_Windows_x64$2.exe" ] || fail "the Windows $1 job uploads: $(echo $got)"
}

check development _development
check staging _staging
check production ""

# The package repository is rebuilt from the last five releases, so it must
# take the production packages under both names and no other build's.
mkdir -p "$work/repo-bin" "$work/repo-tree"
cat > "$work/repo-bin/gh" <<'STUB'
#!/bin/bash
assets() {
  case "$1" in
    v9.9.9) printf 'KlaayGuard_9.9.9_Linux_x86_64%s\n' .deb .rpm _staging.deb _staging.rpm _development.deb ;;
    v9.9.8) printf 'KlaayGuard_9.9.8_Linux_x86_64%s\n' _production.deb _production.rpm _staging.deb _staging.rpm ;;
  esac
}
case "$2 $*" in
  "list "*) printf 'v9.9.9\nv9.9.8\n' ;;
  "view "*"--json tagName"*) echo v9.9.9 ;;
  "view "*"--json assets"*) assets "$3" ;;
  "download "*)
    tag="$3"; shift 3
    dir=""; patterns=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --dir) dir="$2"; shift ;;
        --pattern) patterns+=("$2"); shift ;;
      esac
      shift
    done
    for name in $(assets "$tag"); do
      for pattern in "${patterns[@]}"; do
        if [[ "$name" == $pattern ]]; then touch "$dir/$name"; fi
      done
    done
    ;;
esac
STUB
chmod +x "$work/repo-bin/gh"

ruby -ryaml -e '
  steps = YAML.load_file(ARGV[0]).dig("jobs", "build-sign", "steps")
  print steps.find { |s| s["name"] == "Download the newest production packages" }.fetch("run")
' "$repo/.github/workflows/publish-package-repos.yml" > "$work/download.sh"

(cd "$work/repo-tree" && env PATH="$work/repo-bin:$PATH" GITHUB_REPOSITORY=klaayinc/klaayguard bash "$work/download.sh") \
  > "$work/log" 2>&1 || { cat "$work/log" >&2; fail "the package download step failed"; }
got="$(cd "$work/repo-tree/packages" && LC_ALL=C ls)"
want="KlaayGuard_9.9.8_Linux_x86_64_production.deb
KlaayGuard_9.9.8_Linux_x86_64_production.rpm
KlaayGuard_9.9.9_Linux_x86_64.deb
KlaayGuard_9.9.9_Linux_x86_64.rpm"
[ "$got" = "$want" ] || fail "the package repository takes: $(echo $got)"

echo "PASS: only a production installer carries no environment in its name"
