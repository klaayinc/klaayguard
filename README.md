# KlaayGuard

[![Built with Tauri](https://img.shields.io/badge/built%20with-Tauri-FFC131.svg?logo=tauri)](https://tauri.app)

**KlaayGuard** is a tray-only desktop agent, written in Rust on Tauri 2. It
collects security-posture telemetry with a bundled copy of
[osquery](https://osquery.io) and reports it to the Klaay API once a day.
It has no window and no web frontend.

KlaayGuard is free software under GPL-3.0-or-later. See [License](#license).

Documentation:

- [Overview](docs/OVERVIEW.md) — what the agent does, in full
- [Employee Guide](docs/EMPLOYEE_GUIDE.md) — plain-language page for end users
- [Privacy Datasheet](docs/PRIVACY_DATASHEET.md) — exact data scope
- [Sentry Setup](docs/SENTRY_SETUP.md) — crash reporting

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant Agent as KlaayGuard Agent
    participant Browser as Default Browser
    participant API as Klaay API
    participant Osquery as osquery (bundled sidecar)

    %% Sign-in (first launch or after 401/403)
    Agent->>API: POST /cli_auth_requests (kind=loopback, code_challenge, redirect_port)
    API-->>Agent: request_id
    Agent->>Browser: Open {frontend}/login?app=klaayguard&request=REQUEST_ID
    Browser-->>Agent: GET 127.0.0.1:PORT/?code=ONE_TIME_CODE
    Agent->>API: POST /cli_auth_requests/claim (code, code_verifier)
    API-->>Agent: token
    Agent->>API: GET /me (validate token)
    API-->>Agent: 200 OK
    Agent->>Agent: Store token in OS credential store

    %% Collection loop
    loop At least every 5 minutes
        opt Token has fewer than 14 days left
            Agent->>API: POST /authenticate (Bearer token, upgrade mode)
            API-->>Agent: new 3-month token
            Agent->>Agent: Hold and store the new token
        end
    end
    loop Once a day
        Agent->>API: GET /klaayguard/config (Bearer token)
        API-->>Agent: Query set (id + optional SQL)
        Agent->>Osquery: Run each read-only query (--json)
        Osquery-->>Agent: Result rows
        Agent->>API: POST /klaayguard/data (JSON:API, Bearer token)
        API-->>Agent: 2xx
    end
```

Key properties:

- **The server defines the queries.** The agent has no hardcoded query list.
  A safety gate accepts only a single read-only `SELECT` or `WITH` statement.
- **One report a day, by the wall clock.** The loop sends when 24 hours have
  passed since the last report. Sleep does not stretch the day. A failed report
  is tried again 15 minutes later. The loop wakes when the next try is due, and
  at least every 5 minutes. After sleep, a try that fell due comes within
  5 minutes. The agent keeps the time of the last report in memory only, so a
  start of the agent reports at once.
- **No local database.** Rows go directly from osquery to the POST. Nothing
  is buffered on disk.
- **Retries:** on `429`, `5xx`, or network errors the agent retries after
  60 s, then 120 s. A `401`/`403` clears the in-memory token and opens
  sign-in instead. The agent then tries again with the stored token. The first
  try comes 15 minutes later. Each wait doubles, up to 24 hours.
  Each `401`/`403` opens sign-in again. With no stored token, the agent sends
  nothing and opens nothing.
- **Token renewal:** a token lasts three months. Once fewer than 14 days are
  left, the agent asks `POST /authenticate` for a new one. It checks on each
  wake of the collection loop, at least every 5 minutes, before any report. It names the
  token's own account when the token names one, then holds and stores the new
  token. It takes any token a `201` carries, because
  the server may already have revoked the old one; anything odd about it goes to
  the log and Sentry. A renewal that fails (network, `401`, `403`, `429`, `5xx`)
  keeps the current token. After a network error the agent asks again at the
  next wake; after a refusal, 6 hours later by the wall clock, sleep included.
  Only the collection cycle signs the agent out. One case the agent cannot tell from
  a network error: the server renewed and revoked the old token, but its reply
  never arrived. The next report, up to a day later, then gets a `401` and opens
  sign-in. The new token is saved beside the loop, so a keychain waiting on an unlock prompt does
  not hold up collection. A save the keychain refuses is tried again 6 hours
  later, not on every wake.
- **osquery is bundled.** It ships as a Tauri sidecar named
  `klaayguard-osqueryi`, so it never collides with a system osquery install.
  The agent needs no admin rights to run.
- **Tray only.** The menu shows sign-in state (green/red dot), the signed-in
  person, a countdown to the next fetch, and an Employee Hub link. "Sign out"
  shows at the bottom while signed in. There is no Quit, by design.

## Download

Signed builds are published on the
[GitHub releases page](https://github.com/klaayinc/klaayguard/releases).
Each release carries three variants — `development`, `staging`, `production` —
that differ only in their baked-in URLs. Customers use `production`, and its
file names carry no variant:

```
KlaayGuard_<version>_<macOS_universal|Linux_x86_64|Windows_x64>.<ext>
KlaayGuard_<version>_<macOS_universal|Linux_x86_64|Windows_x64>_<development|staging>.<ext>
```

Releases published before this naming end each production name in
`_production`.

- **macOS:** one universal build for Apple Silicon and Intel, shipped only as
  a `.pkg`, see below. Releases
  before the `.dmg` removal also hold a `.dmg` under the names `macOS_arm64`
  and `macOS_x64`.
- **Linux:** `.deb`, `.rpm`, and `.AppImage`.
- **Windows:** an `.exe` installer (NSIS), x64 only. It needs no
  administrator rights. Klaay does not sign it yet, so Windows shows a
  SmartScreen warning at the first run.

## Build from source

### Prerequisites

KlaayGuard is Rust only — no Node.js or frontend toolchain.

```bash
# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env

# Install the Tauri CLI (Rust, not npm)
cargo install tauri-cli --version "^2"

# Ruby and rake, to fetch the osquery sidecars — preinstalled on macOS
```

### Setup and build

```bash
git clone https://github.com/klaayinc/klaayguard.git
cd klaayguard

# Fetch the osquery sidecar for your platform (once). Downloads osquery
# 5.18.1 from the official GitHub release and verifies its SHA-256.
# On Windows, run ./.github/scripts/fetch-osquery-windows.ps1 instead.
rake

# Default environment is production
cargo tauri build

# Staging/development overrides (env feeds the build script defaults)
KLAAY_ENV=staging cargo tauri build
KLAAY_ENV=development cargo tauri build

# Platform targets
cargo tauri build --target aarch64-apple-darwin      # macOS Apple Silicon
cargo tauri build --target x86_64-apple-darwin       # macOS Intel
cargo tauri build --target x86_64-unknown-linux-gnu  # Linux
```

Run against a local Klaay stack (API on :3000, Klaay Frontend on :5173):

```bash
KLAAY_ENV=development VITE_API_BASE_URL=http://localhost:3000 VITE_FRONTEND_URL=http://localhost:5173 \
  cargo tauri build && open src-tauri/target/release/bundle/macos/KlaayGuard.app
```

### macOS installer (`.pkg`)

The release pipeline ships a double-click `.pkg` installer as the only macOS
installer. Its `postinstall` script ([`src-tauri/macos/scripts/postinstall`](src-tauri/macos/scripts/postinstall))
registers the launchd LaunchAgent **at install time**, so auto-start and the
`KeepAlive` auto-restart are active immediately — the user never has to
launch the app first.

The postinstall reuses the app's own logic through the `--install-agent` CLI
seam rather than re-implementing `launchctl` in shell; the app still
self-installs the agent on launch as an idempotent fallback. The in-app
auto-updater downloads the `.pkg`, checks that team `8QK45RW8QK` signed it,
unpacks it as the user, and swaps the app in. It does not run the package
scripts (the agent is already running during an update, so the first-launch
gap does not apply).

Building the signed installer requires a **Developer ID Installer** identity
(separate from the Developer ID Application cert used to codesign the `.app`),
provided to CI as the `APPLE_INSTALLER_CERTIFICATE` /
`APPLE_INSTALLER_CERTIFICATE_PASSWORD` secrets. Without them the macOS release
job fails. Build one locally with:

```bash
# after `cargo tauri build` has produced KlaayGuard.app
INSTALLER_SIGNING_IDENTITY="Developer ID Installer: …" \
  src-tauri/scripts/build-macos-pkg.sh \
  src-tauri/target/release/bundle/macos/KlaayGuard.app 1.2.3 KlaayGuard.pkg
```

## Configuration

### Environments

`KLAAY_ENV` selects the environment at build time. `src-tauri/build.rs` bakes
the matching URLs in as compile-time defaults:

| Environment | API | Klaay Frontend |
|---|---|---|
| `production` (default) | `https://api.klaay.com` | `https://app.klaay.com` |
| `staging` | `https://api.klaay.dev` | `https://app.klaay.dev` |
| `development` | `http://localhost:3000` | `http://localhost:5173` |

At runtime, an environment variable overrides the baked-in default. The final
fallback is production.

### Environment variables

All variables are optional.

| Variable | Default | Purpose |
|---|---|---|
| `KLAAY_ENV` | `production` | Selects build environment; also the Sentry environment tag |
| `VITE_API_BASE_URL` | per environment | Klaay API base URL |
| `VITE_FRONTEND_URL` | per environment | Klaay Frontend URL for sign-in and Employee Hub |
| `VITE_SENTRY_DSN` | empty (reporting off) | GlitchTip DSN; the release workflows set it per build |
| `KLAAYGUARD_COLLECTION_INTERVAL_SECONDS` | `86400` | Wall-clock time between two reports. Sleep does not stretch it |
| `KLAAYGUARD_COLLECTION_RETRY_SECONDS` | `900` | Wait before a new try after a failed report, and first wait of the signed-out tries |
| `KLAAYGUARD_UPDATE_INTERVAL_SECONDS` | `21600` | Update check interval (macOS, Windows, Linux AppImage; `.deb` and `.rpm` update through the package repository) |
| `KLAAYGUARD_FAILURE_FOCUS_DEBOUNCE_SECONDS` | `60` | Minimum gap between sign-in nudges |
| `KLAAYGUARD_TOKEN_RENEW_WITHIN_SECONDS` | `1209600` | Renew the token once it has less than this left (14 days) |
| `KLAAYGUARD_TOKEN_RENEW_RETRY_SECONDS` | `21600` | Least wall-clock time between two renewal requests the server answered |

### API endpoints

| Call | Purpose | Auth |
|---|---|---|
| `POST /cli_auth_requests` | Register the loopback sign-in | none |
| `POST /cli_auth_requests/claim` | Exchange the one-time code for a token | none |
| `GET /me` | Validate the token and name the signed-in person | Bearer |
| `POST /authenticate` | Renew the token in its last 14 days (upgrade mode) | Bearer |
| `GET /klaayguard/config` | Fetch the query set | Bearer |
| `POST /klaayguard/data` | Send collected rows | Bearer |
| `GET /klaayguard/updates/latest` | Update manifest | none |
| `GET /klaayguard/download/{asset_id}` | Update file | none |

## Automatic startup on macOS

KlaayGuard registers a user-level LaunchAgent at
`~/Library/LaunchAgents/com.klaay.klaayguard.plist` and launchd keeps it
running with `KeepAlive`.

- The app installs the agent on every launch (idempotent); the `.pkg`
  postinstall registers it at install time.
- Auto-start cannot be disabled. This keeps monitoring continuous.
- The agent is per-user. It runs only while that user is logged in.
- The `bootstrap` step is skipped when the app is not under `/Applications`.
  Launch from `/Applications`, not from Downloads.
- Only the bundle the LaunchAgent points at writes it. A build running from
  anywhere else — a developer binary, a copy on a mounted disk image — leaves it
  alone, and says so in the log.
- The LaunchAgent records the API base the app was **compiled** with, never the
  one in the environment. It injects `VITE_API_BASE_URL` into the agent it
  starts, so reading that back would write whatever the file already held, and a
  wrong value could never correct itself.
- A redirected agent also loses its credential. The keychain service name is
  chosen by the API base, and a non-production URL gets a hashed suffix, so the
  agent looks for its token under a name that holds nothing and finds none. A
  redirect therefore stops collection at the first request, not only at the next
  update check.

## One agent per user

Only one agent may run per login account, or the device reports its data twice
and the two copies fight over the sign-in state.

- macOS claims an exclusive `flock` on
  `~/Library/Application Support/com.klaay.app/agent.lock` before it starts
  anything else. A second agent finds the lock held and exits.
- The lock is per user, like the LaunchAgent above. Two accounts logged in at
  once run two agents. A machine-wide lock would need a path every account can
  write, and any account could take that lock first and leave the Mac with no
  agent at all.
- Linux and Windows use `tauri-plugin-single-instance`: a D-Bus name and a
  named mutex. Both are atomic, so neither needs the lock file.
- The lock name follows the API base the build was compiled against, so a
  development build runs alongside the installed production agent.
- The kernel releases the lock when the agent exits, so a crash never leaves a
  stale lock behind.

## Automatic startup on Windows

The installer writes a `Run` value under
`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. Windows starts the
agent at each logon.

- The value is per-user, so the installer needs no administrator rights.
- The agent runs only while that user is signed in.
- The uninstaller removes the value.
- `src-tauri/windows/hooks.nsi` holds the write and the removal.

A silent or passive install also starts the agent at once, so a machine does
not wait for its next logon. That start fails for an install running as SYSTEM
in session 0, because that caller is elevated and has no shell window.

### Installer exit code 1000

The installer exits `1000` when the files landed but the agent did not start.
What happens next depends on the account that ran the installer. The package
is per-user, so the files and the `Run` value land in that account's profile.

- A user-context install starts the agent at that person's next logon.
- A device-context install runs as SYSTEM. The files and the `Run` value sit
  in the SYSTEM profile, and no agent ever runs for the person. Device context
  is not supported. Deploy in user context.

Map `1000` in your deployment tool, because the tool decides pass or fail from
this number and does not know it. In Microsoft Intune, set the install
behavior to **User** and add `1000` to the app's return-code table as
**Success**. Do not add it as **Retry**: the cause does not clear on its own,
so every retry returns `1000` again. Windows Installer codes do not apply
here. This is an NSIS package: `0` is success, `1` is a user abort and `2` is
an abort by the script.

### Installer exit code 1001

The installer exits `1001` when it could not remove an earlier install. It
installs the new version anyway, so the machine keeps an agent. The earlier
install stays beside it. The usual cause is an `.msi` install in
`Program Files` and a person who declined the elevation prompt. Remove the
earlier install from **Settings > Apps**, then run the installer again. Map
`1001` the same way as `1000`: **Success**, not **Retry**.

## Earlier versions

Every installer removes every earlier KlaayGuard install before it installs
the new version. This holds on every path: interactive, silent, and the
self-update.

- **Windows.** The installer removes each KlaayGuard entry in Add/Remove
  Programs: per-user and per-machine, NSIS and `.msi`, in any folder. It keeps
  the sign-in. It cannot reach the per-user installs of other Windows accounts,
  because it runs as the user. `src-tauri/windows/hooks.nsi` holds the sweep.
- **macOS.** The `.pkg` preinstall stops and deletes every bundle with the
  identifier `com.klaay.app` in `/Applications` and in each `~/Applications`,
  whatever its name. It also removes the `KlaayGuard.plist` login job that
  v0.1.0 to v0.1.5 wrote. It keeps the current LaunchAgent and the sign-in.
  `src-tauri/macos/scripts/preinstall` holds the sweep.
- **Linux.** The package manager removes the earlier package: the same package
  on an upgrade, and the pre-rename `klaay` package through `Conflicts`,
  `Replaces` and `Obsoletes`. The postinstall replaces an agent that runs from
  an AppImage or from `/usr/bin/klaay` with the package agent. It also removes
  the `KlaayGuard.desktop` login entry that v0.1.0 to v0.1.5 wrote. An AppImage
  file is a download, not an install, so it stays on disk.

## Uninstall

One script per platform removes KlaayGuard completely. Each script removes
every install, login job and file that any released or development build
wrote, and the stored sign-in and device identity. Add `--dry-run`
(`-DryRun` on Windows) to list what the script removes without removing it.

Each release attaches the scripts as `KlaayGuard_uninstall_macOS.sh`,
`KlaayGuard_uninstall_Linux.sh` and `KlaayGuard_uninstall_Windows.ps1`.
`https://github.com/klaayinc/klaayguard/releases/latest/download/<name>`
serves the newest one, and the Employee Hub links there. A download has no
execute bit, so run it through its interpreter as below, with the downloaded
file in place of the path.

- **macOS.** Run `sudo bash src-tauri/macos/uninstall.sh` in Terminal. It
  covers every user on the Mac. A logged-out user's keychain is locked, so the
  script reports their keychain items; run it again while that user is logged
  in. Allow Terminal to access the Downloads folder when macOS asks: v0.1.12 to
  v0.1.15 can leave `~/Downloads/KlaayGuard-update.dmg` there, and without that
  access the script names the file and leaves it.
- **Linux.** Run `sudo sh src-tauri/linux/uninstall.sh`. It purges the
  `klaay-guard` and `klaay` packages and covers every user under `/home`. The
  Secret Service answers only inside a session, so a logged-out user keeps the
  stored sign-in until the script runs while they are logged in. It leaves
  `/etc/klaay/no-repo`, which an administrator writes.
- **Windows.** Run
  `powershell -ExecutionPolicy Bypass -File src-tauri\windows\uninstall.ps1`
  as the user who uses KlaayGuard. Run it as administrator to also remove a
  per-machine `.msi` install. Credential Manager and `HKCU` belong to one user,
  so each user who signed in runs it once.

| Platform | What the script removes |
| --- | --- |
| macOS | Each bundle with the identifier `com.klaay.app` or `com.klaay.app.<suffix>` in `/Applications` and `~/Applications`, whatever its name, with the self-update copies `.KlaayGuard.app.old-<pid>` and `.KlaayGuard.app.update-<pid>`. The launchd jobs `com.klaay.klaayguard` (v0.1.2 on), `KlaayGuard` (v0.1.0), `KlaayGuard-Dev`, `KlaayGuard-Staging` and `com.klaay.klaayguard-dev` (development builds), `com.klaay.klaayguard.watcher` and `com.klaay.klaayguard.keepalive`, and any other plist that starts a KlaayGuard bundle, backup copies included. The `com.klaay.app*`, `KlaayGuard*` and `com.klaay.klaayguard*` folders in `Application Support`, `Caches`, `HTTPStorages`, `Logs`, `Preferences`, `Saved Application State`, `WebKit` and the per-user temporary folders. The `/tmp/klaayguard*.log` files of v0.1.0 to v0.1.12 and the `/tmp/com_klaay_app_si.sock` socket of v0.1.6 to v0.1.12. Crash reports. The keychain services `com.klaay.klaayguard` and `com.klaay.klaayguard.<suffix>`. The LaunchServices records of each removed bundle and of the `com.klaay.app` data folders. The package receipt `com.klaay.klaayguard`. |
| Linux | The `klaay-guard` and `klaay` packages and their running agents, AppImage agents included. The login entries `klaayguard.desktop` and any autostart or menu entry that starts KlaayGuard. The `klaayguard://` handler in `mimeapps.list`. The `com.klaay.app*` folders in `~/.local/share`, `~/.config` and `~/.cache`, and `~/Library/Logs/com.klaay.app`, where v0.1.6 to v0.1.19 wrote the early log. AppImage files in `~/Applications`, `~/Downloads` and `~/.local/bin`. The Secret Service items of `com.klaay.klaayguard` and `com.klaay.klaayguard.<suffix>`. The package repository files and the rpm key `gpg-pubkey-dbdf659e`. |
| Windows | Each NSIS and `.msi` install in Add/Remove Programs with the publisher Klaay and the name `KlaayGuard` or `klaay`. The `KlaayGuard`, `KlaayGuard-Dev`, `KlaayGuard-Staging` and `klaay` Run values. A `klaayguard://` handler that starts KlaayGuard. The `com.klaay.app*` folders in `%LOCALAPPDATA%` and `%APPDATA%`, `%USERPROFILE%\Library\Logs\com.klaay.app`, the install folders, shortcuts and staged updates. The Credential Manager entries `auth_token.com.klaay.klaayguard*` and `device_identity.com.klaay.klaayguard*`. |

The scripts delete the device identity. A later install on the same machine
registers as a new device.

On macOS, two records can stay after the uninstall. Neither starts anything:

- launchd keeps an override record for each label that was ever enabled or
  disabled (`com.klaay.klaayguard`, `KlaayGuard` and others). The script
  deletes our records from
  `/private/var/db/com.apple.xpc.launchd/disabled.<uid>.plist` and reads the
  file back. Run from Terminal, the delete works. Run from a context macOS
  refuses that write, such as an AppleScript password dialog, the script
  prints a `NOTE` for each record it keeps. launchd also holds the records in
  memory, so `launchctl print-disabled` shows them until the next restart.
- The "Allow in the Background" list keeps the `com.klaay.klaayguard` entry
  for some minutes after the job file goes. macOS then removes it by itself.

`src-tauri/scripts/test-uninstall-every-version-macos.sh` installs, starts and
uninstalls every released version on a real Mac and checks for traces after
each one. It changes the Mac it runs on.

The scripts do not remove a system-wide osquery. Development builds before
commit `7085db2` installed one: the osquery `.pkg` on macOS, Chocolatey on
Windows, and the osquery apt or rpm repository on Linux. No release tag
carries that code. An osquery on a
customer machine belongs to the customer.

## Automatic updates

The agent checks `GET /klaayguard/updates/latest` at startup and then every
6 hours. Before it installs a newer version, it verifies the download.

On macOS, three ways:

1. SHA-256 hash against the release manifest.
2. `codesign --verify` plus the Klaay Apple Team ID on the leaf certificate.
3. `spctl --assess` (Gatekeeper / notarization).

On Windows and the Linux AppImage, the SHA-256 hash is the only gate, so the
agent refuses an update that carries no hash. On Windows it also re-reads the
staged installer and checks the hash again before it runs it.

If any check fails, the running agent stays untouched. On success:

- macOS replaces `/Applications/KlaayGuard.app`. Under launchd the agent exits
  and `KeepAlive` starts the new build; outside launchd it restarts itself.
  Exactly one of the two relaunches, never both.
- Linux replaces the AppImage file and restarts the agent.
- Windows runs the new installer with `/S /R`. The installer stops the old
  agent, installs over it, and starts the new one.

### Linux `.deb` and `.rpm`

The agent does not update a package install itself; the package manager does.
The production `.deb` and `.rpm` add Klaay's package repository at install, so
each new release arrives when the machine's user or admin updates it: `apt
upgrade`, `dnf upgrade`, or the desktop software updater (Ubuntu's Software
Updater, GNOME Software). On rpm the first update asks once to trust the Klaay
key.

Unattended updaters do not install it on their own. `unattended-upgrades`
takes only the origins it is configured for, and `dnf-automatic` cannot answer
the one-time key prompt (a package scriptlet cannot import the key itself: rpm
holds its database lock for the whole transaction). Silent upgrades were left
out of PROD-7007 on purpose.

- Repository: `https://pkg.klaay.com` (GitHub Pages on this repository). apt:
  `deb [arch=amd64 signed-by=/usr/share/keyrings/klaay.gpg] https://pkg.klaay.com/apt stable main`.
  rpm: `https://pkg.klaay.com/rpm/` with `gpgcheck=1`, `repo_gpgcheck=1` and
  `skip_if_unavailable=1`. apt fetches indexes by hash (`Acquire-By-Hash`), and
  each deploy keeps the previous indexes, so a CDN-cached file never mismatches.
- `linux/postinst.sh` (`register_package_repo`) writes the source and the key;
  `linux/postrm.sh` removes them on uninstall. `/etc/klaay/no-repo` opts a
  machine out.
- Only the production build carries the repository files
  (`linux/package-repo/`, added by `linux/package-repo.conf.json` in
  `release-linux.yml`). Development and staging packages stay off the
  repository, because the production build of the same package name would
  replace them. One exception: rpm runs the new postinstall before it removes
  the old files, so a staging rpm installed *over* a production one keeps the
  registration (see `linux/postrm.sh` for why it is left).
- After each `publish` run on `main`, `publish-package-repos.yml` checks
  whether the latest release is on `pkg.klaay.com`; if not, it rebuilds both
  repositories from the newest five published releases, signs them with the
  package key and deploys them. The signing waits for a reviewer in the
  `release` environment, which alone holds the key (besides 1Password). It is
  its own run, not a job in `release.yml`, so the next push to `main` cannot
  cancel it while it waits.
- `src-tauri/scripts/test-package-repo.sh` proves install, upgrade, a
  tampered index, uninstall and the opt-out on Ubuntu, Debian, Fedora and Rocky
  Linux in containers; CI runs it on every pull request.
- A `.deb` or `.rpm` installed before the repository existed (v0.1.72 and
  earlier) never joins it on its own: install the current package once by hand.

Updates never change the data-collection scope; the server config governs
that.

## Version management and releases

- CI computes the next version by bumping the patch of the latest published
  release tag (`.github/workflows/_prepare-release.yml`). The release tag is
  the only source of the version. The repository has no `VERSION` file, and
  `src-tauri/tauri.conf.json` has no version.
- The release workflow writes the version into `src-tauri/Cargo.toml` before
  building. Tauri reads it from there. The checked-in value is the `0.0.0`
  placeholder, so a build from the tree reports `0.0.0`.
  `.github/scripts/test-single-version-source.sh` enforces this in CI.
- Every push to `main` or `dev` builds all variants and uploads them to a
  draft release. On `main`, the draft is published and marked latest after
  all platform builds succeed. The update endpoint serves the latest release.

## Error monitoring

The Rust process reports crashes and lifecycle events to GlitchTip project 3
(Klaayguard). The staging and production release builds bake in a DSN on the
public intake host `logging.klaay.dev` or `logging.klaay.com`. A
`VITE_SENTRY_DSN` set at process start overrides it. Every error is sent
(`sample_rate` 1) and one in ten traces (`traces_sample_rate` 0.1).
`send_default_pii` is off, the device name is the fixed text `klaayguard`, and a
filter writes the user's home folder as `~` in every event. Events carry no
collected osquery data. They can carry the error text of a system tool. See
[docs/SENTRY_SETUP.md](docs/SENTRY_SETUP.md).

## Logs

- App log (macOS): `~/Library/Logs/com.klaay.app/KlaayGuard.log`
- App log (Linux): `~/.local/share/com.klaay.app/logs/KlaayGuard.log`
- App log (Windows): `%LOCALAPPDATA%\com.klaay.app\logs\KlaayGuard.log`
- launchd stdout/stderr (macOS): `~/Library/Logs/KlaayGuard/klaayguard.log` and
  `klaayguard.error.log`

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. In short:

1. Sign the [Contributor License Agreement](CLA.md). The bot asks on your first
   pull request.
2. Create a feature branch.
3. Make your changes. Run `cargo test`, `cargo fmt --all --check`, and
   `cargo clippy --all-targets -- -D warnings`.
4. Add a `// SPDX-License-Identifier: GPL-3.0-or-later` header to each new Rust
   file.
5. Open a pull request against `main`.

Report a security problem in private. Follow [SECURITY.md](SECURITY.md).

## License

KlaayGuard is free software under GPL-3.0-or-later. See [LICENSE](LICENSE).

- [NOTICE](NOTICE) — the bundled osquery binary and other third-party software.
- [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) — the license of every Rust
  dependency.
- [TRADEMARK.md](TRADEMARK.md) — the GPL covers the code, not the Klaay names or
  logo.
