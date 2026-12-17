# Sentry Setup for KlaayGuard

This document describes how Sentry error tracking is configured for the
KlaayGuard agent.

## Overview

KlaayGuard is a Rust-only Tauri app. There is no frontend, so there is no
JavaScript Sentry SDK. All reporting comes from the Rust process, configured
in `src-tauri/src/main.rs`.

The agent sends:

- panics and errors, with stack traces;
- lifecycle messages (collection start, `sign_in_token_saved`, update steps)
  that make remote debugging possible without log access.

It never sends collected osquery data. An event can hold the error text of a
system tool (`codesign`, `spctl`, `hdiutil`, `osqueryi`). That text names
files and tables, and no collected rows.

## Configuration

Configuration lives in `src-tauri/src/main.rs`:

- **DSN:** read from the `VITE_SENTRY_DSN` environment variable at process
  start. When it is not set, the DSN that `build.rs` baked in at build time
  applies. When both are empty, reporting is off.
- **Where the DSN comes from in a release:** each release workflow sets
  `VITE_SENTRY_DSN` from the `sentry_dsn` value of its build matrix. A staging
  build uses `logging.klaay.dev`, a production build uses `logging.klaay.com`,
  and a development build has none. Both DSNs point to GlitchTip project 3
  (Klaayguard). A DSN is not a secret, because it sits in every released
  binary.
- **Intake host:** use `logging.klaay.dev` or `logging.klaay.com` in a DSN.
  Only devices on the tailnet reach `glitchtip.tailbfbe03.ts.net`, and the
  agents run outside it. The two logging hosts answer only the intake paths.
- **Environment:** the `KLAAY_ENV` value (`production`, `staging`,
  `development`).
- **Sample rates:** `sample_rate: 1` sends every error and message.
  `traces_sample_rate: 0.1` sends one in ten traces.
- **Release:** set from the crate version with `sentry::release_name!()`.
- **PII:** `send_default_pii: false`. Crash telemetry must not carry client
  IPs or user identifiers. Do not enable this without a documented decision.
  The SDK sends no user. GlitchTip still adds an `ip_address` to the event
  from the connection: the two test events of PROD-8114 carry one that ends
  in `.0`.
- **Device name:** `server_name` is the fixed value `klaayguard`. Without it,
  the `contexts` integration sends the machine's host name.
- **Home folder:** an error text can hold a path in the user's home folder, and
  the path names the user. The `before_send` filter in
  `src-tauri/src/event_scrub.rs` runs on every event. It writes the home folder
  as `~` in every text of the event: the message, the breadcrumbs, the panic
  text, the stack frames and the extra data. On Windows it also writes the
  forms `C:\\Users\\name` (what `{:?}` prints) and `C:/Users/name`. The filter drops an event that it
  cannot read back. It hides only the home folder of the user who runs the
  agent. Any other text in an error stays as it is.
- **Stack traces:** `attach_stacktrace: true`.
- **Tags:** `component`, `os`, `arch`, and `app_version`.

The Rust dependency is declared in `src-tauri/Cargo.toml`:

```toml
sentry = { version = "0.49.3", default-features = false, features = [...] }
```

## Usage

Sentry initializes before the Tauri app starts. Panics are captured
automatically through the panic hook. Report manually with:

```rust
// Report an error
sentry::capture_error(&error);

// Report a message
sentry::capture_message("Something happened", sentry::Level::Info);
```

## Local testing

```bash
VITE_SENTRY_DSN=<your-dsn> KLAAY_ENV=development cargo tauri build
open src-tauri/target/release/bundle/macos/KlaayGuard.app
```

Use a DSN from the Klaayguard project (project 3) in GlitchTip, with a logging
host. Then check the project for the startup lifecycle messages.

## Troubleshooting

No events appear in GlitchTip:

1. Confirm the build had a DSN: `VITE_SENTRY_DSN` set when the process
   started, or baked in when the build ran.
2. Confirm the DSN is valid and project 3 exists in GlitchTip.
3. Check the local log at `~/Library/Logs/com.klaay.app/KlaayGuard.log` —
   panics are written there even when reporting is off.

## Resources

- [Sentry Rust Documentation](https://docs.sentry.io/platforms/rust/)
- GlitchTip project 3 (Klaayguard), organization `klaay`. Only devices on the
  tailnet reach it, at `glitchtip.tailbfbe03.ts.net`.
