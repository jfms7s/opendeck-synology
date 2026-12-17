# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A Rust [OpenDeck](https://github.com/nekename/OpenDeck) plugin (Linux x86_64 + aarch64 and Apple Silicon macOS, on the `openaction` crate) showing live, read-only status of one Synology NAS running DSM 7 on Stream Deck keys and dials: twelve actions (CPU, RAM, network, temperatures, disks, volumes, pools, a NAS Health summary of pools/disks/volumes, Storage I/O, iSCSI LUNs, DSM update). It signs in with 2FA (device token), pins self-signed certificates, and keeps secrets in the system keyring (Secret Service on Linux, the login Keychain on macOS). The README is the user-facing spec and holds the manual smoke-test checklist.

## Commands

```bash
cargo fmt --check                                   # CI gate
cargo clippy --all-targets --locked -- -D warnings  # CI gate
cargo test --locked                                 # no NAS, no OpenDeck, no keyring needed
cargo build --release --locked && node build.mjs --zip  # ./opendeck-synology.streamDeckPlugin (a release runs --release: dist/ + SHA256SUMS)
node build.mjs --check-only                         # Cargo.toml and manifest.json versions agree
cargo +1.88.0 check --all-targets --locked          # MSRV (CI: msrv, msrv-macos); needs the 1.88.0 toolchain
REQUIRE_REAL_FIXTURES=1 cargo test recorded         # parsers vs. local real NAS captures
TMPDIR=~/.cache/mutation-tmp CARGO_BUILD_JOBS=2 cargo mutants -j 2  # mutation testing (README "Mutation testing")
```

CI also cross-builds aarch64 and starts it under qemu (`aarch64`), runs the macOS job with the real Keychain round trip (`macos`) and `cargo-deny` (`advisories`); none of these run locally.

## Architecture

`actions.rs` (one generic `MetricAction` per metric, from the single `kinds!` list) → `instances.rs` (one render task per visible key/dial; redraws only on change) → `services.rs` (`Services`: settings applied through one ordered queue (`receive_global`), the current `ConnectionState` (epoch, the one `dsm::Session`, where the password was found, keyring retries used; `reconnect` replaces it whole), the five `poller::Poller`s (`Pollers`, one per endpoint), the `ConnStatus` and display watch channels, the connection epoch, the keyring wait (`keyring_step`: `KeyringPending` after `KEYRING_PATIENCE`), refusal (`KeyringRefused`, re-asked on a key press or save) and retry (`retry_keyring_later`, `KEYRING_RETRIES` per connection)) → `dsm/` (`endpoint.rs` which API/method/parser per endpoint, `api.rs` discovery, `session.rs` login/re-login/2FA, `transport.rs` HTTP + `tls.rs` pinning verifier, `model.rs` parsing). `metrics.rs` (pure: poll state → `Reading`) → `render/` (pure SVG / dial JSON). `secrets.rs` (`Vault`: keyring, settings-file fallback, migration), `inspector.rs` (settings panel protocol), `metric.rs` (the catalogue, incl. per-metric panel fields). Design and history: the vault, `~/git/obsidian-vault/personal/projects/opendeck-synology/` (`specs/` has the as-built architecture).

## Hard rules

- **Never retry a failed login.** Codes 400-404 and 406-410 (`AuthError`; 405 is not a credentials error and surfaces as `DsmError::Api`, see `AuthError::from_login_code`) block the session until the user acts (`Session.blocked`, pollers pause on `needs_user()`); retrying a wrong password or 2FA code trips DSM's auto-block. Only 105/106/107/119 get one silent re-login, shared by all callers via the session `generation`; a 105 confirmed on that fresh login is believed for `DENIAL_MEMORY` (one hour) per session, API and method (one method of an API can be denied while another works), without another re-login. Never send an empty or malformed 2FA code.
- **One session, one connection epoch.** Every late callback (poll result, device token, firmware lookup) checks `Services::is_current(epoch)`; the poller's `generation` guards its own state. Log the old session out only after the pollers moved off it.
- **No secret in a URL, a log line or `Debug` output.** All DSM parameters go in the POST body; settings-panel payloads are never logged; `Credentials` and `FallbackSecrets` redact `Debug`; error text drops URLs.
- **Secrets are scoped to account + scheme + host + port** (`Connection::secret_scope`). The plugin only speaks HTTPS: a connection saved with `https: false` (settings from before 0.7.0) goes to `ConnStatus::HttpsRequired` before any keyring read or request, and the scope string keeps its scheme so saved HTTPS secrets keep their keyring names. Only with no keyring at all (`StoreError::Unavailable`: no Secret Service on the bus, no macOS keychain) may the password go to the settings file (the panel must say so); a keyring that refuses (`StoreError::Refused`: denied/dismissed prompt, locked collection) keeps it in memory for this run only, under the same scope check; `Vault::read` checks that memory copy before the keyring, since the keyring may still hold the value it replaced. The device token never goes to the file. A refused read is not retried automatically (each try may prompt): it waits for a key press or a save. `secrets::classify` decides the split per OS.
- **Keep `keyring`'s `async-secret-service` (Linux) and `apple-native` (macOS) features.** keyring enables backends per OS; without the OS's feature a build silently uses an in-memory mock store and loses every secret. CI guards both: the `test` job's "Linux keyring backend is linked" step (`cargo tree … -i secret-service | grep`) and the `macos` job's real Keychain round trip.
- **Certificates:** trust only the fingerprint the user saw (`trust_certificate(fp)`); never add an "accept any certificate" path. Redirects are never followed.
- **No zero for missing data**: an absent field shows `N/A`/`Missing`, unknown DSM state words count as a warning.
- Version lives in `Cargo.toml`, `Cargo.lock` and `assets/manifest.json`; `build.mjs` refuses a `Cargo.toml`/`manifest.json` mismatch, and `--locked` catches a stale `Cargo.lock`. Releases: push a `vX.Y.Z` tag → draft release with bundle + `SHA256SUMS`, its notes holding the README smoke checklist unticked (`scripts/release-body.mjs`, between the README's `smoke-checklist` markers) → publish by hand after the smoke checklist. The run is recorded per release in the vault at `personal/projects/opendeck-synology/releases/vX.Y.Z-smoke.md` (template: `releases/smoke-template.md`) and linked from the release notes.
- `tests/fixtures/real/` holds captures from the author's NAS and stays git-ignored; committed fixtures are hand-written (`tests/fixtures/dsm7/` copies the real response shapes).

## Conventions

- Conventional Commits; PRs squash-merged to `main`; CI actions are pinned to commit SHAs.
- Project docs (specs, plans, reviews, issues) live in the Obsidian vault at `~/git/obsidian-vault/personal/projects/opendeck-synology/`, not in this repo; follow the vault's `CLAUDE.md`.
- Behaviour bugs get a failing test first (fake NAS: `dsm::fake::FakeDsm`, fake keyring: `secrets::MemoryStore`; never the real keyring or a real NAS in tests). The one exception is the `#[ignore]`d `keyring_round_trip`, which CI runs on its throwaway macOS runner to prove secrets really persist.
- User-visible changes go in the README (actions, setup, smoke-test checklist).
- A change to architecture, platforms, CI jobs or a hard rule also updates the as-built spec in the vault (`specs/2026-09-26-opendeck-synology-design.md`).

## PR quality gate

The PR quality gate fails if duplication, dead code, complexity, cognitive complexity, CRAP or coverage get worse than `.quality-baseline.json`. It also fails if one improved and the baseline wasn't lowered. The fix is to copy the JSON between the `----- BEGIN .quality-baseline.json -----` and `----- END .quality-baseline.json -----` markers in the CI log into `.quality-baseline.json` in the same PR.
