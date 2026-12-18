# OpenDeck Synology

An [OpenDeck](https://github.com/nekename/OpenDeck) plugin that turns Stream Deck keys
and dials into a live, read-only status panel for a Synology NAS running **DSM 7**.
It is modelled on *DeckPulse Synology DSM 7* from the Elgato Marketplace, and adds
dial support and sign-in for DSM accounts with **2-factor authentication**.

## Actions

Every action works on a key and on a dial. Pressing a key or a dial refreshes it now,
unless its **On press** setting says *Open DSM*: then a press (a dial push or a touch
tap too) opens the NAS's DSM login page in your default browser instead, at the host and
port saved in the connection. The browser warns about a self-signed certificate on the
way in, as for any visit. While keys show `Keyring` / `Press to retry`, a press asks the
keyring again even on an *Open DSM* key.

| Action | Shows | Turning the dial |
|---|---|---|
| CPU | usage % | usage → 1 / 5 / 15 min load average |
| RAM | memory in use, as %, used of total or free | percent → used of total → free |
| Network | throughput of all interfaces or one | in → out → combined |
| System Temperature | the NAS's system sensor | - |
| Disk Temperature | one disk, or the hottest | each disk → hottest |
| Disk Health | S.M.A.R.T. OK / Warning / Failing, one disk or the worst | each disk → worst |
| Volume | how full, as %, used of total or free space (`2.0 TB free`) | each volume |
| Storage Pool | Normal / Degraded / Rebuild 43 % | each pool |
| NAS Health | `OK` and `1 pool · 3 disks · 1 volume`, or the worst problem by name (`Failing` · `Drive 2`) | each problem (doesn't move when all is well) |
| Storage I/O | how busy the disks are: busy %, read or write rate, or IOPS (read + write), for all disks, one disk or one volume | busy → read → write → IOPS |
| iSCSI LUNs | `3 h` and `4 LUNs` (the age of the oldest of the LUNs' newest snapshots), or the worst LUN by name (`No snap` · `k8s-csi-pvc-…`) | each LUN → all LUNs |
| DSM Update | up to date, or the pending version | - |

Numeric actions have **warn** and **critical** thresholds (the key turns amber or red).
The defaults are CPU 70/90 %, RAM 80/95 %, system temperature 60/70 °C, disk temperature
50/60 °C, volume 80/90 %, Storage I/O 80/95 % busy and iSCSI LUNs 26/50 h since the newest snapshot (the colour and the dial's bar follow
busy % in every view; LUN thresholds are in hours); network thresholds are off until you set them, in MB/s. In the
*Free* view the bar still shows % used. A Volume key can instead alarm on **GB free**
(*Thresholds: GB free*): it turns amber or red when free space drops to the warn or
critical value, and these thresholds are off until you set them (switching between
% and GB clears the values typed for the other). Keys
reading the same data share one request to the NAS, every 5 s for CPU, RAM, network and Storage I/O,
30 s for system temperature, 60 s for disks, volumes, pools and NAS Health, 5 min for iSCSI
LUNs (one request plus one per LUN, at most 32 LUNs), and 6 h for DSM Update; pressing a key refreshes it at once.

**NAS Health** has no thresholds of its own: it turns red for a degraded or crashed pool
or volume, a failing disk, or a volume over 90 %, and amber for anything else not normal
(a rebuild, a check, an unknown state word), a volume over 80 % or a disk at 50 °C or
more. It names the worst item; its colour is always the worst level, even while the dial
shows a lesser problem. It reads the same storage data as the other storage keys, so it
adds no request to the NAS.

**iSCSI LUNs** shows each LUN's state and the age of its newest snapshot. A LUN turns red
when it is degraded or crashed and amber for any other state that is not normal (an unknown
word included), and amber or red when its newest snapshot is older than the warn or
critical threshold (default 26 / 50 h, so a nightly snapshot goes
amber after one missed run). A LUN with no snapshot, or whose snapshots could not be read,
is amber (`No snap`, `N/A`). The key shows the oldest age while all is well and otherwise
the worst LUN by name; set a target to follow one LUN. LUNs past the 32nd are only counted
(`+N more`). It needs an account allowed to read SAN Manager's LUNs and their snapshots
(otherwise the key shows `Denied`; the other keys are unaffected). It only reads: it never takes or deletes
snapshots.

When the NAS stops answering, keys keep the last value and turn grey with a `!` after
three failed refreshes in a row; they never drop to a misleading zero. Retries back off
(the wait doubles after each failure, up to 5 minutes), so three failures take about
seven refresh intervals after the last good value - 35 s for a key refreshing every 5 s,
7 minutes for the 60 s storage keys. Adding or removing keys during an outage doesn't
cut the backoff short; pressing a key retries at once. Keys recover by themselves on the
first successful refresh.

## Setting up

1. Add any Synology action and open its settings.
2. Enter the NAS's host or IP address, the port (5001 for HTTPS), your DSM account and
   password, then **Save and connect**. The host is a name or address only: one with
   `@`, `?`, `#`, `%`, `\` or spaces in it is refused, since it could send the password
   to another site than the one it shows. These are shared by every key; the password is
   stored in the system keyring (GNOME Keyring / KWallet via Secret Service on Linux,
   the login Keychain on macOS), not in OpenDeck's settings file. The panel says where
   it actually is (see [Without a keyring](#without-a-keyring-flatpak)).
   On macOS, the build that saved a secret can read it back without asking. Each new
   release is a new binary (signed ad hoc, not by a registered developer), so after an
   update macOS is expected to ask once per saved secret - the password and, with 2FA,
   the device token - whether `opendeck-synology` may use it: choose **Always Allow**
   (the first Mac smoke run will confirm the prompt count). Expect this prompt only right
   after you installed an update. A prompt at any other time means the binary changed
   without you: choose Deny. Until you
   answer, keys show `Keyring` / `Allow access` and the settings panel keeps
   responding. If you choose Deny, keys show `Keyring` / `Press to retry` and the plugin
   does not ask again by itself: press a key or save in the panel to get the prompt
   back. A password you save while the Keychain refuses it is kept in memory only until
   OpenDeck restarts, never in OpenDeck's settings file; the panel says so.
3. **Self-signed certificate** (the DSM default): the panel shows the certificate's SHA-256
   fingerprint. Compare it with DSM › Control Panel › Security › Certificate, then
   **Trust this certificate**. Only that exact fingerprint is trusted: if the NAS presents
   another one by the time you click, nothing is pinned and the panel shows the new one.
   If the certificate later changes, keys show `Cert` and the panel warns that someone may
   be intercepting the connection; only trust the new fingerprint once you have checked it
   on the NAS. A trusted (pinned) certificate is accepted for any name you reach the NAS
   by, since users often use its IP address. A certificate that is valid for the host name
   against the system's certificate authorities (e.g. Let's Encrypt on a `synology.me`
   name) is accepted too, pinned or not - so a pin adds trust in the NAS's own
   certificate but doesn't restrict publicly valid ones.
4. **2FA**: when the status says *Needs 2FA code*, enter a code from your authenticator app.
   DSM then remembers this computer (it appears under Personal › Security › Trusted devices),
   so you're not asked again - not even after restarting OpenDeck or the NAS. Removing the
   device there makes the plugin ask for a code once more.

The **Disk Temperature**, **Disk Health**, **Volume**, **Storage Pool** and **NAS Health**
actions read DSM's storage manager API, which DSM usually only allows for members of the
*administrators* group. With a non-admin account those five show `Denied`; the rest work.
Once DSM has refused the storage API, the plugin believes it for an hour instead of signing
in again on every poll, so a permission granted in DSM can take up to an hour to show.
**Save and connect** in the panel checks again at once; pressing a key doesn't.

A wrong password or 2FA code is never retried automatically, so the plugin can't trip
DSM's auto-block. An empty or malformed 2FA code is never sent at all. If your IP does
get blocked, unblock it in Control Panel › Security › Protection.

### HTTPS only

The plugin only connects over HTTPS (DSM's default port is 5001), so the password never
crosses the network unencrypted. Versions before 0.7.0 had an HTTPS checkbox; a
connection saved with it unticked still loads, but nothing is sent: every key shows
`HTTPS` / `Open settings` and the panel says HTTPS is required. Set the port to 5001
(enable HTTPS in DSM under Control Panel › Login Portal if needed), enter the password
again and **Save and connect**.

### Without a keyring (Flatpak)

On Linux, if no Secret Service keyring can be used - most often because OpenDeck runs
as a **Flatpak**, which can't reach it unless allowed - the password is kept in OpenDeck's
settings file instead, and the panel says so. The 2FA device token is then only kept in
memory, so a code is asked for again after each OpenDeck restart. To let the Flatpak use
the keyring:

```bash
flatpak override --user --talk-name=org.freedesktop.secrets me.amankhanna.opendeck
```

then restart OpenDeck and save the password again. Only a missing keyring (no Secret
Service on the bus, or no keychain on macOS) sends the password to the settings file. If
the keyring is there but says no - an unlock or access prompt dismissed or denied, a
locked collection - a password you save is kept in memory only until OpenDeck restarts,
and the panel says so. If the keyring can't be reached yet (e.g. Secret Service not up
right after logging in), keys show `Keyring` and the plugin tries again a few times; if it
refused, keys show `Keyring` / `Press to retry` and the plugin waits for a key press or a
save before asking again, so no prompt keeps coming back. While the keyring waits for you
(an unlock prompt), keys show `Keyring` / `Allow access` and the settings panel keeps
responding; once you answer, the plugin connects.

## Privacy

The plugin talks only to the NAS you configure. No analytics, telemetry or third-party
services. Every DSM parameter, including the password, is sent in the request body,
never in a URL; redirects are never followed, so the login can't be bounced elsewhere; and
nothing secret is written to the log.

## Installing

Download the latest `.streamDeckPlugin` and `SHA256SUMS` from
[Releases](https://github.com/jfms7s/opendeck-synology/releases) and check the download
with `sha256sum -c SHA256SUMS` (on macOS: `shasum -a 256 -c SHA256SUMS`). The checksum
file comes from the same release, so it only catches a corrupt download; to check the
bundle was built by this repository's Release workflow, verify its provenance with the
[GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify opendeck-synology.streamDeckPlugin --repo jfms7s/opendeck-synology
```

Then either
double-click it (if your file manager associates the extension with OpenDeck) or unzip
it into OpenDeck's plugin folder - `~/.config/opendeck/plugins/` on Linux,
`~/Library/Application Support/opendeck/plugins/` on macOS - and restart OpenDeck. The
bundle runs on Linux x86_64 and aarch64 and on macOS with Apple Silicon.

On macOS, installing through OpenDeck is expected to leave no quarantine mark (the Mac
smoke test checks this). A bundle unzipped by hand (e.g. in Finder) is marked as
downloaded and Gatekeeper refuses to start the binary. Only after the checksum and
attestation checks passed, clear the mark on the plugin binary alone:

```bash
xattr -d com.apple.quarantine ~/Library/Application\ Support/opendeck/plugins/com.jfms7s.synology.sdPlugin/opendeck-synology-aarch64-apple-darwin
```

## Development

```bash
cargo fmt --check                                  # the same checks CI runs
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked                                # unit tests, no NAS needed
cargo +1.88.0 check --all-targets --locked         # MSRV (CI: msrv, msrv-macos); needs the 1.88.0 toolchain
cargo build --release --locked && node build.mjs --zip   # ./opendeck-synology.streamDeckPlugin
cargo test keyring_round_trip -- --ignored         # check the system keyring works (CI does this on macOS)
scripts/render-icons.sh                            # regenerate icons (needs ImageMagick 7)

# Record redacted responses from a real NAS into tests/fixtures/real/ (git-ignored).
# PIN_SHA256 is the certificate fingerprint the settings panel shows.
PIN_SHA256=ab12... scripts/capture-fixtures.sh nas.lan jf
REQUIRE_REAL_FIXTURES=1 cargo test recorded        # then check the parsers against them
```

The toolchain is pinned in CI (`rust-version` in `Cargo.toml` is the oldest supported
Rust). CI also cross-builds aarch64 and starts it under qemu (`aarch64`), runs the macOS
job with the real Keychain round trip (`macos`) and `cargo-deny` (`advisories`); none of
these run locally. Releases: bump the version in `Cargo.toml`, `Cargo.lock` and
`assets/manifest.json`, then push a `vX.Y.Z` tag; the Release workflow checks, builds both
Linux architectures and the macOS one, and creates a **draft** release with the bundle
and `SHA256SUMS`. The draft's notes hold the smoke-test checklist below, unticked
(`scripts/release-body.mjs` copies it from this README); publish the draft only after
running it.

## Mutation testing

[cargo-mutants](https://mutants.rs/) 27.1.0 checks that the tests fail when the code
changes. The settings are in `.cargo/mutants.toml`.

```bash
cargo install --locked cargo-mutants@27.1.0
mkdir -p ~/.cache/mutation-tmp
TMPDIR=~/.cache/mutation-tmp CARGO_BUILD_JOBS=2 cargo mutants -j 2
```

- **Scope:** the core modules: `src/dsm/`, `services.rs`, `secrets.rs`, `poller.rs`,
  `settings.rs`, `status.rs`, `logging.rs`, `inspector.rs` and `main.rs`. A run over all
  of `src/` took more than 45 minutes, so the presentation and key glue (`metrics.rs`,
  `metric.rs`, `format.rs`, `render/`, `actions.rs`, `instances.rs`) are left out; their
  unit tests still run. Also left out: the plugin wiring in `main.rs` that no test can
  reach without a running OpenDeck (`main`, `OpenDeckSettings::save`,
  `GlobalEvents::plugin_ready`), and `KeyringStore`'s `get`/`set`, which talk to the real
  keyring and are tested only by `keyring_round_trip` (ignored; CI runs it on macOS).
  Like `cargo test`, every mutant runs against the fake NAS and the in-memory keyring;
  none reaches the system keyring or a NAS.
- **Baseline:** 89.8% on 2026-12-05 (554 mutants: 317 caught, 70 timed out, 44 missed,
  123 unviable and left out; about 38 minutes locally with `-j 2`). Score = (caught +
  timeout) / (caught + timeout + missed).
- **Threshold:** 84 (baseline floor minus 5), the `threshold` input in
  `.github/workflows/mutation.yml`: the full run fails below it. Raise it as the score
  improves; don't lower it to get a red run through.
- **Report:** `mutants.out/` (`missed.txt` lists the survivors, `outcomes.json` the counts,
  `log/` one log per mutant).
- **CI:** `.github/workflows/mutation.yml` calls `opendeck-plugin-ci`'s reusable
  `mutation.yml`. Every Monday at 05:37 UTC (and on demand with
  `gh workflow run mutation.yml`) it runs every mutant and checks the threshold. That
  job may take 180 minutes (`timeout-minutes`): the full run takes about 38 minutes
  locally and roughly 2.5 times that on GitHub. On pull requests touching `src/`,
  `Cargo.toml`, `Cargo.lock` or `.cargo/mutants.toml` it mutates only the changed lines
  and only reports; it never blocks a merge and is not a required check. Both upload
  `mutants.out/` as the `mutation-report` artifact (14 days).
- **Equivalent mutants:** when a surviving mutant can't change behaviour, add an
  `exclude_re` entry matching its name (as `cargo mutants --list` prints it) to
  `.cargo/mutants.toml`, with a comment giving the reason. Don't skip a mutant just
  because no test catches it; add the test.

## Manual smoke-test checklist

Run this against a live OpenDeck + Stream Deck (with dials) and a DSM 7 NAS with 2FA,
before publishing a release, and record the result per item (pass / fail / **not run**, with
why - e.g. "NAS has a public certificate"). Each release's draft notes start with this list,
unticked: tick or annotate each item there before publishing. The full run (date, OpenDeck
and DSM versions, certificate type, platform, and per-item notes) goes in that release's
smoke log, `releases/vX.Y.Z-smoke.md` in the maintainer's project notes (kept outside this
repository), which the release notes link. Items that need a self-signed certificate can't
pass against a NAS with a publicly trusted one.

<!-- smoke-checklist:start (scripts/release-body.mjs copies everything up to the end marker into each draft release) -->

- [ ] Fresh install: keys show `Set up`; saving the connection with a self-signed
      certificate shows its fingerprint; trusting it moves on to *Needs 2FA code*.
- [ ] Entering a wrong 2FA code shows *Wrong 2FA code*; the right one connects, and the
      device appears under DSM › Personal › Security › Trusted devices.
- [ ] Restarting OpenDeck reconnects without asking for a code.
- [ ] Locking the login keyring (e.g. in Seahorse) and restarting OpenDeck: when the
      unlock prompt appears, keys show `Keyring` / `Allow access` and the settings panel
      still opens and shows the status; after unlocking, keys connect.
- [ ] Locking the login keyring, restarting OpenDeck and dismissing the unlock prompt:
      keys show `Keyring` / `Press to retry` and no prompt comes back by itself; pressing
      a key brings the prompt back, and unlocking connects.
- [ ] A wrong password shows *Wrong account or password* and DSM's log shows exactly one
      failed login, not one per refresh.
- [ ] Each of the twelve actions shows a sensible value on a key and on a dial; rotating each
      dial cycles as described above and the subject line shows `‹ … n/m ›`.
- [ ] Setting a CPU warn threshold below the current load turns the key amber.
- [ ] A Volume key set to *Show as: Free* shows the same free space as DSM's Storage
      Manager; with *Thresholds: GB free* and a warn value above that free space it turns
      amber, and the panel's labels read *Warn below (GB free)*.
- [ ] Storage I/O: while a large file copies to the NAS, a key on its volume shows the
      write rate rising and busy % above idle; the rates roughly match DSM's Resource
      Monitor › Disk / Volume (confirms the units: bytes and operations per second).
- [ ] An iSCSI LUNs key shows the LUN count and the newest snapshot's age (not
      `Error · DSM …`); a LUN whose newest snapshot is older than the warn threshold turns
      the key amber.
- [ ] A key, and a dial (push and touch), set to **On press: Open DSM** opens the DSM
      login page of the saved NAS in the browser and does not refresh; a key left on
      *Refresh* still refreshes.
- [ ] Unplugging the NAS's network cable: keys turn grey with `!` about seven refresh
      intervals after the last good value (35 s for CPU) and recover by themselves after
      reconnecting.
- [ ] Rebooting the NAS: keys go stale, then recover without a 2FA prompt.
- [ ] Replacing the DSM certificate (or pinning a wrong one by editing the settings):
      keys show `Cert` and the panel warns that the certificate changed before offering
      to trust the new fingerprint.
- [ ] Switching °C/°F redraws temperature keys immediately.
- [ ] OpenDeck's config folder (`~/.config/opendeck/`, or
      `~/Library/Application Support/opendeck/` on macOS) contains no password (grep for
      it), unless the panel says the password is in OpenDeck's settings file.
- [ ] An out-of-range port (e.g. 70000) shows an error and keeps what was typed.
- [ ] Pressing Verify with an empty 2FA field sends nothing (DSM's log shows no failed
      sign-in).
- [ ] After all of the above, DSM › Control Panel › Security › Account activity (or
      Resource Monitor › Connections) lists at most one `OpenDeck` session for the account.
- [ ] The settings panel shows the DSM version in its status line with only a CPU key on
      the deck.

On a Mac (Apple Silicon), with the release bundle installed through OpenDeck:

- [ ] `xattr -l` on the installed `opendeck-synology-aarch64-apple-darwin` shows no
      `com.apple.quarantine`.
- [ ] On a fresh install, saving the connection stores the password in the Keychain
      (note whether a prompt appears); the panel says the password is in the keyring.
- [ ] Update path: build the plugin locally (`cargo build --release && node build.mjs --zip`),
      install that, save the connection, then install the draft over it and restart
      OpenDeck. One Keychain prompt per saved secret appears; until it is answered keys
      show `Keyring` / `Allow access` and the settings panel still opens. After **Always
      Allow** they connect, and another restart shows no prompt. (Record the prompt count and correct the setup notes if it differs.)
- [ ] Choosing **Deny** at the Keychain prompt after an update: keys show `Keyring` /
      `Press to retry` and no prompt comes back by itself; pressing a key asks again.
- [ ] Saving the password and choosing **Deny** at the Keychain prompt: the panel says the
      password is kept in memory until OpenDeck restarts, keys connect, and
      `~/Library/Application Support/opendeck/` contains no password (grep for it).
- [ ] Keychain Access lists the password and device token under `com.jfms7s.synology`.
- [ ] Self-signed certificate: trusting the fingerprint works as on Linux.
- [ ] After a 2FA login, restarting OpenDeck reconnects without a code and without a
      Keychain prompt.
- [ ] Keys and a dial show values and update.
<!-- smoke-checklist:end -->

## License

MIT — see [LICENSE](LICENSE).
