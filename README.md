# Trollinstaller Terminus

**TrollStore Lite installer for iPhone 11 on iOS 27.2.1 — one tap, no package manager maze.**

Trollinstaller Terminus puts a complete rootless environment on your device with the Terminus kernel read/write engine and the momentarius PPL bypass, then installs **TrollStore Lite** as the only store, signed, trusted and registered.

## Supported configuration

| | |
|---|---|
| **Device** | iPhone 11 (`iPhone12,1`, A13 / h12, arm64e) |
| **iOS** | 27.2.1 (`24B156`) |
| **XNU** | `13432.42.3~28` |
| **Kernel UUID** | `080AA3DC-3398-33F9-BAAB-F900BF0D4D6C` |
| **Store** | TrollStore Lite 2.1.1 (only store bundled) |

Only this configuration is listed as supported; the app shows `iPhone 11 · iOS 27.2.1` and refuses other devices politely.

## Download

- **IPA:** [`TrollinstallerTerminus-unsigned.ipa`](../../releases/latest/download/TrollinstallerTerminus-unsigned.ipa)
- **SHA-256:** see `TrollinstallerTerminus-unsigned.ipa.sha256` next to the download
- **Release page:** [Releases](../../releases)

Sign the IPA with LCSign / eSign, delete any older copy of the app, and install.

## How it works

1. Open the app — status card shows **TrollStore Lite: Installed / Not Installed**.
2. Tap **Install TrollStore** (first run: pick **TrollStore Lite** on the *Select Store* screen and tap Continue).
3. The app runs the kernel exploit, PPL bypass, bootstrap, installs the bundled `trollstorelite.deb`, adds its cdhashes to the trust cache and registers it with LaunchServices through `uicache`.
4. TrollStore Lite appears on the Home Screen and installs unsigned IPAs directly.

## TrollStore Settings

The in-app **TrollStore** screen contains only what the store needs:

- **Reinstall TrollStore Lite** — re-installs the bundled package, repairs permissions, refreshes trust cache and re-registers the app (fixes "not registered" / missing icon in one tap).
- **Remove TrollStore Lite** — removes the app package (and any stale container copy) and refreshes the icon cache.

Quick tiles on the main screen: **TrollStore**, **Refresh Icons**, **Respring**, **Reboot**.

## iOS 27 registration fix

On iOS 27 embedded app registration is gated in `lsd` and expects a flat bundle dictionary with a user request context. This build ships updated `rootlesshooks` that:

- answers `-[_LSDModifyClient clientIsEntitledForEmbeddedRegistrationOperations]` with `YES`,
- flattens `_LSBundlePlugins` into sibling registration dictionaries and passes an `LSOperationRequestContext` with `targetUserID = 501`,
- restarts `lsd` before installation and retries `uicache -p` / `uicache -a` when registering TrollStore Lite.

The `lsd` restart + retry path is also applied on every bootstrap finalization, so a stale `lsd` from before the environment came up can no longer leave the package installed but unregistered (`NSOSStatusErrorDomain -54`).

## Step progress and stall protection (2.1.0)

The "Applying Bind Mount" phase is split into visible steps with a live timer:

1. Copying System Libraries — /usr/lib → .fakelib
2. Patching Dyld — AMFI patch + UUID tag
3. Merging DyldHook — MachOMerger
4. Signing Dyld — ad-hoc re-sign
5. Uploading Dyld TrustCache — adds the new dyld cdhash
6. Mounting FakeLib — jbctl internal fakelib mount
7. Reloading Icon Services / Checking TrollStore Lite / Registering TrollStore Lite

Every step runs on a worker thread with a hard timeout (120 s copy, 30 s patch,
45 s merge, 60 s sign, 20 s trustcache, 30 s mount, 240 s finalize). If a step
does not come back, the elapsed time is shown on the line and the app ends the
attempt with an explicit "Stuck at <step> for N seconds - stopped waiting"
error screen instead of sitting on Applying Bind Mount forever. jbctl spawns
and uicache runs are also waited on with 20 s / 8 s bounds.

## Repository layout

| Path | Purpose |
|---|---|
| `Application/.../Jailbreak` | Exploit pipeline, bootstrap, TrollStore Lite install/repair/register/remove |
| `Application/.../Resources` | 27.2.1 profile JSON, kernelcache, SPTM/TXM images, `trollstorelite.deb`, bootstraps |
| `Application/.../UI` | Native UIKit UI (main screen, status card, TrollStore settings) |
| `BaseBin` | Rootless basebin: `jbctl`, `libjailbreak`, hooks, `rootlesshooks` (ios 27 registration hooks) |
| `Packages` | Bundled helper packages (`pl27-settings`, …) |
| `scripts` | `build_trollstorelite.sh`, `verify_profiles.py` |

## Notes

- The IPA is unsigned; sign it before installing.
- TrollStore Lite and everything installed through it stay after a reboot; open Trollinstaller Terminus and tap **Install TrollStore** again after a reboot to bring the environment back up.
- IPAs downloaded from the App Store (FairPlay-encrypted) must be decrypted before TrollStore Lite can install them.
- After a reboot, **Reinstall TrollStore Lite** re-registers the store without touching your installed apps.

## License

See [LICENSE.md](LICENSE.md).
