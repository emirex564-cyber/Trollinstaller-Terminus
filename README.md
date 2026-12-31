<div align="center">

<img src="zenmine_icon_1024.png" width="160" alt="Zenmine icon" />

# Zenmine

**A clean, modern iOS 27 jailbreak for A12/A13 (arm64e) — built on Dopamine, powered by Terminus + momentarius.**

[![Platform](https://img.shields.io/badge/platform-iOS%2027.0-111111?style=flat-square&logo=apple)](https://github.com/xz4dra/zenmine)
[![Device](https://img.shields.io/badge/device-iPhone%2011%20(A13)-00e676?style=flat-square)](https://github.com/xz4dra/zenmine)
[![Build](https://github.com/xz4dra/zenmine/actions/workflows/build_ipa.yml/badge.svg)](https://github.com/xz4dra/zenmine/actions/workflows/build_ipa.yml)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE.md)

[Download](https://github.com/xz4dra/zenmine/releases) · [Profile table](#device--profile-support) · [Build](#building) · [Credits](#credits)

</div>

---

## What is Zenmine?

Zenmine is the public fork of the [Dopamine](https://github.com/opa334/Dopamine) 3.x codebase for **iOS 27.0** on **A12/A13 arm64e** devices. It keeps the proven Dopamine architecture and bundle identifier **`com.opa334.Dopamine`** so existing preboot bootstraps and app containers continue to work, while replacing the kernel/PPL stack with a profile-driven pipeline:

- **Terminus** — ANE-based kernel read/write (`KRW`) with a socket carrier, h12 redirect geometry, and a bundled exact-build profile.
- **momentarius** — PPL/SPTM bypass with windowed verified physical writes, private writable TLB-eviction pages, and dynamic `vm_map`/`pmap` offsets.
- **Offline profile manifest** — `ZenmineProfiles.json` selects an exact `<machine>-<build>.json` profile by device model, build, XNU major, and kernel UUID/SHA256.
- **iOS 27 userspace fixes** — SMR-safe ucred borrowing, iOS 27 uicache registration (`registerContainerizedApplicationWithInfoDictionaries`), Sileo 2.5.1 helper/persona + mobile/APT permission repair, `PL27Settings` PreferenceLoader bridge for iOS 27 SwiftUI Settings, and secure dyldhook handling.

## Validated on hardware

| | |
|---|---|
| **Device** | iPhone 11 (`iPhone12,1`, A13 / h12, arm64e) |
| **iOS** | 27.0 beta 4 (`24A5390f`) |
| **XNU** | `xnu-13432.0.94.502.2~2` |
| **Kernel UUID** | `7AE98A77-D924-3683-84C2-C08E675BF3AB` |
| **Kernel SHA256** | `023cd1efa2e9bbb04e73dde6fa19c6f85eb58954848debff2931f92178347163` |

End-to-end verified: KASLR slide, KRW ready, momentarius init, windowed physical writes, bootstrap, userspace reboot, Sileo 2.5.1 registration, and package sources.

## Features

- One-tap jailbreak flow with offline profile validation and fail-closed error messages
- Persistent offline kernelcache / `sptm.img4` / `txm.img4` resources
- "Select Store" picker with **TrollStore Lite** only (Sileo and Zebra removed in this fork)
- Self-healing Sileo & APT repair (mobile/`_apt` directory permissions for Sileo `Downloads`/caches and APT `lists`/`sileolists`, out-of-tree `sources.list.d` backup & sanitization, stale BigBoss cache cleanup, and `apt-get update` validation)
- Bundled `PL27Settings` package (`Packages/pl27-settings`) restoring PreferenceLoader tweak preference panes inside iOS 27 SwiftUI Settings via `libprefs.dylib`
- Rootless `/var/jb` Procursus bootstrap, ElleKit tweak injection, and mobile password / `sudo` setup
- Zenmine branding: custom app icons, adaptive launch screen, and updated Credits screen with fork attribution

### TrollStore Lite (o4tv build)

The installer ships **TrollStore Lite 2.1.1** built from
[o4tv/TrollStore](https://github.com/o4tv/TrollStore) branch `lite-ios27` (commit `8362bdf`):
the iOS 27 `registerContainerizedApplicationWithInfoDictionaries` registration fix, the
`developerMode` runtime availability check and ad-hoc signing with explicit identifiers
(`com.opa334.TrollStoreLite` / `com.opa334.TrollStoreLite.trollstorehelper`, CodeDirectory
`CS_ADHOC` flag). It is an arm64 rootless package:

- `Application/Dopamine/Resources/trollstorelite.deb` — `var/jb/Applications/TrollStoreLite.app`
  (TrollStoreLite + trollstorehelper)
- `PkgManagers.plist` — **TrollStore Lite is the only store** on the "Select Store" screen: Sileo
  and Zebra are no longer offered and their `.deb` packages are not bundled; the installer only
  installs TrollStore Lite (a stale Sileo/Zebra selection from an older build falls back to it)
- `DOBootstrapper` — `finalizeBootstrap` installs the bundled deb via `dpkg -i` whenever
  `TrollStoreLite.app` is missing, and `repairTrollStoreLite` sets the binary permissions and adds
  the cdhashes of both executables to the jailbreak trust cache (same path Sileo uses on iOS 27)
- `scripts/build_trollstorelite.sh` — rebuilds the deb from the o4tv source with Theos

## Device / profile support

| Chip | ANE | Models | iOS / XNU | ANE planes (read L/H, write L/H) | Profile | Status |
|---|---|---|---|---|---|---|
| A13 | h12 (subtype 3) | `iPhone12,1` | 27.0 (`24A5390f`, XNU 13432) | 237 / 238, 93 / 94, post-link `0x2700` | `iPhone12,1-24A5390f.json` | ✅ Hardware validated |
| A13 | h12 (subtype 3) | `iPhone12,1` | 27.2.1 (`24B156`, XNU `13432.42.3~28`) | 235 / 236, 91 / 92, post-link `0` | `iPhone12,1-24B156.json` | ✅ Profile + CI verified · device test pending |
| A13 | h12 (subtype 3) | `iPhone12,3`, `iPhone12,5`, `iPhone12,8` | 27.x (XNU 13432) | 237 / 238, 93 / 94, post-link `0x2700` | `<machine>-<build>.json` needed | Template ready |
| A12 | h11 (subtype 2 expected) | `iPhone11,2`, `iPhone11,4`, `iPhone11,6`, `iPhone11,8` | 27.x (XNU 13432) | 235 / 236, 91 / 92, post-link `0` (inferred) | `<machine>-<build>.json` needed | Template only |

Profile data lives in `Application/Dopamine/Resources/ZenmineProfiles.json`; templates are `A13-h12.profile.template.json` and `A12-h11.profile.template.json`. The A13 `geometry_variants` table lets each exact-build profile pin the h12 planes it was derived with (redirect `237/238, 93/94` on 24A5390f, legacy `235/236, 91/92` on 24B156).

### iPhone 11 iOS 27.2.1 (`24B156`) port

Ported from [EliasGabr/Dopamine-iPhone11](https://github.com/EliasGabr/Dopamine-iPhone11) without changing the Zenmine pipeline:

- Exact-build profile `iPhone12,1-24B156.json` (kernel UUID `080AA3DC-3398-33F9-BAAB-F900BF0D4D6C`, decompressed kernel SHA256 `31bfa6e44934c0cfce3a1633eab90f27555cb285b6f417402965bcf8eca07a9e`) plus bundled `kernelcache.iPhone12,1-24B156`, `sptm.iPhone12,1-24B156.img4` and `txm.iPhone12,1-24B156.img4` extracted from the 27.2.1 IPSW.
- Terminus: profile-driven legacy h12 geometry (`235/236`, `91/92`, post-link `0`) and bulk/socket addresses derived from the exact `kernelcache.release.iphone12b`; the existing `KRWTargetConfigure` legacy plan is used as-is.
- momentarius: `iPhone12,1` + `24B156` included in the exact page-table-walk SPTM bypass path.
- Terminus transport: H12 clone/direct model loads retry ANE timeout errors (two extra attempts, 1 s apart), matching the iPhone 11 fork.
- `python3 scripts/verify_profiles.py` checks the manifest/profile/kernelcache pins; CI runs it before building.

See [IPHONE12,1-24B156.md](IPHONE12,1-24B156.md) for derivation details and the pre-release checklist.

Adding a new device/build:

1. Extract the decompressed kernelcache, `sptm.img4`, and `txm.img4` from the exact IPSW.
2. Record `kernel_sha256` and `kernel_uuid` and place a lara-f2 schema profile at `Application/Dopamine/Resources/<machine>-<build>.json`.
3. Add a `status: "validated"` entry to `ZenmineProfiles.json` and bundle the new files in `Application/Dopamine.xcodeproj`.
4. Build and verify on hardware before enabling the entry.

## Installation

1. Download the latest `Zenmine-ios27-unsigned.ipa` from the [Releases](https://github.com/xz4dra/zenmine/releases) page.
2. Sign the unsigned IPA with your own certificate / `LCSign`.
3. Install to your device and open **Zenmine**.
4. Tap the Install TrollStore Lite button once. The app validates the offline profile, runs the exploit chain, installs/repairs the bootstrap, picks TrollStore Lite on the Select Store screen, and reboots userspace.

> The bundled IPA is **unsigned** on purpose. Do not install a build from an untrusted source.

## Building

Requirements: macOS with Xcode 16+/latest stable, Procursus toolchain, THEOS, and `trustcache`.

The repository ships a GitHub Actions workflow (`.github/workflows/build_ipa.yml`) on `macos-15` and a `codemagic.yaml` workflow (`ios-unsigned-ipa`, `mac_mini_m2`).

```bash
# GitHub Actions (automatic on push to main or manual workflow_dispatch)
# Artifact: zenmine-ios27-ipa (Zenmine-ios27-unsigned.ipa + .sha256)
```

Local high-level steps:

```bash
# 1. Build BaseBin + Packages with THEOS
gmake -C BaseBin BUILD_STANDALONE=0 NIGHTLY=0
gmake -C Packages BUILD_STANDALONE=0 NIGHTLY=0

# 2. Build unsigned Release app
xcodebuild -project Application/Dopamine.xcodeproj \
  -scheme Dopamine -configuration Release -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  -derivedDataPath build/DerivedData \
  ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" \
  CODE_SIGN_ENTITLEMENTS="" DEVELOPMENT_TEAM="" clean build

# 3. Stage Payload/Zenmine.app, strip signatures, package Zenmine-ios27-unsigned.ipa
```

The workflow verifies the bundle contents, arm64/arm64e slices, bundled profile/firmware images, and `UILaunchScreen={}` before packaging.

## Repository layout

```
Application/Dopamine/          Zenmine app UI, jailbreak flow, resources
  Exploits/Terminus/           ANE kernel exploit (KRW)
  Exploits/momentarius/        A12/A13 PPL/SPTM bypass
  Resources/                   offline profiles, kernelcache/sptm/txm, Sileo helpers
BaseBin/                       libjailbreak, XPF, hooks, boomerang, jbctl, dopamine
Packages/                      bootstrap helper packages
Standalone/                    standalone tooling
zenmine_icon_*.png             app icon source assets
zenmine_logo_*.png             Zenmine logo assets
```

## Credits

- **Zenmine fork** — [xz4dra](https://github.com/xz4dra)
- **Upstream Dopamine** — [opa334](https://github.com/opa334), [kok3shidoll](https://github.com/kok3shidoll), and all Dopamine contributors
- **ElleKit** — [évelyne](https://github.com/evelyneee)
- **Procursus** — [Procursus Team](https://github.com/ProcursusTeam)
- **Sileo** — [Amy While](https://github.com/elihwyma)
- **Fugu15 / Fugu15 Rootless** — [Pinauten](https://github.com/pinauten)
- **XPF / ChOma / libgrabkernel2 / opainject / kfd / weightBufs / dimentio / plooshinit** — see `THIRD_PARTY_LICENSES/`

The full in-app credits list is available under **Settings → Credits**.

## License

MIT — see [LICENSE.md](LICENSE.md). Upstream Dopamine notices and third-party licenses are preserved in `THIRD_PARTY_LICENSES/` and bundled license files.
