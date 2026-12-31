# GermGuardian Tray (Windows)

## Easy setup (from the source code)

Download the source (**Code**, then **Download ZIP**) and unzip it. Then:

- **Windows:** double-click `setup.bat`.

A small window offers **Start app**, **Build single program** and **Add shortcuts**. It installs what is needed, and asks before installing Python or other tools.
The menu itself runs on Python; if you only want to build, you can run the build script directly instead.

A Windows 11 system tray app for GermGuardian's Wi-Fi/BLE-connected air purifiers' BLE
control board. Originally based on protocol details in
[NicholasBly/GermGuardianBLE](https://github.com/NicholasBly/GermGuardianBLE) (an iOS
app), but the command encryption and pairing scheme — which that project never
solved — have since been reverse engineered from the original app's compiled binary and
implemented natively here in C#.

<p align="center">
  <img src="app_image.jpg" alt="GermGuardian Tray screenshot" width="320">
</p>

## Why?

I have a GermGuardian purifier sitting near my PC, and I don't like sideloading apps onto
my phone — so a native Windows app made more sense for me than the unofficial mobile hack.

## Status

The app controls the physical purifier over native Windows WinRT BLE — no USB
Bluetooth dongle or raw-HCI stack required. Power, all five fan speeds, Auto mode,
timer, UV, and live status all work. Local-key recovery from an existing paired
device (gear menu → "Recover localKey") is proven end-to-end on real hardware.

Pairing a genuinely new, never-before-paired unit is implemented (mirroring the
proven recovery flow) but not yet verified against real hardware — the only
physical unit available for testing already has a working key. If you have an
unpaired GermGuardian unit, see [Testers wanted](#testers-wanted) below.

## How this was reverse engineered

NicholasBly's project got the original app's UI working again (GermGuardian's own web
servers, which the app's WebView pointed at, had gone dead) but never cracked the actual
BLE command encryption or pairing scheme. Getting from there to a real, native Windows
implementation combined several techniques, each filling in gaps the others couldn't:

- **A second, non-phone BLE central** (a TP-Link UB500 USB dongle driven via
  [Bumble](https://github.com/google/bumble)/raw HCI) to test hypotheses against the real
  purifier independent of Windows' own BLE stack.
- **Intercepting the real phone's Bluetooth traffic** — Apple's Bluetooth diagnostic
  profile plus a triggered sysdiagnose captured full HCI-level traffic between the real
  app and the real purifier, decoded with a from-scratch parser. This revealed the actual
  characteristic map, write order, and chunk framing — no vendor SDK or documentation was
  ever available.
- **Intercepting the phone's WiFi/HTTPS traffic** to the vendor's cloud API — the CRAM
  auth handshake and local-key recovery/pairing calls round-trip through a live
  Aplix/"Hubea" backend (`a.iots.net`).
- **Static disassembly of the original app's compiled iOS binary** (radare2, no jailbreak
  needed) to recover the actual AES-CTR-like command encryption scheme.

The complete, cross-sourced technical record — protocol details, GATT map, the
authentication handshake, chunk framing, and encryption scheme — is in
[REVERSE_ENGINEERING.md](REVERSE_ENGINEERING.md).

The unit used for all physical testing is a GermGuardian APZ-451 / CDAP4500BCA. The
protocol itself (ASPE data types, the CRAM auth handshake, chunk framing) is driven by
the same `Purifier` object in the vendor's `guardian.js` regardless of model, so it
should apply to any GermGuardian unit that pairs through the same phone app — but each
*physical unit* still needs its own pairing key recovered/established individually.

**Scope note:** this repository is just the app itself — the raw reverse-engineering
material it was built from (packet captures, the original IPA, disassembly notes,
Bumble/raw-HCI scripts, one-off extraction scripts) was kept separately and isn't
included here. Nothing under it is required to build or run the app.

## Testers wanted

This has only ever been run against one physical unit (a GermGuardian APZ-451 /
CDAP4500BCA). The protocol should apply to other GermGuardian models/units, but that's
untested — if you have a GermGuardian purifier and are willing to try this, here's what
would actually be useful to know:

- **Does "Add / recover device" work on your unit at all** — hold Link, gear menu → "Add /
  recover device (hold Link)…". This is the basic "does this app work on a purifier that
  isn't the one it was built against" test.
- **A genuinely new/never-paired unit** — the most important untested case. Everything so
  far has only ever recovered an *existing* key from an already-paired unit; the
  mint-a-brand-new-key path has never been exercised against real hardware.
- **A different model number** — does the same protocol/pairing flow work on a
  GermGuardian model other than APZ-451/CDAP4500BCA?
- **Multiple purifiers** — if you own more than one, does the app correctly treat them as
  separate devices, and does switching between them in the top-bar dropdown work cleanly?
- **Long-running stability** — does normal control stay solid over a longer session, or
  does it eventually need a Recover/restart?

If you try any of this, what happened (worked / didn't / how far it got) is useful either
way — the gear menu's Diagnostics report shows a live log of exactly what the app tried,
useful to include if something goes wrong.

## What's implemented

- System tray icon with a window (Devices / Diagnostics / Status / Control tabs).
- BLE advertisement scanning, with automatic correlation of a device's multiple
  simultaneous BLE identities (GATT + pairing beacon) into one logical entry, and
  automatic filtering of the visually-identical BwGateway accessory from the purifier
  picker.
- Generic GATT client: connect, enumerate every service/characteristic, subscribe to
  notifications, read, and write raw hex. Works against any BLE peripheral, not just
  this device.
- A full port of the "ASPE" (Aplix Serial Packet Exchange) framing the original app
  uses on top of GATT, and the GermGuardian-specific data layout on top of it (power,
  fan speed, auto mode, timer, UV, air quality, filter/UV-bulb hours).
- The full command encryption scheme, reverse engineered by disassembling the original
  app's compiled ARM64 binary — not guessed, not documented anywhere else. See
  [REVERSE_ENGINEERING.md](REVERSE_ENGINEERING.md) for the algorithm.
- Local-key recovery from an already-paired device's cloud-stored data, and a
  not-yet-hardware-verified new-device pairing flow.
- A fully automated candidate-trial engine that finds/connects the right device,
  applies a known-good key when available, and drives the proven priming/auth sequence
  with no manual clicking required.

## What's new

### v1.1.1

- Updated from .NET 8 to .NET 10 LTS. .NET 8 support ended on 2026-11-10; the program is still self-contained, so there is nothing new to install.
- Only one copy runs at a time: starting it again says it is already running in the notification area.

## Requirements

- Windows 11 (or Windows 10 1809+) with a Bluetooth LE radio.
- .NET 10 SDK, only if building from source (not needed for the release download below).

## Download

Grab the latest release zip from the [Releases](../../releases) page — it contains a
single self-contained `GermGuardianTray.exe` (no .NET install required) plus this README and
`app_image.jpg`.
Unzip it anywhere and run the exe.

**Windows will likely show a SmartScreen warning** ("Windows protected your PC") the first
time you run it, since it isn't signed with a paid code-signing certificate. This is normal
for a free, small open-source tool — click **More info → Run anyway**. If you'd rather
verify the exe yourself first, it's built directly from this source by the
[release workflow](.github/workflows/release.yml), so you can always build it yourself
instead (see below).

## Build & run from source

```
dotnet build
dotnet run
```

Or run **`build_windows.bat`** to produce the same self-contained single-file
`GermGuardianTray.exe` the releases use, in a `publish/` folder. The GitHub **Release**
workflow runs that same `build_windows.bat`, then publishes `GermGuardianTray-vX.Y.Z-windows-x64.zip`
holding the program, `README.md` and `app_image.jpg`.

## Support

If you find this project useful, you can support my work on [Ko-fi](https://ko-fi.com/nehegl).

[![Support me on Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/nehegl)
