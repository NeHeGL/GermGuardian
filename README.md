# GermGuardian Tray (Windows)

A Windows 11 system tray app for GermGuardian's Wi-Fi/BLE-connected air purifiers' BLE
control board. Originally based on protocol details in
[NicholasBly/GermGuardianBLE](https://github.com/NicholasBly/GermGuardianBLE) (an iOS
app), but the command encryption and pairing scheme - which that project never
solved - have since been reverse engineered from the original app's compiled binary and
implemented natively here in C#.

<p align="center">
  <img src="app_image.jpg" alt="GermGuardian Tray screenshot" width="320">
</p>

## Why?

I have a GermGuardian purifier sitting near my PC, and I don't like sideloading apps onto
my phone - so a native Windows app made more sense for me than the unofficial mobile hack.

## How this was reverse engineered

NicholasBly's project got the original app's UI working again (GermGuardian's own web
servers, which the app's WebView pointed at, had gone dead) but never cracked the actual
BLE command encryption or pairing scheme - the purifier just ignored anything sent to it.
Getting from there to a real, native Windows implementation took a genuinely long
back-and-forth, most of it fighting Windows specifically rather than the protocol itself
(see "Current status" below for the blocker-by-blocker account - WinRT was wrongly
suspected of being architecturally incapable for a while, a raw-HCI USB dongle was tried
as a workaround, and the real fix turned out to be a missing authentication step, not a
Windows limitation at all).

No single technique got there alone - each filled in gaps the others couldn't:

- **A second, non-phone BLE central** (a TP-Link UB500 USB dongle driven via
  [Bumble](https://github.com/google/bumble)/raw HCI) to test hypotheses against the real
  purifier independent of Windows' own BLE stack, and to prove the protocol could work from
  a central other than the phone at all.
- **Intercepting the real phone's Bluetooth traffic** - Apple's Bluetooth diagnostic
  profile plus a triggered sysdiagnose captured full HCI-level traffic (Apple's
  PacketLogger format) between the real app and the real purifier, decoded with a
  from-scratch parser. This is what revealed the actual characteristic map, write order,
  and chunk framing - no vendor SDK or documentation was ever available.
- **Intercepting the phone's WiFi/HTTPS traffic** to the vendor's cloud API (the CRAM
  auth handshake and the local-key recovery/pairing calls all round-trip through a live
  Aplix/"Hubea" backend, `a.iots.net`) - this is what eventually explained a months-old
  "the pairing server is dead" dead end: it wasn't dead, requests were just being sent to
  the wrong path on that host.
- **Static disassembly of the original app's compiled iOS binary** (radare2, no jailbreak
  needed - the binary itself is unencrypted) to recover the actual AES-CTR-like command
  encryption scheme, since none of the above captures could reveal an algorithm from
  ciphertext alone.

Full session-by-session detail, including the specific missteps and how each was
diagnosed, is in [REVERSE_ENGINEERING.md](REVERSE_ENGINEERING.md).

The unit used for all physical testing is a GermGuardian APZ-451 / CDAP4500BCA (JM1
`000D932B` - see `REVERSE_ENGINEERING.md`). The protocol itself (ASPE data types, the
CRAM auth handshake, chunk framing) is driven by the same `Purifier` object in the
vendor's `guardian.js` regardless of model, so it should apply to any GermGuardian unit
that pairs through the same phone app - but each *physical unit* still needs its own
pairing key recovered/established individually (`KnownDeviceKeys` is keyed per JM1 ID,
not per model), so a different unit isn't automatically drivable out of the box just
because the protocol matches.

## Testers wanted

This has only ever been run against one physical unit (a GermGuardian APZ-451 /
CDAP4500BCA). The protocol should apply to other GermGuardian models/units (see above),
but that's untested - if you have a GermGuardian purifier and are willing to try this,
here's what would actually be useful to know:

- **Does "Add / recover device" work on your unit at all** - hold Link, gear menu → "Add /
  recover device (hold Link)…". This is the basic "does this app work on a purifier that
  isn't the one it was built against" test.
- **A genuinely new/never-paired unit** - the most important untested case. Everything so
  far has only ever recovered an *existing* key from an already-paired unit; the
  mint-a-brand-new-key path (`generateLocalKey`) has never been exercised against real
  hardware. If you have a purifier that's never been paired to the phone app, this is the
  one test that would close the biggest open question in the project.
- **A different model number** - does the same protocol/pairing flow work on a
  GermGuardian model other than APZ-451/CDAP4500BCA?
- **Multiple purifiers** - if you own more than one, does the app correctly treat them as
  separate devices (each keeps its own name/key), and does switching between them in the
  top-bar dropdown work cleanly?
- **Long-running stability** - does normal control (power/speed/UV/timer) stay solid over
  a longer session, or does it eventually need a Recover/restart?

If you try any of this, what happened (worked / didn't / how far it got) is useful either
way - the gear menu's Diagnostics report shows a live log of exactly what the app tried,
useful to include if something goes wrong.

## Current status — read this first (2026-07-24)

**The app now controls the physical purifier through Windows WinRT BLE. A USB Bluetooth
dongle/raw-HCI stack is not required.** The earlier conclusion below that WinRT could not
work was disproved after the real two-stage authentication sequence was recovered:

1. Cloud CRAM through the still-live Zeemote IoTS endpoint
   `https://a.iots.net/imper`.
2. Bring-up and `f012=0001` local-key selection.
3. Local AES-ECB CRAM using the stored device key.
4. AES-CTR-like encrypted, vendor-chunked ASPE data on `00000012`, with responses on
   `00000010` and transport ACKs on `00000013`.

Power, speeds 1–5, Auto, timer, UV, and live status have all worked against JM1
`000D932B`. The largest deterministic reliability failure was traced to the chunk sequence:
the purifier stops ACKing at sequence 16 even though the wire field is six bits, so the tray
now wraps safely through `1..15`. It also detects any remaining missing transport ACKs,
performs a full software session recovery, and retries instead of immediately requiring a
physical power cycle.

**Local-key recovery — proven on Windows (2026-07-24 ~08:12):** gear menu
**Recover localKey (hold Link)…** recovers the plaintext key end-to-end and matched the
known `000D932B` value `<redacted - real per-device key, not published>`. Flow:

1. Cloud CRAM (`/imper` getChallenge / verifyResponse).
2. Live IoTS `getRegistryModeData` on **`https://a.iots.net/setup`** (not `/imper`) → 32 raw bytes.
3. Write those bytes to BLE `f010` as a 2-chunk carousel (`01…` then `82…` — bit 7 on the **final** chunk).
4. Write keyId `00 01` to `f012`, read encrypted carousel from `f011`.
5. IoTS `decryptLocalKey` on **`/setup`** → plaintext 16-byte key.

Earlier HTTP 400s on key APIs were from posting to `/imper`. An inverted carousel header
(`81` instead of `01`) caused ATT `0x03` on `f010` until fixed. After recover, the tray
auto-reconnects the normal control session (recover uses a throwaway link).

Full details: [REVERSE_ENGINEERING.md](REVERSE_ENGINEERING.md) § “Local-key recovery /
first-time pair”.

**Pairing a genuinely new (never-paired) device — implemented, NOT verified (2026-07-25):**
`IotsCramClient.GenerateLocalKeyAsync` (the `generateLocalKey` request) was added, mirroring
`DecryptLocalKeyAsync`'s proven shape, for the case a real new owner would hit: a unit with
no key at all yet. This is **not** the same as the proven recovery flow above, and it hasn't
been run against real hardware - the only physical unit available (`000D932B`) already has a
working key, so there's no safe way to exercise the BLE-write half without risking it, and no
second unit exists to test against safely. The only verification done was a same-shaped
control call against the live server with a deliberately bogus `masterUUID`
(`ffffffffffffffffffffffffffffffff`, matching no real device): both `generateLocalKey` and
the already-proven `getRegistryModeData` returned an identical HTTP 400 for that bogus UUID,
which is consistent with server-side masterUUID validation rejecting an unrecognized device
rather than a malformed request - the strongest signal obtainable without a second physical
unit, not proof the full flow works. Treat this method as "implemented per the disassembled
pattern, response shape inferred by analogy, unverified end-to-end" until someone with a
truly unpaired unit can test it.

The complete, corrected, cross-sourced technical record is:

**[REVERSE_ENGINEERING.md](REVERSE_ENGINEERING.md)**

Everything below this notice is retained as a chronological research notebook. It includes
important evidence and methodology, but also contains explicitly superseded conclusions
(especially the link-encryption/WinRT blocker theory, invented counter-sync priming, and
single-field SET experiments). Do not treat older "current status" headings below as current.

**Scope note:** this repository is just the app itself - the raw reverse-engineering
material it was built from (packet captures, the original IPA, disassembly notes,
Bumble/raw-HCI scripts, one-off extraction scripts) was kept separately and isn't included
here. Nothing under it is required to build or run the app; this README and
`REVERSE_ENGINEERING.md` are the self-contained record of what that material established.

## Explicit Encryption pairing experiment (2026-07-14) — FAILED on hardware

Implemented and tested against the real `000D932B` purifier:

`GattDeviceConnection.EnsureEncryptedBondAsync` uses WinRT
`DeviceInformationCustomPairing` (ConfirmOnly + Accept — required on WinForms) with
`DevicePairingProtectionLevel.Encryption`, force-unpairs any existing bond, re-pairs,
then reconnects on a fresh ACL before GATT priming.

**Live result (session.log ~05:53):**

```
LINK-SEC: IsPaired=True ProtectionLevel=None          # prior Settings bond was None
LINK-SEC: UnpairAsync -> Unpaired
LINK-SEC: PairAsync -> Status=Paired ProtectionLevelUsed=None   # Encryption REQUESTED, None RECEIVED
LINK-SEC: reconnecting on a fresh link before GATT...
PRIMING: wrote fixed constant to 0000f000: 8D C4 F3 EE
PRIMING: write to 0000f005 failed … HRESULT=0x80650003   # still ATT Write Not Permitted
```

So: (1) Windows accepted the PairAsync ceremony but
`DevicePairingResult.ProtectionLevelUsed` stayed `None` despite asking for `Encryption`
(known BLE Just-Works quirk on WinRT — the min-protection argument is not reliably
enforced). (2) After a forced reconnect on that new bond, `f005` is still rejected with
the same ATT `0x03` / `0x80650003`. **CustomPairing + Encryption does not unblock WinRT.**

### Final WinRT A/B — FAILED on hardware (2026-07-14 ~07:03)

One-shot system pairing A/B on `000D932B`:

```
SYS-PAIR: PairAsync(EncryptionAndAuthentication) -> Status=Paired ProtectionLevelUsed=None
WINRT-AB: post-reconnect snapshot: IsPaired=True ProtectionLevel=None
PRIMING: write to 0000f005 failed … ATT=0x03 via WriteWithResponse
WINRT-AB: VERDICT = FAIL — stop chasing WinRT; dongle/HCI central
```

Earlier ATT inventory (pre-drop) already pinned the failing op as the **`f005` characteristic value
WriteWithResponse** (`ATT=0x03`), with **`f005` READ = `0x02`**, while **`f000` READ/WoR/WwR = OK**.
Not a CCCD mix-up.

**Stop chasing WinRT.** Remaining path: USB BLE dongle + HCI stack (or stay on iOS).

## The counter-synchronization breakthrough, and the encryption wall (2026-07-14, later)

Two big findings from decrypting the priming writes and re-examining the raw HCI capture:

**1. `f005`/`f004` are the anti-replay counter synchronization, and they're computable.**
AES-ECB-decrypting the four captured `f005` values with the recovered localKey revealed
their structure: a 12-byte random nonce followed by a 4-byte big-endian counter. For the
one session decoded in full, `f005`'s counter tail was **exactly** that session's first
data-channel counter (`0x866AD976`), and the counter bases increase monotonically across
sessions (`0x866AD976` → `0x91AEAFFB` → `0xDE55F679`). So `f005` is
`AES-ECB(localKey, [12-byte nonce][4-byte counterBase])` - an encrypted, replay-protected
announcement of the session's starting counter that the device decrypts, validates, and
then requires data messages to match. This is corroborated by the SDK method names
(`synchronizeTimeCounter:tokenID:tokenPassword:`, `setAcceptableMaxDiffForCounterOfReceive:`,
`counterOfSend`/`counterOfReceive`/`initCounterOfReceive:`). `GermGuardianCrypto.BuildCounterSyncBlock`
implements this, and it's wired into `RunPrimingSequenceAsync`. This finally explains why
random bytes were always rejected here, and why our earlier small test counters would have
been rejected even if the write had gone through.

**2. But it STILL gets "Write Not Permitted" (ATT 0x03) - and that's a permission error,
not a bad-value error.** A wrong counter value would surface as an application-level
rejection or a different ATT code; `0x03` means the write isn't allowed at the ATT
permission layer at all, independent of content. Re-examining the raw HCI capture (which an
earlier pass had misread) shows why: **the purifier's connections in the real phone capture
do get BLE link-layer encryption** - `LE Start Encryption` / `LTK Request` / `Encryption
Change` events appear on the same connection handles that carry the purifier's
`00000001-24f6…` service. The phone talks to these characteristics over an *encrypted,
bonded* link. Our Windows connection does not end up encrypted, even after creating an
OS-level "Just Works" bond via Windows Settings (confirmed: full GATT trees cached in
`Get-PnpDevice`, so the bond exists) - most likely because Windows only initiates link
encryption on-demand when it receives an "Insufficient Encryption/Authentication" (0x0F/0x05)
error, and this device returns the generic 0x03 instead, so Windows never gets the signal to
turn encryption on, and keeps writing over an unencrypted link that the device refuses for
these specific characteristics.

**Net**: the application-layer protocol is now fully understood and implemented (crypto,
framing, counter sync, priming, response reassembly - all confirmed correct against real
decrypted traffic). The remaining blocker is a **BLE link-security/encryption** problem at
the Windows stack level, not an application-protocol problem. The
`DeviceInformationCustomPairing` / Encryption experiment has been run on hardware and
**failed** (see top-of-file section) — WinRT reports `ProtectionLevelUsed=None` and `f005`
still returns ATT `0x03`. Remaining path: a lower-level BLE stack than WinRT exposes, or
accepting that iOS/CoreBluetooth handles this device's non-standard security signaling in a
way Windows' higher-level API doesn't.

## Current status (2026-07-14): real protocol captured and decrypted from the phone app - implementation in progress

The earlier "blocked on a device-side write restriction" theory below (kept for history)
turned out to be a wrong diagnosis. The device was never refusing writes for security
reasons - **this app was sending malformed frames that the firmware silently discarded**,
and separately using replay-protection counter values that were always far below what the
device had already seen. Both were invisible from the Windows side because the relevant
characteristics are `WriteWithoutResponse`-only, so "the call didn't throw" never meant
"the device accepted this."

This was resolved by capturing real traffic between the phone app and the purifier and
decrypting it with this app's own crypto implementation - see "The real protocol (captured
and decrypted from the phone app)" below for the full details. Headline findings:

- **Chunk framing was missing entirely.** Every real write to the command channel carries
  a 3-byte header per BLE chunk (`[role|sequence][chunk index][chunk payload length]`) that
  this app never included - it was sending raw 16-byte slices with no header, which the
  firmware can't parse as a message at all.
- **The counter was always wrong.** The real protocol's 32-bit anti-replay counter was
  already at ~2.26 billion in the captured session and increments by exactly 1 per message.
  Every physical test this project ever ran used tiny counter values (`0, 1, 2, 10, 500,
  ...`), all of which look like stale/replayed messages to the device and get ignored.
- **`00000011` is a response acknowledgment, not a pairing/handshake characteristic** -
  it's written *after* receiving and reassembling a response on `00000010`, not before
  sending a command. The actual pre-command priming sequence writes `0000f000` (a fixed
  4-byte constant), then `0000f004`/`0000f005` (fresh 16-byte values each time), and *that*
  sequence is what makes the device start accepting CCCD notify-subscribe writes - which
  is also why every one of this app's own subscribe attempts had been failing with ATT
  "Write Not Permitted": they were never preceded by this priming write.
- The AES-128-CTR crypto, the recovered key, and the ASPE/status field layout in this repo
  are all **confirmed byte-for-byte correct** - both a real command and the device's real
  response decrypt cleanly (valid CRC16) using this app's own `GermGuardianCrypto.Decode`
  and the key recovered earlier from the phone's local storage. The problem was purely in
  the transport/framing layer sitting on top of that, not the cryptography.

The corrected framing, counter, and response cycle are now implemented in
`MainForm.cs`/`GermGuardianCrypto.cs` - see "The real protocol" section below for the
exact wire format. **Tested against real hardware: still no physical reaction**, but the
remaining blocker is now narrow and specific rather than a total mystery - see "Implemented,
tested against real hardware, still not fully working" further down for exactly what's
confirmed working (encryption, framing, counter) vs. what's still failing (the
`0000f005` priming write, genuinely ATT-rejected, which blocks the rest of the priming
sequence and every notify subscription).

The "Independently confirmed with BLEConsole" / "Most likely explanation" paragraphs below
are kept for history but describe a diagnosis that's since been superseded; early automated
trials saw ATT rejects when guessing formats on `0000f011`/`0000f012`/`0000f009`, but that
was wrong as a claim that those UUIDs are unused. Fresh-pair HCI (2026-07-24) proves
`f012` is the keyId selector write and `f011` is the encrypted localKey carousel read —
see [REVERSE_ENGINEERING.md](REVERSE_ENGINEERING.md).

## Recovering the real key (from the phone's own local storage)

The phone app running the sideloaded/patched IPA had already paired successfully with
`000D932B` (confirmed: holding Link, launching the app, it connected and controlled the
fan for real). Rather than keep guessing at pairing, an **unencrypted local iPhone backup**
(Finder/iTunes "back up to this computer," not iCloud) was taken and searched narrowly -
only within the Guardian app's own container (`AppDomain-jp.co.aplix.oem4guardiantech`),
never scanning the rest of the backup - for its local storage:

- `Documents/LocalStorage.sqlite` is a Core Data SQLite store (matches the
  `LocalStorage.momd` model already inside the app bundle) with a `ZLOCALSTORAGE` table
  containing exactly one row: `ZKEY = "localKey"` (the exact constant `guardian.js` uses,
  `SKEY_LOCALKEY`), `ZVALUE` = base64-encoded JSON matching guardian.js's documented
  format exactly (`{"keys":[{"id":"000D932B","key":"...","date":...}]}`).
- Decoding that JSON's `key` field gives the real, working 16-byte AES key:
  `<redacted - real per-device key, not published>` (base64). Only one entry existed, for `000D932B` - confirming
  that's the real Purifier, and that the *other* nearby JM1 device (`0009E496`, presumably
  the BwGateway) was never actually paired by the phone at all.

`MainForm.cs`'s `KnownDeviceKeys` dictionary hardcodes this mapping (device ID →
known-good key) and `RunAutomatedSequenceAsync` auto-applies it and skips pairing
entirely when connecting to `000D932B`, going straight to testing the data channel with a
key that's already known to be valid on the real device - removing pairing as a variable
entirely for that unit. It didn't change the outcome (see "Current status" above), which
is exactly what makes that result meaningful: **the write restriction isn't about having
the right key. It's about the write operation itself being refused.**

## The real protocol (captured and decrypted from the phone app)

### How it was captured

No Mac, no jailbreak, no BLE sniffer dongle - just the iPhone and this Windows PC:

1. Installed Apple's **"Bluetooth"** diagnostic profile on the iPhone (from
   `developer.apple.com/bug-reporting/profiles-and-logs/`, any free Apple ID).
2. Triggered a **sysdiagnose** (Volume Up press-release, Volume Down press-release, then
   hold the Side button ~3-5s) while using the real, working phone app to connect and send
   several distinct commands (power on/off, speed changes, UV toggle, a 1-hour timer).
3. Windows' **Apple Devices** app auto-syncs sysdiagnose archives from a connected iPhone
   to `%LOCALAPPDATA%\Packages\AppleInc.AppleDevices_*\LocalCache\Roaming\Apple
   Computer\Logs\CrashReporter\MobileDevice\<device name>\DiagnosticLogs\sysdiagnose\` -
   no manual file transfer needed once the phone was plugged in/synced.
4. Each sysdiagnose `.tar.gz` (several hundred MB) contains
   `logs/Bluetooth/bluetoothd-hci-latest.pklg` and rotated `bluetoothd-hci-<timestamp>.pklg`
   siblings - Apple's PacketLogger format, full HCI-level Bluetooth traffic. Only these
   specific files were extracted from the archive (`tar --force-local -x <path>`), not the
   full sysdiagnose, to avoid pulling unrelated personal data off the phone.
5. No Wireshark/tshark was installed on this machine, so the `.pklg` format was parsed
   directly with a small pure-Python script (records are `[4-byte BE length][4-byte BE
   ts_sec][4-byte BE ts_usec][1-byte type][data]`; ACL data packets, type `0x02`/`0x03`,
   carry `[handle+flags][acl len][l2cap len][l2cap CID][ATT PDU]`; the ATT fixed channel is
   CID `0x0004`). The phone has multiple BLE connections active at once (AirPods, etc.) -
   these are distinguished by the ACL connection handle (`handle_flags & 0x0FFF`), and the
   purifier's connection was identified by decoding its GATT service-discovery response:
   the raw little-endian UUID bytes reverse to `00000001-24f6-4000-a000-000000000000`,
   this app's own known service base.
6. AES-128 has no library available in this environment's Python either, so a ~100-line
   pure-Python AES-128 forward-cipher (the only primitive this CTR-based scheme needs) was
   written to actually decrypt captured messages with `GermGuardianCrypto`'s algorithm,
   using the key already recovered from the phone's local storage. **Both a real outbound
   command and the device's real response decrypted cleanly with valid CRC16** - this is
   what confirms every finding below isn't speculative.

### Handle → UUID map (from the real device's own GATT database, as seen by the phone)

```
0x0012 props=Read|WriteWithoutResponse|Write  -> 0000f000
0x0014 props=Read|Write                        -> 0000f004
0x0016 props=Read|Write                        -> 0000f005
0x0018 props=Read|Write                        -> 0000f007
0x001a props=Read                              -> 0000f008
0x001c props=Write                             -> 0000f009
0x001e props=Write                              -> 0000f010
0x0020 props=Read|Write                        -> 0000f011
0x0022 props=Write                              -> 0000f012
0x0024 props=Write|Notify                      -> 0000ffff
0x0027 props=Read|WriteWithoutResponse|Write   -> 0000fffe
0x0029 props=Read|WriteWithoutResponse|Write   -> 0000fffd
0x002b props=Notify                            -> 00000010  (device -> phone data)
0x002e props=WriteWithoutResponse               -> 00000011  (phone -> device ack)
0x0030 props=WriteWithoutResponse               -> 00000012  (phone -> device data)
0x0032 props=Notify                            -> 00000013  (device -> phone ack)
```

`00000012`/`00000011` are `WriteWithoutResponse`-only, confirming the earlier read on
`GattCharacteristicProperties`: there is genuinely no ATT-level acknowledgment available
on these, which is exactly why "the write didn't throw" was never meaningful evidence of
anything - this matches the real app's own behavior (it uses `writeValue:forCharacteristic:
type:0` / Write Command for these, per the capture), not a limitation of this app.

### Priming sequence (must happen before CCCD/notify subscriptions will succeed)

Captured identically at both connect time and again ~20 minutes into the same long-lived
connection (so it isn't strictly "once per connect", though at minimum it's needed once
early):

1. `WriteCommand` to `0000f000` (handle `0x0012`), 4 bytes, value **`8d c4 f3 ee`** -
   identical across all 4 captured occurrences, minutes apart. This is a fixed protocol
   constant, not a nonce - almost certainly the "protocol number" referenced by
   `ZEBleDevice.peripheral:didDiscoverCharacteristicsForService:error:` in the original
   disassembly (see the now-superseded handshake-probe notes further down), just written
   to a different characteristic (`f000`, not `00000011`) than that investigation guessed.
2. `WriteRequest` to `0000f005` (handle `0x0016`), 16 bytes - a different value every time
   (confirmed: 4 occurrences, 4 distinct values). Looks like a locally-generated
   challenge/nonce.
3. `WriteRequest` to `0000f004` (handle `0x0014`), 16 bytes - also a different value every
   time. Likely paired with the `f005` write as some kind of challenge/response, though
   this app's own key/crypto decoded real traffic correctly *without* needing to derive
   anything from these two values, so whatever their purpose, they don't appear to affect
   the AES key used for the main data channel.
4. *Only after step 1-3* does a `WriteRequest` (CCCD, value `0100`) enabling notifications
   on `0000ffff` succeed and produce a real `HandleValueNotification` in response. The same
   pattern repeats for the `00000010`/`00000013` CCCD writes later in the sequence.

### Chunk framing (the actual wire format for `00000012` / `00000010`)

Every multi-chunk BLE write on the data channels has a **3-byte header per chunk** that
this app never implemented - it was slicing the encoded buffer into plain 16-byte pieces
with no header at all:

```
byte 0: (role << 6) | (sequence & 0x3F)
        role: 0b10 = first chunk, 0b00 = middle chunk, 0b01 = last chunk
              (0b11 for a single-chunk message - inferred, not observed; every captured
              message needed at least 3 chunks)
        sequence: a small rolling per-message counter (1, 2, 3, ... wrapping mod 64),
                  separate from the 32-bit protocol counter inside the payload - this is
                  purely a BLE-transport reassembly/reorder aid
byte 1: chunk index within this message (0-based)
byte 2: length of *this chunk's* payload, not counting these 3 header bytes
```

With the real negotiated ATT MTU of 23 (phone requested 185, device replied 23 - MTU is
always `min(requested, offered)`), max ATT write value length is `23 - 3 = 20` bytes, and
after this 3-byte header that leaves **17 payload bytes per chunk** - not the 20 (or this
app's previous hardcoded 16) assumed before.

Real example (one full "Get Status"-shaped message, 3 chunks):
```
81 00 11 <17 bytes>   <- role=first,  seq=1, len=17
01 01 11 <17 bytes>   <- role=middle, seq=1, len=17
41 02 0e <14 bytes>   <- role=last,   seq=1, len=14
```
Stripping the 3-byte header from each and concatenating the remaining 17+17+14=48 bytes
gives exactly `GermGuardianCrypto.Encode`'s wire format (16-byte nonce + N×16-byte CTR
ciphertext, 48 = 16+32) - confirmed by successfully decrypting it (see below).

### The counter is not small

The 32-bit counter embedded in the decrypted header (`GermGuardianCrypto.BuildRawCommand`'s
`counter` parameter) was **`0x866AD976`** (≈2.26 billion) in the first captured message and
incremented by exactly 1 per subsequent message (`...976`, `...977`, `...978`, ...) -
confirmed across multiple consecutive sends. This is presumably a value the phone app
persists locally and keeps incrementing across every session it's ever had with this
device; this app's physical tests always started from small values (`0, 1, 2, 10, 50, 100,
500, 1000, 5000` - see the counter-guess sweep in `AutoTrialCycleAsync`), every one of
which is far *below* whatever the device last accepted from the phone, and therefore
indistinguishable from a stale/replayed message if the firmware checks for strictly
increasing counters (very likely, given this is exactly what such a counter is for).

### Decode proof

Using the key recovered earlier (`<redacted - real per-device key, not published>`) and a from-scratch Python port
of `GermGuardianCrypto.Decode`:

- Real outbound command (phone -> device, reassembled from the 3 chunks above) decrypted
  to raw command hex `00866ad976ff0001000f0400028086` with a **valid CRC16** - header
  `00 86 6a d9 76 ff 00 01 00 0f` (flag=0x00, counter=0x866AD976, commandCode=0xFF,
  functionNumber=0x0001000F) + 5-byte ASPE payload `04 00 02 80 86`.
- Real inbound response (device -> phone, `00000010`, same message) decrypted to
  `01 7f 77 6c 78 ff 00 01 00 0f 05 00 ef 80 01 75` - flag byte is `0x01` here (inverse of
  the outbound `0x00`, confirming that field really is a direction flag, matching
  `BuildRawCommand`'s `!sendToDevice` comment), with its own independent counter
  (`0x7f776c78`, unrelated to the phone's outbound counter - device and phone track
  separate counter spaces), same commandCode/functionNumber, 6-byte ASPE response payload.

Both CRCs checked out with zero ambiguity - this is not a guess.

### Implemented, tested against real hardware, still not fully working

The corrected chunk framing, counter seeding, priming sequence, and response
reassembly/ack are all implemented (`RunPrimingSequenceAsync`, `GuardianChunking`,
`SendCommandAsync`, `OnDataChannelChunkReceived` in `MainForm.cs`) and confirmed to
produce ATT-valid traffic - but a real Power Off sent with fully correct framing and a
properly-seeded large counter still produced **no physical reaction**. Two more findings
came out of chasing this down:

**The device/connection cycles disconnect-reconnect every ~5.3s, and that's not normal
device behavior** - confirmed by direct physical observation (the purifier's status LED
goes solid when genuinely connected, exactly like it does with the real phone app, but
then comes back on and starts blinking again while this app's own status still says
"Connected" - the BLE link is really dropping, repeatedly, on a suspiciously exact
schedule). This had been assumed throughout the whole project to be inherent
device/SDK behavior; it isn't. Sending a cheap re-write of the `0000f000` constant every
2 seconds (`OnKeepAliveTick`/`_keepAliveTimer` in `MainForm.cs`) extended a single
connection from ~5.3s up to 25-38+ seconds before the next drop - a large improvement,
though not a complete fix (it still eventually disconnects). This strongly suggests the
firmware enforces some kind of session timeout that needs periodic refreshing, similar to
the periodic `releaseCommunication`/`stopCommunication[timer]`/`_startDataCommunication[new]`
cycle visible in the real phone app's own on-screen debug log (captured earlier in this
investigation) - the phone's SDK appears to manage this transparently at the session layer
without ever dropping the underlying BLE link, which this app doesn't yet replicate.

**`0000f005`'s write is genuinely, deterministically ATT-rejected** ("Write Not
Permitted") on the real purifier - not an interruption, not a timing fluke, not a
connection-stability artifact. This was tested exhaustively:
- Confirmed rejected on a freshly-connected link (first ~1s after connect).
- Confirmed rejected with an explicit ~375ms delay inserted to match the real capture's
  f000→f005 timing exactly - no change.
- Confirmed rejected on the *stabilized* multi-second-long connection described above
  (the priming sequence was made to retry every 2s via the keepalive timer until it fully
  succeeds - `_primingSucceeded` in `MainForm.cs`) - still rejected on every single retry
  across 5+ minutes and dozens of attempts.
- Confirmed rejected **after establishing a real OS-level Bluetooth bond** via Windows
  Settings (Add device - the purifier and gateway both now appear as genuinely bonded
  devices in `Get-PnpDevice`, with full GATT service trees cached, which only happens
  after real bonding, not a bare connection) - still rejected. This bond was "Just Works"
  (no PIN/passkey prompt shown), so it provides encryption but not authentication.
- `0000f000`'s write, by contrast, reliably succeeds every time (confirmed - needed
  `forceWriteWithoutResponse: true`, since it advertises both Write and
  WriteWithoutResponse but the device only actually accepts the latter, despite the real
  captured traffic using a plain WriteCommand there anyway so this wasn't obvious until
  tested). `0000f005` genuinely does use WriteRequest (Write-with-response) in the real
  capture (confirmed by the `WriteResponse` immediately following it there), so forcing
  WriteWithoutResponse on it would contradict the capture's own evidence and hasn't been
  tried for that reason.
- **Leading remaining theory**: the BLE link may never actually become *encrypted*, even
  though it's bonded. BLE central stacks normally auto-negotiate encryption on-demand,
  triggered specifically by an "Insufficient Encryption"/"Insufficient Authentication" ATT
  error from the peripheral - but if this device's firmware returns the generic "Write Not
  Permitted" (0x03) instead of one of those specific codes (plausible for a small embedded
  vendor stack that doesn't fully implement standard BLE security error codes), Windows'
  Bluetooth stack would never receive the signal that tells it to actually encrypt the
  link using the stored bond keys - so every write attempt keeps happening on a bonded but
  *unencrypted* connection, which the device correctly (if unhelpfully) keeps refusing.
  iOS/CoreBluetooth may handle this more proactively. **Tested and failed**: forcing
  encryption via WinRT `DeviceInformationCustomPairing` with
  `DevicePairingProtectionLevel.Encryption` — Windows returns `ProtectionLevelUsed=None`
  and `f005` still gets `0x80650003` after reconnect (see top-of-file section).
- Because priming never completes, the CCCD/notify-subscribe writes on
  `0000ffff`/`00000010`/`00000013` still fail too, so the response-reassembly path has
  never actually been exercised against a real response.
- The one thing this session did conclusively rule out: it is **not** simply "wrong chunk
  framing," "wrong counter range," or "unstable connection" alone - all three are now
  provably fixed/improved and a real, well-formed Power Off still had no effect. Whether
  fixing `0000f005` would be *sufficient* to unblock everything else is still unconfirmed
  (it's necessary - CCCD subscriptions definitely need it - but sufficiency for the device
  to act on `00000012` writes hasn't been proven either way).
- What exactly `0000f004`/`0000f005`'s 16-byte values are *for* is still unconfirmed
  (some kind of challenge/response) - not blocking the crypto/framing understanding, since
  decode already works without deriving anything from them.
- `commandCode=0xFF`/`functionNumber=0x0001000F` in the real capture matched what this
  app already sends for Get Status, but only "Get Status"-shaped traffic was decoded in
  detail - a real Set Status (Power/Speed/UV) command's exact ASPE payload bytes haven't
  been isolated and diffed from the capture yet (it contains mostly a ~20-minute automatic
  polling loop; the user's explicit button presses would need to be found and diffed
  against that polling pattern to extract the true Set command payload shape, as a
  cross-check against the already-implemented `GuardianProtocol.BuildSetStatusMessage`).

## What's implemented

- System tray icon with a window (Devices / Diagnostics / Status / Control tabs).
- BLE advertisement scanning (`Ble/BleScanner.cs`).
- Generic GATT client: connect, enumerate every service/characteristic, subscribe to
  notifications, read, and write raw hex (`Ble/GattDeviceConnection.cs`). Works against
  any BLE peripheral, not just this device.
- A full port of the "ASPE" (Aplix Serial Packet Exchange) framing the original app
  uses on top of GATT: packet build/parse, checksum, and the SET_DATA/GET_DATA/
  INPUT_REPORT block format (`Protocol/Aspe.cs`).
- The GermGuardian-specific data layout on top of ASPE: status field offsets
  (power, fan speed, auto mode, timer, UV, air quality, filter/UV-bulb hours) and
  command payload builders (`Protocol/GuardianProtocol.cs`).
- **The full command encryption scheme** (`Protocol/GermGuardianCrypto.cs`), reverse
  engineered by disassembling the original app's compiled ARM64 binary with radare2
  (see "How the crypto was cracked" below) - not guessed, not documented anywhere else.
- **A pairing/key-write implementation** (`Protocol/DataCarousel.cs`) that writes a
  locally-generated random key straight to the device, bypassing the vendor's cloud
  key-issuing server. **Confirmed blocked by the device itself** (ATT "Write Not
  Permitted", independent of key origin - see "Current status" below), not merely
  untested anymore.
- A fully automated candidate-trial engine (`AutoTrialCycleAsync`,
  `RunAutomatedSequenceAsync`) that finds/connects the right device, applies a known-good
  key when available, and cycles through every plausible pairing/data characteristic and
  write format with no manual clicking required - see "Zero-click automated pairing/data
  channel discovery" below.
- A "Control (Experimental)" tab wiring all of the above into buttons: generate/pair a
  key, then Get Status / Power On / Power Off / Set Speed.

## How the crypto was cracked

The original app is a WebView shell (Cordova-style) around a compiled native binary
supplied by the module vendor, Aplix Corporation ("Hubea"/"JM1" BLE SDK). The JS layer
never implements the encryption - it just calls into native Objective-C classes
(`ZECommandGenerator`, `ZEDataEncoder`) baked into that binary. Those classes were
disassembled directly (radare2, no jailbreak or device needed - the original app's IPA is
unencrypted) to recover the exact algorithm:

**Nonce/counter header** (`ZECommand.rawCommand`, prepended to every plaintext ASPE
command):
```
[0]      0x00 (constant)
[1..5)   big-endian uint32 send counter (increments every command)
[5]      0xFF (constant command code)
[6..10)  big-endian uint32 function number = 1 (constant)
```

**Encryption** (`ZEDataEncoder.encodeData:withKey:into:`) - custom AES-128-**CTR**
(not CBC, despite what most guesses assume):
1. Generate a fresh random 16-byte value per message (`arc4random_buf`) - sent
   **unencrypted** as a prefix. This is why the same command never produces the same
   ciphertext twice.
2. Inner plaintext = 2-byte big-endian length + the 10-byte header/command above +
   2-byte CRC16 (poly `0x8408`, init `0xFFFF`, bit-serial, not the "whole byte XOR"
   formulation - verified instruction-for-instruction against the disassembly).
3. Zero-pad to a 16-byte boundary (not PKCS7 - the receiver relies on the embedded
   length field, not padding, to know where real data ends).
4. Encrypt in CTR mode: for block `i`, `keystream = AES128-ECB-encrypt(key, nonce with
   last byte + i, single-level carry into the second-to-last byte)`, then
   `ciphertext_block = keystream XOR plaintext_block`.
5. Final wire bytes = `[16-byte random nonce][ciphertext blocks]`.

The 16-byte "local key" is used directly as the raw AES-128 key - no hashing/KDF step
in this function (there are `CC_MD5`/`CC_SHA256` symbols in the binary, but they're not
used here).

**Pairing** (`MyBeaconDeviceManager.setNewLocalKeyWithHDKJM1ID:...` →
`ZEBleHFunction.setNewLocalKeyNotThreadSafe:...`): the real app POSTs to an Aplix cloud
endpoint (`request: "generateLocalKey"`) which generates the key server-side, then
writes it to the device's `_charLocalKeyExchange` BLE characteristic using a simple
chunked-write helper (`ZEBleDevice.writeDataCarouselToCharacteristic:fixedBlockSize:data:`):
each chunk is `[1-byte header: 1-indexed block number, OR'd with 0x80 on the **final**
block][up to 16 bytes of data]` (phone HCI: `01` then `82` for a 32-byte registry blob;
`01`/`02`/`83` for the 48-byte `f011` read). An earlier note that set 0x80 on “more follow”
was inverted and is wrong.
Note: this cloud dependency is unrelated to the GermGuardian web servers that
NicholasBly's project bypassed. That bypass fixed the broken *UI* (the WebView used to
load `control.html` from GermGuardian's own now-dead servers). The `generateLocalKey`
call goes to Aplix's shared "Hubea" backend instead - a different company, used by many
OEM products - and nobody has needed or tried to bypass it until now.

## The real characteristic UUIDs (pulled from the compiled binary, not guessed)

Early live testing picked `00000011-24F6-4000-A000-000000000000` for pairing by elimination
(it was write-capable and didn't error), and it turned out to be wrong - Get Status/Set
Speed writes to it got rejected outright with ATT error `0x03` ("Write Not Permitted"),
even though a key write to it had appeared to succeed earlier. A write not erroring doesn't
mean the device accepted it as anything meaningful.

The actual mapping doesn't have to be guessed: the app bundle's main executable
(`Payload/oem4guardiantech.app/oem4guardiantech` inside the original app's IPA) is an
**unencrypted** (`crypto: false` per `rabin2 -I`) arm64 Mach-O binary - the same one the
crypto in `GermGuardianCrypto.cs` was reverse engineered from. Every characteristic UUID
this SDK uses is a plain ASCII string
literal in `__TEXT.__cstring` (`rabin2 -zz`, then grep for `24f6`), and compiled string
literals appear in source order - a UUID sitting next to `"generateLocalKey"` was almost
certainly used by that method. That gives real (if inferential - not disassembled xrefs)
hints instead of blind trial-and-error:

- `0000f011-24F6-4000-A000-000000000000` / `0000f012-...` sit directly next to
  `"localKey is nil"`, `"localKeyId=%d"`, `"generateLocalKey"`, `"decryptLocalKey"`,
  `"getDeleteLocalKeyData"` - the real pairing/key-exchange candidates.
  **Proven on wire (2026-07-24 fresh-pair HCI):** write keyId `00 01` to **`f012`**, read
  encrypted carousel from **`f011`**. (Normal reconnect also uses `f012=0001` as
  `selectKey` before local AES CRAM.)
- `0000f009-...` sits next to `"getPairingRequest"` - possible pairing-trigger characteristic.
- `0000f010-...` is both session reset (`0x80`) and the registry-mode multi-packet write
  target (two 17 B carousel chunks immediately before the `f012`/`f011` exchange).
- `00000012-...` / `00000013-...` sit next to `"ZEDataBlockSenderImpl"`/`"DataBlockSender"` -
  possible data/command send channel.
- `00000010-...` / `00000011-...` (what testing had been using) sit next to `"ChunkSeqNo"`/
  `"DataBlockReceiver"` - a generic Zeemote SDK chunked-*receive* channel, unrelated to
  Guardian pairing specifically. This is almost certainly why it silently "worked" for one
  write and then rejected everything after.

`MainForm.cs`'s `KnownCharacteristicHint` now flags these UUIDs directly in the Diagnostics
tree (yellow highlight, inline hint text) wherever they appear on a real device, so testing
can target them directly instead of guessing across ~15 characteristics again.

## Two physical JM1 devices may be nearby - Purifier vs. BwGateway

A copied console log from the phone app during a live connection revealed **two separate
JM1 devices** advertising at once: one with `jm1Type=82567` (`BWG_JM1_TYPE`, a
BLE-to-WiFi Gateway accessory - not the purifier) and one with `jm1Type=93240`
(`GUARDIAN_JM1_TYPE`, the actual Purifier). The phone app explicitly logs
`"Filtered out misidentified Gateway device."` and only proceeds with the Purifier. Our own
correlation code has no equivalent filter yet - `IsLikelyJm1ServiceUuid`/
`TryExtractJm1UniqueId` can't tell Purifier and Gateway apart (both advertise
structurally-identical UUIDs), so auto-connect may have been latching onto the Gateway in
some test runs. This likely explains the inconsistent disconnect-cycle timing observed
across sessions (~5.4s in some runs, ~10.3s in others) - two different physical devices,
not the same device behaving differently.

**Fixed**: `IdentifyDeviceTypeAsync` reads the standard GATT Model Number String
characteristic (`0x2A24`, part of the Device Information service, read-only/side-effect-free)
right after every connect and compares it against `GUARDIAN_PRODUCT_CODES`/
`BWG_PRODUCT_CODES` (copied verbatim from `guardian.js`). If it matches a Gateway product
code, the app disconnects and resumes scanning automatically instead of proceeding - closing
a real gap where, since auto-connect can't tell them apart *before* connecting, and
connecting stops the scan, latching onto the Gateway first would otherwise strand the app
talking to the wrong device with no path back to the Purifier without a manual rescan.

**Confirmed against the real unit, and the Model Number check alone isn't enough**: this
user's single physical purifier advertises exactly the two JM1 IDs this section predicts -
`000D932B` (the real Purifier; the only entry in `KnownDeviceKeys`, recovered from a real
phone backup - see "Recovering the localKey" below) and `0009E496` (presumed BwGateway,
never paired by the phone at all). But on this hardware, reading `0x2A24` fails outright with
ATT `0x02` (Read Not Permitted) - `IdentifyDeviceTypeAsync` logs "Proceeding without
device-type confirmation" and never gets to compare product codes at all, for either device.
So the Model Number check can silently do nothing, and did: with the multi-device dropdown
added for the "pick which unit to control" feature, `0009E496` initially showed up right
alongside the real Purifier as a second selectable "GermGuardian #2" - it connects fine at
the BLE/GATT level (looks "online" in the UI) since any BLE peripheral will accept a
connection, but the app has no key for it, so priming/auth (and therefore every command)
silently never completes.

Two more, independent layers now keep the Gateway out of the picker/auto-connect on top of
the Model Number check, specifically so this isn't just "works by accident because we
happen to only have one recovered key":
- **Beacon-based, general**: `TryGetJm1IdFromBeacon` already decodes a JM1 ID from a pairing
  beacon's major/minor, but used to throw away *which* of the two beacon UUIDs (Purifier vs
  BwGateway) produced it. `UpdateCorrelatedGuardianDevices` now keeps that distinction and
  sets `CorrelatedGuardianDevice.IsConfirmedGateway = true` the first time a JM1 ID is seen
  advertising the BwGateway-specific beacon (`6D50F4F3-...`) - a real, positive signal that
  doesn't depend on connecting, reading anything, or having a key for the device. Only ever
  set to `true` on positive confirmation, never inferred from absence of info, so a genuinely
  new *second real Purifier* (no recovered key yet either) isn't wrongly hidden by this check.
  Caveat: only observable while the physical unit's Link button is actually held, same as any
  other pairing-beacon detection here.
- **Known-key allowlist, practical fallback**: the device picker (`RefreshDeviceDropdown`)
  and auto-connect both also require `GuardianDeviceSession.IsKnownDevice` (a recovered
  working key) regardless of Gateway status - since a device with no key can't be controlled
  from the Dashboard either way, there's no downside to hiding it until it's actually paired
  through the Control tab's experimental flow.

## Zero-click automated pairing/data channel discovery

Manually pinning a characteristic in the Diagnostics tree and hoping it was the right one
(see above - it wasn't) doesn't scale, especially with a connection that only stays up for a
few seconds at a time. `MainForm.cs` now runs a fully automated trial engine
(`AutoTrialCycleAsync`) instead:

- `PairingCandidateUuids` = `[0000f011, 0000f012, 0000f009]`, `DataCandidateUuids` =
  `[00000012, 00000013, 0000f004, 0000f005, 0000f007]`, both ordered by confidence per the
  binary string-adjacency analysis above.
- One trial per connected window (pairing candidates first, then data candidates once a
  pairing write succeeds without error) - `OnConnectionStatusChanged` now calls
  `RunAutomatedSequenceAsync()` on every reconnect (not just the first one, which was a real
  bug - reconnects driven by `GattSession.MaintainConnection` never re-triggered anything
  before this), so the whole candidate list gets exhausted automatically across successive
  auto-reconnects with nobody touching the UI.
- A local key is auto-generated if none exists yet (`GenerateRandomKey()` called
  automatically) - no more manually clicking "Generate Random Key" first.
- Manually pinning both characteristics via the Diagnostics tab's Pin buttons still works and
  takes priority over the trial engine, for cases where the candidates above are wrong and
  further manual investigation is needed.
- Each pairing candidate is tried in **both** write formats before moving on: the chunked
  `DataCarousel` format first, then the raw 16-byte-no-header format
  (`PairRawAsync`/`00000011` was originally guessed to need this format, but testing showed a
  *different* candidate return ATT error `0x0D` "Invalid Attribute Value Length" on the
  chunked write - a strong signal of a format mismatch, not a wrong-characteristic signal, so
  it's now tried automatically rather than requiring a manual "Write Raw Key" click).
- If every candidate (both formats) fails on the currently-connected device,
  `SwitchToUntriedDeviceOrGiveUpAsync` marks that device's JM1 ID as exhausted and
  auto-connects to a different already-detected Guardian device instead (see the
  Purifier/Gateway section above - a live scan can see both at once, and there was
  previously no way to back out of a dead-end device without a manual rescan).

None of this has been confirmed against real hardware to actually produce a valid decoded
status frame yet - "a write didn't throw an exception" is a necessary but not sufficient
signal that a candidate is correct (see the `00000011` false-positive above). Watch the
Status tab for an actual decoded frame, not just the AUTO-TRIAL log lines, to know it
really worked.

## Pairing-mode beacon detection, and device correlation

Confirmed against real hardware: a single physical purifier advertises **several
simultaneous, independent BLE identities at once** - a connectable GATT one, plus one or
more non-connectable beacon-only ones (pairing/presence). These show up in a Windows scan
as entirely separate addresses with no obvious link between them. Early testing connected
to a non-connectable beacon address and got "device not found or access denied" - the
beacon and the connectable device are not the same address, so you can't just connect to
whichever row looks flagged.

The original app doesn't have this problem because its native SDK (`hubea.jm1.getNearbyJm1s`)
correlates all of a device's identities server-side (well, SDK-side) into one logical object
before JS ever sees it. We don't have that binary, so `MainForm.cs` now does the equivalent
correlation itself, keyed by JM1 unique ID:

- The Link-button pairing beacon ("Product Beacon") is documented in `guardian.js`'s
  `findRegisterableDevices()`: proximity UUIDs `E7A5423F-3BE6-1801-A753-001C4DDF8534`
  (Purifier) and `6D50F4F3-3BE6-1801-8332-001C4D5900E3` (BwGateway), only advertised while
  Link is held. `IsInPairingMode` detects these; `TryGetJm1IdFromBeacon` decodes a device
  ID from the beacon's major/minor (`(major<<16|minor)` as 8 hex digits), the same formula
  `findRegisterableDevices()`'s `beaconFilter` uses - previously our BLE scanner discarded
  major/minor entirely, so this ID was unrecoverable from a beacon before now.
- The connectable GATT advertisement's service UUID decodes to the same ID via
  `TryExtractJm1UniqueId` (see below).
- `UpdateCorrelatedGuardianDevices` merges both into one entry per JM1 ID in a new
  **"Detected Guardian device(s)"** panel above the raw scan list (Devices tab). Only rows
  in *that* panel are green/connectable - the raw list's 🔗 pairing-beacon highlight was
  changed from green to yellow specifically because sharing green with "connectable" was
  the exact bug that caused the "device not found" failures above: it visually implied the
  beacon row itself was what to connect to, when it never is.

Bottom line: connect from the "Detected Guardian device(s)" panel, not the raw list below
it. The raw list is still useful for diagnostics (seeing every identity a unit broadcasts),
but it isn't where you click Connect anymore.

Also worth noting: the phone app's actual pairing call, `hubea.jm1.device.setNewLocalKey`
(`hubea-r8533.js`), is documented as **not using username/password** - the native SDK
generates/recovers the key and talks to the device over BLE. Fresh-pair HCI shows the
device already holds a durable key (same base64 after wipe+reinstall); the phone reads an
encrypted blob from `f011` after `f012` select rather than inventing a new key every time.
Cloud IoTS participates in CRAM (`/imper`) and in key recovery (`getRegistryModeData` /
`decryptLocalKey` on **`/setup`**). Windows recover of the known `000D932B` key was proven
2026-07-24 — see Current status at the top of this file and `REVERSE_ENGINEERING.md`.

## Testing plan (superseded - kept for history)

This was the original plan before live testing established the "Current status" section
at the top of this README. It's kept here because the methodology (browse the GATT tree,
try candidates, watch for a decoded status frame) is still how you'd verify a fix if the
underlying write-permission blocker ever gets solved - just don't expect step 2 to
succeed against this device as it stands today.

1. **Diagnostics tab**: scan, connect to the purifier, browse the GATT tree. Look for
   two write-capable characteristics: one likely maps to `_charLocalKeyExchange`
   (pairing) and a separate one for regular data send/receive. There's no way to know
   the UUIDs ahead of time - Aplix's SDK keeps them internal. (Now resolved by binary
   analysis - see "The real characteristic UUIDs" below - but resolving *which UUID*
   doesn't help while the device refuses the write itself.)
2. **Control tab**: click "Generate Random Key", select the characteristic you believe
   is the key-exchange one in the Diagnostics tree, click "Pair". Watch the log for a
   write error (wrong characteristic/format) vs. silent success.
3. Select whatever characteristic looks like the command/data channel, click "Get
   Status". If the device responds (Diagnostics tab should show a NOTIFY line), tick
   "Attempt ASPE decode" - `TryDecodeAspe` will try both plaintext and (as a fallback)
   decrypting with the current key, so it should recover a status frame either way if
   the crypto and characteristic guess are both right.
4. If Get Status works, Power On / Power Off / Set Speed use the identical path and
   should work too.

## Known unknowns

- **Which characteristic UUIDs to use** - not discoverable from static analysis, but
  **finding the right device no longer requires guessing or a cloud lookup.** The original
  app's own `guardian.js` never does a separate "search for my device by ID" step against
  the cloud before connecting - it doesn't need
  to, because the device's JM1 unique ID (the same ID the cloud API calls `jm1UniqueId`) is
  encoded directly inside the GATT service UUID the purifier itself advertises. See
  `guardian.js`'s private `uniqueIdFromUuid()`: it regex-extracts the ID from the low byte
  of the 3rd UUID hyphen-group plus the first 3 bytes of the 5th group. `findDevice`/
  `findDevices` just scan nearby JM1s (`hubea.jm1.getNearbyJm1s`) and pattern-match/decode
  locally - no network round-trip.

  Confirmed against a real example: a captured `guardian.hubea.com` `/air/devices/list`
  response documented in
  [bassrock/homebridge-germguardian](https://github.com/bassrock/homebridge-germguardian)'s
  README (a different, abandoned WiFi-bridge client for the same Aplix "Hubea" backend)
  contains a real paired APZ-451 (productCode `EE7C07A00A`, matching `GUARDIAN_PRODUCT_CODES`
  in `guardian.js`) with `serviceUuid: 00000000-24F6-4000-A000-045E4ECD2577` and
  `jm1UniqueId: 00045E4E`. Running that UUID through `uniqueIdFromUuid()`'s logic yields
  `00045E4E` exactly. (That same response's `localKey` is a base64 16-byte value, also
  confirming the AES-128 key format assumed above.)

  **`x-hubea-auth` signing is solved** (see `Protocol/HubeaAuth.cs`): HMAC-SHA256 with
  `accessToken` as key over `METHOD\nMD5\nContentType\nDate\nPath[\ncontentService]`,
  header `installId:base64(sig)`. Proven against Proxyman capture
  `Downloads/germguardian` flow `0A2C3A74`. **But production Hubea hosts are gone**
  (`guardian.hubea.com` NXDOMAIN; `hubea.mybeaconid.com` has no A/AAAA as of 2026-07),
  so cloud `/command` is not a live BLE-encryption bypass — local BLE remains required.

  The `24F6`/`A000`/high-byte-`40` portions of the UUID aren't part of the embedded ID, so
  they're assumed constant across units of this product line (single-sample evidence,
  treat as a strong hint, not proof). `MainForm.cs` now matches this *pattern*
  (`IsLikelyJm1ServiceUuid`), not the one exact sample UUID, and decodes the embedded device
  ID (`TryExtractJm1UniqueId`) live during scanning and in the GATT tree - so the scan log
  should print the purifier's own device ID the moment its advertisement is seen, before
  ever connecting. **Resolved**: the characteristic UUIDs underneath that service are now
  known too (pulled from the binary - see above) and confirmed to exist on the real device.
  The remaining problem isn't finding the right UUID, it's that the device refuses the
  write regardless (see "Current status" at the top).
- ~~Whether the device accepts a self-generated key without the cloud round-trip~~ -
  **resolved, and it turned out not to matter either way**: testing used the *real* key
  recovered from the phone's own storage (not a self-generated one) and got the identical
  "Write Not Permitted" result. The blocker isn't about key origin/validity.
- ~~Counter synchronization~~ - **resolved**: see "The counter is not small" above. The
  device tracks a persistent, large, strictly-increasing 32-bit counter per direction;
  this app's test counters were always far below it.
- ~~What link-security level the device actually requires~~ - **wrong theory, retracted**.
  There's no special BLE Secure Connections bonding requirement. The device was refusing
  CCCD/notify-subscribe writes specifically because they were attempted without first
  sending the `0000f000`/`0000f004`/`0000f005` priming sequence (see "The real protocol"
  above) - not because of any OS-level pairing/bonding gap. Early ATT rejects on
  `0000f011`/`0000f012`/`0000f009` during blind format trials are historical; those UUIDs
  **are** used for localKey select/read once the real order is followed (write `f012`,
  read `f011` — see current status / `REVERSE_ENGINEERING.md`).
- **What the real Set Status (Power/Speed/UV) ASPE payload bytes look like** - not yet
  isolated from the capture (see "Not yet implemented" above). The existing
  `GuardianProtocol.BuildSetStatusMessage` implementation is untested against real
  hardware with the corrected framing/counter.

## Requirements

- Windows 11 (or Windows 10 1809+) with a Bluetooth LE radio.
- .NET 8 SDK, only if building from source (not needed for the release download below).

## Download

Grab the latest release zip from the [Releases](../../releases) page - it contains a
single self-contained `GermGuardianTray.exe` (no .NET install required) plus this README.
Unzip it anywhere and run the exe.

**Windows will likely show a SmartScreen warning** ("Windows protected your PC") the first
time you run it, since it isn't signed with a paid code-signing certificate. This is normal
for a free, small open-source tool - click **More info → Run anyway**. If you'd rather
verify the exe yourself first, it's built directly from this source by the
[release workflow](.github/workflows/release.yml), so you can always build it yourself
instead (see below).

## Build & run from source

```
dotnet build
dotnet run
```

Or run `build-release.bat` to produce the same self-contained single-file
`GermGuardianTray.exe` the releases use, in a `publish/` folder.
