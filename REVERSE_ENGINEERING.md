# GermGuardian APZ-451 / CDAP4500 BLE Reverse Engineering

## Status and scope

This document is the authoritative technical record for the `GermGuardianTray` project as
of 2026-07-24. It describes what was learned from the original Guardian TE iOS app, live
phone captures, iPhone backups, native-binary disassembly, cloud captures, direct BLE
experiments, a raw-HCI USB dongle, and the final Windows WinRT implementation.

The raw research material this document draws on (IPA extraction, HCI/PacketLogger
captures, disassembly notes, phone-backup extracts, and one-off analysis scripts) was kept
separately and isn't part of this repository - nothing under it is required to build or run
the app. This document is the self-contained writeup of what that material established.

The target unit used for physical testing is:

- Product family: GermGuardian APZ-451 / CDAP4500BCA
- JM1 ID: `000D932B`
- Public BLE address: `<redacted - real device MAC address, not published>`
- Advertised master/service identity:
  `<redacted - real per-device identity, not published>`
- Data-plane local key, Base64: `<redacted - real per-device key, not published>`
- Data-plane local key, hex: `<redacted - real per-device key, not published>`

The application now controls the real purifier from Windows using the built-in WinRT BLE
stack. A TP-Link UB500 USB dongle and Bumble/raw HCI were invaluable diagnostic tools, but
they are not required by the final tray app. The dongle proved that the protocol could work
from a non-phone central and helped isolate the real authentication sequence. Once that
sequence was understood, the same sequence worked through WinRT.

The app is substantially functional: authentication, status, power, fan speed, Auto, timer,
and UV have all worked on physical hardware. A major reliability defect was traced to the
vendor chunk sequence: although its header reserves six bits, live logs showed the purifier
stopped ACKing deterministically when the value reached 16. Wrapping in `1..15` avoids that
firmware-side alias. The app also detects a missing `00000013` transport ACK, tears down a
stale session, performs fresh CRAM authentication, and retries. Continued work should focus
on measuring any remaining failures and matching the phone SDK's session lifecycle more
precisely, not on replacing WinRT.

## Executive conclusions

1. **WinRT works.** The early conclusion that Windows required raw HCI or an encrypted BLE
   bond was wrong. `f005` returned ATT `0x03` because the client sent the wrong CRAM response
   at the wrong authentication phase, not because WinRT lacked link encryption.
2. **The purifier does not use normal SMP pairing/bonding for this control path.** Phone
   captures show no SMP exchange or durable LE bond for the purifier. Security is primarily
   an application-layer challenge/response plus encrypted data plane.
3. **Authentication is two-stage.**
   - Before `selectKey`: cloud IoTS CRAM via `https://a.iots.net/imper`.
   - After `f012=0001`: local-key AES-ECB CRAM.
4. **The local key is not the first CRAM key.** Trying
   `AES-ECB(localKey, first f004 challenge)` caused the deterministic ATT `0x03` that was
   initially misdiagnosed as a Windows permission/encryption failure.
5. **The main data plane is AES-128 CTR-like encryption over an ASPE message**, with a
   per-message random 16-byte nonce, CRC16, separate directional counters, and a fixed
   function number `0x0001000F`.
6. **BLE payloads require a vendor 3-byte chunk header.** Raw encrypted slices are not valid.
7. **There are two acknowledgment layers.**
   - `00000013`: device transport ACK for an outbound block.
   - `00000011`: client ACK after receiving a complete response on `00000010`.
8. **Control taps in the phone UI send a bundled state command.** Field order is power,
   Auto, wind, timer, UV. Power Off is special and contains only power.
9. **The ASPE DataResponse verifies each field.** A successful bundled speed command has
   returned Success for data types `0x81`, `0x83`, `0x82`, `0x84`, and `0x85`.
10. **Filter and UV-bulb elapsed hours are read-only in the discovered protocol.** Physical
    reset instructions are Timer hold and UV hold respectively; current official guidance
    says five seconds, although the old phone HTML says three.
11. **The chunk sequence is effectively four-bit on this firmware.** The header exposes six
    bits, but six independent live connections stopped receiving ACKs exactly at sequence 16.
    The working implementation wraps from 15 back to 1.
12. **Local-key recovery on the wire is `f012` write + `f011` read** (fresh-pair HCI,
    2026-07-24). After cloud CRAM, the phone writes registry-mode carousel data to `f010`,
    writes keyId `00 01` to **`f012`**, then reads an encrypted 3-block carousel from
    **`f011`** (`01…` / `02…` / `83…`). Earlier disassembly notes that swapped those roles
    for `getLocalKey` are superseded by the PacketLogger capture.
13. **The device stores a durable localKey.** A wipe + reinstall + re-pair of the phone app
    still recovered the identical key `<redacted - real per-device key, not published>` for `000D932B` (fresh
    `LocalStorage.sqlite` dated 2026-07-24). Pairing is recovery of the unit’s existing key,
    not minting a new one every time.
14. **Windows tray recovers that key via IoTS `/setup` + BLE** (proven 2026-07-24 08:12).
    Gear **Recover localKey (hold Link)…** → same plaintext as `KnownDeviceKeys`. Key APIs
    live on `a.iots.net/setup` (not `/imper`). Carousel bit 7 marks the **final** chunk.

## Evidence sources

No single source was trusted by itself. Conclusions were cross-checked across these sources.

### Original iOS application

Version 2.21.4 of the original Guardian TE app and its bundle were obtained and extracted.
The app is a web UI (Cordova-style WebView shell) around Aplix/Hubea native Objective-C
code - the JS layer parses status and builds UI state, but the actual protocol work
(encryption, CRAM, characteristic access) all happens in the compiled native module.

This surfaced:

- The DumpDecrypt-based IPA extraction process, and how a community-patched local-template
  rebuild restored BLE control after GermGuardian's own web servers (which the original
  app's WebView pointed `control.html` at) went dead.
- The unencrypted ARM64 Mach-O binary containing the proprietary JM1 SDK, disassembled with
  radare2/rabin2 - this revealed characteristic UUID strings, CRAM routines, the encryption
  scheme, CRC, cloud request signing, IoTS endpoint strings, and sender/receiver session
  behavior.
- The native UUID literals, Objective-C selectors, and CRAM/cloud field names extracted as
  plain strings from the Mach-O.
- The JS layer's device model, data types, status parsing, communication lifecycle, ASPE
  send/receive, bundled SET construction, 15-second read polling, and 30-second idle
  release.
- The actual control-screen behavior: full-state bundle per click, 5-second status polling,
  optimistic UI update after SET success, poll pause during SET, and a six-failure cutoff.
- The ASPE message format itself: checksums, response blocks, and reset-message support.
- The end-to-end JS → native `startCommunication` path: GATT discovery, CRAM, `f012` key
  selection, and data-channel startup.

### iPhone application backup

An unencrypted local iPhone backup was searched only for the Guardian application
container. The app's Core Data `Documents/LocalStorage.sqlite` contained a `localKey` JSON
record.

This proved:

- `000D932B` is the purifier.
- Its local AES key is `<redacted - real per-device key, not published>`.
- Its stored master identity is
  `<redacted - real per-device identity, not published>`.
- Nearby JM1 `0009E496` is stored without a local key and is the gateway-family device, not
  the purifier control target.

A later wipe + reinstall + re-pair (2026-07-24) produced a fresh backup extract whose
`LocalStorage.sqlite` again contains the **same** key for `000D932B` (row dated that
morning). That rules out leftover app-cache explanations: the unit retains a durable
localKey that pairing recovers.

### Apple PacketLogger / sysdiagnose HCI captures

The real phone app was exercised while Apple's Bluetooth diagnostic profile was enabled.
The resulting sysdiagnose archives contained Apple's PacketLogger-format HCI traffic. A
from-scratch parser decoded PacketLogger records, HCI ACL, L2CAP, ATT, GATT discovery,
writes, notifications, connection handles, and timing - this is what made the rest of the
protocol legible without any vendor SDK or documentation.

This established:

- The exact handle/UUID map.
- `f000=8DC4F3EE`, then read `f004`, then write `f005`.
- No visible SMP pairing on the purifier connection.
- The phone's successful `f005` occurred without evidence that link-layer encryption was
  the differentiator.
- ATT MTU remained 23, leaving 17 vendor payload bytes after ATT and vendor headers.
- Exact timing and ordering of CCCD subscriptions, `fffe`, `f012`, data chunks, and ACKs.
- Fresh-pair localKey path (2026-07-24): cloud CRAM (~384 ms `f004`→`f005` gap) → two 17 B
  writes to `f010` → `f012=0001` → three `f011` reads → `fffe=80` → local CRAM (~60 ms gap)
  → ASPE control on `00000012`/`00000010`.

### Native binary disassembly

Static analysis filled gaps that packet captures could not explain:

- `ZECommandGenerator` / `ZECommand.rawCommand`: raw command header.
- `ZEDataEncoder`: nonce, AES-CTR-like construction, padding, and CRC.
- `ZEBleHDevice.ZEEM008`: cloud-vs-local CRAM branch.
- `ZEEM005`: AES-ECB local response over exactly one 16-byte block.
- `ZEIotsClient`: obfuscated endpoint strings and JSON POST behavior.
- `HDKHubeaAuth`: Hubea HMAC request signing.
- `ZEDataBlockSenderImpl` / receiver classes: sender, receiver, chunk and ACK concepts.

This is also what recovered the live IoTS cloud endpoint itself (obfuscated in the binary),
confirmed which characteristic actually carries the `f004`/`f005` challenge/response pair
versus other native writers touching those same UUIDs, and cross-checked the cloud-vs-local
CRAM branch against what the packet captures showed on the wire.

### Proxyman HTTP capture

An older working phone session captured Guardian/Hubea account and control traffic. It did
not contain the native IoTS CRAM call, but it was sufficient to verify cloud signing.

The recovered signing formula is implemented in `Protocol/HubeaAuth.cs`:

```text
date = UTC "EEE, dd MMM yyyy HH:mm:ss +0000"
stringToSign =
  METHOD + "\n" +
  Content-MD5 + "\n" +
  Content-Type + "\n" +
  x-hubea-date + "\n" +
  path +
  optional("\n" + contentService)

signature = Base64(HMAC-SHA256(UTF8(accessToken), UTF8(stringToSign)))
x-hubea-auth = installId + ":" + signature
```

The old Guardian account/control hosts are unavailable, but this solved signing and
separated the dead account cloud from the still-live IoTS CRAM service.

### Bumble / TP-Link UB500 raw-HCI experiments

A TP-Link UB500 was switched to WinUSB and driven with
[Bumble](https://github.com/google/bumble) as a second, independent BLE central - a set of
scripts systematically tested central-address hypotheses, pairing/bonding and
link-encryption hypotheses, connection parameters, first-stage CRAM, local-key CRAM,
characteristic write types, and complete command framing against the real purifier.

The decisive result: cloud CRAM followed by local-key CRAM and the encrypted data plane
physically powered the purifier off - from a central that was never a phone, never
Apple-allowlisted, and never involved WinRT at all.

The dongle was therefore not wasted effort. It disproved several identity and Windows-stack
theories and produced a known-good reference implementation. It also led directly to the
realization that WinRT had been given invalid authentication bytes. Once the valid sequence
was ported, WinRT worked too.

### Live WinRT tray proof

The tray's own live session log was the strongest proof that the final app path works
without a dongle. On 2026-07-19 the WinRT implementation completed, on an unpaired OS
connection:

- cloud IoTS CRAM (`IoTS verifyResponse OK`),
- local-key CRAM and counter seed,
- `00000013` transport ACKs,
- decrypted `00000010` ASPE DataResponse / InputReport traffic,
- successful status polls and control responses.

That superseded every earlier "Stop chasing WinRT" note.

## Device discovery and identity

JM1 devices advertise UUIDs that encode their logical ID. The purifier's identity can be
recovered locally from advertisements; no cloud lookup is needed.

Two physical JM1 devices may appear:

- `000D932B`: purifier, JM1 type 93240, has the data-plane local key.
- `0009E496`: gateway-family device, JM1 type 82567, no purifier local key.

The phone SDK merges several advertising identities into one logical JM1 device. Windows may
show a connectable GATT identity plus non-connectable pairing/product beacons. The app
correlates these by decoded JM1 ID and connects only to the connectable purifier identity.

## GATT map

Observed on the physical purifier:

```text
Handle  Properties                           UUID / purpose
0x0012  Read | WriteCmd | WriteReq           0000f000  protocol/CRAM start
0x0014  Read | WriteReq                      0000f004  challenge exchange
0x0016  Read | WriteReq                      0000f005  response exchange
0x0018  Read | WriteReq                      0000f007
0x001a  Read                                 0000f008
0x001c  WriteReq                             0000f009
0x001e  WriteReq                             0000f010  session reset (0x80) AND registry-mode multi-packet TX
0x0020  Read | WriteReq                      0000f011  localKey encrypted carousel (READ during recovery)
0x0022  WriteReq                             0000f012  select local key (WRITE 00 01); NOT the key blob
0x0024  WriteReq | Notify                    0000ffff
0x0027  Read | WriteCmd | WriteReq           0000fffe  bring-up control
0x0029  Read | WriteCmd | WriteReq           0000fffd
0x002b  Notify                               00000010  device -> client data
0x002e  WriteCmd                             00000011  client response ACK
0x0030  WriteCmd                             00000012  client -> device data
0x0032  Notify                               00000013  device transport ACK
```

`WriteCmd` means ATT Write Without Response. `WriteReq` means ATT Write With Response.

## Authentication and bring-up

Authentication is phase-sensitive. The same `f004`/`f005` characteristics mean different
things before and after `selectKey`.

### Phase 1: cloud IoTS CRAM

1. Write Command `f000 = 8D C4 F3 EE`.
2. Read 16-byte device challenge from `f004`.
3. POST JSON to `https://a.iots.net/imper`:

```json
{
  "version": "20141224",
  "request": "getChallenge",
  "masterUUID": "<redacted - real per-device identity, not published>",
  "deviceChallenge": "<lowercase hex>",
  "clientInformation": {
    "model": "PC",
    "osVersion": "Windows",
    "sdkVersion": "i:1.6.4."
  }
}
```

4. Write returned `serverResponse` to `f005`.
5. Write returned `serverChallenge` to `f004`.
6. Read `deviceResponse` from `f005`.
7. POST `verifyResponse` with `serverChallenge` and `deviceResponse`.
8. Require `{"result":"OK"}`.

The IoTS endpoint was recovered by decrypting obfuscated UTF-16 strings from
`ZEIotsClient.init`. `endpointKind=1` maps to `/imper`; `/setup` and `/schol` are other
embedded endpoints.

### Bring-up and key selection (already-known localKey / normal reconnect)

After cloud CRAM, when the client already has the plaintext localKey:

1. Subscribe to `ffff`.
2. Write Command `fffe = 80`.
3. Write Command `f000 = 8D C4 F3 EE`.
4. Write Request `f012 = 00 01`, selecting local-key ID 1.

### Local-key recovery / first-time pair (Link held) — proven on wire 2026-07-24

Fresh wipe + reinstall of the phone app still produced the same stored key for
`000D932B`. The ATT timeline from that session is the authoritative wire order for
recovering an existing device key:

```text
+181.307s  WriteCmd  f000 = 8D C4 F3 EE
+181.307s  ReadReq   f004                 → 16B device challenge
+181.691s  WriteReq  f005                 → cloud serverResponse  (~384 ms → IoTS getChallenge)
+181.757s  WriteReq  f004                 → cloud serverChallenge
+181.818s  ReadReq   f005                 → deviceResponse
+182.298s  Notify    ffff = 18 00
+182.629s  WriteReq  f010  17B [01 …]     → registry-mode carousel chunk 1
+182.687s  WriteReq  f010  17B [82 …]     → registry-mode carousel chunk 2 (final)
+182.782s  WriteReq  f012 = 00 01         → select localKeyId=1
+182.837s  ReadReq   f011                 → 17B [01 …] carousel block 1
+182.929s  ReadReq   f011                 → 17B [02 …] carousel block 2
+182.987s  ReadReq   f011                 → 17B [83 …] carousel block 3 (final)
+183.465s  WriteCmd  fffe = 80
+183.466s  WriteCmd  f000 = 8D C4 F3 EE
+183.466s  WriteReq  f012 = 00 01
           … local AES CRAM (~60 ms f004→f005) …
           … ASPE control on 00000012 / notify 00000010 …
```

Proven roles (supersede earlier getLocalKey disassembly notes that swapped them):

| UUID   | Role on wire |
|--------|----------------|
| `f010` | `0x80` reset **and** multi-packet registry-mode payload (carousel writes) |
| `f012` | **Write** 2-byte BE keyId selector (`00 01`) — same as normal `selectKey` |
| `f011` | **Read** encrypted localKey carousel (headers `01` / `02` / `83`, 16 data bytes each) |

JS flow (`guardian.js`): `_switchCommunicationWithLocalKey(false)` → `_waitStartRegistration`
→ `_getLocalKey` (args are only `{ deviceId, localKeyId }`). Native IoTS helpers:

| Request | URL | Role |
|---------|-----|------|
| `getChallenge` / `verifyResponse` | `a.iots.net/imper` | Cloud CRAM (also used on every reconnect) |
| `getRegistryModeData` | **`a.iots.net/setup`** | Returns ~32 raw bytes → carousel-written to BLE `f010` |
| `decryptLocalKey` | **`a.iots.net/setup`** | `data`=base64(`f011` blob) → JSON `{keyId,key,measuredPower}` |

Posting key ops to `/imper` returns Tomcat HTTP 400 (the earlier curl failure). Phone
`getRegistryModeData` body (Proxyman ID 403):

```json
{"masterUUID":"0000000024F64000A0000D932B062F42","central":"i:iPhone17,2","request":"getRegistryModeData","version":"20140716"}
```

Tray uses `central: "i:PC"` (also returns 200). Registry bytes are **ephemeral** per call
(do not replay stale HCI `f010` chunks — ATT `0x03`). Carousel framing: 1-indexed block
number with **bit 7 set on the final block only** (`01`/`82`, not `81`/`02`).

**Windows proof (session.log 08:12:27):** `RecoverExistingLocalKeyAsync` completed with
`<redacted - real per-device key, not published>`. Gear **Recover localKey (hold Link)…** runs that path and then
auto-reconnects the normal control session. **Probe key BLE-only** remains available for
BLE-half debugging without IoTS decrypt.

### Phase 2: local-key AES CRAM

1. Write Command `f000 = 8D C4 F3 EE`.
2. Read 16-byte local challenge from `f004`.
3. Compute `localResponse = AES-128-ECB(localKey, localChallenge)`, no padding.
4. Write Request `localResponse` to `f005`.
5. Generate a random 16-byte client challenge, distinct from the device challenge.
6. Write Request client challenge to `f004`.
7. Read `f005`.
8. Verify it equals `AES-128-ECB(localKey, clientChallenge)`.
9. Seed the outbound data counter from big-endian bytes 12..15 of the device challenge.

Using an invented counter floor caused ASPE `ErrRequestRejected (0x06)`. The exact challenge
counter must be used.

### Finish

Subscribe to:

- `00000010` for encrypted device responses.
- `00000013` for transport ACKs.

Set data send characteristic to `00000012`.

## Data-plane envelope

### Raw command

The encrypted plaintext command begins with:

```text
offset  size  meaning
0       1     direction flag: 0x00 client -> device, 0x01 device -> client
1       4     big-endian directional counter
5       1     command code 0xFF
6       4     big-endian function number 0x0001000F
10      ...   ASPE message
```

The original early assumption `functionNumber=1` was wrong. Real decrypted traffic uses
`0x0001000F`.

### Encryption

`GermGuardianCrypto.Encode` mirrors the native encoder:

1. Create a fresh random 16-byte nonce; transmit it in clear.
2. Build plaintext:

```text
[2-byte BE inner length][raw command][2-byte CRC16][zero padding]
```

3. CRC16 is bit-serial, polynomial `0x8408`, initial value `0xFFFF`.
4. Pad with zeroes to a 16-byte boundary.
5. For each encrypted block, AES-ECB encrypt a counter block derived from the nonce and XOR
   the result with plaintext (CTR construction).
6. Final data is `[nonce][ciphertext blocks]`.

Phone-captured outbound and inbound messages decrypted with valid CRCs, proving the key,
header, function number, CTR construction, and ASPE payload interpretation.

Outbound and inbound counters are independent. Only the outbound counter is used for sends.

## Vendor BLE chunk framing

Encrypted messages are divided into 17-byte payload chunks because ATT MTU is 23:

```text
[byte 0 flags+sequence][byte 1 index][byte 2 payload length][up to 17 payload bytes]
```

Byte 0:

```text
bits 7..6 role: 10 first, 00 middle, 01 last, 11 inferred single
bits 5..0 sequence field; working firmware-safe values are 1..15
```

The original capture only showed low sequence values, so modulo 64 was a reasonable but
unproven inference from the field width. Later live `session.log` evidence across six
independent connections showed transport ACKs stopped exactly when the sender reached 16,
regardless of command type or elapsed time. A fresh connection reset the failure. This is
consistent with a firmware reassembly table indexed by only four bits even though the wire
field is wider. `SendCommandAsync` now wraps `15 -> 1`.

Example:

```text
81 00 11 <17 bytes>  first, sequence 1, index 0
01 01 11 <17 bytes>  middle, sequence 1, index 1
41 02 0e <14 bytes>  last, sequence 1, index 2
```

All chunks of a retransmission must be byte-identical: same encryption nonce, 32-bit
counter, chunk sequence, indexes, and ciphertext.

## ACK and response flow

Outbound:

1. Build and encrypt one message.
2. Chunk it once.
3. Write every chunk to `00000012` using Write Command.
4. Wait for notification on `00000013`.
5. If missing, retransmit the identical block.
6. Advance outbound counter and chunk sequence only after transport ACK.

Inbound:

1. Receive chunks on `00000010`.
2. Reassemble by sequence/index/first/last.
3. Decrypt and validate CRC.
4. Parse raw header and ASPE message.
5. Write `00` to `00000011` as response ACK.

For GET_DATA, the purifier normally sends:

1. DataResponse for requested type `0x80`.
2. InputReport containing the 11-byte status.

For SET_DATA, DataResponse contains one result per included data type.

## ASPE and device data

Known data types:

```text
0x80 DEVICE_STATUS
0x81 POWER
0x82 WIND
0x83 AUTO_MODE
0x84 TIMER
0x85 UV_MODE
```

Status payload, exactly 11 bytes:

```text
0      power: 0/1
1      wind: 0..4 means speeds 1..5; FF while powered off
2      auto: 0/1
3      timer: 0 or 1..8 hours
4      UV: 0/1
5..6   air quality, BCD
7..8   filter used hours, big-endian
9..10  UV bulb used hours, big-endian
```

### Control bundle used by the phone

The phone's `control.html` collects the whole visible state for every click. Its
`Purifier._buildDeviceSettingData` emits fields in this order:

```text
POWER -> AUTO -> WIND -> TIMER -> UV
```

Rules:

- Power Off emits only `POWER=0`; adding other fields can make the MCU not respond.
- Power On includes the rest of the desired state.
- Auto On omits wind because Auto overrides it.
- Manual speed includes `AUTO=0` then the desired wind value.
- Wind is encoded as `speed - 1`.

There is no separate flag that tells the device fields are bundled. ASPE's payload length and
individual `[type,length,value]` records describe the data set. Captured live responses have
returned Success independently for every field in a five-field bundle.

## Phone communication lifecycle

The phone JavaScript performs these high-level behaviors:

- `setStatus` pauses its 5-second refresh timer.
- It starts or reuses data communication.
- It sends one bundled SET and validates DataResponse.
- On SET success it optimistically treats requested state as current state.
- It resumes the 5-second status timer.
- Polling is guarded against overlap.
- After more than five consecutive status failures, it stops polling and shows no-device.
- `_stopDataCommunication` schedules release after `__dataCommTimout`, default 30,000 ms.
- A new operation cancels a pending close timer and reuses the session, or opens a fresh one.

The tray currently keeps the authenticated WinRT connection alive and polls every five
seconds. This differs from the phone's 30-second idle release and remains the most important
session-lifecycle difference to investigate. The purifier can stop sending transport ACKs
without WinRT reporting a physical disconnection. The tray then performs a complete
disconnect, queue/waiter reset, delay, reconnect, cloud CRAM, local CRAM, and retry.

## WinRT versus the USB dongle

### Early, wrong conclusion

Repeated `f005` ATT `0x03` errors led to an extensive investigation of:

- WinRT pairing protection levels,
- Just Works pairing,
- BLE link encryption,
- iOS LTK storage,
- central-address allowlisting,
- public vs random local addresses,
- connection interval and supervision timeout,
- CCCD permissions,
- Write Request versus Write Command.

At that point the evidence appeared to say WinRT could not request the security transition the
device expected. That conclusion appears throughout the older README and is superseded.

### What the dongle proved

Bumble with the UB500 reproduced the same failure when given the wrong local-key response,
then succeeded immediately when given the live IoTS `serverResponse`. It completed:

- cloud CRAM,
- bring-up and local-key selection,
- local AES CRAM,
- data subscriptions,
- encrypted/chunked command send,
- physical Power Off.

This proved the device was not Apple-allowlisted and did not require a phone identity.

### Final conclusion

The problem was protocol state, not Windows transport. Porting the same two-stage sequence to
WinRT succeeded. `GermGuardianTray` therefore uses WinRT and the normal Windows Bluetooth
radio. The UB500/raw-HCI path remains a diagnostic and reference implementation only.

## Major failed hypotheses and what they taught us

### "f005 requires BLE link encryption"

Disproved by phone captures, iOS bond database inspection, and eventual WinRT success. The
real issue was sending local-key AES during the cloud-CRAM phase.

### "The local key can answer the first f004 challenge"

Disproved against multiple phone sessions. The first challenge needs IoTS cloud output.
Local AES is correct only after `f012=0001`.

### "A random/new local key can simply be written to a likely pairing characteristic"

Wrong for the observed established-device path. Candidate probing produced invalid length,
write-not-permitted, or false-positive Write Command results. The known phone key and the real
selectKey/CRAM sequence removed guessing. Fresh-pair HCI further shows recovery reads an
**encrypted** carousel from `f011` after `f012` select — it does not write a new plaintext
key to the device on that path.

### "getLocalKey writes the keyId to f011 and reads the blob from f012"

Superseded by the 2026-07-24 fresh-pair PacketLogger capture. On the wire the phone writes
`f012=0001` and reads the carousel from `f011`. Normal reconnect `selectKey` already used
`f012`; the recovery path uses the same selector characteristic.

### "Any write that doesn't throw was accepted"

Wrong for Write Without Response. Only transport ACK, ASPE response, and physical state are
meaningful evidence.

### "Raw encrypted bytes can be sliced into ATT writes"

Wrong. Every block requires the 3-byte vendor chunk header and 17-byte payload limit.

### "Small or arbitrarily large counter values are safe"

Wrong. Counters are session-derived and replay-protected. Seed from the local CRAM challenge
tail and increment monotonically after acknowledged sends.

### "Every control should be sent as one field"

Wrong as a model of the phone. Wind-only is ignored while Auto remains on, causing the UI to
snap back to Auto. The phone sends full desired state, with Auto Off before Wind in one bundle.

### "A Get Status preflight guarantees the next SET is safe"

Wrong. It doubles traffic and cannot guarantee the plane will remain alive between probe and
SET. A captured run showed the ready probe itself was the first unacknowledged message.

### "Rapid control changes or switching controls uniquely causes failure"

Not established. Fast runs often succeed; the data plane can also go silent during idle
polling. Failures correlate with missing `00000013` transport ACK, not an ASPE rejection of a
particular field or bundle size.

### "Reset Filter / Reset UV is an ASPE command"

No writable data type was found. Filter and bulb hours are only in DEVICE_STATUS. Official
CDAP4500 guidance says hold Timer or UV on the physical purifier for five seconds; the old
phone HTML says three seconds and appears outdated.

## Current application architecture

- `Ble/BleScanner.cs`: advertisements, connectable identities, JM1 correlation.
- `Ble/GattDeviceConnection.cs`: WinRT device/GATT/session/CCCD/read/write operations.
- `Protocol/Aspe.cs`: ASPE messages, data records, response parsing, checksums.
- `Protocol/GuardianProtocol.cs`: purifier data types, status parser, SET/GET builders.
- `Protocol/GermGuardianCrypto.cs`: raw header, AES-CTR-like envelope, AES-ECB CRAM, CRC.
- `Protocol/GuardianChunking.cs`: 3-byte vendor chunk header and reassembly metadata.
- `Protocol/IotsCramClient.cs`: live `/imper` cloud challenge/verify client.
- `Protocol/HubeaAuth.cs`: separately recovered Guardian/Hubea HTTP signing.
- `UI/MainForm.cs`: discovery, two-stage auth, session state, send/receive, ACK/retry,
  polling, recovery, and command orchestration.
- `UI/DashboardPanel.cs` + `Assets/dashboard/`: WebView2 dashboard.

The app starts on Dashboard. Diagnostics, raw status, and experimental controls remain as tabs
for development and are intended to move behind the gear icon after reliability is mature.

## Current recovery behavior

When the application data plane is wedged:

1. Stop accepting overlapping dashboard commands.
2. Clear response/ACK waiters and partial RX chunks.
3. Optionally write session-control/ACK cleanup where safe.
4. Disable MaintainConnection and dispose stale GATT objects.
5. Wait for the purifier's old session state to expire.
6. Reconnect and rediscover live GATT objects.
7. Run cloud CRAM, bring-up, selectKey, local CRAM, and subscriptions.
8. Reapply the user's bundled command once when the original SET transport-stalled.

The Recover button exposes the same operation manually, but the goal is automatic recovery.

## Known issues and open questions

1. **Residual silent data-plane stalls need continued measurement.** The main deterministic
   stall at chunk sequence 16 is fixed by wrapping in `1..15`. If another stall occurs, the
   ACL may still look connected while `00000013` and `00000010` stop responding; full session
   recovery restores operation.
2. **Phone idle lifecycle is not yet mirrored exactly.** The phone releases communication
   after 30 seconds idle. The tray's long-lived polling session may contribute to eventual
   wedges. A controlled A/B should compare:
   - persistent authenticated session + polling,
   - phone-style 30-second release and fresh start on demand.
3. **Transport retransmission timing needs evidence-based tuning.** Phone native sender timing
   should be measured directly rather than inferred from high-level JS polling.
4. **Session reset semantics of `f010` are incomplete.** In-place `f010` writes did not repair
   an already-invalid authentication phase; full disconnect/reconnect does. Fresh-pair HCI
   also uses `f010` as the registry-mode multi-packet target (two 17 B chunks), not only as
   `0x80` reset. Live `getRegistryModeData` supplies those bytes; they change per call.
5. **The live IoTS CRAM / key service is an external dependency.** `a.iots.net` was live in
   July 2026 (`/imper` CRAM + `/setup` key ops). Long-term operation needs a documented
   contingency if it disappears. Do not post key ops to `/imper` (HTTP 400).
6. **Filter/bulb counter reset is unresolved for this physical unit.** No remote command is
   known, and the physical hold procedure reportedly stopped working.
7. **Plaintext localKey recovery is proven for `000D932B` on Windows** (IoTS `decryptLocalKey`
   after live registry + `f011` read). Next validation: run the same Recover path on a second
   physical unit whose key is *not* already in `KnownDeviceKeys`, then persist into
   `DeviceNameStore` and drive normal control without a hardcoded key.

## Recommended next experiments

1. Capture a phone session that sits idle for more than 30 seconds, then issue one command.
   Compare disconnect, CRAM, counters, f010, sender/receiver creation, and first outbound
   block against the tray.
2. Instrument exact times of:
   - last successful `00000013`,
   - last response on `00000010`,
   - next control request,
   - physical/GATT connection-status changes.
3. Implement phone-style idle release behind a runtime switch and A/B reliability over the
   same scripted control sequence.
4. Keep command shape identical to the phone bundle while testing session behavior; do not
   change both variables simultaneously.
5. Treat physical state plus per-field ASPE Success as evidence. Do not infer success from a
   completed WinRT Write Without Response call.
6. On a second GermGuardian unit: hold Link → **Recover localKey** → confirm plaintext key
   decrypts → reconnect and control without a pre-seeded `KnownDeviceKeys` entry.
7. Optionally persist a newly recovered key into settings and skip recover on subsequent
   launches (phone `LocalStorage.sqlite` behavior).

## Evidence quality notation

Use these categories in future notes:

- **Proven on wire:** directly present in ATT/HCI captures.
- **Proven by disassembly:** exact native routine/constant/branch recovered.
- **Proven physically:** command caused the expected real purifier action.
- **Cross-confirmed:** at least two independent sources agree.
- **Hypothesis:** plausible but not yet isolated by A/B.
- **Superseded:** historically useful, now disproven.

Much of the original `README.md` is a chronological lab notebook. It intentionally contains
superseded theories. This document should be updated first whenever a new finding changes the
current understanding.
