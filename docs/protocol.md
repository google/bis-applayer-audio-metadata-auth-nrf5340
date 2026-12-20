# ABISA Payload Format Specification (Versions 1 and 2)

ABISA (App-layer authentication of BIS Audio) protects a Bluetooth LE Audio Broadcast Isochronous
Stream (BIS) by publishing signed short hashes of consecutive LC3 frame windows in Periodic
Advertising (PA).

This doc specifies the over-the-air payload format, crypto, cadence rules, and validation checks of
both payload versions, implemented in `core/` (`core/include/abisa/abisa_types.h`, `abisa_wire.h`)
and modeled in `tools/xcheck.py` and `tests/vectors/abisa_v{1,2}_vectors.json`.

| | Version 1 (Proposal 9B) | Version 2 (Proposal 9D) |
| :--- | :--- | :--- |
| Window hash | First 4 octets of AES-128-CMAC, all-zero key | First 8 octets of SHA-256 over a 10-octet salt and the audio |
| Window | 5 frames (`50ms`) | 10 frames (`100ms`) |
| Default payload | `B = 1`, `N = 4`: `200ms`, 98 octets | `B = 1`, `N = 2`: `200ms`, 98 octets |
| `Counter` | 16 bits (octets `12..13`) | 8 bits (octet `12`), octet `13` reserved |
| Largest `B · N` | 43 | 21 |
| Replay check | Signature memory, `Timestamp` and `Counter` | Newest accepted (`Timestamp`, `Counter`) |
| Unverified audio | Never deauthenticates | Bounded by the coverage credit (1 s) |

Both versions share the 18-octet header offsets, the 64-octet signature, and the 98-octet AD of
their default payload, so they share the same PA framing. Parsers accept `Version = 1` and
`Version = 2` only. A broadcaster sends 1 version at a time (default 2) and may switch while it
runs; the assistant verifies both.

**Key management is out of scope.** This specification covers the over-the-air payload format and
verification rules only. It assumes a separate mechanism establishes the trust anchor, provisions
the broadcaster's private Ed25519 signing key, and distributes trusted public keys to receivers and
Broadcast Assistants.

## 1. AD Structure Layout

Each payload is 1 **Manufacturer Specific Data** AD structure (`0xFF`) in PA data (usually after
the BASE). All multi-octet integers are **little-endian**.

### 1.1 Version 1

| Octet Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `AD_Length` | Octets following (`81 + 4·B·N`). Total AD size is `82 + 4·B·N` octets (`98` when `B = 1, N = 4`). |
| `1` | 1 | `AD_Type` | `0xFF` (Manufacturer Specific Data). |
| `2..3` | 2 | `Company_ID` | Configurable 16-bit Bluetooth SIG Company ID (`CONFIG_ABISA_COMPANY_ID`, default `0xFFFF` = `FF FF` on air, Bluetooth SIG reserved test ID). **Signed region starts at octet 2.** |
| `4` | 1 | `Version` | Payload version: `1`. |
| `5..7` | 3 | `Broadcast_ID` | 24-bit BAP `Broadcast_ID`, little-endian. |
| `8..11` | 4 | `Timestamp` | 32-bit broadcaster clock in seconds (monotonic nonce; not synced to assistant wall clock). |
| `12..13` | 2 | `Counter` | 16-bit payload counter (`+1` per completed payload, mod $2^{16}$). |
| `14..15` | 2 | `Lag` | Bit 15 (`0x8000`): lag present. Bits `0..14` (`0x7FFF`): LC3 frames/BIS sent after newest hashed frame up to PA write (`0x0000` when absent). |
| `16` | 1 | `B` | BIS count covered (`B >= 1`). |
| `17` | 1 | `N` | 5-frame window hashes per BIS (`N >= 1`, `B · N <= 43`). |
| `18 .. 17+4BN` | `4·B·N` | `Hashes` | `B × N` 4-octet hashes, ascending BIS (`0..B-1`), oldest window first (`0..N-1`), `hash_index = bis * N + window`. **Signed region ends here.** |
| `18+4BN .. 81+4BN` | 64 | `Signature` | Pure Ed25519 signature (`R \|\| S`, RFC 8032) over octets `2 .. 17 + 4·B·N` (`16 + 4·B·N` octets). |

Because `AD_Length` is 1 octet (`<= 255`), `B · N <= 43` (max `254` octets).

### 1.2 Version 2

| Octet Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 1 | `AD_Length` | Octets following (`81 + 8·B·N`). Total AD size is `82 + 8·B·N` octets (`98` when `B = 1, N = 2`; `114` when `B = 2, N = 2`; `146` when `B = 4, N = 2`). |
| `1` | 1 | `AD_Type` | `0xFF` (Manufacturer Specific Data). |
| `2..3` | 2 | `Company_ID` | As in version 1. **Signed region starts at octet 2.** |
| `4` | 1 | `Version` | Payload version: `2`. |
| `5..7` | 3 | `Broadcast_ID` | 24-bit BAP `Broadcast_ID`, little-endian (salt offsets `0..2`). |
| `8..11` | 4 | `Timestamp` | 32-bit POSIX seconds (monotonic nonce; never compared with the receiver's clock; salt offsets `3..6`). |
| `12` | 1 | `Counter` | 8-bit payload counter (`+1` per completed payload, mod 256; salt offset `7`). |
| `13` | 1 | `Reserved` | `0x00`. Any other value is malformed. |
| `14..15` | 2 | `Lag` | As in version 1. |
| `16` | 1 | `B` | BIS count covered (`B >= 1`). |
| `17` | 1 | `N` | 10-frame (`100ms`) windows per BIS (`N >= 1`, `B · N <= 21`; default `2`). |
| `18 .. 17+8BN` | `8·B·N` | `Hashes` | `B × N` 8-octet hashes, ascending BIS (`b = 1..B`, the 1-based `BIS_index`), oldest window first (`w = 0..N-1`), at octet offset `18 + 8·(N·(b − 1) + w)`. **Signed region ends here.** |
| `18+8BN .. 81+8BN` | 64 | `Signature` | Pure Ed25519 signature (`R \|\| S`, RFC 8032) over octets `2 .. 17 + 8·B·N` (`16 + 8·B·N` octets). |

`B · N <= 21` keeps the AD within `250` octets, which fits the `252` octets of PA data that 1
`HCI LE Set Periodic Advertising Data (0x203F)` command sets.

> **`Lag`:** Version 2 keeps `Lag` unchanged so that both versions share the header offsets. With a
> fast Host broadcaster keeping 2 SDUs queued in the Controller, `Lag` clamps to `0` (`0x8000`) on
> almost every payload and cannot capture the 0–1 PA interval wait after
> `HCI LE Set Periodic Advertising Data (0x203F)`. Both verifiers work without it: version 1 via its
> learned soft lag and wide-window fallback ([verifier.md](verifier.md#placement)), version 2 by
> searching the wide window, where `Lag` only narrows the search for a payload that isn't locked to
> its place yet. `Lag` remains a candidate to drop in a later version.

## 2. Cryptographic Primitives

### 2.1 5-Frame Window Hash (AES-128-CMAC)

Each version 1 hash (4 octets) covers **5 consecutive LC3 SDUs** of 1 BIS:

1. Concatenate the 5 raw SDU payloads in transmission order: `M = SDU_0 || SDU_1 || SDU_2 || SDU_3 || SDU_4`
   (no length prefixes, sequence numbers, or timestamps).

2. Compute `T = AES-128-CMAC(K, M)` (RFC 4493) with 16-octet all-zero key `K`.

3. Take the first 4 octets `T[0..3]` in RFC 4493 byte order (no byte swap).

Unkeyed AES-128-CMAC was chosen for version 1 because AES-128, the block cipher under AES-CMAC, is
widely available in Bluetooth Controllers; authenticity of the payload header and hash array comes
from the Ed25519 signature. Using a fixed all-zero key is an intentional version 1 prototype choice
(not an implementation bug): an attacker who observes a genuine window can forge a matching hash in
`O(1)`. Version 2 replaces it with the salted, one-way hash of §2.2 (see
[SECURITY.md](../SECURITY.md#threat-model-and-limits)).

### 2.2 10-Frame Window Hash (salted SHA-256)

Each version 2 hash (8 octets) covers **10 consecutive LC3 SDUs** (`100ms`) of 1 BIS:

1. Concatenate the 10 raw coded SDUs in transmission order (no length prefixes or headers). With
   LC3 16_2_1 (40 octets per frame) that is 400 octets.

2. Prepend the 10-octet salt of the window (below): the SHA-256 input is 410 octets (7 SHA-256
   blocks).

3. Compute `D = SHA-256(salt || audio)` (FIPS 180-4) and take the first 8 octets `D[0..7]` in
   digest order (most significant octet first, no byte swap).

The salt, in transmission order:

| Salt Offset | Size | Field | Example |
| :--- | :--- | :--- | :--- |
| `0..2` | 3 | `Broadcast_ID` (uint24, little-endian) | `0x123456` → `56 34 12` |
| `3..6` | 4 | `Timestamp` (uint32, little-endian) | `0x692F7D80` → `80 7D 2F 69` |
| `7` | 1 | `Counter` | `42` → `2A` |
| `8` | 1 | `BIS_index` (1-based, `1..B`) | First BIS → `01` |
| `9` | 1 | `Window_index` (`0` = oldest window of the payload) | Newer of 2 windows → `01` |

Salt offsets `0..7` are octets `5..12` of the payload's own AD, so every hash is bound to its
payload, its BIS, and its place in the payload:

- The same audio hashes differently in every window, payload, and broadcast. A receiver must not
  take equal hashes as a sign of silence or repeating audio (compare the raw frames if needed).

- A hash can't be computed before the payload's `Timestamp` and `Counter` are fixed. The
  broadcaster keeps the raw octets of each completed 10-frame window per BIS until the payload
  completes, fixes (`Timestamp`, `Counter`), then computes every hash with that payload's salt and
  signs. The receiver keeps raw frames and hashes them once the payload arrives.

Firmware and `native_sim` use PSA Crypto `PSA_ALG_SHA_256` (CC312 hardware on nRF5340); host builds
and `tools/xcheck.py` use OpenSSL 3.x and Python `hashlib`.

**Reference vectors** (mandatory; checked in `tests/test_crypto.c`, `tests/test_vectors.c`,
`tests/zephyr/crypto_psa`, the firmware boot KAT, and `tools/xcheck.py selftest`):

| Vector | Salt fields | Salt | Audio (400 octets) | Hash |
| :--- | :--- | :--- | :--- | :--- |
| Vec 1 | `Broadcast_ID = 0x123456`, `Timestamp = 0x692F7D80`, `Counter = 42`, `BIS_index = 1`, `Window_index = 0` | `56 34 12 80 7D 2F 69 2A 01 00` | 400 × `0x00` | `01 15 E0 3A 70 D8 53 17` |
| Vec 2 | The same with `Window_index = 1` | `56 34 12 80 7D 2F 69 2A 01 01` | Ramp: octet `i` = `i mod 256` (`00 01 .. FF 00 .. 8F`) | `BB 49 29 F3 EE D7 85 5F` |
| Byte-order guard | Vec 1's fields with `Broadcast_ID` and `Timestamp` big-endian (**wrong**) | `12 34 56 69 2F 7D 80 2A 01 00` | 400 × `0x00` | `5B 59 F1 CD BE B8 53 27` |

The byte-order guard is a negative assertion: an implementation that produces
`5B 59 F1 CD BE B8 53 27` for Vec 1's fields has the salt's byte order wrong. Every test of Vec 1
also checks that the result is not the guard value.

### 2.3 Payload Signature (Ed25519)

- **Algorithm:** Pure Ed25519 (RFC 8032 §5.1 — no pre-hash, no context string).

- **Message:** Octets `2 ..` last hash (`Company_ID` through last hash; `AD_Length` and `AD_Type`
  excluded; `Lag` stamped before signing): `16 + 4·B·N` octets in version 1, `16 + 8·B·N` in
  version 2. The `Version` octet and version 2's `Reserved` octet are signed.

- **Verification:** RFC 8032 §5.1.7 (`S < L`, invalid curve points rejected).

## 3. Stream Cadence, Gaps, and Placeholder AD

- **Non-overlapping windows:** 1 payload covers `N` consecutive windows per BIS: `5·N` frames in
  version 1, `10·N` in version 2. With `10ms` LC3 frames, both default payloads (`N = 4` and
  `N = 2`) cover 20 frames (`200ms`).

- **Audio gaps (suspends):** If audio pauses mid-payload, the broadcaster drops the partial payload
  without advancing `Counter` and starts fresh on the 1st frame after resume. In version 2 the
  partial windows are discarded unhashed and no older signed payload is reused; `Counter` and
  `Timestamp` stay monotonic across the pause.

- **Unwritten completed payloads:** Every completed payload increments `Counter` even if PA writes
  coalesce or drop, so a `Counter` jump > 1 signals missed payloads.

- **Version 1 stamping:** `Timestamp` is the broadcaster clock when the payload is written to PA.

- **Version 2 stamping:** (`Timestamp`, `Counter`) are fixed when the payload completes (they salt
  its hashes). `Timestamp` is the broadcaster clock in seconds, and never moves backwards. Before
  `Counter` wraps `0xFF → 0x00`, and once 127 payloads share the same `Timestamp`, the broadcaster
  advances `Timestamp` by `>= 1`, so (`Timestamp`, `Counter`) never repeats and a receiver can order
  payloads from the 2 fields alone. At 5 payloads per second the wrap comes every `51.2 s`: the
  `Timestamp` then runs up to 1 s ahead of the clock until the clock catches up.

- **PA cadence:** The newest payload repeats in every PA event until the next one is written. A
  `200ms` payload goes on air 2 times at a `100ms` PA interval and 4 times at `50ms`, which is what
  carries it through PA loss ([broadcaster.md](broadcaster.md#pa-interval-abisa-pa)).

- **Placeholder AD (hashing off):** When hashing is disabled, TX may emit a zero-filled
  Manufacturer Specific Data AD (`0xFF`) with `Company_ID = 0xFFFF` (`FF FF` at octets `2..3`, rest
  `0x00`) at the size of any payload: `82 + 4·k` octets, `1 <= k <= 43` (every version 1 size,
  which includes every version 2 size `82 + 8·k`, `1 <= k <= 21`). Placeholder matching runs before
  active payload matching so `0xFFFF` works as the default `Company_ID` (`Version == 0` and all
  trailing bytes zero). Assistants treat placeholder, missing ABISA AD, or an unsupported `Version`
  as **can't verify**, never tampering.

## 4. Parsing and Classification Order

Scanning PA data (Bluetooth Core Spec Vol 3, Part C, §11):

1. Walk AD structures from offset `0`; `AD_Length == 0` ends the significant part.

2. Check for a complete zero-filled `0xFFFF` placeholder (`AD_Type == 0xFF`, `Company_ID == 0xFFFF`,
   valid size `82 + 4·k`, octets `4..end` all `0x00`) **first**. Any other AD with
   `AD_Type == 0xFF` and `Company_ID == CONFIG_ABISA_COMPANY_ID` (default `0xFFFF`) is an ABISA AD:

   - 2+ ABISA ADs in 1 PA report (of either version) → `malformed_duplicate` (tampering).

   - 0 ABISA ADs → if a valid placeholder was seen, `placeholder`, else `not_abisa` (a placeholder
     alongside an ABISA AD is ignored).

3. Validate a single ABISA AD in strict order (1st failure wins):

   1. AD runs past buffer end → `malformed_length`

   2. `AD_Length < 4` (missing `Version`) → `malformed_length`

   3. `Version` neither `1` nor `2` → `unsupported_version` ("can't verify")

   4. `AD_Length < 17` (missing `B`, `N`) → `malformed_length`

   5. `Version == 2` and octet `13` (`Reserved`) `!= 0x00` → `malformed_reserved`

   6. `B == 0`, `N == 0`, or `B · N` over the version's limit (`43` or `21`) → `malformed_counts`

   7. `AD_Length + 1` not the version's size (`82 + 4·B·N` or `82 + 8·B·N`) → `malformed_length`

   8. A version the receiver is configured not to take → `unsupported_version` ("can't verify")

   9. Ed25519 verify fails against trusted key(s) → `signature`

   10. Signed `Broadcast_ID` disagrees with synced broadcast → `broadcast_id`

   11. Otherwise → `ok` (on to replay, freeze, and window verification: [verifier.md](verifier.md)).

The `Version` check comes before every version-specific check: a `Version = 3` AD is "can't verify"
whatever its octet `13` and its size are. Signature verification runs before the `Broadcast_ID`
check on purpose: an unsigned `Broadcast_ID` proves nothing, whereas a valid signature for another
`Broadcast_ID` proves a cross-broadcast splice.

## 5. Receiver Rules for Version 2

The version 1 receiver rules are in [verifier.md](verifier.md). Version 2 adds 2 rules that any
receiver follows.

### 5.1 Replay Check

Per Broadcast ID and signing key, the receiver keeps the newest accepted (`Timestamp`, `Counter`)
and extends the 8-bit `Counter` to a running payload number. For a correctly signed payload:

| Payload against the stored pair | Decision |
| :--- | :--- |
| `Timestamp` lower | Replay: drop and alert |
| `Timestamp` and `Counter` equal | Duplicate air copy: ignore (not a replay, not an unverified window) |
| `Timestamp` equal, `Counter` 1..127 ahead (mod 256) | Accept; the running payload number moves on by that many |
| `Timestamp` equal, `Counter` 128..255 ahead (mod 256) | Replay: drop and alert |
| `Timestamp` higher | Accept; the running payload number moves on by the `Counter`'s lead mod 256 (by 256 when the `Counter` is equal) |

`Timestamp` is a nonce: the receiver never compares it with its own clock, so a broadcaster with a
wrong clock is not rejected.

### 5.2 Coverage Credit

Version 1 never deauthenticates for audio it can't verify (a jammed PA plays on unverified).
Version 2 bounds that with a credit `C` in units of `100ms` windows:

- `C = 10` (1 s) when the receiver joins the stream (a receiver that also takes version 1 starts
  it at the stream's first version 2 payload, and stops it when the stream turns to version 1).

- Each `100ms` window verified on every BIS adds 1, up to 10.

- Each `100ms` window that plays unverified (its payload never arrived, or 1 or more of its BIS
  frames were lost) subtracts 1. Events without a frame (the empty SDUs of a pause) cost 0.

- At `C = 0` the receiver deauthenticates the stream and mutes the earbud gate, in addition to the
  immediate mute on a hash mismatch, inserted uncovered audio, or removed audio. Verification
  restores it.

## 6. Interoperability Test Key Pair and Test Vectors

For bring-up and interop testing only, prototype builds support a public Ed25519 test key pair
(`CONFIG_ABISA_TEST_KEY`):

- **32-octet seed (ASCII):** `BMR hash PA test key, NOT SECRET`
  (`424d5220686173682050412074657374206b65792c204e4f5420534543524554`)

- **32-octet public key (hex):**
  `7cc4760b45c99ebed3232ff5dabd30a76250d07bd468e7d53bd2d0b1988397ce`

> **Warning:** This key pair is public and gives 0 sender authentication. Turn
> `CONFIG_ABISA_TEST_KEY=n` off in any authenticating build (see [SECURITY.md](../SECURITY.md)).

Reference vectors check standalone via `python3 tools/xcheck.py selftest`:

- **Version 1** (`tests/vectors/abisa_v1_vectors.{json,h}`): valid payloads, multi-BIS,
  placeholders, truncation, count bounds, bad signatures, and PA scans.

- **Version 2** (`tests/vectors/abisa_v2_vectors.{json,h}`):

  - `hash`: Vec 1 (`vec1_win0_zeros`), Vec 2 (`vec2_win1_ramp`), and the edges of every salt field.

  - `guard`: the byte-order guard (`vec1_salt_big_endian`) and its variants.

  - `payload`: signed ADs, among them the `Counter` wrap `0xFF → 0x00` with `Timestamp + 1`
    (`wrap_ff`, `wrap_00`) and `Lag` stamping (`lag_absent`, `lag_present_zero`, `lag_present_max`,
    `lag_absent_low_bits`).

  - `bad_ad` and `pa`: classification, among them a non-zero reserved octet `13`
    (`reserved_01`, `reserved_80`, `reserved_ff` → `malformed_reserved`) and `Version = 3`
    (`version3` → `unsupported_version`).

  - `replay`: the decision table of §5.1.

  - `stamp`: the stamping rule of §3 (wrap, 127 payloads on 1 `Timestamp`, a clock that jumps
    back).
