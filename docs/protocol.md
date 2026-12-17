# ABISA Payload Format Specification (Version 1)

ABISA (App-layer authentication of BIS Audio) protects a Bluetooth LE Audio Broadcast Isochronous
Stream (BIS) by publishing signed short hashes of consecutive LC3 frame windows in Periodic
Advertising (PA).

This doc specifies the **v1** over-the-air payload format, crypto, cadence rules, and validation
checks implemented in `core/` (`core/include/abisa/abisa_types.h`, `abisa_wire.h`) and modeled in
`tools/xcheck.py` and `tests/vectors/abisa_v1_vectors.json`.

**Key management is out of scope.** This specification covers the over-the-air payload format and
verification rules only. It assumes a separate mechanism establishes the trust anchor, provisions
the broadcaster's private Ed25519 signing key, and distributes trusted public keys to receivers and
Broadcast Assistants.

## 1. AD Structure Layout

Each payload is 1 **Manufacturer Specific Data** AD structure (`0xFF`) in PA data (usually after
the BASE). All multi-octet integers are **little-endian**.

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

> **Planned change (`Lag`):** The `Lag` field is planned to be dropped in the next protocol
> version. With a fast Host broadcaster keeping 2 SDUs queued in the Controller, `Lag` clamps to
> `0` (`0x8000`) on almost every payload and cannot capture the 0–1 PA interval wait after
> `HCI LE Set Periodic Advertising Data (0x203F)`. The verifier already works without `Lag` via
> its learned soft lag and wide-window fallback ([verifier.md](verifier.md#placement)), leaving
> `Lag` useful only for narrowing first-payload search in periodic audio or on slow broadcasters.

## 2. Cryptographic Primitives

### 2.1 5-Frame Window Hash (AES-128-CMAC)

Each 4-octet hash covers **5 consecutive LC3 SDUs** of 1 BIS:

1. Concatenate the 5 raw SDU payloads in transmission order: `M = SDU_0 || SDU_1 || SDU_2 || SDU_3 || SDU_4`
   (no length prefixes, sequence numbers, or timestamps).

2. Compute `T = AES-128-CMAC(K, M)` (RFC 4493) with 16-octet all-zero key `K`.

3. Take the first 4 octets `T[0..3]` in RFC 4493 byte order (no byte swap).

Unkeyed AES-128-CMAC was chosen for v1 because AES-128, the block cipher under AES-CMAC, is widely
available in Bluetooth Controllers; authenticity of the payload header and hash array comes from the
Ed25519 signature. Using a fixed all-zero key is an intentional v1 prototype choice (not an
implementation bug): an attacker who observes a genuine window can forge a matching hash in `O(1)`,
and the next planned version replaces unkeyed CMAC with a salted, one-way truncated hash such as
salted truncated SHA-256 — a change that is transparent to the underlying Bluetooth transport and
architecture (see [SECURITY.md](../SECURITY.md#threat-model-and-limits)).

### 2.2 Payload Signature (Ed25519)

- **Algorithm:** Pure Ed25519 (RFC 8032 §5.1 — no pre-hash, no context string).

- **Message:** Octets `2 .. 17 + 4·B·N` (`Company_ID` through last hash; `AD_Length` and `AD_Type`
  excluded; `Lag` stamped before signing).

- **Verification:** RFC 8032 §5.1.7 (`S < L`, invalid curve points rejected).

## 3. Stream Cadence, Gaps, and Placeholder AD

- **Non-overlapping windows:** 1 payload covers `N` consecutive 5-frame windows (`5·N` frames/BIS).
  With `10ms` LC3 frames and `N = 4`, 1 payload covers 20 frames (`200ms`).

- **Audio gaps (suspends):** If audio pauses mid-payload, the broadcaster drops the partial payload
  without advancing `Counter` and starts fresh on the 1st frame after resume.

- **Unwritten completed payloads:** Every completed payload increments `Counter` even if PA writes
  coalesce or drop, so a `Counter` jump > 1 signals missed payloads.

- **Placeholder AD (hashing off):** When hashing is disabled, TX may emit a zero-filled `0xFF` AD
  with `Company_ID = 0xFFFF` (`FF FF` at octets `2..3`, rest `0x00`) at any valid v1 length
  (`82 + 4·k`, `1 <= k <= 43`). Placeholder matching runs before active payload matching so `0xFFFF`
  works as the default `Company_ID` (`Version == 0` and all trailing bytes zero). Assistants treat
  placeholder, missing ABISA AD, or `Version != 1` as **can't verify**, never tampering.

## 4. Parsing and Classification Order

Scanning PA data (Bluetooth Core Spec Vol 3, Part C, §11):

1. Walk AD structures from offset `0`; `AD_Length == 0` ends the significant part.

2. Check for a complete zero-filled `0xFFFF` placeholder (`AD_Type == 0xFF`, `Company_ID == 0xFFFF`,
   valid v1 size `82 + 4·k`, octets `4..end` all `0x00`) **first**. Any other AD with
   `AD_Type == 0xFF` and `Company_ID == CONFIG_ABISA_COMPANY_ID` (default `0xFFFF`) is an ABISA AD:

   - 2+ ABISA ADs in 1 PA report → `malformed_duplicate` (tampering).

   - 0 ABISA ADs → if a valid placeholder was seen, `placeholder`, else `not_abisa` (a placeholder
     alongside an ABISA AD is ignored).

3. Validate a single ABISA AD in strict order (1st failure wins):

   1. AD runs past buffer end → `malformed_length`

   2. `AD_Length < 4` (missing `Version`) → `malformed_length`

   3. `Version != 1` → `unsupported_version` ("can't verify")

   4. `AD_Length < 17` (missing `B`, `N`) → `malformed_length`

   5. `B == 0`, `N == 0`, or `B · N > 43` → `malformed_counts`

   6. `AD_Length + 1 != 82 + 4·B·N` → `malformed_length`

   7. Ed25519 verify fails against trusted key(s) → `signature`

   8. Signed `Broadcast_ID` disagrees with synced broadcast → `broadcast_id`

   9. Otherwise → `ok` (proceed to replay/freeze/window verification in [verifier.md](verifier.md)).

Signature verification runs before the `Broadcast_ID` check on purpose: an unsigned `Broadcast_ID`
proves nothing, whereas a valid signature for another `Broadcast_ID` proves a cross-broadcast splice.

## 5. Interoperability Test Key Pair and Test Vectors

For bring-up and interop testing only, prototype builds support a public Ed25519 test key pair
(`CONFIG_ABISA_TEST_KEY`):

- **32-octet seed (ASCII):** `BMR hash PA test key, NOT SECRET`
  (`424d5220686173682050412074657374206b65792c204e4f5420534543524554`)

- **32-octet public key (hex):**
  `7cc4760b45c99ebed3232ff5dabd30a76250d07bd468e7d53bd2d0b1988397ce`

> **Warning:** This key pair is public and gives 0 sender authentication. Turn
> `CONFIG_ABISA_TEST_KEY=n` off in any authenticating build (see [SECURITY.md](../SECURITY.md)).

Reference vectors covering valid payloads, multi-BIS, placeholders, truncation, count bounds, bad
signatures, and PA scans live in `tests/vectors/abisa_v1_vectors.{json,h}` and check standalone via
`python3 tools/xcheck.py selftest`.
