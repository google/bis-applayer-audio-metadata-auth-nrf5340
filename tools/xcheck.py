#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Independent model of the ABISA payload format, versions 1 and 2, and its test vectors.

Written from the ABISA over-the-air payload format specifications (version 1, and version 2,
"Proposal 9D") and from public standards (RFC 4493 AES-CMAC, RFC 8032 Ed25519, FIPS 180-4
SHA-256). It shares no code with the C core. Its job is to catch misreadings of the format by
cross-checking the C code against vectors generated from a second, independent implementation.

Version 1 carries 4-octet AES-128-CMAC hashes over 5-frame windows. Version 2 carries 8-octet
hashes, each the start of a SHA-256 over a 10-octet salt and a 10-frame window, with an 8-bit
counter and a reserved octet. A parser accepts versions 1 and 2 and nothing else; the version
octet selects the layout.

Usage (from the repository root; only the standard library and `cryptography` are needed):

    python3 tools/xcheck.py selftest [--vector-dir DIR]
    python3 tools/xcheck.py gen [--out-dir DIR]
    python3 tools/xcheck.py verify-ad HEX [--pubkey HEX] [--broadcast-id ID] [--company-id ID]
                                          [--sdus HEX --sdu-len N]
    python3 tools/xcheck.py scan-pa HEX [--pubkey HEX] [--broadcast-id ID] [--company-id ID]

  selftest   Known-answer tests: RFC 4493 examples 1-4 (and its subkeys), RFC 8032 TEST 1-3,
             NIST's SHA-256 examples, the ABISA test key pair (the seed must derive the expected
             public key), and the reference values of the version 2 specification (Vec 1, Vec 2
             and the byte-order guard). Each primitive runs on both a library (`cryptography`,
             `hashlib`) and the reference code in this file. Then it checks the stream-level
             rules of version 2, builds and checks every vector of both versions, checks that
             generation is deterministic, and checks that the vector files in tests/vectors/ (or
             in --vector-dir) match a fresh generation and re-verify from disk. It prints one
             PASS or FAIL line per check. Exit status 1 on any failure.
  gen        Writes tests/vectors/abisa_v1_vectors.{json,h} and abisa_v2_vectors.{json,h} (or
             into --out-dir). Deterministic: a rerun gives byte-identical files.
  verify-ad  Parses one AD structure of either version (hex, starting with its length octet),
             prints its fields, the classification and the signature result. Trusts the ABISA
             test public key unless --pubkey is given. --broadcast-id sets the expected Broadcast
             ID. With --sdus (the SDUs concatenated in the SDU order below: B*N*5 of them for a
             version 1 AD, B*N*10 for a version 2 AD) and --sdu-len, it also checks each hash.
             Exit status 0 only when the classification is "ok".
  scan-pa    Walks PA data (a sequence of AD structures), finds the ABISA or placeholder AD and
             prints its offset, its version and the classification. Exit status 0 only for "ok".

Hex arguments may contain spaces, colons, dashes or a 0x prefix. --broadcast-id takes a Python
integer literal (0x123456 or decimal).

Library API. Both versions: parse_ad(), classify_ad(), is_placeholder(), verify_ad(),
find_abisa_ad(), ad_size(), ed25519_public_key(), ed25519_sign(), ed25519_verify(). Version 1:
cmac4(), abisa_hash(), compute_hashes(), encode_signed_region(), build_ad(), build_payload(),
make_vectors(). Version 2: sha256(), v2_salt(), v2_hash(), v2_window_hash(), v2_compute_hashes(),
v2_encode_signed_region(), v2_build_ad(), v2_build_payload(), v2_replay_decision(),
v2_stamp_first(), v2_stamp_next(), v2_stamp_sequence(), make_v2_vectors().

Over-the-air AD format as modelled here (offsets within the AD structure).

  Version 1:

    0        length octet L: the number of octets that follow; the AD is L + 1 = 82 + 4*B*N octets
    1        AD type 0xFF (Manufacturer Specific Data)
    2-3      company ID 0xFFFF (default; configurable), LE          <- the signed region starts
    4        payload version, 1
    5-7      Broadcast ID, 24-bit little-endian
    8-11     timestamp, 32-bit little-endian
    12-13    counter, 16-bit little-endian
    14-15    lag field, 16-bit little-endian: bit 15 = present, bits 0-14 = frames per BIS
    16       B, the number of BISes
    17       N, hashes per BIS
    18 ...   B*N hashes of 4 octets; hash index = bis*N + window      <- the signed region ends
    last 64  Ed25519 signature R||S over octets 2 .. 17 + 4*B*N

    hash = the first 4 octets of AES-128-CMAC(key = 16 zero octets, SDU0 || SDU1 || ... || SDU4)

  Version 2 (the lines marked * differ from version 1):

  * 0        length octet L; the AD is L + 1 = 82 + 8*B*N octets
    1        AD type 0xFF (Manufacturer Specific Data)
    2-3      company ID 0xFFFF (default; configurable), LE          <- the signed region starts
  * 4        payload version, 2
    5-7      Broadcast ID, 24-bit little-endian                     (salt offsets 0-2)
    8-11     timestamp, 32-bit little-endian, POSIX seconds         (salt offsets 3-6)
  * 12       counter, 8 bits: +1 per completed payload, mod 256     (salt offset 7)
  * 13       reserved, 0x00
    14-15    lag field, as in version 1
    16       B, the number of BISes covered
  * 17       N, 10-frame (100ms) windows per BIS, one hash each; B*N <= 21
  * 18 ...   B*N hashes of 8 octets; hash index = bis*N + window      <- the signed region ends
  * last 64  Ed25519 signature R||S over octets 2 .. 17 + 8*B*N

    hash = the first 8 octets of SHA-256(salt || SDU0 || SDU1 || ... || SDU9)
    salt = Broadcast ID (3 octets, LE) || timestamp (4 octets, LE) || counter || BIS_index
           (1-based) || Window_index (0 = the oldest window): 10 octets, of which the first 8
           are octets 5-12 of the AD

Interpretation choices (I1-I27) where the over-the-air format could be read two ways. I1-I16 date
from version 1 and hold for both versions unless they name one; I17-I27 are about version 2.

  I1  Length octet. It counts the octets after itself (the Core spec AD structure), so L = 81 + 4BN
      and the AD is 82 + 4BN octets with its length octet (98 for B = 1, N = 4, per
      docs/protocol.md).
      L <= 255, so B*N <= 43; B*N = 43 gives a 254-octet AD. (Version 1; for version 2 see I17.)
  I2  Byte order. Every integer field is little-endian: company ID (FF FF for default 0xFFFF),
      Broadcast ID (3 octets, the same order as BAP's Broadcast_ID), timestamp, counter, lag. The
      lag's "bit 15" is the top bit of the 16-bit value, i.e. bit 7 of octet 15.
  I3  Hash octets (version 1). A hash is the first 4 octets T[0..3] of the CMAC output in RFC 4493
      octet order, copied in that order. It is an octet string, not an integer: "little-endian"
      doesn't apply and nothing is byte-swapped. (Version 2: I19.)
  I4  Hash input (version 1). The 5 SDUs' octets concatenated in transmission order, nothing else
      (no lengths, sequence numbers or time stamps). An SDU may have any length; 40 is typical.
      (Version 2: I20.)
  I5  Hash order. "In BIS order, oldest first within a BIS": hash index = bis*N + window, with
      bis = 0..B-1 in the BIG's BIS order (ascending BIS index) and window = 0..N-1, oldest first.
      Window w of a BIS covers that BIS's frames 5w .. 5w+4 of the payload: windows are
      consecutive and don't overlap. In the vectors, SDU index = ((bis*N) + window)*5 + frame.
      (Version 2 has 10 frames per window: I20.)
  I6  Signed region. Octets 2 through the last hash, inclusive: 16 + 4BN octets (16 + 8BN in
      version 2), from the company ID to the last hash. The length octet and the AD type are not
      signed. The lag field is signed: the specification stamps the lag and signs at write time,
      so the signature covers the stamped value.
  I7  Signature. Pure Ed25519 (RFC 8032 section 5.1: no prehash, no context). The private key is
      the 32-octet seed; the 64-octet signature R||S is stored in RFC 8032 octet order.
      Verification follows RFC 8032 section 5.1.7: S must be below the group order, and a failed
      point decoding fails the signature. The cofactorless equation is used. No small-order or
      multiple-encoding-point edge cases are in the vectors.
  I8  Lag. A raw 16-bit field. A builder writes 0x0000 when the lag is absent. A reader ignores bits
      0-14 when bit 15 is clear: it reports them but doesn't reject them. Every frame count from 0
      to 0x7FFF is valid.
  I9  Identification. An AD is ABISA when its type is 0xFF, its company ID matches the configured
      ABISA company ID (default 0xFFFF, the Bluetooth SIG test ID), and it is not a placeholder
      (I10). The type and both company octets must be inside the AD and the buffer. Anything else
      is not_abisa, except the placeholder (I10). Once identified, an ABISA AD is never not_abisa:
      any problem with it is malformed_*, unsupported_version, bad_signature or wrong_broadcast_id.
  I10 Placeholder. Type 0xFF, company ID 0xFFFF, every octet after the company ID zero, the AD
      complete, and its size one that a v1 payload can have (82 + 4k octets, k = 1..43). This size
      rule stays as it is for version 2: every v2 payload size (82 + 8k octets, k = 1..21) is
      also a v1 payload size, so the one rule covers both versions, and a zero-filled AD has no
      version octet to tell them apart. An assistant can't know the broadcaster's B and N from a
      zero-filled AD, so it accepts any such size. Placeholder matching runs before I9 so 0xFFFF
      works as the default company ID. A non-placeholder 0xFFFF AD falls through to I9: with
      company ID 0xFFFF configured it is an ABISA AD (unsupported_version when its version octet
      is 0, as in a zero-filled AD of another size), and with a different company ID configured
      it is not_abisa.
  I11 Version. A version octet other than 1 or 2 gives unsupported_version ("can't verify"). It is
      checked before the reserved-octet, count and length rules of a version, because another
      version may have another layout. It is checked after the truncation check, and only when
      the version octet is present.
  I12 Order of the checks on an AD (the first failure wins):
         1. identification and the placeholder (I9, I10)     -> not_abisa, placeholder
         2. the AD runs past the end of the buffer           -> malformed_length
         3. no version octet (L < 4)                         -> malformed_length
         4. version not 1 and not 2                          -> unsupported_version
         5. no B and N octets (L < 17)                       -> malformed_length
         6. version 2 only: octet 13 != 0x00                 -> malformed_reserved
         7. B = 0, N = 0, or B*N > 43 (v1) / B*N > 21 (v2)   -> malformed_counts
         8. L + 1 != 82 + 4BN (v1) / 82 + 8BN (v2)           -> malformed_length
         9. the signature fails with the trusted key         -> bad_signature
        10. Broadcast ID != expected (if one is given)       -> wrong_broadcast_id
        11.                                                  -> ok
      The counts come before the length rule because B*N over its limit can never have a
      consistent length octet. The signature comes before the Broadcast ID because an
      unauthenticated Broadcast ID is no evidence of another broadcast, while a correctly signed
      payload with another Broadcast ID is (a payload copied from another broadcast).
  I13 Standalone AD buffers. classify_ad() ignores octets after the AD's own L + 1 octets; in PA
      data they belong to the next AD. A buffer shorter than L + 1 is a truncated AD.
  I14 PA data. Walk the AD structures from offset 0. A zero length octet ends the significant part
      (Core Spec Vol 3, Part C, section 11). An AD that runs past the end of the data stops the
      walk. It counts as an ABISA AD (and then gives malformed_length) if its type and company ID
      are visible and are 0xFF and the configured ABISA company ID (and not a placeholder);
      otherwise it is ignored. Then: two or more ABISA ADs give
      malformed_duplicate, at the offset of the first; exactly one gives its own classification and
      offset; none, but a placeholder, gives placeholder at the first placeholder's offset;
      otherwise not_abisa at offset -1. A placeholder next to an ABISA AD is ignored. The ABISA
      AD's position relative to the BASE is not checked (before the BASE is fine), and no BASE is
      required. The PA vectors are classified with no expected Broadcast ID (the C struct has none)
      and trust the ABISA test key. The walk doesn't look at payload versions: a v1 AD and a v2
      AD in the same PA data are two ABISA ADs, so malformed_duplicate.
  I15 No format-level constraint on the timestamp, the counter or the lag frames: any value is
      valid. Replay and jump checks are stream-level (for version 2: I25 and I26, modelled apart
      from the classification). B is not compared with the BASE's BIS count here.
  I16 Suggested reporting groups (the vectors fix only the strings): ok; "can't verify" or ignored:
      not_abisa, placeholder, unsupported_version; faults: malformed_length, malformed_counts,
      malformed_duplicate, malformed_reserved, bad_signature, wrong_broadcast_id.
  I17 Version 2 layout. The offsets are those of version 1, but the counter is the single octet
      12 and octet 13 is reserved. The length octet counts as in I1: L = 81 + 8BN, so the AD is
      82 + 8BN octets: 98 for B = 1, N = 2 (the size of a v1 AD with B = 1, N = 4), 114 for
      B = 2, N = 2, 146 for B = 4, N = 2. The signed region is octets 2 through the last hash
      (I6) and the signature follows it (I7).
  I18 Salt byte order. The 10-octet salt is, in transmission order: Broadcast ID (3 octets,
      little-endian), timestamp (4 octets, little-endian), counter, BIS_index, Window_index. Its
      first 8 octets are octets 5-12 of the AD as they are. Broadcast ID 0x123456, timestamp
      0x692F7D80, counter 42, BIS_index 1, Window_index 0 give 56 34 12 80 7D 2F 69 2A 01 00. The
      big-endian reading 12 34 56 69 2F 7D 80 2A 01 00 is wrong; the guard vectors hold the hash
      it would give, so that an implementation that produces it is recognised.
  I19 Digest truncation. A v2 hash is the first 8 octets of the 32-octet SHA-256 digest, in the
      order SHA-256 outputs them (the most significant octet of its first word first), copied
      without a byte swap. As in I3 it is an octet string, not an integer.
  I20 Hash input and indices (version 2). SHA-256 runs over the salt and then the octets of the
      window's 10 SDUs in transmission order, nothing else (no lengths or headers). An SDU may
      have any length; 40-octet SDUs give 410 octets of input. BIS_index is 1-based: it is the
      position of the BIS among the B covered BISes in ascending BIS order, 1..B, so the first
      BIS has 01. Window_index is 0..N-1, oldest first. The hash of BIS_index b, Window_index w
      is at octet 18 + 8*(N*(b-1) + w). Window w of a BIS covers that BIS's frames 10w .. 10w+9
      of the payload. In the vectors, SDU index = ((bis*N) + window)*10 + frame with bis = b - 1.
  I21 Reserved octet. A version 2 AD whose octet 13 is not 0x00 is malformed_reserved. The check
      comes after the version check and after the "no B and N octets" check (so octet 13 is
      there), and before the counts, the length rule and the signature (I12). So a correctly
      signed AD with a nonzero reserved octet is still malformed, and a reserved octet changed
      after signing gives malformed_reserved, not bad_signature. Version 1 has no reserved octet:
      its octet 13 is the high octet of the counter.
  I22 Counts (version 2). B = 0, N = 0 or B*N > 21 gives malformed_counts. 21 is the limit of the
      specification (an AD of at most 250 octets, within its 252-octet PA budget); the length
      octet allows no more either (82 + 8*22 = 258 octets).
  I23 Placeholder sizes. One rule, 82 + 4k octets with k = 1..43, for both versions: see I10. So
      a zero-filled AD of a v1-only size, such as 86 octets, is still a placeholder.
  I24 A changed version octet. The version octet is signed, so a v1 payload relabelled 2, or a v2
      payload relabelled 1, can't classify as ok without the signing key. It is judged by the
      rules of the version it claims and usually fails before the signature. A v1 AD relabelled 2
      is malformed_reserved when its counter is 256 or more (the counter's high octet is at
      octet 13), else malformed_counts if B*N > 21, else malformed_length (82 + 4BN is never
      82 + 8BN). A v2 AD relabelled 1 is malformed_length.
  I25 Replay decision (version 2, stream level, receiver). With the newest accepted (timestamp Ts,
      counter Cs) of a broadcast and a correctly signed payload (T, C), d = (C - Cs) mod 256:
        T < Ts                    -> replay
        T = Ts, d = 0             -> duplicate
        T = Ts, 1 <= d <= 127     -> accept; the running payload number advances by d
        T = Ts, 128 <= d <= 255   -> replay
        T > Ts                    -> accept; the running payload number advances by d, or by
                                     256 when d = 0
      T and Ts are compared as unsigned 32-bit numbers with no wraparound (0 after 0xFFFFFFFF is
      a replay) and never with a wall clock. A duplicate is another air copy of the newest
      payload: not a replay, and not an unverified window. The vectors give an advance of 0 for
      duplicate and replay. The first payload of a broadcast, with nothing stored yet, is outside
      this rule.
  I26 Stamping rule (version 2, stream level, broadcaster). The first payload gets the clock
      value and the start counter, with no constraint. For each later completed payload, with
      ctr = (last counter + 1) mod 256 and the clock value clk:
        ts = clk
        if ts < last_ts: ts = last_ts                                      (never backwards)
        if ts == last_ts and (same_ts_count >= 127 or ctr == 0x00): ts = last_ts + 1
        same_ts_count = same_ts_count + 1 if ts == last_ts else 1
      This reads "advance the timestamp by >= 1" as exactly max(clk, last_ts + 1). At most 127
      payloads share a timestamp, and the payload whose counter wrapped to 0x00 has a larger
      timestamp than the 0xFF one before it. Under I25 a receiver then accepts every later
      payload of the broadcaster and calls every earlier one a replay. What to do when the
      timestamp would pass 0xFFFFFFFF is not specified: this model raises an error, and no
      vector goes there.
  I27 Lag (version 2). The field of version 1 (I8), signed as in I6: a lag changed after signing
      gives bad_signature, even a change to the bits 0-14 that a reader ignores.

Vectors whose names start with "interp_" encode one of the choices above where another reading is
defensible; the rest follow from the format rules directly.

Deterministic SDU generator: SDU k of payload vector V has the octets [k*len, (k+1)*len) of the
stream
    SHA-256(prefix + label + be32(0)) || SHA-256(prefix + label + be32(1)) || ...
where prefix is b"abisa/xcheck/v1/" for the version 1 vectors and b"abisa/xcheck/v2/" for the
version 2 vectors, label is b"sdu/" + V (ASCII), be32 is a 4-octet big-endian counter, and k is
((bis*N) + window)*5 + frame in version 1, ((bis*N) + window)*10 + frame in version 2. Other
filler octets use the same streams with other labels. The two reference vectors of the version 2
specification have fixed audio instead: 400 zero octets (Vec 1) and the 400-octet ramp 00 01 ..
FF 00 .. 8F (Vec 2). Nothing depends on random state, time or the environment.
"""

import argparse
import hashlib
import json
import os
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC

# ---------------------------------------------------------------------------------------------
# Format constants (ABISA payload format, versions 1 and 2)
# ---------------------------------------------------------------------------------------------

AD_TYPE_MANUFACTURER_DATA = 0xFF
COMPANY_ID_ABISA = 0xFFFF
COMPANY_ID_PLACEHOLDER = 0xFFFF
PAYLOAD_VERSION = 1
PAYLOAD_VERSION_2 = 2
SUPPORTED_VERSIONS = (PAYLOAD_VERSION, PAYLOAD_VERSION_2)

# Offsets within the AD structure. Both versions share them, except that version 2 has an 8-bit
# counter at octet 12 and a reserved octet at 13 where version 1 has a 16-bit counter.
OFF_TYPE = 1
OFF_COMPANY = 2
OFF_VERSION = 4
OFF_BROADCAST_ID = 5
OFF_TIMESTAMP = 8
OFF_COUNTER = 12
V2_OFF_RESERVED = 13
OFF_LAG = 14
OFF_NUM_BIS = 16
OFF_HASHES_PER_BIS = 17
OFF_HASHES = 18
SIGNED_START = OFF_COMPANY

HASH_LEN = 4
SIG_LEN = 64
FRAMES_PER_WINDOW = 5
FIXED_LEN = OFF_HASHES + SIG_LEN                               # 82: no hashes, length octet in
MAX_LENGTH_OCTET = 255
MAX_HASHES = (1 + MAX_LENGTH_OCTET - FIXED_LEN) // HASH_LEN     # 43
LAG_PRESENT = 0x8000
LAG_FRAMES_MASK = 0x7FFF
HASH_KEY = bytes(16)                                           # the all-zero AES-128 key

# Version 2: 8-octet hashes, each the start of SHA-256(10-octet salt || the window's 10 SDUs).
V2_HASH_LEN = 8
V2_SALT_LEN = 10
V2_FRAMES_PER_WINDOW = 10
V2_MAX_HASHES = 21                                             # a 250-octet AD (I22)
V2_MAX_PAYLOADS_PER_TIMESTAMP = 127                            # the stamping rule (I26)

# Per version: (hash length, frames per window, the largest B*N).
_LAYOUT = {
    PAYLOAD_VERSION: (HASH_LEN, FRAMES_PER_WINDOW, MAX_HASHES),
    PAYLOAD_VERSION_2: (V2_HASH_LEN, V2_FRAMES_PER_WINDOW, V2_MAX_HASHES),
}

# The ABISA test key pair, for interoperability in test builds. It is public, so a signature with
# it proves nothing about the sender.
TEST_SEED = b"BMR hash PA test key, NOT SECRET"
TEST_PUBLIC_KEY = bytes.fromhex(
    "7cc4760b45c99ebed3232ff5dabd30a76250d07bd468e7d53bd2d0b1988397ce")

OK = "ok"
NOT_ABISA = "not_abisa"
PLACEHOLDER = "placeholder"
MALFORMED_LENGTH = "malformed_length"
MALFORMED_COUNTS = "malformed_counts"
MALFORMED_DUPLICATE = "malformed_duplicate"
MALFORMED_RESERVED = "malformed_reserved"                      # version 2 only (I21)
UNSUPPORTED_VERSION = "unsupported_version"
BAD_SIGNATURE = "bad_signature"
WRONG_BROADCAST_ID = "wrong_broadcast_id"
CLASSIFICATIONS = (OK, NOT_ABISA, PLACEHOLDER, MALFORMED_LENGTH, MALFORMED_COUNTS,
                   MALFORMED_DUPLICATE, MALFORMED_RESERVED, UNSUPPORTED_VERSION, BAD_SIGNATURE,
                   WRONG_BROADCAST_ID)
# The 9 strings of the version 1 vector set, which has no version 2 AD in it.
V1_CLASSIFICATIONS = tuple(c for c in CLASSIFICATIONS if c != MALFORMED_RESERVED)

# A receiver's decision on a version 2 payload, given the newest accepted one (I25).
V2_ACCEPT = "accept"
V2_DUPLICATE = "duplicate"
V2_REPLAY = "replay"
V2_REPLAY_DECISIONS = (V2_ACCEPT, V2_DUPLICATE, V2_REPLAY)

DEFAULT_VECTOR_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "vectors"))
JSON_NAME = "abisa_v1_vectors.json"
HEADER_NAME = "abisa_v1_vectors.h"
V2_JSON_NAME = "abisa_v2_vectors.json"
V2_HEADER_NAME = "abisa_v2_vectors.h"

# ---------------------------------------------------------------------------------------------
# Known answers, transcribed from the RFC texts, NIST's SHA-256 examples and the version 2
# specification
# ---------------------------------------------------------------------------------------------

RFC4493_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
RFC4493_SUBKEYS = (  # RFC 4493 section 4: AES-128(key, 0), K1, K2
    bytes.fromhex("7df76b0c1ab899b33e42f047b91b546f"),
    bytes.fromhex("fbeed618357133667c85e08f7236a8de"),
    bytes.fromhex("f7ddac306ae266ccf90bc11ee46d513b"),
)
_RFC4493_M = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710")
RFC4493_EXAMPLES = (  # (name, message, AES-CMAC); the messages are prefixes of the 64-octet M
    ("rfc4493_example1", _RFC4493_M[:0], bytes.fromhex("bb1d6929e95937287fa37d129b756746")),
    ("rfc4493_example2", _RFC4493_M[:16], bytes.fromhex("070a16b46b4d4144f79bdd9dd04a287c")),
    ("rfc4493_example3", _RFC4493_M[:40], bytes.fromhex("dfa66747de9ae63030ca32611497c827")),
    ("rfc4493_example4", _RFC4493_M[:64], bytes.fromhex("51f0bebf7e3b9d92fc49741779363cfe")),
)

RFC8032_TESTS = (  # RFC 8032 section 7.1: (name, secret key, public key, message, signature)
    ("rfc8032_test1",
     bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
     bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
     b"",
     bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                   "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")),
    ("rfc8032_test2",
     bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
     bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
     bytes.fromhex("72"),
     bytes.fromhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                   "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")),
    ("rfc8032_test3",
     bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"),
     bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
     bytes.fromhex("af82"),
     bytes.fromhex("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                   "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")),
)

# NIST's known answers for SHA-256 (FIPS 180-4): (name, message, digest). "abc" and the 448-bit
# message are the examples NIST publishes for the standard (1 block and 2 blocks); the empty
# message is in its CAVP short-message tests.
SHA256_TESTS = (
    ("sha256_abc", b"abc",
     bytes.fromhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")),
    ("sha256_empty", b"",
     bytes.fromhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")),
    ("sha256_448_bits", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     bytes.fromhex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")),
)

# The reference values of the version 2 specification, transcribed from its text and never
# computed here: the header fields, then per vector the salt they give, the audio and the 8-octet
# hash, and the byte-order guard (the hash that Vec 1 would get from a big-endian salt).
V2_SPEC_BROADCAST_ID = 0x123456
V2_SPEC_TIMESTAMP = 0x692F7D80
V2_SPEC_COUNTER = 42
V2_SPEC_AUDIO_ZEROS = bytes(400)                               # Vec 1: 400 octets of 0x00
V2_SPEC_AUDIO_RAMP = bytes(i % 256 for i in range(400))        # Vec 2: 00 01 .. FF 00 .. 8F
V2_SPEC_VECTORS = (  # (name, BIS_index, Window_index, salt, audio, hash)
    ("vec1_win0_zeros", 1, 0, bytes.fromhex("563412807d2f692a0100"), V2_SPEC_AUDIO_ZEROS,
     bytes.fromhex("0115e03a70d85317")),
    ("vec2_win1_ramp", 1, 1, bytes.fromhex("563412807d2f692a0101"), V2_SPEC_AUDIO_RAMP,
     bytes.fromhex("bb4929f3eed7855f")),
)
V2_SPEC_GUARD_SALT = bytes.fromhex("123456692f7d802a0100")     # Vec 1's salt, wrongly big-endian
V2_SPEC_GUARD_HASH = bytes.fromhex("5b59f1cdbeb85327")         # the hash that wrong salt gives


class CrossCheckError(Exception):
    """The library and the reference code in this file disagree."""


# ---------------------------------------------------------------------------------------------
# SHA-256: the library, cross-checked against a reference written from FIPS 180-4
# ---------------------------------------------------------------------------------------------

_SHA256_K = (  # FIPS 180-4 section 4.2.2
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
)
_SHA256_H0 = (  # FIPS 180-4 section 5.3.3
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
)
_M32 = 0xFFFFFFFF


def _rotr(x, n):
    """Rotate a 32-bit word right by n bits (FIPS 180-4 section 3.2)."""
    return ((x >> n) | (x << (32 - n))) & _M32


def sha256_ref(msg):
    """SHA-256 from FIPS 180-4 sections 5.1.1, 5.2.1 and 6.2.2, on Python integers."""
    msg = bytes(msg)
    # 5.1.1: append the bit 1, zero bits up to 448 mod 512, then the message length in bits.
    padded = msg + b"\x80" + bytes((55 - len(msg)) % 64) + (8 * len(msg)).to_bytes(8, "big")
    h = list(_SHA256_H0)
    for start in range(0, len(padded), 64):
        # 6.2.2 step 1: the message schedule.
        w = [int.from_bytes(padded[start + 4 * t:start + 4 * t + 4], "big") for t in range(16)]
        for t in range(16, 64):
            s0 = _rotr(w[t - 15], 7) ^ _rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
            s1 = _rotr(w[t - 2], 17) ^ _rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
            w.append((s1 + w[t - 7] + s0 + w[t - 16]) & _M32)
        # Steps 2 and 3: the working variables a .. h (here v[0] .. v[7]) and the 64 rounds.
        v = list(h)
        for t in range(64):
            a, e = v[0], v[4]
            ch = (e & v[5]) ^ (~e & v[6])
            maj = (a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2])
            t1 = v[7] + (_rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)) + ch + _SHA256_K[t] + w[t]
            t2 = (_rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)) + maj
            v = [(t1 + t2) & _M32, a, v[1], v[2], (v[3] + t1) & _M32, e, v[5], v[6]]
        # Step 4: the next intermediate hash value.
        h = [(x + y) & _M32 for x, y in zip(h, v)]
    return b"".join(x.to_bytes(4, "big") for x in h)


def sha256(msg):
    """SHA-256 with hashlib; raises CrossCheckError if the reference disagrees."""
    msg = bytes(msg)
    digest = hashlib.sha256(msg).digest()
    if digest != sha256_ref(msg):
        raise CrossCheckError("SHA-256: library and reference disagree")
    return digest


def _int_root(value, degree):
    """The integer part of the degree-th root of a non-negative integer."""
    low, high = 0, 1
    while high ** degree <= value:
        high *= 2
    while high - low > 1:
        mid = (low + high) // 2
        if mid ** degree <= value:
            low = mid
        else:
            high = mid
    return low


def sha256_constants_from_primes():
    """(K, H(0)) computed from their definitions in FIPS 180-4 sections 4.2.2 and 5.3.3.

    K[t] is the first 32 bits of the fractional part of the cube root of the t-th prime, and
    H(0)[i] the same for the square root of the i-th prime. The selftest compares them with the
    tables transcribed above.
    """
    primes = []
    candidate = 2
    while len(primes) < 64:
        if all(candidate % p for p in primes):
            primes.append(candidate)
        candidate += 1
    return (tuple(_int_root(p << 96, 3) & _M32 for p in primes),
            tuple(_int_root(p << 64, 2) & _M32 for p in primes[:8]))


# ---------------------------------------------------------------------------------------------
# AES-CMAC: the library, cross-checked against a reference written from RFC 4493 section 2
# ---------------------------------------------------------------------------------------------

def _aes128_block(key, block):
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _gf128_double(block):
    """RFC 4493 section 2.3: shift left one bit, XOR const_Rb (0x87) if the MSB was set."""
    v = int.from_bytes(block, "big") << 1
    if v >> 128:
        v = (v ^ 0x87) & ((1 << 128) - 1)
    return v.to_bytes(16, "big")


def cmac_subkeys(key):
    """(AES-128(key, 0), K1, K2), as in RFC 4493 section 2.3."""
    l_block = _aes128_block(key, bytes(16))
    k1 = _gf128_double(l_block)
    return l_block, k1, _gf128_double(k1)


def aes_cmac_ref(key, msg):
    """AES-128-CMAC from RFC 4493 section 2.4, using only single AES block encryptions."""
    if len(key) != 16:
        raise ValueError("AES-128 needs a 16-octet key")
    _, k1, k2 = cmac_subkeys(key)
    n = (len(msg) + 15) // 16
    if n == 0:
        n, complete = 1, False
    else:
        complete = len(msg) % 16 == 0
    last = msg[16 * (n - 1):]
    if complete:
        m_last = _xor(last, k1)
    else:
        m_last = _xor(last + b"\x80" + bytes(15 - len(last)), k2)
    x = bytes(16)
    for i in range(n - 1):
        x = _aes128_block(key, _xor(x, msg[16 * i:16 * i + 16]))
    return _aes128_block(key, _xor(x, m_last))


def aes_cmac(key, msg):
    """AES-128-CMAC with the library; raises CrossCheckError if the reference disagrees."""
    c = CMAC(algorithms.AES(key))
    c.update(bytes(msg))
    mac = c.finalize()
    if mac != aes_cmac_ref(bytes(key), bytes(msg)):
        raise CrossCheckError("CMAC: library and reference disagree")
    return mac


def cmac4(data):
    """The first 4 octets of AES-128-CMAC with the all-zero key over data."""
    return aes_cmac(HASH_KEY, data)[:HASH_LEN]


def abisa_hash(window_sdus):
    """The ABISA hash over one 5-frame window: cmac4 of the 5 SDUs concatenated."""
    if len(window_sdus) != FRAMES_PER_WINDOW:
        raise ValueError("a window has %d SDUs" % FRAMES_PER_WINDOW)
    return cmac4(b"".join(bytes(s) for s in window_sdus))


# ---------------------------------------------------------------------------------------------
# Version 2 hash: the first 8 octets of SHA-256 over a 10-octet salt and the window's 10 SDUs
# ---------------------------------------------------------------------------------------------

def v2_salt(broadcast_id, timestamp, counter, bis_index, window_index):
    """The 10-octet salt of one version 2 hash, in transmission order (I18).

    Broadcast ID (3 octets, little-endian), timestamp (4 octets, little-endian), counter,
    BIS_index (1-based), Window_index (0 = the oldest window). The first 8 octets are octets 5-12
    of the AD.
    """
    for name, value, low, high in (("broadcast_id", broadcast_id, 0, 0xFFFFFF),
                                   ("timestamp", timestamp, 0, 0xFFFFFFFF),
                                   ("counter", counter, 0, 0xFF),
                                   ("bis_index", bis_index, 1, 0xFF),
                                   ("window_index", window_index, 0, 0xFF)):
        if not low <= value <= high:
            raise ValueError("%s out of range: %r" % (name, value))
    return (broadcast_id.to_bytes(3, "little") + timestamp.to_bytes(4, "little")
            + bytes([counter, bis_index, window_index]))


def v2_hash(salt, audio):
    """A version 2 hash: the first 8 octets of SHA-256(salt || audio), in digest order (I19)."""
    if len(salt) != V2_SALT_LEN:
        raise ValueError("a version 2 salt has %d octets" % V2_SALT_LEN)
    return sha256(bytes(salt) + bytes(audio))[:V2_HASH_LEN]


def v2_window_hash(window_sdus, broadcast_id, timestamp, counter, bis_index, window_index):
    """The version 2 hash over one 10-frame window of one BIS: salt, then the 10 SDUs (I20)."""
    if len(window_sdus) != V2_FRAMES_PER_WINDOW:
        raise ValueError("a version 2 window has %d SDUs" % V2_FRAMES_PER_WINDOW)
    salt = v2_salt(broadcast_id, timestamp, counter, bis_index, window_index)
    return v2_hash(salt, b"".join(bytes(s) for s in window_sdus))


# ---------------------------------------------------------------------------------------------
# Ed25519: the library, cross-checked against a reference written from RFC 8032 section 5.1
# ---------------------------------------------------------------------------------------------

_P = 2 ** 255 - 19
ED25519_L = 2 ** 252 + 27742317777372353535851937790883648493   # the group order


def _inv(x):
    return pow(x, _P - 2, _P)


_D = -121665 * _inv(121666) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)     # extended coordinates (X, Y, Z, T)
_IDENTITY = (0, 1, 1, 0)


def _pt_add(p1, p2):
    a = (p1[1] - p1[0]) * (p2[1] - p2[0]) % _P
    b = (p1[1] + p1[0]) * (p2[1] + p2[0]) % _P
    c = 2 * p1[3] * p2[3] * _D % _P
    d = 2 * p1[2] * p2[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _pt_mul(s, pt):
    acc = _IDENTITY
    while s > 0:
        if s & 1:
            acc = _pt_add(acc, pt)
        pt = _pt_add(pt, pt)
        s >>= 1
    return acc


def _pt_equal(p1, p2):
    return ((p1[0] * p2[2] - p2[0] * p1[2]) % _P == 0 and
            (p1[1] * p2[2] - p2[1] * p1[2]) % _P == 0)


def _pt_encode(pt):
    zi = _inv(pt[2])
    x, y = pt[0] * zi % _P, pt[1] * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _pt_decode(enc):
    if len(enc) != 32:
        return None
    y = int.from_bytes(enc, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _sha512_int(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def _expand_seed(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed25519_ref_public_key(seed):
    a, _ = _expand_seed(seed)
    return _pt_encode(_pt_mul(a, _G))


def ed25519_ref_sign(seed, msg):
    a, prefix = _expand_seed(seed)
    pub = _pt_encode(_pt_mul(a, _G))
    r = _sha512_int(prefix + msg) % ED25519_L
    r_enc = _pt_encode(_pt_mul(r, _G))
    k = _sha512_int(r_enc + pub + msg) % ED25519_L
    return r_enc + ((r + k * a) % ED25519_L).to_bytes(32, "little")


def ed25519_ref_verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64:
        return False
    a_pt, r_pt = _pt_decode(pub), _pt_decode(sig[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= ED25519_L:
        return False
    k = _sha512_int(sig[:32] + pub + msg) % ED25519_L
    return _pt_equal(_pt_mul(s, _G), _pt_add(r_pt, _pt_mul(k, a_pt)))


def ed25519_public_key(seed):
    seed = bytes(seed)
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if pub != ed25519_ref_public_key(seed):
        raise CrossCheckError("Ed25519 public key: library and reference disagree")
    return pub


def ed25519_sign(seed, msg):
    seed, msg = bytes(seed), bytes(msg)
    sig = Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
    if sig != ed25519_ref_sign(seed, msg):
        raise CrossCheckError("Ed25519 signature: library and reference disagree")
    return sig


def ed25519_verify(pub, msg, sig):
    """True if sig is a valid pure Ed25519 signature; both implementations must agree."""
    pub, msg, sig = bytes(pub), bytes(msg), bytes(sig)
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        lib = True
    except (InvalidSignature, ValueError):
        lib = False
    if lib != ed25519_ref_verify(pub, msg, sig):
        raise CrossCheckError("Ed25519 verify: library says %s, reference disagrees" % lib)
    return lib


# ---------------------------------------------------------------------------------------------
# Payload builder: helpers for both versions, and version 1
# ---------------------------------------------------------------------------------------------

def ad_size(num_bis, hashes_per_bis, version=PAYLOAD_VERSION):
    """The size of an AD in octets, its length octet included: 82 + 4*B*N (v1), 82 + 8*B*N (v2)."""
    return FIXED_LEN + _LAYOUT[version][0] * num_bis * hashes_per_bis


def lag_field(frames=None):
    """The raw lag field: 0x0000 when absent (frames None), else bit 15 | frames."""
    if frames is None:
        return 0
    if not 0 <= frames <= LAG_FRAMES_MASK:
        raise ValueError("lag frames out of range: %r" % (frames,))
    return LAG_PRESENT | frames


def decode_lag(raw):
    """(present, frames) for a raw lag field; frames is None when absent."""
    return (True, raw & LAG_FRAMES_MASK) if raw & LAG_PRESENT else (False, None)


def sdu_index(bis, window, frame, hashes_per_bis, version=PAYLOAD_VERSION):
    """The index of an SDU in the flat SDU lists of the vectors (bis is 0-based)."""
    return (bis * hashes_per_bis + window) * _LAYOUT[version][1] + frame


def _check_counts(num_bis, hashes_per_bis, version=PAYLOAD_VERSION):
    max_hashes = _LAYOUT[version][2]
    if not (num_bis >= 1 and hashes_per_bis >= 1 and num_bis * hashes_per_bis <= max_hashes):
        raise ValueError("need B >= 1, N >= 1, B*N <= %d (got B=%d, N=%d)"
                         % (max_hashes, num_bis, hashes_per_bis))


def compute_hashes(sdus, num_bis, hashes_per_bis):
    """Hashes in AD order from a flat list of B*N*5 SDUs (index ((bis*N) + window)*5 + frame)."""
    _check_counts(num_bis, hashes_per_bis)
    if len(sdus) != num_bis * hashes_per_bis * FRAMES_PER_WINDOW:
        raise ValueError("need %d SDUs" % (num_bis * hashes_per_bis * FRAMES_PER_WINDOW))
    hashes = []
    for bis in range(num_bis):
        for window in range(hashes_per_bis):
            first = sdu_index(bis, window, 0, hashes_per_bis)
            hashes.append(abisa_hash(sdus[first:first + FRAMES_PER_WINDOW]))
    return hashes


def _raw_region(company, version, broadcast_id, timestamp, counter, lag, num_bis, hashes_per_bis,
                hash_octets):
    """Octets 2 .. last hash, with no checks (also used to build bad vectors)."""
    return (company.to_bytes(2, "little") + bytes([version])
            + broadcast_id.to_bytes(3, "little") + timestamp.to_bytes(4, "little")
            + counter.to_bytes(2, "little") + lag.to_bytes(2, "little")
            + bytes([num_bis, hashes_per_bis]) + bytes(hash_octets))


def encode_signed_region(broadcast_id, timestamp, counter, lag, num_bis, hashes_per_bis, hashes):
    """The signed region of a v1 payload: octets 2 through the last hash."""
    _check_counts(num_bis, hashes_per_bis)
    if len(hashes) != num_bis * hashes_per_bis or any(len(h) != HASH_LEN for h in hashes):
        raise ValueError("need B*N hashes of %d octets" % HASH_LEN)
    for name, value, bits in (("broadcast_id", broadcast_id, 24), ("timestamp", timestamp, 32),
                              ("counter", counter, 16), ("lag", lag, 16)):
        if not 0 <= value < (1 << bits):
            raise ValueError("%s out of range: %r" % (name, value))
    return _raw_region(COMPANY_ID_ABISA, PAYLOAD_VERSION, broadcast_id, timestamp, counter, lag,
                       num_bis, hashes_per_bis, b"".join(bytes(h) for h in hashes))


def wrap_ad(signed_region, signature):
    """The AD structure: length octet, AD type 0xFF, the signed region, the signature."""
    body = bytes([AD_TYPE_MANUFACTURER_DATA]) + bytes(signed_region) + bytes(signature)
    if len(body) > MAX_LENGTH_OCTET:
        raise ValueError("AD too long: %d octets after the length octet" % len(body))
    return bytes([len(body)]) + body


def build_ad(seed, broadcast_id, timestamp, counter, lag, num_bis, hashes_per_bis, hashes):
    """A signed v1 ABISA AD from its fields and hashes."""
    region = encode_signed_region(broadcast_id, timestamp, counter, lag, num_bis, hashes_per_bis,
                                  hashes)
    return wrap_ad(region, ed25519_sign(seed, region))


def build_payload(seed, sdus, num_bis, hashes_per_bis, broadcast_id, timestamp, counter, lag):
    """Hash the SDUs, encode and sign. Returns (hashes, ad)."""
    hashes = compute_hashes(sdus, num_bis, hashes_per_bis)
    return hashes, build_ad(seed, broadcast_id, timestamp, counter, lag, num_bis,
                            hashes_per_bis, hashes)


# ---------------------------------------------------------------------------------------------
# Payload builder, version 2
# ---------------------------------------------------------------------------------------------

def v2_compute_hashes(sdus, num_bis, windows_per_bis, broadcast_id, timestamp, counter):
    """Version 2 hashes in AD order from a flat list of B*N*10 SDUs.

    SDU index = ((bis*N) + window)*10 + frame with bis 0-based. The salt of a hash holds the
    payload's Broadcast ID, timestamp and counter, BIS_index = bis + 1 and Window_index = window
    (I18, I20).
    """
    _check_counts(num_bis, windows_per_bis, PAYLOAD_VERSION_2)
    if len(sdus) != num_bis * windows_per_bis * V2_FRAMES_PER_WINDOW:
        raise ValueError("need %d SDUs" % (num_bis * windows_per_bis * V2_FRAMES_PER_WINDOW))
    hashes = []
    for bis in range(num_bis):
        for window in range(windows_per_bis):
            first = sdu_index(bis, window, 0, windows_per_bis, PAYLOAD_VERSION_2)
            hashes.append(v2_window_hash(sdus[first:first + V2_FRAMES_PER_WINDOW], broadcast_id,
                                         timestamp, counter, bis + 1, window))
    return hashes


def _v2_raw_region(company, version, broadcast_id, timestamp, counter, reserved, lag, num_bis,
                   windows_per_bis, hash_octets):
    """Octets 2 .. last hash in the version 2 layout, with no checks (also for bad vectors)."""
    return (company.to_bytes(2, "little") + bytes([version])
            + broadcast_id.to_bytes(3, "little") + timestamp.to_bytes(4, "little")
            + bytes([counter, reserved]) + lag.to_bytes(2, "little")
            + bytes([num_bis, windows_per_bis]) + bytes(hash_octets))


def v2_encode_signed_region(broadcast_id, timestamp, counter, lag, num_bis, windows_per_bis,
                            hashes):
    """The signed region of a version 2 payload: octets 2 through the last hash."""
    _check_counts(num_bis, windows_per_bis, PAYLOAD_VERSION_2)
    if len(hashes) != num_bis * windows_per_bis or any(len(h) != V2_HASH_LEN for h in hashes):
        raise ValueError("need B*N hashes of %d octets" % V2_HASH_LEN)
    for name, value, bits in (("broadcast_id", broadcast_id, 24), ("timestamp", timestamp, 32),
                              ("counter", counter, 8), ("lag", lag, 16)):
        if not 0 <= value < (1 << bits):
            raise ValueError("%s out of range: %r" % (name, value))
    return _v2_raw_region(COMPANY_ID_ABISA, PAYLOAD_VERSION_2, broadcast_id, timestamp, counter,
                          0x00, lag, num_bis, windows_per_bis, b"".join(bytes(h) for h in hashes))


def v2_build_ad(seed, broadcast_id, timestamp, counter, lag, num_bis, windows_per_bis, hashes):
    """A signed version 2 ABISA AD from its fields and hashes."""
    region = v2_encode_signed_region(broadcast_id, timestamp, counter, lag, num_bis,
                                     windows_per_bis, hashes)
    return wrap_ad(region, ed25519_sign(seed, region))


def v2_build_payload(seed, sdus, num_bis, windows_per_bis, broadcast_id, timestamp, counter, lag):
    """Hash the SDUs with the salts of this payload, encode and sign. Returns (hashes, ad)."""
    hashes = v2_compute_hashes(sdus, num_bis, windows_per_bis, broadcast_id, timestamp, counter)
    return hashes, v2_build_ad(seed, broadcast_id, timestamp, counter, lag, num_bis,
                               windows_per_bis, hashes)


# ---------------------------------------------------------------------------------------------
# Parser, classifier, verifier
# ---------------------------------------------------------------------------------------------

def parse_ad(ad):
    """Decode the fields of one AD structure without judging it.

    Fields that the AD (cut to L + 1 octets and to the buffer) doesn't reach are None. The version
    octet selects the layout. Version 2 has an 8-bit counter, the reserved octet and 8-octet
    hashes. Any other version is decoded with the version 1 layout (a 16-bit counter, reserved
    None, 4-octet hashes), which is only a guess unless the version is 1. N is hashes_per_bis in
    both layouts (version 2 has one hash per 10-frame window). hashes, signed_region and signature
    are set only when the size matches B and N in that layout.
    """
    ad = bytes(ad)
    f = dict.fromkeys(("length_octet", "ad_type", "company_id", "version", "broadcast_id",
                       "timestamp", "counter", "reserved", "lag_field", "num_bis",
                       "hashes_per_bis", "hashes", "signed_region", "signature"))
    f["buffer_len"] = len(ad)
    if not ad:
        return f
    f["length_octet"] = ad[0]
    body = ad[:1 + ad[0]]

    def field(off, size):
        if len(body) < off + size:
            return None
        return int.from_bytes(body[off:off + size], "little")

    f["ad_type"] = field(OFF_TYPE, 1)
    f["company_id"] = field(OFF_COMPANY, 2)
    f["version"] = field(OFF_VERSION, 1)
    f["broadcast_id"] = field(OFF_BROADCAST_ID, 3)
    f["timestamp"] = field(OFF_TIMESTAMP, 4)
    layout = PAYLOAD_VERSION_2 if f["version"] == PAYLOAD_VERSION_2 else PAYLOAD_VERSION
    if layout == PAYLOAD_VERSION_2:
        f["counter"] = field(OFF_COUNTER, 1)
        f["reserved"] = field(V2_OFF_RESERVED, 1)
    else:
        f["counter"] = field(OFF_COUNTER, 2)
    f["lag_field"] = field(OFF_LAG, 2)
    f["num_bis"] = field(OFF_NUM_BIS, 1)
    f["hashes_per_bis"] = field(OFF_HASHES_PER_BIS, 1)
    b, n = f["num_bis"], f["hashes_per_bis"]
    if b is not None and n is not None and len(body) == 1 + ad[0] == ad_size(b, n, layout):
        hash_len = _LAYOUT[layout][0]
        end = OFF_HASHES + hash_len * b * n
        f["hashes"] = [body[OFF_HASHES + hash_len * i:OFF_HASHES + hash_len * (i + 1)]
                       for i in range(b * n)]
        f["signed_region"] = body[SIGNED_START:end]
        f["signature"] = body[end:end + SIG_LEN]
    return f


def is_placeholder(ad):
    """I10: type 0xFF, company 0xFFFF, zero-filled, complete, and 82 + 4k octets (k = 1..43).

    The size rule is that of version 1; every version 2 size (82 + 8k octets, k = 1..21) meets it
    too, so it serves both versions.
    """
    ad = bytes(ad)
    if len(ad) < 4:
        return False
    total = 1 + ad[0]
    if len(ad) < total:
        return False
    hashes, rem = divmod(total - FIXED_LEN, HASH_LEN)
    if rem or not 1 <= hashes <= MAX_HASHES:
        return False
    return (ad[OFF_TYPE] == AD_TYPE_MANUFACTURER_DATA
            and ad[OFF_COMPANY:OFF_COMPANY + 2] == COMPANY_ID_PLACEHOLDER.to_bytes(2, "little")
            and not any(ad[OFF_VERSION:total]))


def classify_ad(ad, expected_broadcast_id=None, public_key=TEST_PUBLIC_KEY,
                company_id=COMPANY_ID_ABISA):
    """Classify one AD structure (octets starting at its length octet), of either version.

    Returns (classification, detail). The rules and their order are I9-I13 in the module
    docstring, with I21 and I22 for version 2. With expected_broadcast_id None, the Broadcast ID
    isn't checked.
    """
    ad = bytes(ad)
    if not ad:
        return NOT_ABISA, "empty buffer"
    length = ad[0]
    if length == 0:
        return NOT_ABISA, "zero length octet: no AD type"
    visible = ad[:1 + length]
    if len(visible) < 2 or visible[OFF_TYPE] != AD_TYPE_MANUFACTURER_DATA:
        return NOT_ABISA, "AD type is not 0xFF (Manufacturer Specific Data)"
    if len(visible) < OFF_COMPANY + 2:
        return NOT_ABISA, "manufacturer data too short for a company ID"
    company = int.from_bytes(visible[OFF_COMPANY:OFF_COMPANY + 2], "little")
    if company == COMPANY_ID_PLACEHOLDER and is_placeholder(ad):
        return PLACEHOLDER, "company ID 0xFFFF, zero-filled, a payload size"
    if company != company_id:
        return NOT_ABISA, "company ID 0x%04x" % company
    if len(ad) < 1 + length:
        return MALFORMED_LENGTH, ("AD truncated: the length octet says %d octets, %d present"
                                  % (1 + length, len(ad)))
    if length < OFF_VERSION:
        return MALFORMED_LENGTH, "the AD ends before the version octet"
    version = ad[OFF_VERSION]
    if version not in SUPPORTED_VERSIONS:
        return UNSUPPORTED_VERSION, "payload version %d" % version
    if 1 + length < OFF_HASHES:
        return MALFORMED_LENGTH, "the %d-octet AD ends before B and N" % (1 + length)
    if version == PAYLOAD_VERSION_2 and ad[V2_OFF_RESERVED] != 0x00:
        return MALFORMED_RESERVED, "the reserved octet 13 of this v2 AD is 0x%02x, not 0x00" % (
            ad[V2_OFF_RESERVED])
    hash_len, _, max_hashes = _LAYOUT[version]
    num_bis, per_bis = ad[OFF_NUM_BIS], ad[OFF_HASHES_PER_BIS]
    if num_bis == 0 or per_bis == 0 or num_bis * per_bis > max_hashes:
        return MALFORMED_COUNTS, "v%d B=%d, N=%d (need B >= 1, N >= 1, B*N <= %d)" % (
            version, num_bis, per_bis, max_hashes)
    want = ad_size(num_bis, per_bis, version)
    if 1 + length != want:
        return MALFORMED_LENGTH, "the AD is %d octets; v%d B=%d, N=%d need %d" % (
            1 + length, version, num_bis, per_bis, want)
    end = OFF_HASHES + hash_len * num_bis * per_bis
    if not ed25519_verify(public_key, ad[SIGNED_START:end], ad[end:end + SIG_LEN]):
        return BAD_SIGNATURE, "the signature fails with public key %s" % bytes(public_key).hex()
    bid = int.from_bytes(ad[OFF_BROADCAST_ID:OFF_BROADCAST_ID + 3], "little")
    if expected_broadcast_id is not None and bid != expected_broadcast_id:
        return WRONG_BROADCAST_ID, "Broadcast ID 0x%06x, expected 0x%06x" % (
            bid, expected_broadcast_id)
    return OK, "valid v%d payload" % version


def verify_ad(ad, public_key=TEST_PUBLIC_KEY, expected_broadcast_id=None, sdus=None,
              company_id=COMPANY_ID_ABISA):
    """Classify an AD and report its signature result and, given SDUs, per-hash results.

    Returns a dict: classification, detail, fields (parse_ad), signature_ok (True, False, or
    None when the AD isn't a well-formed v1 or v2 payload, so the signature wasn't checked) and
    hash_results (one bool per hash in AD order, or None without SDUs). sdus is the flat list of
    SDUs in the vector order: B*N*5 for a version 1 AD, B*N*10 for a version 2 AD, whose hashes
    are recomputed with the salt fields that the AD itself carries. Per-hash results never change
    the classification.
    """
    ad = bytes(ad)
    cls, detail = classify_ad(ad, expected_broadcast_id, public_key, company_id)
    fields = parse_ad(ad)
    res = {"classification": cls, "detail": detail, "fields": fields, "signature_ok": None,
           "hash_results": None}
    if cls in (OK, BAD_SIGNATURE, WRONG_BROADCAST_ID):
        res["signature_ok"] = cls != BAD_SIGNATURE
        if sdus is not None:
            num_bis, per_bis = fields["num_bis"], fields["hashes_per_bis"]
            if fields["version"] == PAYLOAD_VERSION_2:
                expected = v2_compute_hashes(sdus, num_bis, per_bis, fields["broadcast_id"],
                                             fields["timestamp"], fields["counter"])
            else:
                expected = compute_hashes(sdus, num_bis, per_bis)
            res["hash_results"] = [e == h for e, h in zip(expected, fields["hashes"])]
    return res


def find_abisa_ad(pa, expected_broadcast_id=None, public_key=TEST_PUBLIC_KEY,
                  company_id=COMPANY_ID_ABISA):
    """Find and classify the ABISA or placeholder AD in PA data (I14).

    Returns (classification, offset, detail); offset is -1 with no ABISA or placeholder AD. The
    search doesn't look at payload versions: a v1 AD and a v2 AD together are two ABISA ADs.
    """
    pa = bytes(pa)
    abisa, placeholders = [], []
    i = 0
    while i < len(pa):
        length = pa[i]
        if length == 0:
            break
        end = i + 1 + length
        ad_type = pa[i + 1] if i + 1 < len(pa) else None
        company = None
        if length >= 3 and i + 4 <= len(pa):
            company = int.from_bytes(pa[i + 2:i + 4], "little")
        is_mfr = ad_type == AD_TYPE_MANUFACTURER_DATA
        if end > len(pa):
            if is_mfr and company == company_id:
                abisa.append(i)
            break
        if is_mfr and company == COMPANY_ID_PLACEHOLDER and is_placeholder(pa[i:end]):
            placeholders.append(i)
        elif is_mfr and company == company_id:
            abisa.append(i)
        i = end
    if len(abisa) > 1:
        return MALFORMED_DUPLICATE, abisa[0], "%d ABISA ADs, at offsets %s" % (
            len(abisa), ", ".join(str(o) for o in abisa))
    if abisa:
        cls, detail = classify_ad(pa[abisa[0]:], expected_broadcast_id, public_key, company_id)
        return cls, abisa[0], detail
    if placeholders:
        return PLACEHOLDER, placeholders[0], "placeholder AD"
    return NOT_ABISA, -1, "no ABISA or placeholder AD"


# ---------------------------------------------------------------------------------------------
# Stream-level rules of version 2: the receiver's replay decision, the broadcaster's stamping
# ---------------------------------------------------------------------------------------------

def _check_stamp(timestamp, counter):
    if not 0 <= timestamp <= 0xFFFFFFFF:
        raise ValueError("timestamp out of range: %r" % (timestamp,))
    if not 0 <= counter <= 0xFF:
        raise ValueError("counter out of range: %r" % (counter,))


def v2_replay_decision(stored_timestamp, stored_counter, timestamp, counter):
    """A receiver's decision on a correctly signed version 2 payload (I25).

    (stored_timestamp, stored_counter) is the newest accepted payload of the broadcast and
    (timestamp, counter) the incoming one. Returns (decision, advance): "accept" with the amount
    by which the running payload number advances (1..256), or "duplicate" or "replay" with 0. The
    timestamps are compared as unsigned 32-bit numbers, and never with a wall clock.
    """
    _check_stamp(stored_timestamp, stored_counter)
    _check_stamp(timestamp, counter)
    if timestamp < stored_timestamp:
        return V2_REPLAY, 0
    d = (counter - stored_counter) % 256
    if timestamp > stored_timestamp:
        return V2_ACCEPT, d if d else 256
    if d == 0:
        return V2_DUPLICATE, 0
    if d <= 127:
        return V2_ACCEPT, d
    return V2_REPLAY, 0


def v2_stamp_first(clock, start_counter):
    """The stamping state after a broadcaster's first payload: it gets the clock value as it is.

    A state is (timestamp, counter, payloads that share this timestamp so far); its first two
    items are what the payload carries.
    """
    _check_stamp(clock, start_counter)
    return (clock, start_counter, 1)


def v2_stamp_next(state, clock):
    """The stamping state after the next completed payload, at the given clock value (I26).

    state is the state after the previous payload (see v2_stamp_first). The counter goes up by 1
    mod 256. The timestamp is the clock value, but it never moves backwards, and it is forced to
    the last timestamp + 1 when 127 payloads already share the last timestamp or when the counter
    wraps to 0x00.
    """
    last_ts, last_ctr, same_ts_count = state
    _check_stamp(clock, last_ctr)
    ctr = (last_ctr + 1) % 256
    ts = max(clock, last_ts)                                   # never backwards
    if ts == last_ts and (same_ts_count >= V2_MAX_PAYLOADS_PER_TIMESTAMP or ctr == 0x00):
        ts = last_ts + 1                                       # forced: max(clock, last + 1)
    if ts > 0xFFFFFFFF:
        raise ValueError("the timestamp can't advance past 0xFFFFFFFF (not specified)")
    same_ts_count = same_ts_count + 1 if ts == last_ts else 1
    return (ts, ctr, same_ts_count)


def v2_stamp_sequence(start_counter, clocks):
    """The (timestamp, counter) of consecutive completed payloads, one per clock value (I26)."""
    stamps, state = [], None
    for clock in clocks:
        if state is None:
            state = v2_stamp_first(clock, start_counter)
        else:
            state = v2_stamp_next(state, clock)
        stamps.append(state[:2])
    return stamps


# ---------------------------------------------------------------------------------------------
# Deterministic test data
# ---------------------------------------------------------------------------------------------

DET_PREFIX = b"abisa/xcheck/v1/"                                # filler for the v1 vectors
V2_DET_PREFIX = b"abisa/xcheck/v2/"                             # filler for the v2 vectors


def det_bytes(label, n, prefix=DET_PREFIX):
    """n octets of SHA-256(prefix + label + be32(counter)), counter = 0, 1, ...

    The default prefix is b"abisa/xcheck/v1/"; the version 2 vectors use b"abisa/xcheck/v2/".
    """
    out = bytearray()
    ctr = 0
    prefix = prefix + label.encode("ascii")
    while len(out) < n:
        out += hashlib.sha256(prefix + ctr.to_bytes(4, "big")).digest()
        ctr += 1
    return bytes(out[:n])


def det_sdus(label, count, sdu_len, prefix=DET_PREFIX):
    """count SDUs of sdu_len octets, cut from det_bytes(label, ...) in order."""
    data = det_bytes(label, count * sdu_len, prefix)
    return [data[k * sdu_len:(k + 1) * sdu_len] for k in range(count)]


# A BASE in a Service Data AD (Basic Audio Announcement, UUID 0x1851): plausible dummy content for
# one subgroup with one BIS of LC3 at 16 kHz, 10ms frames, 40 octets per frame.
BASE_AD = bytes([
    0x25,                                   # length: 37 octets follow
    0x16, 0x51, 0x18,                       # Service Data - 16-bit UUID, 0x1851
    0x40, 0x9c, 0x00,                       # Presentation_Delay 40000 us
    0x01,                                   # Num_Subgroups
    0x01,                                   # Num_BIS
    0x06, 0x00, 0x00, 0x00, 0x00,           # Codec_ID: LC3
    0x0a,                                   # Codec_Specific_Configuration_Length
    0x02, 0x01, 0x03,                       #   Sampling_Frequency: 16 kHz
    0x02, 0x02, 0x01,                       #   Frame_Duration: 10ms
    0x03, 0x04, 0x28, 0x00,                 #   Octets_Per_Codec_Frame: 40
    0x04,                                   # Metadata_Length
    0x03, 0x02, 0x04, 0x00,                 #   Streaming_Audio_Contexts: Media
    0x01,                                   # BIS_index 1
    0x06,                                   # Codec_Specific_Configuration_Length
    0x05, 0x03, 0x01, 0x00, 0x00, 0x00,     #   Audio_Channel_Allocation: Front Left
])

# Another company's Manufacturer Specific Data (company ID 0x0059), 4 octets of dummy data.
OTHER_MFR_AD = bytes([0x07, 0xFF, 0x59, 0x00, 0x01, 0x02, 0x03, 0x04])

PAYLOAD_SPECS = (
    # name, B, N, SDU length, Broadcast ID, timestamp, counter, raw lag field
    ("b1_n1_sdu155", 1, 1, 155, 0x000000, 0x00000000, 0x0000, 0x0000),
    ("b1_n4_sdu40", 1, 4, 40, 0x123456, 0x6A5B3C2D, 0x1234, 0x8003),
    ("b2_n4_sdu100", 2, 4, 100, 0xFFFFFF, 0xFFFFFFFF, 0xFFFF, 0x8000),
    ("b1_n10_sdu40", 1, 10, 40, 0xA5C3E1, 0x80000001, 0x0001, 0xFFFF),
    ("b1_n43_sdu40", 1, 43, 40, 0x0F1E2D, 0x01020304, 0x8000, 0x8014),
    ("b2_n21_sdu40", 2, 21, 40, 0x7A0B1C, 0x0000002A, 0xA55A, 0x0000),
)


def _flip(data, octet, bit):
    b = bytearray(data)
    b[octet] ^= 1 << bit
    return bytes(b)


def _put(data, octet, value):
    b = bytearray(data)
    b[octet] = value
    return bytes(b)


def _resign(ad, seed=TEST_SEED):
    """Re-sign an AD whose length octet fits its layout (used after editing a field)."""
    total = 1 + ad[0]
    region = ad[SIGNED_START:total - SIG_LEN]
    return ad[:total - SIG_LEN] + ed25519_sign(seed, region) + ad[total:]


def _placeholder(total):
    return bytes([total - 1, AD_TYPE_MANUFACTURER_DATA, 0xFF, 0xFF]) + bytes(total - 4)


def _payload_vector(name, num_bis, per_bis, sdu_len, bid, ts, counter, lag):
    sdus = det_sdus("sdu/" + name, num_bis * per_bis * FRAMES_PER_WINDOW, sdu_len)
    hashes, ad = build_payload(TEST_SEED, sdus, num_bis, per_bis, bid, ts, counter, lag)
    end = len(ad) - SIG_LEN
    return {"name": name, "num_bis": num_bis, "hashes_per_bis": per_bis, "broadcast_id": bid,
            "timestamp": ts, "counter": counter, "lag_field": lag, "sdu_len": sdu_len,
            "sdus": sdus, "hashes": hashes, "signed_region": ad[SIGNED_START:end],
            "signature": ad[end:], "ad": ad, "ad_len": len(ad)}


def _bad_ad_vectors(payloads):
    base = payloads["b1_n4_sdu40"]
    ad, bid = base["ad"], base["broadcast_id"]
    sig_off = len(ad) - SIG_LEN
    region = ad[SIGNED_START:sig_off]
    out = []

    def add(name, data, expect, note, expected_bid=bid):
        out.append({"name": name, "ad": data, "ad_len": len(data),
                    "expected_broadcast_id": expected_bid, "expect": expect, "note": note})

    # Placeholders.
    add("placeholder_b1_n4", _placeholder(ad_size(1, 4)), PLACEHOLDER,
        "company ID 0xFFFF, zero-filled, the size of a B=1, N=4 payload (98 octets)")
    add("placeholder_b2_n21", _placeholder(ad_size(2, 21)), PLACEHOLDER,
        "company ID 0xFFFF, zero-filled, the size of a B=2, N=21 payload (250 octets)")
    # Length octet and truncation (base: payload b1_n4_sdu40, 98 octets, length octet 97).
    add("len_octet_plus1", _put(ad, 0, ad[0] + 1), MALFORMED_LENGTH,
        "length octet 98 instead of 97; buffer 98 octets, so the AD also runs past the buffer")
    add("len_octet_minus1", _put(ad, 0, ad[0] - 1), MALFORMED_LENGTH,
        "length octet 96 instead of 97; buffer 98 octets (the AD claims 97)")
    add("len_octet_plus1_padded", _put(ad, 0, ad[0] + 1) + b"\x00", MALFORMED_LENGTH,
        "length octet 98 and a zero octet appended: self-consistent, but not 82 + 4*B*N")
    add("len_octet_minus1_cut", _put(ad, 0, ad[0] - 1)[:-1], MALFORMED_LENGTH,
        "length octet 96 and the last octet removed: self-consistent, but not 82 + 4*B*N")
    add("truncated_97", ad[:97], MALFORMED_LENGTH, "the last signature octet is missing")
    add("truncated_60", ad[:60], MALFORMED_LENGTH, "cut inside the signature")
    add("truncated_17", ad[:17], MALFORMED_LENGTH, "cut after B, before N")
    add("truncated_5", ad[:5], MALFORMED_LENGTH, "cut after the version octet")
    add("short_company_only", bytes([0x03, 0xFF]) + COMPANY_ID_ABISA.to_bytes(2, "little"),
        MALFORMED_LENGTH, "complete ABISA AD of 4 octets that ends after the company ID")
    add("short_no_counts", bytes([15]) + ad[1:16], MALFORMED_LENGTH,
        "complete ABISA AD of 16 octets (version 1) that ends after the lag field")
    # Counts.
    hdr = dict(company=COMPANY_ID_ABISA, version=PAYLOAD_VERSION, broadcast_id=bid,
               timestamp=base["timestamp"], counter=base["counter"], lag=base["lag_field"])
    r = _raw_region(num_bis=0, hashes_per_bis=4, hash_octets=b"", **hdr)
    add("b0_consistent_length", wrap_ad(r, ed25519_sign(TEST_SEED, r)), MALFORMED_COUNTS,
        "B=0, N=4, no hashes, 82 octets (consistent with 82 + 4*B*N), signed with the test key")
    r = _raw_region(num_bis=1, hashes_per_bis=0, hash_octets=b"", **hdr)
    add("n0_consistent_length", wrap_ad(r, ed25519_sign(TEST_SEED, r)), MALFORMED_COUNTS,
        "B=1, N=0, no hashes, 82 octets (consistent with 82 + 4*B*N), signed with the test key")
    add("b0", _put(ad, OFF_NUM_BIS, 0), MALFORMED_COUNTS,
        "B=0 in the 98-octet AD (the counts are checked before the length, see I12)")
    add("n0", _put(ad, OFF_HASHES_PER_BIS, 0), MALFORMED_COUNTS,
        "N=0 in the 98-octet AD (the counts are checked before the length, see I12)")
    add("b1_n44", _put(ad, OFF_HASHES_PER_BIS, 44), MALFORMED_COUNTS,
        "B*N = 44 > 43, in the 98-octet AD")
    add("b4_n11", _put(_put(ad, OFF_NUM_BIS, 4), OFF_HASHES_PER_BIS, 11), MALFORMED_COUNTS,
        "B*N = 44 > 43, in the 98-octet AD")
    add("b255_n255", _put(_put(ad, OFF_NUM_BIS, 255), OFF_HASHES_PER_BIS, 255), MALFORMED_COUNTS,
        "B = N = 255, in the 98-octet AD")
    # Version. Versions 1 and 2 are supported, so the unsupported examples are 3, 0 and 255.
    for version in (3, 0, 255):
        add("version%d" % version, _resign(_put(ad, OFF_VERSION, version)), UNSUPPORTED_VERSION,
            "version %d, otherwise the v1 layout, re-signed with the test key" % version)
    v3 = (bytes([39, 0xFF]) + COMPANY_ID_ABISA.to_bytes(2, "little") + bytes([0x03])
          + det_bytes("bad/version3_other_layout", 35))
    add("version3_other_layout", v3, UNSUPPORTED_VERSION,
        "version 3 in a 40-octet AD that has no v1 layout (version before the v1 rules, I11)")
    add("interp_version3_truncated", _resign(_put(ad, OFF_VERSION, 3))[:60], MALFORMED_LENGTH,
        "version 3, cut to 60 of 98 octets: truncation is checked before the version (I11, I12)")
    # Signature.
    add("sig_bitflip_first_octet", _flip(ad, sig_off, 0), BAD_SIGNATURE,
        "bit 0 of the first signature octet (R) flipped")
    add("sig_bitflip_last_octet", _flip(ad, len(ad) - 1, 4), BAD_SIGNATURE,
        "bit 4 of the last signature octet (top of S) flipped")
    s_plus_l = int.from_bytes(ad[-32:], "little") + ED25519_L
    add("sig_s_ge_l", ad[:-32] + s_plus_l.to_bytes(32, "little"), BAD_SIGNATURE,
        "S replaced by S + L: the group equation still holds; RFC 8032 5.1.7 requires S < L")
    add("sig_all_zero", ad[:sig_off] + bytes(SIG_LEN), BAD_SIGNATURE, "signature all zero")
    add("sig_wrong_key", ad[:sig_off] + ed25519_sign(RFC8032_TESTS[0][1], region), BAD_SIGNATURE,
        "valid structure signed with the RFC 8032 TEST 1 key, verified with the ABISA test key")
    for first in (0, 1, 4):
        add("sig_over_octets_%d_to_last_hash" % first,
            ad[:sig_off] + ed25519_sign(TEST_SEED, ad[first:sig_off]), BAD_SIGNATURE,
            "signed over octets %d .. last hash instead of 2 .. last hash" % first)
    unstamped = region[:OFF_LAG - SIGNED_START] + bytes(2) + region[OFF_LAG + 2 - SIGNED_START:]
    add("sig_with_lag_unstamped", ad[:sig_off] + ed25519_sign(TEST_SEED, unstamped),
        BAD_SIGNATURE, "signed with lag field 0x0000, then lag 0x8003 stamped without re-signing")
    for name, octet, bit in (("timestamp", OFF_TIMESTAMP, 0), ("counter", OFF_COUNTER + 1, 7),
                             ("lag_present_bit", OFF_LAG + 1, 7), ("lag_frames", OFF_LAG, 1),
                             ("first_hash", OFF_HASHES, 0), ("last_hash", sig_off - 1, 7)):
        add("region_bitflip_" + name, _flip(ad, octet, bit), BAD_SIGNATURE,
            "bit %d of octet %d (%s) flipped" % (bit, octet, name))
    add("interp_region_bitflip_broadcast_id", _flip(ad, OFF_BROADCAST_ID, 0), BAD_SIGNATURE,
        "bit 0 of octet 5 (Broadcast ID) flipped: the signature is checked before the Broadcast"
        " ID (I12)")
    # Broadcast ID.
    add("wrong_broadcast_id", ad, WRONG_BROADCAST_ID,
        "valid payload 0x123456 checked against 0x123457", expected_bid=bid ^ 1)
    add("wrong_broadcast_id_byte_order", ad, WRONG_BROADCAST_ID,
        "valid payload 0x123456 checked against 0x563412", expected_bid=0x563412)
    add("wrong_broadcast_id_ones_vs_zero", payloads["b2_n4_sdu100"]["ad"], WRONG_BROADCAST_ID,
        "valid payload 0xFFFFFF (b2_n4_sdu100) checked against 0x000000", expected_bid=0)
    # Not ABISA.
    add("not_abisa_other_company", _put(_put(ad, OFF_COMPANY, 0x59), OFF_COMPANY + 1, 0x00),
        NOT_ABISA, "company ID 0x0059 instead of 0x%04X" % COMPANY_ID_ABISA)
    add("not_abisa_company_bitflip", _flip(ad, OFF_COMPANY, 0), NOT_ABISA,
        "company ID 0x%04X (bit 0 flipped)" % (COMPANY_ID_ABISA ^ 1))
    add("not_abisa_company_zero", _put(_put(ad, OFF_COMPANY, 0x00), OFF_COMPANY + 1, 0x00),
        NOT_ABISA, "company ID 0x0000 instead of 0x%04X" % COMPANY_ID_ABISA)
    add("not_abisa_service_data_type", _put(ad, OFF_TYPE, 0x16), NOT_ABISA,
        "AD type 0x16 (Service Data) instead of 0xFF")
    add("interp_placeholder_nonzero_octet", _put(_placeholder(98), 50, 0x01), UNSUPPORTED_VERSION,
        "company ID 0xFFFF, 98 octets, one nonzero octet: not zero-filled (I10); version 0")
    add("interp_placeholder_non_v1_size", _placeholder(20), UNSUPPORTED_VERSION,
        "company ID 0xFFFF, zero-filled, 20 octets: not a v1 payload size (I10); version 0")
    # A reading of the lag field.
    lag5 = build_ad(TEST_SEED, bid, base["timestamp"], base["counter"], 0x0005, 1, 4,
                    base["hashes"])
    add("interp_lag_absent_low_bits_set", lag5, OK,
        "lag field 0x0005 (bit 15 clear, low bits set), correctly signed: bits 0-14 are ignored"
        " when the lag is absent (I8)")
    return out


def _pa_vectors(payloads, bad):
    base = payloads["b1_n4_sdu40"]
    p1 = base["ad"]
    p2 = build_payload(TEST_SEED, det_sdus("pa/second_payload", 20, 40), 1, 4,
                       base["broadcast_id"], base["timestamp"] + 1, base["counter"] + 1,
                       0x8001)[1]
    ph = _placeholder(ad_size(1, 4))
    bad_by_name = {v["name"]: v["ad"] for v in bad}
    nb = len(BASE_AD)
    out = []

    def add(name, data, offset, expect, note):
        out.append({"name": name, "pa": data, "pa_len": len(data), "ad_offset": offset,
                    "expect": expect, "note": note})

    add("base_then_abisa", BASE_AD + p1, nb, OK, "BASE, then the ABISA AD (b1_n4_sdu40)")
    add("abisa_then_base", p1 + BASE_AD, 0, OK,
        "the ABISA AD before the BASE (position unchecked)")
    add("abisa_only", p1, 0, OK, "the ABISA AD alone, no BASE")
    add("base_then_abisa_b1_n43", BASE_AD + payloads["b1_n43_sdu40"]["ad"], nb, OK,
        "BASE, then the 254-octet ABISA AD (b1_n43_sdu40): 292 octets of PA data")
    add("base_abisa_other_mfr", BASE_AD + p1 + OTHER_MFR_AD, nb, OK,
        "BASE, ABISA AD, another company's manufacturer data")
    add("base_other_mfr_abisa", BASE_AD + OTHER_MFR_AD + p1, nb + len(OTHER_MFR_AD), OK,
        "BASE, another company's manufacturer data, ABISA AD")
    add("base_abisa_zero_padding", BASE_AD + p1 + bytes(3), nb, OK,
        "BASE, ABISA AD, three zero octets (a zero length octet ends the data)")
    add("base_abisa_abisa_identical", BASE_AD + p1 + p1, nb, MALFORMED_DUPLICATE,
        "BASE and the same ABISA AD twice")
    add("base_abisa_abisa_different", BASE_AD + p1 + p2, nb, MALFORMED_DUPLICATE,
        "BASE and two different valid ABISA ADs (counters 0x1234 and 0x1235)")
    add("placeholder_only", ph, 0, PLACEHOLDER, "the 98-octet placeholder alone")
    add("base_then_placeholder", BASE_AD + ph, nb, PLACEHOLDER, "BASE, then the placeholder")
    add("other_mfr_only", OTHER_MFR_AD, -1, NOT_ABISA,
        "only another company's manufacturer data (company ID 0x0059)")
    add("base_then_other_mfr", BASE_AD + OTHER_MFR_AD, -1, NOT_ABISA,
        "BASE and another company's manufacturer data")
    add("base_only", BASE_AD, -1, NOT_ABISA, "BASE alone")
    add("empty", b"", -1, NOT_ABISA, "no PA data")
    add("base_then_abisa_overrun", BASE_AD + p1[:60], nb, MALFORMED_LENGTH,
        "BASE, then the ABISA AD cut to 60 of its 98 octets: its length runs past the end")
    add("base_then_abisa_overrun_by_1", BASE_AD + p1[:-1], nb, MALFORMED_LENGTH,
        "BASE, then the ABISA AD missing its last octet")
    add("base_then_abisa_len_plus1", BASE_AD + _put(p1, 0, p1[0] + 1), nb, MALFORMED_LENGTH,
        "BASE, then the ABISA AD with its length octet one too big (runs past the end)")
    add("base_then_abisa_len_plus1_then_other",
        BASE_AD + _put(p1, 0, p1[0] + 1) + OTHER_MFR_AD, nb, MALFORMED_LENGTH,
        "length octet one too big, so the ABISA AD swallows the next AD's length octet")
    add("base_then_abisa_len_minus1", BASE_AD + _put(p1, 0, p1[0] - 1), nb, MALFORMED_LENGTH,
        "BASE, then the ABISA AD with its length octet one too small")
    add("base_then_abisa_bad_sig", BASE_AD + bad_by_name["sig_bitflip_first_octet"], nb,
        BAD_SIGNATURE, "BASE, then the ABISA AD with a signature bit flipped")
    add("base_then_abisa_version3", BASE_AD + bad_by_name["version3"], nb, UNSUPPORTED_VERSION,
        "BASE, then a version-3 ABISA AD")
    add("base_then_abisa_b1_n44", BASE_AD + bad_by_name["b1_n44"], nb, MALFORMED_COUNTS,
        "BASE, then an ABISA AD with B*N = 44")
    add("interp_base_abisa_placeholder", BASE_AD + p1 + ph, nb, OK,
        "BASE, ABISA AD, placeholder: the placeholder is ignored next to an ABISA AD (I14)")
    add("interp_base_abisa_other_overrun", BASE_AD + p1 + OTHER_MFR_AD[:5], nb, OK,
        "BASE, ABISA AD, then another company's AD that runs past the end: the walk stops there"
        " but the complete ABISA AD before it stands (I14)")
    return out


def make_vectors():
    """All version 1 vectors as a dict of plain values (bytes for octet strings)."""
    payloads = {spec[0]: _payload_vector(*spec) for spec in PAYLOAD_SPECS}
    bad = _bad_ad_vectors(payloads)
    pa = _pa_vectors(payloads, bad)
    return {
        "description": "ABISA payload format v1 test vectors (interpretation choices I1-I16 in"
                       " module docstring of tools/xcheck.py).",
        "generator": "tools/xcheck.py gen (deterministic; do not edit by hand)",
        "sdu_order": "index = ((bis * N) + window) * 5 + frame; hashes in AD order, index"
                     " bis * N + window",
        "sdu_generator": "SDU k of payload vector V = octets [k*sdu_len, (k+1)*sdu_len) of"
                         " SHA-256(b'abisa/xcheck/v1/sdu/' + V + be32(0)) ||"
                         " SHA-256(b'abisa/xcheck/v1/sdu/' + V + be32(1)) || ...",
        "bad_ad_usage": "classify ad trusting test_public_key, expecting expected_broadcast_id;"
                        " expect is the classification",
        "pa_usage": "find the ABISA or placeholder AD in pa, classify it trusting test_public_key"
                    " with no expected Broadcast ID; ad_offset is -1 when there is none",
        "classifications": list(V1_CLASSIFICATIONS),
        "test_seed_ascii": TEST_SEED.decode("ascii"),
        "test_seed": TEST_SEED,
        "test_public_key": TEST_PUBLIC_KEY,
        "cmac": [{"name": name, "key": RFC4493_KEY, "msg": msg, "mac": mac}
                 for name, msg, mac in RFC4493_EXAMPLES],
        "ed25519": [{"name": name, "secret": sk, "public_key": pk, "msg": msg, "sig": sig}
                    for name, sk, pk, msg, sig in RFC8032_TESTS],
        "payload": list(payloads.values()),
        "bad_ad": bad,
        "pa": pa,
    }


# ---------------------------------------------------------------------------------------------
# Version 2 test vectors
# ---------------------------------------------------------------------------------------------

V2_HASH_SPECS = (
    # name, Broadcast ID, timestamp, counter, BIS_index, Window_index, SDU length. The audio is
    # filler from det_bytes("hash/" + name). In the vector files the two reference vectors of the
    # specification (V2_SPEC_VECTORS, with their fixed audio) come before these.
    ("bis2_win0", 0x123456, 0x692F7D80, 42, 2, 0, 40),
    ("bis1_win3", 0x123456, 0x692F7D80, 42, 1, 3, 40),
    ("bis2_win3", 0x123456, 0x692F7D80, 42, 2, 3, 40),
    ("bis21_win0", 0x123456, 0x692F7D80, 42, 21, 0, 40),
    ("bis1_win20", 0x123456, 0x692F7D80, 42, 1, 20, 40),
    ("counter_00", 0x123456, 0x692F7D80, 0x00, 1, 0, 40),
    ("counter_ff", 0x123456, 0x692F7D80, 0xFF, 1, 0, 40),
    ("timestamp_00000000", 0x123456, 0x00000000, 42, 1, 0, 40),
    ("timestamp_ffffffff", 0x123456, 0xFFFFFFFF, 42, 1, 0, 40),
    ("broadcast_id_000000", 0x000000, 0x692F7D80, 42, 1, 0, 40),
    ("broadcast_id_ffffff", 0xFFFFFF, 0x692F7D80, 42, 1, 0, 40),
    ("salt_fields_min", 0x000000, 0x00000000, 0x00, 1, 0, 40),
    ("salt_fields_max", 0xFFFFFF, 0xFFFFFFFF, 0xFF, 21, 0, 40),
    ("sdu100", 0xA5C3E1, 0x80000001, 0x80, 2, 1, 100),
    ("sdu155", 0x0F1E2D, 0x01020304, 0x7F, 1, 0, 155),
)

V2_PAYLOAD_SPECS = (
    # name, B, N, SDU length, Broadcast ID, timestamp, counter, raw lag field
    ("b1_n2_sdu40", 1, 2, 40, 0x123456, 0x692F7D80, 42, 0x8003),
    ("b2_n2_sdu40", 2, 2, 40, 0xA5C3E1, 0x80000001, 0x01, 0x8014),
    ("b4_n2_sdu40", 4, 2, 40, 0x0F1E2D, 0x01020304, 0x80, 0x8000),
    ("b1_n1_sdu155", 1, 1, 155, 0x000000, 0x00000000, 0x00, 0x0000),
    ("b2_n2_sdu100", 2, 2, 100, 0xFFFFFF, 0xFFFFFFFF, 0xFF, 0xFFFF),
    ("b1_n21_sdu40", 1, 21, 40, 0x7A0B1C, 0x0000002A, 0xA5, 0x0000),
    ("b3_n7_sdu40", 3, 7, 40, 0x0000FF, 0x7FFFFFFF, 0x7F, 0x8001),
    ("b21_n1_sdu40", 21, 1, 40, 0xFF0000, 0x80000000, 0xFE, 0x7FFF),
    # The pair around a counter wrap: 0xFF at T, then 0x00 at T + 1 (the carry reaches octet 9).
    ("wrap_ff", 1, 2, 40, 0x123456, 0x692F7DFF, 0xFF, 0x8003),
    ("wrap_00", 1, 2, 40, 0x123456, 0x692F7E00, 0x00, 0x8003),
    # The lag field (I8, I27): absent, present with 0 frames, present with 0x7FFF frames, and
    # absent with low bits set (a reader ignores them).
    ("lag_absent", 1, 2, 40, 0x123456, 0x692F7D80, 43, 0x0000),
    ("lag_present_zero", 1, 2, 40, 0x123456, 0x692F7D80, 44, 0x8000),
    ("lag_present_max", 1, 2, 40, 0x123456, 0x692F7D80, 45, 0xFFFF),
    ("lag_absent_low_bits", 1, 2, 40, 0x123456, 0x692F7D80, 46, 0x0005),
)

_T = V2_SPEC_TIMESTAMP                                         # "T" in the table below
V2_REPLAY_SPECS = (
    # name, stored (timestamp, counter), incoming (timestamp, counter), decision, advance, note.
    # The decisions and advances are written out by hand from I25, not computed.
    ("older_timestamp", (_T, 42), (_T - 1, 43), V2_REPLAY, 0,
     "T < Ts: a replay, though the counter is 1 ahead"),
    ("older_timestamp_same_counter", (_T, 42), (_T - 1, 42), V2_REPLAY, 0,
     "T < Ts with the stored counter"),
    ("older_timestamp_zero", (_T, 42), (0x00000000, 0xFF), V2_REPLAY, 0,
     "T = 0 against a later stored timestamp"),
    ("same_timestamp_d0", (_T, 42), (_T, 42), V2_DUPLICATE, 0,
     "T = Ts, d = 0: another air copy of the newest payload"),
    ("same_timestamp_d1", (_T, 42), (_T, 43), V2_ACCEPT, 1, "T = Ts, d = 1: the next payload"),
    ("same_timestamp_d2", (_T, 42), (_T, 44), V2_ACCEPT, 2, "T = Ts, d = 2: 1 payload missed"),
    ("same_timestamp_d127", (_T, 42), (_T, 169), V2_ACCEPT, 127,
     "T = Ts, d = 127: the largest step forward within a timestamp"),
    ("same_timestamp_d128", (_T, 42), (_T, 170), V2_REPLAY, 0,
     "T = Ts, d = 128: the first value that counts as a step backward"),
    ("same_timestamp_d255", (_T, 42), (_T, 41), V2_REPLAY, 0,
     "T = Ts, d = 255: the payload before the newest one"),
    ("same_timestamp_wrap_d1", (_T, 0xFF), (_T, 0x00), V2_ACCEPT, 1,
     "T = Ts, counter 0x00 after 0xFF: d = 1 across the counter wrap (a broadcaster that follows"
     " I26 never sends this pair, but the receiver's rule accepts it)"),
    ("same_timestamp_wrap_d127", (_T, 0xF0), (_T, 0x6F), V2_ACCEPT, 127,
     "T = Ts, counter 0x6F after 0xF0: d = 127 across the counter wrap"),
    ("same_timestamp_wrap_d128", (_T, 0xF0), (_T, 0x70), V2_REPLAY, 0,
     "T = Ts, counter 0x70 after 0xF0: d = 128 across the counter wrap"),
    ("same_timestamp_wrap_d255", (_T, 0x00), (_T, 0xFF), V2_REPLAY, 0,
     "T = Ts, counter 0xFF after 0x00: d = 255, the payload before the newest one"),
    ("newer_timestamp_d0", (_T, 42), (_T + 1, 42), V2_ACCEPT, 256,
     "T > Ts with the stored counter: d = 0 means 256 payloads later"),
    ("newer_timestamp_d1", (_T, 42), (_T + 1, 43), V2_ACCEPT, 1, "T > Ts, d = 1"),
    ("newer_timestamp_d128", (_T, 42), (_T + 1, 170), V2_ACCEPT, 128,
     "T > Ts, d = 128: a step over 127 is fine once the timestamp has moved"),
    ("newer_timestamp_d200", (_T, 42), (_T + 1, 242), V2_ACCEPT, 200, "T > Ts, d = 200"),
    ("newer_timestamp_d255", (_T, 42), (_T + 1, 41), V2_ACCEPT, 255, "T > Ts, d = 255"),
    ("newer_timestamp_wrap_d1", (0x692F7DFF, 0xFF), (0x692F7E00, 0x00), V2_ACCEPT, 1,
     "the pair around a counter wrap (payloads wrap_ff and wrap_00): T > Ts, d = 1"),
    ("newer_timestamp_far", (_T, 42), (0xFFFFFFFF, 43), V2_ACCEPT, 1,
     "T = 0xFFFFFFFF: however far ahead, a later timestamp is accepted (no wall clock)"),
    ("timestamp_max_after_zero", (0x00000000, 0x00), (0xFFFFFFFF, 0x00), V2_ACCEPT, 256,
     "T = 0xFFFFFFFF after Ts = 0 with the stored counter"),
    ("timestamp_zero_after_max", (0xFFFFFFFF, 0x00), (0x00000000, 0x01), V2_REPLAY, 0,
     "T = 0 after Ts = 0xFFFFFFFF: the timestamp doesn't wrap around"),
    ("timestamp_max_duplicate", (0xFFFFFFFF, 0xFF), (0xFFFFFFFF, 0xFF), V2_DUPLICATE, 0,
     "T = Ts = 0xFFFFFFFF, counter 0xFF twice"),
    ("timestamp_max_d1", (0xFFFFFFFF, 0xFE), (0xFFFFFFFF, 0xFF), V2_ACCEPT, 1,
     "T = Ts = 0xFFFFFFFF, d = 1"),
    ("timestamp_zero_duplicate", (0x00000000, 0x00), (0x00000000, 0x00), V2_DUPLICATE, 0,
     "T = Ts = 0, counter 0x00 twice"),
    ("timestamp_top_bit_set", (0x7FFFFFFF, 5), (0x80000000, 6), V2_ACCEPT, 1,
     "T = 0x80000000 after Ts = 0x7FFFFFFF: the comparison is unsigned"),
    ("timestamp_top_bit_cleared", (0x80000000, 5), (0x7FFFFFFF, 6), V2_REPLAY, 0,
     "T = 0x7FFFFFFF after Ts = 0x80000000: the comparison is unsigned"),
)


def _v2_hash_vector(name, salt_fields, sdu_len, audio):
    sdus = [audio[i:i + sdu_len] for i in range(0, len(audio), sdu_len)]
    bid, ts, counter, bis_index, window_index = salt_fields
    return {"name": name, "broadcast_id": bid, "timestamp": ts, "counter": counter,
            "bis_index": bis_index, "window_index": window_index,
            "salt": v2_salt(*salt_fields), "sdu_len": sdu_len, "audio": audio,
            "audio_len": len(audio), "hash": v2_window_hash(sdus, *salt_fields)}


def _v2_hash_vectors():
    """Single hashes: the 2 reference vectors of the specification, then V2_HASH_SPECS."""
    spec_fields = (V2_SPEC_BROADCAST_ID, V2_SPEC_TIMESTAMP, V2_SPEC_COUNTER)
    out = [_v2_hash_vector(name, spec_fields + (bis_index, window_index),
                           len(audio) // V2_FRAMES_PER_WINDOW, audio)
           for name, bis_index, window_index, _, audio, _ in V2_SPEC_VECTORS]
    for spec in V2_HASH_SPECS:
        name, sdu_len = spec[0], spec[6]
        audio = det_bytes("hash/" + name, V2_FRAMES_PER_WINDOW * sdu_len, V2_DET_PREFIX)
        out.append(_v2_hash_vector(name, spec[1:6], sdu_len, audio))
    return out


def _v2_guard_vectors():
    """Salts with big-endian fields and the hashes they would give: the byte-order guards (I18)."""
    bid, ts, counter = V2_SPEC_BROADCAST_ID, V2_SPEC_TIMESTAMP, V2_SPEC_COUNTER
    bid_le, bid_be = bid.to_bytes(3, "little"), bid.to_bytes(3, "big")
    ts_le, ts_be = ts.to_bytes(4, "little"), ts.to_bytes(4, "big")
    out = []

    def add(name, window_index, audio, wrong_fields, note):
        wrong = wrong_fields + bytes([counter, 1, window_index])
        right = v2_salt(bid, ts, counter, 1, window_index)
        out.append({"name": name, "broadcast_id": bid, "timestamp": ts, "counter": counter,
                    "bis_index": 1, "window_index": window_index, "wrong_salt": wrong,
                    "right_salt": right, "audio": audio, "audio_len": len(audio),
                    "wrong_hash": v2_hash(wrong, audio), "right_hash": v2_hash(right, audio),
                    "note": note})

    add("vec1_salt_big_endian", 0, V2_SPEC_AUDIO_ZEROS, bid_be + ts_be,
        "the guard of the specification: Vec 1 with the Broadcast ID and the timestamp"
        " big-endian")
    add("vec2_salt_big_endian", 1, V2_SPEC_AUDIO_RAMP, bid_be + ts_be,
        "Vec 2 with the Broadcast ID and the timestamp big-endian")
    add("vec1_broadcast_id_big_endian", 0, V2_SPEC_AUDIO_ZEROS, bid_be + ts_le,
        "Vec 1 with only the Broadcast ID big-endian")
    add("vec1_timestamp_big_endian", 0, V2_SPEC_AUDIO_ZEROS, bid_le + ts_be,
        "Vec 1 with only the timestamp big-endian")
    return out


def _v2_payload_vector(name, num_bis, per_bis, sdu_len, bid, ts, counter, lag):
    sdus = det_sdus("sdu/" + name, num_bis * per_bis * V2_FRAMES_PER_WINDOW, sdu_len,
                    V2_DET_PREFIX)
    hashes, ad = v2_build_payload(TEST_SEED, sdus, num_bis, per_bis, bid, ts, counter, lag)
    end = len(ad) - SIG_LEN
    return {"name": name, "num_bis": num_bis, "windows_per_bis": per_bis, "broadcast_id": bid,
            "timestamp": ts, "counter": counter, "lag_field": lag, "sdu_len": sdu_len,
            "sdus": sdus, "hashes": hashes, "signed_region": ad[SIGNED_START:end],
            "signature": ad[end:], "ad": ad, "ad_len": len(ad)}


def _v2_bad_length(add, ad):
    """Placeholders, wrong length octets, truncated ADs and short ADs."""
    v2 = PAYLOAD_VERSION_2
    # Placeholders: one size rule, 82 + 4k octets, for both versions (I10).
    add("placeholder_b1_n1", _placeholder(ad_size(1, 1, v2)), PLACEHOLDER,
        "company ID 0xFFFF, zero-filled, the size of the smallest v2 payload, B=1, N=1 (90"
        " octets)")
    add("placeholder_b1_n2", _placeholder(ad_size(1, 2, v2)), PLACEHOLDER,
        "company ID 0xFFFF, zero-filled, the size of a B=1, N=2 payload (98 octets)")
    add("placeholder_b2_n2", _placeholder(ad_size(2, 2, v2)), PLACEHOLDER,
        "company ID 0xFFFF, zero-filled, the size of a B=2, N=2 payload (114 octets)")
    add("placeholder_b1_n21", _placeholder(ad_size(1, 21, v2)), PLACEHOLDER,
        "company ID 0xFFFF, zero-filled, the size of the largest v2 payload, B=1, N=21 (250"
        " octets)")
    add("interp_placeholder_v1_only_size", _placeholder(86), PLACEHOLDER,
        "company ID 0xFFFF, zero-filled, 86 octets: a v1 payload size that no v2 payload has;"
        " the size rule 82 + 4k serves both versions (I10)")
    # Length octet and truncation (base: payload b1_n2_sdu40, 98 octets, length octet 97).
    add("len_octet_plus1", _put(ad, 0, ad[0] + 1), MALFORMED_LENGTH,
        "length octet 98 instead of 97; buffer 98 octets, so the AD also runs past the buffer")
    add("len_octet_minus1", _put(ad, 0, ad[0] - 1), MALFORMED_LENGTH,
        "length octet 96 instead of 97; buffer 98 octets (the AD claims 97)")
    add("len_octet_plus1_padded", _put(ad, 0, ad[0] + 1) + b"\x00", MALFORMED_LENGTH,
        "length octet 98 and a zero octet appended: self-consistent, but not 82 + 8*B*N")
    add("len_octet_minus1_cut", _put(ad, 0, ad[0] - 1)[:-1], MALFORMED_LENGTH,
        "length octet 96 and the last octet removed: self-consistent, but not 82 + 8*B*N")
    add("interp_v1_size_for_counts", bytes([89]) + ad[1:90], MALFORMED_LENGTH,
        "cut to a self-consistent 90 octets, the v1 size 82 + 4*B*N for B=1, N=2: version 2"
        " needs 82 + 8*B*N = 98")
    add("truncated_97", ad[:97], MALFORMED_LENGTH, "the last signature octet is missing")
    add("truncated_60", ad[:60], MALFORMED_LENGTH, "cut inside the signature")
    add("truncated_17", ad[:17], MALFORMED_LENGTH, "cut after B, before N")
    add("truncated_13", ad[:13], MALFORMED_LENGTH,
        "cut after the counter, before the reserved octet")
    add("truncated_5", ad[:5], MALFORMED_LENGTH, "cut after the version octet")
    add("short_company_only", bytes([0x03, 0xFF]) + COMPANY_ID_ABISA.to_bytes(2, "little"),
        MALFORMED_LENGTH, "complete ABISA AD of 4 octets that ends after the company ID")
    add("short_version_only", bytes([4]) + ad[1:5], MALFORMED_LENGTH,
        "complete ABISA AD of 5 octets that ends after its version octet (version 2)")
    add("short_no_counts", bytes([15]) + ad[1:16], MALFORMED_LENGTH,
        "complete ABISA AD of 16 octets (version 2) that ends after the lag field")
    add("short_header_only", bytes([17]) + ad[1:18], MALFORMED_LENGTH,
        "complete ABISA AD of 18 octets (version 2) that ends after N: no hashes, no signature")


def _v2_bad_reserved_and_version(add, ad):
    """The reserved octet and the version octet, and where their checks sit in the order."""
    res = V2_OFF_RESERVED
    for value in (0x01, 0x80, 0xFF):
        add("reserved_%02x" % value, _resign(_put(ad, res, value)), MALFORMED_RESERVED,
            "reserved octet 13 = 0x%02X, re-signed with the test key: a valid signature doesn't"
            " make it well-formed (I21)" % value)
    add("reserved_01_not_resigned", _put(ad, res, 0x01), MALFORMED_RESERVED,
        "reserved octet 13 changed to 0x01 after signing: the reserved octet is checked before"
        " the signature (I21)")
    add("interp_reserved_nonzero_b0", _put(_put(ad, res, 0x01), OFF_NUM_BIS, 0),
        MALFORMED_RESERVED,
        "reserved octet 0x01 and B=0: the reserved octet is checked before the counts (I12)")
    add("interp_reserved_nonzero_bad_length", _put(_put(ad, res, 0x01), 0, ad[0] - 1)[:-1],
        MALFORMED_RESERVED,
        "reserved octet 0x01 in a self-consistent 97-octet AD: the reserved octet is checked"
        " before the length rule (I12)")
    add("interp_reserved_nonzero_truncated", _put(ad, res, 0x01)[:60], MALFORMED_LENGTH,
        "reserved octet 0x01, cut to 60 of 98 octets: truncation is checked first (I12)")
    add("interp_reserved_nonzero_short", bytes([15]) + _put(ad, res, 0x01)[1:16],
        MALFORMED_LENGTH,
        "complete 16-octet AD that ends after the lag field, reserved octet 0x01: the missing B"
        " and N are reported before the reserved octet (I12)")
    # Version. Versions 1 and 2 are supported, so the unsupported examples are 3, 0 and 255.
    for version in (3, 0, 255):
        add("version%d" % version, _resign(_put(ad, OFF_VERSION, version)), UNSUPPORTED_VERSION,
            "version %d, otherwise the v2 layout, re-signed with the test key" % version)
    other = (bytes([39, 0xFF]) + COMPANY_ID_ABISA.to_bytes(2, "little") + bytes([0x03])
             + det_bytes("bad/version3_other_layout", 35, V2_DET_PREFIX))
    add("version3_other_layout", other, UNSUPPORTED_VERSION,
        "version 3 in a 40-octet AD that has no v1 or v2 layout (the version comes before the"
        " layout rules, I11)")
    add("interp_version3_truncated", _resign(_put(ad, OFF_VERSION, 3))[:60], MALFORMED_LENGTH,
        "version 3, cut to 60 of 98 octets: truncation is checked before the version (I11, I12)")
    add("interp_version3_short", bytes([4]) + _put(ad, OFF_VERSION, 3)[1:5],
        UNSUPPORTED_VERSION,
        "complete 5-octet AD that ends after its version octet, version 3: the version is"
        " checked before the missing B and N (I12)")
    add("interp_version3_octet13_nonzero", _resign(_put(_put(ad, OFF_VERSION, 3), res, 0x01)),
        UNSUPPORTED_VERSION,
        "version 3 with octet 13 = 0x01: the version is checked first, and octet 13 means"
        " nothing in an unknown version (I12)")


def _v2_bad_cross_version(add, ad, v1_payloads):
    """A changed version octet: v1 payloads relabelled 2, the v2 payload relabelled 1 (I24)."""
    v1, low = v1_payloads["b1_n4_sdu40"], v1_payloads["b1_n10_sdu40"]
    as_v2 = _put(v1["ad"], OFF_VERSION, PAYLOAD_VERSION_2)
    add("v1_ad_as_version2", as_v2, MALFORMED_RESERVED,
        "the v1 payload b1_n4_sdu40 (counter 0x1234) with its version octet changed to 2: the"
        " counter's high octet 0x12 sits at the reserved octet 13", v1["broadcast_id"])
    add("v1_ad_as_version2_resigned", _resign(as_v2), MALFORMED_RESERVED,
        "the same, re-signed with the test key", v1["broadcast_id"])
    add("v1_ad_counter_below_256_as_version2", _put(low["ad"], OFF_VERSION, PAYLOAD_VERSION_2),
        MALFORMED_LENGTH,
        "the v1 payload b1_n10_sdu40 (counter 0x0001, 122 octets) with its version octet changed"
        " to 2: octet 13 is 0x00 and B*N = 10 is allowed, but version 2 needs 82 + 8*10 = 162"
        " octets", low["broadcast_id"])
    wide = build_payload(TEST_SEED, det_sdus("bad/v1_b1_n22", 110, 40, V2_DET_PREFIX), 1, 22,
                         v1["broadcast_id"], v1["timestamp"], 0x0042, v1["lag_field"])[1]
    add("v1_ad_b1_n22_as_version2", _put(wide, OFF_VERSION, PAYLOAD_VERSION_2), MALFORMED_COUNTS,
        "a valid v1 payload with B=1, N=22 and counter 0x0042 (170 octets) with its version octet"
        " changed to 2: octet 13 is 0x00, but B*N = 22 > 21", v1["broadcast_id"])
    add("v1_ad_as_version2_n2",
        _put(_put(as_v2, V2_OFF_RESERVED, 0x00), OFF_HASHES_PER_BIS, 2), BAD_SIGNATURE,
        "the v1 payload b1_n4_sdu40 with version 2, octet 13 cleared and N = 2, so that its 98"
        " octets fit the v2 layout: the changed octets are signed", v1["broadcast_id"])
    as_v1 = _put(ad, OFF_VERSION, PAYLOAD_VERSION)
    add("v2_ad_as_version1", as_v1, MALFORMED_LENGTH,
        "the v2 payload b1_n2_sdu40 with its version octet changed to 1: version 1 needs 82 +"
        " 4*2 = 90 octets, the AD has 98")
    add("v2_ad_as_version1_resigned", _resign(as_v1), MALFORMED_LENGTH,
        "the same, re-signed with the test key")
    add("v2_ad_as_version1_n4", _put(as_v1, OFF_HASHES_PER_BIS, 4), BAD_SIGNATURE,
        "the v2 payload b1_n2_sdu40 with version 1 and N = 4, so that its 98 octets fit the v1"
        " layout: the changed octets are signed")


def _v2_bad_counts(add, base):
    """B and N: zero, and B*N over 21 (I22)."""
    ad = base["ad"]
    hdr = {"company": COMPANY_ID_ABISA, "version": PAYLOAD_VERSION_2,
           "broadcast_id": base["broadcast_id"], "timestamp": base["timestamp"],
           "counter": base["counter"], "reserved": 0x00, "lag": base["lag_field"]}
    region = _v2_raw_region(num_bis=0, windows_per_bis=2, hash_octets=b"", **hdr)
    add("b0_consistent_length", wrap_ad(region, ed25519_sign(TEST_SEED, region)),
        MALFORMED_COUNTS,
        "B=0, N=2, no hashes, 82 octets (consistent with 82 + 8*B*N), signed with the test key")
    region = _v2_raw_region(num_bis=1, windows_per_bis=0, hash_octets=b"", **hdr)
    add("n0_consistent_length", wrap_ad(region, ed25519_sign(TEST_SEED, region)),
        MALFORMED_COUNTS,
        "B=1, N=0, no hashes, 82 octets (consistent with 82 + 8*B*N), signed with the test key")
    add("b0", _put(ad, OFF_NUM_BIS, 0), MALFORMED_COUNTS,
        "B=0 in the 98-octet AD (the counts are checked before the length, see I12)")
    add("n0", _put(ad, OFF_HASHES_PER_BIS, 0), MALFORMED_COUNTS,
        "N=0 in the 98-octet AD (the counts are checked before the length, see I12)")
    for num_bis, per_bis, why in ((1, 22, ""), (2, 11, ""), (22, 1, ""),
                                  (1, 43, ": the v1 limit doesn't apply to version 2"),
                                  (255, 255, "")):
        add("b%d_n%d" % (num_bis, per_bis),
            _put(_put(ad, OFF_NUM_BIS, num_bis), OFF_HASHES_PER_BIS, per_bis), MALFORMED_COUNTS,
            "B=%d, N=%d: B*N = %d > 21, in the 98-octet AD%s" % (
                num_bis, per_bis, num_bis * per_bis, why))


def _v2_bad_signature(add, ad, lag_absent_ad):
    """Signature faults, and fields changed after signing, the lag among them (I27)."""
    sig_off = len(ad) - SIG_LEN
    region = ad[SIGNED_START:sig_off]
    add("sig_bitflip_first_octet", _flip(ad, sig_off, 0), BAD_SIGNATURE,
        "bit 0 of the first signature octet (R) flipped")
    add("sig_bitflip_last_octet", _flip(ad, len(ad) - 1, 4), BAD_SIGNATURE,
        "bit 4 of the last signature octet (top of S) flipped")
    s_plus_l = int.from_bytes(ad[-32:], "little") + ED25519_L
    add("sig_s_ge_l", ad[:-32] + s_plus_l.to_bytes(32, "little"), BAD_SIGNATURE,
        "S replaced by S + L: the group equation still holds; RFC 8032 5.1.7 requires S < L")
    add("sig_all_zero", ad[:sig_off] + bytes(SIG_LEN), BAD_SIGNATURE, "signature all zero")
    add("sig_wrong_key", ad[:sig_off] + ed25519_sign(RFC8032_TESTS[0][1], region), BAD_SIGNATURE,
        "valid structure signed with the RFC 8032 TEST 1 key, verified with the ABISA test key")
    for first in (0, 1, 4):
        add("sig_over_octets_%d_to_last_hash" % first,
            ad[:sig_off] + ed25519_sign(TEST_SEED, ad[first:sig_off]), BAD_SIGNATURE,
            "signed over octets %d .. last hash instead of 2 .. last hash" % first)
    add("sig_over_header_only",
        ad[:sig_off] + ed25519_sign(TEST_SEED, ad[SIGNED_START:OFF_HASHES]), BAD_SIGNATURE,
        "signed over octets 2 .. 17 only: the hashes belong to the signed region")
    # The lag is stamped before signing, so the signature covers the stamped value.
    unstamped = region[:OFF_LAG - SIGNED_START] + bytes(2) + region[OFF_LAG + 2 - SIGNED_START:]
    add("sig_with_lag_unstamped", ad[:sig_off] + ed25519_sign(TEST_SEED, unstamped),
        BAD_SIGNATURE, "signed with lag field 0x0000, then lag 0x8003 stamped without re-signing")
    add("lag_frames_changed_after_signing", _put(ad, OFF_LAG, 0x04), BAD_SIGNATURE,
        "lag field changed from 0x8003 to 0x8004 after signing")
    add("lag_cleared_after_signing", _put(_put(ad, OFF_LAG, 0x00), OFF_LAG + 1, 0x00),
        BAD_SIGNATURE, "lag field changed from 0x8003 to 0x0000 after signing")
    add("lag_set_after_signing", _put(lag_absent_ad, OFF_LAG + 1, 0x80), BAD_SIGNATURE,
        "payload lag_absent with its lag field changed from 0x0000 to 0x8000 after signing")
    add("interp_lag_low_bits_changed_after_signing", _put(lag_absent_ad, OFF_LAG, 0x05),
        BAD_SIGNATURE,
        "payload lag_absent with its lag field changed from 0x0000 to 0x0005 after signing: a"
        " reader ignores bits 0-14 of an absent lag, but they are signed (I8, I27)")
    for name, octet, bit in (("timestamp", OFF_TIMESTAMP, 0), ("counter", OFF_COUNTER, 7),
                             ("lag_present_bit", OFF_LAG + 1, 7), ("lag_frames", OFF_LAG, 1),
                             ("first_hash", OFF_HASHES, 0), ("last_hash", sig_off - 1, 7)):
        add("region_bitflip_" + name, _flip(ad, octet, bit), BAD_SIGNATURE,
            "bit %d of octet %d (%s) flipped" % (bit, octet, name))
    add("interp_region_bitflip_broadcast_id", _flip(ad, OFF_BROADCAST_ID, 0), BAD_SIGNATURE,
        "bit 0 of octet 5 (Broadcast ID) flipped: the signature is checked before the Broadcast"
        " ID (I12)")


def _v2_bad_identity(add, ad, bid, ones_ad):
    """The Broadcast ID check, other companies and AD types, and near-placeholders."""
    add("wrong_broadcast_id", ad, WRONG_BROADCAST_ID,
        "valid payload 0x123456 checked against 0x123457", bid ^ 1)
    add("wrong_broadcast_id_byte_order", ad, WRONG_BROADCAST_ID,
        "valid payload 0x123456 checked against 0x563412", 0x563412)
    add("wrong_broadcast_id_ones_vs_zero", ones_ad, WRONG_BROADCAST_ID,
        "valid payload 0xFFFFFF (b2_n2_sdu100) checked against 0x000000", 0)
    add("not_abisa_other_company", _put(_put(ad, OFF_COMPANY, 0x59), OFF_COMPANY + 1, 0x00),
        NOT_ABISA, "company ID 0x0059 instead of 0x%04X" % COMPANY_ID_ABISA)
    add("not_abisa_company_bitflip", _flip(ad, OFF_COMPANY, 0), NOT_ABISA,
        "company ID 0x%04X (bit 0 flipped)" % (COMPANY_ID_ABISA ^ 1))
    add("not_abisa_company_zero", _put(_put(ad, OFF_COMPANY, 0x00), OFF_COMPANY + 1, 0x00),
        NOT_ABISA, "company ID 0x0000 instead of 0x%04X" % COMPANY_ID_ABISA)
    add("not_abisa_service_data_type", _put(ad, OFF_TYPE, 0x16), NOT_ABISA,
        "AD type 0x16 (Service Data) instead of 0xFF")
    add("interp_placeholder_nonzero_octet", _put(_placeholder(98), 50, 0x01), UNSUPPORTED_VERSION,
        "company ID 0xFFFF, 98 octets, one nonzero octet: not zero-filled (I10); version 0")
    add("interp_placeholder_version_octet_2", _put(_placeholder(98), OFF_VERSION, 0x02),
        MALFORMED_COUNTS,
        "company ID 0xFFFF, 98 octets, zero except for a version octet of 2: not zero-filled"
        " (I10), so a version 2 AD with B=0")
    add("interp_placeholder_non_payload_size", _placeholder(20), UNSUPPORTED_VERSION,
        "company ID 0xFFFF, zero-filled, 20 octets: not a payload size (I10); version 0")
    add("interp_placeholder_no_hashes_size", _placeholder(82), UNSUPPORTED_VERSION,
        "company ID 0xFFFF, zero-filled, 82 octets: the size of an AD with no hashes is not a"
        " payload size (I10); version 0")


def _v2_bad_ad_vectors(payloads, v1_payloads):
    """ADs for the classifier with their expected classifications (base: b1_n2_sdu40)."""
    base = payloads["b1_n2_sdu40"]
    ad, bid = base["ad"], base["broadcast_id"]
    out = []

    def add(name, data, expect, note, expected_bid=bid):
        out.append({"name": name, "ad": data, "ad_len": len(data),
                    "expected_broadcast_id": expected_bid, "expect": expect, "note": note})

    _v2_bad_length(add, ad)
    _v2_bad_reserved_and_version(add, ad)
    _v2_bad_cross_version(add, ad, v1_payloads)
    _v2_bad_counts(add, base)
    _v2_bad_signature(add, ad, payloads["lag_absent"]["ad"])
    _v2_bad_identity(add, ad, bid, payloads["b2_n2_sdu100"]["ad"])
    return out


def _v2_pa_vectors(payloads, bad, v1_ad):
    """PA data around version 2 ADs, with the expected classification and AD offset (I14)."""
    base = payloads["b1_n2_sdu40"]
    p1 = base["ad"]
    p2 = v2_build_payload(TEST_SEED, det_sdus("pa/second_payload", 20, 40, V2_DET_PREFIX), 1, 2,
                          base["broadcast_id"], base["timestamp"], base["counter"] + 1,
                          0x8001)[1]
    ph = _placeholder(ad_size(1, 2, PAYLOAD_VERSION_2))
    bad_by_name = {v["name"]: v["ad"] for v in bad}
    nb = len(BASE_AD)
    out = []

    def add(name, data, offset, expect, note):
        out.append({"name": name, "pa": data, "pa_len": len(data), "ad_offset": offset,
                    "expect": expect, "note": note})

    add("base_then_abisa", BASE_AD + p1, nb, OK, "BASE, then the ABISA AD (b1_n2_sdu40)")
    add("abisa_then_base", p1 + BASE_AD, 0, OK,
        "the ABISA AD before the BASE (position unchecked)")
    add("abisa_only", p1, 0, OK, "the ABISA AD alone, no BASE")
    add("base_then_abisa_b1_n21", BASE_AD + payloads["b1_n21_sdu40"]["ad"], nb, OK,
        "BASE, then the 250-octet ABISA AD (b1_n21_sdu40): 288 octets of PA data")
    add("base_then_abisa_b4_n2", BASE_AD + payloads["b4_n2_sdu40"]["ad"], nb, OK,
        "BASE, then the 146-octet ABISA AD of 4 BISes (b4_n2_sdu40): B is not compared with the"
        " BASE (I15)")
    add("base_abisa_other_mfr", BASE_AD + p1 + OTHER_MFR_AD, nb, OK,
        "BASE, ABISA AD, another company's manufacturer data")
    add("base_other_mfr_abisa", BASE_AD + OTHER_MFR_AD + p1, nb + len(OTHER_MFR_AD), OK,
        "BASE, another company's manufacturer data, ABISA AD")
    add("other_mfr_abisa_other_mfr", OTHER_MFR_AD + p1 + OTHER_MFR_AD, len(OTHER_MFR_AD), OK,
        "another company's manufacturer data before and after the ABISA AD, no BASE")
    add("base_abisa_zero_padding", BASE_AD + p1 + bytes(3), nb, OK,
        "BASE, ABISA AD, three zero octets (a zero length octet ends the data)")
    add("base_abisa_abisa_identical", BASE_AD + p1 + p1, nb, MALFORMED_DUPLICATE,
        "BASE and the same ABISA AD twice")
    add("base_abisa_abisa_different", BASE_AD + p1 + p2, nb, MALFORMED_DUPLICATE,
        "BASE and two different valid v2 ABISA ADs (counters 42 and 43)")
    add("base_abisa_v1_abisa_v2", BASE_AD + v1_ad + p1, nb, MALFORMED_DUPLICATE,
        "BASE, a valid v1 ABISA AD (the v1 payload b1_n4_sdu40), a valid v2 ABISA AD: two ABISA"
        " ADs, whatever their versions (I14)")
    add("base_abisa_v2_abisa_v1", BASE_AD + p1 + v1_ad, nb, MALFORMED_DUPLICATE,
        "BASE, a valid v2 ABISA AD, a valid v1 ABISA AD (the v1 payload b1_n4_sdu40)")
    add("placeholder_only", ph, 0, PLACEHOLDER, "the 98-octet placeholder alone")
    add("base_then_placeholder", BASE_AD + ph, nb, PLACEHOLDER, "BASE, then the placeholder")
    add("base_then_placeholder_250", BASE_AD + _placeholder(250), nb, PLACEHOLDER,
        "BASE, then the 250-octet placeholder")
    add("other_mfr_only", OTHER_MFR_AD, -1, NOT_ABISA,
        "only another company's manufacturer data (company ID 0x0059)")
    add("base_then_other_mfr", BASE_AD + OTHER_MFR_AD, -1, NOT_ABISA,
        "BASE and another company's manufacturer data")
    add("base_only", BASE_AD, -1, NOT_ABISA, "BASE alone")
    add("empty", b"", -1, NOT_ABISA, "no PA data")
    add("base_then_abisa_overrun", BASE_AD + p1[:60], nb, MALFORMED_LENGTH,
        "BASE, then the ABISA AD cut to 60 of its 98 octets: its length runs past the end")
    add("base_then_abisa_overrun_by_1", BASE_AD + p1[:-1], nb, MALFORMED_LENGTH,
        "BASE, then the ABISA AD missing its last octet")
    add("base_then_abisa_len_plus1", BASE_AD + _put(p1, 0, p1[0] + 1), nb, MALFORMED_LENGTH,
        "BASE, then the ABISA AD with its length octet one too big (runs past the end)")
    add("base_then_abisa_len_plus1_then_other",
        BASE_AD + _put(p1, 0, p1[0] + 1) + OTHER_MFR_AD, nb, MALFORMED_LENGTH,
        "length octet one too big, so the ABISA AD swallows the next AD's length octet")
    add("base_then_abisa_len_minus1", BASE_AD + _put(p1, 0, p1[0] - 1), nb, MALFORMED_LENGTH,
        "BASE, then the ABISA AD with its length octet one too small")
    add("base_then_abisa_bad_sig", BASE_AD + bad_by_name["sig_bitflip_first_octet"], nb,
        BAD_SIGNATURE, "BASE, then the ABISA AD with a signature bit flipped")
    add("base_then_abisa_version3", BASE_AD + bad_by_name["version3"], nb, UNSUPPORTED_VERSION,
        "BASE, then a version-3 ABISA AD")
    add("base_then_abisa_reserved_nonzero", BASE_AD + bad_by_name["reserved_01"], nb,
        MALFORMED_RESERVED, "BASE, then a v2 ABISA AD whose reserved octet is 0x01")
    add("base_then_abisa_b1_n22", BASE_AD + bad_by_name["b1_n22"], nb, MALFORMED_COUNTS,
        "BASE, then a v2 ABISA AD with B*N = 22")
    add("interp_base_abisa_placeholder", BASE_AD + p1 + ph, nb, OK,
        "BASE, ABISA AD, placeholder: the placeholder is ignored next to an ABISA AD (I14)")
    add("interp_base_abisa_other_overrun", BASE_AD + p1 + OTHER_MFR_AD[:5], nb, OK,
        "BASE, ABISA AD, then another company's AD that runs past the end: the walk stops there"
        " but the complete ABISA AD before it stands (I14)")
    return out


def _v2_replay_vectors():
    return [{"name": name, "stored_timestamp": stored[0], "stored_counter": stored[1],
             "timestamp": incoming[0], "counter": incoming[1], "expect": expect,
             "advance": advance, "note": note}
            for name, stored, incoming, expect, advance, note in V2_REPLAY_SPECS]


def _v2_stamp_vectors():
    """Clock sequences with the timestamp and counter that the stamping rule gives (I26)."""
    t0 = V2_SPEC_TIMESTAMP
    specs = (
        # name, start counter, the clock value at each completed payload, note
        ("steady_5_per_second_wrap", 0xF0, [t0 + i // 5 for i in range(40)],
         "5 payloads per second from counter 0xF0: the counter wraps to 0x00 mid-second at step"
         " 16, so that payload gets the last timestamp + 1, and the timestamp stays 1 ahead of"
         " the clock until the clock catches up"),
        ("steady_5_per_second_wrap_on_second", 0xFB, [t0 + i // 5 for i in range(15)],
         "5 payloads per second from counter 0xFB: the counter wraps at step 5 just as the clock"
         " ticks, so nothing is forced"),
        ("stuck_clock_300", 0x00, [t0] * 300,
         "300 payloads from counter 0x00 with a clock that never ticks: the timestamp advances"
         " by 1 at steps 127 and 254 (127 payloads share a timestamp) and at step 256 (the"
         " counter wraps to 0x00)"),
        ("clock_jumps_backwards", 0x10,
         [t0, t0, t0 + 5, t0 + 5, t0 + 2, t0 + 2, t0 + 3, t0 + 5, t0 + 6, 0, 0, t0 + 7],
         "the clock steps back from T + 5 to T + 2 and later to 0: the timestamp holds its last"
         " value until the clock passes it"),
        ("start_counter_fe", 0xFE, [t0, t0, t0, t0, t0 + 1, t0 + 1, t0 + 2],
         "from counter 0xFE: the third payload wraps to 0x00 within the same second and gets the"
         " last timestamp + 1"),
        ("start_counter_ff_near_uint32_max", 0xFF, [0xFFFFFFFE] * 3,
         "from counter 0xFF with the clock stuck at 0xFFFFFFFE: the wrap moves the timestamp to"
         " 0xFFFFFFFF, the largest value"),
    )
    out = []
    for name, start_counter, clocks, note in specs:
        steps = [{"clock": clock, "timestamp": ts, "counter": ctr}
                 for clock, (ts, ctr) in zip(clocks, v2_stamp_sequence(start_counter, clocks))]
        out.append({"name": name, "start_counter": start_counter, "num_steps": len(steps),
                    "steps": steps, "note": note})
    return out


def make_v2_vectors():
    """All version 2 vectors as a dict of plain values (bytes for octet strings)."""
    payloads = {spec[0]: _v2_payload_vector(*spec) for spec in V2_PAYLOAD_SPECS}
    v1_payloads = {spec[0]: _payload_vector(*spec) for spec in PAYLOAD_SPECS
                   if spec[0] in ("b1_n4_sdu40", "b1_n10_sdu40")}
    bad = _v2_bad_ad_vectors(payloads, v1_payloads)
    pa = _v2_pa_vectors(payloads, bad, v1_payloads["b1_n4_sdu40"]["ad"])
    return {
        "description": "ABISA payload format v2 test vectors: 8-octet salted SHA-256 hashes over"
                       " 10-frame windows (interpretation choices I1-I27 in module docstring of"
                       " tools/xcheck.py).",
        "generator": "tools/xcheck.py gen (deterministic; do not edit by hand)",
        "hash_rule": "hash = first 8 octets of SHA-256(salt || the window's 10 SDUs), in digest"
                     " order; salt = Broadcast_ID (3 octets LE) || Timestamp (4 octets LE) ||"
                     " Counter || BIS_index (1-based) || Window_index (0 = oldest)",
        "sdu_order": "index = ((bis * N) + window) * 10 + frame with bis = BIS_index - 1; hashes"
                     " in AD order, index bis * N + window",
        "sdu_generator": "SDU k of payload vector V = octets [k*sdu_len, (k+1)*sdu_len) of"
                         " SHA-256(b'abisa/xcheck/v2/sdu/' + V + be32(0)) ||"
                         " SHA-256(b'abisa/xcheck/v2/sdu/' + V + be32(1)) || ...",
        "hash_usage": "audio is the window's 10 SDUs of sdu_len octets, concatenated; hash is"
                      " its hash with the salt of the listed fields; vec1_win0_zeros and"
                      " vec2_win1_ramp are the reference vectors of the specification",
        "guard_usage": "wrong_salt is the salt of the listed fields with the Broadcast_ID or the"
                       " Timestamp (or both) big-endian; it gives wrong_hash, which must not be"
                       " the result for these fields; right_salt gives right_hash",
        "bad_ad_usage": "classify ad trusting test_public_key, expecting expected_broadcast_id;"
                        " expect is the classification",
        "pa_usage": "find the ABISA or placeholder AD in pa, classify it trusting test_public_key"
                    " with no expected Broadcast ID; ad_offset is -1 when there is none",
        "replay_usage": "a receiver whose newest accepted payload is (stored_timestamp,"
                        " stored_counter) gets a correctly signed payload (timestamp, counter);"
                        " expect is its decision and advance the amount by which the running"
                        " payload number moves (0 unless accept)",
        "stamp_usage": "a broadcaster completes one payload per step, at the clock value clock,"
                       " and stamps it with timestamp and counter; the first payload gets"
                       " start_counter",
        "classifications": list(CLASSIFICATIONS),
        "replay_decisions": list(V2_REPLAY_DECISIONS),
        "test_seed_ascii": TEST_SEED.decode("ascii"),
        "test_seed": TEST_SEED,
        "test_public_key": TEST_PUBLIC_KEY,
        "sha256": [{"name": name, "msg": msg, "digest": digest}
                   for name, msg, digest in SHA256_TESTS],
        "hash": _v2_hash_vectors(),
        "guard": _v2_guard_vectors(),
        "payload": list(payloads.values()),
        "bad_ad": bad,
        "pa": pa,
        "replay": _v2_replay_vectors(),
        "stamp": _v2_stamp_vectors(),
    }


# ---------------------------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------------------------

def _jsonable(obj):
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj).hex()
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    return obj


def render_json(vec):
    return json.dumps(_jsonable(vec), indent=2) + "\n"


_C_LICENSE = """\
/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

"""

_C_PREAMBLE = """\
/*
 * ABISA payload format v1 test vectors.
 *
 * Generated by `tools/xcheck.py gen`; do not edit by hand. The same vectors are in
 * abisa_v1_vectors.json. The interpretation choices behind them (I1-I16) are in the docstring of
 * tools/xcheck.py; vectors named interp_* encode one of those choices.
 *
 * - xv_cmac_vectors, xv_ed25519_vectors: RFC 4493 examples 1-4 and RFC 8032 TEST 1-3.
 * - xv_payload_vectors: signed with xv_test_seed (the ABISA test key). sdus holds B*N*5 SDUs of
 *   sdu_len octets, SDU index ((bis * N) + window) * 5 + frame; hashes holds B*N hashes of 4 octets
 *   in AD order (index bis * N + window); ad is the whole AD structure from its length octet.
 * - xv_bad_ad_vectors: classify ad trusting xv_test_public_key, with broadcast_id as the expected
 *   Broadcast ID. expect is the classification (interp_lag_absent_low_bits_set expects "ok").
 * - xv_pa_vectors: find the ABISA or placeholder AD in the PA data and classify it, trusting
 *   xv_test_public_key, with no expected Broadcast ID. ad_offset is -1 when there is none.
 * - Zero-length messages and PA data point at xv_empty, never at NULL.
 */

#ifndef ABISA_V1_VECTORS_H
#define ABISA_V1_VECTORS_H

#include <stdint.h>

#define XV_MAYBE_UNUSED __attribute__((unused))

struct xv_cmac {
\tconst uint8_t *key;
\tconst uint8_t *msg;
\tuint16_t msg_len;
\tuint8_t mac[16];
};

struct xv_ed25519 {
\tuint8_t secret[32];
\tuint8_t public_key[32];
\tconst uint8_t *msg;
\tuint16_t msg_len;
\tuint8_t sig[64];
};

struct xv_payload {
\tconst char *name;
\tuint8_t num_bis;          /* B */
\tuint8_t hashes_per_bis;   /* N */
\tuint32_t broadcast_id;
\tuint32_t timestamp;
\tuint16_t counter;
\tuint16_t lag_field;       /* raw 16-bit field, bit 15 = present */
\tuint16_t sdu_len;
\tconst uint8_t *sdus;      /* B*N*5 SDUs of sdu_len octets; */
\t                          /* index = ((bis * N) + window) * 5 + frame */
\tconst uint8_t *hashes;    /* B*N*4 octets, in AD order */
\tconst uint8_t *ad;        /* whole AD structure, starting with its length octet */
\tuint16_t ad_len;
\tuint8_t signature[64];
};

struct xv_bad_ad {
\tconst char *name;
\tconst uint8_t *ad;
\tuint16_t ad_len;
\tuint32_t broadcast_id;    /* the expected Broadcast ID */
\tconst char *expect;
};

struct xv_pa {
\tconst char *name;
\tconst uint8_t *pa;
\tuint16_t pa_len;
\tint16_t ad_offset;        /* offset of the ABISA or placeholder AD, -1 if none */
\tconst char *expect;
};
"""

_C_V2_PREAMBLE = """\
/*
 * ABISA payload format v2 test vectors (8-octet salted SHA-256 hashes over 10-frame windows).
 *
 * Generated by `tools/xcheck.py gen`; do not edit by hand. The same vectors are in
 * abisa_v2_vectors.json. The interpretation choices behind them (I1-I27) are in the docstring of
 * tools/xcheck.py; vectors named interp_* encode one of those choices. Every identifier and
 * macro here starts with xv2_ or XV2_, so this header and abisa_v1_vectors.h can be included in
 * the same file.
 *
 * - xv2_sha256_vectors: NIST known answers for SHA-256 (FIPS 180-4).
 * - xv2_hash_vectors: hash is the first 8 octets of SHA-256(salt || audio), in digest order.
 *   salt is Broadcast_ID (3 octets LE), Timestamp (4 octets LE), Counter, BIS_index (1-based),
 *   Window_index (0 = oldest); audio is the window's 10 SDUs of sdu_len octets, concatenated.
 *   vec1_win0_zeros and vec2_win1_ramp are the reference vectors of the specification.
 * - xv2_guard_vectors: wrong_salt is the salt of a hash with its Broadcast_ID or its Timestamp
 *   (or both) big-endian. It gives wrong_hash, which must NOT be the hash; right_salt gives
 *   right_hash. vec1_salt_big_endian is the byte-order guard of the specification.
 * - xv2_payload_vectors: signed with xv2_test_seed (the ABISA test key). sdus holds B*N*10 SDUs
 *   of sdu_len octets, SDU index ((bis * N) + window) * 10 + frame with bis 0-based (the salt's
 *   BIS_index is bis + 1); hashes holds B*N hashes of 8 octets in AD order (index bis * N +
 *   window); ad is the whole AD structure from its length octet.
 * - xv2_bad_ad_vectors: classify ad trusting xv2_test_public_key, with broadcast_id as the
 *   expected Broadcast ID. expect is the classification.
 * - xv2_pa_vectors: find the ABISA or placeholder AD in the PA data and classify it, trusting
 *   xv2_test_public_key, with no expected Broadcast ID. ad_offset is -1 when there is none.
 * - xv2_replay_vectors: a receiver whose newest accepted payload is (stored_timestamp,
 *   stored_counter) gets a correctly signed payload (timestamp, counter). expect is "accept",
 *   "duplicate" or "replay"; advance is the amount by which the running payload number moves
 *   (0 unless "accept").
 * - xv2_stamp_vectors: a broadcaster completes one payload per step, at the clock value clock,
 *   and stamps it with timestamp and counter. The first payload gets start_counter.
 * - Zero-length messages and PA data point at xv2_empty, never at NULL.
 */

#ifndef ABISA_V2_VECTORS_H
#define ABISA_V2_VECTORS_H

#include <stdint.h>

#define XV2_MAYBE_UNUSED __attribute__((unused))

struct xv2_sha256 {
\tconst uint8_t *msg;
\tuint16_t msg_len;
\tuint8_t digest[32];
};

struct xv2_hash {
\tconst char *name;
\tuint32_t broadcast_id;
\tuint32_t timestamp;
\tuint8_t counter;
\tuint8_t bis_index;        /* 1-based */
\tuint8_t window_index;     /* 0 = the oldest window */
\tuint8_t salt[10];
\tconst uint8_t *audio;     /* the window's 10 SDUs, concatenated */
\tuint16_t audio_len;       /* 10 * sdu_len */
\tuint16_t sdu_len;
\tuint8_t hash[8];
};

struct xv2_guard {
\tconst char *name;
\tuint8_t wrong_salt[10];
\tuint8_t right_salt[10];
\tconst uint8_t *audio;
\tuint16_t audio_len;
\tuint8_t wrong_hash[8];    /* what wrong_salt gives: must not be the hash */
\tuint8_t right_hash[8];    /* what right_salt gives */
};

struct xv2_payload {
\tconst char *name;
\tuint8_t num_bis;          /* B */
\tuint8_t windows_per_bis;  /* N */
\tuint32_t broadcast_id;
\tuint32_t timestamp;
\tuint8_t counter;
\tuint16_t lag_field;       /* raw 16-bit field, bit 15 = present */
\tuint16_t sdu_len;
\tconst uint8_t *sdus;      /* B*N*10 SDUs of sdu_len octets; */
\t                          /* index = ((bis * N) + window) * 10 + frame */
\tconst uint8_t *hashes;    /* B*N*8 octets, in AD order */
\tconst uint8_t *ad;        /* whole AD structure, starting with its length octet */
\tuint16_t ad_len;
\tuint8_t signature[64];
};

struct xv2_bad_ad {
\tconst char *name;
\tconst uint8_t *ad;
\tuint16_t ad_len;
\tuint32_t broadcast_id;    /* the expected Broadcast ID */
\tconst char *expect;
};

struct xv2_pa {
\tconst char *name;
\tconst uint8_t *pa;
\tuint16_t pa_len;
\tint16_t ad_offset;        /* offset of the ABISA or placeholder AD, -1 if none */
\tconst char *expect;
};

struct xv2_replay {
\tconst char *name;
\tuint32_t stored_timestamp;
\tuint8_t stored_counter;
\tuint32_t timestamp;
\tuint8_t counter;
\tconst char *expect;       /* "accept", "duplicate" or "replay" */
\tuint16_t advance;         /* 1..256 for "accept", else 0 */
};

struct xv2_stamp_step {
\tuint32_t clock;
\tuint32_t timestamp;
\tuint8_t counter;
};

struct xv2_stamp {
\tconst char *name;
\tuint8_t start_counter;    /* the counter of step 0 */
\tconst struct xv2_stamp_step *steps;
\tuint16_t num_steps;
};
"""


def _c_lines(data, indent, per_line):
    return [indent + ", ".join("0x%02x" % x for x in data[i:i + per_line]) + ","
            for i in range(0, len(data), per_line)]


def _c_ident(text):
    if not re.fullmatch(r"[a-z0-9_]+", text):
        raise ValueError("unexpected characters in %r" % text)
    return text


class _ArrayPool:
    """Emits each distinct octet string once, as a named static array."""

    def __init__(self, out, empty="xv_empty", attr="XV_MAYBE_UNUSED"):
        self._out = out
        self._empty = empty
        self._attr = attr
        self._names = {}

    def ref(self, name, data, comment):
        data = bytes(data)
        if not data:
            return self._empty
        if data in self._names:
            return self._names[data]
        self._names[data] = name
        self._out.append("/* %s */" % comment)
        self._out.append("%s static const uint8_t %s[%d] = {" % (self._attr, name, len(data)))
        self._out.extend(_c_lines(data, "\t", 12))
        self._out.append("};")
        self._out.append("")
        return name


def render_header(vec):
    out = [_C_LICENSE + _C_PREAMBLE]
    w = out.append
    w("/* The ABISA test key pair, for interoperability in test builds:")
    w(" * the seed is the ASCII text \"%s\". */" % vec["test_seed_ascii"])
    for name in ("test_seed", "test_public_key"):
        w("XV_MAYBE_UNUSED static const uint8_t xv_%s[32] = {" % name)
        out.extend(_c_lines(vec[name], "\t", 16))
        w("};")
        w("")
    w("/* Target for zero-length messages and PA data, so that no pointer is NULL. */")
    w("XV_MAYBE_UNUSED static const uint8_t xv_empty[1] = { 0x00 };")
    w("")

    pool = _ArrayPool(out)
    cmac_refs = [(pool.ref("xv_cmac_key_%d" % i, c["key"], c["name"] + " key"),
                  pool.ref("xv_cmac_msg_%d" % i, c["msg"], c["name"] + " message"))
                 for i, c in enumerate(vec["cmac"])]
    ed_refs = [pool.ref("xv_ed25519_msg_%d" % i, e["msg"], e["name"] + " message")
               for i, e in enumerate(vec["ed25519"])]
    pay_refs = []
    for i, p in enumerate(vec["payload"]):
        pay_refs.append((
            pool.ref("xv_payload_%d_sdus" % i, b"".join(p["sdus"]), p["name"] + " SDUs"),
            pool.ref("xv_payload_%d_hashes" % i, b"".join(p["hashes"]), p["name"] + " hashes"),
            pool.ref("xv_payload_%d_ad" % i, p["ad"], p["name"] + " AD")))
    bad_refs = [pool.ref("xv_bad_ad_%d" % i, b["ad"], "bad AD " + b["name"])
                for i, b in enumerate(vec["bad_ad"])]
    pa_refs = [pool.ref("xv_pa_%d" % i, p["pa"], "PA data " + p["name"])
               for i, p in enumerate(vec["pa"])]

    w("XV_MAYBE_UNUSED static const struct xv_cmac xv_cmac_vectors[] = {")
    for c, (key_ref, msg_ref) in zip(vec["cmac"], cmac_refs):
        w("\t{ /* %s */" % _c_ident(c["name"]))
        w("\t\t.key = %s," % key_ref)
        w("\t\t.msg = %s," % msg_ref)
        w("\t\t.msg_len = %du," % len(c["msg"]))
        w("\t\t.mac = {")
        out.extend(_c_lines(c["mac"], "\t\t\t", 16))
        w("\t\t},")
        w("\t},")
    w("};")
    w("#define XV_CMAC_COUNT %d" % len(vec["cmac"]))
    w("")

    w("XV_MAYBE_UNUSED static const struct xv_ed25519 xv_ed25519_vectors[] = {")
    for e, msg_ref in zip(vec["ed25519"], ed_refs):
        w("\t{ /* %s */" % _c_ident(e["name"]))
        for field in ("secret", "public_key"):
            w("\t\t.%s = {" % field)
            out.extend(_c_lines(e[field], "\t\t\t", 16))
            w("\t\t},")
        w("\t\t.msg = %s," % msg_ref)
        w("\t\t.msg_len = %du," % len(e["msg"]))
        w("\t\t.sig = {")
        out.extend(_c_lines(e["sig"], "\t\t\t", 16))
        w("\t\t},")
        w("\t},")
    w("};")
    w("#define XV_ED25519_COUNT %d" % len(vec["ed25519"]))
    w("")

    w("XV_MAYBE_UNUSED static const struct xv_payload xv_payload_vectors[] = {")
    for p, (sdus_ref, hashes_ref, ad_ref) in zip(vec["payload"], pay_refs):
        w("\t{")
        w("\t\t.name = \"%s\"," % _c_ident(p["name"]))
        w("\t\t.num_bis = %du," % p["num_bis"])
        w("\t\t.hashes_per_bis = %du," % p["hashes_per_bis"])
        w("\t\t.broadcast_id = 0x%06xu," % p["broadcast_id"])
        w("\t\t.timestamp = 0x%08xu," % p["timestamp"])
        w("\t\t.counter = 0x%04xu," % p["counter"])
        w("\t\t.lag_field = 0x%04xu," % p["lag_field"])
        w("\t\t.sdu_len = %du," % p["sdu_len"])
        w("\t\t.sdus = %s," % sdus_ref)
        w("\t\t.hashes = %s," % hashes_ref)
        w("\t\t.ad = %s," % ad_ref)
        w("\t\t.ad_len = %du," % len(p["ad"]))
        w("\t\t.signature = {")
        out.extend(_c_lines(p["signature"], "\t\t\t", 16))
        w("\t\t},")
        w("\t},")
    w("};")
    w("#define XV_PAYLOAD_COUNT %d" % len(vec["payload"]))
    w("")

    w("XV_MAYBE_UNUSED static const struct xv_bad_ad xv_bad_ad_vectors[] = {")
    for b, ad_ref in zip(vec["bad_ad"], bad_refs):
        w("\t{ \"%s\", %s, %du, 0x%06xu, \"%s\" }," % (
            _c_ident(b["name"]), ad_ref, len(b["ad"]), b["expected_broadcast_id"],
            _c_ident(b["expect"])))
    w("};")
    w("#define XV_BAD_AD_COUNT %d" % len(vec["bad_ad"]))
    w("")

    w("XV_MAYBE_UNUSED static const struct xv_pa xv_pa_vectors[] = {")
    for p, pa_ref in zip(vec["pa"], pa_refs):
        w("\t{ \"%s\", %s, %du, %d, \"%s\" }," % (
            _c_ident(p["name"]), pa_ref, len(p["pa"]), p["ad_offset"], _c_ident(p["expect"])))
    w("};")
    w("#define XV_PA_COUNT %d" % len(vec["pa"]))
    w("")
    w("#endif /* ABISA_V1_VECTORS_H */")
    return "\n".join(out) + "\n"


def _c_field(out, field, data):
    """An octet-array member of a struct initializer: .field = { ... },"""
    out.append("\t\t.%s = {" % field)
    out.extend(_c_lines(data, "\t\t\t", 16))
    out.append("\t\t},")


def _render_v2_hash_tables(out, vec, refs):
    """The SHA-256, hash and guard tables of the version 2 header."""
    w = out.append
    w("XV2_MAYBE_UNUSED static const struct xv2_sha256 xv2_sha256_vectors[] = {")
    for s, msg_ref in zip(vec["sha256"], refs["sha256"]):
        w("\t{ /* %s */" % _c_ident(s["name"]))
        w("\t\t.msg = %s," % msg_ref)
        w("\t\t.msg_len = %du," % len(s["msg"]))
        _c_field(out, "digest", s["digest"])
        w("\t},")
    w("};")
    w("#define XV2_SHA256_COUNT %d" % len(vec["sha256"]))
    w("")

    w("XV2_MAYBE_UNUSED static const struct xv2_hash xv2_hash_vectors[] = {")
    for h, audio_ref in zip(vec["hash"], refs["hash"]):
        w("\t{")
        w("\t\t.name = \"%s\"," % _c_ident(h["name"]))
        w("\t\t.broadcast_id = 0x%06xu," % h["broadcast_id"])
        w("\t\t.timestamp = 0x%08xu," % h["timestamp"])
        w("\t\t.counter = 0x%02xu," % h["counter"])
        w("\t\t.bis_index = %du," % h["bis_index"])
        w("\t\t.window_index = %du," % h["window_index"])
        _c_field(out, "salt", h["salt"])
        w("\t\t.audio = %s," % audio_ref)
        w("\t\t.audio_len = %du," % len(h["audio"]))
        w("\t\t.sdu_len = %du," % h["sdu_len"])
        _c_field(out, "hash", h["hash"])
        w("\t},")
    w("};")
    w("#define XV2_HASH_COUNT %d" % len(vec["hash"]))
    w("")

    w("XV2_MAYBE_UNUSED static const struct xv2_guard xv2_guard_vectors[] = {")
    for g, audio_ref in zip(vec["guard"], refs["guard"]):
        w("\t{")
        w("\t\t.name = \"%s\"," % _c_ident(g["name"]))
        _c_field(out, "wrong_salt", g["wrong_salt"])
        _c_field(out, "right_salt", g["right_salt"])
        w("\t\t.audio = %s," % audio_ref)
        w("\t\t.audio_len = %du," % len(g["audio"]))
        _c_field(out, "wrong_hash", g["wrong_hash"])
        _c_field(out, "right_hash", g["right_hash"])
        w("\t},")
    w("};")
    w("#define XV2_GUARD_COUNT %d" % len(vec["guard"]))
    w("")


def _render_v2_ad_tables(out, vec, refs):
    """The payload, bad AD and PA tables of the version 2 header."""
    w = out.append
    w("XV2_MAYBE_UNUSED static const struct xv2_payload xv2_payload_vectors[] = {")
    for p, (sdus_ref, hashes_ref, ad_ref) in zip(vec["payload"], refs["payload"]):
        w("\t{")
        w("\t\t.name = \"%s\"," % _c_ident(p["name"]))
        w("\t\t.num_bis = %du," % p["num_bis"])
        w("\t\t.windows_per_bis = %du," % p["windows_per_bis"])
        w("\t\t.broadcast_id = 0x%06xu," % p["broadcast_id"])
        w("\t\t.timestamp = 0x%08xu," % p["timestamp"])
        w("\t\t.counter = 0x%02xu," % p["counter"])
        w("\t\t.lag_field = 0x%04xu," % p["lag_field"])
        w("\t\t.sdu_len = %du," % p["sdu_len"])
        w("\t\t.sdus = %s," % sdus_ref)
        w("\t\t.hashes = %s," % hashes_ref)
        w("\t\t.ad = %s," % ad_ref)
        w("\t\t.ad_len = %du," % len(p["ad"]))
        _c_field(out, "signature", p["signature"])
        w("\t},")
    w("};")
    w("#define XV2_PAYLOAD_COUNT %d" % len(vec["payload"]))
    w("")

    w("XV2_MAYBE_UNUSED static const struct xv2_bad_ad xv2_bad_ad_vectors[] = {")
    for b, ad_ref in zip(vec["bad_ad"], refs["bad_ad"]):
        w("\t{ \"%s\", %s, %du, 0x%06xu, \"%s\" }," % (
            _c_ident(b["name"]), ad_ref, len(b["ad"]), b["expected_broadcast_id"],
            _c_ident(b["expect"])))
    w("};")
    w("#define XV2_BAD_AD_COUNT %d" % len(vec["bad_ad"]))
    w("")

    w("XV2_MAYBE_UNUSED static const struct xv2_pa xv2_pa_vectors[] = {")
    for p, pa_ref in zip(vec["pa"], refs["pa"]):
        w("\t{ \"%s\", %s, %du, %d, \"%s\" }," % (
            _c_ident(p["name"]), pa_ref, len(p["pa"]), p["ad_offset"], _c_ident(p["expect"])))
    w("};")
    w("#define XV2_PA_COUNT %d" % len(vec["pa"]))
    w("")


def _render_v2_stream_tables(out, vec):
    """The replay and stamping tables of the version 2 header."""
    w = out.append
    w("XV2_MAYBE_UNUSED static const struct xv2_replay xv2_replay_vectors[] = {")
    for r in vec["replay"]:
        w("\t{ \"%s\", 0x%08xu, 0x%02xu, 0x%08xu, 0x%02xu, \"%s\", %du }," % (
            _c_ident(r["name"]), r["stored_timestamp"], r["stored_counter"], r["timestamp"],
            r["counter"], _c_ident(r["expect"]), r["advance"]))
    w("};")
    w("#define XV2_REPLAY_COUNT %d" % len(vec["replay"]))
    w("")

    for i, s in enumerate(vec["stamp"]):
        w("/* stamping sequence %s: { clock, timestamp, counter } */" % s["name"])
        w("XV2_MAYBE_UNUSED static const struct xv2_stamp_step xv2_stamp_%d_steps[%d] = {" % (
            i, len(s["steps"])))
        for step in s["steps"]:
            w("\t{ 0x%08xu, 0x%08xu, 0x%02xu }," % (
                step["clock"], step["timestamp"], step["counter"]))
        w("};")
        w("")
    w("XV2_MAYBE_UNUSED static const struct xv2_stamp xv2_stamp_vectors[] = {")
    for i, s in enumerate(vec["stamp"]):
        w("\t{ \"%s\", 0x%02xu, xv2_stamp_%d_steps, %du }," % (
            _c_ident(s["name"]), s["start_counter"], i, len(s["steps"])))
    w("};")
    w("#define XV2_STAMP_COUNT %d" % len(vec["stamp"]))
    w("")


def render_v2_header(vec):
    """The version 2 vectors as a C header; every identifier in it starts with xv2_ or XV2_."""
    out = [_C_LICENSE + _C_V2_PREAMBLE]
    w = out.append
    w("/* The ABISA test key pair, for interoperability in test builds:")
    w(" * the seed is the ASCII text \"%s\". */" % vec["test_seed_ascii"])
    for name in ("test_seed", "test_public_key"):
        w("XV2_MAYBE_UNUSED static const uint8_t xv2_%s[32] = {" % name)
        out.extend(_c_lines(vec[name], "\t", 16))
        w("};")
        w("")
    w("/* Target for zero-length messages and PA data, so that no pointer is NULL. */")
    w("XV2_MAYBE_UNUSED static const uint8_t xv2_empty[1] = { 0x00 };")
    w("")

    # The octet arrays first (each distinct one once), then the tables that point at them.
    pool = _ArrayPool(out, "xv2_empty", "XV2_MAYBE_UNUSED")
    refs = {
        "sha256": [pool.ref("xv2_sha256_msg_%d" % i, s["msg"], s["name"] + " message")
                   for i, s in enumerate(vec["sha256"])],
        "hash": [pool.ref("xv2_hash_%d_audio" % i, h["audio"], "hash " + h["name"] + " audio")
                 for i, h in enumerate(vec["hash"])],
        "guard": [pool.ref("xv2_guard_%d_audio" % i, g["audio"], "guard " + g["name"] + " audio")
                  for i, g in enumerate(vec["guard"])],
        "payload": [
            (pool.ref("xv2_payload_%d_sdus" % i, b"".join(p["sdus"]), p["name"] + " SDUs"),
             pool.ref("xv2_payload_%d_hashes" % i, b"".join(p["hashes"]), p["name"] + " hashes"),
             pool.ref("xv2_payload_%d_ad" % i, p["ad"], p["name"] + " AD"))
            for i, p in enumerate(vec["payload"])],
        "bad_ad": [pool.ref("xv2_bad_ad_%d" % i, b["ad"], "bad AD " + b["name"])
                   for i, b in enumerate(vec["bad_ad"])],
        "pa": [pool.ref("xv2_pa_%d" % i, p["pa"], "PA data " + p["name"])
               for i, p in enumerate(vec["pa"])],
    }
    _render_v2_hash_tables(out, vec, refs)
    _render_v2_ad_tables(out, vec, refs)
    _render_v2_stream_tables(out, vec)
    w("#endif /* ABISA_V2_VECTORS_H */")
    return "\n".join(out) + "\n"


def write_vectors(out_dir):
    """Generate both vector sets and write the 4 files. Returns (v1 set, v2 set, paths)."""
    vec, vec2 = make_vectors(), make_v2_vectors()
    os.makedirs(out_dir, exist_ok=True)
    paths = []
    for name, text in ((JSON_NAME, render_json(vec)), (HEADER_NAME, render_header(vec)),
                       (V2_JSON_NAME, render_json(vec2)),
                       (V2_HEADER_NAME, render_v2_header(vec2))):
        path = os.path.join(out_dir, name)
        with open(path, "w", encoding="ascii", newline="\n") as fh:
            fh.write(text)
        paths.append(path)
    return vec, vec2, paths


# ---------------------------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------------------------

class _Results:
    def __init__(self):
        self.passed = 0
        self.failed = 0

    def check(self, ok, what):
        print("%s %s" % ("PASS" if ok else "FAIL", what))
        if ok:
            self.passed += 1
        else:
            self.failed += 1
        return ok

    def run(self, what, fn):
        try:
            ok = fn()
        except Exception as exc:   # report and continue with the other checks
            print("FAIL %s: %s: %s" % (what, type(exc).__name__, exc))
            self.failed += 1
            return False
        return self.check(ok, what)


def _check_payload(p):
    """A payload vector is consistent: sizes, field octets, hashes and signature."""
    b, n, ad = p["num_bis"], p["hashes_per_bis"], p["ad"]
    if len(ad) != ad_size(b, n) or ad[0] != len(ad) - 1:
        return False
    if len(p["sdus"]) != b * n * FRAMES_PER_WINDOW or any(len(s) != p["sdu_len"]
                                                          for s in p["sdus"]):
        return False
    # Field octets, written out by hand rather than through the encoder.
    expect_hdr = bytes([ad[0], 0xFF, COMPANY_ID_ABISA & 0xFF, COMPANY_ID_ABISA >> 8, 0x01,
                        p["broadcast_id"] & 0xFF, (p["broadcast_id"] >> 8) & 0xFF,
                        p["broadcast_id"] >> 16,
                        p["timestamp"] & 0xFF, (p["timestamp"] >> 8) & 0xFF,
                        (p["timestamp"] >> 16) & 0xFF, p["timestamp"] >> 24,
                        p["counter"] & 0xFF, p["counter"] >> 8,
                        p["lag_field"] & 0xFF, p["lag_field"] >> 8, b, n])
    if ad[:OFF_HASHES] != expect_hdr:
        return False
    hashes = compute_hashes(p["sdus"], b, n)
    if hashes != list(p["hashes"]) or ad[OFF_HASHES:len(ad) - SIG_LEN] != b"".join(hashes):
        return False
    if ad[-SIG_LEN:] != p["signature"] or ad[SIGNED_START:-SIG_LEN] != p["signed_region"]:
        return False
    if not ed25519_verify(TEST_PUBLIC_KEY, ad[SIGNED_START:-SIG_LEN], ad[-SIG_LEN:]):
        return False
    rebuilt = build_ad(TEST_SEED, p["broadcast_id"], p["timestamp"], p["counter"],
                       p["lag_field"], b, n, hashes)
    res = verify_ad(ad, TEST_PUBLIC_KEY, p["broadcast_id"], p["sdus"])
    f = res["fields"]
    parsed = (f["version"], f["broadcast_id"], f["timestamp"], f["counter"], f["reserved"],
              f["lag_field"], f["num_bis"], f["hashes_per_bis"], f["hashes"])
    return (rebuilt == ad and res["classification"] == OK and res["signature_ok"] is True
            and res["hash_results"] == [True] * (b * n)
            and parsed == (1, p["broadcast_id"], p["timestamp"], p["counter"], None,
                           p["lag_field"], b, n, hashes))


def _vectors_from_json(text):
    """Turn the JSON form back into the in-memory form (hex strings to bytes)."""
    doc = json.loads(text)
    unhex = bytes.fromhex
    for p in doc["payload"]:
        p["sdus"] = [unhex(s) for s in p["sdus"]]
        p["hashes"] = [unhex(h) for h in p["hashes"]]
        for k in ("signed_region", "signature", "ad"):
            p[k] = unhex(p[k])
    for b in doc["bad_ad"]:
        b["ad"] = unhex(b["ad"])
    for p in doc["pa"]:
        p["pa"] = unhex(p["pa"])
    for c in doc["cmac"]:
        for k in ("key", "msg", "mac"):
            c[k] = unhex(c[k])
    for e in doc["ed25519"]:
        for k in ("secret", "public_key", "msg", "sig"):
            e[k] = unhex(e[k])
    doc["test_seed"] = unhex(doc["test_seed"])
    doc["test_public_key"] = unhex(doc["test_public_key"])
    return doc


def _check_vector_set(res, vec, label):
    """Every vector in vec checks out; one result line per vector."""
    for c in vec["cmac"]:
        res.run("%s cmac %s" % (label, c["name"]),
                lambda c=c: aes_cmac(c["key"], c["msg"]) == c["mac"])
    for e in vec["ed25519"]:
        res.run("%s ed25519 %s" % (label, e["name"]),
                lambda e=e: (ed25519_public_key(e["secret"]) == e["public_key"]
                             and ed25519_sign(e["secret"], e["msg"]) == e["sig"]
                             and ed25519_verify(e["public_key"], e["msg"], e["sig"])))
    res.run("%s test key" % label,
            lambda: (vec["test_seed"] == TEST_SEED
                     and ed25519_public_key(vec["test_seed"]) == vec["test_public_key"]))
    for p in vec["payload"]:
        res.run("%s payload %s (B=%d N=%d, %d-octet SDUs, AD %d octets)" % (
            label, p["name"], p["num_bis"], p["hashes_per_bis"], p["sdu_len"], len(p["ad"])),
            lambda p=p: _check_payload(p))
    for b in vec["bad_ad"]:
        got = classify_ad(b["ad"], b["expected_broadcast_id"], TEST_PUBLIC_KEY)
        res.check(got[0] == b["expect"] and len(b["ad"]) == b["ad_len"],
                  "%s bad_ad %s -> %s (%s)" % (label, b["name"], got[0], got[1]))
    for p in vec["pa"]:
        got = find_abisa_ad(p["pa"], None, TEST_PUBLIC_KEY)
        res.check(got[0] == p["expect"] and got[1] == p["ad_offset"] and
                  len(p["pa"]) == p["pa_len"],
                  "%s pa %s -> %s at %d (%s)" % (label, p["name"], got[0], got[1], got[2]))


def _v2_hashes_by_hand(p):
    """Each hash of a version 2 payload vector, redone with literal offsets and no model code.

    The salt is octets 5-12 of the AD, then the 1-based BIS index and the window index; the
    hash is at octet 18 + 8 * (N * (BIS_index - 1) + window) of the AD.
    """
    n, ad = p["windows_per_bis"], p["ad"]
    for bis_index in range(1, p["num_bis"] + 1):
        for window in range(n):
            k = n * (bis_index - 1) + window
            data = ad[5:13] + bytes([bis_index, window]) + b"".join(p["sdus"][10 * k:10 * k + 10])
            digest = hashlib.sha256(data).digest()
            if (sha256_ref(data) != digest or p["hashes"][k] != digest[:8]
                    or ad[18 + 8 * k:26 + 8 * k] != digest[:8]):
                return False
    return True


def _check_v2_payload(p):
    """A version 2 payload vector is consistent: sizes, field octets, hashes and signature."""
    b, n, ad = p["num_bis"], p["windows_per_bis"], p["ad"]
    bid, ts, lag = p["broadcast_id"], p["timestamp"], p["lag_field"]
    if (len(ad) != 82 + 8 * b * n or ad[0] != len(ad) - 1 or p["ad_len"] != len(ad)
            or len(p["sdus"]) != b * n * 10 or any(len(s) != p["sdu_len"] for s in p["sdus"])):
        return False
    # Field octets, written out by hand rather than through the encoder.
    expect_hdr = bytes([ad[0], 0xFF, COMPANY_ID_ABISA & 0xFF, COMPANY_ID_ABISA >> 8, 0x02,
                        bid & 0xFF, (bid >> 8) & 0xFF, bid >> 16,
                        ts & 0xFF, (ts >> 8) & 0xFF, (ts >> 16) & 0xFF, ts >> 24,
                        p["counter"], 0x00, lag & 0xFF, lag >> 8, b, n])
    if ad[:OFF_HASHES] != expect_hdr or not _v2_hashes_by_hand(p):
        return False
    hashes = v2_compute_hashes(p["sdus"], b, n, bid, ts, p["counter"])
    if (hashes != list(p["hashes"]) or ad[-SIG_LEN:] != p["signature"]
            or ad[SIGNED_START:-SIG_LEN] != p["signed_region"]
            or not ed25519_verify(TEST_PUBLIC_KEY, ad[SIGNED_START:-SIG_LEN], ad[-SIG_LEN:])):
        return False
    rebuilt = v2_build_ad(TEST_SEED, bid, ts, p["counter"], lag, b, n, hashes)
    res = verify_ad(ad, TEST_PUBLIC_KEY, bid, p["sdus"])
    f = res["fields"]
    parsed = (f["version"], f["broadcast_id"], f["timestamp"], f["counter"], f["reserved"],
              f["lag_field"], f["num_bis"], f["hashes_per_bis"], f["hashes"])
    return (rebuilt == ad and res["classification"] == OK and res["signature_ok"] is True
            and res["hash_results"] == [True] * (b * n)
            and parsed == (2, bid, ts, p["counter"], 0x00, lag, b, n, hashes))


def _check_v2_hash(h):
    """A version 2 hash vector: the salt from its fields, the hash from the salt and the audio."""
    fields = (h["broadcast_id"], h["timestamp"], h["counter"], h["bis_index"], h["window_index"])
    audio, sdu_len = h["audio"], h["sdu_len"]
    sdus = [audio[i:i + sdu_len] for i in range(0, len(audio), sdu_len)]
    data = h["salt"] + audio
    return (len(audio) == h["audio_len"] == 10 * sdu_len and len(h["salt"]) == 10
            and v2_salt(*fields) == h["salt"]
            and hashlib.sha256(data).digest()[:8] == h["hash"]
            and sha256_ref(data)[:8] == h["hash"]
            and v2_window_hash(sdus, *fields) == h["hash"])


def _check_v2_guard(g):
    """A guard vector: the wrong salt is a byte-order variant, and its hash is not the hash."""
    right = v2_salt(g["broadcast_id"], g["timestamp"], g["counter"], g["bis_index"],
                    g["window_index"])
    wrong = g["wrong_salt"]
    return (g["right_salt"] == right and wrong != right and len(wrong) == 10
            and wrong[0:3] in (right[0:3], right[0:3][::-1])
            and wrong[3:7] in (right[3:7], right[3:7][::-1]) and wrong[7:] == right[7:]
            and len(g["audio"]) == g["audio_len"]
            and v2_hash(wrong, g["audio"]) == g["wrong_hash"]
            and v2_hash(right, g["audio"]) == g["right_hash"]
            and g["wrong_hash"] != g["right_hash"])


def _check_v2_stamp(s):
    """A stamping vector: the rule gives its steps; step 0 has the start counter and the clock."""
    steps = s["steps"]
    stamps = v2_stamp_sequence(s["start_counter"], [step["clock"] for step in steps])
    return (len(steps) == s["num_steps"] > 0 and steps[0]["counter"] == s["start_counter"]
            and steps[0]["timestamp"] == steps[0]["clock"]
            and stamps == [(step["timestamp"], step["counter"]) for step in steps])


def _v2_vectors_from_json(text):
    """Turn the version 2 JSON form back into the in-memory form (hex strings to bytes)."""
    doc = json.loads(text)
    unhex = bytes.fromhex
    hex_fields = {"sha256": ("msg", "digest"), "hash": ("salt", "audio", "hash"),
                  "guard": ("wrong_salt", "right_salt", "audio", "wrong_hash", "right_hash"),
                  "payload": ("signed_region", "signature", "ad"), "bad_ad": ("ad",),
                  "pa": ("pa",)}
    for group, keys in hex_fields.items():
        for v in doc[group]:
            for k in keys:
                v[k] = unhex(v[k])
    for p in doc["payload"]:
        p["sdus"] = [unhex(s) for s in p["sdus"]]
        p["hashes"] = [unhex(h) for h in p["hashes"]]
    doc["test_seed"] = unhex(doc["test_seed"])
    doc["test_public_key"] = unhex(doc["test_public_key"])
    return doc


def _check_v2_vector_set(res, vec, label):
    """Every version 2 vector in vec checks out; one result line per vector."""
    for s in vec["sha256"]:
        res.run("%s sha256 %s (len %d)" % (label, s["name"], len(s["msg"])),
                lambda s=s: (sha256_ref(s["msg"]) == s["digest"]
                             and sha256(s["msg"]) == s["digest"]))
    for h in vec["hash"]:
        res.run("%s hash %s (salt %s, %d-octet SDUs) -> %s" % (
            label, h["name"], h["salt"].hex(" "), h["sdu_len"], h["hash"].hex(" ")),
            lambda h=h: _check_v2_hash(h))
    for g in vec["guard"]:
        res.run("%s guard %s: wrong salt %s -> %s, not the hash %s" % (
            label, g["name"], g["wrong_salt"].hex(" "), g["wrong_hash"].hex(" "),
            g["right_hash"].hex(" ")), lambda g=g: _check_v2_guard(g))
    res.run("%s test key" % label,
            lambda: (vec["test_seed"] == TEST_SEED
                     and ed25519_public_key(vec["test_seed"]) == vec["test_public_key"]))
    for p in vec["payload"]:
        res.run("%s payload %s (B=%d N=%d, %d-octet SDUs, AD %d octets)" % (
            label, p["name"], p["num_bis"], p["windows_per_bis"], p["sdu_len"], len(p["ad"])),
            lambda p=p: _check_v2_payload(p))
    for b in vec["bad_ad"]:
        got = classify_ad(b["ad"], b["expected_broadcast_id"], TEST_PUBLIC_KEY)
        res.check(got[0] == b["expect"] and len(b["ad"]) == b["ad_len"],
                  "%s bad_ad %s -> %s (%s)" % (label, b["name"], got[0], got[1]))
    for p in vec["pa"]:
        got = find_abisa_ad(p["pa"], None, TEST_PUBLIC_KEY)
        res.check(got[0] == p["expect"] and got[1] == p["ad_offset"] and
                  len(p["pa"]) == p["pa_len"],
                  "%s pa %s -> %s at %d (%s)" % (label, p["name"], got[0], got[1], got[2]))
    for r in vec["replay"]:
        got = v2_replay_decision(r["stored_timestamp"], r["stored_counter"], r["timestamp"],
                                 r["counter"])
        res.check(got == (r["expect"], r["advance"]),
                  "%s replay %s: (0x%08x, 0x%02x) after (0x%08x, 0x%02x) -> %s, advance %d" % (
                      label, r["name"], r["timestamp"], r["counter"], r["stored_timestamp"],
                      r["stored_counter"], got[0], got[1]))
    for s in vec["stamp"]:
        res.run("%s stamp %s (%d payloads from counter 0x%02x)" % (
            label, s["name"], len(s["steps"]), s["start_counter"]),
            lambda s=s: _check_v2_stamp(s))


def _selftest_sha256(res):
    """FIPS 180-4: the constant tables, NIST's known answers, and reference against library."""
    res.run("sha256 constants: K and H(0) are the roots of the first 64 primes (FIPS 180-4"
            " 4.2.2, 5.3.3)",
            lambda: sha256_constants_from_primes() == (_SHA256_K, _SHA256_H0))
    for name, msg, digest in SHA256_TESTS:
        res.run("%s (len %d): reference and library SHA-256" % (name, len(msg)),
                lambda msg=msg, digest=digest: (sha256_ref(msg) == digest
                                                and hashlib.sha256(msg).digest() == digest
                                                and sha256(msg) == digest))
    lengths = list(range(201)) + [410]
    res.run("sha256: reference and library agree for every message length 0..200, and for 410",
            lambda: all(sha256_ref(msg) == hashlib.sha256(msg).digest()
                        for msg in (det_bytes("selftest/sha256", n, V2_DET_PREFIX)
                                    for n in lengths)))


def _selftest_v2_spec(res):
    """The reference values of the version 2 specification, each as its own named check."""
    bid, ts, counter = V2_SPEC_BROADCAST_ID, V2_SPEC_TIMESTAMP, V2_SPEC_COUNTER
    res.run("v2 salt layout: Broadcast ID 0x030201, timestamp 0x07060504, counter 8, BIS_index"
            " 9, Window_index 10 give 01 02 03 04 05 06 07 08 09 0a",
            lambda: v2_salt(0x030201, 0x07060504, 8, 9, 10) == bytes(range(1, 11)))
    for (name, bis_index, window_index, salt, audio, want), what in zip(
            V2_SPEC_VECTORS, ("Vec 1 (Win 0), 400 x 0x00", "Vec 2 (Win 1), 400-octet ramp")):
        def vec_ok(fields=(bid, ts, counter, bis_index, window_index), salt=salt, audio=audio,
                   want=want):
            sdus = [audio[i:i + 40] for i in range(0, 400, 40)]
            return (len(audio) == 400 and v2_salt(*fields) == salt
                    and hashlib.sha256(salt + audio).digest()[:8] == want
                    and sha256_ref(salt + audio)[:8] == want
                    and v2_window_hash(sdus, *fields) == want)
        res.run("v2 spec %s: salt %s -> hash %s (%s)" % (
            what, salt.hex(" "), want.hex(" "), name), vec_ok)
    zeros, le_salt = V2_SPEC_AUDIO_ZEROS, V2_SPEC_VECTORS[0][3]
    be_salt = bid.to_bytes(3, "big") + ts.to_bytes(4, "big") + bytes([counter, 1, 0])
    res.run("v2 spec byte-order guard: the big-endian salt %s + 400 x 0x00 gives %s" % (
        V2_SPEC_GUARD_SALT.hex(" "), V2_SPEC_GUARD_HASH.hex(" ")),
        lambda: (be_salt == V2_SPEC_GUARD_SALT
                 and hashlib.sha256(be_salt + zeros).digest()[:8] == V2_SPEC_GUARD_HASH
                 and sha256_ref(be_salt + zeros)[:8] == V2_SPEC_GUARD_HASH))
    res.run("v2 spec byte-order guard: the little-endian salt %s does NOT give %s" % (
        le_salt.hex(" "), V2_SPEC_GUARD_HASH.hex(" ")),
        lambda: (v2_salt(bid, ts, counter, 1, 0) == le_salt != V2_SPEC_GUARD_SALT
                 and v2_hash(le_salt, zeros) != V2_SPEC_GUARD_HASH
                 and v2_window_hash([bytes(40)] * 10, bid, ts, counter, 1, 0)
                 != V2_SPEC_GUARD_HASH))


def _stamps_consistent(stamps):
    """Stamped payloads obey I26, and the receiver's rule I25 agrees with their order.

    Timestamps never go back, counters count up mod 256, at most 127 payloads share a timestamp
    and a counter of 0x00 comes with a larger timestamp than the payload before it. Seen from
    any payload, every later one is accepted with the right advance, every earlier one is a
    replay and the payload itself is a duplicate.
    """
    shared = {}
    for i, (ts, ctr) in enumerate(stamps):
        shared[ts] = shared.get(ts, 0) + 1
        if i:
            last_ts, last_ctr = stamps[i - 1]
            if ts < last_ts or ctr != (last_ctr + 1) % 256 or (ctr == 0 and ts == last_ts):
                return False
    if max(shared.values()) > 127:
        return False
    for i, stored in enumerate(stamps):
        for j, incoming in enumerate(stamps):
            if j < i:
                want = (V2_REPLAY, 0)
            elif j == i:
                want = (V2_DUPLICATE, 0)
            else:
                want = (V2_ACCEPT, (j - i - 1) % 256 + 1)
            if v2_replay_decision(*stored, *incoming) != want:
                return False
    return True


def _v2_stamps_by_hand():
    """The stamps of the 6 stamping vectors, worked out by hand from I26 (not by the model)."""
    t0 = V2_SPEC_TIMESTAMP
    return {
        "steady_5_per_second_wrap":
            [(t0 + (4 if 16 <= i < 25 else i // 5), (0xF0 + i) % 256) for i in range(40)],
        "steady_5_per_second_wrap_on_second":
            [(t0 + i // 5, (0xFB + i) % 256) for i in range(15)],
        "stuck_clock_300":
            [(t0 + (0 if i < 127 else 1 if i < 254 else 2 if i < 256 else 3), i % 256)
             for i in range(300)],
        "clock_jumps_backwards":
            [(t0 + d, 0x10 + i) for i, d in enumerate((0, 0, 5, 5, 5, 5, 5, 5, 6, 6, 6, 7))],
        "start_counter_fe":
            [(t0, 0xFE), (t0, 0xFF), (t0 + 1, 0x00), (t0 + 1, 0x01), (t0 + 1, 0x02),
             (t0 + 1, 0x03), (t0 + 2, 0x04)],
        "start_counter_ff_near_uint32_max":
            [(0xFFFFFFFE, 0xFF), (0xFFFFFFFF, 0x00), (0xFFFFFFFF, 0x01)],
    }


def _selftest_v2_stream_rules(res):
    """The replay decision and the stamping rule: their shape, and each against the other."""
    def replay_shape():
        for cs in range(256):
            same = [v2_replay_decision(7, cs, 7, (cs + d) % 256) for d in range(256)]
            newer = [v2_replay_decision(7, cs, 8, (cs + d) % 256) for d in range(256)]
            older = [v2_replay_decision(7, cs, 6, (cs + d) % 256) for d in range(256)]
            if (same != ([(V2_DUPLICATE, 0)] + [(V2_ACCEPT, d) for d in range(1, 128)]
                         + [(V2_REPLAY, 0)] * 128)
                    or newer != [(V2_ACCEPT, 256)] + [(V2_ACCEPT, d) for d in range(1, 256)]
                    or older != [(V2_REPLAY, 0)] * 256):
                return False
        return True
    res.run("v2 replay decision for every stored and incoming counter: same timestamp 1"
            " duplicate, 127 accepted (advance 1..127), 128 replays; newer timestamp 256"
            " accepted (advance 1..256); older timestamp 256 replays", replay_shape)

    def random_clock():
        clock, clocks = V2_SPEC_TIMESTAMP, []
        for i, octet in enumerate(det_bytes("selftest/stamp_clock", 400, V2_DET_PREFIX)):
            # Mostly stuck, sometimes a tick forward, rarely 3 back; a drop of 1000 at step 100.
            clock += (octet < 40) - 3 * (octet > 250) - 1000 * (i == 100)
            clocks.append(clock)
        stamps = v2_stamp_sequence(0x80, clocks)
        ahead = sum(ts > clock for (ts, _), clock in zip(stamps, clocks))
        return _stamps_consistent(stamps) and ahead > 300 and stamps[-1][0] > stamps[100][0]
    res.run("v2 stamping, 400 payloads on an erratic clock: timestamps never go back, <= 127"
            " payloads per timestamp, a larger timestamp at each counter wrap; under the replay"
            " rule every later payload is accepted and every earlier one is a replay",
            random_clock)


def _selftest_v2_set(res, vec2, v1_ad):
    """Checks on the version 2 vector set as a whole; v1_ad is the v1 set's b1_n4_sdu40 AD."""
    hashes = {h["name"]: h for h in vec2["hash"]}
    payloads = {p["name"]: p for p in vec2["payload"]}
    guard = {g["name"]: g for g in vec2["guard"]}["vec1_salt_big_endian"]
    res.run("v2: vectors vec1_win0_zeros, vec2_win1_ramp and vec1_salt_big_endian carry the"
            " values of the specification",
            lambda: (all((hashes[name]["salt"], hashes[name]["audio"], hashes[name]["hash"])
                         == (salt, audio, want)
                         for name, _, _, salt, audio, want in V2_SPEC_VECTORS)
                     and (guard["wrong_salt"], guard["wrong_hash"], guard["audio"])
                     == (V2_SPEC_GUARD_SALT, V2_SPEC_GUARD_HASH, V2_SPEC_AUDIO_ZEROS)
                     and guard["right_hash"] == V2_SPEC_VECTORS[0][5]))
    res.run("v2: AD sizes 98 (b1_n2_sdu40), 114 (b2_n2_sdu40), 146 (b4_n2_sdu40), 250"
            " (b1_n21_sdu40, b3_n7_sdu40, b21_n1_sdu40)",
            lambda: [payloads[name]["ad_len"] for name in (
                "b1_n2_sdu40", "b2_n2_sdu40", "b4_n2_sdu40", "b1_n21_sdu40", "b3_n7_sdu40",
                "b21_n1_sdu40")] == [98, 114, 146, 250, 250, 250])
    ff, zero = payloads["wrap_ff"], payloads["wrap_00"]
    res.run("v2: the wrap pair wrap_ff, wrap_00 is what the stamping rule gives on a stuck"
            " clock, and wrap_00 is accepted after wrap_ff with advance 1",
            lambda: ((ff["counter"], zero["counter"]) == (0xFF, 0x00)
                     and v2_stamp_sequence(0xFF, [ff["timestamp"]] * 2)
                     == [(ff["timestamp"], 0xFF), (zero["timestamp"], 0x00)]
                     and v2_replay_decision(ff["timestamp"], 0xFF, zero["timestamp"], 0x00)
                     == (V2_ACCEPT, 1)
                     and v2_replay_decision(zero["timestamp"], 0x00, ff["timestamp"], 0xFF)
                     == (V2_REPLAY, 0)))
    by_hand = _v2_stamps_by_hand()
    res.run("v2: the %d stamping vectors match the stamps worked out by hand, and are"
            " consistent with the replay rule" % len(vec2["stamp"]),
            lambda: (sorted(by_hand) == sorted(s["name"] for s in vec2["stamp"])
                     and all([(step["timestamp"], step["counter"]) for step in s["steps"]]
                             == by_hand[s["name"]] and _stamps_consistent(by_hand[s["name"]])
                             for s in vec2["stamp"])))
    ad = payloads["b1_n2_sdu40"]["ad"]
    bad = {b["name"]: b["ad"] for b in vec2["bad_ad"]}
    pa = {p["name"]: p["pa"] for p in vec2["pa"]}
    res.check(len(v1_ad) == len(ad) == 98
              and bad["v1_ad_as_version2"] == _put(v1_ad, 4, 2)
              and bad["v2_ad_as_version1"] == _put(ad, 4, 1)
              and pa["base_abisa_v1_abisa_v2"] == BASE_AD + v1_ad + ad
              and pa["base_abisa_v2_abisa_v1"] == BASE_AD + ad + v1_ad,
              "v2: the cross-version vectors hold the v1 set's b1_n4_sdu40 AD and the v2"
              " b1_n2_sdu40 AD (98 octets each), changed only in octet 4")
    res.run("v2: one bit flipped in any of the %d octets of b1_n2_sdu40 never classifies as ok"
            % len(ad),
            lambda: all(classify_ad(_flip(ad, octet, octet % 8))[0] != OK
                        for octet in range(len(ad))))
    res.check(len(set(CLASSIFICATIONS)) == 10
              and all(b["expect"] in CLASSIFICATIONS for b in vec2["bad_ad"])
              and all(p["expect"] in CLASSIFICATIONS for p in vec2["pa"])
              and all(r["expect"] in V2_REPLAY_DECISIONS for r in vec2["replay"]),
              "v2: every expected classification is one of the 10 strings, every replay"
              " decision one of the 3")
    names = [v["name"] for group in ("sha256", "hash", "guard", "payload", "bad_ad", "pa",
                                     "replay", "stamp") for v in vec2[group]]
    res.check(len(set(names)) == len(names), "v2: vector names are unique")


def _selftest_files(res, vector_dir, texts):
    """The vector files match a fresh generation, and the JSON files re-verify from disk."""
    for name, text in texts.items():
        path = os.path.join(vector_dir, name)
        if not os.path.exists(path):
            print("SKIP %s: not found (run gen)" % path)
            continue
        with open(path, encoding="ascii", newline="\n") as fh:
            res.check(fh.read() == text, "%s matches a fresh generation" % path)
    for name, from_json, check, label in (
            (JSON_NAME, _vectors_from_json, _check_vector_set, "file v1"),
            (V2_JSON_NAME, _v2_vectors_from_json, _check_v2_vector_set, "file v2")):
        path = os.path.join(vector_dir, name)
        if os.path.exists(path):
            with open(path, encoding="ascii") as fh:
                check(res, from_json(fh.read()), label)


def selftest(vector_dir=DEFAULT_VECTOR_DIR):
    """Run every check, one PASS or FAIL line each. Returns the exit status (0: all passed)."""
    res = _Results()
    # RFC 4493.
    res.run("rfc4493 subkeys AES-128(K, 0), K1, K2",
            lambda: cmac_subkeys(RFC4493_KEY) == RFC4493_SUBKEYS)
    for name, msg, mac in RFC4493_EXAMPLES:
        res.run("%s (len %d): reference and library CMAC" % (name, len(msg)),
                lambda msg=msg, mac=mac: (aes_cmac_ref(RFC4493_KEY, msg) == mac
                                          and aes_cmac(RFC4493_KEY, msg) == mac))
    # RFC 8032.
    for name, sk, pk, msg, sig in RFC8032_TESTS:
        def ed_ok(sk=sk, pk=pk, msg=msg, sig=sig):
            bad = _flip(sig, 0, 0)
            return (ed25519_ref_public_key(sk) == pk and ed25519_public_key(sk) == pk
                    and ed25519_ref_sign(sk, msg) == sig and ed25519_sign(sk, msg) == sig
                    and ed25519_verify(pk, msg, sig) and not ed25519_verify(pk, msg, bad)
                    and not ed25519_verify(pk, msg + b"\x00", sig))
        res.run("%s (msg len %d): public key, sign, verify; reference and library" % (
            name, len(msg)), ed_ok)
    # FIPS 180-4.
    _selftest_sha256(res)
    # The ABISA test key.
    res.run("ABISA test key: seed %r is 32 ASCII octets and derives %s" % (
        TEST_SEED.decode("ascii"), TEST_PUBLIC_KEY.hex()),
        lambda: (len(TEST_SEED) == 32 and TEST_SEED.isascii()
                 and ed25519_ref_public_key(TEST_SEED) == TEST_PUBLIC_KEY
                 and ed25519_public_key(TEST_SEED) == TEST_PUBLIC_KEY))
    # Format constants.
    res.check(ad_size(1, 4) == 98 and MAX_HASHES == 43 and ad_size(1, 43) == 254
              and ad_size(1, 44) > 256, "v1 sizes: 98 octets for B=1 N=4, B*N <= 43 (254 octets)")
    res.check(ad_size(1, 2, 2) == 98 and ad_size(2, 2, 2) == 114 and ad_size(4, 2, 2) == 146
              and V2_MAX_HASHES == 21 and ad_size(1, 21, 2) == 250 and ad_size(1, 22, 2) > 256
              and all(ad_size(1, k, 2) == ad_size(1, 2 * k) for k in range(1, 22)),
              "v2 sizes: 98, 114, 146 octets for B=1, 2, 4 with N=2; B*N <= 21 (250 octets);"
              " every v2 size is a v1 size")
    # Version 2: the reference values of the specification, then the stream-level rules.
    _selftest_v2_spec(res)
    _selftest_v2_stream_rules(res)
    # Vectors, in memory.
    vec, vec2 = make_vectors(), make_v2_vectors()
    _check_vector_set(res, vec, "gen v1")
    res.check(all(b["expect"] in V1_CLASSIFICATIONS for b in vec["bad_ad"])
              and all(p["expect"] in V1_CLASSIFICATIONS for p in vec["pa"]),
              "v1: every expected classification is one of the 9 strings")
    names = ([p["name"] for p in vec["payload"]] + [b["name"] for b in vec["bad_ad"]]
             + [p["name"] for p in vec["pa"]])
    res.check(len(set(names)) == len(names), "v1: vector names are unique")
    _check_v2_vector_set(res, vec2, "gen v2")
    _selftest_v2_set(res, vec2, {p["name"]: p["ad"] for p in vec["payload"]}["b1_n4_sdu40"])
    # Determinism.
    texts = {JSON_NAME: render_json(vec), HEADER_NAME: render_header(vec),
             V2_JSON_NAME: render_json(vec2), V2_HEADER_NAME: render_v2_header(vec2)}
    again, again2 = make_vectors(), make_v2_vectors()
    res.check(render_json(again) == texts[JSON_NAME]
              and render_header(again) == texts[HEADER_NAME],
              "v1 generation is deterministic (two runs, identical output)")
    res.check(render_json(again2) == texts[V2_JSON_NAME]
              and render_v2_header(again2) == texts[V2_HEADER_NAME],
              "v2 generation is deterministic (two runs, identical output)")
    res.check(all(len(line) <= 100 and line == line.rstrip()
                  for name in (HEADER_NAME, V2_HEADER_NAME) for line in texts[name].split("\n")),
              "generated headers: no line over 100 characters, no trailing whitespace")
    # The files on disk.
    _selftest_files(res, vector_dir, texts)
    print("selftest: %d passed, %d failed" % (res.passed, res.failed))
    return 0 if res.failed == 0 else 1


# ---------------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------------

def parse_hex(text):
    text = text.strip()
    if text[:2].lower() == "0x":
        text = text[2:]
    return bytes.fromhex(re.sub(r"[\s:,\-]", "", text))


def _fmt(value, width):
    return "absent" if value is None else "%d (0x%0*x)" % (value, width, value)


def _fmt_hex(value, width):
    return "absent" if value is None else "0x%0*x" % (width, value)


def _print_hashes(f, hash_results):
    """The hash lines of an AD report; a version 2 hash is shown with its salt."""
    n = f["hashes_per_bis"]
    for i, h in enumerate(f["hashes"]):
        line = "  hash bis %d window %-2d: %s" % (i // n, i % n, h.hex())
        if f["version"] == PAYLOAD_VERSION_2:
            line += "  salt %s" % v2_salt(f["broadcast_id"], f["timestamp"], f["counter"],
                                          i // n + 1, i % n).hex()
        if hash_results is not None:
            line += "  %s" % ("match" if hash_results[i] else "MISMATCH")
        print(line)


def print_ad_report(ad, res, public_key):
    """Print the fields of an AD of either version, its signature result and classification."""
    f = res["fields"]
    is_v2 = f["version"] == PAYLOAD_VERSION_2
    print("AD (%d octets): %s" % (len(ad), ad.hex()))
    print("  length octet   : %s" % ("absent" if f["length_octet"] is None else
                                     "%d (AD of %d octets, buffer %d)" % (
                                         f["length_octet"], f["length_octet"] + 1, len(ad))))
    print("  AD type        : %s" % _fmt_hex(f["ad_type"], 2))
    print("  company ID     : %s" % _fmt_hex(f["company_id"], 4))
    print("  version        : %s" % ("absent" if f["version"] is None else f["version"]))
    if f["version"] is not None and f["version"] not in SUPPORTED_VERSIONS:
        print("  (unsupported version: the fields below are read with the version 1 layout)")
    print("  Broadcast ID   : %s" % _fmt_hex(f["broadcast_id"], 6))
    print("  timestamp      : %s" % _fmt(f["timestamp"], 8))
    print("  counter        : %s" % _fmt(f["counter"], 2 if is_v2 else 4))
    if is_v2:
        print("  reserved       : %s%s" % (_fmt_hex(f["reserved"], 2),
                                           " (must be 0x00)" if f["reserved"] else ""))
    if f["lag_field"] is None:
        print("  lag field      : absent")
    else:
        present, frames = decode_lag(f["lag_field"])
        print("  lag field      : 0x%04x (%s)" % (
            f["lag_field"], "present, %d frames" % frames if present else "not present"))
    print("  B (BISes)      : %s" % ("absent" if f["num_bis"] is None else f["num_bis"]))
    print("  N (hashes/BIS) : %s" % ("absent" if f["hashes_per_bis"] is None else
                                     f["hashes_per_bis"]))
    if f["hashes"] is not None:
        _print_hashes(f, res["hash_results"])
        print("  signed region  : octets 2..%d (%d octets)" % (
            1 + len(f["signed_region"]), len(f["signed_region"])))
        print("  signature      : %s" % f["signature"].hex())
    key_note = " (the ABISA test key)" if bytes(public_key) == TEST_PUBLIC_KEY else ""
    if res["signature_ok"] is None:
        print("signature        : not checked (%s)" % res["classification"])
    else:
        print("signature        : %s with %s%s" % ("valid" if res["signature_ok"] else "INVALID",
                                                   bytes(public_key).hex(), key_note))
    print("classification   : %s (%s)" % (res["classification"], res["detail"]))


def main(argv=None):
    """The command line: selftest, gen, verify-ad and scan-pa. Returns the exit status."""
    ap = argparse.ArgumentParser(
        description="Independent ABISA payload model (versions 1 and 2), cross-check tool and"
                    " vector generator.",
        epilog="See the module docstring for the interpretation choices (I1-I27).",
        allow_abbrev=False)
    sub = ap.add_subparsers(dest="cmd", required=True)
    st = sub.add_parser("selftest", help="known-answer tests and vector checks",
                        allow_abbrev=False)
    st.add_argument("--vector-dir", default=DEFAULT_VECTOR_DIR)
    gen = sub.add_parser("gen", help="write the JSON and C header vector files",
                         allow_abbrev=False)
    gen.add_argument("--out-dir", default=DEFAULT_VECTOR_DIR)
    va = sub.add_parser("verify-ad", help="parse, classify and verify one AD (hex)",
                        allow_abbrev=False)
    va.add_argument("hex")
    va.add_argument("--pubkey", help="trusted Ed25519 public key (hex); default: ABISA test key")
    va.add_argument("--broadcast-id", help="expected Broadcast ID (Python int literal)")
    va.add_argument("--company-id", help="expected Company ID (Python int literal; default 0xFFFF)")
    va.add_argument("--sdus", help="the SDUs concatenated (hex), in vector SDU order: B*N*5 for"
                                   " a version 1 AD, B*N*10 for a version 2 AD")
    va.add_argument("--sdu-len", type=int, help="octets per SDU, with --sdus")
    sp = sub.add_parser("scan-pa", help="find and classify the ABISA AD in PA data (hex)",
                        allow_abbrev=False)
    sp.add_argument("hex")
    sp.add_argument("--pubkey", help="trusted Ed25519 public key (hex); default: ABISA test key")
    sp.add_argument("--broadcast-id", help="expected Broadcast ID (Python int literal)")
    sp.add_argument("--company-id", help="expected Company ID (Python int literal; default 0xFFFF)")
    args = ap.parse_args(argv)

    if args.cmd == "selftest":
        return selftest(args.vector_dir)
    if args.cmd == "gen":
        vec, vec2, paths = write_vectors(args.out_dir)
        for path in paths:
            print("wrote %s" % path)
        print("v1 vectors: %d cmac, %d ed25519, %d payload, %d bad_ad, %d pa" % (
            len(vec["cmac"]), len(vec["ed25519"]), len(vec["payload"]), len(vec["bad_ad"]),
            len(vec["pa"])))
        print("v2 vectors: %s" % ", ".join(
            "%d %s" % (len(vec2[group]), group)
            for group in ("sha256", "hash", "guard", "payload", "bad_ad", "pa", "replay",
                          "stamp")))
        return 0
    public_key = parse_hex(args.pubkey) if args.pubkey else TEST_PUBLIC_KEY
    if len(public_key) != 32:
        ap.error("--pubkey must be 32 octets")
    bid = int(args.broadcast_id, 0) if args.broadcast_id else None
    company_id = int(args.company_id, 0) if args.company_id else COMPANY_ID_ABISA
    data = parse_hex(args.hex)
    if args.cmd == "verify-ad":
        sdus = None
        if args.sdus is not None:
            if args.sdu_len is None or args.sdu_len <= 0:
                ap.error("--sdus needs --sdu-len > 0")
            raw = parse_hex(args.sdus)
            if len(raw) % args.sdu_len:
                ap.error("--sdus is not a whole number of SDUs")
            sdus = [raw[i:i + args.sdu_len] for i in range(0, len(raw), args.sdu_len)]
            f = parse_ad(data)
            frames = _LAYOUT.get(f["version"], _LAYOUT[PAYLOAD_VERSION])[1]
            if f["hashes"] is None or len(sdus) != len(f["hashes"]) * frames:
                ap.error("--sdus must hold B*N*5 SDUs for a well-formed version 1 AD, B*N*10 for"
                         " a well-formed version 2 AD")
        res = verify_ad(data, public_key, bid, sdus, company_id)
        print_ad_report(data, res, public_key)
        return 0 if res["classification"] == OK else 1
    cls, offset, detail = find_abisa_ad(data, bid, public_key, company_id)
    print("PA data (%d octets)" % len(data))
    print("classification   : %s (%s)" % (cls, detail))
    print("AD offset        : %d" % offset)
    if offset >= 0:
        ad = data[offset:offset + 1 + data[offset]]
        print("AD               : %s" % ad.hex())
        if len(ad) > OFF_VERSION and cls != PLACEHOLDER:
            print("AD version       : %d" % ad[OFF_VERSION])
    return 0 if cls == OK else 1


if __name__ == "__main__":
    sys.exit(main())
