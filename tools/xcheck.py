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
"""Independent model of the ABISA payload format, version 1, and its test vectors.

Written from the ABISA version 1 over-the-air payload format specification and the public RFCs
(RFC 4493 AES-CMAC, RFC 8032 Ed25519). It shares no code with the C core. Its job is to catch
misreadings of the format by cross-checking the C code against vectors generated from a second,
independent implementation.

Usage (from the repository root; only the standard library and `cryptography` are needed):

    python3 tools/xcheck.py selftest
    python3 tools/xcheck.py gen [--out-dir DIR]
    python3 tools/xcheck.py verify-ad HEX [--pubkey HEX] [--broadcast-id ID] [--company-id ID]
                                          [--sdus HEX --sdu-len N]
    python3 tools/xcheck.py scan-pa HEX [--pubkey HEX] [--broadcast-id ID] [--company-id ID]

  selftest   Known-answer tests: RFC 4493 examples 1-4 (and its subkeys), RFC 8032 TEST 1-3, and
             the ABISA test key pair (the seed must derive the expected public key). Each runs on
             both
             the `cryptography` library and the reference code in this file. Then it builds and
             checks every vector, checks that generation is deterministic, and checks that the
             vector files in tests/vectors/ match a fresh generation and re-verify from disk.
             Exit status 1 on any failure.
  gen        Writes tests/vectors/abisa_v1_vectors.{json,h} (or into --out-dir). Deterministic:
             a rerun gives byte-identical files.
  verify-ad  Parses one AD structure (hex, starting with its length octet), prints its fields, the
             classification and the signature result. Trusts the ABISA test public key unless
             --pubkey is given. --broadcast-id sets the expected Broadcast ID. With --sdus (the
             B*N*5 SDUs concatenated, in the SDU order below) and --sdu-len, it also checks each
             hash. Exit status 0 only when the classification is "ok".
  scan-pa    Walks PA data (a sequence of AD structures), finds the ABISA or placeholder AD and
             prints its offset and classification. Exit status 0 only for "ok".

Hex arguments may contain spaces, colons, dashes or a 0x prefix. --broadcast-id takes a Python
integer literal (0x123456 or decimal).

Library API: cmac4(), abisa_hash(), compute_hashes(), encode_signed_region(), build_ad(),
build_payload(), parse_ad(), classify_ad(), is_placeholder(), verify_ad(), find_abisa_ad(),
ed25519_public_key(), ed25519_sign(), ed25519_verify(), make_vectors().

Over-the-air AD format as modelled here (offsets within the AD structure):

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

Interpretation choices (I1-I16) where the over-the-air format could be read two ways:

  I1  Length octet. It counts the octets after itself (the Core spec AD structure), so L = 81 + 4BN
      and the AD is 82 + 4BN octets with its length octet (98 for B = 1, N = 4, per
      docs/protocol.md).
      L <= 255, so B*N <= 43; B*N = 43 gives a 254-octet AD.
  I2  Byte order. Every integer field is little-endian: company ID (FF FF for default 0xFFFF),
      Broadcast ID (3 octets, the same order as BAP's Broadcast_ID), timestamp, counter, lag. The
      lag's "bit 15" is the top bit of the 16-bit value, i.e. bit 7 of octet 15.
  I3  Hash octets. A hash is the first 4 octets T[0..3] of the CMAC output in RFC 4493 octet order,
      copied in that order. It is an octet string, not an integer: "little-endian" doesn't apply
      and nothing is byte-swapped.
  I4  Hash input. The 5 SDUs' octets concatenated in transmission order, nothing else (no lengths,
      sequence numbers or time stamps). An SDU may have any length; 40 is typical.
  I5  Hash order. "In BIS order, oldest first within a BIS": hash index = bis*N + window, with
      bis = 0..B-1 in the BIG's BIS order (ascending BIS index) and window = 0..N-1, oldest first.
      Window w of a BIS covers that BIS's frames 5w .. 5w+4 of the payload: windows are
      consecutive and don't overlap. In the vectors, SDU index = ((bis*N) + window)*5 + frame.
  I6  Signed region. Octets 2 through the last hash, inclusive: 16 + 4BN octets, from the company
      ID to the last hash. The length octet and the AD type are not signed. The lag field is
      signed: the specification stamps the lag and signs at write time, so the signature covers the
      stamped value.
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
      complete, and its size one that a v1 payload can have (82 + 4k octets, k = 1..43). An
      assistant can't know the broadcaster's B and N from a zero-filled AD, so it accepts any v1
      size. Placeholder matching runs before I9 so 0xFFFF works as the default company ID. A
      non-placeholder 0xFFFF AD falls through to I9 (unsupported_version if version != 1 when
      company ID is 0xFFFF, or not_abisa when a different company ID is configured).
  I11 Version. A version octet other than 1 gives unsupported_version ("can't verify"). It is
      checked before the v1 length and count rules, because
      another version may have another layout. It is checked after the truncation check, and only
      when the version octet is present.
  I12 Order of the checks on an ABISA AD (the first failure wins):
        1. the AD runs past the end of the buffer          -> malformed_length
        2. no version octet (L < 4)                        -> malformed_length
        3. version != 1                                    -> unsupported_version
        4. no B and N octets (L < 17)                      -> malformed_length
        5. B = 0, N = 0 or B*N > 43                        -> malformed_counts
        6. L + 1 != 82 + 4BN                               -> malformed_length
        7. the signature fails with the trusted key        -> bad_signature
        8. Broadcast ID != expected (if one is given)      -> wrong_broadcast_id
        9.                                                 -> ok
      The counts come before the length rule because B*N > 43 can never have a consistent length
      octet. The signature comes before the Broadcast ID because an unauthenticated Broadcast ID is
      no evidence of another broadcast, while a correctly signed payload with another Broadcast ID
      is (a payload copied from another broadcast).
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
      and trust the ABISA test key.
  I15 No format-level constraint on the timestamp, the counter or the lag frames: any value is
      valid. Replay and jump checks are stream-level. B is not compared with the BASE's BIS count
      here.
  I16 Suggested reporting groups (the vectors fix only the strings): ok; "can't verify" or ignored:
      not_abisa, placeholder, unsupported_version; faults: malformed_length, malformed_counts,
      malformed_duplicate, bad_signature, wrong_broadcast_id.

Vectors whose names start with "interp_" encode one of the choices above where another reading is
defensible; the rest follow from the format rules directly.

Deterministic SDU generator: SDU k (k = ((bis*N) + window)*5 + frame) of payload vector V has the
octets [k*len, (k+1)*len) of the stream
    SHA-256(b"abisa/xcheck/v1/" + label + be32(0)) || SHA-256(b"abisa/xcheck/v1/" + label +
    be32(1)) || ...
where label is b"sdu/" + V (ASCII) and be32 is a 4-octet big-endian counter. Other filler octets use
the same stream with other labels. Nothing depends on random state, time or the environment.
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
# Format constants (ABISA payload format, version 1)
# ---------------------------------------------------------------------------------------------

AD_TYPE_MANUFACTURER_DATA = 0xFF
COMPANY_ID_ABISA = 0xFFFF
COMPANY_ID_PLACEHOLDER = 0xFFFF
PAYLOAD_VERSION = 1

OFF_TYPE = 1
OFF_COMPANY = 2
OFF_VERSION = 4
OFF_BROADCAST_ID = 5
OFF_TIMESTAMP = 8
OFF_COUNTER = 12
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
UNSUPPORTED_VERSION = "unsupported_version"
BAD_SIGNATURE = "bad_signature"
WRONG_BROADCAST_ID = "wrong_broadcast_id"
CLASSIFICATIONS = (OK, NOT_ABISA, PLACEHOLDER, MALFORMED_LENGTH, MALFORMED_COUNTS,
                   MALFORMED_DUPLICATE, UNSUPPORTED_VERSION, BAD_SIGNATURE, WRONG_BROADCAST_ID)

DEFAULT_VECTOR_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "vectors"))
JSON_NAME = "abisa_v1_vectors.json"
HEADER_NAME = "abisa_v1_vectors.h"

# ---------------------------------------------------------------------------------------------
# Known answers, transcribed from the RFC texts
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


class CrossCheckError(Exception):
    """The library and the reference code in this file disagree."""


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
# Payload builder
# ---------------------------------------------------------------------------------------------

def ad_size(num_bis, hashes_per_bis):
    """The size of a v1 AD in octets, its length octet included: 82 + 4*B*N."""
    return FIXED_LEN + HASH_LEN * num_bis * hashes_per_bis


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


def sdu_index(bis, window, frame, hashes_per_bis):
    """The index of an SDU in the flat SDU lists of the vectors."""
    return (bis * hashes_per_bis + window) * FRAMES_PER_WINDOW + frame


def _check_counts(num_bis, hashes_per_bis):
    if not (num_bis >= 1 and hashes_per_bis >= 1 and num_bis * hashes_per_bis <= MAX_HASHES):
        raise ValueError("need B >= 1, N >= 1, B*N <= %d (got B=%d, N=%d)"
                         % (MAX_HASHES, num_bis, hashes_per_bis))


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
# Parser, classifier, verifier
# ---------------------------------------------------------------------------------------------

def parse_ad(ad):
    """Decode the fields of one AD structure without judging it.

    Fields that the AD (cut to L + 1 octets and to the buffer) doesn't reach are None. hashes,
    signed_region and signature are set only when the size matches B and N.
    """
    ad = bytes(ad)
    f = dict.fromkeys(("length_octet", "ad_type", "company_id", "version", "broadcast_id",
                       "timestamp", "counter", "lag_field", "num_bis", "hashes_per_bis",
                       "hashes", "signed_region", "signature"))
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
    f["counter"] = field(OFF_COUNTER, 2)
    f["lag_field"] = field(OFF_LAG, 2)
    f["num_bis"] = field(OFF_NUM_BIS, 1)
    f["hashes_per_bis"] = field(OFF_HASHES_PER_BIS, 1)
    b, n = f["num_bis"], f["hashes_per_bis"]
    if b is not None and n is not None and len(body) == 1 + ad[0] == ad_size(b, n):
        end = OFF_HASHES + HASH_LEN * b * n
        f["hashes"] = [body[OFF_HASHES + HASH_LEN * i:OFF_HASHES + HASH_LEN * (i + 1)]
                       for i in range(b * n)]
        f["signed_region"] = body[SIGNED_START:end]
        f["signature"] = body[end:end + SIG_LEN]
    return f


def is_placeholder(ad):
    """I10: type 0xFF, company 0xFFFF, zero-filled, complete, and a v1 payload size."""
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
    """Classify one AD structure (octets starting at its length octet).

    Returns (classification, detail). The rules and their order are I9-I13 in the module
    docstring. With expected_broadcast_id None, the Broadcast ID isn't checked.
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
        return PLACEHOLDER, "company ID 0xFFFF, zero-filled, v1 payload size"
    if company != company_id:
        return NOT_ABISA, "company ID 0x%04x" % company
    if len(ad) < 1 + length:
        return MALFORMED_LENGTH, ("AD truncated: the length octet says %d octets, %d present"
                                  % (1 + length, len(ad)))
    if length < OFF_VERSION:
        return MALFORMED_LENGTH, "the AD ends before the version octet"
    if ad[OFF_VERSION] != PAYLOAD_VERSION:
        return UNSUPPORTED_VERSION, "payload version %d" % ad[OFF_VERSION]
    if 1 + length < OFF_HASHES:
        return MALFORMED_LENGTH, "the %d-octet AD ends before B and N" % (1 + length)
    num_bis, per_bis = ad[OFF_NUM_BIS], ad[OFF_HASHES_PER_BIS]
    if num_bis == 0 or per_bis == 0 or num_bis * per_bis > MAX_HASHES:
        return MALFORMED_COUNTS, "B=%d, N=%d (need B >= 1, N >= 1, B*N <= %d)" % (
            num_bis, per_bis, MAX_HASHES)
    want = ad_size(num_bis, per_bis)
    if 1 + length != want:
        return MALFORMED_LENGTH, "the AD is %d octets; B=%d, N=%d need %d" % (
            1 + length, num_bis, per_bis, want)
    end = OFF_HASHES + HASH_LEN * num_bis * per_bis
    if not ed25519_verify(public_key, ad[SIGNED_START:end], ad[end:end + SIG_LEN]):
        return BAD_SIGNATURE, "the signature fails with public key %s" % bytes(public_key).hex()
    bid = int.from_bytes(ad[OFF_BROADCAST_ID:OFF_BROADCAST_ID + 3], "little")
    if expected_broadcast_id is not None and bid != expected_broadcast_id:
        return WRONG_BROADCAST_ID, "Broadcast ID 0x%06x, expected 0x%06x" % (
            bid, expected_broadcast_id)
    return OK, "valid v1 payload"


def verify_ad(ad, public_key=TEST_PUBLIC_KEY, expected_broadcast_id=None, sdus=None,
              company_id=COMPANY_ID_ABISA):
    """Classify an AD and report its signature result and, given SDUs, per-hash results.

    Returns a dict: classification, detail, fields (parse_ad), signature_ok (True, False, or
    None when the AD isn't a well-formed v1 payload, so the signature wasn't checked) and
    hash_results (one bool per hash in AD order, or None without SDUs). sdus is the flat list of
    B*N*5 SDUs in the vector order; per-hash results never change the classification.
    """
    ad = bytes(ad)
    cls, detail = classify_ad(ad, expected_broadcast_id, public_key, company_id)
    fields = parse_ad(ad)
    res = {"classification": cls, "detail": detail, "fields": fields, "signature_ok": None,
           "hash_results": None}
    if cls in (OK, BAD_SIGNATURE, WRONG_BROADCAST_ID):
        res["signature_ok"] = cls != BAD_SIGNATURE
        if sdus is not None:
            expected = compute_hashes(sdus, fields["num_bis"], fields["hashes_per_bis"])
            res["hash_results"] = [e == h for e, h in zip(expected, fields["hashes"])]
    return res


def find_abisa_ad(pa, expected_broadcast_id=None, public_key=TEST_PUBLIC_KEY,
                  company_id=COMPANY_ID_ABISA):
    """Find and classify the ABISA or placeholder AD in PA data (I14).

    Returns (classification, offset, detail); offset is -1 with no ABISA or placeholder AD.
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
# Deterministic test data
# ---------------------------------------------------------------------------------------------

def det_bytes(label, n):
    """n octets of SHA-256(b"abisa/xcheck/v1/" + label + be32(counter)), counter = 0, 1, ..."""
    out = bytearray()
    ctr = 0
    prefix = b"abisa/xcheck/v1/" + label.encode("ascii")
    while len(out) < n:
        out += hashlib.sha256(prefix + ctr.to_bytes(4, "big")).digest()
        ctr += 1
    return bytes(out[:n])


def det_sdus(label, count, sdu_len):
    data = det_bytes(label, count * sdu_len)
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
    """Re-sign an AD whose length octet matches a v1 layout (used after editing a field)."""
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
    # Version.
    for version in (2, 0, 255):
        add("version%d" % version, _resign(_put(ad, OFF_VERSION, version)), UNSUPPORTED_VERSION,
            "version %d, otherwise the v1 layout, re-signed with the test key" % version)
    v2 = (bytes([39, 0xFF]) + COMPANY_ID_ABISA.to_bytes(2, "little") + bytes([0x02])
          + det_bytes("bad/version2_other_layout", 35))
    add("version2_other_layout", v2, UNSUPPORTED_VERSION,
        "version 2 in a 40-octet AD that has no v1 layout (version before the v1 rules, I11)")
    add("interp_version2_truncated", _resign(_put(ad, OFF_VERSION, 2))[:60], MALFORMED_LENGTH,
        "version 2, cut to 60 of 98 octets: truncation is checked before the version (I11, I12)")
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
    add("base_then_abisa_version2", BASE_AD + bad_by_name["version2"], nb, UNSUPPORTED_VERSION,
        "BASE, then a version-2 ABISA AD")
    add("base_then_abisa_b1_n44", BASE_AD + bad_by_name["b1_n44"], nb, MALFORMED_COUNTS,
        "BASE, then an ABISA AD with B*N = 44")
    add("interp_base_abisa_placeholder", BASE_AD + p1 + ph, nb, OK,
        "BASE, ABISA AD, placeholder: the placeholder is ignored next to an ABISA AD (I14)")
    add("interp_base_abisa_other_overrun", BASE_AD + p1 + OTHER_MFR_AD[:5], nb, OK,
        "BASE, ABISA AD, then another company's AD that runs past the end: the walk stops there"
        " but the complete ABISA AD before it stands (I14)")
    return out


def make_vectors():
    """All vectors as a dict of plain values (bytes for octet strings)."""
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
        "classifications": list(CLASSIFICATIONS),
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


_C_PREAMBLE = """\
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


def _c_lines(data, indent, per_line):
    return [indent + ", ".join("0x%02x" % x for x in data[i:i + per_line]) + ","
            for i in range(0, len(data), per_line)]


def _c_ident(text):
    if not re.fullmatch(r"[a-z0-9_]+", text):
        raise ValueError("unexpected characters in %r" % text)
    return text


class _ArrayPool:
    """Emits each distinct octet string once, as a named static array."""

    def __init__(self, out):
        self._out = out
        self._names = {}

    def ref(self, name, data, comment):
        data = bytes(data)
        if not data:
            return "xv_empty"
        if data in self._names:
            return self._names[data]
        self._names[data] = name
        self._out.append("/* %s */" % comment)
        self._out.append("XV_MAYBE_UNUSED static const uint8_t %s[%d] = {" % (name, len(data)))
        self._out.extend(_c_lines(data, "\t", 12))
        self._out.append("};")
        self._out.append("")
        return name


def render_header(vec):
    out = [_C_PREAMBLE]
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


def write_vectors(out_dir):
    vec = make_vectors()
    os.makedirs(out_dir, exist_ok=True)
    paths = []
    for name, text in ((JSON_NAME, render_json(vec)), (HEADER_NAME, render_header(vec))):
        path = os.path.join(out_dir, name)
        with open(path, "w", encoding="ascii", newline="\n") as fh:
            fh.write(text)
        paths.append(path)
    return vec, paths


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
    return (rebuilt == ad and res["classification"] == OK and res["signature_ok"] is True
            and res["hash_results"] == [True] * (b * n))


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


def selftest(vector_dir=DEFAULT_VECTOR_DIR):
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
    # The ABISA test key.
    res.run("ABISA test key: seed %r is 32 ASCII octets and derives %s" % (
        TEST_SEED.decode("ascii"), TEST_PUBLIC_KEY.hex()),
        lambda: (len(TEST_SEED) == 32 and TEST_SEED.isascii()
                 and ed25519_ref_public_key(TEST_SEED) == TEST_PUBLIC_KEY
                 and ed25519_public_key(TEST_SEED) == TEST_PUBLIC_KEY))
    # Format constants.
    res.check(ad_size(1, 4) == 98 and MAX_HASHES == 43 and ad_size(1, 43) == 254
              and ad_size(1, 44) > 256, "sizes: 98 octets for B=1 N=4, B*N <= 43 (254 octets)")
    # Vectors, in memory.
    vec = make_vectors()
    _check_vector_set(res, vec, "gen")
    res.check(all(b["expect"] in CLASSIFICATIONS for b in vec["bad_ad"])
              and all(p["expect"] in CLASSIFICATIONS for p in vec["pa"]),
              "every expected classification is one of the 9 strings")
    names = ([p["name"] for p in vec["payload"]] + [b["name"] for b in vec["bad_ad"]]
             + [p["name"] for p in vec["pa"]])
    res.check(len(set(names)) == len(names), "vector names are unique")
    # Determinism.
    json_text, header_text = render_json(vec), render_header(vec)
    vec2 = make_vectors()
    res.check(render_json(vec2) == json_text and render_header(vec2) == header_text,
              "generation is deterministic (two runs, identical output)")
    # The files on disk.
    for name, text in ((JSON_NAME, json_text), (HEADER_NAME, header_text)):
        path = os.path.join(vector_dir, name)
        if not os.path.exists(path):
            print("SKIP %s: not found (run gen)" % path)
            continue
        with open(path, encoding="ascii", newline="\n") as fh:
            res.check(fh.read() == text, "%s matches a fresh generation" % path)
    json_path = os.path.join(vector_dir, JSON_NAME)
    if os.path.exists(json_path):
        with open(json_path, encoding="ascii") as fh:
            _check_vector_set(res, _vectors_from_json(fh.read()), "file")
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


def print_ad_report(ad, res, public_key):
    f = res["fields"]
    print("AD (%d octets): %s" % (len(ad), ad.hex()))
    print("  length octet   : %s" % ("absent" if f["length_octet"] is None else
                                     "%d (AD of %d octets, buffer %d)" % (
                                         f["length_octet"], f["length_octet"] + 1, len(ad))))
    print("  AD type        : %s" % ("absent" if f["ad_type"] is None else "0x%02x" % f["ad_type"]))
    print("  company ID     : %s" % ("absent" if f["company_id"] is None else
                                     "0x%04x" % f["company_id"]))
    print("  version        : %s" % ("absent" if f["version"] is None else f["version"]))
    print("  Broadcast ID   : %s" % ("absent" if f["broadcast_id"] is None else
                                     "0x%06x" % f["broadcast_id"]))
    print("  timestamp      : %s" % _fmt(f["timestamp"], 8))
    print("  counter        : %s" % _fmt(f["counter"], 4))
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
        n = f["hashes_per_bis"]
        for i, h in enumerate(f["hashes"]):
            line = "  hash bis %d window %-2d: %s" % (i // n, i % n, h.hex())
            if res["hash_results"] is not None:
                line += "  %s" % ("match" if res["hash_results"][i] else "MISMATCH")
            print(line)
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
    ap = argparse.ArgumentParser(
        description="Independent ABISA payload v1 model, cross-check tool and vector generator.",
        epilog="See the module docstring for the interpretation choices (I1-I16).",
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
    va.add_argument("--sdus", help="the B*N*5 SDUs concatenated (hex), in vector SDU order")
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
        vec, paths = write_vectors(args.out_dir)
        for path in paths:
            print("wrote %s" % path)
        print("vectors: %d cmac, %d ed25519, %d payload, %d bad_ad, %d pa" % (
            len(vec["cmac"]), len(vec["ed25519"]), len(vec["payload"]), len(vec["bad_ad"]),
            len(vec["pa"])))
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
            if f["hashes"] is None or len(sdus) != len(f["hashes"]) * FRAMES_PER_WINDOW:
                ap.error("--sdus must hold B*N*5 SDUs for a well-formed AD")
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
    return 0 if cls == OK else 1


if __name__ == "__main__":
    sys.exit(main())
