# Security Policy

## Reporting a Vulnerability

To report a security issue in this repository, use <https://goo.gle/vulnz> (don't open a public
GitHub issue).

## Threat model and limits

This repository is an evaluation and interoperability prototype, not production firmware.

**ABISA v2 (default, Proposal 9D)** replaces v1's unkeyed CMAC with salted 8-octet truncated
SHA-256 (`SHA-256(salt_10B || audio_400B)`) and bounds unverified audio with a 1 s coverage credit
that mutes the BASS earbud gate (`why=credit`) when PA is stripped, jammed, or replaced with an
unsigned placeholder.

3 protocol-level limits remain relevant when interoperating with **ABISA v1 (Proposal 9B)**:

- **Unkeyed 4-octet AES-128-CMAC window hashes (v1 only):** ABISA v1 computes each 5-frame window
  hash as the first 4 octets of RFC 4493 AES-128-CMAC with an all-zero 16-octet key. CMAC was
  chosen because AES-128, the block cipher under AES-CMAC, is widely available in Bluetooth
  Controllers. Because the key is fixed and public, an attacker who can observe a genuine window
  and relay or substitute audio can invert 1 aligned 16-octet block in `O(1)` (`~13` AES
  operations) to forge a matching 4-octet hash. Use ABISA v2 (salted truncated SHA-256) whenever
  both peers support it.

- **Unsigned placeholder downgrade (`0xFFFF`, v1 only):** On a v1 stream, an all-zero placeholder AD
  (`Company ID = 0xFFFF`, `82 + 4k` octets, `1 <= k <= 43`), a missing ABISA AD, or an unsupported
  `Version` marks a segment break (`can't verify`) with 0 alerts and 0 gate deauthentications. On a
  v2 stream, coverage credit drains to 0 and deauthenticates the gate after about 1 s of unverified
  audio.

- **Version downgrade when both v1 and v2 are accepted:** By default (`CONFIG_ABISA_ASST_ACCEPT_BOTH=y`),
  `apps/assistant` accepts both v1 and v2 for backward compatibility, starting coverage credit at
  the first v2 payload and stopping it if the stream switches to v1. For deployments that require
  salted SHA-256 and coverage-credit enforcement from stream join, build the assistant with
  `-DCONFIG_ABISA_ASST_ACCEPT_V2=y` (so v1 payloads classify as `unsupported` and credit drains on
  any unverified join).

## Public Interoperability Test Key Warning

Key management is out of scope for this demo. It assumes a separate mechanism establishes the trust
anchor, provisions the broadcaster's private Ed25519 signing key, and distributes trusted public
keys to receivers and Broadcast Assistants.

By default (`CONFIG_ABISA_TEST_KEY=y`), `apps/broadcaster` signs with and `apps/assistant` trusts a
**public** Ed25519 interoperability test key pair (seed fixed by the v1 and v2 reference vectors):

- **Seed (ASCII):** `BMR hash PA test key, NOT SECRET`

- **Public key (hex):** `7cc4760b45c99ebed3232ff5dabd30a76250d07bd468e7d53bd2d0b1988397ce`

Because the seed is public, **a signature under this key proves nothing about who sent the
broadcast** — anyone can sign valid payloads with it. It is only for out-of-the-box bring-up and
interop testing.

Any build that must authenticate the sender **must** disable the test key
(`-DCONFIG_ABISA_TEST_KEY=n`) and provision real keys:

- **Assistant:** Pass a trusted 64-hex-digit Ed25519 public key via
  `-DCONFIG_ABISA_TEST_KEY=n -DCONFIG_ABISA_EXTRA_TRUSTED_KEY="<64-hex-digits>"`
  (`apps/common/Kconfig.abisa`).

- **Broadcaster:** This prototype doesn't expose a plaintext private-key Kconfig option. With
  `-DCONFIG_ABISA_TEST_KEY=n`, `apps/broadcaster` boots with `no signing key configured` and refuses
  `abisa hash on`. Supply a private Ed25519 seed in `abisa_common_crypto_init()`
  (`apps/common/src/abisa_common.c`), for example from device secure storage / PSA ITS.
