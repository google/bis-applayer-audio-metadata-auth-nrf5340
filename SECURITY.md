# Security Policy

## Reporting a Vulnerability

To report a security issue in this repository, use <https://goo.gle/vulnz> (don't open a public
GitHub issue).

## Threat model and limits

This repository is an evaluation and interoperability prototype, not production firmware. 2 known
protocol-level limits are intentional in ABISA v1 and aren't implementation bugs:

- **Unkeyed 4-octet AES-128-CMAC window hashes:** ABISA v1 computes each 5-frame window hash as the
  first 4 octets of RFC 4493 AES-128-CMAC with an all-zero 16-octet key. CMAC was chosen because
  AES-128, the block cipher under AES-CMAC, is widely available in Bluetooth Controllers. Because
  the key is fixed and public, an attacker who can observe a genuine window and relay or substitute
  audio can invert 1 aligned 16-octet block in `O(1)` (`~13` AES operations) to forge a matching
  4-octet hash. The next planned protocol version replaces unkeyed 4-octet CMAC with a salted,
  one-way truncated hash (such as salted truncated SHA-256 with `>= 8`-octet tags) within the same
  per-BIS PA budget; changing from CMAC to SHA is transparent to the underlying Bluetooth transport
  and architecture.

- **Unsigned placeholder downgrade (`0xFFFF`):** An all-zero placeholder AD (`Company ID = 0xFFFF`,
  `82 + 4k` octets, `1 <= k <= 43`), a missing ABISA AD, or an unsupported `Version != 1` marks a
  segment break (`can't verify`) with 0 alerts and 0 gate deauthentications. This lets a legitimate
  broadcaster toggle `abisa hash off` without falsely muting earbuds, so the reactive gate assumes
  an attacker can't spoof Periodic Advertising with an unsigned placeholder AD.

## Public Interoperability Test Key Warning

Key management is out of scope for this demo. It assumes a separate mechanism establishes the trust
anchor, provisions the broadcaster's private Ed25519 signing key, and distributes trusted public
keys to receivers and Broadcast Assistants.

By default (`CONFIG_ABISA_TEST_KEY=y`), `apps/broadcaster` signs with and `apps/assistant` trusts a
**public** Ed25519 interoperability test key pair (seed fixed by the v1 reference vectors):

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
