# MSISAM Page Encryption (Microsoft Money)

🔴 **Real Encryption** (MD5/SHA-1 + RC4) — per-page encryption in Microsoft Money 2002+ `.mny` files; keyless page encoding in Money 2000/2001

## Overview

- MSISAM is the encryption provider for Microsoft Money 2002 and later (also configurable as a Jet 4.0 encryption provider for `.mdb` databases, though Access itself does not use it)
- In Money 2002 and later the password protects actual ciphertext — pages 1 through 14 are RC4-encrypted with per-page keys derived from the password digest; pages 15+ are cleartext. In Money 2000/2001 the same pages are RC4-encrypted with a key derived from the header alone
- No published `[MS-*]` Open Specification exists for this format; all content is **UNCONFIRMED** community reverse-engineering from Jackcess (`MSISAMCryptCodecHandler.java`) and thewd-hub (`moneyCrk.cpp`)
- Used by: `.mny` (Microsoft Money 2000 through Money Plus). Money 2000/2001 are header-keyed; Money 2002 and later are password-keyed
- Container: paged database file with `MSISAM Database` signature at header offset 0x04
- Recovery class: **CRACK** for Money 2002+ (the password hash must be brute-forced; no default password, no bypass); **DECODE** for Money 2000/2001 (no password is needed to decode the pages, and the password is stored in the header)
- Toolkit module: `crypto/msisam.py`

## KDF Pipeline

```mermaid
flowchart LR
  A["Password"] --> B["Uppercase +\nUTF-16LE +\nnull-pad to 40 B"]
  B --> C{"Flag 0x20\nat 0x298?"}
  C -- "set" --> D["SHA-1(buf)[:16]"]
  C -- "clear" --> E["MD5(buf)[:16]"]
  D --> F["16-byte\ndigest"]
  E --> F
  F --> G["Per-page RC4 key:\ndigest + (salt XOR page#)"]
```

## Algorithm Detail

### 1. Password Normalisation

The password is uppercased (case-insensitive matching), encoded as UTF-16LE, and null-padded to exactly 40 bytes (0x28). Passwords longer than 20 characters (40 UTF-16LE bytes) are truncated.

### 2. Digest Computation

The 40-byte buffer is hashed with either MD5 (default) or SHA-1 (when flag bit 0x20 is set at header offset 0x298). The resulting digest is truncated to 16 bytes regardless of the algorithm — SHA-1's 20-byte output loses the last 4 bytes.

### 3. Header Region Deobfuscation

The header region at page 0 offsets 0x18..0x98 (128 bytes) is RC4-encrypted with the fixed key `C7 DA 39 6B`. This region contains the 8-byte salt at offset 0x72 (relative to page start) needed for password verification and per-page key derivation.

### 4. Password Verification

The verification check RC4-decrypts a 4-byte block at offset `0x2E9 + adjustment` using a 24-byte key composed of `digest[0:16] + salt[0x72:0x7A]`. The decrypted 4 bytes are compared against `salt[0x72:0x76]`. A match confirms the password.

With flag bit 0x08 set (Money 2003+) the `adjustment` is the first byte of the salt; the two references agree on this and the corpus confirms it. Without that flag they disagree: moneyCrk reads the check at `0x2E9` (adjustment 0), Jackcess at `0x2E9 + salt[0]`, and Jackcess treats all-zero check bytes as "no check". No sample of that variant was available, so the toolkit does not rely on the check there: a password is accepted when the start of the catalog page (page 2) decrypts to the header of a table definition, and no hash line is emitted.

### 5. Per-Page Key Derivation

Each encrypted page (1 through 14) uses a distinct RC4 key: `digest[0:16] + mixed_salt[4]`, where `mixed_salt = salt[0:4] XOR LE32(page_number)`. This gives 20 bytes of key material per page.

### 6. Encryption Scope

Only pages 1 through 14 (0x0E) are encrypted. Page 0 is stored in clear apart from the header region at 0x18..0x98, which every Jet 4 file masks with the fixed RC4 key. Pages 15 and above are stored in cleartext.

### 7. Header-Keyed Files (Money 2000/2001)

When neither bit of 0x06 is set the pages are still RC4-encrypted, but the key needs no password (Jackcess `getOldDecryptionKey`). It starts as the first 4 salt bytes at 0x72, read as a little-endian integer. Every second byte of the 80-byte region at 0x42 (the password field and the 40 bytes after it, with the field and the last 20 bytes unmasked by the creation-date mask) is XORed in, shifted left by its position modulo 24; then the 15 bytes of the engine name are XORed in the same way. Each of pages 1-14 is RC4-encrypted with that 4-byte key XOR the page number, exactly like an encoded Jet database. The database password itself is stored in the header as in Jet 4 and decodes directly. For `money2001-pwd.mny` the key is `0x7E749E9F`.

### 8. Decoded Output

A reader that honours the header treats any `MSISAM Database` file as encrypted, so decoded pages cannot keep that header. The toolkit writes decoded and decrypted Money files as standard Jet 4 databases: the engine name becomes `Standard Jet DB`, the flags at 0x298 and the check bytes are cleared, and the password field is set to the value that means "no password". The result opens in mdbtools and Jackcess and is no longer detected as encrypted.

## Flag Byte (Offset 0x298)

| Bit | Mask | Meaning |
|---|---|---|
| 1-2 | 0x06 | Password-keyed encryption (either bit set). With both bits clear the file is header-keyed (Money 2000/2001) |
| 3 | 0x08 | Money 2003+ format (verification offset adjusted by salt[0]) |
| 5 | 0x20 | Use SHA-1 instead of MD5 for the password digest |

## Hash Line Format

The toolkit emits a custom `$office-msisam$` line (no hashcat mode exists). It is emitted only when the check bytes are at a confirmed offset (flag 0x08 set) and are not all zero.

```
$office-msisam$<algo>$<salt_hex>$<crypt_check_hex>$<adjustment>
```

- `algo`: `1` for SHA-1, `0` for MD5
- `salt_hex`: 8-byte salt from offset 0x72 (hex-encoded)
- `crypt_check_hex`: 4-byte verification block from offset 0x2E9+adjustment (hex-encoded)
- `adjustment`: integer offset adjustment (the first salt byte for Money 2003+)

## Sources

| Source | Role |
|---|---|
| Jackcess `MSISAMCryptCodecHandler.java` | Primary reference for the MSISAM encryption algorithm, flag definitions, and page-level key derivation |
| thewd-hub `moneyCrk.cpp` | Independent confirmation of the RC4 key composition and verification logic |
| Corpus: `money2008-pwd.mny` (password `TEST12345`), `money-plus-sample-blank.mny` (empty password), `money-plus-test-pw.mny` | Empirical verification of the password-keyed pipeline; the decrypted output is read by mdbtools |
| Corpus: `money2001-pwd.mny` (password `TEST12345`) | Empirical verification of the header-keyed derivation; the decoded output is read by mdbtools |

## Known Limitations

- No hashcat or John the Ripper module exists for `$office-msisam$` — cracking requires a custom verifier or the toolkit's `verify_password()` function
- The encryption scope (pages 1-14 only) means most data pages in a large `.mny` file are cleartext; an investigator with filesystem access can read row data directly from pages 15+ without the password, though the catalog and the first table definitions sit on the encrypted pages
- The flag byte at 0x298 is not formally specified; other bits may exist that affect behaviour on untested Money versions
- No sample of a password-keyed file without flag 0x08 (Money 2002) was available, so the location of its check bytes is unconfirmed (see Password Verification); the toolkit emits no hash line for that variant
