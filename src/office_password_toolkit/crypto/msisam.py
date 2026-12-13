# SPDX-License-Identifier: Apache-2.0
"""MSISAM page encryption (Microsoft Money): keys, password verification, hash line, decoding.

A Money file is a Jet 4 database whose header carries the engine name
``MSISAM Database``. Pages 1 through 14 (0x0E) are RC4-encrypted; page 0 and
every later page are plain. The flag byte at 0x298 selects how the key is made:

* **Header-keyed** (Money 2000/2001, neither bit of 0x06 set). The 4-byte key
  is derived from header content alone: the salt at 0x72, the password region
  at 0x42 and the engine name. Each page is RC4-encrypted with ``key XOR page
  number``, exactly like an encoded Jet database. No password is needed to
  decode; the database password itself sits in the header, masked as in Jet 4.
* **Password-keyed** (Money 2002 and later, a bit of 0x06 set). The password is
  uppercased, encoded as UTF-16LE, null-padded to 40 bytes and hashed with MD5
  (default) or SHA-1 (flag 0x20), truncated to 16 bytes. The per-page RC4 key is
  that digest followed by the first 4 salt bytes XOR the page number. The
  password is checked by RC4-decrypting 4 bytes of page 0 with ``digest + 8-byte
  salt`` and comparing them with the first 4 salt bytes.

The check bytes are at ``0x2E9 + salt[0]`` when flag 0x08 is set (Money 2003
and later; both references agree). Without that flag the two references
disagree: moneyCrk reads them at ``0x2E9``, Jackcess at ``0x2E9 + salt[0]``. No
sample of that variant was available, so for it the check is not relied on:
a password is accepted only when the pages it decrypts are valid Jet pages, and
no hash line is emitted.

Ported from Jackcess ``MSISAMCryptCodecHandler`` (``getOldDecryptionKey``,
``verifyPassword``) and thewd-hub ``moneyCrk.cpp``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from office_password_toolkit.crypto import jet
from office_password_toolkit.crypto.ciphers import rc4 as _rc4
from office_password_toolkit.crypto.hashes import digest as _digest
from office_password_toolkit.errors import WrongPasswordError

# --- Constants (Jackcess MSISAMCryptCodecHandler / thewd-hub moneyCrk) --------

MSISAM_SIGNATURE: bytes = b"MSISAM Database"
JET_SIGNATURE: bytes = b"Standard Jet DB"
_SIGNATURE_OFFSET: int = 0x04
_SALT_OFFSET: int = 0x72  # offset of the 8-byte salt within the RC4-decrypted header region
_SALT_LEN_FULL: int = 8  # full salt length used for RC4 key composition
_SALT_LEN_CHECK: int = 4  # first 4 bytes of the salt used for password verification
_CRYPT_CHECK_START: int = 0x2E9  # base offset of the 4-byte crypt-check block in page 0
_CRYPT_CHECK_LEN: int = 4  # length of the crypt-check verification block
_FLAGS_OFFSET: int = 0x298  # offset of the 4-byte encryption-flags field in page 0
_FLAGS_SIZE: int = 4
_FLAG_NEW_ENCRYPTION: int = 0x06  # two-bit mask (bits 1+2): either bit set = password-keyed encryption
_FLAG_USE_SHA1: int = 0x20  # bit 5: use SHA-1 instead of MD5 for the password digest
_FLAG_MONEY_2003: int = 0x08  # bit 3: Money 2003+ format (crypt-check offset is adjusted)
_PASSWORD_BUF_SIZE: int = 0x28  # 40-byte null-padded UTF-16LE password buffer
_DIGEST_LEN: int = 16  # truncated digest length (both MD5 and SHA-1 are clipped to 16 bytes)
_MAX_ENCRYPTED_PAGE: int = 0x0E  # pages 1-14 are encrypted; page 0 and pages 15+ are cleartext
_PAGE_SIZE: int = 0x1000  # 4096-byte MSISAM page size

# Header-keyed derivation (Jackcess ``getOldDecryptionKey``).
_OLD_KEY_REGION: int = 2 * jet.JET4_PASSWORD_SIZE  # the password field and the same number of bytes after it
_OLD_KEY_TRAILER: int = 20  # tail of that region, masked like the password field
_OLD_KEY_SHIFT_CYCLE: int = 0x18  # each hashed byte is shifted left by its position modulo 24

# A decoded page 2 is the catalog's table definition. Its first 12 bytes are the
# page type 0x02, a 0x01 byte, the free space on the page (2 bytes), the next
# page of the definition (4 bytes, zero: the catalog definition fits one page)
# and the definition length (4 bytes). Free space, length and this 8-byte page
# header add up to the page size.
_TABLE_PAGE_HEAD: int = 12
_TABLE_PAGE_HEADER: int = 8


# --- Data types ---------------------------------------------------------------


@dataclass(frozen=True)
class MsisamParams:
    """Extracted MSISAM encryption parameters for verification and decryption.

    ``check_confirmed`` is true when the crypt-check bytes can be relied on:
    flag 0x08 is set (the one layout both references agree on) and the bytes
    are not all zero.
    """

    use_sha1: bool
    salt_full: bytes
    salt_check: bytes
    crypt_check: bytes
    adjustment: int
    check_confirmed: bool = True


# --- Detection ----------------------------------------------------------------


def is_msisam(first_page: bytes) -> bool:
    """Return True if page 0 carries the ``MSISAM Database`` engine name."""
    end = _SIGNATURE_OFFSET + len(MSISAM_SIGNATURE)
    return first_page[_SIGNATURE_OFFSET:end] == MSISAM_SIGNATURE


def is_msisam_encrypted(first_page: bytes) -> bool:
    """Return True if the file is MSISAM with password-keyed encryption (flag 0x06 at 0x298)."""
    if len(first_page) <= _FLAGS_OFFSET or not is_msisam(first_page):
        return False
    return bool(first_page[_FLAGS_OFFSET] & _FLAG_NEW_ENCRYPTION)


def is_header_keyed(first_page: bytes) -> bool:
    """Return True for an MSISAM file whose pages are encoded with a key derived from the header (Money 2000/2001)."""
    return is_msisam(first_page) and len(first_page) > _FLAGS_OFFSET and not is_msisam_encrypted(first_page)


# --- Header-keyed encoding (Money 2000/2001) ----------------------------------


def _mix(value: int, data: bytes) -> int:
    """XOR each byte of ``data``, shifted left by its position modulo 24, into ``value`` (Jackcess ``hashSalt``)."""
    for position, byte in enumerate(data):
        value ^= byte << (position % _OLD_KEY_SHIFT_CYCLE)
    return value


def header_page_key(first_page: bytes) -> int:
    """Derive the page-encoding key of a header-keyed MSISAM file (Jackcess ``getOldDecryptionKey``).

    Starts from the first 4 salt bytes at 0x72 and mixes in every second byte
    of the 80-byte password region (its first 40 and last 20 bytes unmasked with
    the creation-date mask), then the 15-byte engine name.
    """
    header = jet.unmask_header(first_page, jet.JET4)
    mask = jet.password_mask(header)
    region = bytearray(header[jet.PASSWORD_OFFSET : jet.PASSWORD_OFFSET + _OLD_KEY_REGION])
    for index in range(jet.JET4_PASSWORD_SIZE):
        region[index] ^= mask[index % len(mask)]
    trailer = len(region) - _OLD_KEY_TRAILER
    for index in range(_OLD_KEY_TRAILER):
        region[trailer + index] ^= mask[index % len(mask)]
    key = jet.uint(header, _SALT_OFFSET, _SALT_LEN_CHECK)
    key = _mix(key, bytes(region[::2]))
    return _mix(key, header[_SIGNATURE_OFFSET : _SIGNATURE_OFFSET + len(MSISAM_SIGNATURE)])


def header_keyed_reader(data: bytes) -> jet.JetFile:
    """Open a header-keyed MSISAM file for reading: pages 1-14 are decoded with the derived key."""
    return jet.JetFile(data, jet.JET4, key=header_page_key(data[:_PAGE_SIZE]), last_encoded_page=_MAX_ENCRYPTED_PAGE)


def decode_file(data: bytes) -> bytes:
    """Decode a header-keyed MSISAM file (Money 2000/2001) into a plain Jet 4 database.

    Pages 1-14 are decoded and the header is rewritten as a standard Jet 4
    header. The database password stays in the header, masked as in Jet 4.
    """
    if not is_header_keyed(data[:_PAGE_SIZE]):
        msg = "not a header-keyed MSISAM file"
        raise ValueError(msg)
    image = header_keyed_reader(data).decoded_image()
    image[:_PAGE_SIZE] = _standard_jet_header(bytes(image[:_PAGE_SIZE]), check_offset=None, clear_password=False)
    return bytes(image)


# --- Parameter extraction -----------------------------------------------------


def extract_params(first_page: bytes) -> MsisamParams | None:
    """Extract MSISAM encryption parameters from the first page.

    The header region (0x18..0x98) must be RC4-decrypted first to read the salt.
    """
    if len(first_page) < _PAGE_SIZE:
        return None
    if not is_msisam_encrypted(first_page):
        return None

    flags = first_page[_FLAGS_OFFSET]
    use_sha1 = bool(flags & _FLAG_USE_SHA1)
    is_money_2003 = bool(flags & _FLAG_MONEY_2003)

    header = jet.unmask_header(first_page, jet.JET4)
    salt_full = bytes(header[_SALT_OFFSET : _SALT_OFFSET + _SALT_LEN_FULL])
    salt_check = salt_full[:_SALT_LEN_CHECK]

    adjustment = salt_full[0] if is_money_2003 else 0
    crypt_check_offset = _CRYPT_CHECK_START + adjustment
    crypt_check = bytes(first_page[crypt_check_offset : crypt_check_offset + _CRYPT_CHECK_LEN])
    confirmed = is_money_2003 and any(crypt_check)

    return MsisamParams(use_sha1=use_sha1, salt_full=salt_full, salt_check=salt_check, crypt_check=crypt_check, adjustment=adjustment, check_confirmed=confirmed)


# --- Password hashing and verification ----------------------------------------


def _password_digest(password: str, *, use_sha1: bool) -> bytes:
    """Compute the 16-byte digest of an MSISAM password."""
    pw_buf = bytearray(_PASSWORD_BUF_SIZE)
    if password:
        encoded = password.upper().encode("utf-16-le")
        pw_buf[: min(len(encoded), _PASSWORD_BUF_SIZE)] = encoded[:_PASSWORD_BUF_SIZE]

    return _digest("sha1" if use_sha1 else "md5", bytes(pw_buf))[:_DIGEST_LEN]


def verify_password(params: MsisamParams, password: str) -> bool:
    """Verify a candidate password against the MSISAM crypt check."""
    digest = _password_digest(password, use_sha1=params.use_sha1)
    rc4_key = digest + params.salt_full
    decrypted = _rc4(rc4_key, params.crypt_check)
    return decrypted == params.salt_check


def password_opens(data: bytes, params: MsisamParams, password: str) -> bool:
    """Test ``password`` against the file: by the crypt check, or by what it decrypts.

    A password whose crypt check matches is right. When it does not match, the
    start of the catalog page is decrypted with the candidate key: only the
    right key turns it into the header of a table definition. That second test
    also covers the variants whose check bytes are blank or at an unconfirmed
    offset.
    """
    if verify_password(params, password):
        return True
    start = jet.CATALOG_PAGE * _PAGE_SIZE
    stored = data[start : start + _TABLE_PAGE_HEAD]
    if len(stored) != _TABLE_PAGE_HEAD:
        return False
    key = _page_rc4_key(_password_digest(password, use_sha1=params.use_sha1), params.salt_check, jet.CATALOG_PAGE)
    head = _rc4(key, stored)
    is_single_definition = head[0] == jet.PAGE_TYPE_TABLE and head[1] == 1 and jet.uint(head, 4, 4) == 0
    return is_single_definition and jet.uint(head, 2, 2) + jet.uint(head, 8, 4) + _TABLE_PAGE_HEADER == _PAGE_SIZE


# --- Hash extraction ----------------------------------------------------------


def msisam_hash_line(params: MsisamParams) -> str:
    """Emit a custom ``$office-msisam$`` hash line for offline cracking.

    Format: ``$office-msisam$<algo>$<salt_hex>$<crypt_check_hex>$<adjustment>``

    * ``algo``: ``1`` for SHA-1, ``0`` for MD5
    * ``salt_hex``: 8-byte salt from offset 0x72 (hex-encoded)
    * ``crypt_check_hex``: 4-byte verification block (hex-encoded)
    * ``adjustment``: integer offset adjustment for Money 2003+
    """
    algo = 1 if params.use_sha1 else 0
    return f"$office-msisam${algo}${params.salt_full.hex()}${params.crypt_check.hex()}${params.adjustment}"


# --- Page decryption ----------------------------------------------------------


def _page_rc4_key(digest: bytes, salt_check: bytes, page_number: int) -> bytes:
    """Compute the per-page RC4 key: digest[0:16] + (salt XOR page_number)."""
    page_bytes = struct.pack("<I", page_number)
    mixed_salt = bytes(a ^ b for a, b in zip(salt_check, page_bytes, strict=True))
    return digest + mixed_salt


def decrypt_page(params: MsisamParams, password: str, page_number: int, page_data: bytes) -> bytes:
    """RC4-decrypt one MSISAM page. Pages above 0x0E are cleartext (returned as-is)."""
    if page_number > _MAX_ENCRYPTED_PAGE:
        return page_data
    digest = _password_digest(password, use_sha1=params.use_sha1)
    key = _page_rc4_key(digest, params.salt_check, page_number)
    return _rc4(key, page_data)


def _standard_jet_header(first_page: bytes, *, check_offset: int | None, clear_password: bool) -> bytes:
    """Rewrite an MSISAM page 0 as the header of a plain Jet 4 database.

    A reader that honours the header treats ``MSISAM Database`` as encrypted
    whatever the flags say, so decoded pages need the standard engine name. The
    encryption flags, the crypt-check bytes and the page-encoding key are
    cleared. With ``clear_password`` the password field is set to the value
    that decodes to "no password" (a password-keyed file leaves it zeroed,
    which a Jet 4 reader would decode as a password).
    """
    header = bytearray(jet.unmask_header(first_page, jet.JET4))
    header[_SIGNATURE_OFFSET : _SIGNATURE_OFFSET + len(JET_SIGNATURE)] = JET_SIGNATURE
    header[_FLAGS_OFFSET : _FLAGS_OFFSET + _FLAGS_SIZE] = bytes(_FLAGS_SIZE)
    header[jet.ENCODING_KEY_OFFSET : jet.ENCODING_KEY_OFFSET + jet.ENCODING_KEY_SIZE] = bytes(jet.ENCODING_KEY_SIZE)
    if check_offset is not None:
        header[check_offset : check_offset + _CRYPT_CHECK_LEN] = bytes(_CRYPT_CHECK_LEN)
    if clear_password:
        repeats = jet.JET4_PASSWORD_SIZE // jet.PASSWORD_MASK_SIZE
        header[jet.PASSWORD_OFFSET : jet.PASSWORD_OFFSET + jet.JET4_PASSWORD_SIZE] = jet.password_mask(bytes(header)) * repeats
    return jet.mask_header(bytes(header), jet.JET4)


def decrypt_file(data: bytes, password: str) -> bytes:
    """Decrypt a password-keyed MSISAM file into a plain Jet 4 database.

    Pages 1-14 are decrypted; pages 15+ are already cleartext. Page 0 is
    rewritten as a standard Jet 4 header with no password, so the result opens
    in any Jet reader and is not detected as encrypted.
    """
    params = extract_params(data)
    if params is None:
        msg = "Not an MSISAM-encrypted file"
        raise ValueError(msg)

    if not password_opens(data, params, password):
        msg = "Incorrect password"
        raise WrongPasswordError(msg)

    digest = _password_digest(password, use_sha1=params.use_sha1)
    result = bytearray(data)

    for page_num in range(1, min(_MAX_ENCRYPTED_PAGE + 1, len(data) // _PAGE_SIZE)):
        offset = page_num * _PAGE_SIZE
        page = data[offset : offset + _PAGE_SIZE]
        if len(page) < _PAGE_SIZE:
            break
        key = _page_rc4_key(digest, params.salt_check, page_num)
        result[offset : offset + _PAGE_SIZE] = _rc4(key, page)

    result[:_PAGE_SIZE] = _standard_jet_header(data[:_PAGE_SIZE], check_offset=_CRYPT_CHECK_START + params.adjustment, clear_password=True)
    return bytes(result)
