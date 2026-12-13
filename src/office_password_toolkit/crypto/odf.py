# SPDX-License-Identifier: Apache-2.0
"""OpenDocument (ODF) package encryption and protection-key hash lines.

An ODF file (``.odt`` / ``.ods`` / ``.odp`` ...) is a plain ZIP. Its encryption
parameters are not a binary header: they are Base64 XML attributes in
``META-INF/manifest.xml`` (OASIS *OpenDocument v1.3 Part 2: Packages* Section 4).
Each encrypted member is DEFLATE-compressed and then encrypted on its own, while
the ZIP directory, ``mimetype`` and the manifest stay in the clear. The password
is hashed to a *start key*, the start key is stretched to the cipher key, and a
guess is confirmed by decrypting the member and comparing a digest of the first
1024 bytes of the compressed data with ``manifest:checksum``.

Algorithm names are matched exactly against the names the specification defines
and the ones LibreOffice writes; anything else is reported as unsupported with
the observed value (:func:`unsupported_reason`) instead of being guessed:

* **Cipher** -- ``Blowfish CFB`` (8-byte IV, no padding), AES-256-CBC
  (``xmlenc#aes256-cbc``, 16-byte IV, W3C padding: the last byte of the last
  block is the padding length 1..16) and AES-256-GCM (``xmlenc11#aes256-gcm``,
  the stored member is ``IV(12) || ciphertext || tag(16)`` and the tag takes the
  place of the checksum).
* **Key derivation** -- PBKDF2-HMAC-SHA1 (the PRF is HMAC-SHA1 in every profile)
  or Argon2id with the ``argon2-iterations`` / ``-memory`` / ``-lanes``
  attributes. ``PGP`` means the content key is wrapped with an OpenPGP public
  key: there is no password to recover.
* **Start key** -- SHA-1 (the default when ``<manifest:start-key-generation>`` is
  absent) or SHA-256 of the UTF-8 password.
* **Checksum** -- ``SHA1/1K`` or ``#sha256-1k`` over the compressed data, so for
  AES-CBC the padding is removed first; a member that compresses to less than
  1024 bytes is hashed whole.

``manifest:key-size`` defaults to the cipher's own key size, or 16 when the
cipher does not fix one (Blowfish); on ``<manifest:start-key-generation>`` it
defaults to 20 (Section 4.16.7).

A member named ``encrypted-package`` at the package root is LibreOffice's
whole-package encryption (24.2 and later): its plaintext is a complete inner
ODF package. Argon2id, AES-GCM and ``encrypted-package`` are LibreOffice
extensions, not part of any published ODF version.

For documents written by StarOffice / OpenOffice.org, LibreOffice retries a
SHA-1 start key in three further ways (:func:`_start_keys`), and this module
does the same in the same order.

hashcat covers two shapes: mode 18400 (SHA-256 start key, PBKDF2, AES-256-CBC,
SHA-256/1K) and mode 18600 (SHA-1 start key, PBKDF2, Blowfish, SHA-1/1K). Both
hash every decrypted byte they are given, so :func:`hashcat_mode` returns a
mode only for a member whose line a kernel can actually confirm.

The module also formats the password verifiers ODF keeps outside the manifest:
the ``*:protection-key`` digest of a protected sheet, section or workbook
structure, and the ``ModifyPasswordInfo`` record of a password to modify.
"""

from __future__ import annotations

import base64
import logging
import struct
import xml.parsers.expat
import zlib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from office_password_toolkit.crypto.ciphers import InvalidTag, aes_cbc_decrypt, aes_gcm_decrypt, blowfish_cfb_decrypt
from office_password_toolkit.crypto.hashes import argon2id, compare_digest, pbkdf2_hmac_sha1
from office_password_toolkit.crypto.hashes import digest as _digest
from office_password_toolkit.crypto.protection import hash_line_25300, unified_protect_line
from office_password_toolkit.errors import WrongPasswordError

if TYPE_CHECKING:
    from collections.abc import Callable

__all__ = [
    "OdfEntry",
    "OdfHashLine",
    "OdfUnsupportedError",
    "decrypt_entry",
    "hashcat_mode",
    "is_gap",
    "modify_password_line",
    "odf_hash_line",
    "parse_manifest",
    "protection_key_line",
    "unified_odf_line",
    "unsupported_reason",
    "uses_openpgp",
    "verify",
]

logger = logging.getLogger(__name__)

# --- Algorithm names -------------------------------------------------------
#
# The defined values of each manifest attribute (ODF 1.3 Part 2 Sections 4.16.1,
# 4.16.3, 4.16.6 and 4.16.9) plus the extension names LibreOffice reads and
# writes (core ``package/source/manifest/ManifestDefines.hxx``).

_MANIFEST_URN: Final = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"

_CIPHERS_BLOWFISH: Final = frozenset({"Blowfish CFB", f"{_MANIFEST_URN}#blowfish"})
_CIPHERS_AES256_CBC: Final = frozenset({"http://www.w3.org/2001/04/xmlenc#aes256-cbc"})
_CIPHERS_AES256_GCM: Final = frozenset({"http://www.w3.org/2009/xmlenc11#aes256-gcm"})

_KDFS_PBKDF2: Final = frozenset({"PBKDF2", f"{_MANIFEST_URN}#pbkdf2"})
_KDFS_ARGON2ID: Final = frozenset({"urn:org:documentfoundation:names:experimental:office:manifest:argon2id", "urn:oasis:names:tc:opendocument:xmlns:manifest:1.5#argon2id"})
_KDF_OPENPGP: Final = "PGP"

# The empty name stands for an absent <manifest:start-key-generation> element,
# whose default is SHA1. The xmldsig#sha256 IRI is the one ODF 1.2 cites and
# LibreOffice writes; xmlenc#sha256 is the IRI the W3C actually defines.
_START_KEYS_SHA1: Final = frozenset({"", "SHA1", "http://www.w3.org/2000/09/xmldsig#sha1"})
_START_KEYS_SHA256: Final = frozenset({"http://www.w3.org/2000/09/xmldsig#sha256", "http://www.w3.org/2001/04/xmlenc#sha256"})

_CHECKSUMS_SHA1_1K: Final = frozenset({"SHA1/1K", f"{_MANIFEST_URN}#sha1-1k"})
_CHECKSUMS_SHA256_1K: Final = frozenset({f"{_MANIFEST_URN}#sha256-1k"})

# Child element local names carried inside a <manifest:encryption-data> block.
_EL_ENCRYPTION_DATA: Final = "encryption-data"
_EL_ALGORITHM: Final = "algorithm"
_EL_KEY_DERIVATION: Final = "key-derivation"
_EL_START_KEY: Final = "start-key-generation"
_CRYPTO_ELEMENTS: Final = frozenset({_EL_ENCRYPTION_DATA, _EL_ALGORITHM, _EL_KEY_DERIVATION, _EL_START_KEY})

# --- Sizes -----------------------------------------------------------------

_SHA1_BYTES: Final = 20
_SHA256_BYTES: Final = 32

_AES_BLOCK_BYTES: Final = 16
_AES_256_KEY_BYTES: Final = 32
_BLOWFISH_IV_BYTES: Final = 8
_GCM_IV_BYTES: Final = 12
_GCM_TAG_BYTES: Final = 16
_ARGON2_MIN_SALT_BYTES: Final = 8  # libargon2 ARGON2_MIN_SALT_LENGTH

# manifest:key-size defaults (ODF 1.3 Part 2 Section 4.16.7).
_DEFAULT_DERIVED_KEY_BYTES: Final = 16
_DEFAULT_START_KEY_BYTES: Final = 20

# The "/1K" checksum covers the first 1024 bytes of the compressed data; a hash
# line carries at most that much ciphertext for the same reason.
_CHECKSUM_WINDOW_BYTES: Final = 1024
_CIPHERTEXT_CAP_BYTES: Final = 1024

# ODF members are raw DEFLATE streams (no zlib header): negative window bits.
_RAW_DEFLATE_WBITS: Final = -15

# --- hashcat limits --------------------------------------------------------
#
# hashcat 7.1.2 module_18400.c / module_18600.c: the iteration token is four to
# six decimal digits, the salt is exactly 16 bytes, and the kernels decrypt the
# ciphertext token (8..1024 bytes) and hash all of it.

_HASHCAT_MODE_AES: Final = 18400
_HASHCAT_MODE_BLOWFISH: Final = 18600
_HASHCAT_MIN_ITERATIONS: Final = 1000
_HASHCAT_MAX_ITERATIONS: Final = 999999
_HASHCAT_SALT_BYTES: Final = 16
_HASHCAT_BLOWFISH_KEY_BYTES: Final = 16
_HASHCAT_MIN_CIPHERTEXT_BYTES: Final = 8
# A padded AES-CBC member holds at least 1024 bytes of compressed data only when
# it is longer than 1024 bytes, that is from 1040 stored bytes upwards.
_HASHCAT_MIN_AES_MEMBER_BYTES: Final = _CHECKSUM_WINDOW_BYTES + _AES_BLOCK_BYTES

# Modes for the verifiers kept outside the manifest.
_HASHCAT_MODE_SHA256: Final = 1400  # sha256($pass), the digest as hex
_HASHCAT_MODE_PBKDF2_SHA1: Final = 12000  # sha1:<iterations>:<base64 salt>:<base64 digest>
_HASHCAT_MODE_ISO_SHA512: Final = 25300
_HASHCAT_12000_MIN_DIGEST_BYTES: Final = 12  # module_12000.c: at least 16 Base64 characters
_HASHCAT_12000_MAX_SALT_BYTES: Final = 64

# --- Legacy SHA-1 ----------------------------------------------------------

_SHA1_BLOCK_BYTES: Final = 64
_SHA1_LENGTH_BYTES: Final = 8
_SHA1_STAGE_ROUNDS: Final = 20
_SHA1_ROUNDS: Final = 80
_SHA1_SCHEDULE_SEED_WORDS: Final = 16
_SHA1_INITIAL_STATE: Final = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
_WORD_MASK: Final = 0xFFFFFFFF
_WORD_BITS: Final = 32
# Message lengths (mod 64) for which the StarOffice SHA-1 pads differently.
_SHA1_LEGACY_REMAINDERS: Final = range(52, 56)


class OdfUnsupportedError(NotImplementedError):
    """Raised for a member this module cannot open with a password.

    Covers an OpenPGP-wrapped content key (no password exists), any algorithm
    name outside the known set, and parameters that do not fit the named
    algorithm. The message names the member and what was observed.
    """


@dataclass(frozen=True)
class OdfEntry:
    """Crypto parameters for one encrypted package member, from the manifest.

    Every field except :attr:`ciphertext` comes from that member's
    ``<manifest:encryption-data>`` block; string fields keep the raw manifest
    name and byte fields hold the Base64-decoded value. :attr:`full_path` is the
    member's name inside the ZIP and :attr:`ciphertext` holds its stored bytes
    once the package reader has fetched them (:func:`parse_manifest` leaves it
    empty).
    """

    full_path: str  # manifest:full-path -- member name / ciphertext location in the ZIP
    media_type: str  # manifest:media-type
    size: int  # manifest:size -- declared uncompressed plaintext length (0 when absent)
    checksum_type: str  # manifest:checksum-type ("" for AES-GCM, which has none)
    checksum: bytes  # manifest:checksum -- digest of the first <=1024 compressed bytes
    cipher: str  # manifest:algorithm-name
    iv: bytes  # manifest:initialisation-vector (8 B Blowfish / 16 B AES-CBC / 12 B AES-GCM)
    key_derivation: str  # manifest:key-derivation-name
    iterations: int  # manifest:iteration-count (PBKDF2 rounds; 0 when absent)
    key_size: int  # manifest:key-size, or its default when the attribute is absent
    salt: bytes  # manifest:salt
    start_key: str  # manifest:start-key-generation-name ("" when the element is absent => SHA-1)
    start_key_size: int  # manifest:start-key-generation/@key-size, default 20
    argon2_iterations: int | None = None  # argon2-iterations (t cost)
    argon2_memory: int | None = None  # argon2-memory in KiB (m cost)
    argon2_lanes: int | None = None  # argon2-lanes (p / parallelism)
    ciphertext: bytes = b""  # the member's stored encrypted bytes (filled from the ZIP)


@dataclass(frozen=True)
class OdfHashLine:
    """A password verifier formatted for a cracker.

    :attr:`value` is the line hashcat loads when :attr:`hashcat_mode` is set, and
    the toolkit's own self-describing line otherwise. :attr:`opt_value` is always
    the self-describing line. :attr:`description` says what the verifier is.
    :attr:`office_protect` is set for a verifier that uses the OOXML
    write-protection hash, whose lines belong to the ``$office-protect$`` family.
    """

    value: str
    opt_value: str
    hashcat_mode: int | None
    description: str
    office_protect: bool = False


# --- Classification --------------------------------------------------------


def _is_blowfish(entry: OdfEntry) -> bool:
    """Return True for the Blowfish CFB cipher."""
    return entry.cipher in _CIPHERS_BLOWFISH


def _is_aes_cbc(entry: OdfEntry) -> bool:
    """Return True for the AES-256-CBC cipher (W3C padding)."""
    return entry.cipher in _CIPHERS_AES256_CBC


def _uses_gcm(entry: OdfEntry) -> bool:
    """Return True for the AES-256-GCM cipher."""
    return entry.cipher in _CIPHERS_AES256_GCM


def _uses_pbkdf2(entry: OdfEntry) -> bool:
    """Return True for PBKDF2-HMAC-SHA1 key derivation."""
    return entry.key_derivation in _KDFS_PBKDF2


def _uses_argon2(entry: OdfEntry) -> bool:
    """Return True for Argon2id key derivation."""
    return entry.key_derivation in _KDFS_ARGON2ID


def uses_openpgp(entry: OdfEntry) -> bool:
    """Return True when the content key is wrapped with an OpenPGP public key.

    ``manifest:key-derivation-name="PGP"`` (ODF 1.3 Part 2 Section 4.16.9) means
    the symmetric key is carried in ``<manifest:encrypted-key>``, encrypted for
    a recipient's key pair. No password takes part.
    """
    return entry.key_derivation == _KDF_OPENPGP


def _uses_sha1_start(entry: OdfEntry) -> bool:
    """Return True when the start key is SHA-1 (also the default)."""
    return entry.start_key in _START_KEYS_SHA1


def _uses_sha256_start(entry: OdfEntry) -> bool:
    """Return True when the start key is SHA-256."""
    return entry.start_key in _START_KEYS_SHA256


def _uses_sha1_checksum(entry: OdfEntry) -> bool:
    """Return True when the checksum is SHA-1 over the first 1024 bytes."""
    return entry.checksum_type in _CHECKSUMS_SHA1_1K


def _uses_sha256_checksum(entry: OdfEntry) -> bool:
    """Return True when the checksum is SHA-256 over the first 1024 bytes."""
    return entry.checksum_type in _CHECKSUMS_SHA256_1K


def is_gap(entry: OdfEntry) -> bool:
    """Return True when the member uses Argon2id or AES-GCM.

    No hashcat or John the Ripper mode covers either, so such a member can only
    be opened here with a known password. See :func:`hashcat_mode` for the
    general question of whether a member's line is crackable.
    """
    return _uses_gcm(entry) or _uses_argon2(entry)


def _cipher_problems(entry: OdfEntry) -> list[str]:
    """Return what is wrong with the cipher, IV and key size, if anything."""
    if _is_blowfish(entry):
        wanted_iv, wanted_key = _BLOWFISH_IV_BYTES, None
    elif _is_aes_cbc(entry):
        wanted_iv, wanted_key = _AES_BLOCK_BYTES, _AES_256_KEY_BYTES
    elif _uses_gcm(entry):
        wanted_iv, wanted_key = _GCM_IV_BYTES, _AES_256_KEY_BYTES
    else:
        return [f"unrecognized cipher {entry.cipher!r}"]
    problems: list[str] = []
    if len(entry.iv) != wanted_iv:
        problems.append(f"the initialisation vector is {len(entry.iv)} bytes, the cipher needs {wanted_iv}")
    if entry.key_size <= 0 or (wanted_key is not None and entry.key_size != wanted_key):
        problems.append(f"key size {entry.key_size} does not fit the cipher")
    return problems


def _kdf_problems(entry: OdfEntry) -> list[str]:
    """Return what is wrong with the key derivation and start key, if anything."""
    problems: list[str] = []
    if _uses_pbkdf2(entry):
        if entry.iterations <= 0:
            problems.append("PBKDF2 key derivation has no positive manifest:iteration-count")
    elif _uses_argon2(entry):
        costs = (entry.argon2_iterations, entry.argon2_memory, entry.argon2_lanes)
        if any(cost is None or cost <= 0 for cost in costs):
            problems.append("Argon2id key derivation lacks a positive argon2-iterations, argon2-memory or argon2-lanes")
        if len(entry.salt) < _ARGON2_MIN_SALT_BYTES:
            problems.append(f"Argon2id needs a salt of at least {_ARGON2_MIN_SALT_BYTES} bytes, the manifest has {len(entry.salt)}")
    else:
        problems.append(f"unrecognized key derivation {entry.key_derivation!r}")
    if not (_uses_sha1_start(entry) or _uses_sha256_start(entry)):
        problems.append(f"unrecognized start-key generation {entry.start_key!r}")
    return problems


def _checksum_problems(entry: OdfEntry) -> list[str]:
    """Return what is wrong with the password checksum, if anything."""
    if _uses_gcm(entry):
        return []  # the authentication tag confirms the password
    if _uses_sha1_checksum(entry):
        wanted = _SHA1_BYTES
    elif _uses_sha256_checksum(entry):
        wanted = _SHA256_BYTES
    else:
        return [f"unrecognized checksum type {entry.checksum_type!r}"]
    if len(entry.checksum) != wanted:
        return [f"the checksum is {len(entry.checksum)} bytes, {entry.checksum_type!r} produces {wanted}"]
    return []


def unsupported_reason(entry: OdfEntry) -> str | None:
    """Return why this member cannot be opened with a password here, or None.

    None means every algorithm name is known and the parameters fit, so
    :func:`verify` and :func:`decrypt_entry` can test a password. Any other
    result is a sentence fragment naming the first thing found: an OpenPGP
    wrapped key, an unknown algorithm name, or a missing or misfitting value.
    """
    if uses_openpgp(entry):
        return "the content key is wrapped with an OpenPGP public key (key derivation 'PGP'), so no password opens it"
    problems = _cipher_problems(entry) + _kdf_problems(entry) + _checksum_problems(entry)
    return problems[0] if problems else None


def _require_supported(entry: OdfEntry) -> None:
    """Raise :class:`OdfUnsupportedError` unless a password can be tested against ``entry``."""
    reason = unsupported_reason(entry)
    if reason is not None:
        msg = f"ODF member {entry.full_path!r} is not supported: {reason}"
        raise OdfUnsupportedError(msg)


# --- Start keys ------------------------------------------------------------


def _rol32(value: int, count: int) -> int:
    """Rotate a 32-bit word left by ``count`` bits."""
    return ((value << count) | (value >> (_WORD_BITS - count))) & _WORD_MASK


def _sha1_choose(b: int, c: int, d: int) -> int:
    """SHA-1 round function for rounds 0-19."""
    return (b & c) | (~b & d)


def _sha1_parity(b: int, c: int, d: int) -> int:
    """SHA-1 round function for rounds 20-39 and 60-79."""
    return b ^ c ^ d


def _sha1_majority(b: int, c: int, d: int) -> int:
    """SHA-1 round function for rounds 40-59."""
    return (b & c) | (b & d) | (c & d)


_SHA1_STAGES: Final[tuple[tuple[Callable[[int, int, int], int], int], ...]] = (
    (_sha1_choose, 0x5A827999),
    (_sha1_parity, 0x6ED9EBA1),
    (_sha1_majority, 0x8F1BBCDC),
    (_sha1_parity, 0xCA62C1D6),
)


def _sha1_compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    """Apply the SHA-1 compression function (FIPS 180-4 Section 6.1.2) to one block."""
    words = list(struct.unpack(">16I", block))
    for index in range(_SHA1_SCHEDULE_SEED_WORDS, _SHA1_ROUNDS):
        words.append(_rol32(words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16], 1))
    a, b, c, d, e = state
    for index, word in enumerate(words):
        function, constant = _SHA1_STAGES[index // _SHA1_STAGE_ROUNDS]
        mixed = (_rol32(a, 5) + function(b, c, d) + e + constant + word) & _WORD_MASK
        a, b, c, d, e = mixed, a, _rol32(b, 30), c, d
    return tuple((old + new) & _WORD_MASK for old, new in zip(state, (a, b, c, d, e), strict=True))


def _staroffice_sha1(data: bytes) -> bytes:
    """Return the digest StarOffice / OpenOffice.org called SHA-1.

    Their implementation (still in LibreOffice as ``rtl_digest_SHA1``, core
    ``sal/rtl/digest.cxx`` ``endSHA``) starts a new block for the length field
    one word too early. For a message whose length is 52..55 modulo 64 it
    therefore zero-fills the current block and appends a further block holding
    only the bit length, where SHA-1 would fit the length into the current
    block. Every other length gives the standard digest.
    """
    remainder = len(data) % _SHA1_BLOCK_BYTES
    if remainder not in _SHA1_LEGACY_REMAINDERS:
        return _digest("sha1", data)
    fill = bytes(_SHA1_BLOCK_BYTES - remainder - 1)
    length_block = bytes(_SHA1_BLOCK_BYTES - _SHA1_LENGTH_BYTES) + (len(data) * 8).to_bytes(_SHA1_LENGTH_BYTES, "big")
    padded = data + b"\x80" + fill + length_block
    state: tuple[int, ...] = _SHA1_INITIAL_STATE
    for offset in range(0, len(padded), _SHA1_BLOCK_BYTES):
        state = _sha1_compress(state, padded[offset : offset + _SHA1_BLOCK_BYTES])
    return b"".join(word.to_bytes(4, "big") for word in state)


@dataclass(frozen=True)
class _StartKey:
    """One way of turning the password into the key-derivation input.

    :attr:`legacy_sha1` selects the StarOffice SHA-1 for a ``SHA1/1K`` checksum
    as well, which is how LibreOffice pairs the two.
    """

    key: bytes
    legacy_sha1: bool


def _start_keys(entry: OdfEntry, password: str) -> list[_StartKey]:
    """Return the start keys to try for ``password``, in LibreOffice's order.

    A SHA-256 start key has one form: SHA-256 of the UTF-8 password. For a SHA-1
    start key LibreOffice (core ``package/source/zippackage/ZipPackageStream.cxx``
    ``getDataStream``, keys from ``comphelper`` ``CreatePackageEncryptionData``)
    tries, until one verifies:

    1. SHA-1 of the UTF-8 password;
    2. the StarOffice SHA-1 of the UTF-8 password;
    3. SHA-256 of the UTF-8 password, for packages written by LibreOffice 3.5 /
       3.6 that use SHA-256 without declaring it;
    4. the StarOffice SHA-1 of the Windows-1252 password, as OpenOffice.org 1.x
       wrote it. A character outside Windows-1252 becomes ``?``.

    Duplicates are dropped, so an ASCII password of ordinary length costs two
    key derivations at most.
    """
    utf8 = password.encode("utf-8")
    sha256 = _StartKey(_digest("sha256", utf8), legacy_sha1=False)
    if _uses_sha256_start(entry):
        return [sha256]
    candidates = [
        _StartKey(_digest("sha1", utf8), legacy_sha1=False),
        _StartKey(_staroffice_sha1(utf8), legacy_sha1=True),
        sha256,
        _StartKey(_staroffice_sha1(password.encode("cp1252", errors="replace")), legacy_sha1=True),
    ]
    return list(dict.fromkeys(candidates))


# --- Key derivation and decryption -----------------------------------------


def _derive_key(entry: OdfEntry, start_key: bytes) -> bytes:
    """Stretch ``start_key`` to the cipher key.

    PBKDF2-HMAC-SHA1 over the manifest salt and iteration count, or Argon2id
    (version 1.3) over the manifest salt with the ``argon2-*`` costs. The start
    key, not the password, is the secret in both.
    """
    if _uses_argon2(entry):
        return argon2id(
            secret=start_key,
            salt=entry.salt,
            time_cost=entry.argon2_iterations or 0,
            memory_cost=entry.argon2_memory or 0,
            parallelism=entry.argon2_lanes or 0,
            hash_len=entry.key_size,
        )
    return pbkdf2_hmac_sha1(start_key, entry.salt, entry.iterations, entry.key_size)


def _decrypt_cipher(entry: OdfEntry, key: bytes, ciphertext: bytes) -> bytes | None:
    """Decrypt ``ciphertext`` with the member's cipher; None when AES-GCM rejects the key.

    AES-GCM takes the manifest IV as the nonce and everything after the 12-byte
    IV prefix (ciphertext followed by the 16-byte tag) as input, with no
    associated data. AES-CBC output still carries its padding. Blowfish runs in
    CFB mode with 64-bit feedback, a stream mode without padding.
    """
    if _uses_gcm(entry):
        try:
            return aes_gcm_decrypt(key, entry.iv, ciphertext[_GCM_IV_BYTES:], None)
        except InvalidTag:
            return None
    if _is_aes_cbc(entry):
        # CBC consumes whole blocks; a capped prefix may end inside one.
        usable = len(ciphertext) - (len(ciphertext) % _AES_BLOCK_BYTES)
        return aes_cbc_decrypt(key, entry.iv, ciphertext[:usable])
    return blowfish_cfb_decrypt(key, entry.iv, ciphertext)


def _strip_w3c_padding(plaintext: bytes) -> bytes | None:
    """Remove W3C block padding, or return None when the last byte is not a valid length.

    The last byte of the last block holds the number of padding bytes, 1..16;
    the other padding bytes are arbitrary (XML Encryption Section 5.2).
    """
    if not plaintext:
        return None
    pad = plaintext[-1]
    if not 1 <= pad <= min(_AES_BLOCK_BYTES, len(plaintext)):
        return None
    return plaintext[:-pad]


def _compressed_candidates(entry: OdfEntry, plaintext: bytes) -> list[bytes]:
    """Return the readings of decrypted bytes as the member's compressed data.

    Only AES-CBC is ambiguous. With the padding removed the bytes are the
    compressed data. The padded form is offered too once it reaches the checksum
    window, which covers a 1024-byte prefix of a longer member (the ciphertext a
    hash line carries) and a member whose last block is damaged.
    """
    if not _is_aes_cbc(entry):
        return [plaintext]
    unpadded = _strip_w3c_padding(plaintext)
    candidates = [] if unpadded is None else [unpadded]
    if len(plaintext) >= _CHECKSUM_WINDOW_BYTES:
        candidates.append(plaintext)
    return candidates


def _checksum(entry: OdfEntry, compressed: bytes, *, legacy_sha1: bool) -> bytes:
    """Return the member's checksum over the first 1024 bytes of ``compressed``."""
    window = compressed[:_CHECKSUM_WINDOW_BYTES]
    if _uses_sha256_checksum(entry):
        return _digest("sha256", window)
    return _staroffice_sha1(window) if legacy_sha1 else _digest("sha1", window)


def _verified_compressed(entry: OdfEntry, plaintext: bytes, *, legacy_sha1: bool) -> bytes | None:
    """Return the compressed data when its checksum matches the manifest, else None."""
    for candidate in _compressed_candidates(entry, plaintext):
        if compare_digest(_checksum(entry, candidate, legacy_sha1=legacy_sha1), entry.checksum):
            return candidate
    return None


def _decrypt_verified(entry: OdfEntry, password: str, ciphertext: bytes) -> bytes | None:
    """Return the member's compressed plaintext, or None when ``password`` is wrong.

    Each start key from :func:`_start_keys` is derived and tried once. AES-GCM is
    confirmed by its tag, the other ciphers by the manifest checksum.
    """
    decrypted: dict[bytes, bytes | None] = {}
    for candidate in _start_keys(entry, password):
        if candidate.key not in decrypted:
            decrypted[candidate.key] = _decrypt_cipher(entry, _derive_key(entry, candidate.key), ciphertext)
        plaintext = decrypted[candidate.key]
        if plaintext is None:
            continue
        verified = plaintext if _uses_gcm(entry) else _verified_compressed(entry, plaintext, legacy_sha1=candidate.legacy_sha1)
        if verified is not None:
            return verified
    return None


def _inflate(compressed: bytes) -> bytes:
    """Raw-DEFLATE-inflate a decrypted member.

    Bytes after the end of the stream are ignored and a truncated stream yields
    what it holds.
    """
    inflater = zlib.decompressobj(_RAW_DEFLATE_WBITS)
    return inflater.decompress(compressed) + inflater.flush()


def verify(entry: OdfEntry, password: str, ciphertext: bytes) -> bool:
    """Return True iff ``password`` opens the member stored as ``ciphertext``.

    ``ciphertext`` is the member's stored bytes. For Blowfish and AES-CBC the
    first 1024 bytes of a longer member are enough; AES-GCM needs all of it,
    because the tag authenticates the whole stream. Raises
    :class:`OdfUnsupportedError` when no password can be tested
    (:func:`unsupported_reason`).
    """
    _require_supported(entry)
    result = _decrypt_verified(entry, password, ciphertext) is not None
    logger.debug("ODF verify: %s (cipher=%s)", "pass" if result else "fail", entry.cipher)
    return result


def decrypt_entry(entry: OdfEntry, password: str, ciphertext: bytes) -> bytes:
    """Decrypt and inflate one member.

    ``ciphertext`` is the member's complete stored bytes. Raises
    :class:`~office_password_toolkit.errors.WrongPasswordError` when the
    password does not verify, :class:`OdfUnsupportedError` when no password can
    be tested, and ``ValueError`` when the verified data is not a DEFLATE
    stream.
    """
    _require_supported(entry)
    compressed = _decrypt_verified(entry, password, ciphertext)
    if compressed is None:
        failed = "GCM authentication tag mismatch" if _uses_gcm(entry) else "checksum mismatch"
        msg = f"incorrect password for ODF member {entry.full_path!r}: {failed}"
        raise WrongPasswordError(msg)
    try:
        return _inflate(compressed)
    except zlib.error as exc:
        msg = f"ODF member {entry.full_path!r} decrypted, but its compressed data is damaged: {exc}"
        raise ValueError(msg) from exc


# --- Hash lines for document-open encryption -------------------------------


def _hashcat_kdf_fits(entry: OdfEntry) -> bool:
    """Return True when the key derivation is one both hashcat ODF modes accept."""
    return _uses_pbkdf2(entry) and _HASHCAT_MIN_ITERATIONS <= entry.iterations <= _HASHCAT_MAX_ITERATIONS and len(entry.salt) == _HASHCAT_SALT_BYTES


def hashcat_mode(entry: OdfEntry, stored_size: int | None = None) -> int | None:
    """Return the hashcat mode that can crack this member's line, or None.

    ``stored_size`` is the member's stored length in the ZIP; it defaults to
    ``len(entry.ciphertext)``. Mode 18400 needs the SHA-256 / PBKDF2 /
    AES-256-CBC / SHA-256-1K shape and a member of at least 1040 stored bytes:
    the kernel hashes the decrypted bytes as they are, so a shorter member,
    whose checksum covers the data without its padding, never matches. Mode
    18600 needs the SHA-1 / PBKDF2 / Blowfish / SHA-1-1K shape with a 16-byte
    key; Blowfish has no padding, so a short member is fine.
    """
    size = len(entry.ciphertext) if stored_size is None else stored_size
    if unsupported_reason(entry) is not None or not _hashcat_kdf_fits(entry):
        return None
    if _is_aes_cbc(entry) and _uses_sha256_start(entry) and _uses_sha256_checksum(entry) and size >= _HASHCAT_MIN_AES_MEMBER_BYTES:
        return _HASHCAT_MODE_AES
    blowfish_shape = _is_blowfish(entry) and _uses_sha1_start(entry) and _uses_sha1_checksum(entry) and entry.key_size == _HASHCAT_BLOWFISH_KEY_BYTES
    if blowfish_shape and size >= _HASHCAT_MIN_CIPHERTEXT_BYTES:
        return _HASHCAT_MODE_BLOWFISH
    return None


def odf_hash_line(entry: OdfEntry) -> str:
    """Return the ``$odf$*...`` hash line for this member.

    For Blowfish and AES-CBC members this is the twelve-token odf2john /
    libreoffice2john layout that hashcat 18600 (``cipher_type`` 0) and 18400
    (``cipher_type`` 1) parse::

        $odf$ * cipher_type * checksum_type * iterations * key_size * checksum
              * iv_len * iv * salt_len * salt * unused(0) * ciphertext

    ``checksum`` / ``iv`` / ``salt`` / ``ciphertext`` are lowercase hex and the
    ciphertext is capped at 1024 bytes. Whether hashcat can crack the line is a
    separate question answered by :func:`hashcat_mode`. A member that uses
    Argon2id or AES-GCM gets the :func:`unified_odf_line` form instead.
    Requires :attr:`OdfEntry.ciphertext`. Raises :class:`OdfUnsupportedError`
    when no password can be tested.
    """
    _require_supported(entry)
    if is_gap(entry):
        return unified_odf_line(entry)
    tokens = [
        "$odf$",
        "1" if _is_aes_cbc(entry) else "0",
        "1" if _uses_sha256_checksum(entry) else "0",
        str(entry.iterations),
        str(entry.key_size),
        entry.checksum.hex(),
        str(len(entry.iv)),
        entry.iv.hex(),
        str(len(entry.salt)),
        entry.salt.hex(),
        "0",  # token 10 "unused" -- the parsers require 0
        entry.ciphertext[:_CIPHERTEXT_CAP_BYTES].hex(),
    ]
    return "*".join(tokens)


def unified_odf_line(entry: OdfEntry) -> str:
    """Return the self-describing ``$odf$*...`` line with named primitives.

    Grammar:
    ``$odf$*<startkey>*<kdf>*<cipher>*<iters>*<mem>*<lanes>*<salt>*<iv>*<checksum>*<ciphertext>``

    with ``sha1`` / ``sha256``, ``pbkdf2`` / ``argon2`` and ``blowfish`` /
    ``aes256`` / ``aes256gcm``. For AES-GCM the checksum field carries the
    16-byte tag, ``iters`` / ``mem`` / ``lanes`` are the Argon2id costs and the
    ciphertext is complete; otherwise the ciphertext is capped at 1024 bytes.
    Raises :class:`OdfUnsupportedError` when no password can be tested.
    """
    _require_supported(entry)
    startkey = "sha256" if _uses_sha256_start(entry) else "sha1"
    if _uses_argon2(entry):
        kdf, iters, mem, lanes = "argon2", entry.argon2_iterations, entry.argon2_memory, entry.argon2_lanes
    else:
        kdf, iters, mem, lanes = "pbkdf2", entry.iterations, 0, 0
    if _uses_gcm(entry):
        cipher = "aes256gcm"
        checksum_hex = entry.ciphertext[-_GCM_TAG_BYTES:].hex()
        ct_hex = entry.ciphertext[_GCM_IV_BYTES:-_GCM_TAG_BYTES].hex()
    else:
        cipher = "aes256" if _is_aes_cbc(entry) else "blowfish"
        checksum_hex = entry.checksum.hex()
        ct_hex = entry.ciphertext[:_CIPHERTEXT_CAP_BYTES].hex()
    return f"$odf$*{startkey}*{kdf}*{cipher}*{iters}*{mem}*{lanes}*{entry.salt.hex()}*{entry.iv.hex()}*{checksum_hex}*{ct_hex}"


# --- Hash lines for protection keys and the password to modify --------------
#
# ``table:protection-key`` / ``text:protection-key`` hold an unsalted digest of
# the password and ``*:protection-key-digest-algorithm`` names the digest
# (ODF 1.3 Part 3 Sections 19.698 and 19.699; the default is SHA-1). The text
# encoding of the password is not recorded. LibreOffice hashes UTF-16LE for
# SHA-1 and UTF-8 for SHA-256 when it writes a key, and when it checks one it
# accepts SHA-1 of UTF-16LE or UTF-8 (core ``sc/source/core/data/tabprotection.cxx``
# ``verifyPassword``; ``svl/source/misc/PasswordHelper.cxx``
# ``CompareHashPassword``, which also accepts UTF-16BE for a section).

_DIGEST_URIS_SHA1: Final = frozenset({"http://www.w3.org/2000/09/xmldsig#sha1"})
_DIGEST_URIS_SHA256: Final = frozenset({"http://www.w3.org/2000/09/xmldsig#sha256", "http://www.w3.org/2001/04/xmlenc#sha256"})
_DIGEST_URI_EXCEL: Final = "http://docs.oasis-open.org/office/ns/table/legacy-hash-excel"

_DIGEST_SHA1: Final = "sha1"
_DIGEST_SHA256: Final = "sha256"
_DIGEST_EXCEL: Final = "xl"
_DIGEST_EXCEL_SHA1: Final = "xl-sha1"
_DIGEST_UNKNOWN: Final = "unknown"

_KEY_DESCRIPTIONS: Final[dict[str, str]] = {
    _DIGEST_SHA1: "unsalted SHA-1 of the password; the text encoding is not recorded: LibreOffice writes UTF-16LE (hashcat -m 170 on the hex digest) and also accepts UTF-8 (hashcat -m 100)",
    _DIGEST_SHA256: "unsalted SHA-256 of the UTF-8 password (hashcat -m 1400)",
    _DIGEST_EXCEL: "16-bit legacy Excel hash of the password; any password with the same 16-bit hash satisfies it",
    _DIGEST_EXCEL_SHA1: "SHA-1 of the 16-bit legacy Excel hash of the password; any password with the same 16-bit hash satisfies it",
    _DIGEST_UNKNOWN: "digest of the password with an algorithm this toolkit does not recognise",
}


def _key_digest_name(key: bytes, algorithm: str, algorithm_2: str) -> str:
    """Name the digest behind a protection key: sha1, sha256, xl, xl-sha1 or unknown.

    An absent algorithm attribute means SHA-1 in the specification; LibreOffice
    writes a SHA-256 section key without the attribute in ODF 1.0 / 1.1 files and
    tells the two apart by length, so the length decides here as well.
    """
    if algorithm == _DIGEST_URI_EXCEL:
        if not algorithm_2:
            return _DIGEST_EXCEL
        return _DIGEST_EXCEL_SHA1 if algorithm_2 in _DIGEST_URIS_SHA1 and len(key) == _SHA1_BYTES else _DIGEST_UNKNOWN
    if algorithm_2:
        return _DIGEST_UNKNOWN
    if len(key) == _SHA1_BYTES and (not algorithm or algorithm in _DIGEST_URIS_SHA1):
        return _DIGEST_SHA1
    if len(key) == _SHA256_BYTES and (not algorithm or algorithm in _DIGEST_URIS_SHA256):
        return _DIGEST_SHA256
    return _DIGEST_UNKNOWN


def protection_key_line(key: bytes, algorithm: str = "", algorithm_2: str = "") -> OdfHashLine:
    """Format a ``*:protection-key`` verifier.

    ``algorithm`` and ``algorithm_2`` are the values of
    ``*:protection-key-digest-algorithm`` and ``-algorithm-2`` (empty when
    absent). The self-describing line is
    ``$odf-protect$*<digest>*digest*0**<key hex>``. A SHA-256 key is also a
    hashcat 1400 line (the bare hex digest). A SHA-1 key gets no mode because
    the encoding of the hashed password is unknown: the same digest loads under
    mode 170 (UTF-16LE) and mode 100 (UTF-8), and only one of them can match.
    """
    digest_name = _key_digest_name(key, algorithm, algorithm_2)
    opt_value = f"$odf-protect$*{digest_name}*digest*0**{key.hex()}"
    description = _KEY_DESCRIPTIONS[digest_name]
    if digest_name == _DIGEST_SHA256:
        return OdfHashLine(value=key.hex(), opt_value=opt_value, hashcat_mode=_HASHCAT_MODE_SHA256, description=description)
    return OdfHashLine(value=opt_value, opt_value=opt_value, hashcat_mode=None, description=description)


def _b64_or_none(value: str) -> bytes | None:
    """Base64-decode ``value``; None when it is empty or not Base64."""
    try:
        decoded = base64.b64decode(value, validate=True)
    except ValueError:
        return None
    return decoded or None


def _pbkdf2_modify_line(iterations: int, salt: bytes, digest: bytes) -> OdfHashLine:
    """Format a PBKDF2-HMAC-SHA1 ``ModifyPasswordInfo`` verifier."""
    opt_value = f"$odf-protect$*sha1*pbkdf2*{iterations}*{salt.hex()}*{digest.hex()}"
    description = f"PBKDF2-HMAC-SHA1 of the UTF-8 password, {iterations} iterations, {len(digest)}-byte result"
    loadable = 0 < iterations <= _HASHCAT_MAX_ITERATIONS and len(salt) <= _HASHCAT_12000_MAX_SALT_BYTES and _HASHCAT_12000_MIN_DIGEST_BYTES <= len(digest) <= _SHA1_BYTES
    if not loadable:
        return OdfHashLine(value=opt_value, opt_value=opt_value, hashcat_mode=None, description=description)
    value = f"sha1:{iterations}:{base64.b64encode(salt).decode('ascii')}:{base64.b64encode(digest).decode('ascii')}"
    return OdfHashLine(value=value, opt_value=opt_value, hashcat_mode=_HASHCAT_MODE_PBKDF2_SHA1, description=f"{description} (hashcat -m {_HASHCAT_MODE_PBKDF2_SHA1})")


def _iso_modify_line(algorithm: str, iterations: int, salt_b64: str, digest_b64: str) -> OdfHashLine:
    """Format a ``ModifyPasswordInfo`` verifier that uses the OOXML write-protection hash."""
    opt_value = unified_protect_line(algorithm, "iso", iterations, salt_b64, digest_b64)
    description = f"{algorithm} write-protection hash of the UTF-16LE password, salt prepended, {iterations} iterations"
    try:
        value = hash_line_25300(salt_b64, digest_b64, iterations)
    except ValueError:
        # Not the SHA-512 / 100000 / 16-byte-salt shape hashcat 25300 is limited to.
        return OdfHashLine(value=opt_value, opt_value=opt_value, hashcat_mode=None, description=description, office_protect=True)
    return OdfHashLine(value=value, opt_value=opt_value, hashcat_mode=_HASHCAT_MODE_ISO_SHA512, description=f"{description} (hashcat -m {_HASHCAT_MODE_ISO_SHA512})", office_protect=True)


def modify_password_line(algorithm: str, iterations: int, salt_b64: str, digest_b64: str) -> OdfHashLine | None:
    """Format the ``ModifyPasswordInfo`` verifier of a password to modify.

    LibreOffice keeps the record in ``settings.xml`` with four items:
    ``algorithm-name``, ``salt``, ``iteration-count`` and ``hash`` (core
    ``comphelper/source/misc/docpasswordhelper.cxx``). For ``PBKDF2`` the hash is
    PBKDF2-HMAC-SHA1 over the UTF-8 password, which is hashcat mode 12000. Any
    other algorithm name selects the OOXML write-protection hash
    (``H(salt || UTF-16LE password)`` iterated with an appended counter), which
    is hashcat mode 25300 in its SHA-512 / 100000 shape. Returns None when an
    item is missing or not Base64, so that nothing unverifiable is emitted.
    """
    salt = _b64_or_none(salt_b64)
    digest = _b64_or_none(digest_b64)
    if not algorithm or iterations <= 0 or salt is None or digest is None:
        return None
    if algorithm == "PBKDF2":
        return _pbkdf2_modify_line(iterations, salt, digest)
    return _iso_modify_line(algorithm, iterations, salt_b64, digest_b64)


# --- Manifest parsing ------------------------------------------------------


def _local_name(qualified: str) -> str:
    """Return the local part of a namespace-qualified XML name (drop the prefix)."""
    return qualified.rsplit(":", 1)[-1]


def _attr_map(attrs: dict[str, str]) -> dict[str, str]:
    """Re-key an expat attribute dict by local name (drop the namespace prefix)."""
    # Local names within one element are unique in the manifest schema, so a flat
    # map is safe (manifest:full-path -> full-path, loext:argon2-memory -> argon2-memory).
    return {_local_name(name): value for name, value in attrs.items()}


def _b64(value: str) -> bytes:
    """Base64-decode a manifest attribute value (empty string -> empty bytes).

    White space is allowed in ``base64Binary`` and is dropped. Any other
    character outside the Base64 alphabet raises ``ValueError``: the lenient
    decoder would discard it and hand back a different value.
    """
    compact = "".join(value.split())
    if not compact:
        return b""
    return base64.b64decode(compact, validate=True)


def _opt_int(value: str | None) -> int | None:
    """Parse an optional decimal attribute; return None when absent or empty."""
    if value is None or value == "":
        return None
    return int(value)


def _derived_key_size(declared: int | None, cipher: str) -> int:
    """Return the derived key length: the attribute, the cipher's own size, or 16.

    The AES-256 names fix the key at 32 bytes. A cipher that does not fix its
    key length (Blowfish) falls back to the specification default of 16.
    """
    if declared is not None:
        return declared
    if cipher in _CIPHERS_AES256_CBC or cipher in _CIPHERS_AES256_GCM:
        return _AES_256_KEY_BYTES
    return _DEFAULT_DERIVED_KEY_BYTES


class _ManifestReader:
    """Streaming collector for ``META-INF/manifest.xml`` crypto blocks.

    Driven by :mod:`xml.parsers.expat` start/end callbacks -- no tree is built
    and no external entity is resolved. For each ``<manifest:file-entry>`` it
    buffers the ``<encryption-data>`` / ``<algorithm>`` / ``<key-derivation>`` /
    ``<start-key-generation>`` children and emits one :class:`OdfEntry` per
    encrypted member when the entry closes.
    """

    def __init__(self) -> None:
        """Initialise the collector state."""
        self.entries: list[OdfEntry] = []
        self._in_entry = False
        self._fe_attrs: dict[str, str] = {}
        self._elements: dict[str, dict[str, str]] = {}

    def start_element(self, name: str, attrs: dict[str, str]) -> None:
        """Handle an expat start-element event (also fires for self-closing tags)."""
        local = _local_name(name)
        if local == "file-entry":
            # A new member begins -- reset the per-entry accumulator.
            self._in_entry = True
            self._fe_attrs = _attr_map(attrs)
            self._elements = {}
            return
        if self._in_entry and local in _CRYPTO_ELEMENTS:
            self._elements[local] = _attr_map(attrs)

    def end_element(self, name: str) -> None:
        """Handle an expat end-element event, finalising a file-entry."""
        if _local_name(name) == "file-entry" and self._in_entry:
            built = self._build()
            if built is not None:
                self.entries.append(built)
            self._in_entry = False

    def _build(self) -> OdfEntry | None:
        """Assemble an :class:`OdfEntry` for the current member, or None if unencrypted."""
        enc = self._elements.get(_EL_ENCRYPTION_DATA)
        if enc is None:
            # No <encryption-data> child -> this member is stored in the clear.
            return None

        alg = self._elements.get(_EL_ALGORITHM, {})
        kdf = self._elements.get(_EL_KEY_DERIVATION, {})
        start = self._elements.get(_EL_START_KEY, {})
        cipher = alg.get("algorithm-name", "")
        start_key_size = _opt_int(start.get("key-size"))

        return OdfEntry(
            full_path=self._fe_attrs.get("full-path", ""),
            media_type=self._fe_attrs.get("media-type", ""),
            size=_opt_int(self._fe_attrs.get("size")) or 0,
            checksum_type=enc.get("checksum-type", ""),
            checksum=_b64(enc.get("checksum", "")),
            cipher=cipher,
            iv=_b64(alg.get("initialisation-vector", "")),
            key_derivation=kdf.get("key-derivation-name", ""),
            iterations=_opt_int(kdf.get("iteration-count")) or 0,
            key_size=_derived_key_size(_opt_int(kdf.get("key-size")), cipher),
            salt=_b64(kdf.get("salt", "")),
            start_key=start.get("start-key-generation-name", ""),
            start_key_size=_DEFAULT_START_KEY_BYTES if start_key_size is None else start_key_size,
            argon2_iterations=_opt_int(kdf.get("argon2-iterations")),
            argon2_memory=_opt_int(kdf.get("argon2-memory")),
            argon2_lanes=_opt_int(kdf.get("argon2-lanes")),
        )


def parse_manifest(manifest_xml: bytes) -> list[OdfEntry]:
    """Parse ``META-INF/manifest.xml`` into one :class:`OdfEntry` per encrypted member.

    Members without ``<manifest:encryption-data>`` are skipped, so an
    unencrypted package yields ``[]``. Every encrypted member is returned
    whatever its algorithms are; :func:`unsupported_reason` says whether a
    password can be tested against it. Absent ``manifest:key-size`` attributes
    are filled with their defaults. :attr:`OdfEntry.ciphertext` is left empty
    and must be filled from the member's stored ZIP bytes. Raises
    ``xml.parsers.expat.ExpatError`` for malformed XML and ``ValueError`` for a
    value that is not a number or not Base64.
    """
    reader = _ManifestReader()
    parser = xml.parsers.expat.ParserCreate()
    parser.StartElementHandler = reader.start_element
    parser.EndElementHandler = reader.end_element
    # expat consumes the raw bytes and honours the XML declaration's encoding/BOM.
    is_final = True  # single-shot parse: the whole document is supplied at once
    parser.Parse(manifest_xml, is_final)
    logger.debug("ODF manifest: %d encrypted entries", len(reader.entries))
    return reader.entries
