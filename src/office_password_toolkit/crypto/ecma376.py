# SPDX-License-Identifier: Apache-2.0
r"""ECMA-376 document-open encryption: Standard (2007) and Agile (2010/2013+).

This module is the heart of the toolkit's slow-hash support. It parses the
``\EncryptionInfo`` stream of an encrypted Office Open XML document, emits the
``$office$*...`` hash line consumed by hashcat/John, verifies a candidate
password against the stored verifier, and -- once the password is known --
decrypts the ``\EncryptedPackage`` stream back to the original OPC ZIP.

Two schemes live here, distinguished on disk by the version words at the head
of ``\EncryptionInfo`` ([MS-OFFCRYPTO] Section 2.1.4):

* **Standard** (``vMinor == 0x0002``) -- Office 2007. Fixed binary layout,
  AES-ECB, a bespoke SHA-1 key-derivation spun 50000 times. hashcat mode 9400,
  hash-line proxy ``2007``. See [MS-OFFCRYPTO] Section 2.3.4.5-2.3.4.9.
* **Agile** (``vMajor == vMinor == 0x0004``) -- Office 2010 and later. An XML
  descriptor names every parameter: hash, cipher, chaining mode (CBC or 8-bit
  CFB), key size, spin count and salt, plus a ``dataIntegrity`` HMAC over the
  encrypted package. The KDF is a spin loop finalised with an 8-byte block key
  per protected field. hashcat ingests only two exact parameter sets: mode 9500
  (SHA-1/AES-128-CBC, proxy ``2010``) and mode 9600 (SHA-512/AES-256-CBC, proxy
  ``2013``), both pinned to spinCount 100000 and a 16-byte salt -- see
  :func:`hashcat_mode`. See [MS-OFFCRYPTO] Section 2.3.4.10-2.3.4.15.

Design notes for the reader who knows Python but not the format:

* Every integer inside the container is little-endian.
* Passwords are hashed as UTF-16LE with no BOM and no terminating NUL -- the
  single most common implementation mistake ([MS-OFFCRYPTO] Section 2.3.4.7 /
  2.3.4.11).
* The document-open KDF *prepends* the 4-byte iterator inside the spin loop and
  finishes with a trailing block key. This is the opposite of the ISO
  worksheet-protection KDF (Section 2.4.2.4), which appends the iterator and has
  no block key; getting prepend-vs-append wrong silently breaks everything.
* The agile descriptor is attacker-controlled XML. It is read with expat in
  namespace mode; a document type declaration is refused outright, so no entity
  (internal or external) can ever be defined or expanded.

Error contract: a version header that is simply not ECMA-376 password encryption
(CryptoAPI RC4, extensible/IRM, unknown version) raises ``ValueError`` so the
caller can route the stream elsewhere. A stream that *is* standard or agile but
is truncated or malformed raises :class:`UnreadableFileError`. A well-formed
agile descriptor without a password key encryptor, and a decrypt request for a
cipher or chaining mode that is not implemented, raise
:class:`UnsupportedEncryptionError`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import xml.parsers.expat
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from office_password_toolkit.crypto import ciphers, hashes
from office_password_toolkit.errors import UnreadableFileError, WrongPasswordError

logger = logging.getLogger(__name__)

# --- On-disk discriminators ([MS-OFFCRYPTO] Section 2.1.4 / 2.3.4.5 / 2.3.4.10) ---
_VERSION_MINOR_STANDARD: Final = 0x0002  # standard (and legacy CryptoAPI) encryption
_VERSION_MINOR_EXTENSIBLE: Final = 0x0003  # extensible / IRM -- not password-recoverable
_VERSION_MINOR_AGILE: Final = 0x0004  # agile encryption
_INFO_HEADER_SIZE: Final = 8  # EncryptionVersionInfo (4 bytes) + flags/reserved (4 bytes)

# --- EncryptionHeader constants ([MS-OFFCRYPTO] Section 2.3.1 / 2.3.2) ---
_FLAG_AES: Final = 0x20  # EncryptionHeaderFlags fAES bit -- set only for ECMA-376 AES
_ALGID_RC4: Final = 0x00006801  # CryptoAPI RC4 -- a *different* scheme, rejected here
# AlgID -> AES key length in bits, used when KeySize is absent/zero.
_ALGID_KEY_BITS: Final[dict[int, int]] = {
    0x0000660E: 128,
    0x0000660F: 192,
    0x00006610: 256,
}
_HEADER_SIZE_OFFSET: Final = 8  # EncryptionHeaderSize sits right after the 8-byte stream header
_HEADER_OFFSET: Final = 12  # first byte of the EncryptionHeader
_HEADER_FIXED_SIZE: Final = 32  # the eight fixed DWORDs that precede CSPName
_U32: Final = 4  # width of a little-endian DWORD

# --- KDF constants ---
_STANDARD_SPIN_COUNT: Final = 50000  # fixed iteration count ([MS-OFFCRYPTO] Section 2.3.4.7)
_SHA1_SIZE: Final = 20  # SHA-1 digest length in bytes
_SHA512_SIZE: Final = 64  # SHA-512 digest length in bytes
_HMAC_BLOCK: Final = 64  # ipad/opad buffer length ([MS-OFFCRYPTO] Section 2.3.4.7)
_IPAD: Final = 0x36  # inner-pad byte for the key-expansion step
_OPAD: Final = 0x5C  # outer-pad byte for the key-expansion step
_KDF_PAD_BYTE: Final = 0x36  # right-pad byte when Hfinal is shorter than keyBits/8

# --- Cipher constants ---
_AES_BLOCK: Final = 16  # AES block size in bytes; also the standard-scheme block/IV size
_SEGMENT_SIZE: Final = 4096  # agile bulk-data segment length ([MS-OFFCRYPTO] Section 2.3.4.15)
_STREAM_SIZE_PREFIX: Final = 8  # \EncryptedPackage 8-byte LE plaintext-length prefix
# The two values of the agile cipherChaining attribute ([MS-OFFCRYPTO] Section 2.3.4.10):
# block chaining, and cipher feedback "with an 8-bit window" (CFB-8).
_CHAINING_CBC: Final = "ChainingModeCBC"
_CHAINING_CFB: Final = "ChainingModeCFB"
_CHAINING_ECB: Final = "ChainingModeECB"  # label this module gives the standard scheme
# cipherAlgorithm values the CBC dispatcher in :mod:`ciphers` implements.
_KNOWN_CIPHERS: Final = frozenset({"AES", "DESX", "3DES", "3DES_112", "DES", "RC2"})
_CIPHER_AES: Final = "AES"
_ZIP_LOCAL_HEADER: Final = b"PK\x03\x04"  # first bytes of every OPC package

# --- What hashcat's three ECMA-376 modes accept (module_09400.c / 09500 / 09600) ---
_MODE_STANDARD: Final = 9400  # $office$*2007: AES-128/256, SHA-1, 20-byte verifier hash
_MODE_AGILE_2010: Final = 9500  # $office$*2010: SHA-1 / AES-128-CBC
_MODE_AGILE_2013: Final = 9600  # $office$*2013: SHA-512 / AES-256-CBC
_HASHCAT_SPIN_COUNT: Final = 100_000  # the only agile spinCount the parsers accept
_HASHCAT_SALT_SIZE: Final = 16  # saltSize token must be 16; salt token is 32 hex digits
_HASHCAT_VERIFIER_SIZE: Final = 16  # encrypted-verifier token is 32 hex digits
_HASHCAT_AGILE_HASH_TOKEN: Final = 32  # agile verifier-hash token is 64 hex digits
_KEY_BITS_128: Final = 128  # AES-128 key length in bits
_KEY_BITS_256: Final = 256  # AES-256 key length in bits
# (hashlib name, keyBits, hashSize) -> (mode, version proxy) for the agile scheme.
_AGILE_MODES: Final[dict[tuple[str, int, int], tuple[int, str]]] = {
    ("sha1", _KEY_BITS_128, _SHA1_SIZE): (_MODE_AGILE_2010, "2010"),
    ("sha512", _KEY_BITS_256, _SHA512_SIZE): (_MODE_AGILE_2013, "2013"),
}

# --- Agile block keys ([MS-OFFCRYPTO] Section 2.3.4.13 / 2.3.4.14) ---
# Appended after the spun hash before the finalisation hash so that the three
# derived keys (verifier input, verifier hash, intermediate) never collide.
_BLOCK_KEY_VERIFIER_INPUT: Final = b"\xfe\xa7\xd2\x76\x3b\x4b\x9e\x79"  # derives the encryptedVerifierHashInput key
_BLOCK_KEY_VERIFIER_VALUE: Final = b"\xd7\xaa\x0f\x6d\x30\x61\x34\x4e"  # derives the encryptedVerifierHashValue key
_BLOCK_KEY_INTERMEDIATE: Final = b"\x14\x6e\x0b\xe7\xab\xac\xd0\xd6"  # derives the intermediate key for bulk decryption
# Hashed with the keyData salt to give the IVs of the two dataIntegrity fields.
_BLOCK_KEY_HMAC_KEY: Final = b"\x5f\xb2\xad\x01\x0c\xb9\xe1\xf6"  # IV seed for encryptedHmacKey
_BLOCK_KEY_HMAC_VALUE: Final = b"\xa0\x67\x7f\x02\xb2\x2c\x84\x33"  # IV seed for encryptedHmacValue

# --- Hash-name normalisation ---
# Map the spec's ASCII algorithm strings (agile) to hashlib names. Keys are
# uppercased with hyphens stripped so "SHA-512", "SHA512" and "sha512" all match.
_HASH_ALIASES: Final[dict[str, str]] = {
    "SHA1": "sha1",
    "SHA256": "sha256",
    "SHA384": "sha384",
    "SHA512": "sha512",
    "MD5": "md5",
    "MD4": "md4",
    "MD2": "md2",
}
# Compression-function input block length per hash, the "B" of HMAC (RFC 2104).
_HASH_BLOCK_SIZES: Final[dict[str, int]] = {
    "md2": 16,
    "md4": 64,
    "md5": 64,
    "sha1": 64,
    "sha256": 64,
    "sha384": 128,
    "sha512": 128,
}

# --- Agile descriptor vocabulary ([MS-OFFCRYPTO] Section 2.3.4.10) ---
# expat in namespace mode reports every name as "<namespace URI> <local name>".
_NS_SEPARATOR: Final = " "
_NS_ENCRYPTION: Final = "http://schemas.microsoft.com/office/2006/encryption"
_NS_P: Final = "http://schemas.microsoft.com/office/2006/keyEncryptor/password"  # the key encryptor that wraps the package key for a password (conventional prefix p:)
_TAG_ENCRYPTION: Final = _NS_ENCRYPTION + _NS_SEPARATOR + "encryption"
_TAG_KEY_DATA: Final = _NS_ENCRYPTION + _NS_SEPARATOR + "keyData"
_TAG_DATA_INTEGRITY: Final = _NS_ENCRYPTION + _NS_SEPARATOR + "dataIntegrity"
_TAG_KEY_ENCRYPTOR: Final = _NS_ENCRYPTION + _NS_SEPARATOR + "keyEncryptor"
_TAG_PASSWORD_KEY: Final = _NS_P + _NS_SEPARATOR + "encryptedKey"


class UnsupportedEncryptionError(NotImplementedError):
    r"""The ``\EncryptionInfo`` stream is valid, but this toolkit cannot work on it with a password.

    Raised for an agile descriptor that carries no password key encryptor (the
    package key is wrapped for a certificate only), and for a decrypt request
    whose cipher or chaining mode is not implemented. It is deliberately not a
    :class:`ValueError`: the file is encrypted and correctly described, so a
    caller must never mistake this for "not encrypted" or "wrong password".
    """


class EncryptionKind(StrEnum):
    r"""Which ECMA-376 document-open scheme an ``\EncryptionInfo`` stream uses."""

    STANDARD = "standard"  # Office 2007, fixed binary layout, AES-ECB (hashcat 9400)
    AGILE = "agile"  # Office 2010+, XML descriptor (hashcat 9500/9600 for two exact tuples)


@dataclass(frozen=True)
class EncryptionInfo:
    r"""Normalised parse of an ``\EncryptionInfo`` stream for either scheme.

    The shared fields (``salt`` through ``enc_verifier_hash``) are all a handler
    needs to emit a hash line or verify a password. The ``key_data_*`` /
    ``enc_key_value`` / ``enc_hmac_*`` fields are populated only for the agile
    scheme and only matter when decrypting the bulk ``\EncryptedPackage`` stream.
    """

    kind: EncryptionKind
    version_major: int  # EncryptionVersionInfo.vMajor
    version_minor: int  # EncryptionVersionInfo.vMinor
    salt: bytes  # PasswordKeyEncryptor / EncryptionVerifier salt (KDF salt and IV)
    key_bits: int  # derived-key length in bits (128/192/256)
    spin_count: int  # KDF iterations (50000 fixed for standard; free for agile)
    hash_algorithm: str  # e.g. "SHA-1", "SHA512"
    cipher_algorithm: str  # e.g. "AES"
    cipher_chaining: str  # "ChainingModeCBC" / "ChainingModeCFB" (agile) or "ChainingModeECB" (standard)
    block_size: int  # cipher block size in bytes (also the IV length)
    hash_size: int  # verifier hash length in bytes (20 for SHA-1, 64 for SHA-512)
    enc_verifier: bytes  # encrypted random verifier (hashcat "encVerifier")
    enc_verifier_hash: bytes  # encrypted hash of the verifier (hashcat "encVerifierHash")
    # --- Agile-only: material for decrypting the bulk package (None for standard) ---
    enc_key_value: bytes | None = None  # encrypted intermediate/bulk key
    key_data_salt: bytes | None = None  # <keyData> saltValue (bulk segment IV seed)
    key_data_hash_algorithm: str | None = None  # <keyData> hashAlgorithm
    key_data_cipher_algorithm: str | None = None  # <keyData> cipherAlgorithm
    key_data_cipher_chaining: str | None = None  # <keyData> cipherChaining
    key_data_key_bits: int | None = None  # <keyData> keyBits (intermediate-key length)
    key_data_block_size: int | None = None  # <keyData> blockSize
    key_data_hash_size: int | None = None  # <keyData> hashSize
    enc_hmac_key: bytes | None = None  # <dataIntegrity> encryptedHmacKey
    enc_hmac_value: bytes | None = None  # <dataIntegrity> encryptedHmacValue

    @property
    def salt_size(self) -> int:
        """Salt length in bytes -- the ``saltSize`` token in the hash line."""
        return len(self.salt)


@dataclass(frozen=True)
class _Suite:
    """One cipher configuration: the algorithm, its chaining mode and its block size."""

    cipher: str  # cipherAlgorithm attribute value
    chaining: str  # cipherChaining attribute value
    block_size: int  # blockSize attribute value (IV length)


# --- Low-level primitives -------------------------------------------------


def _hashlib_name(spec_name: str) -> str:
    """Resolve a spec algorithm string (e.g. ``"SHA-512"``) to a hashlib name.

    Returns the hashlib-compatible name for SHA-1/256/384/512 and MD5. Also accepts
    MD4 and MD2 (handled by ``hashes.digest()``'s pure-Python fallback).
    Raises ``ValueError`` for unknown names.
    """
    key = spec_name.strip().upper().replace("-", "")
    name = _HASH_ALIASES.get(key)
    if name is None:
        msg = f"unknown hash algorithm {spec_name!r}"
        raise ValueError(msg)
    # MD4/MD2 are handled by hashes.digest()'s pure-Python fallback; skip the hashlib probe.
    if name in ("md4", "md2"):
        return name
    try:
        hashlib.new(name, usedforsecurity=False)
    except (ValueError, TypeError) as exc:
        msg = f"hash algorithm {spec_name!r} is not available in this OpenSSL build"
        raise ValueError(msg) from exc
    return name


def _fit(data: bytes, size: int) -> bytes:
    """Fit ``data`` to exactly ``size`` bytes per [MS-OFFCRYPTO] Section 2.3.4.12.

    Truncate if too long; right-pad with ``0x36`` if too short. Used to shape a
    salt/hash into an IV of the cipher's block size. For AES the salt is already
    16 bytes, so this is a no-op there.
    """
    if len(data) >= size:
        return data[:size]
    return data + bytes([_KDF_PAD_BYTE]) * (size - len(data))


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    """XOR two equal-length byte strings."""
    size = len(left)
    return (int.from_bytes(left, "big") ^ int.from_bytes(right, "big")).to_bytes(size, "big")


def _hmac(hashlib_name: str, key: bytes, message: bytes) -> bytes:
    """Compute HMAC (RFC 2104) with any hash this module supports, including MD2 and MD4."""
    block = _HASH_BLOCK_SIZES[hashlib_name]
    if len(key) > block:
        key = hashes.digest(hashlib_name, key)
    padded = key.ljust(block, b"\x00")
    inner = hashes.digest(hashlib_name, bytes(byte ^ _IPAD for byte in padded) + message)
    return hashes.digest(hashlib_name, bytes(byte ^ _OPAD for byte in padded) + inner)


# --- Agile cipher dispatch (CBC and 8-bit CFB) ------------------------------


def _require_aes_for_cfb(cipher: str) -> None:
    """Refuse cipher feedback for anything but AES, the only cipher it is implemented for."""
    if cipher.upper() != _CIPHER_AES:
        msg = f"cipherChaining {_CHAINING_CFB!r} is implemented for AES only, not cipherAlgorithm {cipher!r}"
        raise ValueError(msg)


def _cfb8_keystream(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Return the CFB-8 keystream that covers ``ciphertext``.

    In 8-bit cipher feedback the shift register for byte ``i`` is the last
    ``blockSize`` bytes of ``IV || C[0..i-1]`` and the keystream byte is the first
    byte of its encryption. Every register is known from the ciphertext alone, so
    all of them are encrypted in one pass.
    """
    stream = iv + ciphertext
    registers = b"".join(stream[index : index + _AES_BLOCK] for index in range(len(ciphertext)))
    return ciphers.aes_ecb_encrypt_block(key, registers)[::_AES_BLOCK]


def _cfb8_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES CFB-8 decrypt (the agile ``ChainingModeCFB``)."""
    if not data:
        return b""
    return _xor_bytes(data, _cfb8_keystream(key, iv, data))


def _cfb8_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES CFB-8 encrypt: each ciphertext byte feeds the register for the next one."""
    register = iv
    out = bytearray()
    for byte in data:
        cipher_byte = byte ^ ciphers.aes_ecb_encrypt_block(key, register)[0]
        out.append(cipher_byte)
        register = register[1:] + bytes([cipher_byte])
    return bytes(out)


def _suite_decrypt(suite: _Suite, key: bytes, iv: bytes, data: bytes) -> bytes:
    """Decrypt ``data`` with the cipher and chaining mode an agile element declares."""
    if suite.chaining == _CHAINING_CBC:
        return ciphers.cbc_decrypt(suite.cipher, key, iv, data)
    if suite.chaining == _CHAINING_CFB:
        _require_aes_for_cfb(suite.cipher)
        return _cfb8_decrypt(key, iv, data)
    msg = f"unsupported cipherChaining {suite.chaining!r}"
    raise ValueError(msg)


def _suite_encrypt(suite: _Suite, key: bytes, iv: bytes, data: bytes) -> bytes:
    """Encrypt ``data`` with the cipher and chaining mode an agile element declares."""
    if suite.chaining == _CHAINING_CBC:
        return ciphers.cbc_encrypt(suite.cipher, key, iv, data)
    if suite.chaining == _CHAINING_CFB:
        _require_aes_for_cfb(suite.cipher)
        return _cfb8_encrypt(key, iv, data)
    msg = f"unsupported cipherChaining {suite.chaining!r}"
    raise ValueError(msg)


def _key_suite(info: EncryptionInfo) -> _Suite:
    """Cipher configuration of the password key encryptor (verifier and key wrapping)."""
    return _Suite(info.cipher_algorithm, info.cipher_chaining, info.block_size)


def _data_suite(info: EncryptionInfo) -> _Suite:
    """Cipher configuration of ``<keyData>`` (package segments and the dataIntegrity fields)."""
    return _Suite(
        info.key_data_cipher_algorithm or info.cipher_algorithm,
        info.key_data_cipher_chaining or info.cipher_chaining,
        info.key_data_block_size or info.block_size,
    )


# --- Key derivation -------------------------------------------------------


def _derive_key_standard(password: str, salt: bytes, key_bits: int) -> bytes:
    """Derive the AES key for standard encryption ([MS-OFFCRYPTO] Section 2.3.4.7).

    ``H0 = SHA1(salt || pw)``; spin ``Hn = SHA1(LE32(i) || Hn-1)`` 50000 times;
    ``Hfinal = SHA1(Hspin || LE32(0))``; then an ipad/opad expansion whose first
    ``keyBits/8`` bytes are the key. Note the iterator and block number are fed
    little-endian and the salt is hashed *before* the password.
    """
    pw = password.encode("utf-16-le")  # UTF-16LE, no BOM, no NUL
    h = hashes.digest("sha1", salt + pw)  # H0
    for i in range(_STANDARD_SPIN_COUNT):
        h = hashes.digest("sha1", i.to_bytes(4, "little") + h)  # LE32(i) prepended
    h_final = hashes.digest("sha1", h + (0).to_bytes(4, "little"))  # append block number 0
    # ipad/opad key expansion: XOR the 20-byte Hfinal into 64-byte pad buffers.
    inner = bytes((_IPAD ^ h_final[i]) if i < _SHA1_SIZE else _IPAD for i in range(_HMAC_BLOCK))
    outer = bytes((_OPAD ^ h_final[i]) if i < _SHA1_SIZE else _OPAD for i in range(_HMAC_BLOCK))
    expanded = hashes.digest("sha1", inner) + hashes.digest("sha1", outer)  # X1 || X2 (40 bytes)
    return expanded[: key_bits // 8]


def _iterate_agile_hash(password: str, salt: bytes, hashlib_name: str, spin_count: int) -> bytes:
    """Run the agile spin loop, returning ``H_{spinCount-1}`` ([MS-OFFCRYPTO] Section 2.3.4.11).

    ``H0 = H(salt || pw)``; then ``Hn = H(LE32(i) || Hn-1)`` for ``spin_count``
    iterations. This spin is the entire cost of the KDF and depends only on the
    password and salt, so a caller derives it once and reuses it for every block
    key (verifier input, verifier value, and the intermediate/bulk key).
    """
    pw = password.encode("utf-16-le")  # UTF-16LE, no BOM, no NUL
    h = hashes.digest(hashlib_name, salt + pw)  # H0
    for i in range(spin_count):
        h = hashes.digest(hashlib_name, i.to_bytes(4, "little") + h)  # LE32(i) prepended
    return h


def _finalize_agile_key(iterated: bytes, block_key: bytes, hashlib_name: str, key_bits: int) -> bytes:
    """Finish one agile key from the spun hash and an 8-byte block key ([MS-OFFCRYPTO] Section 2.3.4.11).

    ``Hfinal = H(Hspin || blockKey)``; take the first ``keyBits/8`` bytes,
    right-padding with ``0x36`` when the digest is shorter than the key.
    """
    h = hashes.digest(hashlib_name, iterated + block_key)  # append the 8-byte block key
    key_len = key_bits // 8
    if len(h) >= key_len:
        return h[:key_len]
    return h + bytes([_KDF_PAD_BYTE]) * (key_len - len(h))


# --- Verification ---------------------------------------------------------


def _verify_standard(info: EncryptionInfo, password: str) -> bool:
    """Verify a password against a standard-encryption verifier.

    Uses the encrypt-and-compare form ([MS-OFFCRYPTO] Section 2.3.4.9 optimised):
    decrypt the verifier, hash it, re-encrypt the first 16 bytes of that hash and
    compare against the first ciphertext block. Comparing one block (128 bits) is
    what hashcat does and is ample against false positives; it also means only the
    first 16 bytes of ``enc_verifier_hash`` are needed, matching the 20-byte value
    the hash line carries.
    """
    key = _derive_key_standard(password, info.salt, info.key_bits)
    verifier = ciphers.aes_ecb_decrypt(key, info.enc_verifier)  # 16-byte Verifier
    calc = hashes.digest("sha1", verifier)  # SHA1(Verifier), 20 bytes
    reencrypted = ciphers.aes_ecb_encrypt_block(key, calc[:_AES_BLOCK])
    return reencrypted == info.enc_verifier_hash[:_AES_BLOCK]


def _verify_agile(info: EncryptionInfo, password: str) -> bool:
    """Verify a password against an agile-encryption verifier.

    Spins the password hash once, then derives the two verifier keys (input and
    value) from their block keys, decrypts the verifier with the declared cipher
    and chaining mode (IV = salt), hashes it, and re-encrypts the first block of
    that hash to compare against the stored ciphertext's first block
    ([MS-OFFCRYPTO] Section 2.3.4.13). The single-block compare matches hashcat
    and works whether ``enc_verifier_hash`` is the full field or the 32-byte
    prefix the hash line carries. Raises ``ValueError`` for a cipher, hash or
    chaining mode that is not implemented.
    """
    suite = _key_suite(info)
    hashlib_name = _hashlib_name(info.hash_algorithm)
    iterated = _iterate_agile_hash(password, info.salt, hashlib_name, info.spin_count)
    key_input = _finalize_agile_key(iterated, _BLOCK_KEY_VERIFIER_INPUT, hashlib_name, info.key_bits)
    key_value = _finalize_agile_key(iterated, _BLOCK_KEY_VERIFIER_VALUE, hashlib_name, info.key_bits)
    iv = _fit(info.salt, info.block_size)
    block = info.block_size
    verifier = _suite_decrypt(suite, key_input, iv, info.enc_verifier)
    computed = hashes.digest(hashlib_name, verifier)
    reencrypted = _suite_encrypt(suite, key_value, iv, computed[:block])
    return reencrypted[:block] == info.enc_verifier_hash[:block]


def verify_password(info: EncryptionInfo, password: str) -> bool:
    """Return ``True`` if ``password`` unlocks the document described by ``info``.

    Raises ``ValueError`` when the descriptor names a hash, cipher or chaining mode
    this module cannot run, so "could not be tested" is never reported as "wrong".
    """
    result = _verify_standard(info, password) if info.kind is EncryptionKind.STANDARD else _verify_agile(info, password)
    logger.debug("verify: %s (%s)", "pass" if result else "fail", info.kind.value)
    return result


# --- Parsing --------------------------------------------------------------


@dataclass
class _Descriptor:
    """The attribute sets of the agile ``<encryption>`` elements this module needs."""

    key_data: dict[str, str] | None = None  # <keyData>
    data_integrity: dict[str, str] | None = None  # <dataIntegrity>
    password_key: dict[str, str] | None = None  # <p:encryptedKey> of the password key encryptor
    key_encryptors: int = 0  # number of <keyEncryptor> elements of any kind


class _DescriptorReader:
    """expat event sink that collects the agile descriptor's elements by namespace.

    Elements are matched on namespace URI and local name, never on prefix, so the
    password key encryptor is found whatever prefix the writer chose and a
    certificate encryptor (a different namespace) is never mistaken for it.
    """

    def __init__(self) -> None:
        """Start with nothing collected and the root element still unseen."""
        self.descriptor = _Descriptor()
        self.root: str | None = None
        self.depth = 0
        self.root_closed = False

    def start_element(self, name: str, attrs: dict[str, str]) -> None:
        """Record the first occurrence of each element of interest."""
        if self.root is None:
            self.root = name
        self.depth += 1
        # Every descriptor attribute is unqualified; namespaced ones belong to extensions.
        plain = {key: value for key, value in attrs.items() if _NS_SEPARATOR not in key}
        found = self.descriptor
        if name == _TAG_KEY_DATA and found.key_data is None:
            found.key_data = plain
        elif name == _TAG_DATA_INTEGRITY and found.data_integrity is None:
            found.data_integrity = plain
        elif name == _TAG_PASSWORD_KEY and found.password_key is None:
            found.password_key = plain
        elif name == _TAG_KEY_ENCRYPTOR:
            found.key_encryptors += 1

    def end_element(self, name: str) -> None:
        """Track depth so the end of the root element is known."""
        _ = name
        self.depth -= 1
        if self.depth == 0:
            self.root_closed = True

    def doctype(self, *_details: object) -> None:
        """Refuse a document type declaration: without one no entity can be declared or expanded."""
        msg = r"agile \EncryptionInfo descriptor contains a document type declaration"
        raise UnreadableFileError(msg)


def _read_descriptor(xml_bytes: bytes) -> _Descriptor:
    r"""Parse the agile XML descriptor that follows the 8-byte ``\EncryptionInfo`` header.

    The descriptor may be followed by padding or, when it was carved out of
    another container, by unrelated bytes; anything after the closed root element
    is ignored. Raises :class:`UnreadableFileError` when the XML is not well formed
    or its root is not ``<encryption>``.
    """
    reader = _DescriptorReader()
    parser = xml.parsers.expat.ParserCreate(namespace_separator=_NS_SEPARATOR)
    parser.StartElementHandler = reader.start_element
    parser.EndElementHandler = reader.end_element
    parser.StartDoctypeDeclHandler = reader.doctype
    # expat's is_final flag is positional-only; a named local keeps the literal out of the call.
    is_final = True
    try:
        parser.Parse(xml_bytes, is_final)
    except xml.parsers.expat.ExpatError as exc:
        if not reader.root_closed:
            msg = rf"agile \EncryptionInfo descriptor is not well-formed XML ({exc})"
            raise UnreadableFileError(msg) from exc
    if reader.root != _TAG_ENCRYPTION:
        msg = r"agile \EncryptionInfo descriptor root element is not <encryption>"
        raise UnreadableFileError(msg)
    return reader.descriptor


def _attribute(attrs: dict[str, str], element: str, name: str) -> str:
    """Return a required descriptor attribute, or raise :class:`UnreadableFileError`."""
    value = attrs.get(name)
    if value is None:
        msg = rf"agile \EncryptionInfo <{element}> is missing the {name} attribute"
        raise UnreadableFileError(msg)
    return value


def _int_attribute(attrs: dict[str, str], element: str, name: str) -> int:
    """Return a required non-negative decimal descriptor attribute."""
    text = _attribute(attrs, element, name).strip()
    if not text.isascii() or not text.isdigit():
        msg = rf"agile \EncryptionInfo <{element}> {name}={text!r} is not an unsigned integer"
        raise UnreadableFileError(msg)
    return int(text)


def _decode_base64(text: str, element: str, name: str) -> bytes:
    """Decode a base64Binary descriptor attribute (embedded whitespace is legal in the lexical form)."""
    try:
        return base64.b64decode("".join(text.split()), validate=True)
    except binascii.Error as exc:
        msg = rf"agile \EncryptionInfo <{element}> {name} is not valid base64"
        raise UnreadableFileError(msg) from exc


def _bytes_attribute(attrs: dict[str, str], element: str, name: str) -> bytes:
    """Return a required base64Binary descriptor attribute as bytes."""
    return _decode_base64(_attribute(attrs, element, name), element, name)


def _optional_bytes_attribute(attrs: dict[str, str] | None, element: str, name: str) -> bytes | None:
    """Return an optional base64Binary descriptor attribute as bytes, or ``None`` when absent."""
    if attrs is None or name not in attrs:
        return None
    return _decode_base64(attrs[name], element, name)


def _take(blob: bytes, offset: int, size: int, what: str) -> bytes:
    r"""Return ``size`` bytes of a standard ``\EncryptionInfo`` stream, refusing a truncated one."""
    end = offset + size
    if size < 0 or end > len(blob):
        msg = rf"standard \EncryptionInfo is truncated: {what} needs bytes {offset}..{end} of {len(blob)}"
        raise UnreadableFileError(msg)
    return blob[offset:end]


def _take_u32(blob: bytes, offset: int, what: str) -> int:
    r"""Read one little-endian DWORD of a standard ``\EncryptionInfo`` stream."""
    return int.from_bytes(_take(blob, offset, _U32, what), "little")


def _parse_standard(blob: bytes, version_major: int, version_minor: int) -> EncryptionInfo:
    r"""Parse a standard-encryption ``\EncryptionInfo`` stream (Section 2.3.4.5).

    Rejects the structurally similar CryptoAPI RC4 scheme (Section 2.3.5) with
    ``ValueError``: those streams share the header layout but clear the ``fAES``
    flag / carry the RC4 ``AlgID``, and are handled by a different module. A stream
    that is AES standard encryption but ends early raises :class:`UnreadableFileError`.
    """
    header_size = _take_u32(blob, _HEADER_SIZE_OFFSET, "EncryptionHeaderSize")
    header = _take(blob, _HEADER_OFFSET, header_size, "EncryptionHeader")
    if len(header) < _HEADER_FIXED_SIZE:
        msg = rf"standard \EncryptionInfo EncryptionHeader is {len(header)} bytes, shorter than its {_HEADER_FIXED_SIZE} fixed bytes"
        raise UnreadableFileError(msg)
    header_flags = int.from_bytes(header[0:4], "little")
    alg_id = int.from_bytes(header[8:12], "little")
    key_size_bits = int.from_bytes(header[16:20], "little")
    if alg_id == _ALGID_RC4 or not header_flags & _FLAG_AES:
        msg = r"\EncryptionInfo is CryptoAPI RC4, not ECMA-376 standard encryption"
        raise ValueError(msg)
    # EncryptionVerifier immediately follows the header (Section 2.3.3).
    cursor = _HEADER_OFFSET + header_size
    salt_size = _take_u32(blob, cursor, "SaltSize")
    cursor += _U32
    salt = _take(blob, cursor, salt_size, "Salt")
    cursor += salt_size
    enc_verifier = _take(blob, cursor, _AES_BLOCK, "EncryptedVerifier")
    cursor += _AES_BLOCK
    verifier_hash_size = _take_u32(blob, cursor, "VerifierHashSize")
    cursor += _U32
    enc_verifier_hash = _take(blob, cursor, 2 * _AES_BLOCK, "EncryptedVerifierHash")  # 32 bytes on disk
    key_bits = key_size_bits or _ALGID_KEY_BITS.get(alg_id, _KEY_BITS_128)
    logger.debug("standard: keyBits=%d salt=%s", key_bits, salt.hex())
    return EncryptionInfo(
        kind=EncryptionKind.STANDARD,
        version_major=version_major,
        version_minor=version_minor,
        salt=salt,
        key_bits=key_bits,
        spin_count=_STANDARD_SPIN_COUNT,
        hash_algorithm="SHA-1",
        cipher_algorithm=_CIPHER_AES,
        cipher_chaining=_CHAINING_ECB,
        block_size=_AES_BLOCK,
        hash_size=verifier_hash_size,
        enc_verifier=enc_verifier,
        enc_verifier_hash=enc_verifier_hash,
    )


def _password_key(descriptor: _Descriptor) -> dict[str, str]:
    r"""Return the password key encryptor's ``<p:encryptedKey>`` attributes.

    An agile ``<encryption>`` descriptor may carry several ``<keyEncryptor>``
    children (a certificate encryptor can precede the password one); the password
    one is identified by its namespace. Raises :class:`UnsupportedEncryptionError`
    when there is none: the package key is then wrapped for certificates only and
    no password exists to recover.
    """
    if descriptor.password_key is None:
        msg = rf"agile \EncryptionInfo has no password key encryptor ({descriptor.key_encryptors} other key encryptor(s) present, e.g. certificate); there is no password to recover"
        raise UnsupportedEncryptionError(msg)
    return descriptor.password_key


def _parse_agile(blob: bytes, version_major: int, version_minor: int) -> EncryptionInfo:
    r"""Parse an agile-encryption ``\EncryptionInfo`` stream (Section 2.3.4.10).

    The 8-byte binary header is followed by an XML ``<encryption>`` descriptor.
    This pulls the ``<keyData>`` (bulk cipher), ``<dataIntegrity>`` (HMAC) and
    ``<p:encryptedKey>`` (password key encryptor) attributes; the last is the
    element a cracker attacks.
    """
    descriptor = _read_descriptor(blob[_INFO_HEADER_SIZE:])
    if descriptor.key_data is None:
        msg = r"agile \EncryptionInfo descriptor has no <keyData> element"
        raise UnreadableFileError(msg)
    key_data = descriptor.key_data
    enc_key = _password_key(descriptor)
    integrity = descriptor.data_integrity
    info = EncryptionInfo(
        kind=EncryptionKind.AGILE,
        version_major=version_major,
        version_minor=version_minor,
        salt=_bytes_attribute(enc_key, "encryptedKey", "saltValue"),
        key_bits=_int_attribute(enc_key, "encryptedKey", "keyBits"),
        spin_count=_int_attribute(enc_key, "encryptedKey", "spinCount"),
        hash_algorithm=_attribute(enc_key, "encryptedKey", "hashAlgorithm"),
        cipher_algorithm=_attribute(enc_key, "encryptedKey", "cipherAlgorithm"),
        cipher_chaining=_attribute(enc_key, "encryptedKey", "cipherChaining"),
        block_size=_int_attribute(enc_key, "encryptedKey", "blockSize"),
        hash_size=_int_attribute(enc_key, "encryptedKey", "hashSize"),
        enc_verifier=_bytes_attribute(enc_key, "encryptedKey", "encryptedVerifierHashInput"),
        enc_verifier_hash=_bytes_attribute(enc_key, "encryptedKey", "encryptedVerifierHashValue"),
        enc_key_value=_bytes_attribute(enc_key, "encryptedKey", "encryptedKeyValue"),
        key_data_salt=_bytes_attribute(key_data, "keyData", "saltValue"),
        key_data_hash_algorithm=_attribute(key_data, "keyData", "hashAlgorithm"),
        key_data_cipher_algorithm=_attribute(key_data, "keyData", "cipherAlgorithm"),
        key_data_cipher_chaining=_attribute(key_data, "keyData", "cipherChaining"),
        key_data_key_bits=_int_attribute(key_data, "keyData", "keyBits"),
        key_data_block_size=_int_attribute(key_data, "keyData", "blockSize"),
        key_data_hash_size=_int_attribute(key_data, "keyData", "hashSize"),
        enc_hmac_key=_optional_bytes_attribute(integrity, "dataIntegrity", "encryptedHmacKey"),
        enc_hmac_value=_optional_bytes_attribute(integrity, "dataIntegrity", "encryptedHmacValue"),
    )
    logger.debug("agile: hash=%s cipher=%s chaining=%s keyBits=%d spinCount=%d salt=%s", info.hash_algorithm, info.cipher_algorithm, info.cipher_chaining, info.key_bits, info.spin_count, info.salt.hex())
    return info


def parse_encryption_info(blob: bytes) -> EncryptionInfo:
    r"""Parse the raw ``\EncryptionInfo`` stream bytes into an ``EncryptionInfo``.

    The version words at offset 0 select the scheme ([MS-OFFCRYPTO] Section
    2.1.4): ``vMinor == 4`` is agile, ``vMinor == 2`` is standard.

    Raises:
        ValueError: The stream is not ECMA-376 password encryption at all --
            extensible/IRM (``vMinor == 3``), CryptoAPI RC4, or an unknown
            version -- so the caller can route it elsewhere.
        UnreadableFileError: The stream is standard or agile encryption but is
            truncated or malformed.
        UnsupportedEncryptionError: The agile descriptor is valid but has no
            password key encryptor.

    """
    if len(blob) < _INFO_HEADER_SIZE:
        msg = rf"\EncryptionInfo stream is {len(blob)} bytes, too short to contain a version header"
        raise UnreadableFileError(msg)
    version_major = int.from_bytes(blob[0:2], "little")
    version_minor = int.from_bytes(blob[2:4], "little")
    logger.debug("EncryptionInfo: vMajor=%d vMinor=%d", version_major, version_minor)
    if version_minor == _VERSION_MINOR_AGILE:
        return _parse_agile(blob, version_major, version_minor)
    if version_minor == _VERSION_MINOR_STANDARD:
        return _parse_standard(blob, version_major, version_minor)
    if version_minor == _VERSION_MINOR_EXTENSIBLE:
        msg = r"\EncryptionInfo is extensible/IRM encryption -- not password-recoverable"
        raise ValueError(msg)
    msg = f"unrecognised \\EncryptionInfo version {version_major}.{version_minor}"
    raise ValueError(msg)


# --- Hash-line emission ---------------------------------------------------


def _hashcat_tokens_fit(info: EncryptionInfo, verifier_hash_size: int) -> bool:
    """Whether the salt, verifier and verifier-hash fields fill hashcat's fixed-width tokens."""
    return info.salt_size == _HASHCAT_SALT_SIZE and len(info.enc_verifier) == _HASHCAT_VERIFIER_SIZE and len(info.enc_verifier_hash) >= verifier_hash_size


def _agile_hashcat(info: EncryptionInfo) -> tuple[int, str] | None:
    """Return ``(mode, version proxy)`` for an agile descriptor hashcat can load, else ``None``."""
    if info.cipher_algorithm.upper() != _CIPHER_AES or info.cipher_chaining != _CHAINING_CBC or info.block_size != _AES_BLOCK:
        return None
    if info.spin_count != _HASHCAT_SPIN_COUNT or not _hashcat_tokens_fit(info, _HASHCAT_AGILE_HASH_TOKEN):
        return None
    try:
        hashlib_name = _hashlib_name(info.hash_algorithm)
    except ValueError:
        return None
    return _AGILE_MODES.get((hashlib_name, info.key_bits, info.hash_size))


def hashcat_mode(info: EncryptionInfo) -> int | None:
    """Return the hashcat mode whose parser and kernel accept ``info``, or ``None``.

    This is the single decision point for "is there a hashcat mode for this
    descriptor". hashcat's ECMA-376 modes are not parameterised: each one pins the
    primitives in its kernel and the token widths in its parser.

    * 9400 (``$office$*2007``): standard encryption, SHA-1, a 20-byte verifier
      hash, AES with a 128- or 256-bit key (192 is refused), 16-byte salt.
    * 9500 (``$office$*2010``): agile, SHA-1, AES-128 in CBC mode, spinCount
      100000, 16-byte salt, 16-byte block.
    * 9600 (``$office$*2013``): agile, SHA-512, AES-256 in CBC mode, spinCount
      100000, 16-byte salt, 16-byte block.

    Any other hash, cipher, chaining mode, key size, spin count or salt size --
    all legal in the file format -- has no mode. Emitting a ``$office$`` line for
    one of those yields a line hashcat rejects (or, worse, loads and can never
    crack), so callers must fall back to the self-describing line instead.
    """
    if info.kind is EncryptionKind.STANDARD:
        accepted = info.hash_size == _SHA1_SIZE and info.key_bits in (_KEY_BITS_128, _KEY_BITS_256) and _hashcat_tokens_fit(info, _SHA1_SIZE)
        return _MODE_STANDARD if accepted else None
    agile = _agile_hashcat(info)
    return agile[0] if agile is not None else None


def office_hash_line(info: EncryptionInfo) -> str:
    """Emit the hashcat/John ``$office$*...`` line for ``info``.

    Standard -> ``2007`` (mode 9400). Agile SHA-1/AES-128 -> ``2010`` (9500);
    agile SHA-512/AES-256 -> ``2013`` (9600). A descriptor :func:`hashcat_mode`
    does not accept has no such line and raises ``ValueError``; use
    :func:`unified_office_line` for it. The verifier-hash token carries the first
    20 bytes (standard) or 32 bytes (agile) of the field, matching what the
    parsers expect.
    """
    if hashcat_mode(info) is None:
        msg = f"no hashcat mode for {info.kind.value} descriptor hash={info.hash_algorithm!r} cipher={info.cipher_algorithm!r} chaining={info.cipher_chaining!r} keyBits={info.key_bits} spinCount={info.spin_count} saltSize={info.salt_size}"
        raise ValueError(msg)
    salt_hex = info.salt.hex()
    verifier_hex = info.enc_verifier.hex()
    if info.kind is EncryptionKind.STANDARD:
        verifier_hash_hex = info.enc_verifier_hash[:_SHA1_SIZE].hex()
        return f"$office$*2007*{info.hash_size}*{info.key_bits}*{info.salt_size}*{salt_hex}*{verifier_hex}*{verifier_hash_hex}"
    agile = _agile_hashcat(info)
    version = agile[1] if agile is not None else ""
    verifier_hash_hex = info.enc_verifier_hash[:_HASHCAT_AGILE_HASH_TOKEN].hex()  # first 32 bytes / 64 hex
    return f"$office$*{version}*{info.spin_count}*{info.key_bits}*{info.salt_size}*{salt_hex}*{verifier_hex}*{verifier_hash_hex}"


def unified_office_line(info: EncryptionInfo) -> str:
    r"""Emit the self-describing ``$office-open$*...`` line for any ECMA-376 scheme.

    Grammar (docs/reference/hash-formats.md):
    ``$office-open$*<hashfunc>*<cipher>*<mode>*<iters>*<salt>*<encverifier>*<encverifierhash>``

    Covers standard (AES-ECB, fixed SHA-1 50k), agile (any hash x cipher x chaining x spin),
    and every non-default tuple — no ValueError, no mode table, no year numbers. The
    ``(hashfunc, cipher, mode, iters)`` tuple identifies the scheme unambiguously, so a
    cracker routes to the right kernel without a year proxy.

    The verifier-hash field carries the meaningful prefix: 20 B for standard (SHA-1 width),
    32 B for agile (first two cipher blocks, matching hashcat's own line cap).
    """
    hash_token = _unified_hash_token(info.hash_algorithm)
    cipher_token = _unified_cipher_token(info.cipher_algorithm, info.key_bits)
    mode_token = _unified_mode_token(info.cipher_chaining, info.kind)
    salt_hex = info.salt.hex()
    verifier_hex = info.enc_verifier.hex()
    hash_prefix = _SHA1_SIZE if info.kind is EncryptionKind.STANDARD else 2 * _AES_BLOCK
    verifier_hash_hex = info.enc_verifier_hash[:hash_prefix].hex()
    return f"$office-open$*{hash_token}*{cipher_token}*{mode_token}*{info.spin_count}*{salt_hex}*{verifier_hex}*{verifier_hash_hex}"


def _unified_hash_token(spec_name: str) -> str:
    """Map a spec hash algorithm string to the lowercase token for the unified ``$office-open$`` line."""
    squashed = "".join(ch for ch in spec_name.upper() if ch.isalnum())
    return {
        "SHA1": "sha1",
        "SHA256": "sha256",
        "SHA384": "sha384",
        "SHA512": "sha512",
        "MD5": "md5",
        "MD4": "md4",
        "MD2": "md2",
    }.get(squashed, spec_name.lower().replace("-", ""))


_3DES_2KEY_MAX: Final = 128  # 3DES at <=128-bit key length is the 2-key (112-bit) variant

# Maps spec cipher names to unified hash-line tokens for ciphers whose token is
# fixed (not parameterised by key size, unlike AES/RC4 which include the bit width).
_CIPHER_FIXED_TOKENS: Final[dict[str, str]] = {
    "RC2": "rc2",
    "DES": "des",
    "DESX": "desx",
    "3DES_112": "3des112",
}


def _unified_cipher_token(cipher_algorithm: str, key_bits: int) -> str:
    """Map a spec cipher algorithm + key size to the unified cipher token (e.g. ``aes256``, ``rc4-40``)."""
    name = cipher_algorithm.upper()
    if name in ("AES", "RC4"):
        sep = "" if name == "AES" else "-"
        return f"{name.lower()}{sep}{key_bits}"
    fixed = _CIPHER_FIXED_TOKENS.get(name)
    if fixed is not None:
        return fixed
    if name in ("3DES", "TRIPLEDES"):
        return "3des112" if key_bits <= _3DES_2KEY_MAX else "3des"
    return cipher_algorithm.lower()


def _unified_mode_token(cipher_chaining: str, kind: EncryptionKind) -> str:
    """Map the cipher chaining mode to ``ecb``/``cbc``/``cfb``/``stream``."""
    if kind is EncryptionKind.STANDARD:
        return "ecb"
    chain = cipher_chaining.replace("ChainingMode", "").upper()
    if chain == "CBC":
        return "cbc"
    if chain == "CFB":
        return "cfb"
    return chain.lower()


# --- Package decryption ---------------------------------------------------


def _require_decryptable(info: EncryptionInfo) -> None:
    """Raise :class:`UnsupportedEncryptionError` unless every primitive ``info`` names is implemented.

    Checked before the password is tested, so an unsupported descriptor is never
    answered with "wrong password".
    """
    if info.kind is EncryptionKind.STANDARD:
        return
    for suite in (_key_suite(info), _data_suite(info)):
        if suite.cipher.upper() not in _KNOWN_CIPHERS:
            msg = f"agile cipherAlgorithm {suite.cipher!r} is not implemented"
            raise UnsupportedEncryptionError(msg)
        if suite.chaining not in (_CHAINING_CBC, _CHAINING_CFB):
            msg = f"agile cipherChaining {suite.chaining!r} is not implemented (only {_CHAINING_CBC} and {_CHAINING_CFB} are defined)"
            raise UnsupportedEncryptionError(msg)
        if suite.chaining == _CHAINING_CFB and suite.cipher.upper() != _CIPHER_AES:
            msg = f"agile cipherChaining {_CHAINING_CFB} is implemented for AES only, not cipherAlgorithm {suite.cipher!r}"
            raise UnsupportedEncryptionError(msg)
    for name in (info.hash_algorithm, info.key_data_hash_algorithm or info.hash_algorithm):
        try:
            _hashlib_name(name)
        except ValueError as exc:
            msg = f"agile hashAlgorithm {name!r} is not implemented"
            raise UnsupportedEncryptionError(msg) from exc


def _package_body(encrypted_package: bytes, block_size: int | None) -> tuple[int, bytes]:
    r"""Split ``\EncryptedPackage`` into its declared plaintext size and its ciphertext.

    Raises :class:`UnreadableFileError` when the stream is shorter than its own
    size prefix claims or, for a block-chained cipher, is not a whole number of
    blocks -- a truncated stream must not be decrypted into a shortened package.
    """
    if len(encrypted_package) < _STREAM_SIZE_PREFIX:
        msg = rf"\EncryptedPackage is {len(encrypted_package)} bytes, too short for its 8-byte size prefix"
        raise UnreadableFileError(msg)
    declared_size = int.from_bytes(encrypted_package[:_STREAM_SIZE_PREFIX], "little")
    data = encrypted_package[_STREAM_SIZE_PREFIX:]
    if declared_size > len(data):
        msg = rf"\EncryptedPackage declares {declared_size} plaintext bytes but holds only {len(data)} bytes of ciphertext (truncated)"
        raise UnreadableFileError(msg)
    if block_size is not None and block_size > 0 and len(data) % block_size != 0:
        msg = rf"\EncryptedPackage ciphertext is {len(data)} bytes, not a multiple of the {block_size}-byte cipher block (truncated)"
        raise UnreadableFileError(msg)
    return declared_size, data


def _decrypt_package_standard(info: EncryptionInfo, password: str, encrypted_package: bytes) -> bytes:
    r"""Decrypt a standard-scheme ``\EncryptedPackage`` (Section 2.3.4.4/2.3.4.9).

    The verifier is encrypted under the same key as the package, so a password
    that passes verification cannot yield a wrong package key.
    """
    declared_size, data = _package_body(encrypted_package, _AES_BLOCK)
    key = _derive_key_standard(password, info.salt, info.key_bits)
    return ciphers.aes_ecb_decrypt(key, data)[:declared_size]


def _agile_secret_key(info: EncryptionInfo, password: str) -> bytes:
    """Unwrap the package key from ``encryptedKeyValue`` ([MS-OFFCRYPTO] Section 2.3.4.13).

    The key is ``keyData.keyBits / 8`` bytes long; before encryption it was padded
    to a whole number of cipher blocks, so the decrypted field is truncated back to
    the declared size (a 24-byte AES-192 key occupies 32 bytes on disk).
    """
    if info.enc_key_value is None or info.key_data_salt is None:
        msg = r"agile \EncryptionInfo is missing the bulk-key material"
        raise ValueError(msg)
    hashlib_name = _hashlib_name(info.hash_algorithm)
    iterated = _iterate_agile_hash(password, info.salt, hashlib_name, info.spin_count)
    wrap_key = _finalize_agile_key(iterated, _BLOCK_KEY_INTERMEDIATE, hashlib_name, info.key_bits)
    unwrapped = _suite_decrypt(_key_suite(info), wrap_key, _fit(info.salt, info.block_size), info.enc_key_value)
    key_size = (info.key_data_key_bits or info.key_bits) // 8
    if len(unwrapped) < key_size:
        msg = rf"agile \EncryptionInfo encryptedKeyValue holds {len(unwrapped)} bytes, fewer than the {key_size}-byte key keyData declares"
        raise UnreadableFileError(msg)
    return unwrapped[:key_size]


def _integrity_verified(info: EncryptionInfo, secret_key: bytes, encrypted_package: bytes) -> bool | None:
    r"""Check the ``dataIntegrity`` HMAC of the whole ``\EncryptedPackage`` stream (Section 2.3.4.14).

    The HMAC key and the expected HMAC value are each encrypted under the package
    key, with an IV derived from the keyData salt and a fixed block key. The HMAC
    covers every byte of the stream, including the 8-byte size prefix. Returns
    ``None`` when the descriptor has no ``dataIntegrity`` element to check.
    """
    if info.enc_hmac_key is None or info.enc_hmac_value is None or info.key_data_salt is None:
        return None
    suite = _data_suite(info)
    hashlib_name = _hashlib_name(info.key_data_hash_algorithm or info.hash_algorithm)
    hash_size = info.key_data_hash_size or info.hash_size
    key_iv = _fit(hashes.digest(hashlib_name, info.key_data_salt + _BLOCK_KEY_HMAC_KEY), suite.block_size)
    value_iv = _fit(hashes.digest(hashlib_name, info.key_data_salt + _BLOCK_KEY_HMAC_VALUE), suite.block_size)
    hmac_key = _suite_decrypt(suite, secret_key, key_iv, info.enc_hmac_key)[:hash_size]
    expected = _suite_decrypt(suite, secret_key, value_iv, info.enc_hmac_value)[:hash_size]
    return hashes.compare_digest(_hmac(hashlib_name, hmac_key, encrypted_package), expected)


def _decrypt_package_agile(info: EncryptionInfo, password: str, encrypted_package: bytes) -> bytes:
    r"""Decrypt an agile-scheme ``\EncryptedPackage`` (Section 2.3.4.14/2.3.4.15).

    Unwraps the package key, decrypts the payload in 4096-byte segments whose
    per-segment IV is ``H(keyDataSalt || LE32(segmentIndex))`` fit to the block
    size, then validates the result: the ``dataIntegrity`` HMAC must match, or
    failing that the plaintext must at least begin with a ZIP local-file header.
    Plaintext that passes neither check is not returned.
    """
    suite = _data_suite(info)
    declared_size, data = _package_body(encrypted_package, suite.block_size if suite.chaining == _CHAINING_CBC else None)
    secret_key = _agile_secret_key(info, password)
    key_data_salt = info.key_data_salt or b""
    key_data_hash = _hashlib_name(info.key_data_hash_algorithm or info.hash_algorithm)
    plaintext = bytearray()
    for segment, offset in enumerate(range(0, len(data), _SEGMENT_SIZE)):
        chunk = data[offset : offset + _SEGMENT_SIZE]
        segment_iv = _fit(hashes.digest(key_data_hash, key_data_salt + segment.to_bytes(4, "little")), suite.block_size)
        plaintext += _suite_decrypt(suite, secret_key, segment_iv, chunk)
    package = bytes(plaintext[:declared_size])
    verified = _integrity_verified(info, secret_key, encrypted_package)
    if verified is True:
        return package
    if not package.startswith(_ZIP_LOCAL_HEADER):
        reason = "has no dataIntegrity HMAC to check" if verified is None else "fails its dataIntegrity HMAC"
        msg = f"decrypted package {reason} and does not begin with a ZIP local-file header; refusing to return unverified plaintext"
        raise UnreadableFileError(msg)
    if verified is not None:
        logger.warning("dataIntegrity HMAC mismatch: the encrypted package was altered after encryption or its writer computed the HMAC differently; the plaintext begins with a ZIP header and is returned")
    return package


def decrypt_package(info: EncryptionInfo, password: str, encrypted_package: bytes) -> bytes:
    r"""Decrypt ``\EncryptedPackage`` to the original OPC ZIP bytes.

    Raises:
        UnsupportedEncryptionError: ``info`` names a cipher, chaining mode or hash
            that is not implemented; raised before the password is tried.
        WrongPasswordError: The password was tested against the verifier and is wrong.
        UnreadableFileError: The password is right but the stream is truncated or
            the decrypted package fails validation.

    """
    logger.debug("decrypt_package: kind=%s keyBits=%d", info.kind.value, info.key_bits)
    _require_decryptable(info)
    if not verify_password(info, password):
        msg = "incorrect password: verifier check failed"
        raise WrongPasswordError(msg)
    if info.kind is EncryptionKind.STANDARD:
        return _decrypt_package_standard(info, password, encrypted_package)
    return _decrypt_package_agile(info, password, encrypted_package)
