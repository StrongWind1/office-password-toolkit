# SPDX-License-Identifier: Apache-2.0
"""Access handler -- ``.mdb`` / ``.accdb`` databases and Microsoft Money ``.mny`` files.

Access databases are proprietary *paged* files, not Office containers: there is
no OLE/CFB, no OPC/ZIP, no ODF-ZIP. ``.mdb`` is the Jet engine (Access 97-2003),
``.accdb`` is the ACE engine (Access 2007+), and a Money file is a Jet 4
database under the MSISAM engine name.

There is no ``[MS-ACCESS]`` or ``[MS-MDB]`` specification. Offsets and
algorithms follow mdbtools, Jackcess and jackcess-encrypt, and are checked
against engine-written files. Everything below the header is read through the
page structure (:mod:`office_password_toolkit.crypto.jet`): the ``MSysObjects``
catalog, table definitions, usage maps, rows and long values.

How the pages of a database are stored decides what can be inspected:

* **Plain** -- pages are readable as stored.
* **Encoded** (Jet 3/4 "encode database") -- every page after the header is
  RC4-encrypted with the key in the header XOR the page number. No password
  is involved, so this is DECODE: the handler reads through it, and ``bypass``
  / ``decrypt`` write decoded pages with the header key cleared.
* **Header-keyed MSISAM** (Money 2000/2001) -- pages 1-14 are RC4-encrypted with
  a key derived from the header alone. DECODE, as above; the output is written
  as a standard Jet 4 database.
* **Password-keyed MSISAM** (Money 2002+) -- pages 1-14 need the password. CRACK.
* **ACE Office encryption** (``.accdb`` with a password) -- every page needs the
  password. The provider is named by the version words of the structure at
  page-0 offset 0x299 (Jackcess ``OfficeCryptCodecHandler``): 4.4 is agile
  ([MS-OFFCRYPTO] Section 2.3.4.10), x.2 is RC4 CryptoAPI (Section 2.3.5) or,
  with ``fAES``, standard encryption (Section 2.3.4.5). CRACK.

Gate mapping:

* Jet database password (also Money 2000/2001) -> **DECODE**. The password is
  stored in the header: under a fixed-key RC4 mask on Jet 3, plus a
  creation-date XOR mask on Jet 4.
* Page encoding -> **DECODE** (reported as an open gate: the content is
  scrambled, but no password exists).
* ACE / MSISAM password encryption -> **CRACK**, with the hash scheme and
  hashcat mode taken from the parsed descriptor. A mode is assigned only when
  hashcat accepts the line.
* VBA project lock -> **STRIP**. The ``PROJECT`` stream is reached through the
  catalog: the ``MSysAccessStorage`` tree (Access 2002+ formats) or the compound
  file stored in ``MSysAccessObjects`` rows (Access 2000 format). The gate is
  reported only when the decoded ``CMG`` / ``DPB`` values say the project is
  protected ([MS-OVBA] Sections 2.3.1.15-16).
* Linked-table password cached in ``MSysObjects.Connect`` -> **DECODE**.

Workgroup files (``.mdw``) are handled by :mod:`office_password_toolkit.formats.mdw`.
"""

from __future__ import annotations

import io
import logging
import re
import shutil
import struct
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

import olefile
from typing_extensions import override

from office_password_toolkit.crypto import jet, msisam, vba
from office_password_toolkit.crypto.ciphers import aes_cbc_decrypt as _aes_cbc_decrypt
from office_password_toolkit.crypto.ecma376 import (
    _BLOCK_KEY_INTERMEDIATE,
    EncryptionInfo,
    _finalize_agile_key,
    _fit,
    _hashlib_name,
    _iterate_agile_hash,
    office_hash_line,
    parse_encryption_info,
    unified_office_line,
    verify_password,
)
from office_password_toolkit.crypto.hashes import digest as _digest
from office_password_toolkit.crypto.rc4legacy import (
    Rc4Scheme,
    parse_rc4_cryptoapi_header,
    rc4_crypt,
    rc4_cryptoapi_derive_key,
    rc4_cryptoapi_hash_line,
    rc4_cryptoapi_verify,
    unified_rc4_office_line,
)

# The ACE 2010+ per-page decrypt reuses the vetted agile KDF and AES-CBC helpers
# from ecma376 rather than re-deriving the spin loop here (getting prepend-vs-append
# wrong silently breaks the key). The underscore-prefixed names are internal helpers
# of that module, but its public surface (parse/verify/decrypt_package) cannot hand
# back the bare bulk key that the Access per-page blockKey deviation needs, so we
# bind them directly. They map 1:1 to Jackcess's AgileEncryptionProvider derivation.
from office_password_toolkit.errors import UnreadableFileError, WrongPasswordError
from office_password_toolkit.formats.base import FormatHandler
from office_password_toolkit.models import ContainerKind, ExtractedHash, Gate, GateType, HashScheme, RecoveryClass

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

# --- Header layout (Jackcess ``JetFormat`` / mdbtools; confirmed on engine-written files) ---

# The engine name string sits at header offset 0x04. Magic-byte detection keys
# off these ("Standard Jet DB" -> Jet .mdb, "Standard ACE DB" -> ACE .accdb).
JET_ENGINE_SIGNATURE: bytes = b"Standard Jet DB"
ACE_ENGINE_SIGNATURE: bytes = b"Standard ACE DB"
MSISAM_ENGINE_SIGNATURE: bytes = msisam.MSISAM_SIGNATURE

OFFSET_ENGINE_SIGNATURE: int = 0x04  # engine name string (15 bytes)
OFFSET_JET_VERSION: int = jet.VERSION_OFFSET  # JetFormat version byte
OFFSET_ENCODING_KEY: int = jet.ENCODING_KEY_OFFSET  # 4-byte page-encoding key, under the header mask
OFFSET_PASSWORD: int = jet.PASSWORD_OFFSET  # stored (masked) database password field
OFFSET_HEADER_DATE: int = jet.CREATION_DATE_OFFSET  # Jet 4 creation-date double (8 bytes, LE)

ENCODING_KEY_SIZE: int = jet.ENCODING_KEY_SIZE
JET3_PASSWORD_SIZE: int = jet.JET3_PASSWORD_SIZE  # 20 bytes
JET4_PASSWORD_SIZE: int = jet.JET4_PASSWORD_SIZE  # 40 bytes
HEADER_PAGE_SIZE: int = 0x1000  # bytes read for page 0 (a whole page on Jet 4 / ACE)

# JetFormat version byte values (Jackcess ``JetFormat``): 0 = Jet 3 (Access 97),
# 1 = Jet 4 (Access 2000-2003), 2 = ACE 2007, 3 = ACE 2010, 5 = ACE 2016, 6 = ACE 2019.
_JET3_VERSION: int = jet.JET3_VERSION
_ACE_2007_VERSION: int = 0x02

_DATE_SIZE: int = 8  # IEEE-754 double
_SIGNATURE_SIZE: int = 15  # every engine name is 15 bytes

# On disk the header region from 0x18 is RC4-masked. The mask bytes at the
# encoding-key position are these, so an ACE database without a password stores
# exactly this value there.
_DEFAULT_ENCODING_KEY: bytes = b"\xfb\x8a\xbc\x4e"

# ACE stores an [MS-OFFCRYPTO] EncryptionInfo structure on page 0 at 0x299,
# preceded by a 2-byte LE length (Jackcess ``CRYPT_STRUCTURE_OFFSET``).
_ACE2007_ENC_OFFSET: int = 0x299
_ACE2007_BLOB_OFFSET: int = 0x29B  # 0x299 + 2
_CRYPT_VERSION_SIZE: int = 8  # vMajor (2), vMinor (2), flags (4)
_VERSION_AGILE: tuple[int, int] = (4, 4)
_VERSION_RC4_BINARY: tuple[int, int] = (1, 1)
_MINOR_EXTENSIBLE: int = 3
_MINOR_CRYPTOAPI: int = 2
_MAJORS_EXTENSIBLE: frozenset[int] = frozenset({3, 4})
_MAJORS_CRYPTOAPI: frozenset[int] = frozenset({2, 3, 4})
_FLAG_CRYPTOAPI: int = 0x04
_FLAG_AES: int = 0x20
_ALG_ID_RC4: int = 0x6801

# hashcat modes, and what each parser accepts (hashcat ``module_09400.c`` .. ``module_09800.c``).
_HASHCAT_MODE_STANDARD_2007: int = 9400  # $office$*2007: SHA-1 verifier (20 bytes), 128/256-bit key, 16-byte salt
_HASHCAT_MODE_AGILE_2010: int = 9500  # $office$*2010: SHA-1, AES-128, spin 100000, 16-byte salt
_HASHCAT_MODE_AGILE_2013: int = 9600  # $office$*2013: SHA-512, AES-256, spin 100000, 16-byte salt
_HASHCAT_MODE_RC4_CRYPTOAPI: int = 9800  # $oldoffice$3 (40-bit) / $oldoffice$4 (128-bit)
_HASHCAT_MODE_VBA: int = 110  # sha1($pass.$salt) VBA project verifier
_HASHCAT_SPIN_COUNT: int = 100000
_HASHCAT_SALT_SIZE: int = 16
_HASHCAT_VERIFIER_HASH_SIZE: int = 20
_KEY_BITS_40: int = 40
_KEY_BITS_128: int = 128
_KEY_BITS_256: int = 256

# VBA project storage. Access 2002+ formats keep a storage tree in the rows of
# MSysAccessStorage (a stream is a row whose Lv column holds its bytes); the
# Access 2000 format keeps one compound file cut into the rows of
# MSysAccessObjects. Either way the PROJECT stream is VBA/VBAProject/PROJECT.
_STORAGE_TABLE: str = "MSysAccessStorage"
_STORAGE_ROOT: str = "MSysAccessStorage_ROOT"
_STORAGE_COLUMNS: frozenset[str] = frozenset({"Id", "ParentId", "Name", "Lv"})
_OBJECTS_TABLE: str = "MSysAccessObjects"
_OBJECTS_COLUMNS: frozenset[str] = frozenset({"ID", "Data"})
_OBJECTS_LENGTH_OFFSET: int = 4  # row 0: byte length of the compound file, after a 4-byte version word
_PROJECT_PATH: tuple[str, ...] = ("VBA", "VBAProject", "PROJECT")
_PROJECT_ENCODING: str = "latin-1"  # byte-transparent; the values read here are ASCII hex
_PROJECT_LINE: re.Pattern[str] = re.compile(r'(?m)^(CMG|DPB|GC)[ \t]*=[ \t]*"([^"\r\n]*)"')
_DPB_NO_PASSWORD: bytes = b"\x00"  # [MS-OVBA] Section 2.3.1.16 sentinel
_UNPROTECTED_PAYLOADS: dict[str, bytes] = {"CMG": b"\x00\x00\x00\x00", "DPB": _DPB_NO_PASSWORD, "GC": b"\xff"}
_SEED_FILLER_BITS: int = 0x06  # Data Encryption seed bits that add filler bytes ([MS-OVBA] Section 2.4.3.2)
_PROJECT_KEY_BYTES: int = 3  # seed, version, project key: the wrapper prefix that carries the project key

_NOTE_NOT_INSPECTED: str = "the VBA project and linked tables cannot be inspected until the database is decrypted"


class AccessEngine(StrEnum):
    """Which Access engine and era a header identifies."""

    JET3 = "jet3"  # Access 97 (.mdb)
    JET4 = "jet4"  # Access 2000-2003 (.mdb), also Money (.mny)
    ACE_2007 = "ace-2007"  # Access 2007 file format (.accdb)
    ACE_2010 = "ace-2010"  # Access 2010 and later file formats (.accdb)
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class AccessHeader:
    """Parsed page-0 material for an Access database."""

    engine: AccessEngine
    version_byte: int  # raw JetFormat version byte at 0x14
    password_field: bytes  # masked bytes at 0x42 (engine-sized slice)
    creation_date: bytes  # 8 raw bytes at 0x72 (Jet 4 date-mask source)
    first_page: bytes  # the first 4096 bytes of the file


@dataclass(frozen=True)
class JetPasswordDecode:
    """Outcome of decoding the Jet header password field.

    ``recovered`` is the cleartext database password (the empty string when
    none is set), or ``None`` when the header does not hold one that can be
    decoded: a truncated header, a password-keyed MSISAM file, or a Jet 3 code
    page this build cannot decode. ``note`` says which.
    """

    engine: AccessEngine
    recovered: str | None
    masked_field: bytes
    note: str


class _Pages(StrEnum):
    """How the pages after the header are stored."""

    PLAIN = "plain"
    ENCODED = "encoded"  # Jet RC4 page encoding, key in the header
    HEADER_KEYED = "header-keyed"  # MSISAM (Money 2000/2001), key derived from the header
    MSISAM = "msisam"  # MSISAM (Money 2002+), key derived from the password
    OFFICE = "office"  # ACE [MS-OFFCRYPTO] encryption, key derived from the password


class _AceScheme(StrEnum):
    """Which [MS-OFFCRYPTO] provider encrypts an ACE database."""

    AGILE = "agile"
    STANDARD = "standard"
    RC4_CRYPTOAPI = "rc4-cryptoapi"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class _Rc4Params:
    """The RC4 CryptoAPI verifier fields needed to test a password and emit a hash line."""

    salt: bytes
    key_bits: int
    enc_verifier: bytes
    enc_verifier_hash: bytes


@dataclass(frozen=True)
class _AceCrypto:
    """The parsed encryption structure of a password-protected ACE database."""

    scheme: _AceScheme
    version: tuple[int, int]
    info: EncryptionInfo | None = None  # agile and standard
    rc4: _Rc4Params | None = None  # RC4 CryptoAPI
    detail: str = ""  # what is not supported


@dataclass(frozen=True)
class _Database:
    """A loaded database file: header, raw bytes and how its pages are stored."""

    header: AccessHeader
    data: bytes
    pages: _Pages

    @property
    def layout(self) -> jet.JetLayout:
        """Page geometry for this engine."""
        return jet.layout_for(self.header.version_byte)

    def reader(self) -> jet.JetFile | None:
        """Return a page reader, or ``None`` when the pages need a password."""
        if self.pages in (_Pages.MSISAM, _Pages.OFFICE):
            return None
        if self.pages is _Pages.HEADER_KEYED:
            return msisam.header_keyed_reader(self.data)
        # An ACE encoding key is never a Jet page-encoding key.
        return jet.JetFile(self.data, self.layout, key=None if self.pages is _Pages.ENCODED else 0)


@dataclass(frozen=True)
class _VbaProject:
    """A VBA ``PROJECT`` stream found through the catalog, and where its bytes live.

    ``payload`` is what the database stores at ``extents``: the stream itself
    (``MSysAccessStorage``) or the whole compound file that contains it
    (``MSysAccessObjects``, ``compound`` true).
    """

    text: str
    where: str
    payload: bytes
    extents: list[tuple[int, int]]
    compound: bool


# --- Header parsing -------------------------------------------------------


def _engine_for(signature: bytes, version_byte: int) -> AccessEngine:
    """Classify the file format from the page-0 engine name and version byte.

    The engine name at 0x04 splits Jet (.mdb) from ACE (.accdb), and the
    version byte at 0x14 splits the eras (Jackcess ``JetFormat``). Money files
    are Jet 4 databases under the MSISAM engine name.
    """
    if signature == ACE_ENGINE_SIGNATURE:
        return AccessEngine.ACE_2007 if version_byte <= _ACE_2007_VERSION else AccessEngine.ACE_2010
    if signature in (JET_ENGINE_SIGNATURE, MSISAM_ENGINE_SIGNATURE):
        return AccessEngine.JET3 if version_byte <= _JET3_VERSION else AccessEngine.JET4
    return AccessEngine.UNKNOWN


def _header_from(page: bytes) -> AccessHeader | None:
    """Classify the first bytes of a file; ``None`` if they are not a Jet/ACE header."""
    signature = page[OFFSET_ENGINE_SIGNATURE : OFFSET_ENGINE_SIGNATURE + _SIGNATURE_SIZE]
    version_byte = page[OFFSET_JET_VERSION] if len(page) > OFFSET_JET_VERSION else -1
    engine = _engine_for(signature, version_byte)
    if engine is AccessEngine.UNKNOWN:
        return None
    size = JET3_PASSWORD_SIZE if engine is AccessEngine.JET3 else JET4_PASSWORD_SIZE
    password_field = page[OFFSET_PASSWORD : OFFSET_PASSWORD + size]
    creation_date = page[OFFSET_HEADER_DATE : OFFSET_HEADER_DATE + _DATE_SIZE]
    return AccessHeader(engine, version_byte, password_field, creation_date, page)


def read_header(path: Path) -> AccessHeader | None:
    """Read and classify page 0 of ``path``; ``None`` if it is not Jet/ACE or cannot be opened."""
    try:
        with path.open("rb") as handle:
            page = handle.read(HEADER_PAGE_SIZE)
    except OSError:
        return None
    return _header_from(page)


def _is_jet(header: AccessHeader) -> bool:
    """Whether the header is a Jet 3 / Jet 4 format (which includes Money files)."""
    return header.engine in (AccessEngine.JET3, AccessEngine.JET4)


def _pages_of(header: AccessHeader) -> _Pages:
    """Decide how the pages after the header are stored."""
    page = header.first_page
    if msisam.is_msisam(page):
        return _Pages.MSISAM if msisam.is_msisam_encrypted(page) else _Pages.HEADER_KEYED
    key_set = _encoding_key_set(page)
    if _is_jet(header):
        return _Pages.ENCODED if key_set else _Pages.PLAIN
    return _Pages.OFFICE if key_set else _Pages.PLAIN


def _whole_header(page: bytes) -> AccessHeader | None:
    """Classify page 0; ``None`` if it is not Jet/ACE, an error if the header page is cut short."""
    header = _header_from(page)
    if header is None:
        return None
    page_size = jet.layout_for(header.version_byte).page_size
    if len(page) < page_size:
        msg = f"database header page is truncated: {len(page)} of {page_size} bytes"
        raise UnreadableFileError(msg)
    return header


def _load_header(path: Path) -> AccessHeader | None:
    """Read page 0 of ``path``; ``None`` if it is not a Jet/ACE database.

    Raises :class:`UnreadableFileError` when the file cannot be read or its
    header page is cut short, so that neither reads as "no protection".
    """
    try:
        with path.open("rb") as handle:
            page = handle.read(HEADER_PAGE_SIZE)
    except OSError as exc:
        msg = f"cannot read {path.name}: {exc}"
        raise UnreadableFileError(msg) from exc
    return _whole_header(page)


def _load(path: Path) -> _Database | None:
    """Read ``path`` whole; ``None`` if it is not a Jet/ACE database.

    Raises :class:`UnreadableFileError` when the file cannot be read or its
    header page is cut short, so that neither reads as "no protection".
    """
    try:
        data = path.read_bytes()
    except OSError as exc:
        msg = f"cannot read {path.name}: {exc}"
        raise UnreadableFileError(msg) from exc
    header = _whole_header(data[:HEADER_PAGE_SIZE])
    return None if header is None else _Database(header, data, _pages_of(header))


# --- Jet database password (header) ---------------------------------------


def _decode_jet3(header: AccessHeader) -> JetPasswordDecode:
    """Recover the Jet 3 (Access 97) database password from the header page.

    Removing the fixed-key RC4 mask over the 0x18 region exposes the password
    field at 0x42 in clear (Jackcess: no creation-date mask on Jet 3). The
    bytes are text in the database code page named at 0x3C and end at the
    first NUL.
    """
    try:
        plain = jet.unmask_header(header.first_page, jet.JET3)
    except UnreadableFileError:
        note = "Jet 3 header truncated before the end of the RC4-masked region; cannot decode"
        return JetPasswordDecode(header.engine, None, header.password_field, note)
    field = plain[OFFSET_PASSWORD : OFFSET_PASSWORD + JET3_PASSWORD_SIZE]
    raw = field.split(b"\x00", 1)[0]
    encoding = jet.header_encoding(plain, jet.JET3)
    code_page = jet.uint(plain, jet.CODE_PAGE_OFFSET, jet.CODE_PAGE_SIZE)
    if encoding is None:
        note = f"Jet 3 password is stored in code page {code_page}, which cannot be decoded here; raw bytes {raw.hex()}"
        return JetPasswordDecode(header.engine, None, field, note)
    try:
        recovered = raw.decode(encoding)
    except UnicodeDecodeError:
        note = f"Jet 3 password bytes {raw.hex()} are not valid text in the database code page ({encoding})"
        return JetPasswordDecode(header.engine, None, field, note)
    note = f"Jet 3: RC4(0x6b39dac7) over the 0x18 header region exposes the password at 0x42, text in the database code page ({encoding})"
    return JetPasswordDecode(header.engine, recovered, field, note)


def _decode_jet4(header: AccessHeader) -> JetPasswordDecode:
    """Recover the Jet 4 database password: remove the header RC4 mask, then the creation-date XOR mask.

    Both the password field (0x42) and the creation-date double (0x72) sit
    inside the RC4-masked region. The double, truncated to a 32-bit integer and
    written little-endian, is the 4-byte XOR mask of the field. The password is
    UTF-16LE and ends at the first NUL character (Jackcess
    ``DatabaseImpl.getDatabasePassword``).
    """
    try:
        plain = jet.unmask_header(header.first_page, jet.JET4)
    except UnreadableFileError:
        note = "Jet 4 header truncated before the end of the RC4-masked region; cannot decode"
        return JetPasswordDecode(header.engine, None, header.password_field, note)
    field = plain[OFFSET_PASSWORD : OFFSET_PASSWORD + JET4_PASSWORD_SIZE]
    mask = jet.password_mask(plain)
    unmasked = bytes(byte ^ mask[index % len(mask)] for index, byte in enumerate(field))
    recovered = unmasked.decode("utf-16-le", "replace").split("\x00", 1)[0]
    note = "Jet 4: RC4(0x6b39dac7) over the 0x18 header region, then XOR with LE32(int(creation-date double at 0x72))"
    return JetPasswordDecode(header.engine, recovered, field, note)


def decode_jet_password(header: AccessHeader) -> JetPasswordDecode:
    """Recover the database password stored in a Jet header, if there is one to recover.

    Jet 3, Jet 4 and header-keyed Money files store the password itself, so
    decoding is instant. A password-keyed MSISAM file (Money 2002+) leaves the
    field unused: nothing is decoded from it.
    """
    if not _is_jet(header):
        return JetPasswordDecode(header.engine, None, b"", "not a Jet .mdb engine")
    if msisam.is_msisam_encrypted(header.first_page):
        note = "MSISAM password-keyed encryption (Money 2002+): the password is not stored in the header; extract the hash or test a password instead"
        return JetPasswordDecode(header.engine, None, header.password_field, note)
    return _decode_jet3(header) if header.engine is AccessEngine.JET3 else _decode_jet4(header)


def _matches_header_password(db: _Database, stored: str, candidate: str) -> bool:
    """Compare a supplied password with the one decoded from the header.

    Money stores its password uppercased, so that comparison ignores case.
    """
    if db.pages is _Pages.HEADER_KEYED:
        return candidate.upper() == stored.upper()
    return candidate == stored


# --- ACE encryption structure (page 0, offset 0x299) ------------------------


def _read_encoding_key(first_page: bytes) -> bytes:
    """Return the 4-byte encoding key at 0x3E with the page-0 header mask removed.

    A database without page encoding or encryption stores the mask bytes
    themselves, so its unmasked key is all zero (Jackcess ``isBlankKey``).
    """
    raw = first_page[OFFSET_ENCODING_KEY : OFFSET_ENCODING_KEY + ENCODING_KEY_SIZE]
    if len(raw) != ENCODING_KEY_SIZE:
        return raw
    return bytes(a ^ b for a, b in zip(raw, _DEFAULT_ENCODING_KEY, strict=True))


def _encoding_key_set(first_page: bytes) -> bool:
    """Report whether the unmasked encoding key is non-zero."""
    return any(_read_encoding_key(first_page))


def _crypt_blob(first_page: bytes) -> bytes:
    """Return the length-prefixed encryption structure at page-0 offset 0x299."""
    length = jet.uint(first_page, _ACE2007_ENC_OFFSET, _ACE2007_BLOB_OFFSET - _ACE2007_ENC_OFFSET)
    blob = first_page[_ACE2007_BLOB_OFFSET : _ACE2007_BLOB_OFFSET + length]
    if length < _CRYPT_VERSION_SIZE or len(blob) != length:
        msg = f"ACE database has an encoding key but no usable encryption structure at 0x299 (declared length {length})"
        raise UnreadableFileError(msg)
    return blob


def _parse_office_info(blob: bytes, scheme: _AceScheme, version: tuple[int, int]) -> _AceCrypto:
    """Parse an agile or standard EncryptionInfo structure."""
    try:
        info = parse_encryption_info(blob)
    except (ValueError, KeyError, struct.error) as exc:
        msg = f"ACE {scheme.value} encryption structure at 0x299 cannot be parsed: {exc}"
        raise UnreadableFileError(msg) from exc
    return _AceCrypto(scheme, version, info=info)


def _parse_rc4_info(blob: bytes, version: tuple[int, int]) -> _AceCrypto:
    """Parse an RC4 CryptoAPI EncryptionInfo structure ([MS-OFFCRYPTO] Section 2.3.5.1)."""
    try:
        parsed = parse_rc4_cryptoapi_header(blob)
    except (ValueError, struct.error) as exc:
        msg = f"ACE RC4 CryptoAPI encryption structure at 0x299 cannot be parsed: {exc}"
        raise UnreadableFileError(msg) from exc
    if parsed["alg_id"] != _ALG_ID_RC4:
        detail = f"CryptoAPI provider with algorithm 0x{int(parsed['alg_id']):04x} and no AES flag (not RC4)"
        return _AceCrypto(_AceScheme.UNSUPPORTED, version, detail=detail)
    salt, verifier, verifier_hash = parsed["salt"], parsed["encrypted_verifier"], parsed["encrypted_verifier_hash"]
    if not isinstance(salt, bytes) or not isinstance(verifier, bytes) or not isinstance(verifier_hash, bytes):
        msg = "ACE RC4 CryptoAPI encryption structure holds unexpected field types"
        raise UnreadableFileError(msg)
    return _AceCrypto(_AceScheme.RC4_CRYPTOAPI, version, rc4=_Rc4Params(salt, int(parsed["key_size"]), verifier, verifier_hash))


def _ace_crypto(first_page: bytes) -> _AceCrypto:
    """Parse the encryption structure of a password-protected ACE database.

    The provider is selected by the version words of the structure itself, as
    Jackcess ``OfficeCryptCodecHandler.create`` does -- not by the file-format
    version byte, which only says which Access wrote the file.
    """
    blob = _crypt_blob(first_page)
    version = (jet.uint(blob, 0, 2), jet.uint(blob, 2, 2))
    major, minor = version
    if version == _VERSION_AGILE:
        return _parse_office_info(blob, _AceScheme.AGILE, version)
    if minor == _MINOR_CRYPTOAPI and major in _MAJORS_CRYPTOAPI and jet.uint(blob, 4, 4) & _FLAG_CRYPTOAPI:
        if jet.uint(blob, 4, 4) & _FLAG_AES:
            return _parse_office_info(blob, _AceScheme.STANDARD, version)
        return _parse_rc4_info(blob, version)
    if version == _VERSION_RC4_BINARY:
        detail = "Office binary RC4 encryption ([MS-OFFCRYPTO] Section 2.3.6)"
    elif minor == _MINOR_EXTENSIBLE and major in _MAJORS_EXTENSIBLE:
        detail = "extensible encryption ([MS-OFFCRYPTO] Section 2.3.4.6, external provider)"
    else:
        detail = f"encryption provider version {major}.{minor}"
    return _AceCrypto(_AceScheme.UNSUPPORTED, version, detail=detail)


def _is_aes_cbc(info: EncryptionInfo) -> bool:
    """Whether an agile descriptor uses AES in CBC mode, the only combination handled."""
    return info.cipher_algorithm.upper() == "AES" and "CBC" in info.cipher_chaining


def _agile_scheme(info: EncryptionInfo) -> tuple[HashScheme | None, int | None]:
    """Map an agile descriptor to its hash scheme and, when hashcat accepts the line, its mode.

    hashcat 9500 takes only SHA-1 / AES-128 and 9600 only SHA-512 / AES-256,
    both with spin count 100000 and a 16-byte salt.
    """
    hash_name = _hashlib_name(info.hash_algorithm)
    accepted = _is_aes_cbc(info) and info.spin_count == _HASHCAT_SPIN_COUNT and info.salt_size == _HASHCAT_SALT_SIZE
    if hash_name == "sha1" and info.key_bits == _KEY_BITS_128:
        return HashScheme.OFFICE_2010, _HASHCAT_MODE_AGILE_2010 if accepted else None
    if hash_name == "sha512" and info.key_bits == _KEY_BITS_256:
        return HashScheme.OFFICE_2013, _HASHCAT_MODE_AGILE_2013 if accepted else None
    return None, None


def _standard_mode(info: EncryptionInfo) -> int | None:
    """Return 9400 when hashcat accepts the standard-encryption line, else ``None``."""
    accepted = info.hash_size == _HASHCAT_VERIFIER_HASH_SIZE and info.salt_size == _HASHCAT_SALT_SIZE and info.key_bits in (_KEY_BITS_128, _KEY_BITS_256)
    return _HASHCAT_MODE_STANDARD_2007 if accepted else None


def _rc4_mode(params: _Rc4Params) -> int | None:
    """Return 9800 for the two key sizes ``$oldoffice$3`` / ``$oldoffice$4`` can express, else ``None``."""
    return _HASHCAT_MODE_RC4_CRYPTOAPI if params.key_bits in (_KEY_BITS_40, _KEY_BITS_128) else None


# --- Open gates -------------------------------------------------------------


def _agile_gate(crypto: _AceCrypto, info: EncryptionInfo) -> Gate:
    """Describe an agile-encrypted ACE database from its descriptor."""
    scheme, mode = _agile_scheme(info)
    tuple_text = f"{info.cipher_algorithm}-{info.key_bits} / {info.hash_algorithm}, spin count {info.spin_count}, {info.salt_size}-byte salt"
    if mode is not None:
        outcome = f"hashcat -m {mode}"
    elif scheme is not None:
        outcome = "no hashcat mode accepts this spin count / salt size; use the self-describing line"
    else:
        outcome = "no hashcat mode for this tuple; use the self-describing line"
    note = f"ACE agile encryption ([MS-OFFCRYPTO] Section 2.3.4.10, version {crypto.version[0]}.{crypto.version[1]}): {tuple_text} -> {outcome}; {_NOTE_NOT_INSPECTED}"
    return Gate(GateType.OPEN, RecoveryClass.CRACK, scheme, mode, where="page 0 EncryptionInfo at 0x299", note=note)


def _ace_open_gate(crypto: _AceCrypto) -> Gate:
    """Describe the open-password gate of an encrypted ACE database."""
    where = "page 0 EncryptionInfo at 0x299"
    if crypto.scheme is _AceScheme.AGILE and crypto.info is not None:
        return _agile_gate(crypto, crypto.info)
    if crypto.scheme is _AceScheme.STANDARD and crypto.info is not None:
        mode = _standard_mode(crypto.info)
        note = f"ACE standard encryption ([MS-OFFCRYPTO] Section 2.3.4.5), AES-{crypto.info.key_bits} -> $office$*2007; decryption of this provider is not implemented; {_NOTE_NOT_INSPECTED}"
        return Gate(GateType.OPEN, RecoveryClass.CRACK, HashScheme.OFFICE_2007, mode, where=where, note=note)
    if crypto.scheme is _AceScheme.RC4_CRYPTOAPI and crypto.rc4 is not None:
        note = f"ACE RC4 CryptoAPI encryption ([MS-OFFCRYPTO] Section 2.3.5), {crypto.rc4.key_bits}-bit key -> $oldoffice$; {_NOTE_NOT_INSPECTED}"
        return Gate(GateType.OPEN, RecoveryClass.CRACK, HashScheme.OLDOFFICE_RC4_SHA1, _rc4_mode(crypto.rc4), where=where, note=note)
    note = f"ACE database is encrypted with {crypto.detail}, which is not handled: no hash can be extracted and it cannot be decrypted here"
    return Gate(GateType.OPEN, RecoveryClass.CRACK, where=where, note=note)


def _msisam_open_gate(db: _Database) -> Gate:
    """Describe the open-password gate of a password-keyed MSISAM (Money 2002+) file."""
    params = msisam.extract_params(db.data)
    note = "MSISAM encryption (Money 2002+): RC4 over pages 1-14 with a key from the MD5/SHA-1 digest of the password"
    if params is not None and not params.check_confirmed:
        note += "; this variant keeps its password check at an unconfirmed offset, so no hash line is emitted (a password can still be tested by decrypting)"
    return Gate(GateType.OPEN, RecoveryClass.CRACK, HashScheme.MSISAM, where="page 0 flags at 0x298; pages 1-14", note=f"{note}; {_NOTE_NOT_INSPECTED}")


def _password_gate(header: AccessHeader) -> Gate | None:
    """Enumerate the header-password gate (DECODE) of a Jet or header-keyed Money file, if a password is set."""
    decode = decode_jet_password(header)
    if decode.recovered == "":
        return None
    era = "Jet 3" if header.engine is AccessEngine.JET3 else "Jet 4"
    where = f"header page 0, offset 0x42 ({era})"
    if decode.recovered is None:
        return Gate(GateType.OPEN, RecoveryClass.DECODE, where=where, note=f"a database password is stored in the header but could not be decoded: {decode.note}")
    note = "DECODE: the database password is stored in the header and recovered directly. " + decode.note
    return Gate(GateType.OPEN, RecoveryClass.DECODE, where=where, note=note)


def _encoding_gate(db: _Database) -> Gate | None:
    """Enumerate the keyless page-encoding gate (DECODE) of an encoded Jet or header-keyed Money file."""
    if db.pages is _Pages.ENCODED:
        note = "Jet page encoding: every page after the header is RC4-encrypted with the key stored in the header XOR the page number. No password protects it; bypass writes a decoded copy"
        return Gate(GateType.ENCODING, RecoveryClass.DECODE, where="every page after the header (key at header offset 0x3E)", note=note)
    if db.pages is _Pages.HEADER_KEYED:
        note = "MSISAM page encoding (Money 2000/2001): pages 1-14 are RC4-encrypted with a key derived from the header alone. No password is needed to decode; bypass writes a decoded Jet 4 copy"
        return Gate(GateType.ENCODING, RecoveryClass.DECODE, where="pages 1-14 (key derived from header offsets 0x04, 0x42 and 0x72)", note=note)
    return None


def _open_gates(db: _Database) -> list[Gate]:
    """Enumerate the gates that stand between a reader and the pages of the database."""
    if db.pages is _Pages.OFFICE:
        return [_ace_open_gate(_ace_crypto(db.header.first_page))]
    if db.pages is _Pages.MSISAM:
        return [_msisam_open_gate(db)]
    candidates = [_password_gate(db.header) if _is_jet(db.header) else None, _encoding_gate(db)]
    return [gate for gate in candidates if gate is not None]


# --- VBA project (reached through the catalog) --------------------------------


def _int_value(row: jet.JetRow, column: jet.JetColumn) -> int | None:
    """Read an integer column, or ``None`` when it is null."""
    raw = row.value(column)
    return None if raw is None else int.from_bytes(raw, "little")


def _storage_rows(reader: jet.JetFile, table: jet.JetTable) -> dict[tuple[int, str], tuple[int, jet.JetRow]]:
    """Index the rows of ``MSysAccessStorage`` by ``(parent id, folded name)`` -> ``(id, row)``."""
    if not _STORAGE_COLUMNS.issubset(table.columns):
        msg = f"{_STORAGE_TABLE} lacks the columns of a storage tree (has {sorted(table.columns)})"
        raise UnreadableFileError(msg)
    index: dict[tuple[int, str], tuple[int, jet.JetRow]] = {}
    for row in reader.table_rows(table):
        node, parent = _int_value(row, table.columns["Id"]), _int_value(row, table.columns["ParentId"])
        name = row.value(table.columns["Name"])
        if node is None or parent is None or name is None:
            continue
        index[parent, reader.text(name).casefold()] = (node, row)
    return index


def _project_from_storage(reader: jet.JetFile, table: jet.JetTable) -> _VbaProject | None:
    """Find ``VBA/VBAProject/PROJECT`` in the ``MSysAccessStorage`` tree; ``None`` when there is no VBA project."""
    index = _storage_rows(reader, table)
    root = next((entry for (_, name), entry in index.items() if name == _STORAGE_ROOT.casefold()), None)
    if root is None:
        return None
    current = root
    for segment in _PROJECT_PATH:
        found = index.get((current[0], segment.casefold()))
        if found is None:
            return None
        current = found
    column = table.columns["Lv"]
    field, position = current[1].value(column), current[1].position(column)
    if field is None or position is None:
        return None
    extents = reader.long_value_extents(field, position)
    payload = reader.read_extents(extents)
    where = f"{'/'.join(_PROJECT_PATH)} in {_STORAGE_TABLE}"
    return _VbaProject(payload.decode(_PROJECT_ENCODING), where, payload, extents, compound=False)


def _object_chunks(reader: jet.JetFile, table: jet.JetTable) -> dict[int, tuple[int, bytes]]:
    """Read the rows of ``MSysAccessObjects`` as ``ID -> (file offset, Data bytes)``."""
    if not _OBJECTS_COLUMNS.issubset(table.columns):
        msg = f"{_OBJECTS_TABLE} lacks the ID / Data columns (has {sorted(table.columns)})"
        raise UnreadableFileError(msg)
    chunks: dict[int, tuple[int, bytes]] = {}
    for row in reader.table_rows(table):
        number = _int_value(row, table.columns["ID"])
        data, position = row.value(table.columns["Data"]), row.position(table.columns["Data"])
        if number is not None and data is not None and position is not None:
            chunks[number] = (position, data)
    return chunks


def _compound_extents(chunks: dict[int, tuple[int, bytes]]) -> list[tuple[int, int]]:
    """Return the file pieces of the compound file stored in ``MSysAccessObjects``.

    Row 0 is a header whose second 32-bit word is the byte length of the
    compound file; rows 1..n hold it in order. Rows past that length are
    left over from an earlier, larger save.
    """
    header = chunks[0][1]
    if len(header) < _OBJECTS_LENGTH_OFFSET + 4:
        msg = f"{_OBJECTS_TABLE} header row is {len(header)} bytes, too short to hold the storage length"
        raise UnreadableFileError(msg)
    declared = jet.uint(header, _OBJECTS_LENGTH_OFFSET, 4)
    extents: list[tuple[int, int]] = []
    remaining = declared
    number = 1
    while remaining > 0:
        if number not in chunks:
            msg = f"{_OBJECTS_TABLE} declares a {declared}-byte storage but row {number} is missing"
            raise UnreadableFileError(msg)
        position, data = chunks[number]
        size = min(len(data), remaining)
        extents.append((position, size))
        remaining -= size
        number += 1
    return extents


def _project_from_objects(reader: jet.JetFile, table: jet.JetTable) -> _VbaProject | None:
    """Find ``VBA/VBAProject/PROJECT`` in the compound file of ``MSysAccessObjects``; ``None`` when there is none."""
    chunks = _object_chunks(reader, table)
    if not chunks:
        return None
    if 0 not in chunks:
        msg = f"{_OBJECTS_TABLE} has data rows but no header row (ID 0)"
        raise UnreadableFileError(msg)
    extents = _compound_extents(chunks)
    payload = reader.read_extents(extents)
    path = list(_PROJECT_PATH)
    try:
        with olefile.OleFileIO(io.BytesIO(payload)) as ole:
            text = ole.openstream(path).read().decode(_PROJECT_ENCODING) if ole.exists(path) else None
    except (OSError, ValueError, KeyError, IndexError, struct.error) as exc:
        msg = f"the compound file stored in {_OBJECTS_TABLE} cannot be parsed: {exc}"
        raise UnreadableFileError(msg) from exc
    if text is None:
        return None
    where = f"{'/'.join(_PROJECT_PATH)} in the compound file of {_OBJECTS_TABLE}"
    return _VbaProject(text, where, payload, extents, compound=True)


def _vba_projects(reader: jet.JetFile, catalog: list[jet.CatalogEntry]) -> list[_VbaProject]:
    """Return the VBA ``PROJECT`` streams the catalog leads to (none when the database has no VBA project)."""
    projects: list[_VbaProject | None] = []
    storage = reader.table_named(_STORAGE_TABLE, catalog)
    if storage is not None:
        projects.append(_project_from_storage(reader, storage))
    objects = reader.table_named(_OBJECTS_TABLE, catalog)
    if objects is not None:
        projects.append(_project_from_objects(reader, objects))
    return [project for project in projects if project is not None]


def _project_values(project: _VbaProject) -> dict[str, str]:
    """Return the quoted ``CMG`` / ``DPB`` / ``GC`` values of a PROJECT stream."""
    return {match.group(1): match.group(2) for match in _PROJECT_LINE.finditer(project.text)}


def _decode_project_value(project: _VbaProject, key: str, value: str) -> bytes:
    """Undo the [MS-OVBA] Data Encryption wrapper of one PROJECT value."""
    try:
        return vba.decode_data_encryption(value)
    except (ValueError, IndexError) as exc:
        msg = f"VBA project protection state is unreadable: {key} in {project.where} is not a valid Data Encryption value"
        raise UnreadableFileError(msg) from exc


def _vba_state(project: _VbaProject) -> tuple[bool, str | None]:
    """Decode the protection state of a VBA project: ``(protected, DPB value when it holds a password hash)``.

    Protected when the ``CMG`` ProjectProtectionState bitfield ([MS-OVBA]
    Section 2.3.1.15) is non-zero, or when ``DPB`` holds anything other than
    the no-password sentinel (Section 2.3.1.16). Both values are decoded, so a
    damaged one is an error rather than a guess.
    """
    values = _project_values(project)
    cmg, dpb = values.get("CMG"), values.get("DPB")
    state = b"" if cmg is None else _decode_project_value(project, "CMG", cmg)
    password = _DPB_NO_PASSWORD if dpb is None else _decode_project_value(project, "DPB", dpb)
    protected = any(state) or password != _DPB_NO_PASSWORD
    return protected, dpb if vba.parse_password_hash_structure(password) is not None else None


def _vba_locked(project: _VbaProject) -> bool:
    """Return whether the VBA project is protected."""
    return _vba_state(project)[0]


def _vba_gate(project: _VbaProject) -> Gate | None:
    """Enumerate the VBA project lock gate when the project is protected."""
    protected, hashed = _vba_state(project)
    if not protected:
        return None
    note = "VBA project lock: the macro source itself is not encrypted -- strip the lock, or crack the SHA-1 verifier only for the literal password"
    if hashed is None:
        return Gate(GateType.VBA_PROJECT, RecoveryClass.STRIP, where=project.where, note=note + " (no password hash is stored)")
    return Gate(GateType.VBA_PROJECT, RecoveryClass.STRIP, HashScheme.VBA_SHA1, _HASHCAT_MODE_VBA, where=project.where, note=note)


def _vba_hash(project: _VbaProject) -> ExtractedHash | None:
    """Return the mode-110 line of a protected project whose ``DPB`` holds a password hash."""
    protected, hashed = _vba_state(project)
    line = None if hashed is None else vba.extract_vba_hash(hashed)
    if not protected or hashed is None or line is None:
        return None
    return ExtractedHash(HashScheme.VBA_SHA1, _HASHCAT_MODE_VBA, line, GateType.VBA_PROJECT, opt_value=vba.unified_vba_line(hashed))


def _unprotected_line(match: re.Match[str]) -> str:
    """Rewrite one ``CMG`` / ``DPB`` / ``GC`` line to its unprotected value.

    The value is re-encoded under the project key the existing value carries
    and with a seed that adds no filler, so it is never longer than the
    original. A value too damaged to carry a project key is left as it is.
    """
    key = match.group(1)
    try:
        wrapper = bytes.fromhex(match.group(2))[:_PROJECT_KEY_BYTES]
    except ValueError:
        return match.group(0)
    if len(wrapper) < _PROJECT_KEY_BYTES:
        return match.group(0)
    seed = wrapper[0] & ~_SEED_FILLER_BITS
    return f'{key}="{vba.encode_data_encryption(_UNPROTECTED_PAYLOADS[key], seed, wrapper[0] ^ wrapper[2])}"'


def _unlocked_payload(project: _VbaProject) -> bytes:
    """Return ``project.payload`` with the protection triple cleared, at the same length.

    The rewritten PROJECT stream is padded back to its original size with
    trailing spaces, which the stream's line-oriented syntax ignores, so every
    stored length and every other byte stays where it was.
    """
    original = project.text.encode(_PROJECT_ENCODING)
    cleared = _PROJECT_LINE.sub(_unprotected_line, project.text).encode(_PROJECT_ENCODING)
    padded = cleared + b" " * (len(original) - len(cleared))
    if len(padded) != len(original):
        msg = f"cannot clear the VBA project lock in {project.where}: the unprotected values do not fit the stream"
        raise NotImplementedError(msg)
    if not project.compound:
        return padded
    buffer = io.BytesIO(project.payload)
    try:
        with olefile.OleFileIO(buffer, write_mode=True) as ole:
            ole.write_stream(list(_PROJECT_PATH), padded)
    except (OSError, ValueError, KeyError, IndexError, struct.error) as exc:
        msg = f"cannot clear the VBA project lock in {project.where}: the compound file could not be rewritten ({exc})"
        raise NotImplementedError(msg) from exc
    return buffer.getvalue()


def _write_extents(image: bytearray, extents: list[tuple[int, int]], payload: bytes) -> None:
    """Write ``payload`` over the file pieces it was read from."""
    cursor = 0
    for offset, length in extents:
        image[offset : offset + length] = payload[cursor : cursor + length]
        cursor += length


# --- Linked tables (MSysObjects.Connect) --------------------------------------


def _connect_pairs(connect: str) -> list[tuple[str, str]]:
    """Split a connection string into ``(key, value)`` pairs.

    Pairs are separated by ``;``. An ODBC value wrapped in braces may itself
    contain ``;``, with ``}}`` standing for a literal ``}``.
    """
    pairs: list[tuple[str, str]] = []
    cursor = 0
    while cursor < len(connect):
        equals = connect.find("=", cursor)
        semicolon = connect.find(";", cursor)
        if equals == -1 or -1 < semicolon < equals:
            cursor = len(connect) if semicolon == -1 else semicolon + 1  # a bare token such as "ODBC" or "MS Access"
            continue
        key = connect[cursor:equals].strip()
        value, cursor = _connect_value(connect, equals + 1)
        pairs.append((key, value))
    return pairs


def _connect_value(connect: str, start: int) -> tuple[str, int]:
    """Read one connection-string value starting at ``start``; return it and the position after its ``;``."""
    if connect.startswith("{", start):
        end = connect.replace("}}", "\x00\x00").find("}", start + 1)  # same length, so positions carry over
        if end != -1:
            following = connect.find(";", end)
            return connect[start + 1 : end].replace("}}", "}"), len(connect) if following == -1 else following + 1
    end = connect.find(";", start)
    if end == -1:
        return connect[start:], len(connect)
    return connect[start:end], end + 1


def _linked_passwords(catalog: list[jet.CatalogEntry]) -> dict[str, list[str]]:
    """Return every password cached in a catalog ``Connect`` string, with the objects that use it."""
    found: dict[str, list[str]] = {}
    for entry in catalog:
        for key, value in _connect_pairs(entry.connect or ""):
            if key.upper() == "PWD" and value:
                found.setdefault(value, []).append(entry.name)
    return found


def _linked_gates(catalog: list[jet.CatalogEntry]) -> list[Gate]:
    """Enumerate one DECODE gate per distinct cached linked-table password."""
    gates: list[Gate] = []
    for password, names in _linked_passwords(catalog).items():
        where = "MSysObjects.Connect of " + ", ".join(repr(name) for name in names)
        gates.append(Gate(gate=GateType.OPEN, recovery=RecoveryClass.DECODE, where=where, note=f"Linked table cached password: {password!r}"))
    return gates


# --- Hash extraction ----------------------------------------------------------


def _agile_hashes(info: EncryptionInfo) -> list[ExtractedHash]:
    """Emit the hash line of an agile descriptor, labelled from the descriptor itself."""
    scheme, mode = _agile_scheme(info)
    opt_line = unified_office_line(info)
    if scheme is None:
        # No $office$ line exists for this tuple; OFFICE_2013 is the agile family label.
        return [ExtractedHash(HashScheme.OFFICE_2013, None, opt_line, GateType.OPEN, opt_value=opt_line)]
    return [ExtractedHash(scheme, mode, office_hash_line(info), GateType.OPEN, opt_value=opt_line)]


def _rc4_hashes(params: _Rc4Params) -> list[ExtractedHash]:
    """Emit the hash line of an RC4 CryptoAPI structure."""
    opt_line = unified_rc4_office_line(Rc4Scheme.CRYPTOAPI, params.salt, params.key_bits, params.enc_verifier, params.enc_verifier_hash)
    mode = _rc4_mode(params)
    if mode is None:
        # $oldoffice$ can only say 40 or 128 bits; any other key size has just the self-describing line.
        return [ExtractedHash(HashScheme.OLDOFFICE_RC4_SHA1, None, opt_line, GateType.OPEN, opt_value=opt_line)]
    digit = 3 if params.key_bits == _KEY_BITS_40 else 4
    line = rc4_cryptoapi_hash_line(digit, params.key_bits, params.salt, params.enc_verifier, params.enc_verifier_hash)
    return [ExtractedHash(HashScheme.OLDOFFICE_RC4_SHA1, mode, line, GateType.OPEN, opt_value=opt_line)]


def _ace_hashes(crypto: _AceCrypto) -> list[ExtractedHash]:
    """Emit the open-password hash line of an encrypted ACE database (none for an unsupported provider)."""
    if crypto.scheme is _AceScheme.AGILE and crypto.info is not None:
        return _agile_hashes(crypto.info)
    if crypto.scheme is _AceScheme.STANDARD and crypto.info is not None:
        line, opt_line = office_hash_line(crypto.info), unified_office_line(crypto.info)
        return [ExtractedHash(HashScheme.OFFICE_2007, _standard_mode(crypto.info), line, GateType.OPEN, opt_value=opt_line)]
    if crypto.scheme is _AceScheme.RC4_CRYPTOAPI and crypto.rc4 is not None:
        return _rc4_hashes(crypto.rc4)
    return []


def _msisam_hashes(db: _Database) -> list[ExtractedHash]:
    """Emit the ``$office-msisam$`` line when the password check is at a confirmed offset."""
    params = msisam.extract_params(db.data)
    if params is None or not params.check_confirmed:
        return []
    return [ExtractedHash(HashScheme.MSISAM, None, msisam.msisam_hash_line(params), GateType.OPEN)]


# --- ACE per-page decryption --------------------------------------------------


@dataclass(frozen=True)
class _AcePageCipher:
    """Everything needed to AES-CBC-decrypt one agile-encrypted database page.

    The bulk (AES) key is constant across every page; only the IV changes per
    page, via the Access-specific block-key deviation.
    """

    bulk_key: bytes  # constant AES key: Jackcess _keyValue = unwrapped encryptedKeyValue
    encoding_key: bytes  # 4-byte per-database encoding key read at 0x3E
    key_data_salt: bytes  # <keyData> saltValue, the per-page IV seed
    key_data_hash: str  # hashlib name for the <keyData> hash
    block_size: int  # cipher block size / IV length in bytes (16 for AES)


def _ace_page_cipher(info: EncryptionInfo, password: str, encoding_key: bytes) -> _AcePageCipher:
    """Derive the constant ACE bulk key and bundle the per-page IV inputs.

    Reuses the ecma376 agile KDF exactly as Jackcess
    ``AgileEncryptionProvider.decryptKeyValue`` does ([MS-OFFCRYPTO] Section
    2.3.4.13): spin the password hash, finalize it with the intermediate block key
    (``146e0be7abacd0d6`` == ``_BLOCK_KEY_INTERMEDIATE``) to get the wrapping key,
    then CBC-unwrap ``encryptedKeyValue`` (IV = the password salt) to the bulk key.
    The bulk key is Jackcess's ``_keyValue`` and stays fixed for every page.
    """
    if info.enc_key_value is None or info.key_data_salt is None:
        msg = "ACE agile EncryptionInfo is missing the bulk-key material"
        raise ValueError(msg)
    hashlib_name = _hashlib_name(info.hash_algorithm)
    iterated = _iterate_agile_hash(password, info.salt, hashlib_name, info.spin_count)
    wrap_key = _finalize_agile_key(iterated, _BLOCK_KEY_INTERMEDIATE, hashlib_name, info.key_bits)
    bulk_key = _aes_cbc_decrypt(wrap_key, _fit(info.salt, info.block_size), info.enc_key_value)
    key_data_hash = _hashlib_name(info.key_data_hash_algorithm or info.hash_algorithm)
    block_size = info.key_data_block_size or info.block_size
    return _AcePageCipher(bulk_key, encoding_key, info.key_data_salt, key_data_hash, block_size)


def _ace_decrypt_page(cipher: _AcePageCipher, page_number: int, chunk: bytes) -> bytes:
    """AES-CBC-decrypt one database page (page 0 is plaintext and never passed here).

    Access block-key deviation (Jackcess
    ``AgileEncryptionProvider.computeCipherParams`` /
    ``BaseCryptCodecHandler.applyPageNumber``): ``blockKey = LE32(pageNumber) XOR
    encodingKey``; the per-page IV is ``H(keyDataSalt || blockKey)`` fit to the
    block size; the AES key is the constant bulk key. [MS-OFFCRYPTO] Section
    2.3.4.15 uses the bare segment index instead.
    """
    page_bytes = page_number.to_bytes(ENCODING_KEY_SIZE, "little")
    block_key = bytes(page_bytes[i] ^ cipher.encoding_key[i] for i in range(ENCODING_KEY_SIZE))
    iv = _fit(_digest(cipher.key_data_hash, cipher.key_data_salt + block_key), cipher.block_size)
    return _aes_cbc_decrypt(cipher.bulk_key, iv, chunk)


def _clear_page0_encryption(page0: bytearray) -> None:
    """Remove encryption metadata from page 0 so the output is a standalone readable .accdb.

    After per-page decryption the body pages are plaintext, but page 0 still
    carries the EncryptionInfo structure and a non-blank encoding key that make
    readers treat the file as encrypted. Both are cleared.
    """
    page0[OFFSET_ENCODING_KEY : OFFSET_ENCODING_KEY + ENCODING_KEY_SIZE] = _DEFAULT_ENCODING_KEY
    blob_len = int.from_bytes(page0[_ACE2007_ENC_OFFSET:_ACE2007_BLOB_OFFSET], "little")
    page0[_ACE2007_ENC_OFFSET:_ACE2007_BLOB_OFFSET] = b"\x00\x00"
    if blob_len > 0 and _ACE2007_BLOB_OFFSET + blob_len <= len(page0):
        page0[_ACE2007_BLOB_OFFSET : _ACE2007_BLOB_OFFSET + blob_len] = bytes(blob_len)


def _decrypt_agile(db: _Database, info: EncryptionInfo, password: str) -> bytes:
    """Decrypt an agile-encrypted ACE database; the password is verified before any page is touched."""
    if not _is_aes_cbc(info):
        msg = f"ACE agile encryption with {info.cipher_algorithm} / {info.cipher_chaining} is not supported; only AES in CBC mode is implemented"
        raise NotImplementedError(msg)
    if not verify_password(info, password):
        msg = "incorrect password: agile verifier check failed"
        raise WrongPasswordError(msg)
    cipher = _ace_page_cipher(info, password, _read_encoding_key(db.header.first_page))
    decrypted = bytearray(db.data[:HEADER_PAGE_SIZE])  # page 0 is stored in clear
    for offset in range(HEADER_PAGE_SIZE, len(db.data), HEADER_PAGE_SIZE):
        chunk = db.data[offset : offset + HEADER_PAGE_SIZE]
        if len(chunk) % cipher.block_size != 0:
            msg = "ACE encrypted region is not a whole number of cipher blocks; refusing to write a corrupt output"
            raise ValueError(msg)
        decrypted += _ace_decrypt_page(cipher, offset // HEADER_PAGE_SIZE, chunk)
    _clear_page0_encryption(decrypted)
    return bytes(decrypted)


def _decrypt_rc4(db: _Database, params: _Rc4Params, password: str) -> bytes:
    """Decrypt an RC4 CryptoAPI ACE database; the password is verified before any page is touched.

    Per Jackcess ``RC4CryptoAPIProvider``: each page after page 0 is
    RC4-encrypted with ``SHA1(baseHash || LE32(encodingKey ^ pageNumber))``
    truncated to the key size, where ``baseHash = SHA1(salt || UTF16LE(password))``.
    """
    if not rc4_cryptoapi_verify(password, params.salt, params.key_bits, params.enc_verifier, params.enc_verifier_hash):
        msg = "incorrect password: RC4 CryptoAPI verifier check failed"
        raise WrongPasswordError(msg)
    encoding_key = int.from_bytes(_read_encoding_key(db.header.first_page), "little")
    decrypted = bytearray(db.data[:HEADER_PAGE_SIZE])
    for offset in range(HEADER_PAGE_SIZE, len(db.data), HEADER_PAGE_SIZE):
        page_key = rc4_cryptoapi_derive_key(password, params.salt, params.key_bits, encoding_key ^ (offset // HEADER_PAGE_SIZE))
        decrypted += rc4_crypt(page_key, db.data[offset : offset + HEADER_PAGE_SIZE])
    _clear_page0_encryption(decrypted)
    return bytes(decrypted)


def _decrypt_office(db: _Database, password: str) -> bytes:
    """Decrypt a password-protected ACE database with the provider its structure names."""
    crypto = _ace_crypto(db.header.first_page)
    if crypto.scheme is _AceScheme.AGILE and crypto.info is not None:
        return _decrypt_agile(db, crypto.info, password)
    if crypto.scheme is _AceScheme.RC4_CRYPTOAPI and crypto.rc4 is not None:
        return _decrypt_rc4(db, crypto.rc4, password)
    what = "ACE standard encryption ([MS-OFFCRYPTO] Section 2.3.4.5)" if crypto.scheme is _AceScheme.STANDARD else crypto.detail
    msg = f"decryption of {what} is not implemented"
    raise NotImplementedError(msg)


# --- Unprotected copy (decoded pages, cleared header, unlocked VBA) ------------


def _rewrite_jet_header(image: bytearray, layout: jet.JetLayout, *, clear_key: bool, clear_password: bool) -> None:
    """Clear the page-encoding key and / or the database password in a Jet header, in place.

    "No password" is an all-zero field on Jet 3 and, on Jet 4, the field equal
    to the creation-date mask (which then decodes to all zero).
    """
    header = bytearray(jet.unmask_header(bytes(image[: layout.page_size]), layout))
    if clear_key:
        header[OFFSET_ENCODING_KEY : OFFSET_ENCODING_KEY + ENCODING_KEY_SIZE] = bytes(ENCODING_KEY_SIZE)
    if clear_password and layout is jet.JET3:
        header[OFFSET_PASSWORD : OFFSET_PASSWORD + JET3_PASSWORD_SIZE] = bytes(JET3_PASSWORD_SIZE)
    elif clear_password:
        header[OFFSET_PASSWORD : OFFSET_PASSWORD + JET4_PASSWORD_SIZE] = jet.password_mask(bytes(header)) * (JET4_PASSWORD_SIZE // jet.PASSWORD_MASK_SIZE)
    image[: layout.page_size] = jet.mask_header(bytes(header), layout)


def _decoded_image(db: _Database, reader: jet.JetFile) -> tuple[bytearray, int]:
    """Return the file with its pages decoded and the header saying so, plus 1 if anything was decoded."""
    if db.pages is _Pages.HEADER_KEYED:
        return bytearray(msisam.decode_file(db.data)), 1
    image = reader.decoded_image()
    if db.pages is _Pages.ENCODED:
        _rewrite_jet_header(image, db.layout, clear_key=True, clear_password=False)
        return image, 1
    return image, 0


def _unprotected_image(db: _Database, reader: jet.JetFile) -> tuple[bytes, int]:
    """Build a copy with every keyless protection removed; return it with the number of protections removed.

    Removed: page encoding (pages written decoded), the header database
    password, and the VBA project lock.
    """
    image, changes = _decoded_image(db, reader)
    if _is_jet(db.header) and decode_jet_password(db.header).recovered != "":
        _rewrite_jet_header(image, db.layout, clear_key=False, clear_password=True)
        changes += 1
    for project in _vba_projects(reader, reader.catalog()):
        if _vba_locked(project):
            _write_extents(image, project.extents, _unlocked_payload(project))
            changes += 1
    return bytes(image), changes


class AccessHandler(FormatHandler):
    """Handler for the Access Jet/ACE database container (and Money files).

    Covers Jet 3.x (Access 97), Jet 4.0 (Access 2000-2003, Money), and ACE
    (Access 2007+). Algorithms are community reverse engineering from mdbtools
    and Jackcess, checked against engine-written files.
    """

    container = ContainerKind.ACCESS

    @override
    def is_encrypted(self, path: Path) -> bool:
        """Report whether reading the database needs a password-derived key.

        True for an ACE database with a password and for a password-keyed
        Money file. False for everything a reader can open without a key: a Jet
        database with a header password, an encoded Jet database and a
        header-keyed Money file all decode from their own header.
        """
        header = _load_header(path)
        if header is None:
            return False
        pages = _pages_of(header)
        if pages is _Pages.OFFICE:
            _ace_crypto(header.first_page)  # an encoding key without a usable structure is unreadable, not "encrypted"
        return pages in (_Pages.MSISAM, _Pages.OFFICE)

    @override
    def gates(self, path: Path) -> list[Gate]:
        """Enumerate every open, VBA and linked-table gate present.

        The VBA project and linked tables are read through the catalog, from
        decoded pages. A password-encrypted database reports its open gate
        only, and says that the rest could not be inspected.
        """
        db = _load(path)
        if db is None:
            return []
        gates = _open_gates(db)
        reader = db.reader()
        if reader is not None:
            catalog = reader.catalog()
            vba_gates = [_vba_gate(project) for project in _vba_projects(reader, catalog)]
            gates.extend(gate for gate in vba_gates if gate is not None)
            gates.extend(_linked_gates(catalog))
        logger.debug("gates: engine=%s pages=%s %d gates", db.header.engine.value, db.pages.value, len(gates))
        return gates

    @override
    def extract(self, path: Path) -> list[ExtractedHash]:
        """Extract crackable hash lines.

        An encrypted ACE database yields the line its descriptor describes
        (``$office$*2010`` / ``*2013`` / ``*2007`` or ``$oldoffice$``), with a
        hashcat mode only when hashcat accepts that line. A password-keyed
        Money file yields ``$office-msisam$``. A database that opens without a
        key yields a mode-110 line when its VBA project is locked with a
        password hash.
        """
        db = _load(path)
        if db is None:
            return []
        if db.pages is _Pages.OFFICE:
            return _ace_hashes(_ace_crypto(db.header.first_page))
        if db.pages is _Pages.MSISAM:
            return _msisam_hashes(db)
        reader = db.reader()
        if reader is None:
            return []
        hashes = [_vba_hash(project) for project in _vba_projects(reader, reader.catalog())]
        return [extracted for extracted in hashes if extracted is not None]

    def recover_password(self, path: Path) -> str | None:
        """Return the database password stored in the header, or ``None`` when there is none to return.

        Only Jet 3, Jet 4 and header-keyed Money files store their password.
        ``None`` means no password is set, or the file is of a kind that does
        not store one (ACE, password-keyed Money). A stored password that
        cannot be decoded raises :class:`UnreadableFileError`.
        """
        header = _load_header(path)
        if header is None or not _is_jet(header) or _pages_of(header) is _Pages.MSISAM:
            return None
        decode = decode_jet_password(header)
        if decode.recovered is None:
            raise UnreadableFileError(decode.note)
        return decode.recovered or None

    @override
    def bypass(self, path: Path, out: Path, *, remove_signatures: bool = False) -> int:
        """Write a copy with every protection that needs no password removed.

        Pages are written decoded (page encoding and the header-keyed Money
        encoding removed), the header database password is cleared, and a
        locked VBA project is unlocked. Returns the number of protections
        removed; ``0`` means there was nothing to remove and ``out`` is a plain
        copy. A password-encrypted database cannot be bypassed: decrypt it
        first.
        """
        _ = remove_signatures
        db = _load(path)
        if db is None:
            msg = "input is not a recognised Access Jet/ACE database"
            raise ValueError(msg)
        reader = db.reader()
        if reader is None:
            what = "MSISAM password-keyed encryption" if db.pages is _Pages.MSISAM else "ACE password encryption"
            msg = f"cannot remove {what} without the password; decrypt the database first"
            raise NotImplementedError(msg)
        image, changes = _unprotected_image(db, reader)
        if changes == 0:
            shutil.copyfile(path, out)
            return 0
        out.write_bytes(image)
        return changes

    @override
    def decrypt(self, path: Path, out: Path, password: str) -> None:
        """Write a database that opens without a password and whose pages are stored in clear.

        ACE and password-keyed Money files: the password is verified, then every
        encrypted page is decrypted and the header is rewritten as unencrypted.
        Jet and header-keyed Money files need no key: a non-empty ``password``
        is checked against the one decoded from the header, then the pages are
        written decoded and the header password is cleared. Nothing is written
        when the password is wrong.
        """
        db = _load(path)
        if db is None:
            msg = "input is not a recognised Access Jet/ACE database"
            raise ValueError(msg)
        logger.debug("decrypt: engine=%s pages=%s", db.header.engine.value, db.pages.value)
        if db.pages is _Pages.OFFICE:
            out.write_bytes(_decrypt_office(db, password))
            return
        if db.pages is _Pages.MSISAM:
            out.write_bytes(msisam.decrypt_file(db.data, password))
            return
        reader = db.reader()
        if reader is None or not _is_jet(db.header):
            msg = "database is not encrypted and has no database password; there is nothing to decrypt"
            raise ValueError(msg)
        stored = decode_jet_password(db.header).recovered
        if stored is not None and password and not _matches_header_password(db, stored, password):
            msg = "supplied password does not match the decoded Jet database password"
            raise WrongPasswordError(msg)
        image, _ = _decoded_image(db, reader)
        _rewrite_jet_header(image, db.layout, clear_key=False, clear_password=True)
        out.write_bytes(bytes(image))
