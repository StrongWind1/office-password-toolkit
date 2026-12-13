# SPDX-License-Identifier: Apache-2.0
"""VBA project-protection password codec and verifier ([MS-OVBA]).

This module handles the *VBA project* password -- the "Lock project for viewing"
toggle in the VBE (Alt+F11 -> Tools -> VBAProject Properties -> Protection). It
is **not** the document-open password and protects nothing at the data level:
the macro source is stored compressed-but-unencrypted, so the fastest recovery
is almost always a bypass (see :func:`clear_project_protection`), then a
cleartext decode, and only as a last resort a crack of the SHA-1 verifier.
:func:`read_project_protection` is the one place that decides whether a project
is locked, and how.

Three protection lines in the INI-style ``PROJECT`` stream carry obfuscated
values as double-quoted uppercase-hex strings, all wrapped by the single
reversible "Data Encryption" codec of [MS-OVBA] Section 2.4.3:

* ``CMG=`` ProjectProtectionState  ([MS-OVBA] Section 2.3.1.15) -- 4-byte bitfield.
* ``DPB=`` ProjectPassword         ([MS-OVBA] Section 2.3.1.16) -- plaintext password,
  a 29-byte Password Hash Data Structure, or a no-password sentinel.
* ``GC=``  ProjectVisibilityState  ([MS-OVBA] Section 2.3.1.17) -- 1-byte flag.

The de-obfuscation wrapper is deterministic and keyed only by public values, so
anyone can invert it. The one genuine cryptographic primitive is the hash-case
``DPB`` verifier, ``SHA1(mbcs(password) || Key)`` ([MS-OVBA] Section 2.4.4.4) --
a single-pass salted SHA-1 that maps exactly onto hashcat mode ``110``
(``sha1($pass.$salt)``) with the 4-byte ``Key`` as the salt.

Encoding note: unlike the UTF-16LE used by [MS-OFFCRYPTO] document passwords, the
VBA project password is hashed as MBCS bytes in the ``PROJECTCODEPAGE`` code page
([MS-OVBA] Section 2.4.4.4 / Section 2.3.4.2.1.5) -- Windows-1252 on Western
installs. There is no UTF-16 anywhere in this scheme.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from office_password_toolkit.crypto.hashes import digest as _digest

logger = logging.getLogger(__name__)

# --- Wrapper constants ([MS-OVBA] Section 2.4.3) ---

# The Data Encryption wrapper version; Version = Seed XOR VersionEnc MUST be 2.
_VERSION: Final = 0x02

# The all-zero CLSID that [MS-OVBA] Section 2.3.1.2/Section 2.3.1.16 force whenever
# DPB stores a password hash: "{00000000-0000-0000-0000-000000000000}". Its ASCII
# byte-sum (1*0x7B + 32*0x30 + 4*0x2D + 1*0x7D = 1964 = 0x07AC) has low byte 0xAC.
_ALL_ZERO_CLSID: Final = "{00000000-0000-0000-0000-000000000000}"

# Default MBCS code page for the password bytes ([MS-OVBA] Section 2.3.4.2.1.5).
# Western installs use Windows-1252; East-Asian installs use a DBCS code page.
_DEFAULT_CODEPAGE: Final = "cp1252"

# --- Password Hash Data Structure constants ([MS-OVBA] Section 2.4.4.1) ---

_HASH_STRUCT_LEN: Final = 29  # 1 Reserved + 3 grbit + 4 Key + 20 hash + 1 term.
_RESERVED: Final = 0xFF  # Struct byte 0; MUST be 0xFF, ignored on read.
_TERMINATOR: Final = 0x00  # Struct byte 28; MUST be 0x00.
_KEY_LEN: Final = 4  # The 4-byte Key acts as the salt.
_HASH_LEN: Final = 20  # SHA-1 digest length ([RFC3174]).

# --- PROJECT stream protection properties ([MS-OVBA] Section 2.3.1.15-17) ---

_KEY_CMG: Final = "CMG"  # ProjectProtectionState
_KEY_DPB: Final = "DPB"  # ProjectPassword
_KEY_GC: Final = "GC"  # ProjectVisibilityState
_KEY_ID: Final = "ID"  # ProjectId, the CLSID whose checksum is ProjKey
_PROTECTION_KEYS: Final = (_KEY_CMG, _KEY_DPB, _KEY_GC)
_STATE_LEN: Final = 4  # ProjectProtectionState is a 4-byte little-endian bitfield.
_STATE_USER: Final = 0x01  # fUserProtected
_STATE_HOST: Final = 0x02  # fHostProtected
_STATE_VBE: Final = 0x04  # fVBEProtected
_STATE_MASK: Final = _STATE_USER | _STATE_HOST | _STATE_VBE  # the 29 reserved bits MUST be ignored.
_NO_PASSWORD: Final = b"\x00"  # ProjectPassword data of a project without a password.
_VISIBLE: Final = 0xFF  # ProjectVisibilityState: the project is visible (the default).
_FLAG_LEN: Final = 1  # ProjectVisibilityState is one byte.
# Data Encryption framing ([MS-OVBA] Section 2.4.3.1): Seed, VersionEnc and ProjKeyEnc,
# then (Seed AND 6)/2 ignored bytes, then the 4-byte length, then the data.
_WRAPPER_HEADER_LEN: Final = 3
_WRAPPER_LENGTH_LEN: Final = 4
# Seed used when writing cleared values. Any byte is valid; this one has (Seed AND 6) = 0,
# so no ignored bytes are emitted and the values are as short as the format allows.
_CLEAR_SEED: Final = 0xA9
# One ``Key=value`` property line; the first ``[section]`` line ends the properties block.
_PROPERTY_LINE: Final = re.compile(rb"^([A-Za-z0-9_]+)=(.*?)[ \t]*$")
_QUOTED_VALUE: Final = re.compile(rb'^"([^"]*)"$')
_SECTION_OPEN: Final = b"["


# --- ProjKey checksum ([MS-OVBA] Section 2.4.3.1) ---


def project_key(proj_id: str) -> int:
    """Return ProjKey: the low byte of the sum of the ProjectId CLSID bytes.

    Per [MS-OVBA] Section 2.4.3.1 the wrapper's ProjKey is a byte-sum checksum of
    the ``ID=`` CLSID text *including the braces and the four hyphens* -- the exact
    characters between the quotes. Empirically pinned by the spec's own Section 3.1.6
    example ``{917DED54-440B-4FD1-A5C1-74ACF261E600}`` -> ``0xDF``. When ``DPB``
    holds a password hash the CLSID is forced to all zeros, giving the fixed
    constant ``0xAC``.
    """
    total = 0
    for char_byte in proj_id.encode("ascii"):
        total = (total + char_byte) & 0xFF
    return total


# --- Data Encryption codec ([MS-OVBA] Section 2.4.3.2 / Section 2.4.3.3) ---


def decode_data_encryption(hex_str: str) -> bytes:
    """Decode a Data Encryption wrapper (a ``DPB``/``CMG``/``GC`` hex value) to its payload.

    Implements the decryption of [MS-OVBA] Section 2.4.3.3. The seeded, self-chaining
    XOR stream is fully invertible from public values: ``Seed`` is the first byte,
    ``Version`` is the constant 2, and ``ProjKey`` is recovered as ``Seed XOR
    ProjKeyEnc`` -- so no external key is needed to read the payload. The returned
    bytes are the decrypted ``Data`` field, i.e. the raw payload:

    * a 4-byte protection bitfield for ``CMG``,
    * a 1-byte visibility flag for ``GC``,
    * a null-terminated MBCS password, a 29-byte Password Hash Data Structure, or
      the single ``0x00`` no-password sentinel for ``DPB``.
    """
    enc = bytes.fromhex(hex_str)
    logger.debug("decode: %d hex chars (%d bytes)", len(hex_str), len(enc))

    # [MS-OVBA] Section 2.4.3.3: seed the running state from the three header bytes.
    seed = enc[0]
    version_enc = enc[1]
    proj_key_enc = enc[2]
    proj_key = seed ^ proj_key_enc

    # The rolling feedback registers. UnencByte1/EncByte1/EncByte2 track the last
    # decrypted byte and the two most recent encrypted bytes respectively.
    unenc_byte1 = proj_key
    enc_byte1 = proj_key_enc
    enc_byte2 = version_enc

    # IgnoredLength = (Seed AND 6) / 2 filler bytes follow, then a 4-byte length,
    # then the payload. Every byte uses the same feedback: D = E XOR (EncByte2 + UnencByte1).
    idx = 3

    def _next() -> int:
        """Decrypt the next byte using the rolling XOR feedback state."""
        nonlocal idx, enc_byte1, enc_byte2, unenc_byte1
        enc_val = enc[idx]
        idx += 1
        dec_val = enc_val ^ ((enc_byte2 + unenc_byte1) & 0xFF)
        enc_byte2 = enc_byte1
        enc_byte1 = enc_val
        unenc_byte1 = dec_val
        return dec_val

    ignored_len = (seed & 6) // 2
    for _ in range(ignored_len):
        _next()  # Consume and discard the filler bytes.

    # DataLengthEnc is a little-endian uint32.
    length = 0
    for k in range(4):
        length += _next() * (256**k)

    return bytes(_next() for _ in range(length))


def encode_data_encryption(plaintext: bytes, seed: int, proj_key: int) -> str:
    """Encode ``plaintext`` into a Data Encryption wrapper hex string (inverse of decode).

    Implements [MS-OVBA] Section 2.4.3.2. Emits ``Seed``, ``VersionEnc`` (= Seed XOR 2),
    ``ProjKeyEnc`` (= Seed XOR ProjKey), the ``(Seed AND 6)/2`` filler bytes (set to
    ``0x00`` here), the little-endian 4-byte length, and the encrypted payload. Used
    to build unprotected/no-password states and to round-trip test the decoder.
    """
    seed &= 0xFF
    proj_key &= 0xFF
    version_enc = seed ^ _VERSION
    proj_key_enc = seed ^ proj_key

    out = bytearray([seed, version_enc, proj_key_enc])

    # Same rolling state as the decoder, seeded identically ([MS-OVBA] Section 2.4.3.2).
    unenc_byte1 = proj_key
    enc_byte1 = proj_key_enc
    enc_byte2 = version_enc

    def _emit(plain: int) -> None:
        """Encrypt one byte and append it to the output buffer."""
        nonlocal enc_byte1, enc_byte2, unenc_byte1
        enc_val = plain ^ ((enc_byte2 + unenc_byte1) & 0xFF)
        out.append(enc_val)
        enc_byte2 = enc_byte1
        enc_byte1 = enc_val
        unenc_byte1 = plain

    ignored_len = (seed & 6) // 2
    for _ in range(ignored_len):
        _emit(0x00)  # Filler content is discarded on decode; zeros keep it deterministic.

    length = len(plaintext)
    for k in range(4):
        _emit((length >> (8 * k)) & 0xFF)  # DataLength, little-endian.

    for byte in plaintext:
        _emit(byte)

    return out.hex().upper()


# --- Encode / Decode Nulls ([MS-OVBA] Section 2.4.4.2 / Section 2.4.4.3) ---


def _encode_nulls(key: bytes, password_hash: bytes) -> bytes:
    """Pack ``Key`` + ``PasswordHash`` into the 24-bit grbit + no-null byte layout.

    Per [MS-OVBA] Section 2.4.4.2: each source byte that is ``0x00`` is stored as
    ``0x01`` with its companion grbit bit cleared; any other byte is stored verbatim
    with the grbit bit set. The bits pack GrbitKey (4 bits, Key byte 0 first) then
    GrbitHashNull (20 bits, hash byte 0 first) MSB-first into a 24-bit field.

    Returns the three grbit bytes followed by KeyNoNulls (4) and PasswordHashNoNulls
    (20) -- i.e. struct bytes 1..27. When neither Key nor hash contains a ``0x00``
    the grbit field is simply ``FF FF FF``.
    """
    grbit = 0
    no_nulls = bytearray()
    # Key bits occupy the top 4, hash bits the next 20 (Section 2.4.4.1 packing).
    for byte in key + password_hash:
        grbit <<= 1
        if byte == 0x00:
            no_nulls.append(0x01)  # Null placeholder; grbit bit stays 0.
        else:
            grbit |= 1
            no_nulls.append(byte)
    return grbit.to_bytes(3, "big") + bytes(no_nulls)


def _decode_nulls(grbit_and_nonulls: bytes) -> tuple[bytes, bytes]:
    """Restore ``Key`` and ``PasswordHash`` from the grbit + no-null layout.

    Inverse of :func:`_encode_nulls` ([MS-OVBA] Section 2.4.4.3): reads the 24-bit
    big-endian grbit field, then for each of the 24 positions substitutes ``0x00``
    when the bit is 0 or takes the next no-null byte when it is 1.
    """
    grbit = int.from_bytes(grbit_and_nonulls[:3], "big")
    # KeyNoNulls (4) and PasswordHashNoNulls (20) are stored at fixed positions with
    # any 0x00 written as 0x01 -- they are NOT a compacted stream. Each byte position
    # maps to one grbit bit: bit 0 restores 0x00, bit 1 keeps the stored byte.
    body = grbit_and_nonulls[3:]
    restored = bytes(body[pos] if (grbit >> (23 - pos)) & 1 else 0x00 for pos in range(24))
    return restored[:_KEY_LEN], restored[_KEY_LEN:]


# --- Password verifier ([MS-OVBA] Section 2.4.4.4) ---


def password_hash(password: str, key: bytes, codepage: str = _DEFAULT_CODEPAGE) -> bytes:
    """Return ``SHA1(mbcs(password) || Key)`` -- the 20-byte VBA password hash.

    Implements [MS-OVBA] Section 2.4.4.4: the password is encoded as MBCS bytes in
    the ``PROJECTCODEPAGE`` code page (Windows-1252 by default), the 4-byte ``Key``
    is appended as a salt, and a single SHA-1 pass ([RFC3174]) produces the digest.
    This is exactly the primitive hashcat mode 110 (``sha1($pass.$salt)``) computes.

    The raw digest is returned; the Section 2.4.4.2 Encode-Nulls transform is applied
    only when this hash is *stored* in the Password Hash Data Structure (see
    :func:`build_password_hash_structure`), never to the hash input -- applying it to
    the digest would break hashcat -m 110 compatibility.
    """
    # [MS-OVBA] Section 2.4.4.4 mandates SHA-1.
    return _digest("sha1", password.encode(codepage) + key)


def build_password_hash_structure(key: bytes, password_hash_bytes: bytes) -> bytes:
    """Assemble the 29-byte Password Hash Data Structure ([MS-OVBA] Section 2.4.4.1).

    Layout: ``Reserved`` (0xFF), 3 grbit bytes, ``KeyNoNulls`` (4), ``PasswordHashNoNulls``
    (20), ``Terminator`` (0x00). The Key and hash are passed through Encode Nulls
    (Section 2.4.4.2) before packing. This is the payload that Data Encryption wraps to
    produce a hash-case ``DPB`` value.
    """
    if len(key) != _KEY_LEN:
        msg = f"Key must be {_KEY_LEN} bytes, got {len(key)}"
        raise ValueError(msg)
    if len(password_hash_bytes) != _HASH_LEN:
        msg = f"PasswordHash must be {_HASH_LEN} bytes, got {len(password_hash_bytes)}"
        raise ValueError(msg)
    return bytes([_RESERVED]) + _encode_nulls(key, password_hash_bytes) + bytes([_TERMINATOR])


def parse_password_hash_structure(struct: bytes) -> tuple[bytes, bytes] | None:
    """Return ``(Key, PasswordHash)`` from a 29-byte hash struct, or ``None`` if it is not one.

    Validates the [MS-OVBA] Section 2.4.4.1 framing (length 29, Reserved 0xFF,
    Terminator 0x00) and runs Decode Nulls (Section 2.4.4.3) to recover the raw
    4-byte salt and 20-byte SHA-1 digest.
    """
    if len(struct) != _HASH_STRUCT_LEN or struct[0] != _RESERVED or struct[-1] != _TERMINATOR:
        return None
    return _decode_nulls(struct[1:-1])


# --- Extraction ([MS-OVBA] Section 2.4.4.5, hashcat -m 110 line) ---


def extract_vba_hash(dpb_value: str) -> str | None:
    """Emit the hashcat mode-110 line for a hash-case ``DPB``, or ``None`` otherwise.

    Decodes the ``DPB`` wrapper and, if the payload is a Password Hash Data Structure
    ([MS-OVBA] Section 2.4.4.1), returns ``"<sha1hex>:<keyhex>"`` for
    ``hashcat -m 110 --hex-salt``. Returns ``None`` when the ``DPB`` instead holds a
    cleartext password or the no-password sentinel -- those cases are a decode, not a
    crack, and must be reported separately. The project CLSID is not needed: the
    payload's ``ProjKey`` is carried in the wrapper itself.
    """
    payload = decode_data_encryption(dpb_value)
    parsed = parse_password_hash_structure(payload)
    if parsed is None:
        logger.debug("hash: no hash (cleartext or no-password)")
        return None
    key, digest = parsed
    logger.debug("hash: SHA-1 extracted, key=%s", key.hex())
    return f"{digest.hex()}:{key.hex()}"


def unified_vba_line(dpb_value: str) -> str | None:
    """Emit the self-describing ``$office-vba$*sha1*<hash>*<salt>`` line, or ``None`` if not a hash case.

    Grammar (docs/reference/hash-formats.md):
    ``$office-vba$*<hashfunc>*<hash_hex>*<salt_hex>``

    SHA-1 is the only hash the VBA spec mandates ([MS-OVBA] Section 2.4.4.4). The 4-byte
    ``Key`` is the salt, appended after the MBCS password bytes before the single SHA-1 pass.
    Returns ``None`` when the ``DPB`` holds a cleartext password or the no-password sentinel.
    """
    payload = decode_data_encryption(dpb_value)
    parsed = parse_password_hash_structure(payload)
    if parsed is None:
        return None
    key, digest = parsed
    return f"$office-vba$*sha1*{digest.hex()}*{key.hex()}"


# --- Bypass helper ([MS-OVBA] Section 2.3.1.15-17) ---


def unprotected_project_state() -> str:
    """Return ``CMG``/``DPB``/``GC`` PROJECT-stream lines representing an unprotected project.

    Because the macro source is stored unencrypted, clearing the protection triple
    lets the VBE open the project without any password. This returns the three lines
    for the "clear" state:

    * ``CMG`` -> 4-byte bitfield ``00000000`` (no ``fUserProtected``/``fHostProtected``/``fVBEProtected`` bit set),
    * ``DPB`` -> the no-password sentinel (``Length=1``, ``Data=0x00``, [MS-OVBA] Section 2.3.1.16),
    * ``GC``  -> visibility flag ``0xFF`` (project visible, [MS-OVBA] Section 2.3.1.17).

    The values are encoded with the all-zero-CLSID ProjKey (``0xAC``), matching the
    hash-case convention. To clear the lock of an actual ``PROJECT`` stream, which
    keeps its own CLSID and therefore its own ProjKey, use
    :func:`clear_project_protection`.
    """
    proj_key = project_key(_ALL_ZERO_CLSID)
    seed = 0xAB  # Any value works; fixed for deterministic output.
    cmg = encode_data_encryption(b"\x00\x00\x00\x00", seed, proj_key)
    dpb = encode_data_encryption(b"\x00", seed, proj_key)
    gc = encode_data_encryption(b"\xff", seed, proj_key)
    return f'CMG="{cmg}"\nDPB="{dpb}"\nGC="{gc}"'


# --- Project protection state ([MS-OVBA] Section 2.3.1.15-17) ---


class PasswordStorage(StrEnum):
    """How the ``DPB`` property stores the project password ([MS-OVBA] Section 2.3.1.16)."""

    NONE = "none"  # the single 0x00 byte: the project has no password
    HASH = "hash"  # a 29-byte Password Hash Data Structure (salted SHA-1)
    PLAINTEXT = "plaintext"  # the NUL-terminated password itself, in the project code page


@dataclass(frozen=True)
class ProjectProtection:
    """The decoded ``CMG`` / ``DPB`` / ``GC`` state of one ``PROJECT`` stream.

    ``state`` holds the three defined ProjectProtectionState bits. ``damaged`` names
    every protection property whose value is present but does not decode to the
    structure the specification requires; the VBA editor refuses to open such a
    project ("project is unviewable"), so it counts as locked.
    """

    state: int = 0
    password: PasswordStorage = PasswordStorage.NONE
    plaintext: bytes = b""
    hash_key: bytes = b""
    hash_digest: bytes = b""
    visible: bool = True
    damaged: tuple[str, ...] = ()

    @property
    def locked(self) -> bool:
        """Whether anything stands between the user and the macro source.

        An unprotected project is exactly: no protection bit set, the no-password
        sentinel, and the visible flag. Everything else is a lock.
        """
        return bool(self.state) or self.password is not PasswordStorage.NONE or not self.visible or bool(self.damaged)

    def hash_line(self) -> str | None:
        """Return the ``<sha1hex>:<keyhex>`` line for hashcat ``-m 110 --hex-salt``, or ``None`` without a hash."""
        if self.password is not PasswordStorage.HASH:
            return None
        return f"{self.hash_digest.hex()}:{self.hash_key.hex()}"

    def unified_line(self) -> str | None:
        """Return the self-describing ``$office-vba$*sha1*<hash>*<salt>`` line, or ``None`` without a hash."""
        if self.password is not PasswordStorage.HASH:
            return None
        return f"$office-vba$*sha1*{self.hash_digest.hex()}*{self.hash_key.hex()}"

    def plaintext_password(self, codepage: str = _DEFAULT_CODEPAGE) -> str | None:
        """Return a password stored in clear, decoded from ``codepage``, or ``None`` when there is none.

        The bytes are MBCS in the project's ``PROJECTCODEPAGE``; :attr:`plaintext`
        keeps them verbatim for callers that know a different code page applies.
        """
        if self.password is not PasswordStorage.PLAINTEXT:
            return None
        return self.plaintext.decode(codepage, errors="replace")

    def describe(self) -> str:
        """Summarise the lock in words, naming each part that is set."""
        parts = [name for bit, name in ((_STATE_USER, "fUserProtected"), (_STATE_HOST, "fHostProtected"), (_STATE_VBE, "fVBEProtected")) if self.state & bit]
        if self.password is PasswordStorage.HASH:
            parts.append("SHA-1 password hash")
        if self.password is PasswordStorage.PLAINTEXT:
            parts.append("password stored in clear")
        if not self.visible:
            parts.append("project hidden")
        parts.extend(f"{key} value does not decode" for key in self.damaged)
        return ", ".join(parts) if parts else "not protected"


def _decode_checked(hex_str: str) -> bytes:
    """Decode a Data Encryption value, enforcing the framing of [MS-OVBA] Section 2.4.3.3.

    ``Version`` (``Seed XOR VersionEnc``) MUST be 2 and ``Length`` MUST equal the
    number of data bytes that follow it.

    Raises:
        ValueError: If the text is not hex, is too short, or breaks either rule.

    """
    enc = bytes.fromhex(hex_str)
    if len(enc) < _WRAPPER_HEADER_LEN or enc[0] ^ enc[1] != _VERSION:
        msg = "not a version 2 Data Encryption structure"
        raise ValueError(msg)
    framing = _WRAPPER_HEADER_LEN + (enc[0] & 6) // 2 + _WRAPPER_LENGTH_LEN
    try:
        payload = decode_data_encryption(hex_str)
    except IndexError as exc:
        msg = "Data Encryption structure is shorter than its length field"
        raise ValueError(msg) from exc
    if len(enc) != framing + len(payload):
        msg = "Data Encryption length field does not match the data that follows"
        raise ValueError(msg)
    return payload


def _project_properties(project_stream: bytes) -> list[tuple[int, str, bytes]]:
    """Return ``(line_index, KEY, raw_value)`` for each line of the leading properties block.

    The ``PROJECT`` stream opens with the ProjectProperties block ([MS-OVBA] Section
    2.3.1.1); the first ``[section]`` line (``[Host Extender Info]``, ``[Workspace]``)
    ends it. Lines in those later sections are module window records and are never
    protection properties, whatever their key.
    """
    found: list[tuple[int, str, bytes]] = []
    for index, line in enumerate(project_stream.splitlines()):
        if line.startswith(_SECTION_OPEN):
            break
        match = _PROPERTY_LINE.match(line)
        if match is not None:
            found.append((index, match.group(1).decode("ascii").upper(), match.group(2)))
    return found


def _decode_property(raw_value: bytes) -> bytes:
    """Decode one double-quoted Data Encryption property value."""
    quoted = _QUOTED_VALUE.match(raw_value)
    if quoted is None:
        msg = "property value is not a double-quoted string"
        raise ValueError(msg)
    return _decode_checked(quoted.group(1).decode("ascii"))


def _password_fields(data: bytes | None) -> tuple[PasswordStorage, bytes, bytes, bytes] | None:
    """Classify decoded ``DPB`` data as ``(storage, plaintext, key, digest)``; ``None`` when it is neither form."""
    if data is None or data == _NO_PASSWORD:
        return PasswordStorage.NONE, b"", b"", b""
    parsed = parse_password_hash_structure(data)
    if parsed is not None:
        return PasswordStorage.HASH, b"", parsed[0], parsed[1]
    if data.endswith(_NO_PASSWORD) and data.index(_NO_PASSWORD) == len(data) - 1:
        return PasswordStorage.PLAINTEXT, data[:-1], b"", b""
    return None


def read_project_protection(project_stream: bytes) -> ProjectProtection:
    """Decode the protection state of a ``PROJECT`` stream ([MS-OVBA] Section 2.3.1.15-17).

    This is the single decision point for "is this project locked, and how": gate
    detection, hash extraction and lock removal all read the same result. A property
    that is absent takes its unprotected default (no bits, no password, visible).
    """
    decoded: dict[str, bytes] = {}
    damaged: list[str] = []
    for _, key, raw_value in _project_properties(project_stream):
        if key not in _PROTECTION_KEYS or key in decoded or key in damaged:
            continue
        try:
            decoded[key] = _decode_property(raw_value)
        except ValueError:
            damaged.append(key)

    state_data = decoded.get(_KEY_CMG, bytes(_STATE_LEN))
    if len(state_data) != _STATE_LEN:
        damaged.append(_KEY_CMG)
    fields = _password_fields(decoded.get(_KEY_DPB))
    if fields is None:
        damaged.append(_KEY_DPB)
        fields = (PasswordStorage.NONE, b"", b"", b"")
    visibility = decoded.get(_KEY_GC, bytes([_VISIBLE]))
    if len(visibility) != _FLAG_LEN:
        damaged.append(_KEY_GC)
    protection = ProjectProtection(
        state=int.from_bytes(state_data[:_STATE_LEN], "little") & _STATE_MASK,
        password=fields[0],
        plaintext=fields[1],
        hash_key=fields[2],
        hash_digest=fields[3],
        visible=len(visibility) != _FLAG_LEN or visibility[0] == _VISIBLE,
        damaged=tuple(damaged),
    )
    logger.debug("project protection: %s", protection.describe())
    return protection


def _stream_project_key(properties: list[tuple[int, str, bytes]]) -> int:
    """Return ProjKey for a stream: the checksum of its ``ID`` CLSID ([MS-OVBA] Section 2.4.3.1).

    Falls back to the all-zero CLSID's key when the stream has no well-formed ``ID``.
    """
    for _, key, raw_value in properties:
        quoted = _QUOTED_VALUE.match(raw_value)
        if key == _KEY_ID and quoted is not None and quoted.group(1).isascii():
            return project_key(quoted.group(1).decode("ascii"))
    return project_key(_ALL_ZERO_CLSID)


def clear_project_protection(project_stream: bytes) -> bytes | None:
    """Return ``project_stream`` rewritten to the unprotected state, or ``None`` when it is not locked.

    The ``CMG`` / ``DPB`` / ``GC`` lines of the properties block are replaced by the
    three values the VBA editor writes for an unprotected project: no protection
    bit, the no-password sentinel, and the visible flag ([MS-OVBA] Section
    2.3.1.15-17), encoded with the stream's own ProjKey. Every other byte is kept;
    the result is usually shorter than the input because a password hash is 28
    bytes longer than the sentinel.
    """
    if not read_project_protection(project_stream).locked:
        return None
    properties = _project_properties(project_stream)
    proj_key = _stream_project_key(properties)
    newline = b"\r\n" if b"\r\n" in project_stream else b"\n"
    values = ((_KEY_CMG, bytes(_STATE_LEN)), (_KEY_DPB, _NO_PASSWORD), (_KEY_GC, bytes([_VISIBLE])))
    cleared = [f'{key}="{encode_data_encryption(data, _CLEAR_SEED, proj_key)}"'.encode("ascii") + newline for key, data in values]

    replaced = {index for index, key, _ in properties if key in _PROTECTION_KEYS}
    first = min(replaced)
    lines = project_stream.splitlines(keepends=True)
    kept_after = [line for index, line in enumerate(lines[first:], start=first) if index not in replaced]
    return b"".join([*lines[:first], *cleared, *kept_after])
