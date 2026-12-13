# SPDX-License-Identifier: Apache-2.0
r"""OneNote handler -- password-protected ``.one`` sections ([MS-ONESTORE]).

A OneNote *revision store* is a proprietary binary container ([MS-ONESTORE]),
not an OLE/CFB file and not a ZIP. When a section is password-protected the
application does not invent a new crypto stack: it reuses an [MS-OFFCRYPTO]
``EncryptionInfo`` blob -- the very same structure a ``.docx``/``.xlsx`` carries
in its ``\EncryptionInfo`` stream.

Whether a section is encrypted, and where its key data lives, is read from the
store's own structure, never from a byte search (page text and embedded files
can contain anything):

1. The 1024-byte header ([MS-ONESTORE] Section 2.3.1) gives the transaction log
   and the root file node list.
2. The transaction log (Section 2.3.3) says how many file nodes of each list are
   committed; nodes past that count belong to an incomplete transaction.
3. The root file node list (Section 2.1.14) names every object space; each
   object space manifest list (Section 2.1.6) names its revision manifest list,
   of which only the last one counts.
4. In a revision manifest list (Section 2.1.10) every revision manifest starts
   with a ``RevisionManifestStart*FND`` node whose ``odcsDefault`` field is 2
   when the revision is encrypted, and an encrypted revision carries or inherits
   an ``ObjectDataEncryptionKeyV2FNDX`` node (Section 2.5.19). Role and context
   labels (Sections 2.1.11-2.1.12) select the current revisions; a revision that
   no label points to any more is history and is not consulted.
5. The key node references a chunk framed by two 64-bit sentinels, header
   ``0xFB6BA385DAD1A067`` and footer ``0x2649294F8E198B3C``. Between them sits a
   16-byte preamble that locates the ``EncryptionInfo`` inside the chunk.

The ``EncryptionInfo`` can be any of the three [MS-OFFCRYPTO] document-open
schemes, decided per file by its leading version words -- it is NOT always agile:

* **Agile** (``vMajor == vMinor == 4``): ECMA-376 agile, AES-CBC + SHA-1/SHA-512.
  Parsed by :mod:`~office_password_toolkit.crypto.ecma376`; emits
  ``$office$*2013`` (hashcat 9600, SHA-512/AES-256) or ``$office$*2010`` (9500,
  SHA-1/AES-128). A non-hashcat agile tuple falls back to the generalized
  ``$office-open$`` line.
* **Standard** (``vMinor == 2`` with ``fAES`` set): ECMA-376 standard, AES-ECB +
  SHA-1 x50000. Parsed by ``ecma376``; emits ``$office$*2007`` (hashcat 9400).
* **RC4 CryptoAPI** (``vMinor == 2`` with ``fCryptoAPI`` set and ``fAES`` clear,
  ``AlgID == 0x6801``): SHA-1 + RC4, no iteration. Parsed by
  :mod:`~office_password_toolkit.crypto.rc4legacy`; emits ``$oldoffice$3``/``4``
  (hashcat 9800).

Because both key derivation and hashing already live (and are self-verified) in
``ecma376``/``rc4legacy``, this file never touches a KDF, hash, or cipher. It
only locates the key data, reads the version words, and routes to the right
primitive so the emitted line is byte-for-byte identical to what the OLE handler
produces for the same descriptor. OneNote is CRACK-only: there is no clean
``\EncryptedPackage`` container to rebuild, so bypass and decrypt fail honestly.

A table-of-contents file (``.onetoc2``) is the same container with a different
``guidFileType``. It cannot be encrypted and reports no gate. A store in the
server packaging format (Section 2.8) has a different layout that is not walked;
it is reported as unreadable instead of as unprotected.

Import rules: crypto + errors + models + base + stdlib only -- no sibling
handler, no :mod:`~office_password_toolkit.detect`.
"""

from __future__ import annotations

import logging
import shutil
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Final, cast

from typing_extensions import override

from office_password_toolkit.crypto import ecma376, rc4legacy
from office_password_toolkit.errors import UnreadableFileError
from office_password_toolkit.formats.base import FormatHandler, HandlerNotImplementedError
from office_password_toolkit.models import ContainerKind, ExtractedHash, Gate, GateType, HashScheme, RecoveryClass

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

# --- Header ([MS-ONESTORE] Section 2.3.1) ----------------------------------

# guidFileType, the first 16 bytes, in on-disk (little-endian GUID) byte order:
# {7B5C52E4-D88C-4DA7-AEB1-5378D02996D3} for a section (.one) and
# {43FF2FA1-EFD9-4C76-9EE2-10EA5722765F} for a table of contents (.onetoc2).
_FILE_TYPE_SECTION: Final = b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3"
_FILE_TYPE_TOC: Final = b"\xa1\x2f\xff\x43\xd9\xef\x76\x4c\x9e\xe2\x10\xea\x57\x22\x76\x5f"

# guidFileFormat (offset 48): {109ADD3F-911B-49F5-A5D0-1791EDC8AED8} marks a
# revision store. {638DE92F-A6D4-4BC1-9A36-B3FC2511A5B7} marks the packaging
# format a server stores instead ([MS-ONESTORE] Section 2.8.1), which shares the
# file-type GUID but none of the structures below.
_FILE_FORMAT_OFFSET: Final = 48
_FILE_FORMAT_REVISION_STORE: Final = b"\x3f\xdd\x9a\x10\x1b\x91\xf5\x49\xa5\xd0\x17\x91\xed\xc8\xae\xd8"
_FILE_FORMAT_PACKAGE_STORE: Final = b"\x2f\xe9\x8d\x63\xd4\xa6\xc1\x4b\x9a\x36\xb3\xfc\x25\x11\xa5\xb7"

_GUID_LEN: Final = 16
_HEADER_LEN: Final = 1024
_TRANSACTION_COUNT_OFFSET: Final = 96  # cTransactionsInLog
_TRANSACTION_LOG_OFFSET: Final = 160  # fcrTransactionLog
_ROOT_LIST_OFFSET: Final = 172  # fcrFileNodeListRoot

# A FileChunkReference64x32 ([MS-ONESTORE] Section 2.2.4.4) is an 8-byte offset
# and a 4-byte size. fcrNil has every offset bit set and a zero size.
_CHUNK_REF_FORMAT: Final = "<QI"
_CHUNK_REF_LEN: Final = 12
_NIL_OFFSET: Final = 0xFFFFFFFFFFFFFFFF

# --- Transaction log ([MS-ONESTORE] Section 2.3.3) --------------------------

# A TransactionEntry is {srcID(4), TransactionEntrySwitch(4)}. srcID 1 is the
# sentinel that closes a transaction; any other value is a FileNodeListID whose
# list now holds TransactionEntrySwitch nodes.
_TRANSACTION_ENTRY_LEN: Final = 8
_TRANSACTION_SENTINEL: Final = 1

# --- File node lists ([MS-ONESTORE] Section 2.4) ----------------------------

# A FileNodeListFragment is {header(16), FileNodes, padding, nextFragment(12),
# footer(8)}; the header is {uintMagic(8), FileNodeListID(4), nFragmentSequence(4)}.
_FRAGMENT_MAGIC: Final = 0xA4567AB1F5F7F4C4
_FRAGMENT_FOOTER: Final = 0x8BC215C38233BA4B
_FRAGMENT_HEADER_LEN: Final = 16
_FRAGMENT_FOOTER_LEN: Final = 8
_FRAGMENT_TAIL_LEN: Final = _CHUNK_REF_LEN + _FRAGMENT_FOOTER_LEN

# A FileNode header is one 32-bit word: FileNodeID(10 bits), Size(13),
# StpFormat(2), CbFormat(2), BaseType(4), Reserved(1).
_NODE_HEADER_LEN: Final = 4
_NODE_ID_MASK: Final = 0x3FF
_NODE_SIZE_SHIFT: Final = 10
_NODE_SIZE_MASK: Final = 0x1FFF
_NODE_STP_FORMAT_SHIFT: Final = 23
_NODE_CB_FORMAT_SHIFT: Final = 25
_NODE_FORMAT_MASK: Final = 0x3
_NODE_BASE_TYPE_SHIFT: Final = 27
_NODE_BASE_TYPE_MASK: Final = 0xF

# BaseType 1 and 2 mean the node data starts with a FileNodeChunkReference. Its
# field widths come from StpFormat / CbFormat ([MS-ONESTORE] Section 2.4.3) as
# (bytes, multiplier): compressed fields store the value divided by 8.
_BASE_TYPES_WITH_REF: Final = frozenset({1, 2})
_STP_FORMATS: Final[dict[int, tuple[int, int]]] = {0: (8, 1), 1: (4, 1), 2: (2, 8), 3: (4, 8)}
_CB_FORMATS: Final[dict[int, tuple[int, int]]] = {0: (4, 1), 1: (8, 1), 2: (1, 8), 3: (2, 8)}

# FileNodeID values this walk reads ([MS-ONESTORE] Section 2.4.3).
_FND_OBJECT_SPACE_MANIFEST_LIST_REFERENCE: Final = 0x008
_FND_REVISION_MANIFEST_LIST_REFERENCE: Final = 0x010
_FND_REVISION_MANIFEST_START4: Final = 0x01B
_FND_REVISION_MANIFEST_END: Final = 0x01C
_FND_REVISION_MANIFEST_START6: Final = 0x01E
_FND_REVISION_MANIFEST_START7: Final = 0x01F
_FND_REVISION_ROLE_DECLARATION: Final = 0x05C
_FND_REVISION_ROLE_AND_CONTEXT_DECLARATION: Final = 0x05D
_FND_OBJECT_DATA_ENCRYPTION_KEY: Final = 0x07C
_FND_CHUNK_TERMINATOR: Final = 0x0FF

# --- Revision manifests ([MS-ONESTORE] Sections 2.5.6-2.5.8, 2.5.17-2.5.18) --

# An ExtendedGUID is {GUID(16), n(4)}; the all-zero one is the default context.
_EXTENDED_GUID_LEN: Final = 20
_DEFAULT_CONTEXT: Final = bytes(_EXTENDED_GUID_LEN)

# RevisionManifestStart6FND is {rid(20), ridDependent(20), RevisionRole(4),
# odcsDefault(2)}; Start7 appends gctxid(20). Start4 puts timeCreation(8) before
# RevisionRole. The role declarations are {rid(20), RevisionRole(4)} with an
# optional gctxid(20).
_START_ROLE_OFFSET: Final = 2 * _EXTENDED_GUID_LEN
_START4_ROLE_OFFSET: Final = _START_ROLE_OFFSET + 8
_START7_CONTEXT_OFFSET: Final = _START_ROLE_OFFSET + 6
_ROLE_AND_ENCODING_FORMAT: Final = "<IH"
_DECLARATION_ROLE_OFFSET: Final = _EXTENDED_GUID_LEN
_DECLARATION_CONTEXT_OFFSET: Final = _EXTENDED_GUID_LEN + 4

# odcsDefault: 0 is plain, 2 is encrypted; nothing else is defined.
_ODCS_PLAIN: Final = 0
_ODCS_ENCRYPTED: Final = 2

# --- Encryption key data ([MS-ONESTORE] Section 2.5.19) ---------------------

# The chunk an ObjectDataEncryptionKeyV2FNDX node references is
# {Header(8), Encryption Data, Footer(8)} padded to a multiple of 8 bytes. The
# encryption data OneNote writes starts with four 32-bit words -- a type (3), the
# length of the encryption data, and the offset and size of the EncryptionInfo
# within it -- so the footer sits right after ``length`` bytes and the
# EncryptionInfo is found by offset, not by position.
_KEY_HEADER_MAGIC: Final = (0xFB6BA385DAD1A067).to_bytes(8, "little")
_KEY_FOOTER_MAGIC: Final = (0x2649294F8E198B3C).to_bytes(8, "little")
_KEY_MAGIC_LEN: Final = 8
_KEY_PREAMBLE_FORMAT: Final = "<IIII"
_KEY_PREAMBLE_LEN: Final = 16

# --- Scheme discriminators ([MS-OFFCRYPTO] Section 2.1.4 / 2.3.1) ---------

# EncryptionVersionInfo.vMinor selects the family: 4 = agile, 2 = standard AES OR
# RC4 CryptoAPI (the fAES/fCryptoAPI flags separate the two Section-2 cases).
_VERSION_HEADER_LEN: Final = 8
_VMINOR_AGILE: Final = 0x0004
_VMINOR_STANDARD_OR_RC4: Final = 0x0002

# EncryptionInfoFlags bits ([MS-OFFCRYPTO] Section 2.3.1). fAES marks AES
# standard/agile; fCryptoAPI (without fAES) marks the legacy RC4 CryptoAPI scheme.
_FLAG_AES: Final = 0x20
_FLAG_CRYPTOAPI: Final = 0x04

# --- hashcat modes for each routed scheme ---------------------------------
_MODE_AGILE_2013: Final = 9600  # agile SHA-512 / AES-256 -> $office$*2013
_MODE_RC4_CRYPTOAPI: Final = 9800  # RC4 CryptoAPI SHA-1 -> $oldoffice$3/4

# Agile tuple discriminators used to pick the hashcat proxy (mirrors ecma376).
_KEY_BITS_128: Final = 128
_KEY_BITS_256: Final = 256
_RC4_DEFAULT_KEY_BITS: Final = 40  # KeySize == 0 means 40-bit ([MS-OFFCRYPTO] Section 2.3.5.1)

_WHERE_KEY_NODE: Final = "ObjectDataEncryptionKeyV2FNDX encryption blob"

# What the [MS-OFFCRYPTO] descriptor parsers raise for a descriptor they cannot
# read: a value that does not convert, a missing attribute, a short structure.
_DESCRIPTOR_ERRORS: Final = (ValueError, LookupError, struct.error)


@dataclass(frozen=True)
class _OneNoteHash:
    """A routed OneNote encryptor: its scheme, hashcat mode, line, and location.

    Bundled so the route step is done once and both :meth:`OneNoteHandler.gates`
    and :meth:`OneNoteHandler.extract` read from the same value instead of routing
    twice. ``hashcat_mode`` is ``None`` for an agile tuple no single mode ingests.
    """

    scheme: HashScheme
    hashcat_mode: int | None
    value: str
    where: str
    note: str
    opt_value: str = ""


@dataclass(frozen=True)
class _ChunkRef:
    """A file chunk reference ([MS-ONESTORE] Section 2.2.4): offset and size."""

    stp: int
    cb: int


@dataclass(frozen=True)
class _FileNode:
    """A FileNode ([MS-ONESTORE] Section 2.4.3).

    Attributes:
        node_id: The ``FileNodeID``.
        ref: The leading ``FileNodeChunkReference`` when ``BaseType`` is 1 or 2
            and the reference is not nil; None otherwise.
        data: The rest of the ``fnd`` field, after any reference.

    """

    node_id: int
    ref: _ChunkRef | None
    data: bytes


@dataclass(frozen=True)
class _Revision:
    """What a revision manifest start node says ([MS-ONESTORE] Section 2.5.7).

    Attributes:
        depends_on: ``ridDependent``, all zero when the revision stands alone.
        encoding: ``odcsDefault`` (0 plain, 2 encrypted).

    """

    depends_on: bytes
    encoding: int


@dataclass
class _RevisionList:
    """The revisions of one object space, as its revision manifest list declares them.

    Attributes:
        revisions: Every revision manifest, by revision id.
        labels: The current revision of each (context, role) pair; a later
            declaration for the same pair replaces an earlier one.
        keys: The encryption-key chunk each revision manifest references itself.

    """

    revisions: dict[bytes, _Revision] = field(default_factory=dict)
    labels: dict[tuple[bytes, int], bytes] = field(default_factory=dict)
    keys: dict[bytes, _ChunkRef] = field(default_factory=dict)


@dataclass(frozen=True)
class _SectionEncryption:
    """Whether a store's current revisions are encrypted, and with which key data.

    Attributes:
        encrypted: True when a current revision of any object space is encrypted.
        key_data: The distinct key-data blobs of those revisions, in file order;
            each is an ``EncryptionInfo``. Empty when no encrypted revision
            carries or inherits a key node.

    """

    encrypted: bool
    key_data: tuple[bytes, ...] = ()


def _unreadable(reason: str) -> UnreadableFileError:
    """Build the error for a store structure that cannot be followed."""
    return UnreadableFileError(f"OneNote revision store cannot be read: {reason}")


# --- Scheme routing -------------------------------------------------------


def _agile_hash(info: ecma376.EncryptionInfo) -> _OneNoteHash:
    """Route a parsed agile descriptor to its hash line ([MS-OFFCRYPTO] Section 2.3.4.10).

    SHA-512/AES-256 is the OneNote 2013+ default (hashcat 9600); SHA-1/AES-128 is
    the 2010 tuple (9500). Whether hashcat loads the exact parameters is decided
    by :func:`ecma376.hashcat_mode`; a descriptor it does not load has only the
    self-describing ``$office-open$`` line.
    """
    algo = info.hash_algorithm.upper().replace("-", "")
    where = "ObjectDataEncryptionKeyV2FNDX blob -> agile <encryption> descriptor"
    opt_line = ecma376.unified_office_line(info)
    mode = ecma376.hashcat_mode(info)
    scheme = HashScheme.OFFICE_2010 if algo == "SHA1" and info.key_bits == _KEY_BITS_128 else HashScheme.OFFICE_2013
    if mode is None:
        return _OneNoteHash(scheme, None, opt_line, where, "agile parameters no hashcat mode loads; self-describing $office-open$ line only", opt_value=opt_line)
    note = "OneNote 2013+ agile SHA-512/AES-256; crack with hashcat 9600" if mode == _MODE_AGILE_2013 else "agile SHA-1/AES-128; crack with hashcat 9500"
    return _OneNoteHash(scheme, mode, ecma376.office_hash_line(info), where, note, opt_value=opt_line)


def _standard_hash(info: ecma376.EncryptionInfo) -> _OneNoteHash:
    """Route a parsed standard descriptor to its ``$office$*2007`` line (hashcat 9400)."""
    where = "ObjectDataEncryptionKeyV2FNDX blob -> standard EncryptionInfo"
    opt_line = ecma376.unified_office_line(info)
    mode = ecma376.hashcat_mode(info)
    if mode is None:
        return _OneNoteHash(HashScheme.OFFICE_2007, None, opt_line, where, "ECMA-376 standard encryption with parameters hashcat 9400 does not load; self-describing $office-open$ line only", opt_value=opt_line)
    return _OneNoteHash(HashScheme.OFFICE_2007, mode, ecma376.office_hash_line(info), where, "ECMA-376 standard SHA-1/AES-ECB; crack with hashcat 9400", opt_value=opt_line)


def _rc4_hash(blob: bytes) -> _OneNoteHash:
    """Route an RC4 CryptoAPI blob to its ``$oldoffice$3``/``4`` line ([MS-OFFCRYPTO] Section 2.3.5).

    ``rc4legacy`` owns the header layout and the KeySize -> version-digit mapping;
    a KeySize of 0 means 40-bit per the spec. The line is byte-identical to what
    the OLE handler emits for the same descriptor (hashcat 9800).
    """
    header = rc4legacy.parse_rc4_cryptoapi_header(blob)
    key_bits = cast("int", header["key_size"]) or _RC4_DEFAULT_KEY_BITS
    salt = cast("bytes", header["salt"])
    enc_v = cast("bytes", header["encrypted_verifier"])
    enc_vh = cast("bytes", header["encrypted_verifier_hash"])
    opt_line = rc4legacy.unified_rc4_office_line(rc4legacy.Rc4Scheme.CRYPTOAPI, salt, key_bits, enc_v, enc_vh)
    where = "ObjectDataEncryptionKeyV2FNDX blob -> RC4 CryptoAPI EncryptionInfo"
    digit = rc4legacy.rc4_cryptoapi_version_digit(key_bits)
    if digit is None:
        # $oldoffice$ can only say 40 or 128 bits; any other key size has just the self-describing line.
        return _OneNoteHash(HashScheme.OLDOFFICE_RC4_SHA1, None, opt_line, where, f"legacy RC4 CryptoAPI SHA-1 with a {key_bits}-bit key; no hashcat mode handles this key size", opt_value=opt_line)
    line = rc4legacy.rc4_cryptoapi_hash_line(digit, key_bits, salt, enc_v, enc_vh)
    return _OneNoteHash(HashScheme.OLDOFFICE_RC4_SHA1, _MODE_RC4_CRYPTOAPI, line, where, "legacy RC4 CryptoAPI SHA-1 (fast hash); crack with hashcat 9800", opt_value=opt_line)


def _classify(blob: bytes) -> _OneNoteHash:
    """Route an ``EncryptionInfo`` blob by its version words + flags.

    The leading two u16 words are ``vMajor``/``vMinor``; ``vMinor == 4`` is agile,
    ``vMinor == 2`` is either standard AES or RC4 CryptoAPI (both share the version
    words -- the ``fAES``/``fCryptoAPI`` bits in EncryptionInfoFlags at offset 4
    separate them, [MS-OFFCRYPTO] Section 2.3.1). Raises ``ValueError`` for any
    scheme this toolkit cannot turn into a hash line.
    """
    if len(blob) < _VERSION_HEADER_LEN:
        msg = "OneNote EncryptionInfo blob is too short to carry a version header"
        raise ValueError(msg)
    version_minor = int.from_bytes(blob[2:4], "little")
    if version_minor == _VMINOR_AGILE:
        return _agile_hash(ecma376.parse_encryption_info(blob))
    if version_minor == _VMINOR_STANDARD_OR_RC4:
        flags = int.from_bytes(blob[4:8], "little")
        if flags & _FLAG_AES:
            return _standard_hash(ecma376.parse_encryption_info(blob))
        if flags & _FLAG_CRYPTOAPI:
            return _rc4_hash(blob)
    version_major = int.from_bytes(blob[0:2], "little")
    msg = f"OneNote EncryptionInfo version ({version_major}, {version_minor}) is not a recoverable open-encryption scheme"
    raise ValueError(msg)


def _verify_blob(blob: bytes, password: str) -> bool:
    """Test ``password`` against one ``EncryptionInfo`` blob with the scheme's own verifier.

    Raises:
        ValueError: The blob's scheme has no verifier here, so nothing was tested.

    """
    if len(blob) < _VERSION_HEADER_LEN:
        msg = "OneNote EncryptionInfo blob is too short to carry a version header"
        raise ValueError(msg)
    version_minor = int.from_bytes(blob[2:4], "little")
    flags = int.from_bytes(blob[4:8], "little")
    if version_minor == _VMINOR_AGILE or (version_minor == _VMINOR_STANDARD_OR_RC4 and flags & _FLAG_AES):
        return ecma376.verify_password(ecma376.parse_encryption_info(blob), password)
    if version_minor == _VMINOR_STANDARD_OR_RC4 and flags & _FLAG_CRYPTOAPI:
        header = rc4legacy.parse_rc4_cryptoapi_header(blob)
        key_bits = cast("int", header["key_size"]) or _RC4_DEFAULT_KEY_BITS
        return rc4legacy.rc4_cryptoapi_verify(password, cast("bytes", header["salt"]), key_bits, cast("bytes", header["encrypted_verifier"]), cast("bytes", header["encrypted_verifier_hash"]))
    version_major = int.from_bytes(blob[0:2], "little")
    msg = f"OneNote EncryptionInfo version ({version_major}, {version_minor}) has no password verifier here; the password was not tested"
    raise ValueError(msg)


# --- Revision store walk --------------------------------------------------


def _node_reference(fnd: bytes, word: int) -> tuple[_ChunkRef | None, int]:
    """Decode the FileNodeChunkReference at the start of ``fnd`` ([MS-ONESTORE] Section 2.2.4.2).

    Returns:
        The reference (None for fcrNil) and the number of bytes it occupies.

    """
    stp_len, stp_scale = _STP_FORMATS[(word >> _NODE_STP_FORMAT_SHIFT) & _NODE_FORMAT_MASK]
    cb_len, cb_scale = _CB_FORMATS[(word >> _NODE_CB_FORMAT_SHIFT) & _NODE_FORMAT_MASK]
    if len(fnd) < stp_len + cb_len:
        reason = "a file node is too short for the chunk reference its header declares"
        raise _unreadable(reason)
    stp = int.from_bytes(fnd[:stp_len], "little")
    cb = int.from_bytes(fnd[stp_len : stp_len + cb_len], "little")
    is_nil = stp == (1 << (8 * stp_len)) - 1 and cb == 0
    return (None if is_nil else _ChunkRef(stp * stp_scale, cb * cb_scale)), stp_len + cb_len


def _parse_file_node(fragment: bytes, pos: int, end: int) -> tuple[_FileNode, int]:
    """Decode the FileNode at ``pos``; return it and its size ([MS-ONESTORE] Section 2.4.3)."""
    (word,) = struct.unpack_from("<I", fragment, pos)
    size = (word >> _NODE_SIZE_SHIFT) & _NODE_SIZE_MASK
    if size < _NODE_HEADER_LEN or pos + size > end:
        reason = f"a file node declares {size} bytes, which does not fit its fragment"
        raise _unreadable(reason)
    fnd = fragment[pos + _NODE_HEADER_LEN : pos + size]
    ref: _ChunkRef | None = None
    if (word >> _NODE_BASE_TYPE_SHIFT) & _NODE_BASE_TYPE_MASK in _BASE_TYPES_WITH_REF:
        ref, used = _node_reference(fnd, word)
        fnd = fnd[used:]
    return _FileNode(node_id=word & _NODE_ID_MASK, ref=ref, data=fnd), size


def _add_revision(revisions: _RevisionList, node: _FileNode, *, honour_start4_encoding: bool) -> bytes:
    """Record a RevisionManifestStart node and the label it assigns; return its revision id.

    Start6 and Start7 carry ``odcsDefault`` right after the role; Start4 has an
    8-byte creation time in between and no context, and Start7 names a context.
    In a table of contents ``RevisionManifestStart4FND.odcsDefault`` MUST be
    ignored ([MS-ONESTORE] Section 2.5.6).
    """
    is_start4 = node.node_id == _FND_REVISION_MANIFEST_START4
    role_offset = _START4_ROLE_OFFSET if is_start4 else _START_ROLE_OFFSET
    needed = _START7_CONTEXT_OFFSET + _EXTENDED_GUID_LEN if node.node_id == _FND_REVISION_MANIFEST_START7 else role_offset + struct.calcsize(_ROLE_AND_ENCODING_FORMAT)
    if len(node.data) < needed:
        reason = f"revision manifest start node 0x{node.node_id:03x} is {len(node.data)} bytes, expected {needed}"
        raise _unreadable(reason)
    rid = node.data[:_EXTENDED_GUID_LEN]
    role, encoding = struct.unpack_from(_ROLE_AND_ENCODING_FORMAT, node.data, role_offset)
    if is_start4 and not honour_start4_encoding:
        encoding = _ODCS_PLAIN
    context = node.data[_START7_CONTEXT_OFFSET : _START7_CONTEXT_OFFSET + _EXTENDED_GUID_LEN] if node.node_id == _FND_REVISION_MANIFEST_START7 else _DEFAULT_CONTEXT
    revisions.revisions[rid] = _Revision(depends_on=node.data[_EXTENDED_GUID_LEN:_START_ROLE_OFFSET], encoding=int(encoding))
    revisions.labels[context, int(role)] = rid
    return rid


def _add_label(revisions: _RevisionList, node: _FileNode) -> None:
    """Record a RevisionRoleDeclarationFND / RevisionRoleAndContextDeclarationFND label."""
    with_context = node.node_id == _FND_REVISION_ROLE_AND_CONTEXT_DECLARATION
    needed = _DECLARATION_CONTEXT_OFFSET + (_EXTENDED_GUID_LEN if with_context else 0)
    if len(node.data) < needed:
        reason = f"revision role declaration 0x{node.node_id:03x} is {len(node.data)} bytes, expected {needed}"
        raise _unreadable(reason)
    (role,) = struct.unpack_from("<I", node.data, _DECLARATION_ROLE_OFFSET)
    context = node.data[_DECLARATION_CONTEXT_OFFSET:needed] if with_context else _DEFAULT_CONTEXT
    revisions.labels[context, int(role)] = node.data[:_EXTENDED_GUID_LEN]


def _read_revision_list(nodes: list[_FileNode], *, honour_start4_encoding: bool) -> _RevisionList:
    """Collect the revisions, labels and key references of a revision manifest list ([MS-ONESTORE] Section 2.1.10)."""
    revisions = _RevisionList()
    current: bytes | None = None
    for node in nodes:
        if node.node_id in {_FND_REVISION_MANIFEST_START4, _FND_REVISION_MANIFEST_START6, _FND_REVISION_MANIFEST_START7}:
            current = _add_revision(revisions, node, honour_start4_encoding=honour_start4_encoding)
        elif node.node_id == _FND_REVISION_MANIFEST_END:
            current = None
        elif node.node_id in {_FND_REVISION_ROLE_DECLARATION, _FND_REVISION_ROLE_AND_CONTEXT_DECLARATION}:
            _add_label(revisions, node)
        elif node.node_id == _FND_OBJECT_DATA_ENCRYPTION_KEY and current is not None and node.ref is not None:
            revisions.keys.setdefault(current, node.ref)
    return revisions


def _inherited_key(revisions: _RevisionList, rid: bytes) -> _ChunkRef | None:
    """Return the key chunk of a revision, following ``ridDependent`` when it has none itself.

    A revision manifest that builds on an earlier revision of the same object
    space shares that revision's key data and may leave the key node out.
    """
    seen: set[bytes] = set()
    while rid in revisions.revisions and rid not in seen:
        if rid in revisions.keys:
            return revisions.keys[rid]
        seen.add(rid)
        rid = revisions.revisions[rid].depends_on
    return None


def _encrypted_keys(revisions: _RevisionList) -> list[_ChunkRef | None]:
    """Return one entry per encrypted current revision: its key chunk, or None when it has none.

    A revision is current when a (context, role) label still points at it
    ([MS-ONESTORE] Section 2.1.11). It is encrypted when ``odcsDefault`` is 2 or
    when it carries a key node, which by itself declares the object space
    encrypted (Section 2.5.19).
    """
    keys: list[_ChunkRef | None] = []
    for rid in dict.fromkeys(revisions.labels.values()):
        revision = revisions.revisions.get(rid)
        if revision is None:
            reason = "a revision role label names a revision that its revision manifest list does not define"
            raise _unreadable(reason)
        if revision.encoding not in {_ODCS_PLAIN, _ODCS_ENCRYPTED}:
            reason = f"a revision manifest declares data encoding {revision.encoding}, which [MS-ONESTORE] does not define"
            raise _unreadable(reason)
        key = _inherited_key(revisions, rid)
        if revision.encoding == _ODCS_ENCRYPTED or key is not None:
            keys.append(key)
    return keys


class _RevisionStore:
    """Read access to the committed file node lists of one revision store."""

    def __init__(self, data: bytes) -> None:
        """Check the header and load the transaction log."""
        if len(data) < _HEADER_LEN:
            reason = f"the file is {len(data)} bytes, shorter than the {_HEADER_LEN}-byte header"
            raise _unreadable(reason)
        file_format = data[_FILE_FORMAT_OFFSET : _FILE_FORMAT_OFFSET + _GUID_LEN]
        if file_format == _FILE_FORMAT_PACKAGE_STORE:
            reason = "it is in the server packaging format ([MS-ONESTORE] Section 2.8), which is not supported, so whether the section is encrypted is unknown"
            raise _unreadable(reason)
        if file_format != _FILE_FORMAT_REVISION_STORE:
            reason = "guidFileFormat is not the revision store format"
            raise _unreadable(reason)
        self._data = data
        self.is_table_of_contents: Final = data.startswith(_FILE_TYPE_TOC)
        self._committed: Final = self._read_transaction_log()

    def _header_ref(self, offset: int) -> _ChunkRef:
        """Read a FileChunkReference64x32 header field."""
        stp, cb = struct.unpack_from(_CHUNK_REF_FORMAT, self._data, offset)
        return _ChunkRef(int(stp), int(cb))

    def chunk(self, ref: _ChunkRef, what: str) -> bytes:
        """Return the bytes ``ref`` covers; ``what`` names them in the error."""
        if ref.stp + ref.cb > len(self._data):
            reason = f"{what} at 0x{ref.stp:x} ({ref.cb} bytes) runs past the end of the file"
            raise _unreadable(reason)
        return self._data[ref.stp : ref.stp + ref.cb]

    def _next_fragment(self, fragment: bytes, offset: int, seen: set[int], what: str) -> _ChunkRef:
        """Read the nextFragment reference at ``offset``; it must lead somewhere new."""
        stp, cb = struct.unpack_from(_CHUNK_REF_FORMAT, fragment, offset)
        if stp == _NIL_OFFSET or (stp, cb) == (0, 0) or stp in seen:
            reason = f"{what} ends before its committed length"
            raise _unreadable(reason)
        seen.add(int(stp))
        return _ChunkRef(int(stp), int(cb))

    def _read_transaction_log(self) -> dict[int, int]:
        """Return the committed node count of every file node list ([MS-ONESTORE] Section 2.3.3).

        Entries are applied transaction by transaction; only the first
        ``cTransactionsInLog`` transactions are committed, and a list's count is
        the one from the last committed transaction that touched it.
        """
        (remaining,) = struct.unpack_from("<I", self._data, _TRANSACTION_COUNT_OFFSET)
        ref = self._header_ref(_TRANSACTION_LOG_OFFSET)
        seen = {ref.stp}
        committed: dict[int, int] = {}
        pending: dict[int, int] = {}
        while remaining:
            fragment = self.chunk(ref, "transaction log fragment")
            if len(fragment) < _CHUNK_REF_LEN:
                reason = f"the transaction log fragment at 0x{ref.stp:x} is {len(fragment)} bytes"
                raise _unreadable(reason)
            # sizeTable holds as many whole entries as fit in front of the
            # 12-byte nextFragment, which follows the last of them directly.
            entries_end = (len(fragment) - _CHUNK_REF_LEN) // _TRANSACTION_ENTRY_LEN * _TRANSACTION_ENTRY_LEN
            for pos in range(0, entries_end, _TRANSACTION_ENTRY_LEN):
                list_id, count = struct.unpack_from("<II", fragment, pos)
                if list_id != _TRANSACTION_SENTINEL:
                    pending[list_id] = count
                    continue
                committed.update(pending)
                pending.clear()
                remaining -= 1
                if not remaining:
                    return committed
            ref = self._next_fragment(fragment, entries_end, seen, "the transaction log")
        return committed

    def _open_fragment(self, ref: _ChunkRef, list_id: int | None, sequence: int) -> tuple[bytes, int]:
        """Read a FileNodeListFragment and check its header and footer ([MS-ONESTORE] Section 2.4.1).

        Returns:
            The fragment bytes and its ``FileNodeListID``.

        """
        fragment = self.chunk(ref, "file node list fragment")
        if len(fragment) < _FRAGMENT_HEADER_LEN + _FRAGMENT_TAIL_LEN:
            reason = f"the file node list fragment at 0x{ref.stp:x} is {len(fragment)} bytes"
            raise _unreadable(reason)
        magic, found_id, found_sequence = struct.unpack_from("<QII", fragment, 0)
        (footer,) = struct.unpack_from("<Q", fragment, len(fragment) - _FRAGMENT_FOOTER_LEN)
        if magic != _FRAGMENT_MAGIC or footer != _FRAGMENT_FOOTER:
            reason = f"the chunk at 0x{ref.stp:x} is not a file node list fragment"
            raise _unreadable(reason)
        if found_sequence != sequence or list_id not in {None, found_id}:
            reason = f"the fragment at 0x{ref.stp:x} is fragment {found_sequence} of list {found_id}, expected fragment {sequence} of list {list_id}"
            raise _unreadable(reason)
        return fragment, int(found_id)

    def file_node_list(self, ref: _ChunkRef) -> list[_FileNode]:
        """Return the committed FileNodes of the list whose first fragment is ``ref``.

        Fragments are chained by ``nextFragment``. Within a fragment the node
        stream ends at a ``ChunkTerminatorFND`` or when fewer than four bytes are
        left; the list as a whole ends at the node count the transaction log
        records for it, terminators not counted ([MS-ONESTORE] Section 2.4.1).
        """
        nodes: list[_FileNode] = []
        seen = {ref.stp}
        list_id: int | None = None
        sequence = 0
        while True:
            fragment, list_id = self._open_fragment(ref, list_id, sequence)
            if list_id not in self._committed:
                reason = f"file node list {list_id} at 0x{ref.stp:x} has no committed length in the transaction log"
                raise _unreadable(reason)
            limit = self._committed[list_id]
            end = len(fragment) - _FRAGMENT_TAIL_LEN
            pos = _FRAGMENT_HEADER_LEN
            while len(nodes) < limit and end - pos >= _NODE_HEADER_LEN:
                node, size = _parse_file_node(fragment, pos, end)
                if node.node_id == _FND_CHUNK_TERMINATOR:
                    break
                nodes.append(node)
                pos += size
            if len(nodes) >= limit:
                return nodes
            ref = self._next_fragment(fragment, end, seen, f"file node list {list_id}")
            sequence += 1

    def _revision_lists(self) -> list[_RevisionList]:
        """Return the revision manifest list of every object space ([MS-ONESTORE] Sections 2.1.14 and 2.1.6).

        An object space manifest list can reference several revision manifest
        lists; all but the last MUST be ignored.
        """
        lists: list[_RevisionList] = []
        for space in self.file_node_list(self._header_ref(_ROOT_LIST_OFFSET)):
            if space.node_id != _FND_OBJECT_SPACE_MANIFEST_LIST_REFERENCE:
                continue
            manifest = self.file_node_list(space.ref) if space.ref is not None else []
            references = [node.ref for node in manifest if node.node_id == _FND_REVISION_MANIFEST_LIST_REFERENCE]
            # An object space that cannot be followed is unknown, not unencrypted.
            if not references or references[-1] is None:
                reason = "an object space does not lead to a revision manifest list"
                raise _unreadable(reason)
            lists.append(_read_revision_list(self.file_node_list(references[-1]), honour_start4_encoding=not self.is_table_of_contents))
        if not lists:
            reason = "the root file node list names no object space"
            raise _unreadable(reason)
        return lists

    def _key_data(self, ref: _ChunkRef) -> bytes:
        """Return the ``EncryptionInfo`` inside an encryption-key chunk ([MS-ONESTORE] Section 2.5.19).

        The chunk is {Header, Encryption Data, Footer} plus padding. When the
        encryption data starts with the four-word preamble OneNote writes, the
        ``EncryptionInfo`` is the range that preamble names; otherwise the whole
        of the encryption data, up to the footer, is returned.
        """
        chunk = self.chunk(ref, "encryption key data")
        footer = chunk.rfind(_KEY_FOOTER_MAGIC)
        if not chunk.startswith(_KEY_HEADER_MAGIC) or footer < _KEY_MAGIC_LEN:
            reason = f"the encryption key data at 0x{ref.stp:x} is not framed by its header and footer values"
            raise _unreadable(reason)
        body = chunk[_KEY_MAGIC_LEN:footer]
        if len(body) >= _KEY_PREAMBLE_LEN:
            _, length, offset, size = struct.unpack_from(_KEY_PREAMBLE_FORMAT, body, 0)
            if length == len(body) and offset >= _KEY_PREAMBLE_LEN and offset + size <= length:
                return body[offset : offset + size]
        return body

    def encryption(self) -> _SectionEncryption:
        """Decide whether the store's current revisions are encrypted and collect their key data."""
        keys = [key for revisions in self._revision_lists() for key in _encrypted_keys(revisions)]
        blobs = dict.fromkeys(self._key_data(key) for key in keys if key is not None)
        return _SectionEncryption(encrypted=bool(keys), key_data=tuple(blobs))


class OneNoteHandler(FormatHandler):
    """Handler for the OneNote revision-store container ([MS-ONESTORE])."""

    container = ContainerKind.ONENOTE

    @override
    def is_encrypted(self, path: Path) -> bool:
        """Report whether ``path`` is a password-protected OneNote section.

        True iff a current revision of one of the store's object spaces is
        encrypted. A table of contents is never encrypted. A file that is not a
        OneNote store reads False.

        Raises:
            UnreadableFileError: The store's structure cannot be followed.

        """
        state = self._inspect(path)
        return state is not None and state.encrypted

    @override
    def gates(self, path: Path) -> list[Gate]:
        """Enumerate the gates present -- only the Open-password gate exists here.

        OneNote has no modify/section/VBA flag to strip; the single mechanism is
        the document-open encryption. The scheme/mode are read from the key
        data's version words, so agile (9600/9500), standard (9400), and RC4
        CryptoAPI (9800) sections each report their true target rather than a
        hard-coded 9600. An encrypted section whose key data is missing or of an
        unknown scheme still reports the gate, without a scheme.

        Raises:
            UnreadableFileError: The store's structure cannot be followed.

        """
        state = self._inspect(path)
        if state is None or not state.encrypted:
            logger.debug("gates: not an encrypted section")
            return []
        if not state.key_data:
            return [Gate(gate=GateType.OPEN, recovery=RecoveryClass.CRACK, where="RevisionManifestStart odcsDefault", note="encrypted OneNote section whose encryption key data (ObjectDataEncryptionKeyV2FNDX) was not found")]
        try:
            routed = _classify(state.key_data[0])
        except _DESCRIPTOR_ERRORS:
            logger.debug("gates: unrecognized EncryptionInfo scheme")
            return [Gate(gate=GateType.OPEN, recovery=RecoveryClass.CRACK, where=_WHERE_KEY_NODE, note="encrypted OneNote section with an unrecognized EncryptionInfo scheme")]
        logger.debug("gates: scheme=%s mode=%s", routed.scheme, routed.hashcat_mode)
        return [
            Gate(
                gate=GateType.OPEN,
                recovery=RecoveryClass.CRACK,
                scheme=routed.scheme,
                hashcat_mode=routed.hashcat_mode,
                where=routed.where,
                note=routed.note,
            ),
        ]

    @override
    def extract(self, path: Path) -> list[ExtractedHash]:
        r"""Emit the hash line for the section's encryption key data.

        The ``EncryptionInfo`` is routed by its version words to
        :mod:`~office_password_toolkit.crypto.ecma376` (agile/standard) or
        :mod:`~office_password_toolkit.crypto.rc4legacy` (RC4 CryptoAPI), so the
        emitted line matches what the OLE handler produces for the same descriptor.
        Returns an empty list for a plaintext store or an unsupported scheme;
        :meth:`gates` still reports the gate in the second case.

        Raises:
            UnreadableFileError: The store's structure cannot be followed.

        """
        state = self._inspect(path)
        hashes: list[ExtractedHash] = []
        for blob in state.key_data if state is not None else ():
            try:
                routed = _classify(blob)
            except _DESCRIPTOR_ERRORS:
                continue
            hashes.append(ExtractedHash(scheme=routed.scheme, hashcat_mode=routed.hashcat_mode, value=routed.value, gate=GateType.OPEN, opt_value=routed.opt_value or None))
        return hashes

    @override
    def bypass(self, path: Path, out: Path, *, remove_signatures: bool = False) -> int:
        """Copy an unprotected store unchanged; reject an encrypted one.

        OneNote carries no strippable, keyless protection: the only gate is real
        document-open encryption, which cannot be flipped off, and there is no
        digital-signature gate.

        Returns:
            0 -- ``path`` is not encrypted, there was nothing to remove, and
            ``out`` is a byte-identical copy.

        Raises:
            ValueError: ``out`` is ``path``, or ``path`` is not a OneNote store.
            HandlerNotImplementedError: The section is encrypted.
            UnreadableFileError: The store's structure cannot be followed.

        """
        _ = remove_signatures
        if out == path:
            msg = "bypass output path must differ from the input path"
            raise ValueError(msg)
        state = self._inspect(path)
        if state is None:
            msg = "not a OneNote revision store (unknown guidFileType)"
            raise ValueError(msg)
        if state.encrypted:
            operation = "OneNote sections have no bypassable gates — the only protection is section-open encryption which requires the password"
            raise HandlerNotImplementedError(operation, self.container.value)
        shutil.copyfile(path, out)
        return 0

    def verify_password(self, path: Path, password: str) -> bool:
        """Check whether ``password`` opens the encrypted OneNote section.

        Routes the section's key data by its version words and delegates to the
        matching verifier (ecma376 for agile/standard, rc4legacy for RC4
        CryptoAPI).

        Returns:
            True when the password verifies, False when it was tested and is wrong.

        Raises:
            ValueError: The password could not be tested: ``path`` is not an
                encrypted OneNote section, or its key data is missing or uses a
                scheme without a verifier here.
            UnreadableFileError: The store's structure cannot be followed.

        """
        state = self._inspect(path)
        if state is None or not state.encrypted:
            msg = "not an encrypted OneNote section; there is no password to test"
            raise ValueError(msg)
        if not state.key_data:
            msg = "the section is encrypted but its encryption key data was not found; the password was not tested"
            raise ValueError(msg)
        try:
            return all(_verify_blob(blob, password) for blob in state.key_data)
        except (LookupError, struct.error) as exc:
            msg = f"the section's EncryptionInfo could not be parsed ({type(exc).__name__}: {exc}); the password was not tested"
            raise ValueError(msg) from exc

    @override
    def decrypt(self, path: Path, out: Path, password: str) -> None:
        """Reject in-place decryption -- OneNote is CRACK-only (GAP P4.1).

        The section's object-space payload is genuine ciphertext with no clean
        container to rebuild into a valid plaintext ``.one``. Implementing this
        requires identifying the encrypted object data regions, decrypting them
        with the derived key, and reassembling a valid ``.one`` file. Recovery is
        currently limited to emitting the hash (:meth:`extract`) and cracking it
        externally.

        When a password is supplied, it is at least verified against the section's
        key data so the user knows whether the password is correct before
        spending GPU time on hashcat.

        Raises:
            HandlerNotImplementedError: Always, unless the store is unreadable.
            UnreadableFileError: The store's structure cannot be followed.

        """
        _ = out
        if password and self._password_opens(path, password):
            logger.debug("decrypt: password verified but ONESTORE decryption not implemented")
            operation = f"OneNote password '{password}' is CORRECT but section decryption is not yet implemented (GAP P4.1) -- the ONESTORE object-space layout requires reverse-engineering to rebuild a valid .one"
        else:
            operation = "OneNote decryption not yet implemented -- extract the hash with opt info and crack with hashcat"
        raise HandlerNotImplementedError(operation, self.container.value)

    # --- Internal helpers -------------------------------------------------

    def _password_opens(self, path: Path, password: str) -> bool:
        """Report whether ``password`` verifies; an untestable password counts as not verified."""
        try:
            return self.verify_password(path, password)
        except ValueError:
            return False

    def _inspect(self, path: Path) -> _SectionEncryption | None:
        """Walk the store at ``path`` and return its encryption state.

        Returns None when the file cannot be opened or does not start with a
        revision store ``guidFileType``. A file that does but cannot be walked
        raises :class:`~office_password_toolkit.errors.UnreadableFileError`.
        """
        try:
            data = path.read_bytes()
        except OSError:
            return None
        if not data.startswith((_FILE_TYPE_SECTION, _FILE_TYPE_TOC)):
            return None
        try:
            return _RevisionStore(data).encryption()
        except struct.error as exc:
            raise _unreadable(str(exc)) from exc
