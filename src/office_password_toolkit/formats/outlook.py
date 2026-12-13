# SPDX-License-Identifier: Apache-2.0
r"""Outlook handler -- ``.pst`` / ``.ost`` node-database files ([MS-PST]).

A Personal Folders file carries two entirely separate, weak protections and
**no** document-open encryption at all -- so this handler never emits a crackable
hash and :meth:`OutlookHandler.is_encrypted` always reports ``False``:

* **Open password** -- an optional, UI-only gate. [MS-PST] Section 2.4.3.3 is
  explicit that the password "is not used to secure the PST data in any way": the
  only stored material is a single CRC-32 of the password text in the tagged
  property ``PidTagPstPassword`` (``0x67FF0003``) on the message-store node
  (``NID_MESSAGE_STORE`` = ``0x0021``). A 32-bit CRC guards nothing, so the fast
  path is STRIP -- zero the DWORD and Outlook opens the store with no prompt.
* **Body cipher** -- a keyless whole-file obfuscation selected by the
  ``bCryptMethod`` header byte ([MS-PST] Section 2.2.2.6): ``NDB_CRYPT_PERMUTE``
  (Section 5.1) or ``NDB_CRYPT_CYCLIC`` (Section 5.2). Neither takes a password;
  both are pure DECODE. The only exception is ``NDB_CRYPT_EDPCRYPTED`` (``0x10``,
  enterprise EDP/WIP), which is real encryption keyed off-file -> NONE.

Three on-disk layouts hold the same logical structures and are told apart by
``wVer``:

* **ANSI** (14 / 15, Outlook 97-2002): 32-bit BIDs and offsets, 512-byte pages.
* **Unicode** (23, Outlook 2003+): 64-bit BIDs and offsets, 512-byte pages.
* **Unicode 4K** (36, the ``.ost`` Outlook 2013+ writes): 4096-byte pages, blocks
  aligned to 512 bytes with a 24-byte trailer, and block data that may be stored
  zlib-compressed. [MS-PST] does not describe this layout; the geometry here
  follows the libpff format notes.

The walk goes header ROOT -> node BTree -> block BTree -> the message store's
data tree (one data block, an XBLOCK or an XXBLOCK) -> Heap-on-Node -> the
property context's BTree-on-Heap. Every page and block on the way is checked
against its own trailer (page type, back-pointer BID, block size), so a store is
never walked with the wrong geometry; one that fails those checks raises
:class:`~office_password_toolkit.errors.UnreadableFileError`.

Checksums are treated differently for reading and for rewriting. Reading
(:meth:`OutlookHandler.gates`) reports what the structures hold and does not
verify checksums. The two operations that write a store
(:meth:`OutlookHandler.bypass`, :meth:`OutlookHandler.decode_body`) verify the
header checksums, the checksum of every page they follow and the checksum of
every block they are about to rewrite, and refuse a store that fails one:
rewriting a damaged header or block with a fresh checksum would hide the damage.
Every block and header they do edit gets a fresh checksum, so a rewritten copy
is valid throughout.

The byte plumbing (the CRC-32, the two cipher tables, the header checksums)
lives in :mod:`~office_password_toolkit.crypto.pst`.

Import rules: crypto + errors + models + base + stdlib only -- no sibling
handler, no :mod:`~office_password_toolkit.detect`.
"""

from __future__ import annotations

import logging
import os
import shutil
import struct
import zlib
from dataclasses import dataclass
from typing import TYPE_CHECKING, BinaryIO, Final

from typing_extensions import override

from office_password_toolkit.crypto import pst
from office_password_toolkit.errors import UnreadableFileError
from office_password_toolkit.formats.base import FormatHandler, HandlerNotImplementedError
from office_password_toolkit.models import ContainerKind, ExtractedHash, Gate, GateType, RecoveryClass

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

logger = logging.getLogger(__name__)

# --- Header markers ([MS-PST] Section 2.2.2.6) ----------------------------

# dwMagic sentinel at offset 0; the "!BDN" tag identifies every NDB file.
_PST_MAGIC: Final = b"!BDN"

# wVer (offset 0x0A) selects the on-disk layout. [MS-PST] defines 14 and 15 for
# ANSI and 23 for Unicode; libpff also records 21 from a third-party writer and
# 36 for the 4K-page layout. [MS-PST] additionally defines 37 for a Unicode store
# written by a WIP-capable Outlook, without giving it a different page size, so
# for 36 and above the page size is settled by looking at the root pages.
_WVER_OFFSET: Final = 0x0A
_ANSI_VERSIONS: Final = frozenset({14, 15})
_UNICODE_MIN_VER: Final = 21
_LARGE_PAGE_MIN_VER: Final = 36

# bCryptMethod values, [MS-PST] Section 2.2.2.6 (mpbCryptMethod). PERMUTE is the
# Outlook default ("compressible encryption"); EDP is the only value that means
# real, off-file encryption.
_CRYPT_NONE: Final = 0x00
_CRYPT_PERMUTE: Final = 0x01
_CRYPT_CYCLIC: Final = 0x02
_CRYPT_EDP: Final = 0x10
_KEYLESS_CIPHERS: Final = frozenset({_CRYPT_PERMUTE, _CRYPT_CYCLIC})

# Friendly cipher names for the MAIL_BODY gate note.
_CRYPT_NAMES: Final[dict[int, str]] = {
    _CRYPT_NONE: "NDB_CRYPT_NONE (plaintext)",
    _CRYPT_PERMUTE: "NDB_CRYPT_PERMUTE",
    _CRYPT_CYCLIC: "NDB_CRYPT_CYCLIC",
    _CRYPT_EDP: "NDB_CRYPT_EDPCRYPTED (EDP/WIP)",
}

# The header is read in one go; the 512-byte ANSI header and the 564-byte Unicode
# header both fit.
_HEADER_READ_LEN: Final = 0x0400

# --- BTree pages ([MS-PST] Section 2.2.2.7) --------------------------------

# PAGETRAILER.ptype values for the two BTrees this handler walks.
_PTYPE_BBT: Final = 0x80
_PTYPE_NBT: Final = 0x81

# Real BTrees are two or three levels deep; a root that claims more is damaged.
_MAX_BTREE_DEPTH: Final = 8

# dwCRC is a 32-bit field in every page and block trailer.
_CRC_LEN: Final = 4

# --- Node / block identifiers ([MS-PST] Section 2.2.2.1 / 2.2.2.2) --------

# The NID is a 4-byte value in every layout; only the low 32 bits of the 8-byte
# Unicode nid field are the node id.
_NID_MASK: Final = 0xFFFFFFFF

# A BID's low bit is reserved and MUST be ignored before a BBT lookup ([MS-PST]
# Section 2.2.2.2).
_BID_KEY_MASK: Final = 0xFFFFFFFFFFFFFFFE

# The BID's second-lowest bit marks an internal block (XBLOCK / XXBLOCK / SLBLOCK /
# SIBLOCK metadata). Only external data blocks are body-encoded ([MS-PST] Section
# 4.1), so the decode skips internal blocks.
_BID_INTERNAL_MASK: Final = 0x02

# How a search key is compared in each BTree: NIDs by their low 32 bits, BIDs
# with the reserved bit cleared.
_KEY_MASKS: Final[dict[int, int]] = {_PTYPE_NBT: _NID_MASK, _PTYPE_BBT: _BID_KEY_MASK}

# --- Data trees ([MS-PST] Section 2.2.2.8.3.2) ------------------------------

# An XBLOCK / XXBLOCK starts {btype(1) = 0x01, cLevel(1), cEnt(2), lcbTotal(4)} and
# continues with cEnt BIDs. cLevel 1 lists data blocks, cLevel 2 lists XBLOCKs.
_XBLOCK_TYPE: Final = 0x01
_XBLOCK_HEADER_LEN: Final = 8
_XBLOCK_MAX_LEVEL: Final = 2

# --- Heap-on-Node / Property Context ([MS-PST] Sections 2.3.1-2.3.3) -------

_HN_HEADER_SIG: Final = 0xEC  # HNHDR.bSig
_HN_CLIENT_PC: Final = 0xBC  # HNHDR.bClientSig for a Property Context (bTypePC)
_BTH_HEADER_SIG: Final = 0xB5  # BTHHEADER.bType (bTypeBTH)

# The HNHDR holds ibHnpm (2 bytes), bSig (1), bClientSig (1), hidUserRoot (4) and
# rgbFillLevel (4). Every later heap block starts with ibHnpm as well.
_HNHDR_LEN: Final = 12
_HN_SIG_OFFSET: Final = 2
_HN_CLIENT_SIG_OFFSET: Final = 3
_HN_USER_ROOT_OFFSET: Final = 4
_IBHNPM_LEN: Final = 2

# The BTHHEADER holds bType (1 byte), cbKey (1), cbEnt (1), bIdxLevels (1) and
# hidRoot (4).
_BTHHEADER_LEN: Final = 8
_BTH_LEVELS_OFFSET: Final = 3
_BTH_ROOT_OFFSET: Final = 4

# The HNPAGEMAP holds cAlloc (2 bytes), cFree (2) and then cAlloc + 1 two-byte
# offsets: allocation n runs from offset n - 1 to offset n.
_HNPAGEMAP_HEADER_LEN: Final = 4
_HN_OFFSET_LEN: Final = 2

# An HID keeps its type in the low 5 bits; a heap item has type 0 (NID_TYPE_HID).
_HID_TYPE_BITS: Final = 5
_HID_TYPE_MASK: Final = 0x1F

# A PC is a BTH keyed by the 2-byte property id with 6 bytes of data: a PC record
# ([MS-PST] Section 2.3.3.3) is {wPropId(2), wPropType(2), dwValueHnid(4)}. For
# PidTagPstPassword (PtypInteger32) the CRC is stored inline in dwValueHnid.
_PC_KEY_LEN: Final = 2
_PC_DATA_LEN: Final = 6
_PC_VALUE_OFFSET: Final = 4
_PC_VALUE_LEN: Final = 4
_PST_PASSWORD_PROP_ID: Final = pst.PID_TAG_PST_PASSWORD >> 16  # 0x67FF
_PTYP_INTEGER32: Final = pst.PID_TAG_PST_PASSWORD & 0xFFFF  # 0x0003


@dataclass(frozen=True)
class _NdbProfile:
    """The geometry that differs between the three NDB layouts.

    The logical structures are the same everywhere; what changes is the pointer
    width (and with it every header offset), the page size, where a page keeps
    its counters and trailer, and how blocks are aligned and trailed. Offsets
    inside an entry follow from ``ptr`` and are derived where they are used.

    Attributes:
        name: Human-readable layout name, used in messages.
        ptr: BID / IB / nid field width in bytes (8 Unicode, 4 ANSI).
        header_size: Size of the header structure (564 Unicode, 512 ANSI).
        crypt_offset: Absolute file offset of ``bCryptMethod`` (0x0201 / 0x01CD).
        root_bref_offset: Absolute file offset of ``ROOT.BREFNBT``; four pointer
            fields follow: NBT bid, NBT ib, BBT bid, BBT ib (0x00D8 / 0x00B8).
        has_full_crc: True when the header carries ``dwCRCFull`` (Unicode).
        page_size: BTPAGE size in bytes (512, or 4096 in the 4K layout).
        page_meta_offset: Offset of ``cEnt``, which is also the size of the
            entry area (488 Unicode, 496 ANSI, 4056 in the 4K layout).
        count_size: Width of ``cEnt`` and ``cEntMax`` (1 byte, 2 in the 4K layout);
            ``cbEnt`` and ``cLevel`` are single bytes that follow them.
        page_trailer_offset: Offset of the PAGETRAILER (496 / 500 / 4072).
        block_trailer_size: BLOCKTRAILER size in bytes (16 / 12 / 24).
        block_align: Block allocation unit in bytes (64, or 512 in the 4K layout).
        trailer_crc_offset: ``dwCRC`` offset inside a page or block trailer
            (4 Unicode, 8 ANSI; the ANSI trailers put the BID first).
        trailer_bid_offset: ``bid`` offset inside a page or block trailer
            (8 Unicode, 4 ANSI).
        inflated_size_offset: Offset of the 2-byte uncompressed size inside the
            block trailer (18 in the 4K layout), or 0 when blocks are never
            compressed.
        hid_index_bits: Width of ``hidIndex`` inside an HID (11, or 14 in the 4K
            layout, whose heap blocks can be 64 KiB).

    """

    name: str
    ptr: int
    header_size: int
    crypt_offset: int
    root_bref_offset: int
    has_full_crc: bool
    page_size: int
    page_meta_offset: int
    count_size: int
    page_trailer_offset: int
    block_trailer_size: int
    block_align: int
    trailer_crc_offset: int
    trailer_bid_offset: int
    inflated_size_offset: int
    hid_index_bits: int


# Unicode ROOT ([MS-PST] Section 2.2.2.5) sits at header offset 0xB4, which puts
# BREFNBT at 0xD8. The Unicode trailers are {.., dwCRC(4), bid(8)}.
_UNICODE_PROFILE: Final = _NdbProfile(
    name="Unicode",
    ptr=8,
    header_size=564,
    crypt_offset=0x0201,
    root_bref_offset=0x00D8,
    has_full_crc=True,
    page_size=512,
    page_meta_offset=488,
    count_size=1,
    page_trailer_offset=496,
    block_trailer_size=16,
    block_align=64,
    trailer_crc_offset=4,
    trailer_bid_offset=8,
    inflated_size_offset=0,
    hid_index_bits=11,
)
# ANSI ROOT sits at header offset 0xA4, which puts BREFNBT at 0xB8. The ANSI
# trailers swap the field order to {.., bid(4), dwCRC(4)}.
_ANSI_PROFILE: Final = _NdbProfile(
    name="ANSI",
    ptr=4,
    header_size=512,
    crypt_offset=0x01CD,
    root_bref_offset=0x00B8,
    has_full_crc=False,
    page_size=512,
    page_meta_offset=496,
    count_size=1,
    page_trailer_offset=500,
    block_trailer_size=12,
    block_align=64,
    trailer_crc_offset=8,
    trailer_bid_offset=4,
    inflated_size_offset=0,
    hid_index_bits=11,
)
# The 4K layout keeps the Unicode header and entry formats. Its pages are 4096
# bytes with 2-byte counters at 4056 and the trailer at 4072; its block trailer is
# the Unicode one followed by {unknown(2), cbInflated(2), unknown(4)}; its HIDs
# use 14 index bits.
_UNICODE_4K_PROFILE: Final = _NdbProfile(
    name="Unicode 4K",
    ptr=8,
    header_size=564,
    crypt_offset=0x0201,
    root_bref_offset=0x00D8,
    has_full_crc=True,
    page_size=4096,
    page_meta_offset=4056,
    count_size=2,
    page_trailer_offset=4072,
    block_trailer_size=24,
    block_align=512,
    trailer_crc_offset=4,
    trailer_bid_offset=8,
    inflated_size_offset=18,
    hid_index_bits=14,
)


@dataclass(frozen=True)
class _Bref:
    """A BREF ([MS-PST] Section 2.2.2.4): the BID and file offset of a page."""

    bid: int
    ib: int


@dataclass(frozen=True)
class _BlockRef:
    """A leaf BBTENTRY ([MS-PST] Section 2.2.2.7.7.3): a block's BID, offset and stored size."""

    bid: int
    ib: int
    cb: int


@dataclass(frozen=True)
class _BlockTrailer:
    """What a BLOCKTRAILER ([MS-PST] Section 2.2.2.8.1) says beyond the BBT entry.

    Attributes:
        crc_ib: Absolute file offset of the trailer's ``dwCRC``.
        crc: The stored ``dwCRC``, which covers the block data as stored.
        inflated_size: Size of the block data once inflated; equal to the stored
            size unless the block is zlib-compressed (4K layout only).

    """

    crc_ib: int
    crc: int
    inflated_size: int


@dataclass(frozen=True)
class _Page:
    """A BTPAGE ([MS-PST] Section 2.2.2.7.7): its level and its entries."""

    level: int
    entries: tuple[bytes, ...]


@dataclass(frozen=True)
class _NdbHeader:
    """The header fields this handler needs ([MS-PST] Section 2.2.2.6)."""

    profile: _NdbProfile
    wver: int
    crypt_method: int
    nbt: _Bref  # root page of the node BTree
    bbt: _Bref  # root page of the block BTree
    checksums_match: bool  # dwCRCPartial (and dwCRCFull) agree with the header bytes


@dataclass(frozen=True)
class _LoadedBlock:
    """A block as read from the file, with its content inflated and (if external) decoded."""

    ref: _BlockRef
    trailer: _BlockTrailer
    data: bytes


@dataclass(frozen=True)
class _HeapItem:
    """A heap allocation: the block it lives in and its byte range there."""

    block: _LoadedBlock
    start: int
    end: int

    @property
    def data(self) -> bytes:
        """The allocation's bytes."""
        return self.block.data[self.start : self.end]


@dataclass(frozen=True)
class _PasswordLocation:
    """Where the PidTagPstPassword value lives, enough to read it or zero it.

    Attributes:
        ref: The heap block that holds the property record.
        crc_ib: Absolute file offset of that block's trailer ``dwCRC``.
        compressed: True when the block is stored zlib-compressed.
        value_offset: Offset of the 4-byte value within the block's decoded data.
        crc_value: The CRC currently stored (0 means no password).

    """

    ref: _BlockRef
    crc_ib: int
    compressed: bool
    value_offset: int
    crc_value: int


@dataclass(frozen=True)
class _PasswordLookup:
    """Outcome of looking for PidTagPstPassword on the message store.

    Exactly one of three things holds: ``unsupported`` names why the store's
    layout could not be examined; or ``location`` is set and the property exists
    (its value may still be 0); or both are empty and the store has no such
    property. A damaged store is not an outcome: it raises
    :class:`~office_password_toolkit.errors.UnreadableFileError` instead.
    """

    location: _PasswordLocation | None = None
    unsupported: str = ""

    @property
    def crc(self) -> int:
        """The stored password CRC, or 0 when the property is absent."""
        return 0 if self.location is None else self.location.crc_value


def _unreadable(reason: str) -> UnreadableFileError:
    """Build the error for a store structure that cannot be followed or trusted."""
    return UnreadableFileError(f"damaged or unsupported PST/OST store: {reason}")


def _round_up(value: int, multiple: int) -> int:
    """Round ``value`` up to the next multiple of ``multiple`` (block allocation)."""
    return ((value + multiple - 1) // multiple) * multiple


def _read_uint(buffer: bytes, offset: int, size: int) -> int:
    """Read a little-endian unsigned integer of ``size`` bytes (BID / IB / nid width).

    Callers MUST have length-checked the slice; a short slice would silently
    yield a smaller integer.
    """
    return int.from_bytes(buffer[offset : offset + size], "little")


def _decode_body(data: bytes, crypt: int, key: int) -> bytes:
    """Decode a block's data through the keyless body cipher ([MS-PST] Sections 5.1-5.2)."""
    if crypt == _CRYPT_PERMUTE:
        return pst.permute_decode(data)
    if crypt == _CRYPT_CYCLIC:
        return pst.cyclic_decode(data, key)
    # NDB_CRYPT_NONE: the block is already plaintext.
    return data


def _encode_body(data: bytes, crypt: int, key: int) -> bytes:
    """Re-encode block data after an edit (inverse of :func:`_decode_body`)."""
    if crypt == _CRYPT_PERMUTE:
        return pst.permute_decode(data, encode=True)
    if crypt == _CRYPT_CYCLIC:
        # The cyclic cipher is symmetric -- the same routine encodes and decodes.
        return pst.cyclic_decode(data, key)
    return data


def _check_block_crc(stored: bytes, ref: _BlockRef, trailer: _BlockTrailer) -> None:
    """Raise unless ``stored`` is the data the block's trailer ``dwCRC`` was computed over."""
    if pst.pst_crc32(stored) != trailer.crc:
        reason = f"block 0x{ref.bid:x} at 0x{ref.ib:x} fails its checksum"
        raise _unreadable(reason)


def _inflate(stored: bytes, ref: _BlockRef, size: int) -> bytes:
    """Inflate a zlib-compressed block (4K layout) to exactly ``size`` bytes."""
    try:
        data = zlib.decompressobj().decompress(stored, size + 1)
    except zlib.error as exc:
        reason = f"block 0x{ref.bid:x} is marked compressed but does not inflate ({exc})"
        raise _unreadable(reason) from exc
    if len(data) != size:
        reason = f"block 0x{ref.bid:x} inflates to {len(data)} bytes, its trailer says {size}"
        raise _unreadable(reason)
    return data


def _candidate_profiles(wver: int) -> tuple[_NdbProfile, ...]:
    """Return the layouts a ``wVer`` value can mean, most likely first."""
    if wver in _ANSI_VERSIONS:
        return (_ANSI_PROFILE,)
    if wver >= _LARGE_PAGE_MIN_VER:
        return (_UNICODE_4K_PROFILE, _UNICODE_PROFILE)
    if wver >= _UNICODE_MIN_VER:
        return (_UNICODE_PROFILE,)
    return ()


def _entry_bref(entry: bytes, ptr: int) -> _Bref:
    """Decode the child BREF of a BTENTRY ([MS-PST] Section 2.2.2.7.7.2).

    A BTENTRY is {btkey(ptr), BREF{bid(ptr), ib(ptr)}}.
    """
    if len(entry) < 3 * ptr:
        reason = f"a BTree branch entry is {len(entry)} bytes, too short for a BREF"
        raise _unreadable(reason)
    return _Bref(bid=_read_uint(entry, ptr, ptr), ib=_read_uint(entry, 2 * ptr, ptr))


def _child_for_key(page: _Page, key: int, mask: int, ptr: int) -> _Bref | None:
    """Pick the branch whose subtree can hold ``key``, or None when none can.

    Branch entries are sorted and each ``btkey`` is the smallest key below it, so
    the wanted child is the last one whose key does not exceed ``key``.
    """
    chosen: bytes | None = None
    for entry in page.entries:
        if (_read_uint(entry, 0, ptr) & mask) > key:
            break
        chosen = entry
    return None if chosen is None else _entry_bref(chosen, ptr)


def _parse_bbtentry(entry: bytes, ptr: int) -> _BlockRef:
    """Decode a leaf BBTENTRY ([MS-PST] Section 2.2.2.7.7.3).

    A BBTENTRY is {BREF{bid(ptr), ib(ptr)}, cb(2), ...}; ``cb`` is the size of the
    block data as stored, which in the 4K layout is the compressed size.
    """
    if len(entry) < 2 * ptr + 2:
        reason = f"a block BTree entry is {len(entry)} bytes, too short for a BREF and a size"
        raise _unreadable(reason)
    return _BlockRef(bid=_read_uint(entry, 0, ptr), ib=_read_uint(entry, ptr, ptr), cb=_read_uint(entry, 2 * ptr, 2))


def _parse_xblock(data: bytes, ref: _BlockRef, ptr: int) -> tuple[int, list[int]]:
    """Decode an XBLOCK / XXBLOCK to (cLevel, child BIDs) ([MS-PST] Section 2.2.2.8.3.2)."""
    if len(data) < _XBLOCK_HEADER_LEN or data[0] != _XBLOCK_TYPE:
        reason = f"internal block 0x{ref.bid:x} is not an XBLOCK / XXBLOCK"
        raise _unreadable(reason)
    level = data[1]
    (count,) = struct.unpack_from("<H", data, 2)
    if not 1 <= level <= _XBLOCK_MAX_LEVEL or _XBLOCK_HEADER_LEN + count * ptr > len(data):
        reason = f"data tree block 0x{ref.bid:x} has level {level} and {count} entries, which do not fit it"
        raise _unreadable(reason)
    return level, [_read_uint(data, _XBLOCK_HEADER_LEN + index * ptr, ptr) for index in range(count)]


class _NdbReader:
    """Random access to the pages and blocks of one open store."""

    def __init__(self, handle: BinaryIO, header: _NdbHeader, *, verify_checksums: bool = False) -> None:
        """Bind the reader to an open file and its parsed header.

        With ``verify_checksums`` every page read and every block loaded must also
        pass its ``dwCRC``; the write paths ask for that.
        """
        self._handle = handle
        self._header = header
        self._profile = header.profile
        self._verify = verify_checksums
        self._size = handle.seek(0, os.SEEK_END)

    @property
    def header(self) -> _NdbHeader:
        """The header this reader was opened with."""
        return self._header

    def read(self, offset: int, size: int, what: str) -> bytes:
        """Read exactly ``size`` bytes at ``offset``; ``what`` names them in the error."""
        if offset + size > self._size:
            reason = f"{what} at 0x{offset:x} runs past the end of the file"
            raise _unreadable(reason)
        self._handle.seek(offset)
        return self._handle.read(size)

    def page(self, bref: _Bref, kind: int) -> _Page:
        """Read the BTPAGE at ``bref`` and check that it is the page ``bref`` names.

        The page must carry ``kind`` in both type bytes of its trailer and the BID
        its parent recorded for it. A page read at the wrong size or from the
        wrong layout fails one of the two.
        """
        profile = self._profile
        raw = self.read(bref.ib, profile.page_size, "BTree page")
        trailer = profile.page_trailer_offset
        if raw[trailer] != kind or raw[trailer + 1] != kind:
            reason = f"page at 0x{bref.ib:x} has type bytes 0x{raw[trailer]:02x}/0x{raw[trailer + 1]:02x}, expected 0x{kind:02x} ({profile.name} layout)"
            raise _unreadable(reason)
        bid = _read_uint(raw, trailer + profile.trailer_bid_offset, profile.ptr)
        if bid != bref.bid:
            reason = f"page at 0x{bref.ib:x} carries BID 0x{bid:x}, its parent expects 0x{bref.bid:x}"
            raise _unreadable(reason)
        if self._verify and _read_uint(raw, trailer + profile.trailer_crc_offset, _CRC_LEN) != pst.pst_crc32(raw[:trailer]):
            reason = f"page at 0x{bref.ib:x} fails its checksum"
            raise _unreadable(reason)
        meta = profile.page_meta_offset
        count = _read_uint(raw, meta, profile.count_size)
        entry_size = raw[meta + 2 * profile.count_size]
        level = raw[meta + 2 * profile.count_size + 1]
        if entry_size == 0 or count * entry_size > meta:
            reason = f"page at 0x{bref.ib:x} claims {count} entries of {entry_size} bytes"
            raise _unreadable(reason)
        return _Page(level=level, entries=tuple(raw[index * entry_size : (index + 1) * entry_size] for index in range(count)))

    def _root(self, bref: _Bref, kind: int) -> _Page:
        """Read a BTree root page and bound its depth."""
        page = self.page(bref, kind)
        if page.level > _MAX_BTREE_DEPTH:
            reason = f"BTree root at 0x{bref.ib:x} claims {page.level} levels"
            raise _unreadable(reason)
        return page

    def _child(self, parent: _Page, bref: _Bref, kind: int) -> _Page:
        """Read a child page; it must sit exactly one level below its parent."""
        page = self.page(bref, kind)
        if page.level != parent.level - 1:
            reason = f"page at 0x{bref.ib:x} is at level {page.level} under a level {parent.level} parent"
            raise _unreadable(reason)
        return page

    def find_leaf(self, root: _Bref, kind: int, key: int) -> bytes | None:
        """Return the leaf entry for ``key`` by descending the BTree, or None."""
        ptr = self._profile.ptr
        mask = _KEY_MASKS[kind]
        wanted = key & mask
        page = self._root(root, kind)
        while page.level:
            child = _child_for_key(page, wanted, mask, ptr)
            if child is None:
                return None
            page = self._child(page, child, kind)
        for entry in page.entries:
            if len(entry) >= ptr and (_read_uint(entry, 0, ptr) & mask) == wanted:
                return entry
        return None

    def leaf_entries(self, root: _Bref, kind: int) -> Iterator[bytes]:
        """Yield every leaf entry of a BTree, in key order."""
        yield from self._leaves_below(self._root(root, kind), kind)

    def _leaves_below(self, page: _Page, kind: int) -> Iterator[bytes]:
        """Yield the leaf entries under ``page``; the level check bounds the recursion."""
        if page.level == 0:
            yield from page.entries
            return
        for entry in page.entries:
            child = self._child(page, _entry_bref(entry, self._profile.ptr), kind)
            yield from self._leaves_below(child, kind)

    def node_data_bid(self, nid: int) -> int | None:
        """Return ``bidData`` of a node from the node BTree, or None when it has no entry.

        An NBTENTRY ([MS-PST] Section 2.2.2.7.7.4) is {nid, bidData, bidSub,
        nidParent, ...}; nid and bidData are the first two pointer-width fields.
        """
        ptr = self._profile.ptr
        entry = self.find_leaf(self._header.nbt, _PTYPE_NBT, nid)
        if entry is None:
            return None
        if len(entry) < 2 * ptr:
            reason = f"the node BTree entry for NID 0x{nid:x} is {len(entry)} bytes, too short for bidData"
            raise _unreadable(reason)
        return _read_uint(entry, ptr, ptr)

    def block_ref(self, bid: int) -> _BlockRef:
        """Return the block BTree entry for ``bid``; a BID with no entry is an error."""
        entry = self.find_leaf(self._header.bbt, _PTYPE_BBT, bid)
        if entry is None:
            reason = f"block 0x{bid:x} is referenced but has no block BTree entry"
            raise _unreadable(reason)
        return _parse_bbtentry(entry, self._profile.ptr)

    def block_refs(self) -> Iterator[_BlockRef]:
        """Yield the block BTree entry of every block in the store."""
        for entry in self.leaf_entries(self._header.bbt, _PTYPE_BBT):
            yield _parse_bbtentry(entry, self._profile.ptr)

    def trailer(self, ref: _BlockRef) -> _BlockTrailer:
        """Read a block's trailer and check it against the block BTree entry.

        The trailer sits at the end of the block's allocation, which is the data
        plus the trailer rounded up to the layout's alignment. It repeats the
        data size and the BID; a mismatch means the entry does not describe this
        block (wrong geometry or a damaged store).
        """
        profile = self._profile
        start = ref.ib + _round_up(ref.cb + profile.block_trailer_size, profile.block_align) - profile.block_trailer_size
        raw = self.read(start, profile.block_trailer_size, f"trailer of block 0x{ref.bid:x}")
        (cb,) = struct.unpack_from("<H", raw, 0)
        bid = _read_uint(raw, profile.trailer_bid_offset, profile.ptr)
        if cb != ref.cb or (bid ^ ref.bid) & _BID_KEY_MASK:
            reason = f"block 0x{ref.bid:x} at 0x{ref.ib:x} ({ref.cb} bytes): its trailer records BID 0x{bid:x} and {cb} bytes ({profile.name} layout)"
            raise _unreadable(reason)
        inflated = ref.cb
        if profile.inflated_size_offset:
            # A zero uncompressed size means the writer did not record one.
            inflated = _read_uint(raw, profile.inflated_size_offset, 2) or ref.cb
        return _BlockTrailer(crc_ib=start + profile.trailer_crc_offset, crc=_read_uint(raw, profile.trailer_crc_offset, _CRC_LEN), inflated_size=inflated)

    def load(self, ref: _BlockRef) -> _LoadedBlock:
        """Read a block and return its content inflated and, if external, decoded.

        Compression wraps the encoded bytes, so inflating comes first. Internal
        blocks are never body-encoded.
        """
        trailer = self.trailer(ref)
        data = self.read(ref.ib, ref.cb, f"block 0x{ref.bid:x}")
        if self._verify:
            _check_block_crc(data, ref, trailer)
        if trailer.inflated_size != ref.cb:
            data = _inflate(data, ref, trailer.inflated_size)
        if not ref.bid & _BID_INTERNAL_MASK:
            data = _decode_body(data, self._header.crypt_method, ref.bid & _NID_MASK)
        return _LoadedBlock(ref=ref, trailer=trailer, data=data)

    def data_block_bids(self, bid: int, max_level: int = _XBLOCK_MAX_LEVEL) -> list[int]:
        """Return the BIDs of a node's data blocks, in order.

        ``bid`` is either one external data block or the root of a data tree: an
        XBLOCK lists data blocks, an XXBLOCK lists XBLOCKs ([MS-PST] Section
        2.2.2.8.3.2).
        """
        if not bid & _BID_INTERNAL_MASK:
            return [bid]
        ref = self.block_ref(bid)
        level, children = _parse_xblock(self.load(ref).data, ref, self._profile.ptr)
        if level > max_level:
            reason = f"data tree block 0x{bid:x} is at level {level} where at most {max_level} is allowed"
            raise _unreadable(reason)
        if level == 1:
            return children
        bids: list[int] = []
        for child in children:
            bids.extend(self.data_block_bids(child, level - 1))
        return bids


class _Heap:
    """A Heap-on-Node spread over a node's data blocks ([MS-PST] Section 2.3.1)."""

    def __init__(self, reader: _NdbReader, bids: list[int]) -> None:
        """Bind the heap to the data blocks ``bids`` of one node."""
        self._reader = reader
        self._bids = bids
        self._blocks: dict[int, _LoadedBlock] = {}
        self._index_bits = reader.header.profile.hid_index_bits

    def block(self, index: int) -> _LoadedBlock:
        """Return heap block ``index``, loading it on first use."""
        if index >= len(self._bids):
            reason = f"a heap item refers to heap block {index}, the node has {len(self._bids)}"
            raise _unreadable(reason)
        if index not in self._blocks:
            bid = self._bids[index]
            if bid & _BID_INTERNAL_MASK:
                reason = f"heap block {index} (BID 0x{bid:x}) is an internal block, not a data block"
                raise _unreadable(reason)
            self._blocks[index] = self._reader.load(self._reader.block_ref(bid))
        return self._blocks[index]

    def item(self, hid: int) -> _HeapItem:
        """Resolve an HID to its allocation ([MS-PST] Sections 2.3.1.1 and 2.3.1.5).

        An HID is {hidType(5) = 0, hidIndex, hidBlockIndex}; ``hidIndex`` is the
        1-based slot in the block's HNPAGEMAP, whose offset is the first word of
        every heap block.
        """
        index = (hid >> _HID_TYPE_BITS) & ((1 << self._index_bits) - 1)
        if hid & _HID_TYPE_MASK or index == 0:
            reason = f"0x{hid:08x} is not a heap item id"
            raise _unreadable(reason)
        block = self.block(hid >> (_HID_TYPE_BITS + self._index_bits))
        data = block.data
        # A block too short to hold ibHnpm has no allocation table at all.
        page_map = _read_uint(data, 0, _IBHNPM_LEN) if len(data) >= _IBHNPM_LEN else len(data)
        slots = page_map + _HNPAGEMAP_HEADER_LEN + _HN_OFFSET_LEN * (index - 1)
        if slots + 2 * _HN_OFFSET_LEN > len(data) or index > _read_uint(data, page_map, _HN_OFFSET_LEN):
            reason = f"heap item 0x{hid:08x} is outside the allocation table of block 0x{block.ref.bid:x}"
            raise _unreadable(reason)
        start = _read_uint(data, slots, _HN_OFFSET_LEN)
        end = _read_uint(data, slots + _HN_OFFSET_LEN, _HN_OFFSET_LEN)
        if not start <= end <= page_map:
            reason = f"heap item 0x{hid:08x} spans {start}..{end}, outside block 0x{block.ref.bid:x}"
            raise _unreadable(reason)
        return _HeapItem(block=block, start=start, end=end)

    def user_root(self, client_sig: int) -> int:
        """Check the HNHDR of the first block and return ``hidUserRoot``."""
        first = self.block(0)
        data = first.data
        if len(data) < _HNHDR_LEN or data[_HN_SIG_OFFSET] != _HN_HEADER_SIG:
            reason = f"block 0x{first.ref.bid:x} does not start with a heap header (wrong body cipher or a damaged store)"
            raise _unreadable(reason)
        if data[_HN_CLIENT_SIG_OFFSET] != client_sig:
            reason = f"the heap in block 0x{first.ref.bid:x} has client signature 0x{data[_HN_CLIENT_SIG_OFFSET]:02x}, expected 0x{client_sig:02x}"
            raise _unreadable(reason)
        (hid,) = struct.unpack_from("<I", data, _HN_USER_ROOT_OFFSET)
        return int(hid)


def _bth_child(records: bytes, key: int) -> int | None:
    """Pick the next-level HID for ``key`` from a PC BTH index allocation.

    An index record is {key(2), hidNextLevel(4)} and records are sorted, so the
    wanted child is the last one whose key does not exceed ``key``.
    """
    record_len = _PC_KEY_LEN + _PC_VALUE_LEN
    chosen: int | None = None
    for pos in range(0, len(records) - record_len + 1, record_len):
        record_key, hid = struct.unpack_from("<HI", records, pos)
        if record_key > key:
            break
        chosen = int(hid)
    return chosen


def _find_pc_record(heap: _Heap, prop_id: int) -> tuple[_HeapItem, int] | None:
    """Find a property's PC record; return its leaf allocation and offset there.

    Walks the property context's BTree-on-Heap ([MS-PST] Sections 2.3.2-2.3.3):
    the BTHHEADER at ``hidUserRoot``, ``bIdxLevels`` index levels, then the leaf
    array of 8-byte records. Returns None when the property is not present.
    """
    header = heap.item(heap.user_root(_HN_CLIENT_PC)).data
    if len(header) < _BTHHEADER_LEN or header[0] != _BTH_HEADER_SIG or (header[1], header[2]) != (_PC_KEY_LEN, _PC_DATA_LEN):
        reason = "the message store's property context does not start with a BTH header for 2-byte keys and 6-byte data"
        raise _unreadable(reason)
    levels = header[_BTH_LEVELS_OFFSET]
    if levels > _MAX_BTREE_DEPTH:
        reason = f"the message store's property BTree claims {levels} index levels"
        raise _unreadable(reason)
    (hid,) = struct.unpack_from("<I", header, _BTH_ROOT_OFFSET)
    for _ in range(levels):
        # hidRoot is zero while the BTH is empty.
        child = _bth_child(heap.item(hid).data, prop_id) if hid else None
        if child is None:
            return None
        hid = child
    if not hid:
        return None
    leaf = heap.item(hid)
    record_len = _PC_KEY_LEN + _PC_DATA_LEN
    records = leaf.data
    for pos in range(0, len(records) - record_len + 1, record_len):
        if _read_uint(records, pos, _PC_KEY_LEN) == prop_id:
            return leaf, pos
    return None


def _unsupported_cipher(crypt_method: int) -> str:
    """Say why the message store cannot be decoded, or return '' when it can."""
    if crypt_method == _CRYPT_EDP:
        return "the store is EDP/WIP-encrypted, so the message store cannot be decoded from the file alone"
    if crypt_method not in _CRYPT_NAMES:
        return f"the store uses an unknown body cipher (bCryptMethod 0x{crypt_method:02X})"
    return ""


def _locate_password(reader: _NdbReader) -> _PasswordLookup:
    """Walk the store to the PidTagPstPassword record on the message store.

    Returns:
        A :class:`_PasswordLookup` telling apart "layout not handled", "property
        present" and "property absent".

    Raises:
        UnreadableFileError: A page, block, heap or BTH on the way is damaged.

    """
    unsupported = _unsupported_cipher(reader.header.crypt_method)
    if unsupported:
        return _PasswordLookup(unsupported=unsupported)
    bid = reader.node_data_bid(pst.NID_MESSAGE_STORE)
    if bid is None:
        reason = "the node BTree has no message store (NID 0x21)"
        raise _unreadable(reason)
    found = _find_pc_record(_Heap(reader, reader.data_block_bids(bid)), _PST_PASSWORD_PROP_ID)
    if found is None:
        return _PasswordLookup()
    leaf, pos = found
    prop_type, value = struct.unpack_from("<HI", leaf.data, pos + _PC_KEY_LEN)
    if prop_type != _PTYP_INTEGER32:
        reason = f"PidTagPstPassword is stored with property type 0x{prop_type:04x}, not PtypInteger32"
        raise _unreadable(reason)
    block = leaf.block
    location = _PasswordLocation(
        ref=block.ref,
        crc_ib=block.trailer.crc_ib,
        compressed=block.trailer.inflated_size != block.ref.cb,
        value_offset=leaf.start + pos + _PC_VALUE_OFFSET,
        crc_value=int(value),
    )
    return _PasswordLookup(location=location)


def _header_checksums_match(header: bytes, profile: _NdbProfile) -> bool:
    """Report whether the stored header checksums are the ones the header bytes give."""
    (partial,) = struct.unpack_from("<I", header, pst.HEADER_CRC_PARTIAL_OFFSET)
    if partial != pst.header_crc_partial(header):
        return False
    if not profile.has_full_crc:
        return True
    (full,) = struct.unpack_from("<I", header, pst.HEADER_CRC_FULL_OFFSET)
    return bool(full == pst.header_crc_full(header))


def _header_for_profile(raw: bytes, wver: int, profile: _NdbProfile, handle: BinaryIO) -> _NdbHeader:
    """Parse the header as ``profile`` and confirm the layout on both root pages."""
    if len(raw) < profile.header_size:
        reason = f"the header is {len(raw)} bytes, a {profile.name} header needs {profile.header_size}"
        raise _unreadable(reason)
    ptr = profile.ptr
    # ROOT.ibFileEof is the size of the store; four pointer-wide fields separate it from BREFNBT
    # ([MS-PST] Section 2.2.2.5). A file shorter than that has lost its tail: whatever can still
    # be read from the front, the store as a whole is not what the header describes.
    file_eof = _read_uint(raw, profile.root_bref_offset - 4 * ptr, ptr)
    size = handle.seek(0, os.SEEK_END)
    if size < file_eof:
        reason = f"the file is {size} bytes but its header records a store of {file_eof} bytes: the file is truncated"
        raise _unreadable(reason)
    nbt_bid, nbt_ib, bbt_bid, bbt_ib = (_read_uint(raw, profile.root_bref_offset + index * ptr, ptr) for index in range(4))
    header = _NdbHeader(
        profile=profile,
        wver=wver,
        crypt_method=raw[profile.crypt_offset],
        nbt=_Bref(nbt_bid, nbt_ib),
        bbt=_Bref(bbt_bid, bbt_ib),
        checksums_match=_header_checksums_match(raw, profile),
    )
    reader = _NdbReader(handle, header)
    reader.page(header.nbt, _PTYPE_NBT)
    reader.page(header.bbt, _PTYPE_BBT)
    return header


def _open_header(handle: BinaryIO) -> _NdbHeader | None:
    """Read the header of an open file; None means the file is not an NDB store.

    ``wVer`` names the layout, and the choice is confirmed by reading the two
    BTree root pages with that geometry. A store that matches no layout raises.
    """
    raw = handle.read(_HEADER_READ_LEN)
    if not raw.startswith(_PST_MAGIC):
        return None
    if len(raw) < _WVER_OFFSET + 2:
        reason = "the header is truncated"
        raise _unreadable(reason)
    (wver,) = struct.unpack_from("<H", raw, _WVER_OFFSET)
    failures: list[str] = []
    for profile in _candidate_profiles(wver):
        try:
            return _header_for_profile(raw, wver, profile, handle)
        except UnreadableFileError as exc:
            failures.append(str(exc))
    if not failures:
        reason = f"unsupported NDB format version (wVer {wver})"
        raise _unreadable(reason)
    raise UnreadableFileError(failures[0])


def _refresh_header_checksums(buffer: bytearray, profile: _NdbProfile) -> None:
    """Rewrite ``dwCRCPartial`` and, in the Unicode layouts, ``dwCRCFull`` ([MS-PST] Section 2.2.2.6)."""
    header = bytes(buffer[: profile.header_size])
    struct.pack_into("<I", buffer, pst.HEADER_CRC_PARTIAL_OFFSET, pst.header_crc_partial(header))
    if profile.has_full_crc:
        struct.pack_into("<I", buffer, pst.HEADER_CRC_FULL_OFFSET, pst.header_crc_full(header))


class OutlookHandler(FormatHandler):
    """Handler for the Outlook PST/OST container ([MS-PST])."""

    container = ContainerKind.PST

    @override
    def is_encrypted(self, path: Path) -> bool:
        """Report ``False`` -- a PST carries no password-derived encryption.

        The body cipher is keyless obfuscation and the open "password" is an
        advisory CRC-32; neither keys any ciphertext. Even the EDP variant is not
        file-recoverable, so there is nothing to decrypt with a password and this
        reports ``False`` for every PST (see ``docs/reference/gates.md``, .pst row).

        Raises:
            UnreadableFileError: The file starts like a store but its header or
                BTree root pages cannot be read.

        """
        self._read_header(path)
        return False

    @override
    def gates(self, path: Path) -> list[Gate]:
        """Enumerate the MAIL_BODY cipher gate and the state of the OPEN password.

        A MAIL_BODY gate is reported whenever ``bCryptMethod`` names a cipher, and
        its note says which; a store whose blocks are stored in the clear
        (``NDB_CRYPT_NONE``) has no such gate. An OPEN gate with recovery STRIP is
        added when a non-zero ``PidTagPstPassword`` is found on the message store.
        When the store's layout does not let the property be examined (EDP
        encryption, an unknown body cipher), an OPEN gate with recovery NONE says
        so; no OPEN gate means the property is absent or zero.

        Raises:
            UnreadableFileError: A structure on the way to the property is damaged.

        """
        header = self._read_header(path)
        if header is None:
            return []
        gates: list[Gate] = []
        if header.crypt_method != _CRYPT_NONE:
            gates.append(self._mail_body_gate(header))
        open_gate = self._open_gate(self._lookup_password(path, header))
        if open_gate is not None:
            gates.append(open_gate)
        logger.debug("gates: %d gates, crypt=0x%02x, layout=%s", len(gates), header.crypt_method, header.profile.name)
        return gates

    @override
    def extract(self, path: Path) -> list[ExtractedHash]:
        """Return an empty list -- the PST advisory CRC-32 is not a crackable hash.

        The 32-bit CRC verifier is recovered instantly by the COLLIDE/STRIP paths
        (``opt advanced collide`` / ``opt advanced bypass``), not by GPU cracking.
        The gate is surfaced by :meth:`gates`; no hash line is emitted.
        """
        _ = path
        return []

    @override
    def bypass(self, path: Path, out: Path, *, remove_signatures: bool = False) -> int:
        r"""Write a copy of ``path`` to ``out`` with the open password stripped.

        Locates ``PidTagPstPassword`` in the message-store property context, zeros
        the DWORD, rewrites the checksum of the block that holds it, and writes
        the result to ``out`` -- the store then opens with no prompt. Nothing else
        changes: the header is not edited, and a store is only rewritten when its
        header and every structure on the way to the property pass their
        checksums, so the copy is valid throughout. The input is read-only and
        never touched. ``remove_signatures`` is accepted for interface parity but
        ignored -- a PST carries no digital-signature gate.

        Returns:
            1 when a password was removed. 0 when the store has no password (the
            property is absent or already zero); ``out`` is then a byte-identical
            copy.

        Raises:
            ValueError: ``out`` is ``path``, or ``path`` is not a PST/OST file.
            HandlerNotImplementedError: A password may be present but cannot be
                removed: the store is EDP-encrypted or uses an unknown cipher, or
                the block holding the property is stored compressed.
            UnreadableFileError: A structure on the way to the property is damaged
                or fails its checksum, or a password is set and the header fails
                its checksum.

        """
        _ = remove_signatures  # PST/OST has no digital-signature gate
        if out == path:
            msg = "bypass output path must differ from the input path"
            raise ValueError(msg)
        header = self._require_header(path)
        lookup = self._lookup_password(path, header, verify_checksums=True)
        if lookup.unsupported:
            operation = f"PST password strip ({lookup.unsupported})"
            raise HandlerNotImplementedError(operation, self.container.value)
        location = lookup.location
        if location is None or location.crc_value == 0:
            logger.debug("bypass: no open password is set, copying %s unchanged", path)
            shutil.copyfile(path, out)
            return 0
        if location.compressed:
            operation = f"PST password strip (the message-store block 0x{location.ref.bid:x} is stored zlib-compressed, and rewriting compressed blocks)"
            raise HandlerNotImplementedError(operation, self.container.value)
        logger.debug("bypass: zeroing PidTagPstPassword in block 0x%x (was CRC=0x%08x)", location.ref.bid, location.crc_value)
        self._require_sound_header(header)
        buffer = bytearray(path.read_bytes())
        self._zero_password(buffer, location, header.crypt_method)
        out.write_bytes(buffer)
        logger.debug("bypass: wrote %d bytes to %s", len(buffer), out)
        return 1

    def decode_body(self, path: Path, out: Path) -> None:
        """Write a plaintext-cipher copy of ``path`` with the keyless body decoded.

        Decodes every external (non-internal) data block through the NDB body
        cipher ([MS-PST] Sections 5.1-5.2), recomputes each decoded block's trailer
        ``dwCRC`` over the now-plaintext bytes ([MS-PST] Section 2.2.2.8), sets
        ``bCryptMethod`` to ``NDB_CRYPT_NONE`` and recomputes the header checksums
        that cover that byte. Before anything is written, the cipher is confirmed
        on the message store (it has to decode to a heap), and every block BTree
        page and every block to be decoded is checked against its trailer and its
        checksum; a store that fails any of these is not rewritten. The input is
        read-only and never touched.

        This is a DECODE operation, not a password decrypt -- the body cipher takes
        no key.

        Raises:
            ValueError: ``out`` is ``path``, or ``path`` is not a PST/OST file.
            HandlerNotImplementedError: There is nothing to decode (already
                ``NDB_CRYPT_NONE``), the body is genuine cryptography
                (``NDB_CRYPT_EDPCRYPTED``) or an unknown cipher, or the store
                holds zlib-compressed data blocks, which are not rewritten.
            UnreadableFileError: The header fails its checksum, the message store
                does not decode under the header's cipher, or a BTree page or a
                block is damaged or fails its checksum.

        """
        if out == path:
            msg = "decode output path must differ from the input path"
            raise ValueError(msg)
        header = self._require_header(path)
        crypt = header.crypt_method
        if crypt == _CRYPT_NONE:
            operation = "PST body decode (already NDB_CRYPT_NONE; nothing to decode)"
            raise HandlerNotImplementedError(operation, self.container.value)
        if crypt not in _KEYLESS_CIPHERS:
            operation = "PST body decode (EDP/WIP or unknown cipher is not keyless-decodable)"
            raise HandlerNotImplementedError(operation, self.container.value)
        self._require_sound_header(header)
        # The message store must decode to a heap under this cipher: a header whose
        # bCryptMethod is wrong would otherwise turn every block into noise.
        self._lookup_password(path, header, verify_checksums=True)
        blocks = self._encoded_blocks(path, header)
        compressed = sum(1 for ref, trailer in blocks if trailer.inflated_size != ref.cb)
        if compressed:
            operation = f"PST body decode ({compressed} of {len(blocks)} data blocks are stored zlib-compressed, and rewriting compressed blocks)"
            raise HandlerNotImplementedError(operation, self.container.value)
        if not blocks:
            operation = "PST body decode (no external data blocks found to decode)"
            raise HandlerNotImplementedError(operation, self.container.value)
        buffer = bytearray(path.read_bytes())
        for ref, trailer in blocks:
            stored = bytes(buffer[ref.ib : ref.ib + ref.cb])
            _check_block_crc(stored, ref, trailer)
            decoded = _decode_body(stored, crypt, ref.bid & _NID_MASK)
            buffer[ref.ib : ref.ib + ref.cb] = decoded
            struct.pack_into("<I", buffer, trailer.crc_ib, pst.pst_crc32(decoded))
        buffer[header.profile.crypt_offset] = _CRYPT_NONE
        _refresh_header_checksums(buffer, header.profile)
        out.write_bytes(buffer)
        logger.debug("decode_body: decoded %d blocks (%s layout), set bCryptMethod=0x00, wrote %d bytes to %s", len(blocks), header.profile.name, len(buffer), out)

    @override
    def decrypt(self, path: Path, out: Path, password: str) -> None:
        """Reject decryption -- a PST has no document-open encryption to undo.

        The body cipher is keyless (recover it with a reader, not a password) and
        the open password guards nothing, so there is no password-keyed ciphertext
        to decrypt. This raises instead of pretending to.
        """
        _ = (path, out, password)
        operation = "PST files have no document-open encryption — the CRC-32 password is advisory only"
        raise HandlerNotImplementedError(operation, self.container.value)

    # --- Internal helpers -------------------------------------------------

    def _read_header(self, path: Path) -> _NdbHeader | None:
        """Read and parse the NDB header.

        Returns None when the file cannot be opened or does not start with the
        ``!BDN`` magic. A file that does start with it but cannot be parsed raises
        :class:`~office_password_toolkit.errors.UnreadableFileError`.
        """
        try:
            handle = path.open("rb")
        except OSError:
            return None
        with handle:
            try:
                return _open_header(handle)
            except OSError as exc:
                raise _unreadable(str(exc)) from exc

    def _require_header(self, path: Path) -> _NdbHeader:
        """Return the parsed header, or raise ``ValueError`` when ``path`` is not a store."""
        header = self._read_header(path)
        if header is None:
            msg = "not a PST/OST file (missing !BDN header)"
            raise ValueError(msg)
        return header

    def _require_sound_header(self, header: _NdbHeader) -> None:
        """Refuse to rewrite a store whose header does not pass its own checksums.

        A header in that state has fields that cannot be trusted, and a copy with
        recomputed checksums would present them as sound.
        """
        if not header.checksums_match:
            reason = "the header fails its checksum (dwCRCPartial / dwCRCFull), so the store is not rewritten; a repair tool such as scanpst rebuilds the header"
            raise _unreadable(reason)

    def _lookup_password(self, path: Path, header: _NdbHeader, *, verify_checksums: bool = False) -> _PasswordLookup:
        """Open the store and look for PidTagPstPassword; I/O failures count as unreadable."""
        try:
            with path.open("rb") as handle:
                return _locate_password(_NdbReader(handle, header, verify_checksums=verify_checksums))
        except (OSError, struct.error) as exc:
            raise _unreadable(str(exc)) from exc

    def _encoded_blocks(self, path: Path, header: _NdbHeader) -> list[tuple[_BlockRef, _BlockTrailer]]:
        """Return every non-empty external block with its checked trailer.

        Internal blocks (BID ``i``-bit set: XBLOCK/XXBLOCK/SLBLOCK/SIBLOCK) hold
        metadata and are never body-encoded ([MS-PST] Section 4.1). Two entries
        that claim the same file offset would be decoded twice, so that is
        rejected here.
        """
        blocks: list[tuple[_BlockRef, _BlockTrailer]] = []
        offsets: set[int] = set()
        try:
            with path.open("rb") as handle:
                reader = _NdbReader(handle, header, verify_checksums=True)
                for ref in reader.block_refs():
                    if ref.bid & _BID_INTERNAL_MASK or ref.cb == 0:
                        continue
                    if ref.ib in offsets:
                        reason = f"two block BTree entries point at offset 0x{ref.ib:x}"
                        raise _unreadable(reason)
                    offsets.add(ref.ib)
                    blocks.append((ref, reader.trailer(ref)))
        except OSError as exc:
            raise _unreadable(str(exc)) from exc
        return blocks

    def _mail_body_gate(self, header: _NdbHeader) -> Gate:
        """Build the MAIL_BODY gate from the header's ``bCryptMethod``.

        DECODE for the keyless permute/cyclic ciphers; NONE for EDP, which is real
        off-file encryption, and for a value [MS-PST] does not define.
        """
        crypt_method = header.crypt_method
        cipher_name = _CRYPT_NAMES.get(crypt_method, f"unknown (0x{crypt_method:02X})")
        recovery = RecoveryClass.DECODE if crypt_method in _KEYLESS_CIPHERS else RecoveryClass.NONE
        return Gate(
            gate=GateType.MAIL_BODY,
            recovery=recovery,
            where=f"NDB header bCryptMethod (offset 0x{header.profile.crypt_offset:04X})",
            note=f"keyless body cipher: {cipher_name}",
        )

    def _open_gate(self, lookup: _PasswordLookup) -> Gate | None:
        """Turn a password lookup into the OPEN gate, or None when no password is set."""
        where = "PidTagPstPassword (0x67FF0003) on NID_MESSAGE_STORE (0x0021)"
        if lookup.unsupported:
            return Gate(gate=GateType.OPEN, recovery=RecoveryClass.NONE, where=where, note=f"open password could not be examined: {lookup.unsupported}")
        if lookup.crc == 0:
            return None
        return Gate(
            gate=GateType.OPEN,
            recovery=RecoveryClass.STRIP,
            where=where,
            note=f"advisory CRC-32 open password (0x{lookup.crc:08x}); guards nothing -- zero it to open with no prompt",
        )

    def _zero_password(self, buffer: bytearray, location: _PasswordLocation, crypt_method: int) -> None:
        """Zero the password DWORD in ``buffer`` and repair the block-trailer CRC.

        Decodes the block that holds the property record, clears the 4-byte value,
        re-encodes the whole block and rewrites the trailer ``dwCRC`` ([MS-PST]
        Section 2.2.2.8) over the re-encoded bytes.
        """
        start = location.ref.ib
        end = start + location.ref.cb
        key = location.ref.bid & _NID_MASK
        decoded = bytearray(_decode_body(bytes(buffer[start:end]), crypt_method, key))
        decoded[location.value_offset : location.value_offset + _PC_VALUE_LEN] = bytes(_PC_VALUE_LEN)
        encoded = _encode_body(bytes(decoded), crypt_method, key)
        buffer[start:end] = encoded
        struct.pack_into("<I", buffer, location.crc_ib, pst.pst_crc32(encoded))
