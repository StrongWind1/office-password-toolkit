# SPDX-License-Identifier: Apache-2.0
"""Read a compound file into a tree and write a tree back as a new file ([MS-CFB]).

``olefile`` can overwrite a stream only at its existing size. Adding a stream,
removing one or changing a size needs a new container, which is what decrypting a
legacy document with encrypted properties requires: the ``encryption`` stream goes
away and the two property-set streams it carried come back. This module covers
that one need:

* :func:`read_tree` loads every storage and stream of a compound file, with the
  CLSID, state bits and timestamps of each directory entry.
* :func:`write_tree` writes such a tree as a version 3 compound file (512-byte
  sectors, 64-byte mini sectors, 4096-byte mini-stream cutoff), including the
  DIFAT chain a file above roughly 7 MB needs.

Import rules: this module imports only the standard library and ``olefile``.
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Final

import olefile

if TYPE_CHECKING:
    from pathlib import Path

# --- [MS-CFB] Section 2.2 header and Section 2.6 directory constants -------------
_SIGNATURE: Final = bytes.fromhex("d0cf11e0a1b11ae1")
_MINOR_VERSION: Final = 0x003E
_MAJOR_VERSION: Final = 3
_BYTE_ORDER: Final = 0xFFFE
_SECTOR_SHIFT: Final = 9
_MINI_SECTOR_SHIFT: Final = 6
_SECTOR_SIZE: Final = 1 << _SECTOR_SHIFT
_MINI_SECTOR_SIZE: Final = 1 << _MINI_SECTOR_SHIFT
_MINI_STREAM_CUTOFF: Final = 4096  # streams below this size live in the mini stream
_HEADER_DIFAT_SLOTS: Final = 109  # FAT sector numbers stored in the header itself
_IDS_PER_SECTOR: Final = _SECTOR_SIZE // 4  # FAT / mini FAT entries per sector
_DIFAT_IDS_PER_SECTOR: Final = _IDS_PER_SECTOR - 1  # the last slot chains to the next DIFAT sector
_DIR_ENTRY_SIZE: Final = 128
_DIR_ENTRIES_PER_SECTOR: Final = _SECTOR_SIZE // _DIR_ENTRY_SIZE

_FREESECT: Final = 0xFFFFFFFF
_ENDOFCHAIN: Final = 0xFFFFFFFE
_FATSECT: Final = 0xFFFFFFFD
_DIFSECT: Final = 0xFFFFFFFC
_NOSTREAM: Final = 0xFFFFFFFF

_TYPE_UNALLOCATED: Final = 0
_TYPE_STORAGE: Final = 1
_TYPE_STREAM: Final = 2
_TYPE_ROOT: Final = 5
_COLOR_RED: Final = 0
_COLOR_BLACK: Final = 1
_MAX_NAME_UNITS: Final = 31  # UTF-16 code units, not counting the terminating NUL
_NAME_FIELD_SIZE: Final = 64
_ROOT_NAME: Final = "Root Entry"
_CLSID_SIZE: Final = 16


@dataclass
class CompoundNode:
    """One storage or stream of a compound file.

    ``data`` is ``None`` for a storage and the stream bytes otherwise. ``clsid`` is
    the raw 16-byte value of the directory entry; ``created`` and ``modified`` are
    FILETIME values.
    """

    name: str
    data: bytes | None = None
    children: list[CompoundNode] = field(default_factory=list)
    clsid: bytes = bytes(_CLSID_SIZE)
    state_bits: int = 0
    created: int = 0
    modified: int = 0

    @property
    def is_storage(self) -> bool:
        """Whether this node is a storage (it can hold children)."""
        return self.data is None

    def child(self, name: str) -> CompoundNode | None:
        """Return the direct child called ``name`` (compared without case), or ``None``."""
        wanted = name.upper()
        return next((node for node in self.children if node.name.upper() == wanted), None)

    def remove(self, name: str) -> None:
        """Drop the direct child called ``name``, if there is one."""
        wanted = name.upper()
        self.children = [node for node in self.children if node.name.upper() != wanted]

    def put_stream(self, name: str, data: bytes) -> None:
        """Set the content of the child stream ``name``, creating it when absent."""
        existing = self.child(name)
        if existing is None:
            self.children.append(CompoundNode(name=name, data=data))
        else:
            existing.data = data
            existing.children = []


# --- Reading ---------------------------------------------------------------------


def _clsid_bytes(text: str) -> bytes:
    """Turn the CLSID string ``olefile`` reports back into its 16 on-disk bytes."""
    return uuid.UUID(text).bytes_le if text else bytes(_CLSID_SIZE)


def _node_from_entry(ole: olefile.OleFileIO, entry: olefile.olefile.OleDirectoryEntry, path: list[str]) -> CompoundNode:
    """Build the node for one directory entry and, for a storage, for everything below it."""
    node = CompoundNode(name=entry.name, clsid=_clsid_bytes(entry.clsid), state_bits=entry.dwUserFlags, created=entry.createTime, modified=entry.modifyTime)
    if entry.entry_type == _TYPE_STREAM:
        with ole.openstream(path) as stream:
            node.data = bytes(stream.read())
        return node
    node.children = [_node_from_entry(ole, kid, [*path, kid.name]) for kid in entry.kids]
    return node


def read_tree(source: Path | bytes) -> CompoundNode:
    """Load a compound file (a path, or its bytes) into a :class:`CompoundNode` tree.

    The returned node is the root storage. ``olefile`` errors (``OSError`` and
    friends) propagate to the caller unchanged.
    """
    with olefile.OleFileIO(source if isinstance(source, bytes) else str(source)) as ole:
        root = ole.root
        node = CompoundNode(name=_ROOT_NAME, clsid=_clsid_bytes(root.clsid), state_bits=root.dwUserFlags, created=root.createTime, modified=root.modifyTime)
        node.children = [_node_from_entry(ole, kid, [kid.name]) for kid in root.kids]
        return node


# --- Writing ---------------------------------------------------------------------


@dataclass
class _Entry:
    """A directory entry being laid out: the node plus its tree links and location."""

    node: CompoundNode
    entry_type: int
    left: int = _NOSTREAM
    right: int = _NOSTREAM
    child: int = _NOSTREAM
    color: int = _COLOR_BLACK
    start: int = _ENDOFCHAIN
    size: int = 0


def _sort_key(entry: _Entry) -> tuple[int, str]:
    """Directory ordering of [MS-CFB] Section 2.6.4: shorter names first, then upper-cased text."""
    name = entry.node.name
    return len(name.encode("utf-16-le")), name.upper()


def _link_siblings(entries: list[_Entry], ids: list[int]) -> int:
    """Arrange sibling ids as a red-black tree and return the id of its root.

    The siblings are split at the median recursively, which leaves every leaf on
    one of the two deepest levels. Colouring only an incomplete deepest level red
    then satisfies the red-black rules: no red node has a red parent, and every
    path to a missing child crosses the same number of black nodes.
    """
    ordered = sorted(ids, key=lambda index: _sort_key(entries[index]))
    depth = max(len(ordered).bit_length() - 1, 0)
    incomplete = len(ordered) != (1 << (depth + 1)) - 1

    def build(low: int, high: int, level: int) -> int:
        if low > high:
            return _NOSTREAM
        middle = (low + high) // 2
        entry = entries[ordered[middle]]
        entry.left = build(low, middle - 1, level + 1)
        entry.right = build(middle + 1, high, level + 1)
        entry.color = _COLOR_RED if incomplete and level == depth else _COLOR_BLACK
        return ordered[middle]

    return build(0, len(ordered) - 1, 0)


def _flatten(root: CompoundNode) -> list[_Entry]:
    """Number every node (root first) and link each storage's children into a tree."""
    entries = [_Entry(node=root, entry_type=_TYPE_ROOT)]
    pending = [0]
    while pending:
        parent = pending.pop()
        ids: list[int] = []
        for node in entries[parent].node.children:
            if len(node.name.encode("utf-16-le")) > _MAX_NAME_UNITS * 2:
                msg = f"compound file entry name {node.name!r} is longer than 31 UTF-16 code units"
                raise ValueError(msg)
            ids.append(len(entries))
            entries.append(_Entry(node=node, entry_type=_TYPE_STORAGE if node.is_storage else _TYPE_STREAM))
            if node.is_storage:
                pending.append(ids[-1])
        if ids:
            entries[parent].child = _link_siblings(entries, ids)
    return entries


def _pad(data: bytes, unit: int) -> bytes:
    """Zero-pad ``data`` to a whole number of ``unit``-byte sectors."""
    return data + bytes(-len(data) % unit)


def _chain(table: list[int], start: int, count: int) -> None:
    """Record ``count`` consecutive sectors starting at ``start`` as one chain in ``table``."""
    for index in range(start, start + count - 1):
        table[index] = index + 1
    if count:
        table[start + count - 1] = _ENDOFCHAIN


@dataclass
class _Layout:
    """The regular sectors written so far and the FAT entries describing them."""

    sectors: bytearray = field(default_factory=bytearray)
    fat: list[int] = field(default_factory=list)

    def append(self, data: bytes) -> int:
        """Store ``data`` in new consecutive sectors and return the first sector number."""
        if not data:
            return _ENDOFCHAIN
        start = len(self.fat)
        padded = _pad(data, _SECTOR_SIZE)
        count = len(padded) // _SECTOR_SIZE
        self.fat.extend([_FREESECT] * count)
        _chain(self.fat, start, count)
        self.sectors += padded
        return start


def _place_streams(entries: list[_Entry], layout: _Layout) -> tuple[bytes, list[int]]:
    """Give every stream its location; return the mini stream and the mini FAT.

    Streams of 4096 bytes or more go straight into regular sectors. Smaller ones
    are packed into the mini stream in 64-byte mini sectors, chained by the mini FAT.
    """
    mini_stream = bytearray()
    mini_fat: list[int] = []
    for entry in entries:
        data = entry.node.data
        if data is None or not data:
            continue  # storages, and empty streams (no sectors: start stays ENDOFCHAIN, size 0)
        entry.size = len(data)
        if len(data) >= _MINI_STREAM_CUTOFF:
            entry.start = layout.append(data)
            continue
        entry.start = len(mini_fat)
        padded = _pad(data, _MINI_SECTOR_SIZE)
        count = len(padded) // _MINI_SECTOR_SIZE
        mini_fat.extend([_FREESECT] * count)
        _chain(mini_fat, entry.start, count)
        mini_stream += padded
    return bytes(mini_stream), mini_fat


def _directory_entry(entry: _Entry) -> bytes:
    """Serialise one 128-byte directory entry ([MS-CFB] Section 2.6.1)."""
    name = _ROOT_NAME if entry.entry_type == _TYPE_ROOT else entry.node.name
    raw_name = name.encode("utf-16-le") + b"\x00\x00"
    node = entry.node
    # Timestamps are zero on streams, as the format requires.
    created, modified = (0, 0) if entry.entry_type == _TYPE_STREAM else (node.created, node.modified)
    return struct.pack(
        "<64sHBBIII16sIQQIQ",
        raw_name.ljust(_NAME_FIELD_SIZE, b"\x00"),
        len(raw_name),
        entry.entry_type,
        entry.color,
        entry.left,
        entry.right,
        entry.child,
        node.clsid,
        node.state_bits,
        created,
        modified,
        entry.start,
        entry.size,
    )


def _directory(entries: list[_Entry]) -> bytes:
    """Serialise the directory, filling the last sector with unallocated entries."""
    blob = b"".join(_directory_entry(entry) for entry in entries)
    unused = struct.pack("<64sHBBIII16sIQQIQ", b"", 0, _TYPE_UNALLOCATED, _COLOR_RED, _NOSTREAM, _NOSTREAM, _NOSTREAM, bytes(_CLSID_SIZE), 0, 0, 0, 0, 0)
    return blob + unused * (-len(entries) % _DIR_ENTRIES_PER_SECTOR)


def _fat_sector_counts(data_sectors: int) -> tuple[int, int]:
    """Return ``(fat_sectors, difat_sectors)`` able to describe the whole file.

    The FAT must cover the data sectors, its own sectors and the DIFAT sectors,
    and the DIFAT sectors hold the FAT sector numbers beyond the 109 header slots,
    so the two counts are grown together until they stop changing.
    """
    fat_sectors = difat_sectors = 0
    while True:
        needed_fat = -(-(data_sectors + fat_sectors + difat_sectors) // _IDS_PER_SECTOR)
        needed_difat = -(-max(needed_fat - _HEADER_DIFAT_SLOTS, 0) // _DIFAT_IDS_PER_SECTOR)
        if (needed_fat, needed_difat) == (fat_sectors, difat_sectors):
            return fat_sectors, difat_sectors
        fat_sectors, difat_sectors = needed_fat, needed_difat


def _pack_ids(ids: list[int]) -> bytes:
    """Pack sector numbers as little-endian u32 values, padded to a whole sector with FREESECT."""
    padded = ids + [_FREESECT] * (-len(ids) % _IDS_PER_SECTOR)
    return struct.pack(f"<{len(padded)}I", *padded)


def _difat_sectors(fat_ids: list[int], first_difat: int, count: int) -> bytes:
    """Serialise the DIFAT sectors holding the FAT sector numbers beyond the header slots."""
    extra = fat_ids[_HEADER_DIFAT_SLOTS:]
    out = bytearray()
    for index in range(count):
        chunk = extra[index * _DIFAT_IDS_PER_SECTOR : (index + 1) * _DIFAT_IDS_PER_SECTOR]
        chunk += [_FREESECT] * (_DIFAT_IDS_PER_SECTOR - len(chunk))
        following = first_difat + index + 1 if index + 1 < count else _ENDOFCHAIN
        out += struct.pack(f"<{_IDS_PER_SECTOR}I", *chunk, following)
    return bytes(out)


@dataclass(frozen=True)
class _Tables:
    """Where the allocation structures start, for the header ([MS-CFB] Section 2.2)."""

    first_directory: int
    first_mini_fat: int
    mini_fat_sectors: int
    fat_ids: list[int]
    first_difat: int
    difat_sectors: int


def _header(tables: _Tables) -> bytes:
    """Serialise the 512-byte compound file header."""
    header_ids = tables.fat_ids[:_HEADER_DIFAT_SLOTS]
    header_ids += [_FREESECT] * (_HEADER_DIFAT_SLOTS - len(header_ids))
    return struct.pack(
        f"<8s16sHHHHH6sIIIIIIIII{_HEADER_DIFAT_SLOTS}I",
        _SIGNATURE,
        bytes(_CLSID_SIZE),
        _MINOR_VERSION,
        _MAJOR_VERSION,
        _BYTE_ORDER,
        _SECTOR_SHIFT,
        _MINI_SECTOR_SHIFT,
        bytes(6),
        0,  # directory sector count: must be zero in a version 3 file
        len(tables.fat_ids),
        tables.first_directory,
        0,  # transaction signature
        _MINI_STREAM_CUTOFF,
        tables.first_mini_fat,
        tables.mini_fat_sectors,
        tables.first_difat,
        tables.difat_sectors,
        *header_ids,
    )


def build_compound_file(root: CompoundNode) -> bytes:
    """Serialise the tree under ``root`` as a version 3 compound file.

    Layout, in sector order: the large streams, the mini stream, the mini FAT, the
    directory, the FAT and finally any DIFAT sectors. Every chain is contiguous.

    Raises:
        ValueError: If an entry name does not fit the 31-code-unit limit.

    """
    entries = _flatten(root)
    layout = _Layout()
    mini_stream, mini_fat = _place_streams(entries, layout)
    entries[0].start = layout.append(mini_stream)
    entries[0].size = len(mini_stream)
    first_mini_fat = layout.append(_pack_ids(mini_fat) if mini_fat else b"")
    first_directory = layout.append(_directory(entries))

    data_sectors = len(layout.fat)
    fat_count, difat_count = _fat_sector_counts(data_sectors)
    fat_ids = list(range(data_sectors, data_sectors + fat_count))
    first_difat = data_sectors + fat_count if difat_count else _ENDOFCHAIN
    fat = layout.fat + [_FATSECT] * fat_count + [_DIFSECT] * difat_count
    tables = _Tables(
        first_directory=first_directory,
        first_mini_fat=first_mini_fat,
        mini_fat_sectors=-(-len(mini_fat) // _IDS_PER_SECTOR),
        fat_ids=fat_ids,
        first_difat=first_difat,
        difat_sectors=difat_count,
    )
    return _header(tables) + bytes(layout.sectors) + _pack_ids(fat) + _difat_sectors(fat_ids, data_sectors + fat_count, difat_count)


def write_tree(root: CompoundNode, out: Path) -> None:
    """Write the tree under ``root`` to ``out`` as a new compound file."""
    out.write_bytes(build_compound_file(root))
