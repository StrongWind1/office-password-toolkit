# SPDX-License-Identifier: Apache-2.0
"""Compound File Binary writer ([MS-CFB]).

``olefile`` can overwrite a stream only at its existing size and cannot add,
rename or delete directory entries. Several repairs need exactly that: restoring
the property-set streams of a decrypted presentation, deleting a signature
stream, or storing a stream whose length changed. This module reads the whole
storage tree of an open compound file into memory (:func:`read_tree`), lets the
caller edit that tree (:class:`CfbNode`), and serialises it as a new version 3
compound file (:func:`serialize`).

The writer always emits version 3 (512-byte sectors), which every reader
accepts, whatever the sector size of the source file was. Each storage's
children are stored as the balanced red-black tree [MS-CFB] Section 2.6.4
describes, ordered by its name comparison rule.

Import rules: this module imports only from the standard library; the
``olefile`` reader is passed in by the caller.
"""

from __future__ import annotations

import itertools
import struct
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Final

import olefile

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence
    from pathlib import Path

# --- Header constants ([MS-CFB] Section 2.2) -----------------------------------
_SIGNATURE: Final = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_MINOR_VERSION: Final = 0x003E
_MAJOR_VERSION: Final = 0x0003
_BYTE_ORDER: Final = 0xFFFE
_SECTOR_SHIFT: Final = 9
_MINI_SECTOR_SHIFT: Final = 6
_SECTOR_SIZE: Final = 1 << _SECTOR_SHIFT
_MINI_SECTOR_SIZE: Final = 1 << _MINI_SECTOR_SHIFT
_MINI_STREAM_CUTOFF: Final = 0x1000  # streams shorter than this live in the mini stream
_HEADER_DIFAT_SLOTS: Final = 109  # FAT sector numbers held in the header itself
_FAT_ENTRIES_PER_SECTOR: Final = _SECTOR_SIZE // 4
_DIFAT_ENTRIES_PER_SECTOR: Final = _FAT_ENTRIES_PER_SECTOR - 1  # the last slot chains to the next DIFAT sector

# --- Sector numbers ([MS-CFB] Section 2.1) -------------------------------------
_DIFSECT: Final = 0xFFFFFFFC
_FATSECT: Final = 0xFFFFFFFD
_ENDOFCHAIN: Final = 0xFFFFFFFE
_FREESECT: Final = 0xFFFFFFFF

# --- Directory entries ([MS-CFB] Section 2.6.1) --------------------------------
_NOSTREAM: Final = 0xFFFFFFFF
_DIR_ENTRY_SIZE: Final = 128
_DIR_ENTRIES_PER_SECTOR: Final = _SECTOR_SIZE // _DIR_ENTRY_SIZE
_NAME_FIELD_SIZE: Final = 64
_MAX_NAME_UNITS: Final = 31  # 32 UTF-16 code units including the terminator
_TYPE_UNALLOCATED: Final = 0
_TYPE_STORAGE: Final = 1
_TYPE_STREAM: Final = 2
_TYPE_ROOT: Final = 5
_COLOR_RED: Final = 0
_COLOR_BLACK: Final = 1
_ROOT_NAME: Final = "Root Entry"
_NULL_CLSID: Final = bytes(16)
_ILLEGAL_NAME_CHARS: Final = frozenset("/\\:!")
_MAX_STREAM_SIZE: Final = 0x80000000  # version 3 limit ([MS-CFB] Section 2.6.1)
_BMP_LIMIT: Final = 0x10000
_SURROGATE_FIRST: Final = 0xD800
_SURROGATE_LAST: Final = 0xDFFF

_DIR_ENTRY_STRUCT: Final = struct.Struct("<64sHBBIII16sIQQIQ")
_HEADER_STRUCT: Final = struct.Struct("<8s16sHHHHH6sIIIIIIIII")


@dataclass
class CfbNode:
    """One storage or stream of a compound file, with the metadata its directory entry carries."""

    name: str
    is_storage: bool = False
    data: bytes = b""
    clsid: bytes = _NULL_CLSID
    state_bits: int = 0
    created: int = 0
    modified: int = 0
    children: list[CfbNode] = field(default_factory=list)

    def child(self, name: str) -> CfbNode | None:
        """Return the direct child called ``name`` under the [MS-CFB] name comparison, or ``None``."""
        wanted = _name_key(name)
        for node in self.children:
            if _name_key(node.name) == wanted:
                return node
        return None

    def find(self, path: Sequence[str]) -> CfbNode | None:
        """Return the descendant at ``path`` (a list of names from this node down), or ``None``."""
        node: CfbNode | None = self
        for part in path:
            if node is None:
                return None
            node = node.child(part)
        return node

    def put_stream(self, path: Sequence[str], data: bytes) -> None:
        """Create the stream at ``path``, or replace its content when it already exists.

        Raises:
            ValueError: If a parent storage on the path does not exist, or the
                path names an existing storage.

        """
        parent = self.find(path[:-1])
        if parent is None or not parent.is_storage:
            msg = f"no storage {'/'.join(path[:-1])!r} to hold stream {path[-1]!r}"
            raise ValueError(msg)
        existing = parent.child(path[-1])
        if existing is None:
            parent.children.append(CfbNode(name=path[-1], data=data))
            return
        if existing.is_storage:
            msg = f"{'/'.join(path)!r} is a storage, not a stream"
            raise ValueError(msg)
        existing.data = data

    def remove(self, path: Sequence[str]) -> bool:
        """Delete the stream or storage (with everything below it) at ``path``; report whether it existed."""
        parent = self.find(path[:-1])
        target = parent.child(path[-1]) if parent is not None else None
        if parent is None or target is None:
            return False
        parent.children.remove(target)
        return True

    def walk(self, prefix: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], CfbNode]]:
        """Yield ``(path, node)`` for every descendant, parents before their children."""
        for node in self.children:
            path = (*prefix, node.name)
            yield path, node
            yield from node.walk(path)


def _utf16_units(name: str) -> list[int]:
    """Return ``name`` as a list of UTF-16 code units."""
    raw = name.encode("utf-16-le", errors="surrogatepass")
    return [int.from_bytes(raw[i : i + 2], "little") for i in range(0, len(raw), 2)]


def _upper_unit(unit: int) -> int:
    """Uppercase one UTF-16 code unit with the simple case mapping ([MS-CFB] Section 2.6.4).

    Surrogates are never uppercased, and a character whose uppercase form is not a
    single BMP code unit keeps its own value.
    """
    if _SURROGATE_FIRST <= unit <= _SURROGATE_LAST:
        return unit
    upper = chr(unit).upper()
    if len(upper) == 1 and ord(upper) < _BMP_LIMIT:
        return ord(upper)
    return unit


def _name_key(name: str) -> tuple[int, list[int]]:
    """Sort key for sibling names: shorter names first, then uppercased code units."""
    units = _utf16_units(name)
    return len(units), [_upper_unit(unit) for unit in units]


def _clsid_bytes(text: str) -> bytes:
    """Convert the CLSID string ``olefile`` reports back to its 16 on-disk bytes."""
    if not text:
        return _NULL_CLSID
    return uuid.UUID(text).bytes_le


def read_tree(ole: olefile.OleFileIO) -> CfbNode:
    """Load every storage and stream of an open compound file into a :class:`CfbNode` tree."""
    root_entry = ole.root
    root = CfbNode(name=_ROOT_NAME, is_storage=True, clsid=_clsid_bytes(root_entry.clsid), state_bits=int(root_entry.dwUserFlags), modified=int(root_entry.modifyTime))
    root.children = _read_children(ole, root_entry, [])
    return root


def load(source: Path | bytes) -> CfbNode:
    """Read a compound file, given as a path or as its bytes, into a :class:`CfbNode` tree."""
    with olefile.OleFileIO(source if isinstance(source, bytes) else str(source)) as ole:
        return read_tree(ole)


def _read_children(ole: olefile.OleFileIO, entry: olefile.OleDirectoryEntry, path: list[str]) -> list[CfbNode]:
    """Read the children of one storage directory entry, recursing into sub-storages."""
    nodes: list[CfbNode] = []
    for kid in entry.kids:
        kid_path = [*path, str(kid.name)]
        if kid.entry_type == _TYPE_STORAGE:
            node = CfbNode(name=str(kid.name), is_storage=True, clsid=_clsid_bytes(kid.clsid), state_bits=int(kid.dwUserFlags), created=int(kid.createTime), modified=int(kid.modifyTime))
            node.children = _read_children(ole, kid, kid_path)
        else:
            with ole.openstream(kid_path) as stream:
                node = CfbNode(name=str(kid.name), data=bytes(stream.read()))
        nodes.append(node)
    return nodes


# --- Serialisation -------------------------------------------------------------


@dataclass
class _DirEntry:
    """A directory entry being laid out: the node plus its tree links and stream location."""

    node: CfbNode
    object_type: int
    color: int = _COLOR_BLACK
    left: int = _NOSTREAM
    right: int = _NOSTREAM
    child: int = _NOSTREAM
    start: int = _ENDOFCHAIN
    size: int = 0


def _check_name(name: str) -> None:
    """Reject a name a directory entry cannot hold."""
    units = _utf16_units(name)
    if not units or len(units) > _MAX_NAME_UNITS or _ILLEGAL_NAME_CHARS.intersection(name):
        msg = f"invalid compound-file entry name {name!r}"
        raise ValueError(msg)


def _flatten(root: CfbNode) -> list[_DirEntry]:
    """Assign stream IDs: the root is 0, every storage's children follow in name order."""
    entries = [_DirEntry(node=root, object_type=_TYPE_ROOT)]
    pending = [0]
    while pending:
        parent_sid = pending.pop()
        parent = entries[parent_sid].node
        ordered = sorted(parent.children, key=lambda node: _name_key(node.name))
        keys = [_name_key(node.name) for node in ordered]
        if any(first == second for first, second in itertools.pairwise(keys)):
            msg = f"storage {parent.name!r} holds two entries with the same name"
            raise ValueError(msg)
        sids: list[int] = []
        for node in ordered:
            _check_name(node.name)
            sids.append(len(entries))
            entries.append(_DirEntry(node=node, object_type=_TYPE_STORAGE if node.is_storage else _TYPE_STREAM))
            if node.is_storage:
                pending.append(sids[-1])
        entries[parent_sid].child = _link_siblings(entries, sids)
    return entries


def _link_siblings(entries: list[_DirEntry], sids: list[int]) -> int:
    """Arrange name-ordered sibling IDs as a balanced red-black tree and return its top ID.

    Splitting at the median fills every level except possibly the last. Colouring the
    nodes of an incomplete last level red and all others black then satisfies the
    red-black constraints of [MS-CFB] Section 2.6.4.
    """
    count = len(sids)
    last_level = count.bit_length() - 1
    last_level_red = count != (1 << count.bit_length()) - 1

    def build(low: int, high: int, depth: int) -> int:
        if low >= high:
            return _NOSTREAM
        middle = (low + high) // 2
        entry = entries[sids[middle]]
        entry.color = _COLOR_RED if last_level_red and depth == last_level else _COLOR_BLACK
        entry.left = build(low, middle, depth + 1)
        entry.right = build(middle + 1, high, depth + 1)
        return sids[middle]

    return build(0, count, 0)


def _sector_count(length: int, sector_size: int) -> int:
    """Number of sectors of ``sector_size`` needed to hold ``length`` bytes."""
    return (length + sector_size - 1) // sector_size


def _pad(data: bytes, sector_size: int) -> bytes:
    """Zero-pad ``data`` to a whole number of sectors."""
    return data + bytes(-len(data) % sector_size)


def _build_mini_stream(entries: list[_DirEntry]) -> tuple[bytes, list[int]]:
    """Place every short stream in the mini stream; return it with its mini FAT."""
    mini_stream = bytearray()
    mini_fat: list[int] = []
    for entry in entries:
        data = entry.node.data
        if entry.object_type != _TYPE_STREAM or not data or len(data) >= _MINI_STREAM_CUTOFF:
            continue
        first = len(mini_fat)
        count = _sector_count(len(data), _MINI_SECTOR_SIZE)
        mini_fat.extend(range(first + 1, first + count))
        mini_fat.append(_ENDOFCHAIN)
        mini_stream += _pad(data, _MINI_SECTOR_SIZE)
        entry.start = first
        entry.size = len(data)
    return bytes(mini_stream), mini_fat


@dataclass
class _Layout:
    """The sector image under construction: the FAT and the data sectors that follow the FAT."""

    first_data_sector: int
    fat: list[int]
    body: bytearray = field(default_factory=bytearray)

    def append_chain(self, data: bytes) -> int:
        """Append ``data`` as a chain of sectors and return its first sector number."""
        if not data:
            return _ENDOFCHAIN
        first = self.first_data_sector + len(self.body) // _SECTOR_SIZE
        count = _sector_count(len(data), _SECTOR_SIZE)
        for sector in range(first, first + count - 1):
            self.fat[sector] = sector + 1
        self.fat[first + count - 1] = _ENDOFCHAIN
        self.body += _pad(data, _SECTOR_SIZE)
        return first


def _fat_geometry(data_sectors: int) -> tuple[int, int]:
    """Return ``(fat_sectors, difat_sectors)`` able to map ``data_sectors`` plus themselves."""
    fat_sectors = 1
    while True:
        difat_sectors = _sector_count(max(0, fat_sectors - _HEADER_DIFAT_SLOTS) * 4, _DIFAT_ENTRIES_PER_SECTOR * 4)
        if fat_sectors * _FAT_ENTRIES_PER_SECTOR >= data_sectors + fat_sectors + difat_sectors:
            return fat_sectors, difat_sectors
        fat_sectors += 1


def _pack_directory(entries: list[_DirEntry]) -> bytes:
    """Serialise the directory entries, padding the last sector with unallocated entries."""
    out = bytearray()
    for entry in entries:
        node = entry.node
        name = (node.name + "\x00").encode("utf-16-le", errors="surrogatepass")
        is_stream = entry.object_type == _TYPE_STREAM
        out += _DIR_ENTRY_STRUCT.pack(
            name.ljust(_NAME_FIELD_SIZE, b"\x00"),
            len(name),
            entry.object_type,
            entry.color,
            entry.left,
            entry.right,
            entry.child,
            _NULL_CLSID if is_stream else node.clsid,
            0 if is_stream else node.state_bits,
            0 if is_stream or entry.object_type == _TYPE_ROOT else node.created,
            0 if is_stream else node.modified,
            0 if entry.object_type == _TYPE_STORAGE else entry.start,
            entry.size,
        )
    unallocated = _DIR_ENTRY_STRUCT.pack(b"", 0, _TYPE_UNALLOCATED, 0, _NOSTREAM, _NOSTREAM, _NOSTREAM, _NULL_CLSID, 0, 0, 0, 0, 0)
    out += unallocated * (-len(entries) % _DIR_ENTRIES_PER_SECTOR)
    return bytes(out)


def _pack_difat(fat_sectors: int, difat_sectors: int) -> tuple[bytes, bytes]:
    """Return the header DIFAT array and the DIFAT sectors listing every FAT sector."""
    numbers = list(range(fat_sectors))  # the FAT occupies the first sectors of the file
    head = numbers[:_HEADER_DIFAT_SLOTS]
    head += [_FREESECT] * (_HEADER_DIFAT_SLOTS - len(head))
    rest = numbers[_HEADER_DIFAT_SLOTS:]
    sectors = bytearray()
    for index in range(difat_sectors):
        chunk = rest[index * _DIFAT_ENTRIES_PER_SECTOR : (index + 1) * _DIFAT_ENTRIES_PER_SECTOR]
        chunk += [_FREESECT] * (_DIFAT_ENTRIES_PER_SECTOR - len(chunk))
        following = fat_sectors + index + 1 if index + 1 < difat_sectors else _ENDOFCHAIN
        sectors += struct.pack(f"<{_FAT_ENTRIES_PER_SECTOR}I", *chunk, following)
    return struct.pack(f"<{_HEADER_DIFAT_SLOTS}I", *head), bytes(sectors)


def _pack_mini_fat(mini_fat: list[int]) -> bytes:
    """Serialise the mini FAT, marking the unused tail of its last sector as free."""
    padding = -len(mini_fat) % _FAT_ENTRIES_PER_SECTOR
    numbers = [*mini_fat, *([_FREESECT] * padding)]
    return struct.pack(f"<{len(numbers)}I", *numbers)


def _place_streams(entries: list[_DirEntry], layout: _Layout) -> None:
    """Write every stream at or above the mini-stream cutoff into its own sector chain."""
    for entry in entries:
        data = entry.node.data
        if entry.object_type != _TYPE_STREAM or len(data) < _MINI_STREAM_CUTOFF:
            continue
        if len(data) > _MAX_STREAM_SIZE:
            msg = f"stream {entry.node.name!r} is too large for a version 3 compound file"
            raise ValueError(msg)
        entry.start = layout.append_chain(data)
        entry.size = len(data)


def serialize(root: CfbNode) -> bytes:
    """Write the tree under ``root`` as a version 3 compound file and return its bytes.

    The file is laid out as: header, FAT sectors, DIFAT sectors, directory, mini
    FAT, mini stream, then one sector chain per stream of 4096 bytes or more.

    Raises:
        ValueError: If a name is not storable, two siblings share a name, or a
            stream exceeds the version 3 size limit.

    """
    entries = _flatten(root)
    mini_stream, mini_fat = _build_mini_stream(entries)
    mini_fat_bytes = _pack_mini_fat(mini_fat)
    large = sum(_sector_count(len(entry.node.data), _SECTOR_SIZE) for entry in entries if entry.object_type == _TYPE_STREAM and len(entry.node.data) >= _MINI_STREAM_CUTOFF)
    data_sectors = _sector_count(len(entries), _DIR_ENTRIES_PER_SECTOR) + len(mini_fat_bytes) // _SECTOR_SIZE + _sector_count(len(mini_stream), _SECTOR_SIZE) + large
    fat_sectors, difat_sectors = _fat_geometry(data_sectors)

    fat = [_FREESECT] * (fat_sectors * _FAT_ENTRIES_PER_SECTOR)
    fat[:fat_sectors] = [_FATSECT] * fat_sectors
    fat[fat_sectors : fat_sectors + difat_sectors] = [_DIFSECT] * difat_sectors
    layout = _Layout(first_data_sector=fat_sectors + difat_sectors, fat=fat)

    # The directory's own location is fixed before it is serialised, because the
    # root entry inside it records where the mini stream starts.
    directory_start = layout.append_chain(bytes(_sector_count(len(entries), _DIR_ENTRIES_PER_SECTOR) * _SECTOR_SIZE))
    mini_fat_start = layout.append_chain(mini_fat_bytes)
    entries[0].start = layout.append_chain(mini_stream)
    entries[0].size = len(mini_stream)
    _place_streams(entries, layout)
    directory = _pack_directory(entries)
    offset = (directory_start - layout.first_data_sector) * _SECTOR_SIZE
    layout.body[offset : offset + len(directory)] = directory

    header_difat, difat_bytes = _pack_difat(fat_sectors, difat_sectors)
    header = _HEADER_STRUCT.pack(
        _SIGNATURE,
        _NULL_CLSID,
        _MINOR_VERSION,
        _MAJOR_VERSION,
        _BYTE_ORDER,
        _SECTOR_SHIFT,
        _MINI_SECTOR_SHIFT,
        bytes(6),
        0,  # number of directory sectors: must be zero in version 3
        fat_sectors,
        directory_start,
        0,  # transaction signature
        _MINI_STREAM_CUTOFF,
        mini_fat_start,
        len(mini_fat_bytes) // _SECTOR_SIZE,
        fat_sectors if difat_sectors else _ENDOFCHAIN,
        difat_sectors,
    )
    fat_bytes = struct.pack(f"<{len(fat)}I", *fat)
    return header + header_difat + fat_bytes + difat_bytes + bytes(layout.body)
