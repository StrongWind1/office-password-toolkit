"""Structure-level tests for the Outlook PST/OST and OneNote handlers.

Two independent readers live in this file and act as the oracle for everything
the handlers report or write:

* ``walk_ndb`` walks an [MS-PST] node database from the header down: header
  checksums, every BTree page (type bytes, signature, checksum, back-pointer),
  every block trailer (size, signature, checksum, BID), and the message store's
  heap and property BTree. It knows the three layouts (ANSI, Unicode, and the
  4K-page Unicode layout from the libpff format notes) from its own table.
* ``OneStore`` walks an [MS-ONESTORE] revision store: transaction log, file
  node lists, object space manifests, revision manifests, role labels and the
  encryption-key nodes.

Neither shares walking code with the handlers; ``walk_ndb`` computes checksums
through zlib and borrows only the two cipher tables from ``crypto.pst``, which
have their own tests. No third-party PST reader (libpff's ``pffexport``,
``readpst``) is among the test dependencies, so the structure walk is the only
oracle for PST output.

Real files come from ``tests/corpus`` (18 Outlook stores, 46 OneNote files).
Layouts the corpus does not contain -- ANSI, 4K pages, compressed blocks, a
message store in a data tree, a multi-level property BTree -- are written by
``NdbWriter`` from the specification and checked by ``walk_ndb`` before use.
They carry ``fAMapValid = 0`` (allocation maps invalid, to be rebuilt), because
they have no allocation pages. OneNote variants are derived from real corpus
sections by edits that keep the store valid.
"""

from __future__ import annotations

import json
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path

import olefile
import pytest
from typer.testing import CliRunner

from office_password_toolkit.cli import app as cli
from office_password_toolkit.crypto import ecma376, pst, rc4legacy
from office_password_toolkit.detect import detect
from office_password_toolkit.errors import UnreadableFileError
from office_password_toolkit.formats import outlook as outlook_module
from office_password_toolkit.formats.base import HandlerNotImplementedError
from office_password_toolkit.formats.onenote import OneNoteHandler
from office_password_toolkit.formats.outlook import OutlookHandler
from office_password_toolkit.models import GateType, HashScheme, RecoveryClass

CORPUS = Path(__file__).parent / "corpus"
PASSWORDS: dict[str, str] = json.loads((CORPUS / "passwords.json").read_text())


def corpus_id(path: Path) -> str:
    return path.relative_to(CORPUS).as_posix()


# ==========================================================================
# NDB oracle: an independent structure walk ([MS-PST] Section 2.2.2)
# ==========================================================================

PTYPE_BBT = 0x80
PTYPE_NBT = 0x81
NID_MESSAGE_STORE = 0x21
PID_PST_PASSWORD = 0x67FF


@dataclass(frozen=True)
class Layout:
    name: str
    wver: int
    ptr: int  # BID / IB width
    header: int  # header structure size
    root: int  # offset of ROOT.BREFNBT (NBT bid, NBT ib, BBT bid, BBT ib)
    crypt: int  # offset of bCryptMethod
    amap_valid: int  # offset of ROOT.fAMapValid
    page: int  # page size
    entries: int  # size of the BTPAGE entry area == offset of cEnt
    page_trailer: int
    block_trailer: int
    align: int  # block allocation unit
    hid_bits: int  # width of hidIndex


LAYOUTS = {
    "ansi": Layout("ansi", 15, 4, 512, 0xB8, 0x1CD, 0xC8, 512, 496, 500, 12, 64, 11),
    "unicode": Layout("unicode", 23, 8, 564, 0xD8, 0x201, 0xF8, 512, 488, 496, 16, 64, 11),
    "4k": Layout("4k", 36, 8, 564, 0xD8, 0x201, 0xF8, 4096, 4056, 4072, 24, 512, 14),
}


def ndb_crc(data: bytes) -> int:
    """[MS-PST] Section 5.3 CRC (seed 0, no inversion), computed through zlib."""
    return ~zlib.crc32(data, 0xFFFFFFFF) & 0xFFFFFFFF


def ndb_sig(ib: int, bid: int) -> int:
    """[MS-PST] Section 5.5 ComputeSig."""
    value = (ib ^ bid) & 0xFFFFFFFF
    return ((value >> 16) ^ (value & 0xFFFF)) & 0xFFFF


def layout_of(data: bytes) -> Layout:
    (wver,) = struct.unpack_from("<H", data, 10)
    if wver in (14, 15):
        return LAYOUTS["ansi"]
    return LAYOUTS["4k"] if wver >= 36 else LAYOUTS["unicode"]


def uint(data: bytes, offset: int, size: int) -> int:
    return int.from_bytes(data[offset : offset + size], "little")


@dataclass
class BlockInfo:
    bid: int
    ib: int
    cb: int
    inflated: int
    crc_offset: int


@dataclass
class NdbView:
    """Everything ``walk_ndb`` learned about one store."""

    data: bytes
    layout: Layout
    crypt: int
    problems: list[str] = field(default_factory=list)
    nodes: dict[int, int] = field(default_factory=dict)  # nid -> bidData
    blocks: dict[int, BlockInfo] = field(default_factory=dict)  # bid with the reserved bit cleared -> block
    page_offsets: dict[int, list[int]] = field(default_factory=dict)  # ptype -> offsets of its pages
    root_fanout: dict[int, int] = field(default_factory=dict)  # ptype -> entries in the root page
    depth: dict[int, int] = field(default_factory=dict)  # ptype -> cLevel of the root page

    def stored(self, bid: int) -> bytes:
        block = self.blocks[bid & ~1]
        return self.data[block.ib : block.ib + block.cb]

    def plain(self, bid: int) -> bytes:
        """Logical content of a block: inflated when compressed, decoded when external."""
        block = self.blocks[bid & ~1]
        raw = self.stored(bid)
        if block.inflated != block.cb:
            raw = zlib.decompress(raw)
            assert len(raw) == block.inflated
        if block.bid & 2:
            return raw
        if self.crypt == 1:
            return pst.permute_decode(raw)
        if self.crypt == 2:
            return pst.cyclic_decode(raw, block.bid & 0xFFFFFFFF)
        return raw

    def data_blocks(self, bid: int) -> list[int]:
        """BIDs of the data blocks under ``bid`` (itself, or the leaves of its XBLOCK / XXBLOCK)."""
        if not bid & 2:
            return [bid]
        tree = self.plain(bid)
        btype, level, count = struct.unpack_from("<BBH", tree, 0)
        assert btype == 1
        assert level in (1, 2)
        ptr = self.layout.ptr
        children = [uint(tree, 8 + index * ptr, ptr) for index in range(count)]
        if level == 1:
            return children
        return [leaf for child in children for leaf in self.data_blocks(child)]

    def heap_span(self, heap: list[bytes], hid: int) -> tuple[int, int, int]:
        """(heap block index, start, end) of the allocation an HID names."""
        assert hid & 0x1F == 0
        bits = self.layout.hid_bits
        index = (hid >> 5) & ((1 << bits) - 1)
        block_index = hid >> (5 + bits)
        block = heap[block_index]
        (page_map,) = struct.unpack_from("<H", block, 0)
        (count,) = struct.unpack_from("<H", block, page_map)
        assert 1 <= index <= count
        start, end = struct.unpack_from("<HH", block, page_map + 4 + 2 * (index - 1))
        return block_index, start, end

    def heap_item(self, heap: list[bytes], hid: int) -> bytes:
        block_index, start, end = self.heap_span(heap, hid)
        return heap[block_index][start:end]

    def property_sites(self) -> list[tuple[int, int, tuple[int, int, int]]]:
        """(BID of the heap block, offset of the record in it, (id, type, value)) for every property record.

        Every leaf of the property BTree is visited, whatever its index levels say
        about key ranges.
        """
        bids = self.data_blocks(self.nodes[NID_MESSAGE_STORE])
        heap = [self.plain(bid) for bid in bids]
        assert heap[0][2] == 0xEC
        assert heap[0][3] == 0xBC
        bth = self.heap_item(heap, struct.unpack_from("<I", heap[0], 4)[0])
        btype, key_len, data_len, levels, root = struct.unpack_from("<BBBBI", bth, 0)
        assert (btype, key_len, data_len) == (0xB5, 2, 6)
        if root == 0:
            return []

        def leaves(hid: int, level: int) -> list[tuple[int, int, tuple[int, int, int]]]:
            block_index, start, end = self.heap_span(heap, hid)
            block = heap[block_index]
            if level == 0:
                return [(bids[block_index], pos, struct.unpack_from("<HHI", block, pos)) for pos in range(start, end, 8)]
            return [leaf for pos in range(start, end, 6) for leaf in leaves(struct.unpack_from("<I", block, pos + 2)[0], level - 1)]

        return leaves(root, levels)

    def property_records(self) -> list[tuple[int, int, int]]:
        """Every (id, type, value) record of the message store's property context."""
        return [record for _, _, record in self.property_sites()]

    def password_site(self) -> tuple[BlockInfo, int] | None:
        """The block that holds the PidTagPstPassword record and the offset of its 4-byte value there."""
        for bid, pos, (prop_id, prop_type, _) in self.property_sites():
            if prop_id == PID_PST_PASSWORD:
                assert prop_type == 0x0003
                return self.blocks[bid & ~1], pos + 4
        return None

    def password(self) -> int | None:
        """The stored PidTagPstPassword value, or None when the property is absent."""
        for prop_id, _, value in self.property_records():
            if prop_id == PID_PST_PASSWORD:
                return value
        return None


def _walk_page(view: NdbView, bid: int, ib: int, ptype: int, level: int | None) -> list[bytes]:
    layout = view.layout
    data = view.data
    page = data[ib : ib + layout.page]
    where = f"page 0x{ib:x}"
    if len(page) != layout.page:
        view.problems.append(f"{where}: runs past the end of the file")
        return []
    view.page_offsets.setdefault(ptype, []).append(ib)
    trailer = layout.page_trailer
    found_type, repeat, signature = struct.unpack_from("<BBH", page, trailer)
    if layout.ptr == 4:
        found_bid, crc = struct.unpack_from("<II", page, trailer + 4)
    else:
        crc, found_bid = struct.unpack_from("<IQ", page, trailer + 4)
    if layout.page == 4096:
        count, maximum, entry_size, found_level = struct.unpack_from("<HHBB", page, layout.entries)
    else:
        count, maximum, entry_size, found_level = struct.unpack_from("<BBBB", page, layout.entries)
    if (found_type, repeat) != (ptype, ptype):
        view.problems.append(f"{where}: ptype 0x{found_type:02x}/0x{repeat:02x}, expected 0x{ptype:02x}")
        return []
    if crc != ndb_crc(page[:trailer]):
        view.problems.append(f"{where}: bad dwCRC")
    if signature != ndb_sig(ib, found_bid):
        view.problems.append(f"{where}: bad wSig")
    if found_bid != bid:
        view.problems.append(f"{where}: bid 0x{found_bid:x} does not match its BREF 0x{bid:x}")
    if level is None:
        view.root_fanout[ptype] = count
        view.depth[ptype] = found_level
    elif found_level != level:
        view.problems.append(f"{where}: cLevel {found_level}, expected {level}")
    if count > maximum or count * entry_size > layout.entries:
        view.problems.append(f"{where}: bad entry counters")
        return []
    entries = [page[index * entry_size : (index + 1) * entry_size] for index in range(count)]
    if found_level == 0:
        return entries
    ptr = layout.ptr
    leaves: list[bytes] = []
    for entry in entries:
        leaves += _walk_page(view, uint(entry, ptr, ptr), uint(entry, 2 * ptr, ptr), ptype, found_level - 1)
    return leaves


def _check_block(view: NdbView, bid: int, ib: int, cb: int) -> None:
    layout = view.layout
    data = view.data
    total = (cb + layout.block_trailer + layout.align - 1) // layout.align * layout.align
    start = ib + total - layout.block_trailer
    trailer = data[start : ib + total]
    where = f"block 0x{bid:x} at 0x{ib:x}"
    if len(trailer) != layout.block_trailer:
        view.problems.append(f"{where}: runs past the end of the file")
        return
    found_cb, signature = struct.unpack_from("<HH", trailer, 0)
    if layout.ptr == 4:
        found_bid, crc = struct.unpack_from("<II", trailer, 4)
        crc_offset = start + 8
    else:
        crc, found_bid = struct.unpack_from("<IQ", trailer, 4)
        crc_offset = start + 4
    inflated = struct.unpack_from("<H", trailer, 18)[0] if layout.block_trailer == 24 else cb
    if found_cb != cb:
        view.problems.append(f"{where}: trailer cb {found_cb} != {cb}")
    if found_bid != bid:
        view.problems.append(f"{where}: trailer bid 0x{found_bid:x}")
    if signature != ndb_sig(ib, bid):
        view.problems.append(f"{where}: bad wSig")
    if crc != ndb_crc(data[ib : ib + cb]):
        view.problems.append(f"{where}: bad dwCRC")
    view.blocks[bid & ~1] = BlockInfo(bid, ib, cb, inflated or cb, crc_offset)


def walk_ndb(data: bytes, layout: Layout | None = None) -> NdbView:
    """Walk a store and record every structural problem found on the way."""
    layout = layout or layout_of(data)
    view = NdbView(data=data, layout=layout, crypt=data[layout.crypt])
    if struct.unpack_from("<I", data, 4)[0] != ndb_crc(data[8:479]):
        view.problems.append("header: bad dwCRCPartial")
    if layout.ptr == 8 and struct.unpack_from("<I", data, 524)[0] != ndb_crc(data[8:524]):
        view.problems.append("header: bad dwCRCFull")
    ptr = layout.ptr
    nbt_bid, nbt_ib, bbt_bid, bbt_ib = (uint(data, layout.root + index * ptr, ptr) for index in range(4))
    for entry in _walk_page(view, nbt_bid, nbt_ib, PTYPE_NBT, None):
        view.nodes[uint(entry, 0, 4)] = uint(entry, ptr, ptr)
    for entry in _walk_page(view, bbt_bid, bbt_ib, PTYPE_BBT, None):
        _check_block(view, uint(entry, 0, ptr), uint(entry, ptr, ptr), uint(entry, 2 * ptr, 2))
    return view


def changed_offsets(before: bytes, after: bytes) -> list[int]:
    """Offsets of the bytes that differ between two equally long buffers."""
    assert len(before) == len(after)
    return [offset for offset in range(len(before)) if before[offset] != after[offset]]


def assert_only_the_password_changed(before: bytes, after: bytes) -> None:
    """A strip may touch the 4 value bytes, the 4 checksum bytes of the block holding them, and nothing else."""
    site = walk_ndb(before).password_site()
    assert site is not None
    block, value_offset = site
    assert block.inflated == block.cb, "offsets in a compressed block do not map onto file offsets"
    allowed = set(range(block.ib + value_offset, block.ib + value_offset + 4)) | set(range(block.crc_offset, block.crc_offset + 4))
    offsets = changed_offsets(before, after)
    assert set(offsets) <= allowed
    assert any(block.ib + value_offset <= offset < block.ib + value_offset + 4 for offset in offsets)


# ==========================================================================
# NDB writer: spec-built stores for layouts the corpus does not contain
# ==========================================================================


def _encode(data: bytes, crypt: int, bid: int) -> bytes:
    if crypt == 1:
        return pst.permute_decode(data, encode=True)
    if crypt == 2:
        return pst.cyclic_decode(data, bid & 0xFFFFFFFF)
    return data  # NDB_CRYPT_NONE; an "EDP" test store keeps plain bytes, which no reader may rely on


class NdbWriter:
    """Writes a node database: blocks, both BTrees and the header ([MS-PST] Section 2.2.2).

    Blocks and pages are laid out after offset 0x4800, where a real store's first
    allocation and page maps end. No allocation pages are written, and the header
    says so (``fAMapValid = 0``).
    """

    def __init__(self, layout: str = "unicode", crypt: int = 1, *, wver: int | None = None) -> None:
        self.layout = LAYOUTS[layout]
        self.crypt = crypt
        self.wver = self.layout.wver if wver is None else wver
        self.buffer = bytearray(0x4800)
        self.block_entries: list[tuple[int, bytes]] = []
        self.node_entries: list[tuple[int, bytes]] = []
        self.next_page_bid = 0x101

    def _allocate(self, size: int, align: int) -> int:
        ib = (len(self.buffer) + align - 1) // align * align
        self.buffer += bytes(ib + size - len(self.buffer))
        return ib

    def block(self, bid: int, payload: bytes, *, compress: bool = False) -> int:
        """Store one block. External blocks are body-encoded; ``compress`` wraps the result in zlib (4K only)."""
        layout = self.layout
        stored = payload if bid & 2 else _encode(payload, self.crypt, bid)
        if compress:
            assert layout.name == "4k"
            stored = zlib.compress(stored)
        cb = len(stored)
        total = (cb + layout.block_trailer + layout.align - 1) // layout.align * layout.align
        ib = self._allocate(total, layout.align)
        self.buffer[ib : ib + cb] = stored
        crc = ndb_crc(stored)
        signature = ndb_sig(ib, bid)
        ptr = layout.ptr
        if layout.name == "ansi":
            trailer = struct.pack("<HHII", cb, signature, bid, crc)
            entry = struct.pack("<IIHH", bid, ib, cb, 2)
        elif layout.name == "unicode":
            trailer = struct.pack("<HHIQ", cb, signature, crc, bid)
            entry = struct.pack("<QQHHI", bid, ib, cb, 2, 0)
        else:
            # 4K: the trailer adds {unknown(2) = 2, cbInflated(2), unknown(4)}; the leaf
            # entry is {BREF, cbStored(2), cbInflated(2), cRef(2), padding(2)}.
            trailer = struct.pack("<HHIQHHI", cb, signature, crc, bid, 2, len(payload), 0)
            entry = struct.pack("<QQHHHH", bid, ib, cb, len(payload), 2, 0)
        self.buffer[ib + total - layout.block_trailer : ib + total] = trailer
        assert len(entry) == (12 if ptr == 4 else 24)
        self.block_entries.append((bid, entry))
        return ib

    def node(self, nid: int, bid_data: int, bid_sub: int = 0, parent: int = 0) -> None:
        if self.layout.ptr == 4:
            entry = struct.pack("<IIII", nid, bid_data, bid_sub, parent)
        else:
            entry = struct.pack("<QQQII", nid, bid_data, bid_sub, parent, 0)
        self.node_entries.append((nid, entry))

    def _page(self, ptype: int, level: int, entries: list[bytes]) -> tuple[int, int]:
        layout = self.layout
        bid = self.next_page_bid
        self.next_page_bid += 4
        ib = self._allocate(layout.page, layout.page)
        page = bytearray(layout.page)
        body = b"".join(entries)
        entry_size = len(entries[0])
        maximum = layout.entries // entry_size
        assert len(entries) <= maximum
        page[: len(body)] = body
        trailer = layout.page_trailer
        if layout.name == "4k":
            struct.pack_into("<HHBB", page, layout.entries, len(entries), maximum, entry_size, level)
        else:
            struct.pack_into("<BBBB", page, layout.entries, len(entries), maximum, entry_size, level)
        struct.pack_into("<BBH", page, trailer, ptype, ptype, ndb_sig(ib, bid))
        crc = ndb_crc(bytes(page[:trailer]))
        if layout.ptr == 4:
            struct.pack_into("<II", page, trailer + 4, bid, crc)
        else:
            struct.pack_into("<IQ", page, trailer + 4, crc, bid)
        self.buffer[ib : ib + layout.page] = page
        return bid, ib

    def _tree(self, ptype: int, leaves: list[tuple[int, bytes]], fanout: int | None, min_levels: int) -> tuple[int, int]:
        """Write a BTree bottom-up; return the root BREF."""
        layout = self.layout
        ptr = layout.ptr
        leaves = sorted(leaves)
        per_page = fanout or layout.entries // len(leaves[0][1])
        level = 0
        rows = [(leaves[index][0], [entry for _, entry in leaves[index : index + per_page]]) for index in range(0, len(leaves), per_page)]
        while True:
            written = [(key, *self._page(ptype, level, entries)) for key, entries in rows]
            if len(written) == 1 and level >= min_levels:
                return written[0][1], written[0][2]
            level += 1
            branch = [(key, key.to_bytes(ptr, "little") + bid.to_bytes(ptr, "little") + ib.to_bytes(ptr, "little")) for key, bid, ib in written]
            per_branch = fanout or layout.entries // (3 * ptr)
            rows = [(branch[index][0], [entry for _, entry in branch[index : index + per_branch]]) for index in range(0, len(branch), per_branch)]

    def finish(self, *, fanout: int | None = None, min_levels: int = 1) -> bytes:
        """Write both BTrees and the header ([MS-PST] Section 2.2.2.6); return the file."""
        layout = self.layout
        nbt = self._tree(PTYPE_NBT, self.node_entries, fanout, min_levels)
        bbt = self._tree(PTYPE_BBT, self.block_entries, fanout, min_levels)
        buffer = self.buffer
        buffer[0:4] = b"!BDN"
        magic_client = b"SO" if layout.name == "4k" else b"SM"
        struct.pack_into("<2sHHBB", buffer, 8, magic_client, self.wver, 19, 1, 1)
        eof = len(buffer)
        if layout.ptr == 4:
            struct.pack_into("<II", buffer, 24, 0x400, self.next_page_bid)  # bidNextB, bidNextP
            struct.pack_into("<I", buffer, 0xA8, eof)  # ROOT.ibFileEof
            struct.pack_into("<IIII", buffer, layout.root, *nbt, *bbt)
            buffer[0xCC:0x1CC] = b"\xff" * 256  # rgbFM, rgbFP
            buffer[0x1CC] = 0x80  # bSentinel
        else:
            struct.pack_into("<Q", buffer, 32, self.next_page_bid)  # bidNextP
            struct.pack_into("<Q", buffer, 0xB8, eof)  # ROOT.ibFileEof
            struct.pack_into("<QQQQ", buffer, layout.root, *nbt, *bbt)
            buffer[0x100:0x200] = b"\xff" * 256  # rgbFM, rgbFP
            buffer[0x200] = 0x80  # bSentinel
            struct.pack_into("<Q", buffer, 516, 0x400)  # bidNextB
        buffer[layout.amap_valid] = 0  # INVALID_AMAP: this file carries no allocation pages
        buffer[layout.crypt] = self.crypt
        struct.pack_into("<I", buffer, 4, ndb_crc(bytes(buffer[8:479])))
        if layout.ptr == 8:
            struct.pack_into("<I", buffer, 524, ndb_crc(bytes(buffer[8:524])))
        return bytes(buffer)


class HeapBlock:
    """One Heap-on-Node block under construction ([MS-PST] Section 2.3.1)."""

    def __init__(self, index: int, hid_bits: int) -> None:
        self.index = index
        self.hid_bits = hid_bits
        # Block 0 starts with the 12-byte HNHDR, later blocks with the 2-byte HNPAGEHDR.
        self.body = bytearray(12 if index == 0 else 2)
        self.offsets = [len(self.body)]

    def allocate(self, item: bytes) -> int:
        """Append an allocation and return its HID."""
        self.body += item
        self.offsets.append(len(self.body))
        return ((len(self.offsets) - 1) << 5) | (self.index << (5 + self.hid_bits))

    def finish(self, user_root: int = 0) -> bytes:
        body = bytearray(self.body)
        if len(body) % 2:
            body += b"\0"
        page_map = len(body)
        body += struct.pack(f"<HH{len(self.offsets)}H", len(self.offsets) - 1, 0, *self.offsets)
        struct.pack_into("<H", body, 0, page_map)
        if self.index == 0:
            struct.pack_into("<BBII", body, 2, 0xEC, 0xBC, user_root, 0)
        return bytes(body)


# The property set of a real message store (taken from protected/pst-backup-2013.pst):
# variable-size values live in their own heap allocations, Integer32 / Boolean inline.
_STORE_PROPERTIES: list[tuple[int, int, int | bytes]] = [
    (0x0E34, 0x0102, bytes(range(24))),
    (0x0E38, 0x0003, 0),
    (0x0FF9, 0x0102, bytes(range(16))),  # PidTagRecordKey
    (0x3001, 0x001F, "Personal Folders".encode("utf-16-le")),  # PidTagDisplayName
    (0x35DF, 0x0003, 0x89),  # PidTagValidFolderMask
    (0x35E0, 0x0102, bytes(24)),
    (0x35E3, 0x0102, bytes(24)),
    (0x35E7, 0x0102, bytes(24)),
    (0x6633, 0x000B, 1),
    (0x66FA, 0x0003, 0x000E0011),
    (0x66FC, 0x0003, 0x00025B34),
]


def build_property_context(password_crc: int | None, hid_bits: int, *, bth_levels: int = 0, spread: bool = False) -> list[bytes]:
    """Build the heap block(s) of a message-store property context ([MS-PST] Sections 2.3.2-2.3.3).

    ``password_crc`` None leaves PidTagPstPassword out. ``bth_levels`` adds index
    levels to the property BTree (two records per leaf, two children per index
    record array). ``spread`` puts the leaf records in a second heap block, which
    makes the node's data a data tree.
    """
    first = HeapBlock(0, hid_bits)
    leaf_home = HeapBlock(1, hid_bits) if spread else first
    header_hid = first.allocate(bytes(8))  # BTHHEADER, filled in below
    properties = list(_STORE_PROPERTIES)
    if password_crc is not None:
        properties.append((PID_PST_PASSWORD, 0x0003, password_crc))
    records: list[tuple[int, bytes]] = []
    for prop_id, prop_type, value in sorted(properties):
        stored = first.allocate(value) if isinstance(value, bytes) else value
        records.append((prop_id, struct.pack("<HHI", prop_id, prop_type, stored)))
    per_leaf = 2 if bth_levels else len(records)
    level = [(records[index][0], leaf_home.allocate(b"".join(record for _, record in records[index : index + per_leaf]))) for index in range(0, len(records), per_leaf)]
    if bth_levels:
        # The smallest branching factor that folds the leaves into one root in exactly bth_levels steps.
        branch = next(width for width in range(2, len(level) + 1) if width**bth_levels >= len(level))
        for _ in range(bth_levels):
            level = [(level[index][0], first.allocate(b"".join(struct.pack("<HI", key, hid) for key, hid in level[index : index + branch]))) for index in range(0, len(level), branch)]
    assert len(level) == 1
    start = first.offsets[0]
    first.body[start : start + 8] = struct.pack("<BBBBI", 0xB5, 2, 6, bth_levels, level[0][1])
    blocks = [first.finish(user_root=header_hid)]
    if spread:
        blocks.append(leaf_home.finish())
    return blocks


@dataclass(frozen=True)
class StoreSpec:
    layout: str = "unicode"
    crypt: int = 1
    password: bytes | None = b"Pass123"  # None: no PidTagPstPassword property; b"": property present with value 0
    bth_levels: int = 0
    spread: bool = False  # message store heap in two blocks under an XBLOCK
    two_level_tree: bool = False  # ... under an XXBLOCK
    extra_blocks: int = 6
    compress: bool = False  # 4K: store every block zlib-compressed
    fanout: int | None = None
    wver: int | None = None


def build_store(spec: StoreSpec = StoreSpec()) -> bytes:
    """Write a complete store with a message store, a second node and filler data blocks."""
    writer = NdbWriter(spec.layout, spec.crypt, wver=spec.wver)
    ptr = writer.layout.ptr
    crc = None if spec.password is None else pst.password_crc(spec.password) if spec.password else 0
    heap = build_property_context(crc, writer.layout.hid_bits, bth_levels=spec.bth_levels, spread=spec.spread or spec.two_level_tree)
    bid = 0x10
    heap_bids: list[int] = []
    for block in heap:
        writer.block(bid, block, compress=spec.compress)
        heap_bids.append(bid)
        bid += 4
    store_bid = heap_bids[0]
    if len(heap_bids) > 1:
        total = sum(len(block) for block in heap)
        store_bid = 0x12
        writer.block(store_bid, struct.pack("<BBHI", 1, 1, len(heap_bids), total) + b"".join(child.to_bytes(ptr, "little") for child in heap_bids), compress=spec.compress)
        if spec.two_level_tree:
            store_bid = 0x16
            writer.block(store_bid, struct.pack("<BBHI", 1, 2, 1, total) + (0x12).to_bytes(ptr, "little"), compress=spec.compress)
    writer.node(NID_MESSAGE_STORE, store_bid)
    for index in range(spec.extra_blocks):
        payload = bytes((index * 7 + offset * 13) & 0xFF for offset in range(300 + 37 * (index % 5)))
        writer.block(bid, payload, compress=spec.compress)
        writer.node(0x122 + 0x20 * index, bid, parent=0x122)
        bid += 4
    return writer.finish(fanout=spec.fanout)


def write_store(tmp_path: Path, spec: StoreSpec = StoreSpec(), name: str = "store.pst") -> Path:
    path = tmp_path / name
    data = build_store(spec)
    assert walk_ndb(data).problems == [], "the spec-built store must itself be valid"
    path.write_bytes(data)
    return path


def gate_map(path: Path) -> dict[GateType, object]:
    return {gate.gate: gate for gate in OutlookHandler().gates(path)}


PST_FILES = sorted(CORPUS.rglob("*.pst"))
PST_PASSWORD_CRC = pst.password_crc(b"Pass123")
# Split by what the stores themselves hold, as the structure walk reads it.
PST_WITH_PASSWORD = [path for path in PST_FILES if walk_ndb(path.read_bytes()).password()]
PST_WITHOUT_PASSWORD = [path for path in PST_FILES if path not in PST_WITH_PASSWORD]
# This corpus file ships with header checksums that do not match its header: the
# password CRC was written over a header field (offset 0x70, a NID counter) and the
# checksums were left alone. It is a damaged sample, not a valid one.
PST_STALE_HEADER = "protected/pst-password-2013.pst"
PST_SOUND = [path for path in PST_FILES if path.relative_to(CORPUS).as_posix() != PST_STALE_HEADER]


# ==========================================================================
# The oracle and the writer agree with real files and with each other
# ==========================================================================


def test_corpus_has_the_eighteen_real_stores() -> None:
    assert len(PST_FILES) == 18
    assert all(len(path.read_bytes()) == 271360 for path in PST_FILES)


@pytest.mark.parametrize("path", PST_FILES, ids=corpus_id)
def test_real_store_passes_the_structure_walk(path: Path) -> None:
    view = walk_ndb(path.read_bytes())
    expected = ["header: bad dwCRCPartial", "header: bad dwCRCFull"] if corpus_id(path) == PST_STALE_HEADER else []
    assert view.problems == expected
    assert view.layout.name == "unicode"
    assert NID_MESSAGE_STORE in view.nodes
    assert view.password() is not None  # every corpus store carries the property, set or zero


@pytest.mark.parametrize("layout", ["ansi", "unicode", "4k"])
@pytest.mark.parametrize("crypt", [0, 1, 2])
def test_spec_built_store_passes_the_structure_walk(layout: str, crypt: int) -> None:
    for spec in (
        StoreSpec(layout, crypt),
        StoreSpec(layout, crypt, password=None),
        StoreSpec(layout, crypt, spread=True),
        StoreSpec(layout, crypt, two_level_tree=True),
        StoreSpec(layout, crypt, bth_levels=2),
        StoreSpec(layout, crypt, extra_blocks=60, fanout=5),
    ):
        view = walk_ndb(build_store(spec))
        assert view.problems == []
        assert view.crypt == crypt
        assert view.password() == (None if spec.password is None else PST_PASSWORD_CRC)


def test_spec_built_property_btree_really_has_index_levels() -> None:
    view = walk_ndb(build_store(StoreSpec(bth_levels=2)))
    heap = [view.plain(bid) for bid in view.data_blocks(view.nodes[NID_MESSAGE_STORE])]
    bth = view.heap_item(heap, struct.unpack_from("<I", heap[0], 4)[0])
    assert bth[3] >= 2  # bIdxLevels
    assert len(view.property_records()) == 12


def test_legacy_synthetic_builder_writes_valid_stores() -> None:
    from tests.test_outlook import build_pst

    for unicode in (True, False):
        for crypt in (0, 1, 2):
            view = walk_ndb(build_pst(crypt, PST_PASSWORD_CRC, unicode=unicode))
            assert view.problems == []
            assert view.password() == PST_PASSWORD_CRC


# ==========================================================================
# passwords.json and the stores agree
# ==========================================================================


@pytest.mark.parametrize("path", [path for path in PST_FILES if corpus_id(path) in PASSWORDS], ids=corpus_id)
def test_password_listed_for_a_store_is_the_one_it_holds(path: Path) -> None:
    assert walk_ndb(path.read_bytes()).password() == pst.password_crc(PASSWORDS[corpus_id(path)].encode())


@pytest.mark.parametrize("path", PST_WITHOUT_PASSWORD, ids=corpus_id)
def test_store_with_a_zero_password_has_no_password_listed(path: Path) -> None:
    assert walk_ndb(path.read_bytes()).password() == 0
    assert corpus_id(path) not in PASSWORDS


def test_the_four_outlook_stores_hold_no_password() -> None:
    names = {f"protected/pst-Outlook-{year}.pst" for year in (2003, 2007, 2013, 2016)}
    assert names <= {corpus_id(path) for path in PST_WITHOUT_PASSWORD}


# ==========================================================================
# Reading: gates on real stores
# ==========================================================================


@pytest.mark.parametrize("path", PST_FILES, ids=corpus_id)
def test_gates_on_real_store_match_the_structure_walk(path: Path) -> None:
    view = walk_ndb(path.read_bytes())
    gates = gate_map(path)
    body = gates[GateType.MAIL_BODY]
    assert body.recovery is RecoveryClass.DECODE
    assert {1: "NDB_CRYPT_PERMUTE", 2: "NDB_CRYPT_CYCLIC"}[view.crypt] in body.note
    if view.password():
        assert gates[GateType.OPEN].recovery is RecoveryClass.STRIP
        assert f"0x{view.password():08x}" in gates[GateType.OPEN].note
    else:
        assert GateType.OPEN not in gates
    assert OutlookHandler().is_encrypted(path) is False
    assert detect(path).error is None


def test_real_corpus_covers_both_ciphers_and_both_password_states() -> None:
    views = [walk_ndb(path.read_bytes()) for path in PST_FILES]
    assert {view.crypt for view in views} == {1, 2}
    assert sum(1 for view in views if view.password() == PST_PASSWORD_CRC) == 8
    assert sum(1 for view in views if view.password() == 0) == 10


# ==========================================================================
# Decoded and stripped stores keep valid checksums
# ==========================================================================


@pytest.mark.parametrize("path", PST_SOUND, ids=corpus_id)
def test_decode_body_on_real_store_writes_a_valid_store(path: Path, tmp_path: Path) -> None:
    before = path.read_bytes()
    source = walk_ndb(before)
    out = tmp_path / "decoded.pst"

    OutlookHandler().decode_body(path, out)

    assert path.read_bytes() == before
    after = out.read_bytes()
    result = walk_ndb(after)
    # Header checksums, every page and every block trailer are valid.
    assert result.problems == []
    assert result.crypt == 0
    # Every external block now holds what an independent decode of the input gives;
    # internal blocks and everything outside the blocks' data are untouched.
    for key, block in source.blocks.items():
        assert after[block.ib : block.ib + block.cb] == source.plain(block.bid), f"block 0x{key:x}"
    assert result.password() == source.password()
    assert result.nodes == source.nodes
    gates = gate_map(out)
    # A store whose blocks are in the clear has no body-cipher gate left.
    assert GateType.MAIL_BODY not in gates
    assert (GateType.OPEN in gates) == bool(source.password())


def test_decode_body_recomputes_dwcrcfull_on_the_cited_file(tmp_path: Path) -> None:
    out = tmp_path / "decoded.pst"
    OutlookHandler().decode_body(CORPUS / "protected" / "pst-backup-2013.pst", out)
    data = out.read_bytes()
    assert data[0x201] == 0
    assert struct.unpack_from("<I", data, 0x20C)[0] == ndb_crc(data[8:524])
    assert struct.unpack_from("<I", data, 4)[0] == ndb_crc(data[8:479])


@pytest.mark.parametrize("crypt", [1, 2])
def test_decode_body_recomputes_dwcrcpartial_on_an_ansi_store(crypt: int, tmp_path: Path) -> None:
    path = write_store(tmp_path, StoreSpec("ansi", crypt))
    out = tmp_path / "decoded.pst"
    OutlookHandler().decode_body(path, out)
    data = out.read_bytes()
    assert data[0x1CD] == 0
    assert struct.unpack_from("<I", data, 4)[0] == ndb_crc(data[8:479])
    assert walk_ndb(data).problems == []


@pytest.mark.parametrize("path", PST_SOUND, ids=corpus_id)
def test_bypass_on_real_store(path: Path, tmp_path: Path) -> None:
    before = path.read_bytes()
    source = walk_ndb(before)
    out = tmp_path / "stripped.pst"

    changed = OutlookHandler().bypass(path, out)

    assert path.read_bytes() == before
    after = out.read_bytes()
    if not source.password():
        # Nothing to remove: no edit is reported and the copy is byte-identical.
        assert changed == 0
        assert after == before
        return
    assert changed == 1
    result = walk_ndb(after)
    assert result.problems == []
    assert result.password() == 0
    assert result.crypt == source.crypt
    assert_only_the_password_changed(before, after)
    assert GateType.OPEN not in gate_map(out)


@pytest.mark.parametrize("path", [path for path in PST_WITH_PASSWORD if path in PST_SOUND], ids=corpus_id)
def test_decode_then_strip_on_real_store_stays_valid(path: Path, tmp_path: Path) -> None:
    decoded = tmp_path / "decoded.pst"
    stripped = tmp_path / "stripped.pst"
    OutlookHandler().decode_body(path, decoded)
    assert OutlookHandler().bypass(decoded, stripped) == 1
    result = walk_ndb(stripped.read_bytes())
    assert result.problems == []
    assert (result.crypt, result.password()) == (0, 0)
    assert gate_map(stripped) == {}


def test_store_whose_header_fails_its_checksum_is_read_but_not_rewritten(tmp_path: Path) -> None:
    path = CORPUS / PST_STALE_HEADER
    data = path.read_bytes()
    assert walk_ndb(data).problems == ["header: bad dwCRCPartial", "header: bad dwCRCFull"]
    # What makes the header inconsistent: a NID counter holds the password CRC.
    assert struct.unpack_from("<I", data, 0x70)[0] == PST_PASSWORD_CRC

    # Reading reports what the store holds.
    gates = gate_map(path)
    assert gates[GateType.MAIL_BODY].recovery is RecoveryClass.DECODE
    assert f"0x{PST_PASSWORD_CRC:08x}" in gates[GateType.OPEN].note
    # Rewriting would have to vouch for the header with fresh checksums, so it is refused.
    out = tmp_path / "out.pst"
    with pytest.raises(UnreadableFileError, match="header fails its checksum"):
        OutlookHandler().decode_body(path, out)
    with pytest.raises(UnreadableFileError, match="header fails its checksum"):
        OutlookHandler().bypass(path, out)
    assert not out.exists()


def test_store_with_a_zero_password_and_a_failing_header_checksum_is_copied_unchanged(tmp_path: Path) -> None:
    # Nothing is edited, so nothing is vouched for: the copy is the input, byte for byte.
    source = (CORPUS / "lab" / "o2007_Outlook_Outlook.pst").read_bytes()
    path = tmp_path / "stale.pst"
    path.write_bytes(source[:4] + bytes(4) + source[8:])
    out = tmp_path / "out.pst"
    assert OutlookHandler().bypass(path, out) == 0
    assert out.read_bytes() == path.read_bytes()


# ==========================================================================
# The 4K-page layout
# ==========================================================================


def test_4k_store_reports_its_password(tmp_path: Path) -> None:
    path = write_store(tmp_path, StoreSpec("4k"), "store.ost")
    gates = gate_map(path)
    assert gates[GateType.MAIL_BODY].recovery is RecoveryClass.DECODE
    assert gates[GateType.OPEN].recovery is RecoveryClass.STRIP
    assert f"0x{PST_PASSWORD_CRC:08x}" in gates[GateType.OPEN].note
    assert OutlookHandler().is_encrypted(path) is False


@pytest.mark.parametrize("crypt", [1, 2])
def test_4k_store_bypass_and_decode_write_valid_stores(crypt: int, tmp_path: Path) -> None:
    path = write_store(tmp_path, StoreSpec("4k", crypt), "store.ost")
    source = walk_ndb(path.read_bytes())
    stripped = tmp_path / "stripped.ost"
    decoded = tmp_path / "decoded.ost"

    assert OutlookHandler().bypass(path, stripped) == 1
    OutlookHandler().decode_body(path, decoded)

    after_strip = walk_ndb(stripped.read_bytes())
    assert after_strip.problems == []
    assert after_strip.password() == 0
    assert_only_the_password_changed(path.read_bytes(), stripped.read_bytes())
    after_decode = walk_ndb(decoded.read_bytes())
    assert after_decode.problems == []
    assert after_decode.crypt == 0
    for block in source.blocks.values():
        assert after_decode.stored(block.bid) == source.plain(block.bid)


def test_4k_store_with_a_wide_block_btree_is_decoded_completely(tmp_path: Path) -> None:
    # 960 data blocks under a block BTree root with 24 children.
    path = write_store(tmp_path, StoreSpec("4k", extra_blocks=958, fanout=40), "big.ost")
    source = walk_ndb(path.read_bytes())
    assert source.root_fanout[PTYPE_BBT] == 24
    assert len(source.blocks) == 959
    out = tmp_path / "decoded.ost"

    OutlookHandler().decode_body(path, out)

    result = walk_ndb(out.read_bytes())
    assert result.problems == []
    assert result.crypt == 0
    wrong = [bid for bid, block in source.blocks.items() if result.stored(block.bid) != source.plain(block.bid)]
    assert wrong == []
    assert result.password() == PST_PASSWORD_CRC


def test_4k_compressed_message_store_is_read(tmp_path: Path) -> None:
    path = write_store(tmp_path, StoreSpec("4k", compress=True, spread=True), "compressed.ost")
    view = walk_ndb(path.read_bytes())
    assert all(block.inflated != block.cb for block in view.blocks.values() if block.cb > 64)
    gates = gate_map(path)
    assert f"0x{PST_PASSWORD_CRC:08x}" in gates[GateType.OPEN].note


def test_4k_compressed_blocks_are_refused_by_both_writers(tmp_path: Path) -> None:
    path = write_store(tmp_path, StoreSpec("4k", compress=True), "compressed.ost")
    out = tmp_path / "out.ost"
    with pytest.raises(HandlerNotImplementedError, match="zlib-compressed"):
        OutlookHandler().decode_body(path, out)
    assert not out.exists()
    with pytest.raises(HandlerNotImplementedError, match="zlib-compressed"):
        OutlookHandler().bypass(path, out)
    assert not out.exists()


def test_4k_compressed_store_without_a_password_has_nothing_to_strip(tmp_path: Path) -> None:
    path = write_store(tmp_path, StoreSpec("4k", compress=True, password=b""), "compressed.ost")
    out = tmp_path / "out.ost"
    assert OutlookHandler().bypass(path, out) == 0
    assert out.read_bytes() == path.read_bytes()


def test_page_size_is_confirmed_on_the_root_pages_not_taken_from_wver_alone(tmp_path: Path) -> None:
    # [MS-PST] defines wVer 37 for a Unicode store with ordinary 512-byte pages.
    path = tmp_path / "wip.pst"
    data = build_store(StoreSpec("unicode", wver=37))
    assert walk_ndb(data, LAYOUTS["unicode"]).problems == []
    path.write_bytes(data)
    assert f"0x{PST_PASSWORD_CRC:08x}" in gate_map(path)[GateType.OPEN].note
    out = tmp_path / "decoded.pst"
    OutlookHandler().decode_body(path, out)
    assert walk_ndb(out.read_bytes(), LAYOUTS["unicode"]).problems == []


def test_store_whose_pages_do_not_match_its_version_is_refused(tmp_path: Path) -> None:
    # 4K pages under a header that says 23 (512-byte pages): no layout fits.
    path = tmp_path / "mismatch.ost"
    path.write_bytes(build_store(StoreSpec("4k", wver=23)))
    out = tmp_path / "out.ost"
    handler = OutlookHandler()
    for call in (lambda: handler.is_encrypted(path), lambda: handler.gates(path), lambda: handler.bypass(path, out), lambda: handler.decode_body(path, out)):
        with pytest.raises(UnreadableFileError, match="page"):
            call()
    assert not out.exists()
    assert detect(path).error is not None


# ==========================================================================
# Absent / zero / found / not examinable are four different answers
# ==========================================================================


def _lookup(path: Path) -> outlook_module._PasswordLookup:
    handler = OutlookHandler()
    header = handler._read_header(path)
    assert header is not None
    return handler._lookup_password(path, header)


@pytest.mark.parametrize("layout", ["ansi", "unicode", "4k"])
def test_locate_password_tells_absent_zero_and_set_apart(layout: str, tmp_path: Path) -> None:
    absent = _lookup(write_store(tmp_path, StoreSpec(layout, password=None), "absent.pst"))
    zero = _lookup(write_store(tmp_path, StoreSpec(layout, password=b""), "zero.pst"))
    found = _lookup(write_store(tmp_path, StoreSpec(layout), "set.pst"))
    assert (absent.location, absent.unsupported, absent.crc) == (None, "", 0)
    assert zero.location is not None
    assert (zero.unsupported, zero.crc) == ("", 0)
    assert found.location is not None
    assert (found.unsupported, found.crc) == ("", PST_PASSWORD_CRC)


@pytest.mark.parametrize("crypt", [0x10, 0x07])
def test_locate_password_reports_an_undecodable_store_with_its_reason(crypt: int, tmp_path: Path) -> None:
    path = tmp_path / "edp.pst"
    path.write_bytes(build_store(StoreSpec(crypt=crypt)))
    lookup = _lookup(path)
    assert lookup.location is None
    assert ("EDP" if crypt == 0x10 else "unknown body cipher") in lookup.unsupported

    gates = gate_map(path)
    assert gates[GateType.MAIL_BODY].recovery is RecoveryClass.NONE
    assert gates[GateType.OPEN].recovery is RecoveryClass.NONE
    assert "could not be examined" in gates[GateType.OPEN].note
    out = tmp_path / "out.pst"
    with pytest.raises(HandlerNotImplementedError, match="PST password strip"):
        OutlookHandler().bypass(path, out)
    with pytest.raises(HandlerNotImplementedError):
        OutlookHandler().decode_body(path, out)
    assert not out.exists()


@pytest.mark.parametrize("path", PST_WITHOUT_PASSWORD, ids=corpus_id)
def test_bypass_on_real_store_with_zero_password_reports_no_edit(path: Path, tmp_path: Path) -> None:
    out = tmp_path / "out.pst"
    assert OutlookHandler().bypass(path, out) == 0
    assert out.read_bytes() == path.read_bytes()


@pytest.mark.parametrize(
    "source",
    [
        CORPUS / "lab" / "o2007_Outlook_Outlook.pst",  # permute, zero password
        CORPUS / "protected" / "pst-backup-2013.pst",  # permute, password set
        CORPUS / "protected" / "pst-backup-2003.pst",  # cyclic, password set
        StoreSpec("unicode", password=None),  # no password property at all
        StoreSpec("4k"),
    ],
    ids=["zero-password", "password", "cyclic-password", "no-property", "4k-password"],
)
def test_unlock_command_writes_a_valid_plain_store_in_every_password_state(source: Path | StoreSpec, tmp_path: Path) -> None:
    path = tmp_path / "mail.pst"
    path.write_bytes(build_store(source) if isinstance(source, StoreSpec) else source.read_bytes())

    result = CliRunner().invoke(cli.app, ["unlock", str(path)])

    assert result.exit_code == 0
    out = tmp_path / "mail.unlocked.pst"
    assert out.exists(), result.output
    view = walk_ndb(out.read_bytes())
    assert view.problems == []
    assert view.crypt == 0
    assert not view.password()
    assert OutlookHandler().gates(out) == []


@pytest.mark.parametrize("layout", ["ansi", "unicode", "4k"])
def test_store_without_the_password_property(layout: str, tmp_path: Path) -> None:
    path = write_store(tmp_path, StoreSpec(layout, password=None))
    assert list(gate_map(path)) == [GateType.MAIL_BODY]
    out = tmp_path / "out.pst"
    assert OutlookHandler().bypass(path, out) == 0
    assert out.read_bytes() == path.read_bytes()
    decoded = tmp_path / "decoded.pst"
    OutlookHandler().decode_body(path, decoded)
    assert walk_ndb(decoded.read_bytes()).problems == []


@pytest.mark.parametrize("layout", ["ansi", "unicode", "4k"])
@pytest.mark.parametrize(
    "shape",
    [
        {"spread": True},  # heap in two blocks under an XBLOCK, record in the second
        {"two_level_tree": True},  # ... under an XXBLOCK
        {"bth_levels": 1},
        {"bth_levels": 2},
        {"spread": True, "bth_levels": 2},
        {"extra_blocks": 200, "fanout": 6},  # three-level node and block BTrees
    ],
    ids=["xblock", "xxblock", "bth-1", "bth-2", "xblock+bth-2", "deep-btrees"],
)
@pytest.mark.parametrize("crypt", [1, 2])
def test_password_is_found_and_stripped_in_every_store_shape(layout: str, shape: dict[str, int | bool], crypt: int, tmp_path: Path) -> None:
    path = write_store(tmp_path, StoreSpec(layout, crypt, **shape))
    source = walk_ndb(path.read_bytes())
    assert source.password() == PST_PASSWORD_CRC
    assert f"0x{PST_PASSWORD_CRC:08x}" in gate_map(path)[GateType.OPEN].note

    out = tmp_path / "stripped.pst"
    assert OutlookHandler().bypass(path, out) == 1

    result = walk_ndb(out.read_bytes())
    assert result.problems == []
    assert result.password() == 0
    assert [record for record in result.property_records() if record[0] != PID_PST_PASSWORD] == [record for record in source.property_records() if record[0] != PID_PST_PASSWORD]
    assert_only_the_password_changed(path.read_bytes(), out.read_bytes())
    assert GateType.OPEN not in gate_map(out)


def test_deep_btrees_really_are_deep() -> None:
    view = walk_ndb(build_store(StoreSpec(extra_blocks=200, fanout=6)))
    # cLevel of the root page: 2 means leaf pages under two levels of branch pages.
    assert view.depth[PTYPE_BBT] >= 2
    assert view.depth[PTYPE_NBT] >= 2


# ==========================================================================
# Damaged stores are refused, and nothing is written for them
# ==========================================================================


def _corrupt(data: bytes, offset: int, replacement: bytes) -> bytes:
    return data[:offset] + replacement + data[offset + len(replacement) :]


def _bbt_leaf_entry(view: NdbView, bid: int) -> tuple[int, int]:
    """(page offset, entry offset in the page) of the block BTree leaf entry for ``bid`` in a Unicode store."""
    for ib in view.page_offsets[PTYPE_BBT]:
        page = view.data[ib : ib + 512]
        count, _, entry_size, level = struct.unpack_from("<BBBB", page, 488)
        for index in range(count if level == 0 else 0):
            if uint(page, index * entry_size, 8) == bid:
                return ib, index * entry_size
    raise AssertionError(hex(bid))


_DAMAGE = [
    "truncated-header",
    "truncated-in-the-node-btree-root",
    "unknown-version",
    "nbt-root-page-type",
    "bbt-leaf-page-type",
    "bbt-leaf-wrong-bid",
    "store-block-trailer-bid",
    "store-block-trailer-size",
    "store-block-is-not-a-heap",
    "wrong-cipher-in-a-header-with-valid-checksums",
]


def _damaged(name: str) -> bytes:
    """A real store with one structure on the way to the message store damaged."""
    real = (CORPUS / "protected" / "pst-backup-2013.pst").read_bytes()
    view = walk_ndb(real)
    store = view.blocks[view.nodes[NID_MESSAGE_STORE] & ~1]
    bbt_leaf, _ = _bbt_leaf_entry(view, store.bid)
    nbt_root = view.page_offsets[PTYPE_NBT][0]
    trailer = store.crc_offset - 4  # Unicode BLOCKTRAILER: cb(2) wSig(2) dwCRC(4) bid(8)

    def other_cipher() -> bytes:
        # bCryptMethod says cyclic, the blocks are permute-encoded, and the header checksums are right.
        data = bytearray(_corrupt(real, 0x201, b"\x02"))
        struct.pack_into("<I", data, 4, ndb_crc(bytes(data[8:479])))
        struct.pack_into("<I", data, 524, ndb_crc(bytes(data[8:524])))
        return bytes(data)

    return {
        "truncated-header": lambda: real[:300],
        "truncated-in-the-node-btree-root": lambda: real[: nbt_root + 100],
        "unknown-version": lambda: _corrupt(real, 10, struct.pack("<H", 18)),
        "nbt-root-page-type": lambda: _corrupt(real, nbt_root + 496, b"\x80\x80"),
        "bbt-leaf-page-type": lambda: _corrupt(real, bbt_leaf + 496, b"\x00\x00"),
        "bbt-leaf-wrong-bid": lambda: _corrupt(real, bbt_leaf + 504, b"\xff\xff"),
        "store-block-trailer-bid": lambda: _corrupt(real, trailer + 8, b"\xee\xee\xee\xee"),
        "store-block-trailer-size": lambda: _corrupt(real, trailer, b"\x01\x00"),
        "store-block-is-not-a-heap": lambda: _corrupt(real, store.ib, pst.permute_decode(bytes(4), encode=True)),
        "wrong-cipher-in-a-header-with-valid-checksums": other_cipher,
    }[name]()


@pytest.mark.parametrize("name", _DAMAGE)
def test_damaged_store_is_unreadable_and_never_rewritten(name: str, tmp_path: Path) -> None:
    path = tmp_path / "damaged.pst"
    path.write_bytes(_damaged(name))
    out = tmp_path / "out.pst"
    handler = OutlookHandler()
    with pytest.raises(UnreadableFileError):
        handler.gates(path)
    with pytest.raises(UnreadableFileError):
        handler.bypass(path, out)
    with pytest.raises(UnreadableFileError):
        handler.decode_body(path, out)
    assert not out.exists()


def _flip(data: bytes, offset: int) -> bytes:
    return _corrupt(data, offset, bytes([data[offset] ^ 0x40]))


def test_write_paths_refuse_a_data_block_that_fails_its_checksum(tmp_path: Path) -> None:
    # One byte of one data block (not the message store) is flipped and its checksum
    # is left as it was. The password is still readable; a decode would turn the
    # damaged block into one with a fresh, matching checksum, so it is refused.
    real = (CORPUS / "protected" / "pst-backup-2013.pst").read_bytes()
    view = walk_ndb(real)
    victim = next(block for block in view.blocks.values() if not block.bid & 2 and block.bid != view.nodes[NID_MESSAGE_STORE] and block.cb > 16)
    path = tmp_path / "bitrot.pst"
    path.write_bytes(_flip(real, victim.ib + 8))
    assert walk_ndb(path.read_bytes()).problems == [f"block 0x{victim.bid:x} at 0x{victim.ib:x}: bad dwCRC"]
    out = tmp_path / "out.pst"

    assert f"0x{PST_PASSWORD_CRC:08x}" in gate_map(path)[GateType.OPEN].note
    with pytest.raises(UnreadableFileError, match="fails its checksum"):
        OutlookHandler().decode_body(path, out)
    assert not out.exists()
    # The strip does not touch that block and still works; its output keeps the block as it was.
    assert OutlookHandler().bypass(path, out) == 1
    assert walk_ndb(out.read_bytes()).problems == [f"block 0x{victim.bid:x} at 0x{victim.ib:x}: bad dwCRC"]


def test_strip_refuses_a_message_store_block_that_fails_its_checksum(tmp_path: Path) -> None:
    real = (CORPUS / "protected" / "pst-backup-2013.pst").read_bytes()
    view = walk_ndb(real)
    block, _ = view.password_site()
    # Flip a byte in the value of another Integer32 property in the same block, so the heap still parses.
    other = next(pos for bid, pos, (prop_id, prop_type, _) in view.property_sites() if bid == block.bid and prop_type == 0x0003 and prop_id != PID_PST_PASSWORD)
    path = tmp_path / "bitrot.pst"
    path.write_bytes(_flip(real, block.ib + other + 4))
    out = tmp_path / "out.pst"

    assert GateType.OPEN in gate_map(path)  # reading reports what the structures hold
    with pytest.raises(UnreadableFileError, match="fails its checksum"):
        OutlookHandler().bypass(path, out)
    with pytest.raises(UnreadableFileError, match="fails its checksum"):
        OutlookHandler().decode_body(path, out)
    assert not out.exists()


def test_decode_refuses_a_block_btree_page_that_fails_its_checksum(tmp_path: Path) -> None:
    # A leaf page of the block BTree loses its last entry (cEnt is lowered) and keeps
    # its old checksum. Trusting the page would leave that block encoded in a store
    # that claims to be plain.
    real = (CORPUS / "protected" / "pst-backup-2013.pst").read_bytes()
    view = walk_ndb(real)
    leaf = next(ib for ib in view.page_offsets[PTYPE_BBT] if real[ib + 491] == 0 and real[ib + 488] > 2 and ib != _bbt_leaf_entry(view, view.nodes[NID_MESSAGE_STORE])[0])
    path = tmp_path / "short-page.pst"
    path.write_bytes(_corrupt(real, leaf + 488, bytes([real[leaf + 488] - 1])))
    out = tmp_path / "out.pst"

    assert GateType.OPEN in gate_map(path)
    with pytest.raises(UnreadableFileError, match="fails its checksum"):
        OutlookHandler().decode_body(path, out)
    assert not out.exists()


def test_decode_body_refuses_a_store_with_one_bad_block_reference(tmp_path: Path) -> None:
    # One block BTree entry, not the message store's, points past the end of the file,
    # on a page that is otherwise valid. Reading the password is unaffected; decoding
    # the other blocks only would leave a half-decoded store, so nothing is written.
    real = (CORPUS / "protected" / "pst-backup-2013.pst").read_bytes()
    view = walk_ndb(real)
    victim = next(block for block in view.blocks.values() if not block.bid & 2 and block.bid != view.nodes[NID_MESSAGE_STORE])
    leaf, entry = _bbt_leaf_entry(view, victim.bid)
    page = bytearray(real[leaf : leaf + 512])
    struct.pack_into("<Q", page, entry + 8, 0x7FFF0000)  # BREF.ib
    struct.pack_into("<I", page, 500, ndb_crc(bytes(page[:496])))
    path = tmp_path / "bad-ref.pst"
    path.write_bytes(_corrupt(real, leaf, bytes(page)))
    out = tmp_path / "out.pst"
    assert GateType.OPEN in gate_map(path)
    with pytest.raises(UnreadableFileError, match="past the end"):
        OutlookHandler().decode_body(path, out)
    assert not out.exists()


def test_a_file_that_is_not_a_store_is_not_reported_as_unreadable(tmp_path: Path) -> None:
    path = tmp_path / "other.bin"
    path.write_bytes(b"PK\x03\x04" + bytes(600))
    handler = OutlookHandler()
    assert handler.is_encrypted(path) is False
    assert handler.gates(path) == []
    with pytest.raises(ValueError, match="not a PST"):
        handler.bypass(path, tmp_path / "out.pst")
    with pytest.raises(ValueError, match="not a PST"):
        handler.decode_body(path, tmp_path / "out.pst")


def test_header_checksum_helpers_match_real_headers() -> None:
    header = (CORPUS / "protected" / "pst-backup-2013.pst").read_bytes()[:564]
    assert pst.header_crc_partial(header) == struct.unpack_from("<I", header, 4)[0] == ndb_crc(header[8:479])
    assert pst.header_crc_full(header) == struct.unpack_from("<I", header, 524)[0] == ndb_crc(header[8:524])


# ==========================================================================
# ONESTORE oracle: an independent revision-store walk ([MS-ONESTORE])
# ==========================================================================

ONE_FILES = sorted(path for path in CORPUS.rglob("*") if path.suffix.lower() == ".one")
TOC_FILES = sorted(CORPUS.rglob("*.onetoc2"))
ONE_PASSWORD = PASSWORDS["encrypted/onenote-section-pw-2013.one"]
# Despite its name this lab file is byte-identical to encrypted/onenote-section-pw-2016.one.
MISNAMED_ENCRYPTED = "lab/o2016__onenote_quicknotes_plain.one"

FRAGMENT_MAGIC = 0xA4567AB1F5F7F4C4
FRAGMENT_FOOTER = 0x8BC215C38233BA4B
KEY_HEADER = (0xFB6BA385DAD1A067).to_bytes(8, "little")
KEY_FOOTER = (0x2649294F8E198B3C).to_bytes(8, "little")
FILE_DATA_HEADER = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")  # {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}
FILE_DATA_FOOTER = bytes.fromhex("22a7fb71790f0b4abb13899256426b24")  # {71FBA722-0F79-4A0B-BB13-899256426B24}
NIL = 0xFFFFFFFFFFFFFFFF
STP_FORMATS = {0: (8, 1), 1: (4, 1), 2: (2, 8), 3: (4, 8)}
CB_FORMATS = {0: (4, 1), 1: (8, 1), 2: (1, 8), 3: (2, 8)}


@dataclass(frozen=True)
class Node:
    pos: int  # file offset of the FileNode
    size: int
    fnid: int
    ref: tuple[int, int] | None  # (stp, cb) of the leading FileNodeChunkReference
    formats: tuple[int, int]  # (StpFormat, CbFormat)
    body: bytes  # fnd after the reference


@dataclass
class FragmentInfo:
    stp: int
    cb: int
    used_end: int  # file offset just past the last committed node read from this fragment
    nodes_end: int  # file offset of nextFragment


@dataclass
class SpaceInfo:
    list_id: int
    fragments: list[FragmentInfo]
    revisions: dict[bytes, dict]  # rid -> {"odcs", "depends", "key": Node | None}
    labels: dict[tuple[bytes, int], bytes]


class OneStore:
    """Independent reader for the parts of a revision store that decide encryption."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.transactions = struct.unpack_from("<I", data, 96)[0]
        self.log_ref = struct.unpack_from("<QI", data, 160)
        self.root_ref = struct.unpack_from("<QI", data, 172)
        self.counts = self._committed_counts()

    def _committed_counts(self) -> dict[int, int]:
        """FileNodeListID -> committed node count, from the first cTransactionsInLog transactions."""
        counts: dict[int, int] = {}
        pending: dict[int, int] = {}
        done = 0
        stp, cb = self.log_ref
        while done < self.transactions:
            slots = (cb - 12) // 8
            for index in range(slots):
                source, value = struct.unpack_from("<II", self.data, stp + 8 * index)
                if source != 1:
                    pending[source] = value
                    continue
                counts.update(pending)
                pending = {}
                done += 1
                if done == self.transactions:
                    return counts
            stp, cb = struct.unpack_from("<QI", self.data, stp + 8 * slots)
        return counts

    def list_nodes(self, ref: tuple[int, int], *, honour_log: bool = True) -> tuple[int, list[Node], list[FragmentInfo]]:
        """(FileNodeListID, nodes, fragments) of the list that starts at ``ref``.

        With ``honour_log`` off the list is read the naive way: until a fragment
        runs out of nodes, ignoring the committed count.
        """
        data = self.data
        nodes: list[Node] = []
        fragments: list[FragmentInfo] = []
        list_id = None
        stp, cb = ref
        while True:
            magic, found_id, sequence = struct.unpack_from("<QII", data, stp)
            assert magic == FRAGMENT_MAGIC
            assert struct.unpack_from("<Q", data, stp + cb - 8)[0] == FRAGMENT_FOOTER
            assert sequence == len(fragments)
            list_id = found_id if list_id is None else list_id
            assert found_id == list_id
            limit = self.counts[list_id] if honour_log else 1 << 62
            end = stp + cb - 20
            pos = stp + 16
            terminated = False
            while end - pos >= 4 and len(nodes) < limit:
                (word,) = struct.unpack_from("<I", data, pos)
                fnid, size = word & 0x3FF, (word >> 10) & 0x1FFF
                if fnid == 0xFF:
                    terminated = True
                    break
                if not honour_log and (fnid == 0 or size < 4):
                    break
                assert size >= 4
                body = data[pos + 4 : pos + size]
                formats = ((word >> 23) & 3, (word >> 25) & 3)
                node_ref = None
                if (word >> 27) & 0xF in (1, 2):
                    stp_len, stp_scale = STP_FORMATS[formats[0]]
                    cb_len, cb_scale = CB_FORMATS[formats[1]]
                    node_ref = (uint(body, 0, stp_len) * stp_scale, uint(body, stp_len, cb_len) * cb_scale)
                    body = body[stp_len + cb_len :]
                nodes.append(Node(pos, size, fnid, node_ref, formats, body))
                pos += size
            fragments.append(FragmentInfo(stp, cb, pos, end))
            if len(nodes) >= limit or (not honour_log and not terminated):
                return list_id, nodes, fragments
            stp, cb = struct.unpack_from("<QI", data, end)
            assert stp != NIL

    def spaces(self, *, honour_log: bool = True) -> list[SpaceInfo]:
        """Revisions and role labels of every object space's last revision manifest list."""
        spaces: list[SpaceInfo] = []
        _, root, _ = self.list_nodes(self.root_ref, honour_log=honour_log)
        for space in root:
            if space.fnid != 0x008:
                continue
            _, manifest, _ = self.list_nodes(space.ref, honour_log=honour_log)
            last = [node.ref for node in manifest if node.fnid == 0x010][-1]
            list_id, nodes, fragments = self.list_nodes(last, honour_log=honour_log)
            info = SpaceInfo(list_id, fragments, {}, {})
            current = None
            for node in nodes:
                if node.fnid in (0x01B, 0x01E, 0x01F):
                    rid = node.body[:20]
                    role, odcs = struct.unpack_from("<IH", node.body, 48 if node.fnid == 0x01B else 40)
                    context = node.body[46:66] if node.fnid == 0x01F else bytes(20)
                    current = info.revisions[rid] = {"odcs": odcs, "depends": node.body[20:40], "key": None}
                    info.labels[context, role] = rid
                elif node.fnid == 0x01C:
                    current = None
                elif node.fnid == 0x05C:
                    info.labels[bytes(20), struct.unpack_from("<I", node.body, 20)[0]] = node.body[:20]
                elif node.fnid == 0x05D:
                    info.labels[node.body[24:44], struct.unpack_from("<I", node.body, 20)[0]] = node.body[:20]
                elif node.fnid == 0x07C and current is not None and current["key"] is None:
                    current["key"] = node
            spaces.append(info)
        return spaces

    def key_nodes(self) -> list[Node]:
        """Every ObjectDataEncryptionKeyV2FNDX node of every revision manifest."""
        return [revision["key"] for space in self.spaces() for revision in space.revisions.values() if revision["key"] is not None]

    def encryption_info(self, node: Node) -> bytes:
        """The EncryptionInfo inside the chunk a key node references."""
        stp, cb = node.ref
        chunk = self.data[stp : stp + cb]
        assert chunk.startswith(KEY_HEADER)
        kind, length, offset, size = struct.unpack_from("<IIII", chunk, 8)
        assert kind == 3
        assert chunk[8 + length : 16 + length] == KEY_FOOTER
        assert cb - (16 + length) < 8  # only alignment padding follows the footer
        return chunk[8 + offset : 8 + offset + size]

    def current_encryption(self, *, honour_log: bool = True) -> tuple[bool, list[bytes]]:
        """(encrypted, distinct EncryptionInfo blobs) judged on the labelled revisions only."""
        encrypted = False
        blobs: list[bytes] = []
        for space in self.spaces(honour_log=honour_log):
            for rid in dict.fromkeys(space.labels.values()):
                revision = space.revisions[rid]
                key = revision["key"]
                walker = revision
                while key is None and walker["depends"] in space.revisions:
                    walker = space.revisions[walker["depends"]]
                    key = walker["key"]
                if revision["odcs"] == 2 or key is not None:
                    encrypted = True
                    if key is not None and self.encryption_info(key) not in blobs:
                        blobs.append(self.encryption_info(key))
        return encrypted, blobs

    def file_data_objects(self) -> list[tuple[int, int]]:
        """(stp, cb) of every FileDataStoreObject, through the root list's file data store list."""
        _, root, _ = self.list_nodes(self.root_ref)
        objects: list[tuple[int, int]] = []
        for node in root:
            if node.fnid == 0x090:
                _, entries, _ = self.list_nodes(node.ref)
                objects += [entry.ref for entry in entries if entry.fnid == 0x094]
        return objects

    def free_chunks(self) -> list[tuple[int, int]]:
        """(stp, cb) of every chunk on the free chunk list ([MS-ONESTORE] Section 2.3.2)."""
        chunks: list[tuple[int, int]] = []
        stp, cb = struct.unpack_from("<QI", self.data, 184)
        while stp not in (0, NIL):
            for pos in range(stp + 16, stp + cb, 16):
                chunk = struct.unpack_from("<QQ", self.data, pos)
                if chunk != (0, 0):
                    chunks.append(chunk)
            stp, cb = struct.unpack_from("<QI", self.data, stp + 4)
        return chunks


def ole_stream(name: str, stream: str) -> bytes:
    ole = olefile.OleFileIO(str(CORPUS / "encrypted" / name))
    try:
        return ole.openstream(stream).read()
    finally:
        ole.close()


def rc4_encryption_info() -> bytes:
    """The RC4 CryptoAPI EncryptionInfo at the start of a real Word document's table stream."""
    table = ole_stream("rc4cryptoapi_password.doc", "1Table")
    header = rc4legacy.parse_rc4_cryptoapi_header(table)
    return table[: 12 + int(header["header_size"]) + 4 + 16 + 16 + 4 + int(header["verifier_hash_size"])]


def frame_key_data(info: bytes) -> bytes:
    """Frame an EncryptionInfo the way OneNote does: header, 16-byte preamble, data, footer, padding to 8."""
    interior = struct.pack("<IIII", 3, 16 + len(info), 16, len(info)) + info
    chunk = KEY_HEADER + interior + KEY_FOOTER
    return chunk + bytes(-len(chunk) % 8)


def with_key_data(section: bytes, chunk: bytes) -> bytes:
    """Replace the key data of a real encrypted section, in every revision manifest.

    Each ObjectDataEncryptionKeyV2FNDX node keeps its offset; its size field is
    rewritten to the new chunk's size and the rest of the old chunk is zeroed.
    """
    data = bytearray(section)
    for node in OneStore(section).key_nodes():
        stp, cb = node.ref
        assert len(chunk) <= cb
        data[stp : stp + cb] = chunk + bytes(cb - len(chunk))
        stp_len, _ = STP_FORMATS[node.formats[0]]
        cb_len, cb_scale = CB_FORMATS[node.formats[1]]
        data[node.pos + 4 + stp_len : node.pos + 4 + stp_len + cb_len] = (len(chunk) // cb_scale).to_bytes(cb_len, "little")
    return bytes(data)


def key_chunk(section: bytes) -> bytes:
    """The first key chunk of a real encrypted section, exactly as stored."""
    stp, cb = OneStore(section).key_nodes()[0].ref
    return section[stp : stp + cb]


ENCRYPTED_2013 = CORPUS / "encrypted" / "onenote-section-pw-2013.one"
PLAIN_2013 = CORPUS / "lab" / "o2013_Documents_onenote_My_Notebook_Quick_Notes.one"
PLAIN_2010 = CORPUS / "lab" / "o2010_Templates_1033_ONENOTE_14_Stationery_ACADEMIC.ONE"
PLAIN_2016 = CORPUS / "lab" / "o2016_staging_onenote_2016_test.one"


def with_revision_past_the_log(plain: bytes, chunk: bytes, *, commit: bool) -> bytes:
    """Append an encrypted revision manifest to a plain section's revision manifest list.

    Three FileNodes go into the unused tail of the list's last fragment: a
    RevisionManifestStart6FND (role 1, default context, odcsDefault 2), an
    ObjectDataEncryptionKeyV2FNDX whose chunk is appended to the file, and a
    RevisionManifestEndFND. Without ``commit`` the transaction log is left alone,
    which is the state an interrupted write leaves behind. With ``commit`` one
    more transaction records the list's new length.
    """
    store = OneStore(plain)
    space = next(space for space in store.spaces() if space.fragments[-1].nodes_end - space.fragments[-1].used_end >= 80)
    fragment = space.fragments[-1]
    data = bytearray(plain)
    assert not any(data[fragment.used_end : fragment.nodes_end])
    key_stp = len(data)
    data += chunk

    def node(fnid: int, base_type: int, body: bytes) -> bytes:
        # FileNodeID(10) | Size(13) | StpFormat(2) = 0 | CbFormat(2) = 0 | BaseType(4) | Reserved(1) = 1
        return struct.pack("<I", fnid | ((4 + len(body)) << 10) | (base_type << 27) | (1 << 31)) + body

    rid = bytes.fromhex("5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e") + struct.pack("<I", 1)
    new_nodes = node(0x01E, 0, rid + bytes(20) + struct.pack("<IH", 1, 2)) + node(0x07C, 1, struct.pack("<QI", key_stp, len(chunk))) + node(0x01C, 0, b"")
    data[fragment.used_end : fragment.used_end + len(new_nodes)] = new_nodes
    if commit:
        log_stp, log_cb = store.log_ref
        slots = [struct.unpack_from("<II", data, log_stp + 8 * index) for index in range((log_cb - 12) // 8)]
        free = max(index for index, slot in enumerate(slots) if slot[0] == 1) + 1
        assert slots[free : free + 2] == [(0, 0), (0, 0)]
        entry = struct.pack("<II", space.list_id, store.counts[space.list_id] + 3)
        data[log_stp + 8 * free : log_stp + 8 * free + 16] = entry + struct.pack("<II", 1, zlib.crc32(entry))
        struct.pack_into("<I", data, 96, store.transactions + 1)  # cTransactionsInLog
        struct.pack_into("<Q", data, 196, len(data))  # cbExpectedFileLength
    return bytes(data)


# ==========================================================================
# Encryption is read from the revision store
# ==========================================================================


def test_corpus_has_the_expected_onenote_files() -> None:
    assert len(ONE_FILES) == 23
    assert len(TOC_FILES) == 23


@pytest.mark.parametrize("path", ONE_FILES + TOC_FILES, ids=corpus_id)
def test_handler_agrees_with_the_structure_walk_and_the_byte_scan(path: Path) -> None:
    data = path.read_bytes()
    encrypted, blobs = OneStore(data).current_encryption()
    handler = OneNoteHandler()

    assert handler.is_encrypted(path) is encrypted
    # On the real corpus the structural answer coincides with a raw search for the key-data header value.
    assert encrypted is (KEY_HEADER in data)
    hashes = handler.extract(path)
    assert [extracted.value for extracted in hashes] == [ecma376.office_hash_line(ecma376.parse_encryption_info(blob)) for blob in blobs]
    gates = handler.gates(path)
    assert len(gates) == (1 if encrypted else 0)
    assert len(blobs) == (1 if encrypted else 0)
    assert detect(path).encrypted is encrypted


@pytest.mark.parametrize("path", [path for path in ONE_FILES if corpus_id(path) in PASSWORDS], ids=corpus_id)
def test_password_listed_for_a_section_opens_it(path: Path) -> None:
    handler = OneNoteHandler()
    assert handler.is_encrypted(path) is True
    assert handler.verify_password(path, PASSWORDS[corpus_id(path)]) is True
    assert handler.verify_password(path, PASSWORDS[corpus_id(path)] + "x") is False


@pytest.mark.parametrize("path", [path for path in ONE_FILES if KEY_HEADER in path.read_bytes()], ids=corpus_id)
def test_every_encrypted_corpus_section_opens_with_the_corpus_password(path: Path) -> None:
    handler = OneNoteHandler()
    assert handler.verify_password(path, ONE_PASSWORD) is True
    assert handler.verify_password(path, "nope") is False


def test_file_named_plain_that_is_encrypted_is_treated_as_encrypted() -> None:
    path = CORPUS / MISNAMED_ENCRYPTED
    assert path.read_bytes() == (CORPUS / "encrypted" / "onenote-section-pw-2016.one").read_bytes()
    assert OneNoteHandler().is_encrypted(path) is True
    assert OneNoteHandler().gates(path)[0].hashcat_mode == 9600


def test_real_sections_route_to_their_agile_modes() -> None:
    handler = OneNoteHandler()
    expected = {"onenote-section-pw-2010.one": (HashScheme.OFFICE_2010, 9500, "$office$*2010*100000*128*16*"), "onenote-section-pw-2013.one": (HashScheme.OFFICE_2013, 9600, "$office$*2013*100000*256*16*"), "onenote-section-pw-2016.one": (HashScheme.OFFICE_2013, 9600, "$office$*2013*100000*256*16*")}
    for name, (scheme, mode, prefix) in expected.items():
        path = CORPUS / "encrypted" / name
        (gate,) = handler.gates(path)
        assert (gate.gate, gate.recovery, gate.scheme, gate.hashcat_mode) == (GateType.OPEN, RecoveryClass.CRACK, scheme, mode)
        (extracted,) = handler.extract(path)
        assert (extracted.scheme, extracted.hashcat_mode) == (scheme, mode)
        assert extracted.value.startswith(prefix)


def test_key_data_is_shared_by_a_dependent_revision_that_has_no_key_node() -> None:
    # In this real section one current revision (role 4) has odcsDefault 2 and no key
    # node of its own: it builds on an earlier revision of its object space.
    store = OneStore((CORPUS / "encrypted" / "onenote-section-pw-2016.one").read_bytes())
    keyless = [(space, rid) for space in store.spaces() for rid in space.labels.values() if space.revisions[rid]["odcs"] == 2 and space.revisions[rid]["key"] is None]
    assert keyless
    space, rid = keyless[0]
    assert space.revisions[space.revisions[rid]["depends"]]["key"] is not None
    encrypted, blobs = store.current_encryption()
    assert encrypted
    assert len(blobs) == 1


def test_page_text_with_an_encryption_element_is_not_encryption(tmp_path: Path) -> None:
    old = b'You start with "My Notebook" - everything lives in here'
    new = b"<encryption>AES256</encryption> goes into app.config..."
    data = PLAIN_2013.read_bytes()
    assert data.count(old) == 1
    assert len(old) == len(new)
    path = tmp_path / "notes.one"
    path.write_bytes(data.replace(old, new))

    assert OneStore(path.read_bytes()).current_encryption() == (False, [])
    handler = OneNoteHandler()
    assert handler.is_encrypted(path) is False
    assert handler.gates(path) == []
    assert handler.extract(path) == []
    assert detect(path).encrypted is False


def test_encrypted_section_embedded_as_a_file_is_not_encryption(tmp_path: Path) -> None:
    plain = PLAIN_2010.read_bytes()
    inner = ENCRYPTED_2013.read_bytes()
    stp, cb = next(ref for ref in OneStore(plain).file_data_objects() if ref[1] >= len(inner) + 52)
    (length,) = struct.unpack_from("<Q", plain, stp + 16)
    assert plain[stp : stp + 16] == FILE_DATA_HEADER
    assert plain[stp + cb - 16 : stp + cb] == FILE_DATA_FOOTER
    # The embedded file's bytes become the encrypted section, zero-filled to the object's length.
    data = bytearray(plain)
    data[stp + 36 : stp + 36 + length] = inner + bytes(length - len(inner))
    path = tmp_path / "outer.one"
    path.write_bytes(data)

    assert KEY_HEADER in bytes(data)
    assert OneStore(bytes(data)).current_encryption() == (False, [])
    handler = OneNoteHandler()
    assert handler.is_encrypted(path) is False
    assert handler.gates(path) == []
    assert handler.extract(path) == []
    with pytest.raises(ValueError, match="not an encrypted"):
        handler.verify_password(path, ONE_PASSWORD)


def test_key_data_left_in_a_free_chunk_is_not_encryption(tmp_path: Path) -> None:
    plain = PLAIN_2016.read_bytes()
    chunk = key_chunk(ENCRYPTED_2013.read_bytes())
    stp, cb = next(free for free in OneStore(plain).free_chunks() if free[1] >= len(chunk))
    data = bytearray(plain)
    data[stp : stp + len(chunk)] = chunk
    path = tmp_path / "stale.one"
    path.write_bytes(data)

    handler = OneNoteHandler()
    assert handler.is_encrypted(path) is False
    assert handler.gates(path) == []
    assert handler.extract(path) == []


def test_revision_past_the_committed_length_is_ignored(tmp_path: Path) -> None:
    chunk = key_chunk(ENCRYPTED_2013.read_bytes())
    data = with_revision_past_the_log(PLAIN_2013.read_bytes(), chunk, commit=False)
    path = tmp_path / "interrupted.one"
    path.write_bytes(data)

    # A reader that ignores the transaction log sees the appended revision and its key.
    store = OneStore(data)
    assert store.current_encryption(honour_log=False)[0] is True
    assert store.current_encryption() == (False, [])
    handler = OneNoteHandler()
    assert handler.is_encrypted(path) is False
    assert handler.gates(path) == []
    assert handler.extract(path) == []


def test_revision_is_seen_once_its_transaction_is_committed(tmp_path: Path) -> None:
    encrypted_section = ENCRYPTED_2013.read_bytes()
    chunk = key_chunk(encrypted_section)
    data = with_revision_past_the_log(PLAIN_2013.read_bytes(), chunk, commit=True)
    path = tmp_path / "committed.one"
    path.write_bytes(data)

    assert OneStore(data).current_encryption()[0] is True
    handler = OneNoteHandler()
    assert handler.is_encrypted(path) is True
    assert [h.value for h in handler.extract(path)] == [h.value for h in handler.extract(ENCRYPTED_2013)]
    assert handler.verify_password(path, ONE_PASSWORD) is True


# --- The key data's offset and size come from its preamble ---


def test_key_data_preamble_is_what_locates_the_encryption_info(tmp_path: Path) -> None:
    # A real standard EncryptionInfo placed 8 bytes further into the encryption data
    # than OneNote puts it, with the preamble saying so.
    info = ole_stream("ecma376standard_password.docx", "EncryptionInfo")
    interior = struct.pack("<IIII", 3, 24 + len(info), 24, len(info)) + bytes(8) + info
    chunk = KEY_HEADER + interior + KEY_FOOTER
    chunk += bytes(-len(chunk) % 8)
    path = tmp_path / "shifted.one"
    path.write_bytes(with_key_data(ENCRYPTED_2013.read_bytes(), chunk))

    handler = OneNoteHandler()
    assert [h.value for h in handler.extract(path)] == [ecma376.office_hash_line(ecma376.parse_encryption_info(info))]
    assert handler.gates(path)[0].hashcat_mode == 9400
    assert handler.verify_password(path, "Password1234_") is True


def test_real_key_data_has_the_preamble_and_padding_after_the_footer() -> None:
    for path in ONE_FILES:
        store = OneStore(path.read_bytes())
        for node in store.key_nodes():
            stp, cb = node.ref
            chunk = store.data[stp : stp + cb]
            kind, length, offset, size = struct.unpack_from("<IIII", chunk, 8)
            assert (kind, offset, length) == (3, 16, 16 + size)
            assert chunk.rfind(KEY_FOOTER) == 8 + length
            assert cb % 8 == 0
            assert store.encryption_info(node)[:8] == b"\x04\x00\x04\x00\x40\x00\x00\x00"


# --- The standard and RC4 routes, on a real section carrying real descriptors ---


def test_standard_key_data_routes_to_office_2007(tmp_path: Path) -> None:
    info = ole_stream("ecma376standard_password.docx", "EncryptionInfo")
    path = tmp_path / "standard.one"
    path.write_bytes(with_key_data(ENCRYPTED_2013.read_bytes(), frame_key_data(info)))
    handler = OneNoteHandler()
    (gate,) = handler.gates(path)
    assert (gate.scheme, gate.hashcat_mode) == (HashScheme.OFFICE_2007, 9400)
    (extracted,) = handler.extract(path)
    assert extracted.value == ecma376.office_hash_line(ecma376.parse_encryption_info(info))
    assert extracted.value.startswith("$office$*2007*")
    assert handler.verify_password(path, "Password1234_") is True
    assert handler.verify_password(path, "wrong") is False


def test_rc4_key_data_routes_to_oldoffice(tmp_path: Path) -> None:
    info = rc4_encryption_info()
    header = rc4legacy.parse_rc4_cryptoapi_header(info)
    expected = rc4legacy.rc4_cryptoapi_hash_line(4, 128, header["salt"], header["encrypted_verifier"], header["encrypted_verifier_hash"])
    path = tmp_path / "rc4.one"
    path.write_bytes(with_key_data(ENCRYPTED_2013.read_bytes(), frame_key_data(info)))
    handler = OneNoteHandler()
    (gate,) = handler.gates(path)
    assert (gate.scheme, gate.hashcat_mode) == (HashScheme.OLDOFFICE_RC4_SHA1, 9800)
    (extracted,) = handler.extract(path)
    assert extracted.value == expected
    assert extracted.value.startswith("$oldoffice$4*")
    assert handler.verify_password(path, "Password1234_") is True
    assert handler.verify_password(path, "wrong") is False


def test_unrecognised_key_data_keeps_the_gate_and_tests_no_password(tmp_path: Path) -> None:
    # vMinor 3 is the extensible scheme: encrypted, but nothing here can verify or crack it.
    path = tmp_path / "extensible.one"
    path.write_bytes(with_key_data(ENCRYPTED_2013.read_bytes(), frame_key_data(b"\x03\x00\x03\x00" + bytes(24))))
    handler = OneNoteHandler()
    assert handler.is_encrypted(path) is True
    (gate,) = handler.gates(path)
    assert (gate.gate, gate.recovery, gate.scheme, gate.hashcat_mode) == (GateType.OPEN, RecoveryClass.CRACK, None, None)
    assert "unrecognized" in gate.note
    assert handler.extract(path) == []
    with pytest.raises(ValueError, match="not tested"):
        handler.verify_password(path, ONE_PASSWORD)


# --- A table of contents has no protection ---


@pytest.mark.parametrize("path", TOC_FILES, ids=corpus_id)
def test_table_of_contents_has_no_gate_and_no_error(path: Path, tmp_path: Path) -> None:
    handler = OneNoteHandler()
    assert path.read_bytes()[:16] == bytes.fromhex("a12fff43d9ef764c9ee210ea5722765f")
    assert handler.is_encrypted(path) is False
    assert handler.gates(path) == []
    assert handler.extract(path) == []
    out = tmp_path / "copy.onetoc2"
    assert handler.bypass(path, out) == 0
    assert out.read_bytes() == path.read_bytes()


# --- Unreadable stores, bypass and decrypt ---


def test_unreadable_revision_stores_raise(tmp_path: Path) -> None:
    section = ENCRYPTED_2013.read_bytes()
    store = OneStore(section)
    root_stp, root_cb = store.root_ref
    packaged = bytearray(section)
    packaged[48:64] = bytes.fromhex("2fe98d63d4a6c14b9a36b3fc2511a5b7")  # {638DE92F-A6D4-4BC1-9A36-B3FC2511A5B7}
    variants = {
        "truncated header": section[:600],
        "truncated before the root list": section[: root_stp + 8],
        "root list fragment magic": section[:root_stp] + bytes(8) + section[root_stp + 8 :],
        "root list fragment footer": section[: root_stp + root_cb - 8] + bytes(8) + section[root_stp + root_cb :],
        "transaction log reference": section[:160] + struct.pack("<QI", len(section) + 64, 1024) + section[172:],
        "packaging format": bytes(packaged),
    }
    handler = OneNoteHandler()
    for name, data in variants.items():
        path = tmp_path / "broken.one"
        path.write_bytes(data)
        for call in (handler.is_encrypted, handler.gates, handler.extract):
            with pytest.raises(UnreadableFileError):
                call(path)
        with pytest.raises(UnreadableFileError):
            handler.verify_password(path, ONE_PASSWORD)
        assert detect(path).error is not None, name


def test_bypass_copies_a_plain_section_and_refuses_an_encrypted_one(tmp_path: Path) -> None:
    handler = OneNoteHandler()
    out = tmp_path / "out.one"
    assert handler.bypass(PLAIN_2013, out) == 0
    assert out.read_bytes() == PLAIN_2013.read_bytes()
    out.unlink()
    with pytest.raises(HandlerNotImplementedError, match="section-open encryption"):
        handler.bypass(ENCRYPTED_2013, out)
    assert not out.exists()
    with pytest.raises(ValueError, match="differ"):
        handler.bypass(PLAIN_2013, PLAIN_2013)


def test_decrypt_reports_a_verified_password_but_does_not_decrypt(tmp_path: Path) -> None:
    handler = OneNoteHandler()
    out = tmp_path / "out.one"
    with pytest.raises(HandlerNotImplementedError, match="CORRECT"):
        handler.decrypt(ENCRYPTED_2013, out, ONE_PASSWORD)
    with pytest.raises(HandlerNotImplementedError) as wrong:
        handler.decrypt(ENCRYPTED_2013, out, "nope")
    assert "CORRECT" not in str(wrong.value)
    with pytest.raises(HandlerNotImplementedError) as plain:
        handler.decrypt(PLAIN_2013, out, ONE_PASSWORD)
    assert "CORRECT" not in str(plain.value)
    assert not out.exists()


# ==========================================================================
# A store shorter than its header records
# ==========================================================================


@pytest.mark.parametrize("keep", [0.5, 0.9], ids=["half", "nine-tenths"])
def test_truncated_store_is_unreadable_and_never_rewritten(tmp_path: Path, keep: float) -> None:
    """The front of a truncated store still holds the password, so it used to be "unlocked" into another truncated file."""
    source = (CORPUS / "protected" / "pst-backup-2003.pst").read_bytes()
    recorded = struct.unpack_from("<Q", source, 184)[0]  # ROOT.ibFileEof of a Unicode store
    assert recorded == len(source)
    path = tmp_path / "cut.pst"
    path.write_bytes(source[: int(len(source) * keep)])
    handler = OutlookHandler()
    with pytest.raises(UnreadableFileError, match="truncated"):
        handler.gates(path)
    out = tmp_path / "out.pst"
    with pytest.raises(UnreadableFileError, match="truncated"):
        handler.bypass(path, out)
    assert not out.exists()

    result = CliRunner().invoke(cli.app, ["unlock", str(path), "-o", str(out)])
    assert result.exit_code != 0
    assert "truncated" in " ".join(result.stderr.split())
    assert not out.exists()


def test_bytes_after_the_recorded_end_do_not_make_a_store_unreadable(tmp_path: Path) -> None:
    path = tmp_path / "padded.pst"
    path.write_bytes((CORPUS / "protected" / "pst-backup-2003.pst").read_bytes() + bytes(4096))
    assert [gate.gate for gate in OutlookHandler().gates(path)] == [gate.gate for gate in OutlookHandler().gates(CORPUS / "protected" / "pst-backup-2003.pst")]
