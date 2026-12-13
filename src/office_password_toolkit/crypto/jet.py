# SPDX-License-Identifier: Apache-2.0
"""Read-only reader for Jet 3, Jet 4 and ACE database files (``.mdb`` / ``.accdb`` / ``.mdw`` / ``.mny``).

A Jet database is a sequence of fixed-size pages (2048 bytes on Jet 3, 4096 on
Jet 4 and ACE). Page 0 is the header; the region from 0x18 is masked with RC4
under a fixed key. Page 2 is the table definition of the ``MSysObjects``
catalog, which names every object and gives the table-definition page of every
table. A table definition lists its columns and points at a usage map naming
the data pages the table owns; each data page ends its header with a table of
row offsets, and rows are packed from the end of the page downwards.

An *encoded* database RC4-encrypts every page after the header with the 4-byte
key stored in the header XOR the page number. No password is involved.

There is no Microsoft specification for the format. Layout and algorithms
follow the mdbtools ``HACKING`` notes and the Jackcess sources (``JetFormat``,
``TableImpl``, ``UsageMap``, ``LongValueColumnImpl``), checked against
engine-written files.
"""

from __future__ import annotations

import codecs
import logging
import math
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from office_password_toolkit.crypto.ciphers import rc4
from office_password_toolkit.errors import UnreadableFileError

if TYPE_CHECKING:
    from collections.abc import Iterator

logger = logging.getLogger(__name__)

# --- Header page ---------------------------------------------------------------

HEADER_MASK_KEY: bytes = b"\xc7\xda\x39\x6b"  # 0x6b39dac7, the same on every database
HEADER_MASK_START: int = 0x18
VERSION_OFFSET: int = 0x14
JET3_VERSION: int = 0x00
JET4_VERSION: int = 0x01
CODE_PAGE_OFFSET: int = 0x3C  # Jet 3: Windows code page of every stored string
CODE_PAGE_SIZE: int = 2
ENCODING_KEY_OFFSET: int = 0x3E
ENCODING_KEY_SIZE: int = 4
PASSWORD_OFFSET: int = 0x42  # database password field: 20 bytes on Jet 3, 40 on Jet 4
JET3_PASSWORD_SIZE: int = 20
JET4_PASSWORD_SIZE: int = 40
CREATION_DATE_OFFSET: int = 0x72  # Jet 4: creation date as a double; it also masks the password field
PASSWORD_MASK_SIZE: int = 4
DEFAULT_JET3_ENCODING: str = "cp1252"
_INT64_LIMIT: float = 2.0**63
_UINT32_MASK: int = 0xFFFFFFFF

# --- Pages -----------------------------------------------------------------------

CATALOG_PAGE: int = 2  # table definition of MSysObjects, at the same page in every database
PAGE_TYPE_DATA: int = 0x01
PAGE_TYPE_TABLE: int = 0x02
_PAGE_OWNER_OFFSET: int = 0x04  # data page: owning table definition; table definition: next page of the chain
_PAGE_PROBE_SIZE: int = 8
_TABLE_CONTINUATION_HEADER: int = 8  # a continuation page repeats the 8-byte page header, then the definition goes on

# Row-offset table entry: 13-bit offset plus two flag bits (Jackcess ``TableImpl``).
ROW_OFFSET_MASK: int = 0x1FFF
ROW_DELETED: int = 0x8000  # deleted row, or the relocated body of an overflowed row
ROW_OVERFLOW: int = 0x4000  # the slot holds a pointer (row byte, 3-byte page) to the row body
_ROW_POINTER_SIZE: int = 4
_ROW_POINTER_ROW_MASK: int = 0xFF
_ROW_POINTER_PAGE_SHIFT: int = 8
_JUMP_SPAN: int = 256  # Jet 3 stores one-byte offsets; one jump-table entry per 256 bytes of row

# --- Columns ---------------------------------------------------------------------

_COLUMN_FIXED: int = 0x01  # column flag: stored in the fixed-length area of the row
_COMPRESSED_MARKER: bytes = b"\xff\xfe"  # Jet 4 text stored one byte per character
_UTF16_UNIT: int = 2

# --- Long values (memo / OLE columns) --------------------------------------------

LONG_VALUE_HEADER: int = 12  # length and type (4), row pointer (4), unused (4)
_LONG_INLINE: int = 0x80000000  # the data follows the header inside the row
_LONG_SINGLE: int = 0x40000000  # the pointer names one row that holds all the data
_LONG_LENGTH_MASK: int = 0x3FFFFFFF
_LONG_CHUNK_HEADER: int = 4  # a chained chunk starts with the pointer to the next chunk

# --- Usage maps ------------------------------------------------------------------

_MAP_INLINE: int = 0x00  # start page (4 bytes) and a bitmap, inside the map row
_MAP_REFERENCE: int = 0x01  # list of pages that each hold a bitmap
_MAP_INLINE_HEADER: int = 5
_MAP_PAGE_HEADER: int = 4
_MAP_REFERENCE_SIZE: int = 4

# --- Catalog (MSysObjects) ---------------------------------------------------------

_OBJECT_PAGE_MASK: int = 0x00FFFFFF  # low three bytes of a table's Id are its definition page
OBJECT_TABLE: int = 1
OBJECT_LINKED_ODBC: int = 4
OBJECT_LINKED_TABLE: int = 6
_OBJECT_TYPE_MASK: int = 0x7F
_CATALOG_COLUMNS: frozenset[str] = frozenset({"Id", "Name", "Type"})


@dataclass(frozen=True)
class JetLayout:
    """Per-engine page geometry (mdbtools ``HACKING``, Jackcess ``JetFormat``; confirmed on engine-written files)."""

    page_size: int
    header_mask_len: int  # length of the RC4-masked header region that starts at 0x18
    data_row_count: int  # data page: row count, followed by the row-offset table
    table_row_count: int  # table definition: number of live rows
    table_column_count: int
    table_index_count: int
    table_owned_pages: int  # table definition: pointer to the usage map of owned data pages
    table_columns: int  # table definition: first index entry; the column entries follow them
    index_entry_size: int
    column_entry_size: int
    column_number: int  # within a column entry: column number, which is also its null-mask bit
    column_var_index: int  # within a column entry: position in a row's variable-offset table
    column_flags: int  # within a column entry: flag byte (bit 0 = fixed length)
    column_fixed_offset: int  # within a column entry: offset inside the row's fixed-length area
    column_length: int  # within a column entry: stored length of a fixed-length column
    width: int  # bytes per in-row count or offset, and per column-name length prefix
    encoding: str


JET3 = JetLayout(
    page_size=0x800,
    header_mask_len=126,
    data_row_count=0x08,
    table_row_count=12,
    table_column_count=25,
    table_index_count=31,
    table_owned_pages=35,
    table_columns=43,
    index_entry_size=8,
    column_entry_size=18,
    column_number=1,
    column_var_index=3,
    column_flags=13,
    column_fixed_offset=14,
    column_length=16,
    width=1,
    encoding=DEFAULT_JET3_ENCODING,
)
JET4 = JetLayout(
    page_size=0x1000,
    header_mask_len=128,
    data_row_count=0x0C,
    table_row_count=16,
    table_column_count=45,
    table_index_count=51,
    table_owned_pages=55,
    table_columns=63,
    index_entry_size=12,
    column_entry_size=25,
    column_number=5,
    column_var_index=7,
    column_flags=15,
    column_fixed_offset=21,
    column_length=23,
    width=2,
    encoding="utf-16-le",
)


def layout_for(version: int) -> JetLayout:
    """Return the page layout for a header version byte: Jet 3 for 0, the Jet 4 layout for Jet 4 and every ACE version."""
    return JET3 if version == JET3_VERSION else JET4


def uint(buf: bytes, offset: int, size: int) -> int:
    """Read a little-endian unsigned integer."""
    return int.from_bytes(buf[offset : offset + size], "little")


def unmask_header(page0: bytes, layout: JetLayout) -> bytes:
    """Return page 0 with the RC4 mask over the region at 0x18 removed."""
    end = HEADER_MASK_START + layout.header_mask_len
    if len(page0) < end:
        msg = f"database header is truncated: {len(page0)} bytes, the masked region ends at {end}"
        raise UnreadableFileError(msg)
    return page0[:HEADER_MASK_START] + rc4(HEADER_MASK_KEY, page0[HEADER_MASK_START:end]) + page0[end:]


def mask_header(page0: bytes, layout: JetLayout) -> bytes:
    """Re-apply the RC4 header mask (RC4 is its own inverse)."""
    return unmask_header(page0, layout)


def password_mask(header: bytes) -> bytes:
    """Return the 4-byte XOR mask of the Jet 4 password field, from the unmasked ``header``.

    The mask is the creation-date double at 0x72 truncated to an integer, low
    32 bits, little-endian (Jackcess ``DatabaseImpl.getPasswordMask``, moneyCrk
    ``getMoney2000Password``). A value that is not a number or does not fit 64
    bits gives a zero mask, as the x87 conversion in moneyCrk does; no real
    creation date comes near that range.
    """
    (value,) = struct.unpack_from("<d", header, CREATION_DATE_OFFSET)
    truncated = 0 if math.isnan(value) or abs(value) >= _INT64_LIMIT else int(value)
    return (truncated & _UINT32_MASK).to_bytes(PASSWORD_MASK_SIZE, "little")


def header_encoding(header: bytes, layout: JetLayout) -> str | None:
    """Return the Python codec for the strings of this database, or ``None`` when its code page is unknown.

    Jet 4 and ACE always store UTF-16LE. Jet 3 stores single- or double-byte
    text in the Windows code page named at 0x3C of the unmasked ``header``.
    """
    if layout is not JET3:
        return layout.encoding
    code_page = uint(header, CODE_PAGE_OFFSET, CODE_PAGE_SIZE)
    if code_page == 0:
        return DEFAULT_JET3_ENCODING
    try:
        return codecs.lookup(f"cp{code_page}").name
    except LookupError:
        return None


def decode_text(raw: bytes, encoding: str) -> str:
    """Decode a text column value.

    Jet 4 may store text "compressed": a ``FF FE`` marker, then one byte per
    character, with a NUL byte switching to plain UTF-16LE and back (Jackcess
    ``ColumnImpl.decodeTextValue``).
    """
    if encoding == JET4.encoding and raw.startswith(_COMPRESSED_MARKER):
        raw = _expand_compressed(raw[len(_COMPRESSED_MARKER) :])
    return raw.decode(encoding, errors="replace")


def _expand_compressed(raw: bytes) -> bytes:
    """Expand Jet 4 compressed text to UTF-16LE; NUL bytes separate one-byte and two-byte runs."""
    out = bytearray()
    for index, segment in enumerate(raw.split(b"\x00")):
        out += segment if index % _UTF16_UNIT else b"".join(bytes((char, 0)) for char in segment)
    return bytes(out)


@dataclass(frozen=True)
class JetColumn:
    """Where one column lives inside a row."""

    number: int
    var_index: int
    fixed: bool = False
    fixed_offset: int = 0
    length: int = 0
    kind: int = 0


@dataclass(frozen=True)
class JetTable:
    """A table definition: its page, declared row count, columns by name, and owned-pages pointer."""

    page: int
    row_count: int
    columns: dict[str, JetColumn]
    owned_map: int = 0

    @property
    def has_variable_columns(self) -> bool:
        """Whether rows of this table carry a variable-offset table."""
        return any(not column.fixed for column in self.columns.values())


@dataclass(frozen=True)
class JetRow:
    """A row split into its null mask and variable-length column offsets.

    ``origin`` is the offset of the row body inside the file, so that the
    position of any column value can be reported as well as its bytes.
    """

    body: bytes
    column_count: int
    null_mask: bytes
    offsets: list[int]
    width: int = 0
    origin: int = 0

    def flag(self, column: JetColumn) -> bool:
        """Null-mask bit: set when the column holds a value; for a boolean column it is the value."""
        return column.number < self.column_count and bool(self.null_mask[column.number // 8] >> (column.number % 8) & 1)

    def span(self, column: JetColumn) -> tuple[int, int] | None:
        """``(start, end)`` of the column value inside the row body, or ``None`` when it is null or absent."""
        if not self.flag(column):
            return None
        if column.fixed:
            start = self.width + column.fixed_offset
            end = start + column.length
            limit = self.offsets[0] if self.offsets else len(self.body) - len(self.null_mask)
            return (start, end) if end <= limit else None
        if column.var_index + 1 >= len(self.offsets):
            return None
        start, end = self.offsets[column.var_index], self.offsets[column.var_index + 1]
        return (start, end) if start <= end <= len(self.body) else None

    def value(self, column: JetColumn) -> bytes | None:
        """Bytes of a column, or ``None`` when it is null or the row predates the column."""
        span = self.span(column)
        return None if span is None else self.body[span[0] : span[1]]

    def position(self, column: JetColumn) -> int | None:
        """Offset in the file of the column value, or ``None`` when it is null or absent."""
        span = self.span(column)
        return None if span is None else self.origin + span[0]


@dataclass(frozen=True)
class CatalogEntry:
    """One ``MSysObjects`` row: a database object and, for linked tables, where it points."""

    object_id: int
    name: str
    kind: int
    connect: str | None = None
    database: str | None = None
    foreign_name: str | None = None

    @property
    def table_page(self) -> int:
        """Page of the table definition (meaningful for local tables)."""
        return self.object_id & _OBJECT_PAGE_MASK

    @property
    def object_type(self) -> int:
        """The object type without its flag bit."""
        return self.kind & _OBJECT_TYPE_MASK


class JetFile:
    """Read-only view of a Jet or ACE database: decoded pages, table definitions, rows, long values, catalog."""

    def __init__(self, data: bytes, layout: JetLayout, *, key: int | None = None, last_encoded_page: int | None = None) -> None:
        """Open ``data``; the page-encoding key is read from the header unless ``key`` is given.

        ``last_encoded_page`` limits the encoded range (old MSISAM databases
        encode only the first pages); ``None`` means every page after the header.
        """
        self._data = data
        self.layout = layout
        header = unmask_header(data[: layout.page_size], layout)
        self._key = uint(header, ENCODING_KEY_OFFSET, ENCODING_KEY_SIZE) if key is None else key
        self._last_encoded_page = last_encoded_page
        encoding = header_encoding(header, layout)
        self.encoding = encoding or layout.encoding
        self._encoding_known = encoding is not None
        self.page_count = len(data) // layout.page_size
        self._pages: dict[int, bytes] = {}

    @property
    def encoded(self) -> bool:
        """Whether the pages after the header are RC4-encoded."""
        return self._key != 0

    def _is_encoded_page(self, number: int) -> bool:
        """Whether page ``number`` is stored RC4-encoded."""
        return self._key != 0 and number > 0 and (self._last_encoded_page is None or number <= self._last_encoded_page)

    def page(self, number: int, size: int | None = None) -> bytes:
        """Return the first ``size`` decoded bytes of page ``number`` (the whole page by default).

        An encoded database RC4-encrypts every page after the header with
        ``encoding_key XOR page_number``; a zero key means the pages are plain.
        """
        if not 0 <= number < self.page_count:
            msg = f"page {number} is outside the file ({self.page_count} pages)"
            raise UnreadableFileError(msg)
        cached = self._pages.get(number)
        if cached is not None:
            return cached if size is None else cached[:size]
        start = number * self.layout.page_size
        raw = self._data[start : start + (size or self.layout.page_size)]
        if self._is_encoded_page(number):
            raw = rc4((self._key ^ number).to_bytes(ENCODING_KEY_SIZE, "little"), raw)
        if size is None:
            self._pages[number] = raw
        return raw

    def decoded_image(self) -> bytearray:
        """Return the whole file with every page decoded (the header page is returned as stored)."""
        size = self.layout.page_size
        image = bytearray(self._data[:size])
        for number in range(1, self.page_count):
            image += self.page(number)
        image += self._data[self.page_count * size :]
        return image

    # --- Table definitions -----------------------------------------------------

    def _definition_bytes(self, number: int) -> bytes:
        """Concatenate a table definition across its chain of pages."""
        buffer = bytearray()
        seen: set[int] = set()
        current = number
        while current:
            if current in seen:
                msg = f"table definition at page {number} has a circular page chain"
                raise UnreadableFileError(msg)
            seen.add(current)
            page = self.page(current)
            if page[0] != PAGE_TYPE_TABLE:
                msg = f"page {current} is not a table-definition page (type 0x{page[0]:02x})"
                raise UnreadableFileError(msg)
            buffer += page if current == number else page[_TABLE_CONTINUATION_HEADER:]
            current = uint(page, _PAGE_OWNER_OFFSET, 4)
        return bytes(buffer)

    def definition(self, number: int) -> JetTable:
        """Parse the table definition that starts on page ``number``, following its continuation pages."""
        layout = self.layout
        buffer = self._definition_bytes(number)
        column_count = uint(buffer, layout.table_column_count, 2)
        entries = layout.table_columns + uint(buffer, layout.table_index_count, 4) * layout.index_entry_size
        cursor = entries + column_count * layout.column_entry_size
        columns: dict[str, JetColumn] = {}
        for index in range(column_count):
            name_end = cursor + layout.width + uint(buffer, cursor, layout.width)
            if name_end > len(buffer):
                msg = f"table definition at page {number} is truncated inside its column names"
                raise UnreadableFileError(msg)
            name = buffer[cursor + layout.width : name_end].decode(self.encoding, errors="replace")
            columns[name] = _column(layout, buffer[entries + index * layout.column_entry_size :])
            cursor = name_end
        return JetTable(page=number, row_count=uint(buffer, layout.table_row_count, 4), columns=columns, owned_map=uint(buffer, layout.table_owned_pages, 4))

    def table(self, number: int) -> JetTable | None:
        """Read the table definition on page ``number``; ``None`` when the page does not hold a parseable one."""
        try:
            return self.definition(number)
        except UnreadableFileError:
            return None

    def find_table(self, required: frozenset[str]) -> tuple[JetTable, list[int]] | None:
        """Locate the table that has every ``required`` column, with the data pages that name it as owner.

        This scans every page and so also sees pages a dropped table left
        behind; resolve tables through :meth:`catalog` when the database has one.
        """
        tables: list[int] = []
        owned: dict[int, list[int]] = {}
        for number in range(1, self.page_count):
            head = self.page(number, _PAGE_PROBE_SIZE)
            if head[0] == PAGE_TYPE_TABLE:
                tables.append(number)
            elif head[0] == PAGE_TYPE_DATA:
                owned.setdefault(uint(head, _PAGE_OWNER_OFFSET, 4), []).append(number)
        for number in tables:
            table = self.table(number)
            if table is not None and required.issubset(table.columns):
                return table, owned.get(number, [])
        return None

    # --- Usage maps ------------------------------------------------------------

    def _pointer_target(self, pointer: int, what: str) -> tuple[int, bytes]:
        """Follow a ``(row byte, 3-byte page)`` pointer; return the absolute offset and bytes of the row it names."""
        number = pointer >> _ROW_POINTER_PAGE_SHIFT
        if not 0 < number < self.page_count:
            msg = f"{what} points at page {number}, which is not a data page of this file ({self.page_count} pages)"
            raise UnreadableFileError(msg)
        located = row_slot(self.layout, self.page(number), pointer & _ROW_POINTER_ROW_MASK)
        if located is None:
            msg = f"{what} points at row {pointer & _ROW_POINTER_ROW_MASK} of page {number}, which has no such row"
            raise UnreadableFileError(msg)
        _, body, start = located
        return number * self.layout.page_size + start, body

    def _mapped_pages(self, table: JetTable) -> Iterator[int]:
        """Yield every page number set in the table's owned-pages usage map."""
        _, body = self._pointer_target(table.owned_map, f"usage map of the table at page {table.page}")
        kind = body[0] if body else None
        if kind == _MAP_INLINE:
            yield from _bitmap_pages(body[_MAP_INLINE_HEADER:], uint(body, 1, 4))
        elif kind == _MAP_REFERENCE:
            span = (self.layout.page_size - _MAP_PAGE_HEADER) * 8
            for index in range((len(body) - 1) // _MAP_REFERENCE_SIZE):
                reference = uint(body, 1 + index * _MAP_REFERENCE_SIZE, _MAP_REFERENCE_SIZE)
                if reference:
                    yield from _bitmap_pages(self.page(reference)[_MAP_PAGE_HEADER:], index * span)
        else:
            msg = f"usage map of the table at page {table.page} has unsupported type {kind!r}"
            raise UnreadableFileError(msg)

    def owned_pages(self, table: JetTable) -> list[int]:
        """Return the data pages the table owns, read from its usage map.

        The map can also list pages of other types the table owns; only data
        pages that name this table as their owner hold its rows.
        """
        pages: list[int] = []
        for number in self._mapped_pages(table):
            head = self.page(number, _PAGE_PROBE_SIZE)
            if head[0] == PAGE_TYPE_DATA and uint(head, _PAGE_OWNER_OFFSET, 4) == table.page:
                pages.append(number)
        return pages

    # --- Rows --------------------------------------------------------------------

    def rows(self, pages: list[int], *, variable: bool = True, strict: bool = False) -> Iterator[JetRow]:
        """Yield every live row stored on the given data pages.

        A live row that cannot be read is skipped, or with ``strict`` raises
        :class:`UnreadableFileError` so that an incomplete table is never
        mistaken for a complete one.
        """
        for number in pages:
            page = self.page(number)
            for slot in range(uint(page, self.layout.data_row_count, 2)):
                located = self._live_row(number, page, slot)
                row = None if located is None else crack_row(self.layout, located[1], variable=variable, origin=located[0])
                if row is not None:
                    yield row
                elif strict and _slot_is_live(self.layout, page, slot):
                    msg = f"row {slot} of page {number} cannot be read"
                    raise UnreadableFileError(msg)

    def table_rows(self, table: JetTable) -> Iterator[JetRow]:
        """Yield every live row of ``table``, from the data pages its usage map lists."""
        yield from self.rows(self.owned_pages(table), variable=table.has_variable_columns, strict=True)

    def _live_row(self, number: int, page: bytes, slot: int) -> tuple[int, bytes] | None:
        """Return ``(file offset, body)`` of a live row, following the pointer when the engine relocated it."""
        entry = row_slot(self.layout, page, slot)
        if entry is None or entry[0] & ROW_DELETED:
            return None
        flags, body, start = entry
        if not flags & ROW_OVERFLOW:
            return number * self.layout.page_size + start, body
        target = uint(body, 1, _ROW_POINTER_SIZE - 1)
        if len(body) < _ROW_POINTER_SIZE or not 0 < target < self.page_count:
            return None
        moved = row_slot(self.layout, self.page(target), body[0])
        if moved is None or moved[0] & ROW_OVERFLOW:
            return None
        return target * self.layout.page_size + moved[2], moved[1]

    # --- Long values -------------------------------------------------------------

    def long_value_extents(self, field: bytes, position: int) -> list[tuple[int, int]]:
        """Return the ``(file offset, length)`` pieces that hold a memo / OLE column value, in order.

        ``field`` is the column value as stored in the row and ``position`` its
        offset in the file. The value is inline after the 12-byte header, in
        one row of a long-value page, or chained through several such rows.
        """
        if len(field) < LONG_VALUE_HEADER:
            msg = f"long-value header at offset {position} is {len(field)} bytes, expected {LONG_VALUE_HEADER}"
            raise UnreadableFileError(msg)
        descriptor = uint(field, 0, 4)
        length = descriptor & _LONG_LENGTH_MASK
        if descriptor & _LONG_INLINE:
            if len(field) - LONG_VALUE_HEADER < length:
                msg = f"inline long value at offset {position} declares {length} bytes but the row holds {len(field) - LONG_VALUE_HEADER}"
                raise UnreadableFileError(msg)
            return [(position + LONG_VALUE_HEADER, length)]
        pointer = uint(field, 4, _ROW_POINTER_SIZE)
        if descriptor & _LONG_SINGLE:
            offset, body = self._pointer_target(pointer, "long value")
            if len(body) < length:
                msg = f"long value at offset {position} declares {length} bytes but its row holds {len(body)}"
                raise UnreadableFileError(msg)
            return [(offset, length)]
        return self._chained_extents(pointer, length)

    def _chained_extents(self, pointer: int, length: int) -> list[tuple[int, int]]:
        """Follow a chain of long-value rows, each starting with the pointer to the next."""
        extents: list[tuple[int, int]] = []
        remaining = length
        seen: set[int] = set()
        while remaining > 0:
            if pointer in seen or pointer == 0:
                msg = f"long-value chain ends {remaining} bytes short of its declared {length} bytes"
                raise UnreadableFileError(msg)
            seen.add(pointer)
            offset, body = self._pointer_target(pointer, "long-value chain")
            if len(body) <= _LONG_CHUNK_HEADER:
                msg = f"long-value chain has an empty chunk at offset {offset}"
                raise UnreadableFileError(msg)
            chunk = min(len(body) - _LONG_CHUNK_HEADER, remaining)
            extents.append((offset + _LONG_CHUNK_HEADER, chunk))
            remaining -= chunk
            pointer = uint(body, 0, _ROW_POINTER_SIZE)
        return extents

    def read_extents(self, extents: list[tuple[int, int]]) -> bytes:
        """Return the decoded bytes of a list of ``(file offset, length)`` pieces."""
        size = self.layout.page_size
        return b"".join(self.page(offset // size)[offset % size : offset % size + length] for offset, length in extents)

    def long_value(self, row: JetRow, column: JetColumn) -> bytes | None:
        """Return the full value of a memo / OLE column, or ``None`` when it is null."""
        field = row.value(column)
        position = row.position(column)
        if field is None or position is None:
            return None
        return self.read_extents(self.long_value_extents(field, position))

    # --- Catalog -----------------------------------------------------------------

    def catalog(self) -> list[CatalogEntry]:
        """Read every live row of ``MSysObjects``, the catalog whose definition is on page 2."""
        table = self.definition(CATALOG_PAGE)
        if not _CATALOG_COLUMNS.issubset(table.columns):
            msg = f"page {CATALOG_PAGE} is not the MSysObjects catalog (columns: {sorted(table.columns)})"
            raise UnreadableFileError(msg)
        return [self._catalog_entry(table, row) for row in self.table_rows(table)]

    def text(self, raw: bytes) -> str:
        """Decode a stored text value in the database's own encoding.

        Refuses non-ASCII text when the Jet 3 code page of the database is not
        one this build can decode, rather than guess at it.
        """
        if not self._encoding_known and not raw.isascii():
            msg = "the database stores text in a code page that cannot be decoded here"
            raise UnreadableFileError(msg)
        return decode_text(raw, self.encoding)

    def _text(self, row: JetRow, column: JetColumn | None, *, long: bool = False) -> str | None:
        """Decode a text column, or a memo column when ``long`` is set; ``None`` when null or absent."""
        if column is None:
            return None
        raw = self.long_value(row, column) if long else row.value(column)
        return None if raw is None else self.text(raw)

    def _catalog_entry(self, table: JetTable, row: JetRow) -> CatalogEntry:
        """Decode one ``MSysObjects`` row."""
        columns = table.columns
        raw_id = row.value(columns["Id"])
        raw_kind = row.value(columns["Type"])
        name = self._text(row, columns["Name"])
        if raw_id is None or raw_kind is None or name is None:
            msg = f"MSysObjects row at offset {row.origin} has no Id, Type or Name"
            raise UnreadableFileError(msg)
        return CatalogEntry(
            object_id=int.from_bytes(raw_id, "little"),
            name=name,
            kind=int.from_bytes(raw_kind, "little"),
            connect=self._text(row, columns.get("Connect"), long=True),
            database=self._text(row, columns.get("Database"), long=True),
            foreign_name=self._text(row, columns.get("ForeignName")),
        )

    def table_named(self, name: str, catalog: list[CatalogEntry] | None = None) -> JetTable | None:
        """Return the definition of the local table ``name`` as the catalog lists it, or ``None`` when there is none."""
        wanted = name.casefold()
        for entry in self.catalog() if catalog is None else catalog:
            if entry.object_type == OBJECT_TABLE and entry.name.casefold() == wanted:
                return self.definition(entry.table_page)
        return None


def _column(layout: JetLayout, entry: bytes) -> JetColumn:
    """Decode one column entry of a table definition."""
    return JetColumn(
        number=uint(entry, layout.column_number, 2),
        var_index=uint(entry, layout.column_var_index, 2),
        fixed=bool(entry[layout.column_flags] & _COLUMN_FIXED),
        fixed_offset=uint(entry, layout.column_fixed_offset, 2),
        length=uint(entry, layout.column_length, 2),
        kind=entry[0],
    )


def _bitmap_pages(bitmap: bytes, first: int) -> Iterator[int]:
    """Yield ``first + n`` for every set bit ``n`` of a usage bitmap (low bit of the first byte is page ``first``)."""
    for index, byte in enumerate(bitmap):
        for bit in range(8):
            if byte >> bit & 1:
                yield first + index * 8 + bit


def row_slot(layout: JetLayout, page: bytes, slot: int) -> tuple[int, bytes, int] | None:
    """Return ``(flags, bytes, start offset)`` for one entry of a data page's row-offset table."""
    entry = layout.data_row_count + 2 + 2 * slot
    if slot >= uint(page, layout.data_row_count, 2) or entry + 2 > len(page):
        return None
    raw = uint(page, entry, 2)
    # Rows are allocated downwards from the end of the page, so a row ends
    # where the row of the previous slot starts.
    end = len(page) if slot == 0 else uint(page, entry - 2, 2) & ROW_OFFSET_MASK
    start = raw & ROW_OFFSET_MASK
    return raw & ~ROW_OFFSET_MASK, page[start:end], start


def _slot_is_live(layout: JetLayout, page: bytes, slot: int) -> bool:
    """Whether a row-offset entry names a row that is neither deleted nor a relocated body."""
    entry = row_slot(layout, page, slot)
    return entry is not None and not entry[0] & ROW_DELETED


def _jet3_offsets(body: bytes, count_at: int, var_count: int) -> list[int] | None:
    """Read the one-byte variable offsets of a Jet 3 row, applying its jump table.

    Offsets are single bytes, so a row longer than 255 bytes stores, between
    the variable-column count and the offsets, one entry per 256 bytes: the
    index of the first variable column whose offset lies past that boundary
    (mdbtools ``mdb_crack_row3``, Jackcess ``TableImpl.readRowVarColOffsets``).
    """
    jumps = (len(body) - 1) // _JUMP_SPAN
    first = count_at - jumps - 1
    if first - var_count < 1:
        return None
    if (first - var_count) // _JUMP_SPAN < jumps:
        jumps -= 1  # the last entry is a filler
    offsets: list[int] = []
    used = 0
    for index in range(var_count + 1):
        while used < jumps and body[count_at - used - 1] == index:
            used += 1
        offsets.append(body[first - index] + used * _JUMP_SPAN)
    return offsets


def _jet4_offsets(body: bytes, count_at: int, var_count: int) -> list[int] | None:
    """Read the two-byte variable offsets of a Jet 4 row."""
    width = JET4.width
    if count_at - (var_count + 1) * width < width:
        return None
    return [uint(body, count_at - (index + 1) * width, width) for index in range(var_count + 1)]


def crack_row(layout: JetLayout, body: bytes, *, variable: bool = True, origin: int = 0) -> JetRow | None:
    """Split a row into its null mask and variable-offset table, both stored at its tail.

    Layout: column count, fixed data, variable data, then (read backwards from
    the end) the null mask, the variable-column count, and one offset per
    variable column plus a final end-of-data offset. A table without
    variable-length columns (``variable`` false) stores only the null mask.
    """
    width = layout.width
    column_count = uint(body, 0, width)
    mask_start = len(body) - (column_count + 7) // 8
    if mask_start < width:
        return None
    if not variable:
        return JetRow(body=body, column_count=column_count, null_mask=body[mask_start:], offsets=[], width=width, origin=origin)
    count_at = mask_start - width
    if count_at < width:
        return None
    var_count = uint(body, count_at, width)
    offsets = _jet3_offsets(body, count_at, var_count) if layout is JET3 else _jet4_offsets(body, count_at, var_count)
    if offsets is None:
        return None
    return JetRow(body=body, column_count=column_count, null_mask=body[mask_start:], offsets=offsets, width=width, origin=origin)
