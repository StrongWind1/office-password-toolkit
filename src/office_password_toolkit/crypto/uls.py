# SPDX-License-Identifier: Apache-2.0
"""Jet User-Level Security (ULS) password, workgroup identity, and PID decode.

Jet ULS stores per-user passwords in the ``MSysAccounts`` table of workgroup
information files (``.mdw``). The password field is a binary blob containing
8-byte 3DES-encrypted blocks. Unused blocks are filled with the workgroup key
constant ``6952AD67F3D5E1E6``.

Three independent 3DES ciphers protect different parts of the workgroup file:

* **User passwords** -- key ``kjhggautnitremvk`` (16 bytes), DECODE class.
  Jet 4 (.mdw 2000+) stores 5 blocks (40 bytes, UTF-16LE).
  Jet 3 (.mdw 95/97) stores 2 blocks (16 bytes, single-byte cp1252).
* **Workgroup identity** (WID, owner name, organisation) -- key
  ``rkatpvjgjshcsabn`` (16 bytes), 12 blocks (96 bytes) in the Admins SID
  blob, decoded to three null-terminated ASCII strings.
* **Personal ID (PID)** -- NOT 3DES; a custom obfuscation with positional XOR
  (constant ``0x7FA52EBD``), bit rotation, byte-split, and stride extraction.

All three were reverse-engineered from ``msjet40.dll`` and independently
confirmed against thewd-hub/source ``aspwsupport.cpp`` (v1.01, (C)thewd).
"""

from __future__ import annotations

import logging
import warnings
from dataclasses import dataclass
from typing import TYPE_CHECKING

from office_password_toolkit.crypto.ciphers import rc4 as _rc4
from office_password_toolkit.crypto.ciphers import tripledes_ecb_decrypt, tripledes_ecb_encrypt

if TYPE_CHECKING:
    from collections.abc import Iterator

logger = logging.getLogger(__name__)

# --- 3DES keys ---------------------------------------------------------------

_PASSWORD_KEY: bytes = b"kjhggaut" + b"nitremvk"
_WORKGROUP_IDENTITY_KEY: bytes = b"rkatpvjg" + b"jshcsabn"

WORKGROUP_KEY: bytes = bytes.fromhex("6952ad67f3d5e1e6")

_BLOCK_SIZE: int = 8
_JET4_FIELD_SIZE: int = 40
_JET3_FIELD_SIZE: int = 16
_WORKGROUP_BLOCKS: int = 12
_WORKGROUP_PAYLOAD_OFFSET: int = 1  # the Admins SID is a 0x01 marker byte followed by the encrypted identity
_UTF16LE_CHAR_SIZE: int = 2
_PID_MAGIC: int = 0x7FA52EBD
_PID_MARKER_FF: int = 0xFF
_PID_DEFAULT_BASE: int = 4

# --- MDW file layout constants -----------------------------------------------

_MDW_SIGNATURE: bytes = b"Jet System DB"
_MDW_SIGNATURE_OFFSET: int = 0x04
_MDW_RC4_KEY: bytes = b"\xc7\xda\x39\x6b"
_MDW_RC4_REGION_START: int = 0x18
_MDW_RC4_REGION_LEN: int = 90
_MDW_ENCODING_KEY_OFFSET: int = 0x3E
_MDW_ENCODING_KEY_SIZE: int = 4
# Engine byte at 0x14: 0 = Jet 3 (Access 95/97), 1 = Jet 4 (Access 2000-2003).
_JET_VERSION_OFFSET: int = 0x14
_JET3_VERSION: int = 0x00
_JET4_VERSION: int = 0x01

# Every page starts with a type byte; a data page names the table-definition
# page that owns it at offset 4.
_PAGE_TYPE_DATA: int = 0x01
_PAGE_TYPE_TABLE: int = 0x02
_PAGE_OWNER_OFFSET: int = 0x04
_PAGE_PROBE_SIZE: int = 8

# Row-offset table entry: 13-bit offset plus two flag bits (Jackcess ``TableImpl``).
_ROW_OFFSET_MASK: int = 0x1FFF
_ROW_DELETED: int = 0x8000  # deleted row, or the relocated body of an overflowed row
_ROW_OVERFLOW: int = 0x4000  # the slot holds a pointer (row byte, 3-byte page) to the row body
_ROW_POINTER_SIZE: int = 4

_ACCOUNT_COLUMNS: frozenset[str] = frozenset({"FGroup", "Name", "Password", "SID"})
_ADMINS_GROUP: str = "Admins"
_BUILTIN_USERS: frozenset[str] = frozenset({"admin", "engine", "creator", "guest"})
_BUILTIN_GROUPS: frozenset[str] = frozenset({"admins", "users", "guests"})


# --- Password decode/encode -------------------------------------------------


def decode_password(field: bytes, *, jet3: bool = False) -> str:
    """Decode an ``MSysAccounts.Password`` field to the original password."""
    field_size = _JET3_FIELD_SIZE if jet3 else _JET4_FIELD_SIZE
    if len(field) < field_size:
        field = field.ljust(field_size, b"\x00")

    plaintext = bytearray()

    for offset in range(0, field_size, _BLOCK_SIZE):
        block = field[offset : offset + _BLOCK_SIZE]
        if block == WORKGROUP_KEY:
            break
        plaintext.extend(tripledes_ecb_decrypt(_PASSWORD_KEY, block))

    if jet3:
        return bytes(plaintext).rstrip(b"\x00").decode("cp1252", errors="replace")

    while len(plaintext) >= _UTF16LE_CHAR_SIZE and plaintext[-1] == 0 and plaintext[-2] == 0:
        plaintext = plaintext[:-_UTF16LE_CHAR_SIZE]
    if not plaintext:
        return ""
    return bytes(plaintext).decode("utf-16-le", errors="replace")


def encode_password(password: str, *, jet3: bool = False) -> bytes:
    """Encode a plaintext password to the ``MSysAccounts.Password`` field."""
    field_size = _JET3_FIELD_SIZE if jet3 else _JET4_FIELD_SIZE
    pw_bytes = password.encode("cp1252" if jet3 else "utf-16-le")
    if len(pw_bytes) > field_size:
        pw_bytes = pw_bytes[:field_size]

    result = bytearray()

    for offset in range(0, field_size, _BLOCK_SIZE):
        block = pw_bytes[offset : offset + _BLOCK_SIZE] if offset < len(pw_bytes) else b""
        if not block or block == b"\x00" * _BLOCK_SIZE:
            result.extend(WORKGROUP_KEY)
        else:
            block = block.ljust(_BLOCK_SIZE, b"\x00")
            result.extend(tripledes_ecb_encrypt(_PASSWORD_KEY, block))

    return bytes(result)


def is_blank(field: bytes) -> bool:
    """Return True if the password field represents a blank (empty) password."""
    return field[:_BLOCK_SIZE] == WORKGROUP_KEY


# --- Workgroup identity decode -----------------------------------------------


@dataclass(frozen=True)
class WorkgroupIdentity:
    """Decoded workgroup owner information from the Admins group SID."""

    workgroup_id: str
    owner_name: str
    organisation: str


def _decode_workgroup_payload(payload: bytes) -> WorkgroupIdentity | None:
    """3DES-decrypt a raw 96-byte workgroup identity payload."""
    payload_size = _WORKGROUP_BLOCKS * _BLOCK_SIZE
    if len(payload) < payload_size:
        return None

    data = bytearray(payload[:payload_size])

    for i in range(_WORKGROUP_BLOCKS):
        offset = i * _BLOCK_SIZE
        data[offset : offset + _BLOCK_SIZE] = tripledes_ecb_decrypt(_WORKGROUP_IDENTITY_KEY, bytes(data[offset : offset + _BLOCK_SIZE]))

    def _extract(buf: bytes | bytearray, start: int, max_len: int) -> str:
        end = buf.find(b"\x00", start, start + max_len)
        return bytes(buf[start : end if end >= 0 else start + max_len]).decode("ascii", errors="replace")

    return WorkgroupIdentity(
        workgroup_id=_extract(data, 0, 0x15),
        owner_name=_extract(data, 0x15, 0x28),
        organisation=_extract(data, 0x15 + 0x28, 0x28),
    )


def decode_workgroup_identity(sid_blob: bytes, *, jet3: bool | None = None) -> WorkgroupIdentity | None:
    """Decode the Admins group SID to recover the workgroup WID, name, and organisation.

    The SID is a one-byte marker followed by the encrypted identity. It is
    decoded the same way for Jet 3 and Jet 4, so ``jet3`` is deprecated and
    has no effect.
    """
    if jet3 is not None:
        warnings.warn("the 'jet3' argument of decode_workgroup_identity() is deprecated and ignored; the Admins SID is decoded the same way for every Jet version", DeprecationWarning, stacklevel=2)
    end = _WORKGROUP_PAYLOAD_OFFSET + _WORKGROUP_BLOCKS * _BLOCK_SIZE
    if len(sid_blob) < end:
        return None
    return _decode_workgroup_payload(sid_blob[_WORKGROUP_PAYLOAD_OFFSET:end])


# --- PID recovery ------------------------------------------------------------


def decode_pid(sid_field: bytes) -> str:
    """Recover the Personal ID (PID) from an account's SID field.

    Algorithm ported from thewd-hub ``aspwsupport.cpp`` ``recoverPID()`` (v1.01).
    """
    pid_length = len(sid_field)
    if pid_length <= _UTF16LE_CHAR_SIZE:
        return ""

    buf = bytearray(sid_field)

    if buf[0] == _PID_MARKER_FF:
        buf = buf[1:]
        pid_length -= 1
        base_value = _PID_DEFAULT_BASE
    else:
        base_value = buf[1]
        buf = buf[_UTF16LE_CHAR_SIZE:]
        pid_length -= _UTF16LE_CHAR_SIZE

    if pid_length <= 0 or base_value > pid_length:
        return ""

    sub_value = pid_length - base_value
    if sub_value == 0:
        return ""

    xor_value = (_PID_MAGIC // sub_value) & 0xFF
    for i in range(pid_length):
        buf[i] ^= (xor_value * i) & 0xFF

    shift_right = (sub_value % 7) + 1
    shift_left = _BLOCK_SIZE - shift_right
    last_value = (buf[pid_length - 1] << shift_left) & 0xFF
    for i in range(pid_length):
        current = buf[i]
        buf[i] = (last_value | (current >> shift_right)) & 0xFF
        last_value = (current << shift_left) & 0xFF

    split1 = pid_length - (pid_length >> 1)
    split2 = pid_length - split1
    reversed_buf = bytearray(pid_length)
    reversed_buf[:split2] = buf[split1 : split1 + split2]
    reversed_buf[split2:] = buf[:split1]

    increment = 1 if base_value <= 1 else sub_value // (base_value - 1)
    recovered = bytearray(base_value)
    idx = 0
    for i in range(base_value):
        recovered[base_value - 1 - i] = reversed_buf[idx]
        idx += 1 + increment

    return bytes(recovered).decode("ascii", errors="replace").rstrip("\x00")


def encode_sid(pid: str, account_name: str) -> bytes:
    """Generate the full SID from a PID and account name.

    The pre-obfuscation buffer scatters reversed PID chars at stride positions
    and fills the gaps with account name chars. The stride is determined by
    ``sub_value // (base_value - 1)`` where sub_value = name_length. Then the
    buffer is obfuscated with split-and-swap, circular bit-shift, and XOR.
    Confirmed byte-identical on 8 real test vectors from lab ``.mdw`` files.
    """
    pid_bytes = pid.encode("ascii")
    name_bytes = account_name.encode("ascii")
    base_value = len(pid_bytes)
    if base_value == 0:
        return b""

    data_length = base_value + len(name_bytes)
    sub_value = len(name_bytes)
    if sub_value <= 0:
        return b""

    increment = 1 if base_value <= 1 else sub_value // (base_value - 1)

    # Scatter reversed PID at stride positions, fill gaps with name chars.
    raw = bytearray(data_length)
    name_idx = 0
    stride_pos = 0
    for i in range(base_value):
        raw[stride_pos] = pid_bytes[base_value - 1 - i]
        for j in range(increment):
            fill_pos = stride_pos + 1 + j
            if fill_pos < data_length and name_idx < len(name_bytes):
                raw[fill_pos] = name_bytes[name_idx]
                name_idx += 1
        stride_pos += 1 + increment
    while name_idx < len(name_bytes) and stride_pos < data_length:
        raw[stride_pos] = name_bytes[name_idx]
        name_idx += 1
        stride_pos += 1

    return _apply_obfuscation(raw, base_value)


def encode_pid(pid: str, total_length: int | None = None) -> bytes:
    """Encode a PID into an obfuscated SID field (without account name).

    For a full SID with account name, use ``encode_sid()`` instead.
    This produces a SID where the name portion is zero-filled.
    """
    pid_bytes = pid.encode("ascii")
    base_value = len(pid_bytes)
    if base_value == 0:
        return b""

    if total_length is None:
        total_length = base_value + (base_value // 2) + 1
    sub_value = total_length - base_value
    if sub_value <= 0:
        total_length = base_value + 1

    raw = bytearray(pid_bytes[::-1] + b"\x00" * (total_length - base_value))
    return _apply_obfuscation(raw, base_value)


def _apply_obfuscation(raw: bytearray, base_value: int) -> bytes:
    """Apply the obfuscation layers to raw SID data."""
    data_length = len(raw)
    sub_value = data_length - base_value
    if sub_value <= 0:
        return b""

    split1 = data_length - (data_length >> 1)
    split2 = data_length - split1
    buf = bytearray(data_length)
    buf[:split1] = raw[split2:]
    buf[split1 : split1 + split2] = raw[:split2]

    shift_right = (sub_value % 7) + 1
    shift_left = _BLOCK_SIZE - shift_right
    last_value = (buf[0] >> shift_left) & 0xFF
    for i in range(data_length - 1, -1, -1):
        current = buf[i]
        buf[i] = ((current << shift_right) | last_value) & 0xFF
        last_value = (current >> shift_left) & 0xFF

    xor_value = (_PID_MAGIC // sub_value) & 0xFF
    for i in range(data_length):
        buf[i] ^= (xor_value * i) & 0xFF

    return bytes([0xFE, base_value]) + bytes(buf)


# --- MDW file parsing --------------------------------------------------------


@dataclass(frozen=True)
class MdwAccount:
    """A decoded account from a workgroup (.mdw) file."""

    name: str
    password: str
    pid: str
    is_group: bool
    is_builtin: bool


@dataclass(frozen=True)
class MdwFile:
    """Complete decoded workgroup file contents."""

    jet3: bool
    accounts: list[MdwAccount]
    workgroup: WorkgroupIdentity | None


def is_mdw(data: bytes) -> bool:
    """Return True if ``data`` starts with the Jet workgroup signature."""
    end = _MDW_SIGNATURE_OFFSET + len(_MDW_SIGNATURE)
    return len(data) >= end and data[_MDW_SIGNATURE_OFFSET:end] == _MDW_SIGNATURE


@dataclass(frozen=True)
class _JetLayout:
    """Per-engine page geometry (mdbtools ``HACKING``, Jackcess ``JetFormat``; confirmed on engine-written files)."""

    page_size: int
    data_row_count: int  # data page: row count, followed by the row-offset table
    table_row_count: int  # table definition: number of live rows
    table_column_count: int
    table_index_count: int
    table_columns: int  # table definition: first index entry; the column entries follow them
    index_entry_size: int
    column_entry_size: int
    column_number: int  # within a column entry: column number, which is also its null-mask bit
    column_var_index: int  # within a column entry: position in a row's variable-offset table
    width: int  # bytes per in-row count or offset, and per column-name length prefix
    encoding: str


_JET3 = _JetLayout(page_size=0x800, data_row_count=0x08, table_row_count=12, table_column_count=25, table_index_count=31, table_columns=43, index_entry_size=8, column_entry_size=18, column_number=1, column_var_index=3, width=1, encoding="cp1252")
_JET4 = _JetLayout(page_size=0x1000, data_row_count=0x0C, table_row_count=16, table_column_count=45, table_index_count=51, table_columns=63, index_entry_size=12, column_entry_size=25, column_number=5, column_var_index=7, width=2, encoding="utf-16-le")
_LAYOUTS: dict[int, _JetLayout] = {_JET3_VERSION: _JET3, _JET4_VERSION: _JET4}


@dataclass(frozen=True)
class _JetColumn:
    """Where one column lives inside a row."""

    number: int
    var_index: int


@dataclass(frozen=True)
class _JetTable:
    """A table definition: its page, declared row count, and columns by name."""

    page: int
    row_count: int
    columns: dict[str, _JetColumn]


@dataclass(frozen=True)
class _JetRow:
    """A row split into its null mask and variable-length column offsets."""

    body: bytes
    column_count: int
    null_mask: bytes
    offsets: list[int]

    def flag(self, column: _JetColumn) -> bool:
        """Null-mask bit: set when the column holds a value; for a boolean column it is the value."""
        return column.number < self.column_count and bool(self.null_mask[column.number // 8] >> (column.number % 8) & 1)

    def value(self, column: _JetColumn) -> bytes | None:
        """Bytes of a variable-length column, or ``None`` when it is null or out of range."""
        if not self.flag(column) or column.var_index + 1 >= len(self.offsets):
            return None
        start, end = self.offsets[column.var_index], self.offsets[column.var_index + 1]
        return self.body[start:end] if start <= end <= len(self.body) else None


class _JetFile:
    """Read-only view of a Jet 3/4 database: decoded pages, table definitions, rows."""

    def __init__(self, data: bytes, layout: _JetLayout) -> None:
        """Recover the page-encoding key from the RC4-obfuscated header."""
        self._data = data
        self.layout = layout
        header = _rc4(_MDW_RC4_KEY, data[_MDW_RC4_REGION_START : _MDW_RC4_REGION_START + _MDW_RC4_REGION_LEN])
        self._key = _uint(header, _MDW_ENCODING_KEY_OFFSET - _MDW_RC4_REGION_START, _MDW_ENCODING_KEY_SIZE)
        self.page_count = len(data) // layout.page_size

    def page(self, number: int, size: int | None = None) -> bytes:
        """Return the first ``size`` decoded bytes of page ``number`` (the whole page by default).

        An encoded database RC4-encrypts every page after the header with
        ``encoding_key XOR page_number``; a zero key means the pages are plain.
        """
        start = number * self.layout.page_size
        raw = self._data[start : start + (size or self.layout.page_size)]
        if self._key == 0:
            return raw
        return _rc4((self._key ^ number).to_bytes(_MDW_ENCODING_KEY_SIZE, "little"), raw)

    def table(self, number: int) -> _JetTable | None:
        """Read the column list from the table-definition page ``number``."""
        layout = self.layout
        page = self.page(number)
        column_count = _uint(page, layout.table_column_count, 2)
        entries = layout.table_columns + _uint(page, layout.table_index_count, 4) * layout.index_entry_size
        cursor = entries + column_count * layout.column_entry_size
        columns: dict[str, _JetColumn] = {}
        for index in range(column_count):
            name_end = cursor + layout.width + _uint(page, cursor, layout.width)
            if name_end > len(page):
                return None
            entry = entries + index * layout.column_entry_size
            name = page[cursor + layout.width : name_end].decode(layout.encoding, errors="replace")
            columns[name] = _JetColumn(number=_uint(page, entry + layout.column_number, 2), var_index=_uint(page, entry + layout.column_var_index, 2))
            cursor = name_end
        return _JetTable(page=number, row_count=_uint(page, layout.table_row_count, 4), columns=columns)

    def find_table(self, required: frozenset[str]) -> tuple[_JetTable, list[int]] | None:
        """Locate the table that has every ``required`` column, with the data pages it owns."""
        tables: list[int] = []
        owned: dict[int, list[int]] = {}
        for number in range(1, self.page_count):
            head = self.page(number, _PAGE_PROBE_SIZE)
            if head[0] == _PAGE_TYPE_TABLE:
                tables.append(number)
            elif head[0] == _PAGE_TYPE_DATA:
                owned.setdefault(_uint(head, _PAGE_OWNER_OFFSET, 4), []).append(number)
        for number in tables:
            table = self.table(number)
            if table is not None and required.issubset(table.columns):
                return table, owned.get(number, [])
        return None

    def rows(self, pages: list[int]) -> Iterator[_JetRow]:
        """Yield every live row stored on the given data pages."""
        for number in pages:
            page = self.page(number)
            for slot in range(_uint(page, self.layout.data_row_count, 2)):
                body = self._live_row(page, slot)
                row = None if body is None else _crack_row(self.layout, body)
                if row is not None:
                    yield row

    def _live_row(self, page: bytes, slot: int) -> bytes | None:
        """Return the body of a live row, following the pointer when the engine relocated it."""
        entry = _row_slot(self.layout, page, slot)
        if entry is None or entry[0] & _ROW_DELETED:
            return None
        flags, body = entry
        if not flags & _ROW_OVERFLOW:
            return body
        target = _uint(body, 1, _ROW_POINTER_SIZE - 1)
        if len(body) < _ROW_POINTER_SIZE or not 0 < target < self.page_count:
            return None
        moved = _row_slot(self.layout, self.page(target), body[0])
        return None if moved is None or moved[0] & _ROW_OVERFLOW else moved[1]


def _uint(buf: bytes, offset: int, size: int) -> int:
    """Read a little-endian unsigned integer."""
    return int.from_bytes(buf[offset : offset + size], "little")


def _row_slot(layout: _JetLayout, page: bytes, slot: int) -> tuple[int, bytes] | None:
    """Return ``(flags, bytes)`` for one entry of a data page's row-offset table."""
    entry = layout.data_row_count + 2 + 2 * slot
    if slot >= _uint(page, layout.data_row_count, 2) or entry + 2 > len(page):
        return None
    raw = _uint(page, entry, 2)
    # Rows are allocated downwards from the end of the page, so a row ends
    # where the row of the previous slot starts.
    end = len(page) if slot == 0 else _uint(page, entry - 2, 2) & _ROW_OFFSET_MASK
    return raw & ~_ROW_OFFSET_MASK, page[raw & _ROW_OFFSET_MASK : end]


def _crack_row(layout: _JetLayout, body: bytes) -> _JetRow | None:
    """Split a row into its null mask and variable-offset table, both stored at its tail.

    Layout: column count, fixed data, variable data, then (read backwards from
    the end) the null mask, the variable-column count, and one offset per
    variable column plus a final end-of-data offset.
    """
    width = layout.width
    column_count = _uint(body, 0, width)
    mask_start = len(body) - (column_count + 7) // 8
    count_at = mask_start - width
    if count_at < width:
        return None
    var_count = _uint(body, count_at, width)
    if count_at - (var_count + 1) * width < width:
        return None
    offsets = [_uint(body, count_at - (index + 1) * width, width) for index in range(var_count + 1)]
    return _JetRow(body=body, column_count=column_count, null_mask=body[mask_start:], offsets=offsets)


def _account(layout: _JetLayout, table: _JetTable, row: _JetRow) -> tuple[MdwAccount, bytes] | None:
    """Decode one ``MSysAccounts`` row; also returns the raw SID."""
    raw_name = row.value(table.columns["Name"])
    if raw_name is None:
        return None
    name = raw_name.decode(layout.encoding, errors="replace").rstrip("\x00")
    sid = row.value(table.columns["SID"]) or b""
    is_group = row.flag(table.columns["FGroup"])
    field = None if is_group else row.value(table.columns["Password"])
    password = "" if field is None or len(field) == 0 else decode_password(field, jet3=layout is _JET3)
    # The Admins group SID is the workgroup identity, not an obfuscated PID.
    is_admins = is_group and name == _ADMINS_GROUP
    pid = decode_pid(sid) if len(sid) > _UTF16LE_CHAR_SIZE and not is_admins else ""
    is_builtin = name.lower() in _BUILTIN_USERS or name.lower() in _BUILTIN_GROUPS
    return MdwAccount(name=name, password=password, pid=pid, is_group=is_group, is_builtin=is_builtin), sid


def parse_mdw(data: bytes) -> MdwFile | None:
    """Parse a complete ``.mdw`` file and decode all accounts.

    Returns ``None`` if the file is not a valid Jet workgroup database.
    Handles both Jet 3 (Access 95/97) and Jet 4 (Access 2000+) formats.

    Accounts are read from every data page owned by the ``MSysAccounts``
    table, which is located through its table definition rather than at a
    fixed file offset, so workgroups of any size are enumerated in full.
    """
    if not is_mdw(data) or len(data) <= _JET_VERSION_OFFSET:
        return None
    layout = _LAYOUTS.get(data[_JET_VERSION_OFFSET])
    if layout is None:
        return None
    jet = _JetFile(data, layout)
    located = jet.find_table(_ACCOUNT_COLUMNS)
    if located is None:
        return None
    table, pages = located

    accounts: list[MdwAccount] = []
    workgroup: WorkgroupIdentity | None = None
    for row in jet.rows(pages):
        decoded = _account(layout, table, row)
        if decoded is None:
            continue
        account, sid = decoded
        accounts.append(account)
        if account.is_group and account.name == _ADMINS_GROUP:
            workgroup = decode_workgroup_identity(sid)

    if len(accounts) != table.row_count:
        logger.warning("MSysAccounts declares %d rows but %d were decoded; the account list may be incomplete", table.row_count, len(accounts))
    return MdwFile(jet3=layout is _JET3, accounts=accounts, workgroup=workgroup)
