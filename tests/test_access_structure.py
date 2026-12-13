# SPDX-License-Identifier: Apache-2.0
"""Structure-level tests for the Access / Jet / ACE / Money handler.

Every test reads a real engine-written file from ``tests/corpus/``. Where a
state has no sample (a VBA project locked with a password, a linked table, an
encoded copy of a particular database), the test derives one from a real file by
rewriting rows, long values or pages the way the engine lays them out, and the
result is checked against mdbtools, an independent reader, whenever it is
installed.
"""

from __future__ import annotations

import base64
import io
import json
import shutil
import struct
import subprocess
from pathlib import Path

import olefile
import pytest

from office_password_toolkit.crypto import jet, msisam, vba
from office_password_toolkit.crypto.ciphers import rc4
from office_password_toolkit.crypto.uls import parse_mdw
from office_password_toolkit.errors import UnreadableFileError, WrongPasswordError
from office_password_toolkit.formats import access
from office_password_toolkit.formats.access import AccessHandler, decode_jet_password, read_header
from office_password_toolkit.formats.mdw import MdwHandler
from office_password_toolkit.models import GateType, HashScheme, RecoveryClass

CORPUS = Path(__file__).parent / "corpus"
LAB = CORPUS / "lab"

needs_mdbtools = pytest.mark.skipif(shutil.which("mdb-json") is None, reason="mdbtools is not installed")

HANDLER = AccessHandler()
_ZERO_CLSID = "{00000000-0000-0000-0000-000000000000}"
_VBA_PASSWORD = "Macro1234_"
_VBA_SALT = bytes.fromhex("11223344")


# --- mdbtools, the independent reader ---------------------------------------------


def _mdb_tables(path: Path) -> list[str]:
    out = subprocess.run(["mdb-tables", "-1", "-S", str(path)], capture_output=True, text=True, check=True).stdout
    return sorted(out.splitlines())


def _mdb_rows(path: Path, table: str) -> list[dict]:
    out = subprocess.run(["mdb-json", str(path), table], capture_output=True, check=True).stdout
    return [json.loads(line) for line in out.decode("utf-8", "replace").splitlines() if line.strip()]


def _mdb_dump(path: Path, skip: frozenset[str] = frozenset()) -> dict[str, list[dict]]:
    return {table: _mdb_rows(path, table) for table in _mdb_tables(path) if table not in skip}


# --- this toolkit's reader ----------------------------------------------------------


def _reader(data: bytes) -> jet.JetFile:
    ace = data[4:19] == access.ACE_ENGINE_SIGNATURE
    return jet.JetFile(data, jet.layout_for(data[jet.VERSION_OFFSET]), key=0 if ace else None)


def _local_tables(reader: jet.JetFile) -> dict[str, jet.JetTable]:
    return {entry.name: reader.definition(entry.table_page) for entry in reader.catalog() if entry.kind == jet.OBJECT_TABLE}


def _gate_kinds(path: Path) -> list[tuple[GateType, RecoveryClass]]:
    return [(gate.gate, gate.recovery) for gate in HANDLER.gates(path)]


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


# --- deriving files from real ones ---------------------------------------------------


def _patch_header(data: bytes, edits: dict[int, bytes]) -> bytes:
    """Change bytes of the header as the engine sees them, under the RC4 header mask."""
    layout = jet.layout_for(data[jet.VERSION_OFFSET])
    header = bytearray(jet.unmask_header(data[: layout.page_size], layout))
    for offset, value in edits.items():
        header[offset : offset + len(value)] = value
    return jet.mask_header(bytes(header), layout) + data[layout.page_size :]


def _encode_database(data: bytes, key: int) -> bytes:
    """Encode a plain Jet database: store ``key`` in the header and RC4 every later page with key XOR page number."""
    layout = jet.layout_for(data[jet.VERSION_OFFSET])
    out = bytearray(_patch_header(data, {jet.ENCODING_KEY_OFFSET: key.to_bytes(4, "little")}))
    for number in range(1, len(data) // layout.page_size):
        start = number * layout.page_size
        out[start : start + layout.page_size] = rc4((key ^ number).to_bytes(4, "little"), data[start : start + layout.page_size])
    return bytes(out)


def _pack_row(layout: jet.JetLayout, column_count: int, fixed: bytes, values: list[bytes], mask: bytes) -> bytes:
    """Serialise a row: column count, fixed area, variable values, offset table, variable count, null mask.

    Jet 3 offsets are one byte each, so a row that passes 255 bytes also gets a
    jump table: for every 256-byte boundary, the index of the first offset
    beyond it, stored next to the variable count with the lowest index last.
    """
    width = layout.width
    offsets = [width + len(fixed)]
    for value in values:
        offsets.append(offsets[-1] + len(value))
    head = column_count.to_bytes(width, "little") + fixed + b"".join(values)
    if width == 2:
        table = b"".join(offset.to_bytes(2, "little") for offset in reversed(offsets))
        return head + table + len(values).to_bytes(2, "little") + mask
    jumps: list[int] = []
    for index, offset in enumerate(offsets):
        jumps += [index] * ((offset >> 8) - len(jumps))
    body = head + bytes(offset & 0xFF for offset in reversed(offsets)) + bytes(reversed(jumps)) + bytes([len(values)]) + mask
    assert (len(body) - 1) // 256 == len(jumps), "row would need a filler jump entry; pick other lengths"
    return body


def _slot_of(image: bytes, layout: jet.JetLayout, origin: int) -> tuple[int, int]:
    """Return ``(page, slot)`` of the row whose body starts at file offset ``origin``."""
    number, start = divmod(origin, layout.page_size)
    page = image[number * layout.page_size : (number + 1) * layout.page_size]
    for slot in range(jet.uint(page, layout.data_row_count, 2)):
        if jet.uint(page, layout.data_row_count + 2 + 2 * slot, 2) & jet.ROW_OFFSET_MASK == start:
            return number, slot
    raise AssertionError("row not found on its page")


def _replace_row(image: bytearray, layout: jet.JetLayout, number: int, slot: int, body: bytes) -> None:
    """Replace one row of a data page, moving the rows stored below it and fixing their offsets and the free-space count."""
    base = number * layout.page_size
    table = base + layout.data_row_count + 2
    count = jet.uint(image, base + layout.data_row_count, 2)
    offsets = [jet.uint(image, table + 2 * index, 2) for index in range(count)]
    start = offsets[slot] & jet.ROW_OFFSET_MASK
    end = layout.page_size if slot == 0 else offsets[slot - 1] & jet.ROW_OFFSET_MASK
    delta = len(body) - (end - start)
    lowest = min(offset & jet.ROW_OFFSET_MASK for offset in offsets)
    free = jet.uint(image, base + 2, 2)
    assert free >= delta, "page has no room for the larger row"
    below = bytes(image[base + lowest : base + start])
    image[base + lowest - delta : base + start - delta] = below
    image[base + start - delta : base + end] = body
    for index in range(slot, count):
        flags = offsets[index] & ~jet.ROW_OFFSET_MASK
        struct.pack_into("<H", image, table + 2 * index, flags | ((offsets[index] & jet.ROW_OFFSET_MASK) - delta))
    struct.pack_into("<H", image, base + 2, free - delta)


def _inline_memo(raw: bytes) -> bytes:
    """A memo value stored inside the row: length with the inline flag, two unused words, the text."""
    return struct.pack("<III", len(raw) | 0x80000000, 0, 0) + raw


def _link_table(data: bytes, name: str, *, connect: str, database: str, foreign: str, kind: int = jet.OBJECT_LINKED_TABLE) -> bytes:
    """Turn the catalog row of table ``name`` into a linked-table row with a connection string.

    Only non-indexed columns change (Type, Connect, Database, ForeignName), so
    the catalog indexes stay valid.
    """
    layout = jet.layout_for(data[jet.VERSION_OFFSET])
    reader = _reader(data)
    catalog = reader.definition(jet.CATALOG_PAGE)
    columns = catalog.columns
    row = next(r for r in reader.table_rows(catalog) if reader.text(r.value(columns["Name"])) == name)
    values = [row.body[row.offsets[index] : row.offsets[index + 1]] for index in range(len(row.offsets) - 1)]
    fixed = bytearray(row.body[layout.width : row.offsets[0]])
    mask = bytearray(row.null_mask)

    def put(column_name: str, raw: bytes) -> None:
        column = columns[column_name]
        values[column.var_index] = raw
        mask[column.number // 8] |= 1 << (column.number % 8)

    put("Connect", _inline_memo(connect.encode(reader.encoding)))
    put("Database", _inline_memo(database.encode(reader.encoding)))
    put("ForeignName", foreign.encode(reader.encoding))
    struct.pack_into("<h", fixed, columns["Type"].fixed_offset, kind)
    image = bytearray(data)
    number, slot = _slot_of(data, layout, row.origin)
    _replace_row(image, layout, number, slot, _pack_row(layout, row.column_count, bytes(fixed), values, bytes(mask)))
    return bytes(image)


def _locked_project_text(text: str, *, password: str | None, drop_workspace: bool = False) -> str:
    """Rewrite a PROJECT stream to the state the VBA editor saves for a project locked for viewing.

    With a password the project id becomes the all-zero CLSID and ``DPB`` a
    Password Hash Data Structure ([MS-OVBA] Sections 2.3.1.2 and 2.3.1.16);
    without one only the ``CMG`` protection state is set. The optional
    ``[Workspace]`` section can be left out to keep the stream short.
    """
    proj_key = vba.project_key(_ZERO_CLSID) if password is not None else None
    payloads = {"CMG": b"\x01\x00\x00\x00", "GC": b"\xff"}
    if password is not None:
        payloads["DPB"] = vba.build_password_hash_structure(_VBA_SALT, vba.password_hash(password, _VBA_SALT))

    def rewrite(match) -> str:
        key, value = match.group(1), match.group(2)
        if key not in payloads:
            return match.group(0)
        raw = bytes.fromhex(value)
        own_key = raw[0] ^ raw[2]
        return f'{key}="{vba.encode_data_encryption(payloads[key], 0x30, proj_key if proj_key is not None else own_key)}"'

    out = access._PROJECT_LINE.sub(rewrite, text)
    if password is not None:
        start = out.index('ID="') + 4
        out = out[:start] + _ZERO_CLSID + out[start + len(_ZERO_CLSID) :]
    if drop_workspace and "\r\n[Workspace]" in out:
        out = out[: out.index("\r\n[Workspace]")]
    return out


def _projects(data: bytes) -> tuple[jet.JetFile, list[access._VbaProject]]:
    reader = _reader(data)
    return reader, access._vba_projects(reader, reader.catalog())


def _lock_storage_project(data: bytes, password: str | None) -> bytes:
    """Lock the VBA project of a database that keeps it in ``MSysAccessStorage``.

    The PROJECT stream is a long value held by one row of a long-value page:
    that row is replaced by the longer text and the length in the owning row's
    12-byte long-value header is updated.
    """
    layout = jet.layout_for(data[jet.VERSION_OFFSET])
    reader, (project,) = _projects(data)
    assert not project.compound
    table = reader.table_named("MSysAccessStorage")
    index = access._storage_rows(reader, table)
    node = next(entry for (_, name), entry in index.items() if name == "msysaccessstorage_root")
    for segment in access._PROJECT_PATH:
        node = index[node[0], segment.casefold()]
    column = table.columns["Lv"]
    field, position = node[1].value(column), node[1].position(column)
    descriptor, pointer = struct.unpack_from("<II", field)
    assert descriptor & 0x40000000, "expected the stream in a single long-value row"
    new = _locked_project_text(project.text, password=password).encode("latin-1")
    image = bytearray(data)
    _replace_row(image, layout, pointer >> 8, pointer & 0xFF, new)
    struct.pack_into("<I", image, position, len(new) | 0x40000000)
    return bytes(image)


def _lock_compound_project(data: bytes, password: str | None) -> bytes:
    """Lock the VBA project of a database that keeps it in the compound file of ``MSysAccessObjects``.

    The PROJECT stream lives in the compound file's mini stream. The new text
    is kept within the mini-sectors the stream already has, so only its bytes
    and the size in its directory entry change.
    """
    _, (project,) = _projects(data)
    assert project.compound
    blob = bytearray(project.payload)
    new = _locked_project_text(project.text, password=password, drop_workspace=password is not None).encode("latin-1")
    with olefile.OleFileIO(io.BytesIO(bytes(blob))) as ole:
        sid = ole._find(list(access._PROJECT_PATH))
        mini = ole.mini_sector_size
        assert -(-len(new) // mini) == -(-ole.direntries[sid].size // mini), "the stream would need another mini-sector"
        sector = ole.first_dir_sector
        for _ in range(sid // (ole.sector_size // 128)):
            sector = ole.fat[sector]
        entry = (sector + 1) * ole.sector_size + (sid % (ole.sector_size // 128)) * 128
    struct.pack_into("<I", blob, entry + 120, len(new))
    buffer = io.BytesIO(bytes(blob))
    with olefile.OleFileIO(buffer, write_mode=True) as ole:
        ole.write_stream(list(access._PROJECT_PATH), new)
    image = bytearray(data)
    access._write_extents(image, project.extents, buffer.getvalue())
    return bytes(image)


def _expected_vba_line() -> str:
    return f"{vba.password_hash(_VBA_PASSWORD, _VBA_SALT).hex()}:{_VBA_SALT.hex()}"


# --- the page reader against real files ---------------------------------------------

_READABLE = sorted(p for pattern in ("*.mdb", "*.MDB", "*.mde", "*.mda", "*.mdw", "*plain*.accdb", "*empty*.accdb", "*vba-pw.accdb", "*.accde") for p in LAB.glob(pattern))


@needs_mdbtools
@pytest.mark.parametrize("path", _READABLE, ids=lambda p: p.name)
def test_catalog_tables_and_rows_match_mdbtools(path: Path) -> None:
    reader = _reader(path.read_bytes())
    ours = {name: sum(1 for _ in reader.table_rows(table)) for name, table in _local_tables(reader).items()}
    assert sorted(ours) == _mdb_tables(path)
    assert ours == {name: len(_mdb_rows(path, name)) for name in ours}


@needs_mdbtools
@pytest.mark.parametrize("name", ["o2003__utility.mda", "o2003__db4.mdb", "o19.0__accdb-empty-v06.accdb", "o2003__db2.mdb"])
def test_long_values_match_mdbtools(name: str) -> None:
    """Inline, single-row and chained memo / OLE values are the bytes mdbtools exports."""
    path = LAB / name
    reader = _reader(path.read_bytes())
    for table_name, table in _local_tables(reader).items():
        long_columns = {n: c for n, c in table.columns.items() if c.kind in (0x0B, 0x0C)}
        if not long_columns:
            continue
        theirs = _mdb_rows(path, table_name)
        for column_name, column in long_columns.items():
            ours = []
            for row in reader.table_rows(table):
                value = reader.long_value(row, column)
                ours.append(b"" if value is None else value if column.kind == 0x0B else reader.text(value).encode())
            expected = []
            for record in theirs:
                value = record.get(column_name) or b""
                expected.append(base64.b64decode(value["$binary"]) if isinstance(value, dict) else value.encode() if value else b"")
            assert sorted(ours) == sorted(expected), (table_name, column_name)


def test_rows_come_from_the_usage_map_not_from_orphan_pages() -> None:
    """A dropped table leaves data pages behind; only the pages the live table's usage map lists are read."""
    data = (LAB / "o2003__mdb-vba-pw.mdb").read_bytes()
    reader = _reader(data)
    table = reader.table_named("MSysAccessObjects")
    assert table.page == 29
    assert reader.owned_pages(table) == [32, 33, 34, 35]
    orphans = [n for n in range(1, reader.page_count) if reader.page(n, 8)[0] == jet.PAGE_TYPE_DATA and jet.uint(reader.page(n, 8), 4, 4) == 17]
    assert orphans == [20, 21, 22, 25, 26, 27]  # owned by the definition at page 17, which is no longer a table
    assert reader.page(17, 1)[0] != jet.PAGE_TYPE_TABLE


def test_fixed_and_variable_columns_of_the_catalog() -> None:
    reader = _reader((LAB / "o2003__db1.mdb").read_bytes())
    entries = {entry.name: entry for entry in reader.catalog()}
    assert entries["MSysObjects"].table_page == jet.CATALOG_PAGE
    assert entries["Table1"].kind == jet.OBJECT_TABLE
    assert entries["Table1"].connect is None
    assert reader.definition(jet.CATALOG_PAGE).columns["Type"].fixed
    assert not reader.definition(jet.CATALOG_PAGE).columns["Name"].fixed


def test_compressed_text_is_expanded() -> None:
    assert jet.decode_text(b"\xff\xfeabc", "utf-16-le") == "abc"
    # One-byte run, NUL, two-byte run (U+0416), NUL, one-byte run.
    assert jet.decode_text(b"\xff\xfeab\x00\x16\x04\x00cd", "utf-16-le") == "ab\u0416cd"
    assert jet.decode_text("plain".encode("utf-16-le"), "utf-16-le") == "plain"


def test_truncated_database_is_unreadable_not_unprotected(tmp_path: Path) -> None:
    data = (LAB / "o2003__utility.mda").read_bytes()
    header_only = _write(tmp_path, "header-only.mdb", data[:4096])
    cut = _write(tmp_path, "cut.mda", data[: len(data) // 2])
    for path in (header_only, cut):
        with pytest.raises(UnreadableFileError):
            HANDLER.gates(path)
        with pytest.raises(UnreadableFileError):
            HANDLER.extract(path)
        with pytest.raises(UnreadableFileError):
            HANDLER.bypass(path, tmp_path / "out.mdb")
    with pytest.raises(UnreadableFileError):
        HANDLER.is_encrypted(_write(tmp_path, "short.mdb", data[:100]))
    with pytest.raises(UnreadableFileError):
        HANDLER.gates(tmp_path / "missing.mdb")


# --- the VBA project is reached through the catalog, and its state is decoded -------------

_UNLOCKED_VBA = [
    "o2003__db1.mdb",
    "o2003__db3.mdb",
    "o2003__db4.mdb",
    "o2003__db6.mdb",
    "o2003__mdb-vba-pw.mdb",
    "o2003__mdb-vba-unlocked.mdb",
    "o2003_WINDOWS_system32_ias_dnary.mdb",
    "o2003_WINDOWS_system32_ias_ias.mdb",
    "o2003_WINDOWS_SHELLNEW_ACCESS9.MDB",
    "o2003__compiled.mde",
    "o12.0__accdb-vba-pw.accdb",
    "o16.0__accdb-empty-v05.accdb",
    "o19.0__accdb-empty-v06.accdb",
]


@pytest.mark.parametrize("name", _UNLOCKED_VBA)
def test_unlocked_vba_project_is_not_a_gate(name: str) -> None:
    """Each of these holds a VBA project whose CMG is zero and whose DPB is the no-password sentinel."""
    path = LAB / name
    _, projects = _projects(path.read_bytes())
    assert len(projects) == 1
    assert projects[0].text.count("DPB=") == 1
    assert not access._vba_locked(projects[0])
    assert GateType.VBA_PROJECT not in [gate.gate for gate in HANDLER.gates(path)]
    assert HANDLER.extract(path) == []


def test_project_stream_location_per_storage_kind() -> None:
    _, (compound,) = _projects((LAB / "o2003__mdb-vba-pw.mdb").read_bytes())
    assert compound.compound
    assert compound.where == "VBA/VBAProject/PROJECT in the compound file of MSysAccessObjects"
    assert compound.text.startswith('ID="{7861F3D6-2C58-4DD1-A86E-A7F34BB8F001}"')
    _, (storage,) = _projects((LAB / "o12.0__accdb-vba-pw.accdb").read_bytes())
    assert not storage.compound
    assert storage.where == "VBA/VBAProject/PROJECT in MSysAccessStorage"
    assert 'Name="vba_locked"' in storage.text


def test_compound_file_length_comes_from_the_header_row() -> None:
    """The declared length is a whole compound file: header plus every sector olefile counts."""
    for name in ("o2003__mdb-vba-pw.mdb", "o2003_WINDOWS_SHELLNEW_ACCESS9.MDB", "o2003__mdb-vba-unlocked.mdb"):
        _, (project,) = _projects((LAB / name).read_bytes())
        with olefile.OleFileIO(io.BytesIO(project.payload)) as ole:
            assert len(project.payload) == (ole.nb_sect + 1) * ole.sector_size
            assert ole.exists("VBA/VBAProject/PROJECT")


def test_database_without_vba_storage_has_no_project() -> None:
    for name in ("o2003__mdb_pw_jet4.mdb", "o2003__db2.mdb", "o2010__accdb_plain.accdb"):
        _, projects = _projects((LAB / name).read_bytes())
        assert projects == []
    for name in ("mdb-vba-hash-2003.mdb", "mdb-vba-plaintext-2003.mdb"):
        _, projects = _projects((CORPUS / "protected" / name).read_bytes())
        assert projects == []


def test_microsoft_utility_addin_is_locked_without_a_password(tmp_path: Path) -> None:
    """UTILITY.MDA ships with CMG = 4 (protected by the editor) and no password."""
    path = LAB / "o2003__utility.mda"
    _, (project,) = _projects(path.read_bytes())
    values = access._project_values(project)
    assert vba.decode_data_encryption(values["CMG"]) == b"\x04\x00\x00\x00"
    assert vba.decode_data_encryption(values["DPB"]) == b"\x00"
    (gate,) = HANDLER.gates(path)
    assert (gate.gate, gate.recovery, gate.scheme, gate.hashcat_mode) == (GateType.VBA_PROJECT, RecoveryClass.STRIP, None, None)
    assert HANDLER.extract(path) == []
    out = tmp_path / "utility.unlocked.mda"
    assert HANDLER.bypass(path, out) == 1
    assert HANDLER.gates(out) == []
    _, (unlocked,) = _projects(out.read_bytes())
    assert len(unlocked.payload) == len(project.payload)
    assert {key: vba.decode_data_encryption(value) for key, value in access._project_values(unlocked).items()} == {"CMG": b"\x00" * 4, "DPB": b"\x00", "GC": b"\xff"}


@pytest.fixture(scope="module")
def locked_storage(tmp_path_factory: pytest.TempPathFactory) -> Path:
    data = _lock_storage_project((LAB / "o12.0__accdb-vba-pw.accdb").read_bytes(), _VBA_PASSWORD)
    return _write(tmp_path_factory.mktemp("vba"), "locked-storage.accdb", data)


@pytest.fixture(scope="module")
def locked_compound(tmp_path_factory: pytest.TempPathFactory) -> Path:
    data = _lock_compound_project((LAB / "o2003__mdb-vba-pw.mdb").read_bytes(), _VBA_PASSWORD)
    return _write(tmp_path_factory.mktemp("vba"), "locked-compound.mdb", data)


def _assert_hash_gate(path: Path) -> None:
    vba_gates = [gate for gate in HANDLER.gates(path) if gate.gate is GateType.VBA_PROJECT]
    assert [(g.recovery, g.scheme, g.hashcat_mode) for g in vba_gates] == [(RecoveryClass.STRIP, HashScheme.VBA_SHA1, 110)]
    (extracted,) = HANDLER.extract(path)
    assert (extracted.gate, extracted.hashcat_mode, extracted.value) == (GateType.VBA_PROJECT, 110, _expected_vba_line())
    assert extracted.opt_value == f"$office-vba$*sha1*{vba.password_hash(_VBA_PASSWORD, _VBA_SALT).hex()}*{_VBA_SALT.hex()}"


def test_locked_project_in_storage_table(locked_storage: Path, tmp_path: Path) -> None:
    _assert_hash_gate(locked_storage)
    out = tmp_path / "unlocked.accdb"
    assert HANDLER.bypass(locked_storage, out) == 1
    assert HANDLER.gates(out) == []
    assert HANDLER.extract(out) == []
    assert out.stat().st_size == locked_storage.stat().st_size


@needs_mdbtools
def test_locked_storage_fixture_is_a_valid_database(locked_storage: Path, tmp_path: Path) -> None:
    """mdbtools reads the derived file and the unlocked copy; only the PROJECT row differs from the source."""
    source = LAB / "o12.0__accdb-vba-pw.accdb"
    skip = frozenset({"MSysAccessStorage"})
    assert _mdb_dump(locked_storage, skip) == _mdb_dump(source, skip)

    def streams(path: Path) -> dict[int, bytes]:
        return {row["Id"]: base64.b64decode(row["Lv"]["$binary"]) if isinstance(row.get("Lv"), dict) else b"" for row in _mdb_rows(path, "MSysAccessStorage")}

    before, after = streams(source), streams(locked_storage)
    changed = [key for key in before if before[key] != after[key]]
    assert len(changed) == 1
    assert b'DPB="' in after[changed[0]] and after[changed[0]].startswith(b'ID="' + _ZERO_CLSID.encode())
    out = tmp_path / "unlocked.accdb"
    HANDLER.bypass(locked_storage, out)
    assert _mdb_dump(out, skip) == _mdb_dump(source, skip)
    assert len(streams(out)[changed[0]]) == len(after[changed[0]])


def test_live_hash_is_found_behind_a_stale_copy(locked_compound: Path, tmp_path: Path) -> None:
    """The first ``DPB=`` in the file sits on a page of a dropped table and says "no password"; the live project is locked."""
    data = locked_compound.read_bytes()
    first = data.find(b'DPB="')
    stale_page = first // 4096
    assert jet.uint(data, stale_page * 4096 + 4, 4) == 17  # the dropped table definition
    assert vba.decode_data_encryption(data[first + 5 : data.index(b'"', first + 5)].decode()) == b"\x00"
    _assert_hash_gate(locked_compound)
    out = tmp_path / "unlocked.mdb"
    assert HANDLER.bypass(locked_compound, out) == 2  # the header password and the VBA lock
    assert HANDLER.gates(out) == []
    _, (project,) = _projects(out.read_bytes())
    with olefile.OleFileIO(io.BytesIO(project.payload)) as ole:
        assert ole.exists("VBA/VBAProject/VBA/dir")


@needs_mdbtools
def test_locked_compound_fixture_is_a_valid_database(locked_compound: Path) -> None:
    source = LAB / "o2003__mdb-vba-pw.mdb"
    skip = frozenset({"MSysAccessObjects"})
    assert _mdb_dump(locked_compound, skip) == _mdb_dump(source, skip)
    assert len(_mdb_rows(locked_compound, "MSysAccessObjects")) == len(_mdb_rows(source, "MSysAccessObjects"))


def test_hash_left_on_an_orphan_page_is_not_reported(tmp_path: Path) -> None:
    """A password hash that survives only on a page of a dropped table belongs to no project."""
    data = bytearray((LAB / "o2003__mdb-vba-pw.mdb").read_bytes())
    first = data.find(b'DPB="')
    assert jet.uint(data, (first // 4096) * 4096 + 4, 4) == 17
    stale = vba.encode_data_encryption(vba.build_password_hash_structure(_VBA_SALT, vba.password_hash("old", _VBA_SALT)), 0x30, 0xAC)
    planted = f'DPB="{stale}"\r\n'.encode()
    data[first : first + len(planted)] = planted
    path = _write(tmp_path, "orphan-hash.mdb", bytes(data))
    assert vba.extract_vba_hash(stale) is not None
    assert HANDLER.extract(path) == []
    assert GateType.VBA_PROJECT not in [gate.gate for gate in HANDLER.gates(path)]


def test_undecodable_protection_state_is_an_error(tmp_path: Path) -> None:
    data = bytearray((LAB / "o12.0__accdb-vba-pw.accdb").read_bytes())
    position = data.find(b'CMG="E8EA')
    data[position + 5 : position + 7] = b"ZZ"
    with pytest.raises(UnreadableFileError, match="CMG"):
        HANDLER.gates(_write(tmp_path, "bad-cmg.accdb", bytes(data)))


# --- encoded databases are read through decoded pages ------------------------------------


def test_engine_written_encoded_databases() -> None:
    jet3 = LAB / "o2003__mdb-jet3-v30-encoded-accounts.mdb"
    assert HANDLER.is_encrypted(jet3) is False
    (gate,) = HANDLER.gates(jet3)
    assert (gate.gate, gate.recovery) == (GateType.ENCODING, RecoveryClass.DECODE)
    assert "page encoding" in gate.note and "No password" in gate.note
    assert HANDLER.recover_password(jet3) is None
    jet4 = LAB / "o2003__db4.mdb"
    assert _gate_kinds(jet4) == [(GateType.OPEN, RecoveryClass.DECODE), (GateType.ENCODING, RecoveryClass.DECODE)]
    assert HANDLER.recover_password(jet4) == "open123"


@pytest.mark.parametrize("name", ["o2003__db4.mdb", "o2003__mdb-jet3-v30-encoded-accounts.mdb"])
def test_bypass_and_decrypt_write_decoded_pages(name: str, tmp_path: Path) -> None:
    source = LAB / name
    before = source.read_bytes()
    layout = jet.layout_for(before[jet.VERSION_OFFSET])
    expected = _reader(before).decoded_image()
    for index, action in enumerate((lambda out: HANDLER.bypass(source, out), lambda out: HANDLER.decrypt(source, out, ""))):
        out = tmp_path / f"{index}-{name}"
        action(out)
        data = out.read_bytes()
        assert data[layout.page_size :] == bytes(expected[layout.page_size :])
        header = jet.unmask_header(data[: layout.page_size], layout)
        assert jet.uint(header, jet.ENCODING_KEY_OFFSET, 4) == 0
        assert not _reader(data).encoded
        assert HANDLER.gates(out) == []
        assert HANDLER.recover_password(out) is None
    assert source.read_bytes() == before


@needs_mdbtools
@pytest.mark.parametrize("name", ["o2003__db4.mdb", "o2003__mdb-jet3-v30-encoded-accounts.mdb"])
def test_decoded_output_reads_like_the_encoded_input(name: str, tmp_path: Path) -> None:
    out = tmp_path / name
    HANDLER.bypass(LAB / name, out)
    assert _mdb_dump(out) == _mdb_dump(LAB / name)


def test_encoding_hides_nothing_from_the_handler(tmp_path: Path) -> None:
    """An encoded copy reports the same VBA gate and linked-table password as the plain original."""
    locked = (LAB / "o2003__utility.mda").read_bytes()
    encoded = _write(tmp_path, "utility.encoded.mda", _encode_database(locked, 0x5A3C9E17))
    assert b"CMG=" in locked and b"CMG=" not in encoded.read_bytes()
    assert _gate_kinds(encoded) == [(GateType.ENCODING, RecoveryClass.DECODE), (GateType.VBA_PROJECT, RecoveryClass.STRIP)]
    out = tmp_path / "utility.out.mda"
    assert HANDLER.bypass(encoded, out) == 2
    assert HANDLER.gates(out) == []
    linked = _link_table((LAB / "o2003__db3.mdb").read_bytes(), "Table1", connect="MS Access;PWD=S3cretBackend;", database=r"C:\Data\backend.mdb", foreign="Customers")
    encoded_link = _write(tmp_path, "linked.encoded.mdb", _encode_database(linked, 0x0BADF00D))
    notes = [gate.note for gate in HANDLER.gates(encoded_link)]
    assert "Linked table cached password: 'S3cretBackend'" in notes


@needs_mdbtools
def test_encoded_twin_is_a_valid_database(tmp_path: Path) -> None:
    source = LAB / "o2003__utility.mda"
    encoded = _write(tmp_path, "utility.encoded.mda", _encode_database(source.read_bytes(), 0x5A3C9E17))
    assert _mdb_tables(encoded) == _mdb_tables(source)
    assert _mdb_rows(encoded, "MSysAccessStorage") == _mdb_rows(source, "MSysAccessStorage")


def test_decrypt_checks_the_header_password(tmp_path: Path) -> None:
    source = LAB / "o2003__mdb-jet4-default-pw.mdb"
    with pytest.raises(WrongPasswordError, match="does not match"):
        HANDLER.decrypt(source, tmp_path / "bad.mdb", "wrong")
    assert not (tmp_path / "bad.mdb").exists()
    out = tmp_path / "out.mdb"
    HANDLER.decrypt(source, out, "DbOpen1234_")
    assert HANDLER.recover_password(out) is None
    assert HANDLER.gates(out) == []


def test_clearing_a_jet4_password_gives_the_header_of_the_engine_written_twin(tmp_path: Path) -> None:
    """``-v40-pw`` is ``-default-plain`` with a password set: without it the password field is the creation-date mask again."""
    out = tmp_path / "out.mdb"
    assert HANDLER.bypass(LAB / "o2003__mdb-jet4-v40-pw.mdb", out) == 1
    ours = jet.unmask_header(out.read_bytes()[:4096], jet.JET4)
    twin = jet.unmask_header((LAB / "o2003__mdb-jet4-default-plain.mdb").read_bytes()[:4096], jet.JET4)
    assert ours[:0xE00] == twin[:0xE00]  # the bytes from 0xE00 on are per-session commit counters


def test_clearing_a_jet3_password_gives_the_header_of_the_engine_written_twin(tmp_path: Path) -> None:
    out = tmp_path / "out.mdb"
    assert HANDLER.bypass(LAB / "o2003__mdb-jet3-v30-pw.mdb", out) == 1
    ours = jet.unmask_header(out.read_bytes()[:2048], jet.JET3)
    twin = jet.unmask_header((LAB / "o2003__mdb-jet3-v30-plain.mdb").read_bytes()[:2048], jet.JET3)
    assert ours[:0x600] == twin[:0x600]


def test_bypass_with_nothing_to_remove_copies(tmp_path: Path) -> None:
    source = LAB / "o2003__mdb-jet4-default-plain.mdb"
    out = tmp_path / "copy.mdb"
    assert HANDLER.bypass(source, out) == 0
    assert out.read_bytes() == source.read_bytes()


# --- Money files ---------------------------------------------------------------------------

MONEY_2001 = LAB / "money2001-pwd.mny"
MONEY_2008 = LAB / "money2008-pwd.mny"


def test_money_2001_pages_are_encoded_with_a_header_derived_key() -> None:
    data = MONEY_2001.read_bytes()
    assert msisam.is_header_keyed(data[:4096]) and not msisam.is_msisam_encrypted(data[:4096])
    assert msisam.header_page_key(data[:4096]) == 0x7E749E9F
    assert data[2 * 4096] != jet.PAGE_TYPE_TABLE  # stored encoded: a plain reader sees no catalog
    reader = msisam.header_keyed_reader(data)
    assert [reader.page(n, 1)[0] for n in range(1, 7)] == [1, 2, 2, 2, 2, 1]
    assert reader.page(15) == data[15 * 4096 : 16 * 4096]  # pages after 14 are stored plain
    names = {entry.name for entry in reader.catalog()}
    assert {"ACCT", "ADDR", "MSysObjects"} <= names
    assert HANDLER.is_encrypted(MONEY_2001) is False
    assert _gate_kinds(MONEY_2001) == [(GateType.OPEN, RecoveryClass.DECODE), (GateType.ENCODING, RecoveryClass.DECODE)]
    assert HANDLER.recover_password(MONEY_2001) == "TEST12345"
    assert HANDLER.extract(MONEY_2001) == []


@pytest.mark.parametrize("action", ["bypass", "decrypt"])
def test_money_2001_is_decoded_to_a_plain_jet_database(action: str, tmp_path: Path) -> None:
    before = MONEY_2001.read_bytes()
    out = tmp_path / "money2001.mny"
    if action == "bypass":
        assert HANDLER.bypass(MONEY_2001, out) == 2  # page encoding and the header password
    else:
        HANDLER.decrypt(MONEY_2001, out, "test12345")  # Money passwords are not case-sensitive
    data = out.read_bytes()
    assert data != before and len(data) == len(before)
    assert data[4:19] == access.JET_ENGINE_SIGNATURE
    assert data[2 * 4096] == jet.PAGE_TYPE_TABLE
    assert HANDLER.is_encrypted(out) is False
    assert HANDLER.gates(out) == []
    assert HANDLER.recover_password(out) is None
    assert len(_local_tables(_reader(data))) == 70
    assert MONEY_2001.read_bytes() == before


def test_money_2001_wrong_password_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(WrongPasswordError):
        HANDLER.decrypt(MONEY_2001, tmp_path / "out.mny", "nope")
    assert not (tmp_path / "out.mny").exists()


@needs_mdbtools
def test_mdbtools_reads_the_decoded_money_files(tmp_path: Path) -> None:
    with pytest.raises(subprocess.CalledProcessError):
        _mdb_rows(MONEY_2001, "ACCT")
    out_2001, out_2008 = tmp_path / "money2001.mny", tmp_path / "money2008.mny"
    HANDLER.bypass(MONEY_2001, out_2001)
    HANDLER.decrypt(MONEY_2008, out_2008, "TEST12345")
    for out, count in ((out_2001, 70), (out_2008, 87)):
        tables = _mdb_tables(out)
        assert len(tables) == count and "ACCT" in tables
        reader = _reader(out.read_bytes())
        assert sorted(_local_tables(reader)) == tables
        for name in ("ACCT", "CRNC", "MSysObjects"):
            assert sum(1 for _ in reader.table_rows(reader.table_named(name))) == len(_mdb_rows(out, name))


def test_decrypted_money_2008_is_no_longer_reported_as_encrypted(tmp_path: Path) -> None:
    assert HANDLER.is_encrypted(MONEY_2008) is True
    out = tmp_path / "money2008.mny"
    HANDLER.decrypt(MONEY_2008, out, "TEST12345")
    data = out.read_bytes()
    assert data[4:19] == access.JET_ENGINE_SIGNATURE
    assert data[0x298:0x29C] == bytes(4)
    assert HANDLER.is_encrypted(out) is False
    assert HANDLER.extract(out) == []
    assert HANDLER.gates(out) == []
    assert HANDLER.recover_password(out) is None
    assert [data[n * 4096] for n in range(1, 7)] == [1, 2, 2, 2, 2, 1]
    with pytest.raises(ValueError, match="Not an MSISAM-encrypted file"):
        msisam.decrypt_file(data, "TEST12345")  # a second pass has nothing to decrypt
    assert len(_local_tables(_reader(data))) == 87


def test_money_2008_gate_and_hash_line() -> None:
    (gate,) = HANDLER.gates(MONEY_2008)
    assert (gate.gate, gate.recovery, gate.scheme, gate.hashcat_mode) == (GateType.OPEN, RecoveryClass.CRACK, HashScheme.MSISAM, None)
    (extracted,) = HANDLER.extract(MONEY_2008)
    assert extracted.value == "$office-msisam$1$73cb979632c4e340$d9de64ed$115"
    with pytest.raises(NotImplementedError, match="decrypt the database first"):
        HANDLER.bypass(MONEY_2008, Path("unused"))


# --- where the MSISAM password check lives --------------------------------------------------


def _money_2008_variant(*, clear_flag: bool, zero_check: bool) -> bytes:
    """Money 2008 with the 0x08 flag cleared and / or its check bytes zeroed: the two layouts the references disagree on."""
    data = bytearray(MONEY_2008.read_bytes())
    if clear_flag:
        data[0x298] &= ~0x08
    if zero_check:
        data[0x2E9 + 0x73 : 0x2E9 + 0x73 + 4] = bytes(4)
    return bytes(data)


@pytest.mark.parametrize(("clear_flag", "zero_check"), [(True, False), (False, True)])
def test_unconfirmed_msisam_check_is_not_trusted(clear_flag: bool, zero_check: bool, tmp_path: Path) -> None:
    data = _money_2008_variant(clear_flag=clear_flag, zero_check=zero_check)
    params = msisam.extract_params(data)
    assert params is not None and not params.check_confirmed
    assert not msisam.verify_password(params, "TEST12345")
    path = _write(tmp_path, "variant.mny", data)
    assert HANDLER.extract(path) == []  # no line whose check bytes might be the wrong ones
    (gate,) = HANDLER.gates(path)
    assert gate.recovery is RecoveryClass.CRACK and "unconfirmed offset" in gate.note
    with pytest.raises(WrongPasswordError):
        HANDLER.decrypt(path, tmp_path / "bad.mny", "WRONG")
    out = tmp_path / "out.mny"
    HANDLER.decrypt(path, out, "TEST12345")  # accepted because the catalog page decrypts to a table definition
    assert len(_local_tables(_reader(out.read_bytes()))) == 87


def test_confirmed_msisam_check() -> None:
    params = msisam.extract_params(MONEY_2008.read_bytes())
    assert params is not None and params.check_confirmed and params.adjustment == 0x73


# --- linked-table passwords come from MSysObjects.Connect ---------------------------------


@pytest.fixture(scope="module")
def linked_jet4(tmp_path_factory: pytest.TempPathFactory) -> Path:
    data = _link_table((LAB / "o2003__db1.mdb").read_bytes(), "Table1", connect="MS Access;PWD=S3cretBackend;", database=r"C:\Data\backend.mdb", foreign="Customers")
    return _write(tmp_path_factory.mktemp("linked"), "linked-jet4.mdb", data)


@pytest.fixture(scope="module")
def linked_jet3(tmp_path_factory: pytest.TempPathFactory) -> Path:
    data = _link_table((LAB / "o2003__db2.mdb").read_bytes(), "Table1", connect="ODBC;DSN=Sales;UID=sa;PWD=Hunter2", database="", foreign="dbo." + "Orders" * 34, kind=jet.OBJECT_LINKED_ODBC)
    return _write(tmp_path_factory.mktemp("linked"), "linked-jet3.mdb", data)


@pytest.fixture(scope="module")
def linked_ace(tmp_path_factory: pytest.TempPathFactory) -> Path:
    data = _link_table((LAB / "o12.0__accdb-vba-pw.accdb").read_bytes(), "TestTable", connect=";PWD=Pässword;", database=r"C:\Data\backend.accdb", foreign="TestTable")
    return _write(tmp_path_factory.mktemp("linked"), "linked-ace.accdb", data)


def _linked_notes(path: Path) -> list[str]:
    return [gate.note for gate in HANDLER.gates(path) if gate.note.startswith("Linked table")]


def test_linked_password_in_a_jet4_catalog(linked_jet4: Path) -> None:
    data = linked_jet4.read_bytes()
    assert b";PWD=" not in data  # Jet 4 stores the string as UTF-16LE
    assert ";PWD=".encode("utf-16-le") in data
    assert _linked_notes(linked_jet4) == ["Linked table cached password: 'S3cretBackend'"]
    gate = next(gate for gate in HANDLER.gates(linked_jet4) if gate.note.startswith("Linked table"))
    assert (gate.gate, gate.recovery, gate.where) == (GateType.OPEN, RecoveryClass.DECODE, "MSysObjects.Connect of 'Table1'")
    entry = next(entry for entry in _reader(data).catalog() if entry.name == "Table1")
    assert (entry.object_type, entry.database, entry.foreign_name) == (jet.OBJECT_LINKED_TABLE, r"C:\Data\backend.mdb", "Customers")


def test_linked_password_in_a_jet3_catalog_row_with_a_jump_table(linked_jet3: Path) -> None:
    """The row is longer than 255 bytes, so its one-byte offsets need the jump table; the password is the last key."""
    reader = _reader(linked_jet3.read_bytes())
    catalog = reader.definition(jet.CATALOG_PAGE)
    row = next(r for r in reader.table_rows(catalog) if reader.text(r.value(catalog.columns["Name"])) == "Table1")
    assert len(row.body) > 255 and max(row.offsets) > 255
    assert _linked_notes(linked_jet3) == ["Linked table cached password: 'Hunter2'"]
    entry = next(entry for entry in reader.catalog() if entry.name == "Table1")
    assert entry.foreign_name == "dbo." + "Orders" * 34


def test_linked_password_in_an_ace_catalog(linked_ace: Path) -> None:
    assert _linked_notes(linked_ace) == ["Linked table cached password: 'Pässword'"]


@needs_mdbtools
@pytest.mark.parametrize(("fixture", "source", "table", "connect"), [("linked_jet4", "o2003__db1.mdb", "Table1", "MS Access;PWD=S3cretBackend;"), ("linked_jet3", "o2003__db2.mdb", "Table1", "ODBC;DSN=Sales;UID=sa;PWD=Hunter2"), ("linked_ace", "o12.0__accdb-vba-pw.accdb", "TestTable", ";PWD=Pässword;")])
def test_linked_fixture_is_a_valid_database(fixture: str, source: str, table: str, connect: str, request: pytest.FixtureRequest) -> None:
    """mdbtools reads the same connection string from the derived catalog row, and every other row as before."""
    path: Path = request.getfixturevalue(fixture)
    rows = {row["Name"]: row for row in _mdb_rows(path, "MSysObjects")}
    assert rows[table]["Connect"] == connect
    before = {row["Name"]: row for row in _mdb_rows(LAB / source, "MSysObjects")}
    assert {name: row for name, row in rows.items() if name != table} == {name: row for name, row in before.items() if name != table}
    untouched = [name for name in _mdb_tables(LAB / source) if name not in ("MSysObjects", table)]
    assert {name: _mdb_rows(path, name) for name in untouched} == {name: _mdb_rows(LAB / source, name) for name in untouched}


def test_pwd_text_outside_a_connect_string_is_not_a_gate(tmp_path: Path) -> None:
    """``;PWD=`` in any other column is data, not a cached password."""
    data = _link_table((LAB / "o2003__db2.mdb").read_bytes(), "Table1", connect="ODBC;DSN=Sales", database="", foreign="tbl;PWD=NotAGate;", kind=jet.OBJECT_LINKED_ODBC)
    assert b";PWD=NotAGate;" in data
    assert HANDLER.gates(_write(tmp_path, "stray.mdb", data)) == []


@pytest.mark.parametrize(
    ("connect", "expected"),
    [
        ("ODBC;DSN=Sales;UID=sa;PWD=Hunter2", "Hunter2"),
        (";pwd=lower", "lower"),
        ("ODBC;DRIVER={SQL Server};PWD={a;b}}c};DATABASE=x", "a;b}c"),
        ("MS Access;PWD=a=b;", "a=b"),
        ("Excel 8.0;HDR=YES;IMEX=1;DATABASE=c:\\x.xls", None),
        ("ODBC;PWD=;UID=sa", None),
    ],
)
def test_connection_string_password(connect: str, expected: str | None) -> None:
    found = access._linked_passwords([jet.CatalogEntry(object_id=1, name="T", kind=jet.OBJECT_LINKED_ODBC, connect=connect)])
    assert list(found) == ([] if expected is None else [expected])


# --- one call for the recovered database password ------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("o2003__mdb-jet3-v30-pw.mdb", "Jet3Pass_"),
        ("o2003__mdb-jet4-default-longpw.mdb", "LongPassword12345!!"),
        ("o2003__mdb-jet4-default-special.mdb", "@#$%^&*()"),
        ("money2001-pwd.mny", "TEST12345"),
        ("o2003__mdb-jet4-default-plain.mdb", None),
        ("o2003__mdb-jet3-v30-plain.mdb", None),
        ("money2008-pwd.mny", None),
        ("money-plus-sample-blank.mny", None),
        ("o2010__accdb_encrypted.accdb", None),
        ("o12.0__accdb-plain.accdb", None),
    ],
)
def test_recover_password(name: str, expected: str | None) -> None:
    assert HANDLER.recover_password(LAB / name) == expected


@pytest.mark.parametrize("name", ["money2008-pwd.mny", "money-plus-sample-blank.mny", "money-plus-test-pw.mny"])
def test_password_keyed_money_header_decodes_to_nothing(name: str) -> None:
    """The header field of these files is unused: unmasked, it is only the mask repeated, never a password."""
    decode = decode_jet_password(read_header(LAB / name))
    assert decode.recovered is None
    assert "not stored in the header" in decode.note


# --- scheme and mode come from the descriptor ----------------------------------------------

_ACE_ENCRYPTED = [
    ("o12.0__accdb-pw.accdb", HashScheme.OLDOFFICE_RC4_SHA1, 9800, "$oldoffice$3*"),
    ("o2007_Documents_Database1.accdb", HashScheme.OLDOFFICE_RC4_SHA1, 9800, "$oldoffice$3*"),
    ("o14.0__accdb-pw.accdb", HashScheme.OFFICE_2010, 9500, "$office$*2010*100000*128*16*"),
    ("o2010__accdb_encrypted.accdb", HashScheme.OFFICE_2010, 9500, "$office$*2010*100000*128*16*"),
    ("o15.0__accdb-pw.accdb", HashScheme.OFFICE_2013, 9600, "$office$*2013*100000*256*16*"),
    ("o2016__accdb_encrypted.accdb", HashScheme.OFFICE_2013, 9600, "$office$*2013*100000*256*16*"),
]


@pytest.mark.parametrize(("name", "scheme", "mode", "prefix"), _ACE_ENCRYPTED)
def test_ace_gate_and_hash_are_labelled_from_the_descriptor(name: str, scheme: HashScheme, mode: int, prefix: str) -> None:
    path = LAB / name
    assert HANDLER.is_encrypted(path) is True
    (gate,) = HANDLER.gates(path)
    assert (gate.gate, gate.recovery, gate.scheme, gate.hashcat_mode) == (GateType.OPEN, RecoveryClass.CRACK, scheme, mode)
    (extracted,) = HANDLER.extract(path)
    assert (extracted.scheme, extracted.hashcat_mode) == (scheme, mode)
    assert extracted.value.startswith(prefix)


def test_access_2010_descriptor_values() -> None:
    crypto = access._ace_crypto((LAB / "o2010__accdb_encrypted.accdb").read_bytes()[:4096])
    assert crypto.scheme is access._AceScheme.AGILE and crypto.version == (4, 4)
    assert (crypto.info.hash_algorithm, crypto.info.key_bits, crypto.info.spin_count, crypto.info.salt_size) == ("SHA1", 128, 100000, 16)
    (gate,) = HANDLER.gates(LAB / "o2010__accdb_encrypted.accdb")
    assert "AES-128 / SHA1" in gate.note and "hashcat -m 9500" in gate.note


def test_agile_tuple_hashcat_rejects_gets_no_mode(tmp_path: Path) -> None:
    """hashcat 9500 / 9600 take only spin count 100000; any other count keeps the scheme but has no mode."""
    data = (LAB / "o2010__accdb_encrypted.accdb").read_bytes()
    assert data.count(b'spinCount="100000"') == 1
    path = _write(tmp_path, "spin.accdb", data.replace(b'spinCount="100000"', b'spinCount="250000"'))
    (gate,) = HANDLER.gates(path)
    assert (gate.scheme, gate.hashcat_mode) == (HashScheme.OFFICE_2010, None)
    (extracted,) = HANDLER.extract(path)
    assert (extracted.scheme, extracted.hashcat_mode) == (HashScheme.OFFICE_2010, None)
    # No hashcat mode means no hashcat-format line: only the self-describing one exists.
    assert extracted.value.startswith("$office-open$*sha1*aes128*cbc*250000*")
    assert extracted.opt_value == extracted.value


# --- the provider is chosen by the structure at 0x299, not by the format byte --------------


@pytest.mark.parametrize(("name", "password", "version_byte", "scheme", "mode"), [("o12.0__accdb-pw.accdb", "DbOpen1234_", 3, HashScheme.OLDOFFICE_RC4_SHA1, 9800), ("o2010__accdb_encrypted.accdb", "DbOpen1234_", 2, HashScheme.OFFICE_2010, 9500)])
def test_provider_does_not_depend_on_the_file_format_byte(name: str, password: str, version_byte: int, scheme: HashScheme, mode: int, tmp_path: Path) -> None:
    """Legacy (RC4) encryption in a 2010-format file, and agile encryption under a 2007 format byte."""
    data = bytearray((LAB / name).read_bytes())
    assert data[jet.VERSION_OFFSET] != version_byte
    original = HANDLER.extract(LAB / name)
    data[jet.VERSION_OFFSET] = version_byte
    path = _write(tmp_path, name, bytes(data))
    (gate,) = HANDLER.gates(path)
    assert (gate.scheme, gate.hashcat_mode) == (scheme, mode)
    assert HANDLER.extract(path) == original
    out = tmp_path / "out.accdb"
    HANDLER.decrypt(path, out, password)
    assert HANDLER.is_encrypted(out) is False
    assert "MSysAccessStorage" in _local_tables(_reader(out.read_bytes()))
    with pytest.raises(WrongPasswordError):
        HANDLER.decrypt(path, tmp_path / "bad.accdb", "wrong")


@pytest.mark.parametrize(("version", "phrase"), [((1, 1), "Office binary RC4"), ((3, 3), "extensible encryption"), ((9, 9), "provider version 9.9")])
def test_unsupported_ace_provider_is_reported_not_hidden(version: tuple[int, int], phrase: str, tmp_path: Path) -> None:
    data = bytearray((LAB / "o2010__accdb_encrypted.accdb").read_bytes())
    struct.pack_into("<HH", data, 0x29B, *version)
    path = _write(tmp_path, "provider.accdb", bytes(data))
    assert HANDLER.is_encrypted(path) is True
    (gate,) = HANDLER.gates(path)
    assert (gate.gate, gate.recovery, gate.scheme, gate.hashcat_mode) == (GateType.OPEN, RecoveryClass.CRACK, None, None)
    assert phrase in gate.note and "not handled" in gate.note
    assert HANDLER.extract(path) == []
    with pytest.raises(NotImplementedError, match="not implemented"):
        HANDLER.decrypt(path, tmp_path / "out.accdb", "DbOpen1234_")


def test_encoding_key_without_a_structure_is_unreadable(tmp_path: Path) -> None:
    data = bytearray((LAB / "o2010__accdb_encrypted.accdb").read_bytes())
    data[0x299:0x29B] = bytes(2)
    path = _write(tmp_path, "no-structure.accdb", bytes(data))
    for call in (HANDLER.is_encrypted, HANDLER.gates, HANDLER.extract):
        with pytest.raises(UnreadableFileError, match="0x299"):
            call(path)


_ACE_PASSWORDS = [
    ("lab/o12.0__accdb-pw.accdb", "DbOpen1234_"),
    ("lab/o14.0__accdb-pw.accdb", "DbOpen1234_"),
    ("lab/o16.0__accdb-pw.accdb", "DbOpen1234_"),
    ("lab/o2016__accdb_encrypted.accdb", "DbOpen1234_"),
    ("encrypted/testAccess2_encrypted.accdb", "tika"),
]


@pytest.mark.parametrize(("rel", "password"), _ACE_PASSWORDS)
def test_decrypted_accdb_is_read_through_its_catalog(rel: str, password: str, tmp_path: Path) -> None:
    out = tmp_path / "out.accdb"
    HANDLER.decrypt(CORPUS / rel, out, password)
    assert HANDLER.is_encrypted(out) is False
    assert HANDLER.gates(out) == []
    tables = _local_tables(_reader(out.read_bytes()))
    assert "MSysObjects" in tables and "MSysAccessStorage" in tables
    if shutil.which("mdb-json") is not None:
        assert sorted(tables) == _mdb_tables(out)
    with pytest.raises(NotImplementedError, match="decrypt the database first"):
        HANDLER.bypass(CORPUS / rel, tmp_path / "bypass.accdb")


def test_decrypt_of_an_unencrypted_accdb_says_so(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="nothing to decrypt"):
        HANDLER.decrypt(LAB / "o12.0__accdb-plain.accdb", tmp_path / "out.accdb", "pw")


# --- Jet header password text ---------------------------------------------------------------


def test_jet3_password_is_decoded_in_the_database_code_page(tmp_path: Path) -> None:
    source = (LAB / "o2003__mdb-jet3-v30-pw.mdb").read_bytes()
    field = "Пароль".encode("cp1251").ljust(20, b"\x00")
    cyrillic = _write(tmp_path, "cp1251.mdb", _patch_header(source, {jet.CODE_PAGE_OFFSET: (1251).to_bytes(2, "little"), jet.PASSWORD_OFFSET: field}))
    assert HANDLER.recover_password(cyrillic) == "Пароль"
    unknown = _write(tmp_path, "cp9999.mdb", _patch_header(source, {jet.CODE_PAGE_OFFSET: (9999).to_bytes(2, "little")}))
    decode = decode_jet_password(read_header(unknown))
    assert decode.recovered is None and "code page 9999" in decode.note
    (gate,) = HANDLER.gates(unknown)
    assert gate.recovery is RecoveryClass.DECODE and "could not be decoded" in gate.note
    with pytest.raises(UnreadableFileError, match="code page 9999"):
        HANDLER.recover_password(unknown)


def test_trailing_space_is_part_of_the_password(tmp_path: Path) -> None:
    jet3 = (LAB / "o2003__mdb-jet3-v30-plain.mdb").read_bytes()
    path3 = _write(tmp_path, "space3.mdb", _patch_header(jet3, {jet.PASSWORD_OFFSET: b"pw ".ljust(20, b"\x00")}))
    assert HANDLER.recover_password(path3) == "pw "
    jet4 = (LAB / "o2003__mdb-jet4-default-plain.mdb").read_bytes()
    mask = jet.password_mask(jet.unmask_header(jet4[:4096], jet.JET4))
    field = bytes(byte ^ mask[index % 4] for index, byte in enumerate("pw ".encode("utf-16-le").ljust(40, b"\x00")))
    path4 = _write(tmp_path, "space4.mdb", _patch_header(jet4, {jet.PASSWORD_OFFSET: field}))
    assert HANDLER.recover_password(path4) == "pw "


# --- workgroup files ------------------------------------------------------------------------


def test_unreadable_workgroup_file_raises(tmp_path: Path) -> None:
    handler = MdwHandler()
    data = (LAB / "o2003__system_uls_pw.mdw").read_bytes()
    assert len(handler.gates(LAB / "o2003__system_uls_pw.mdw")) == 3
    with pytest.raises(UnreadableFileError):
        handler.gates(_write(tmp_path, "cut.mdw", data[:4096]))
    with pytest.raises(UnreadableFileError):
        handler.gates(tmp_path / "missing.mdw")
    assert parse_mdw(data[:4096]) is None
