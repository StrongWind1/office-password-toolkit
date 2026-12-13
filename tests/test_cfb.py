"""Compound-file writer ([MS-CFB]): everything it writes is read back with olefile.

Real corpus documents are loaded into a tree, serialised and compared entry by
entry. Layout rules olefile does not check (red-black colouring, sibling order,
directory padding) are verified on the raw bytes by a walker in this file.
"""

from __future__ import annotations

import io
import os
import shutil
import struct
import subprocess
from pathlib import Path

import olefile
import pytest

from office_password_toolkit.formats import cfb

CORPUS = Path(__file__).parent / "corpus"
REAL_FILES = [
    "protected/ppt-signature-2003.ppt",  # everything in the mini stream
    "protected/47034.xls",  # nested VBA storages
    "lab/o2007_AutoIt3_Examples_Helpfile_Extras_Test.doc",
    "lab/o2003_OFFICE11_SAMPLES_SOLVSAMP.XLS",
    "lab/o2003_OFFICE11_1033_QUIKANIM.PPT",
    "encrypted/cryptoapi-proc2356.ppt",  # 1.3 MB, large streams
    "encrypted/testWORD_protected_drm.doc",  # names with control-character prefixes, four levels deep
    "encrypted/example_password.docx",  # ECMA-376 wrapper
]

NOSTREAM = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
RED, BLACK = 0, 1


def _snapshot(ole: olefile.OleFileIO) -> dict[tuple[str, ...], tuple]:
    """Every entry of a compound file with the metadata its directory entry carries."""
    found: dict[tuple[str, ...], tuple] = {(): ("root", ole.root.clsid, ole.root.dwUserFlags)}

    def visit(entry: olefile.OleDirectoryEntry, path: tuple[str, ...]) -> None:
        for kid in entry.kids:
            kid_path = (*path, kid.name)
            if kid.entry_type == olefile.STGTY_STORAGE:
                found[kid_path] = ("storage", kid.clsid, kid.dwUserFlags, kid.createTime, kid.modifyTime)
                visit(kid, kid_path)
            else:
                found[kid_path] = ("stream", ole.openstream(list(kid_path)).read())

    visit(ole.root, ())
    return found


def _directory(blob: bytes) -> list[dict]:
    """Raw directory entries, read by following the FAT chain from the header."""
    assert blob[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    with olefile.OleFileIO(io.BytesIO(blob)) as ole:
        fat = list(ole.fat)
    sector = struct.unpack_from("<I", blob, 48)[0]
    data = b""
    while sector != ENDOFCHAIN:
        data += blob[512 * (sector + 1) : 512 * (sector + 2)]
        sector = fat[sector]
    entries = []
    for offset in range(0, len(data), 128):
        name, name_len, object_type, color, left, right, child = struct.unpack_from("<64sHBBIII", data, offset)
        start, size = struct.unpack_from("<IQ", data, offset + 116)
        entries.append({"name": name[: max(name_len - 2, 0)].decode("utf-16-le"), "type": object_type, "color": color, "left": left, "right": right, "child": child, "start": start, "size": size, "raw": data[offset : offset + 128]})
    return entries


def _sort_key(name: str) -> tuple[int, str]:
    """[MS-CFB] Section 2.6.4: shorter names first, then by uppercased code units (ASCII names here)."""
    return len(name), name.upper()


def _black_height(entries: list[dict], sid: int) -> int:
    """Black height of a sibling tree; asserts the red-black constraints on the way."""
    if sid == NOSTREAM:
        return 1
    entry = entries[sid]
    for kid in (entry["left"], entry["right"]):
        assert not (entry["color"] == RED and kid != NOSTREAM and entries[kid]["color"] == RED), "two consecutive red nodes"
    left, right = _black_height(entries, entry["left"]), _black_height(entries, entry["right"])
    assert left == right, "paths with different black counts"
    return left + (entry["color"] == BLACK)


def _in_order(entries: list[dict], sid: int) -> list[str]:
    if sid == NOSTREAM:
        return []
    entry = entries[sid]
    return [*_in_order(entries, entry["left"]), entry["name"], *_in_order(entries, entry["right"])]


def _assert_directory_is_well_formed(blob: bytes) -> list[dict]:
    entries = _directory(blob)
    assert len(entries) % 4 == 0
    assert entries[0]["type"] == 5 and entries[0]["name"] == "Root Entry"
    for entry in entries:
        if entry["type"] == 0:  # unallocated: all zero except the three NOSTREAM links
            assert entry["raw"] == bytes(68) + struct.pack("<III", NOSTREAM, NOSTREAM, NOSTREAM) + bytes(48)
        if entry["type"] in (1, 5) and entry["child"] != NOSTREAM:
            assert entries[entry["child"]]["color"] == BLACK
            _black_height(entries, entry["child"])
            names = _in_order(entries, entry["child"])
            assert names == sorted(names, key=_sort_key)
        if entry["type"] == 2:
            assert entry["child"] == NOSTREAM
    return entries


@pytest.mark.parametrize("rel", REAL_FILES)
def test_real_document_round_trips(rel: str) -> None:
    with olefile.OleFileIO(str(CORPUS / rel)) as source:
        before = _snapshot(source)
        tree = cfb.read_tree(source)
    blob = cfb.serialize(tree)
    with olefile.OleFileIO(io.BytesIO(blob)) as result:
        assert _snapshot(result) == before
    _assert_directory_is_well_formed(blob)


def _random_tree() -> tuple[cfb.CfbNode, dict[tuple[str, ...], bytes]]:
    expected: dict[tuple[str, ...], bytes] = {}
    root = cfb.CfbNode(name="Root Entry", is_storage=True, clsid=bytes(range(16)), state_bits=3)
    for name, size in (("Empty", 0), ("OneByte", 1), ("MiniLimit", 4095), ("Cutoff", 4096), ("Large", 8_000_003)):
        expected[(name,)] = os.urandom(size)
        root.children.append(cfb.CfbNode(name=name, data=expected[(name,)]))
    wide = cfb.CfbNode(name="Wide", is_storage=True, clsid=bytes(reversed(range(16))), state_bits=9, created=0x01D0000000000000, modified=0x01D0000000000001)
    root.children.append(wide)
    for index in range(300):
        name = f"{'s' * (index % 7 + 1)}{index:03d}"
        expected[("Wide", name)] = os.urandom(index * 37 % 6000)
        wide.children.append(cfb.CfbNode(name=name, data=expected[("Wide", name)]))
    deep, path = root, ()
    for level in range(12):
        child = cfb.CfbNode(name=f"\x05Level{level}", is_storage=True)
        deep.children.append(child)
        deep, path = child, (*path, child.name)
    expected[(*path, "leaf")] = b"x" * 70
    deep.children.append(cfb.CfbNode(name="leaf", data=expected[(*path, "leaf")]))
    return root, expected


def test_large_wide_and_deep_tree() -> None:
    root, expected = _random_tree()
    blob = cfb.serialize(root)
    assert len(blob) % 512 == 0
    assert struct.unpack_from("<HH", blob, 24) == (0x003E, 3)  # minor / major version
    fat_sectors, difat_sectors = struct.unpack_from("<I", blob, 44)[0], struct.unpack_from("<I", blob, 72)[0]
    assert fat_sectors > 109 and difat_sectors == 1  # the FAT no longer fits the header's 109 slots
    with olefile.OleFileIO(io.BytesIO(blob)) as ole:
        for path, data in expected.items():
            assert ole.get_size(list(path)) == len(data)
            assert ole.openstream(list(path)).read() == data
        assert ole.root.clsid == "03020100-0504-0706-0809-0A0B0C0D0E0F"
        wide = ole.root.kids_dict["wide"]
        assert (wide.dwUserFlags, wide.createTime, wide.modifyTime) == (9, 0x01D0000000000000, 0x01D0000000000001)
    entries = _assert_directory_is_well_formed(blob)
    by_name = {entry["name"]: entry for entry in entries}
    assert by_name["Empty"]["start"] == ENDOFCHAIN and by_name["Empty"]["size"] == 0
    assert by_name["Wide"]["start"] == 0 and by_name["Wide"]["size"] == 0  # storages own no sectors


@pytest.mark.parametrize("count", [1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17, 100])
def test_sibling_tree_is_a_valid_red_black_tree(count: int) -> None:
    root = cfb.CfbNode(name="Root Entry", is_storage=True, children=[cfb.CfbNode(name=f"n{index:03d}", data=b"x") for index in range(count)])
    entries = _assert_directory_is_well_formed(cfb.serialize(root))
    assert sorted(entry["name"] for entry in entries if entry["type"] == 2) == [f"n{index:03d}" for index in range(count)]


def test_siblings_are_ordered_by_length_then_uppercase() -> None:
    names = ["b", "A", "aa", "Z", "\x05Summary", "_x", "Ab", "aC"]
    root = cfb.CfbNode(name="Root Entry", is_storage=True, children=[cfb.CfbNode(name=name, data=b"1") for name in names])
    entries = _directory(cfb.serialize(root))
    # Uppercased, "_" (0x5F) sorts after every letter, so "_x" follows "aC".
    assert _in_order(entries, entries[0]["child"]) == ["A", "b", "Z", "aa", "Ab", "aC", "_x", "\x05Summary"]


def test_tree_edits() -> None:
    with olefile.OleFileIO(str(CORPUS / "protected/47034.xls")) as source:
        tree = cfb.read_tree(source)
        before = _snapshot(source)
    assert tree.child("workbook") is tree.child("Workbook")  # lookups use the case-insensitive name rule
    tree.put_stream(["_VBA_PROJECT_CUR", "project"], b"replaced")
    tree.put_stream(["New"], b"added")
    assert tree.remove(["_VBA_PROJECT_CUR", "VBA"])
    assert not tree.remove(["Missing"])
    with pytest.raises(ValueError, match="no storage"):
        tree.put_stream(["Missing", "Stream"], b"")
    with pytest.raises(ValueError, match="is a storage"):
        tree.put_stream(["_VBA_PROJECT_CUR"], b"")
    with olefile.OleFileIO(io.BytesIO(cfb.serialize(tree))) as result:
        after = _snapshot(result)
    expected = {path: value for path, value in before.items() if path[:2] != ("_VBA_PROJECT_CUR", "VBA")}
    expected[("_VBA_PROJECT_CUR", "PROJECT")] = ("stream", b"replaced")
    expected[("New",)] = ("stream", b"added")
    assert after == expected


@pytest.mark.parametrize("name", ["", "a/b", "back\\slash", "colon:", "bang!", "x" * 32])
def test_unstorable_names_are_refused(name: str) -> None:
    root = cfb.CfbNode(name="Root Entry", is_storage=True, children=[cfb.CfbNode(name=name, data=b"1")])
    with pytest.raises(ValueError, match="invalid compound-file entry name"):
        cfb.serialize(root)


def test_duplicate_sibling_names_are_refused() -> None:
    root = cfb.CfbNode(name="Root Entry", is_storage=True, children=[cfb.CfbNode(name="Stream", data=b"1"), cfb.CfbNode(name="STREAM", data=b"2")])
    with pytest.raises(ValueError, match="same name"):
        cfb.serialize(root)


def test_rewritten_documents_load_in_libreoffice(tmp_path: Path) -> None:
    soffice = shutil.which("soffice")
    if soffice is None:
        pytest.skip("LibreOffice is not installed")
    files = []
    for rel in ("lab/o2007_AutoIt3_Examples_Helpfile_Extras_Test.doc", "lab/o2003_OFFICE11_SAMPLES_SOLVSAMP.XLS", "protected/ppt-signature-2003.ppt"):
        with olefile.OleFileIO(str(CORPUS / rel)) as source:
            tree = cfb.read_tree(source)
        files.append(tmp_path / Path(rel).name.lower())
        files[-1].write_bytes(cfb.serialize(tree))
    out_dir = tmp_path / "out"
    command = [soffice, f"-env:UserInstallation={(tmp_path / 'profile').as_uri()}", "--headless", "--convert-to", "pdf", "--outdir", str(out_dir), *map(str, files)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=600, check=False)
    missing = [path.name for path in files if not (out_dir / f"{path.stem}.pdf").exists()]
    assert not missing, f"LibreOffice could not load {missing}: {result.stdout} {result.stderr}"
