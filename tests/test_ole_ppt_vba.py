"""PowerPoint binary, VBA project, rights-management, signature and Project paths of the OLE handler.

Driven by real files wherever one exists: the encrypted PowerPoint corpus, the one
locked and three unlocked VBA projects, and the rights-managed Word sample. The
remaining inputs are built here from those real files, following the byte layouts
of [MS-PPT], [MS-OVBA], [MS-OFFCRYPTO] and [MS-CFB]; each builder says what it
changes. Structure is checked with walkers written in this file, not with the
parser under test.

``tests/corpus/generated`` holds two LibreOffice 25.2 exports (a deck with a slide
hyperlink, and a deck carrying a locked VBA project). LibreOffice embeds a 440 KB
preview bitmap in ``\\x05SummaryInformation``; that one stream was removed to keep
the fixtures small, every other stream is LibreOffice's output byte for byte.
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import struct
import subprocess
import zipfile
import zlib
from pathlib import Path

import olefile
import pytest

from office_password_toolkit.crypto import mpp, rc4legacy, vba
from office_password_toolkit.crypto.ciphers import rc4
from office_password_toolkit.errors import UnreadableFileError, WrongPasswordError
from office_password_toolkit.formats import cfb
from office_password_toolkit.formats import ole as O
from office_password_toolkit.formats.ole import OleHandler
from office_password_toolkit.models import GateType, RecoveryClass

CORPUS = Path(__file__).parent / "corpus"
PASSWORDS = json.loads((CORPUS / "passwords.json").read_text())
HANDLER = OleHandler()

PPT_DEFAULT_PASSWORD = "/01Hannes Ruescher/01"
MODIFY_PASSWORD = "Modify1234_"
VBA_PASSWORD = "Vba1234_"
MODIFY_DECKS = ["ppt-modify-2003.ppt", "m-ppt-modify-2003.ppt", "p-ppt-modify-2003.ppt"]
ENCRYPTED_DECKS = sorted(path.name for path in (CORPUS / "encrypted").iterdir() if path.suffix.lower() == ".ppt")

HYPERLINK_DECK = CORPUS / "generated" / "ppt-hyperlink-plain-lo252.ppt"
VBA_DECK = CORPUS / "generated" / "ppt-vba-locked-lo252.ppt"
PLAIN_DECK = CORPUS / "protected" / "ppt-signature-2003.ppt"  # PowerPoint 2003, no protection of any kind
LOCKED_XLS = CORPUS / "protected" / "47034.xls"
UNLOCKED_VBA = [
    ("lab/o2003_OFFICE11_SAMPLES_SOLVSAMP.XLS", "_VBA_PROJECT_CUR"),
    ("lab/o2007_AutoIt3_Examples_Helpfile_Extras_Excel1.xls", "_VBA_PROJECT_CUR"),
    ("lab/o2007_AutoIt3_Examples_Helpfile_Extras_Test.doc", "Macros"),
]
DRM_DOC = CORPUS / "encrypted" / "testWORD_protected_drm.doc"

RT_DOCUMENT = 0x03E8
RT_SLIDE_PERSIST_ATOM = 0x03F3
RT_MAIN_MASTER = 0x03F8
RT_VBA_INFO = 0x03FF
RT_VBA_INFO_ATOM = 0x0400
RT_EX_OBJ_LIST = 0x0409
RT_LIST = 0x07D0
RT_CSTRING = 0x0FBA
RT_EX_HYPERLINK = 0x0FD7
RT_SLIDE_LIST_WITH_TEXT = 0x0FF0
RT_USER_EDIT_ATOM = 0x0FF5
RT_EXTERNAL_OLE_OBJECT_STG = 0x1011
RT_PROG_TAGS = 0x1388
RT_PROG_BINARY_TAG = 0x138A
RT_BINARY_TAG_DATA_BLOB = 0x138B
RT_PERSIST_DIRECTORY_ATOM = 0x1772
RT_CRYPT_SESSION10_CONTAINER = 0x2F14


# --- Independent readers ---------------------------------------------------------


def _streams(path: Path) -> dict[str, bytes]:
    """Every stream of a compound file, keyed by its ``/``-joined path."""
    with olefile.OleFileIO(str(path)) as ole:
        return {"/".join(entry): ole.openstream(entry).read() for entry in ole.listdir(streams=True, storages=False)}


def _entries(path: Path) -> set[str]:
    with olefile.OleFileIO(str(path)) as ole:
        return {"/".join(entry) for entry in ole.listdir(streams=True, storages=True)}


def _header(data: bytes, offset: int) -> tuple[int, int, int, int]:
    """``(recVer, recInstance, recType, recLen)`` of the record header at ``offset``."""
    ver_instance, rec_type, rec_len = struct.unpack_from("<HHI", data, offset)
    return ver_instance & 0xF, ver_instance >> 4, rec_type, rec_len


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int, int]]:
    """``(offset, recVer, recInstance, recType, recLen)`` of the records that exactly fill ``data[start:end]``."""
    found = []
    pos = start
    while pos < end:
        assert pos + 8 <= end, f"record header at {pos} overruns its container"
        ver, instance, rec_type, rec_len = _header(data, pos)
        assert pos + 8 + rec_len <= end, f"record 0x{rec_type:04X} at {pos} overruns its container"
        found.append((pos, ver, instance, rec_type, rec_len))
        pos += 8 + rec_len
    return found


def _assert_tree(data: bytes, offset: int) -> None:
    """Every container below the record at ``offset`` is exactly filled by its child records."""
    ver, _, _, rec_len = _header(data, offset)
    if ver == 0xF:
        for child_offset, *_ in _children(data, offset + 8, offset + 8 + rec_len):
            _assert_tree(data, child_offset)


def _child(data: bytes, parent: int, rec_type: int, instance: int | None = None) -> int | None:
    """Offset of the first child of the record at ``parent`` with ``rec_type`` (and ``instance``)."""
    _, _, _, rec_len = _header(data, parent)
    for offset, _, child_instance, child_type, _ in _children(data, parent + 8, parent + 8 + rec_len):
        if child_type == rec_type and instance in (None, child_instance):
            return offset
    return None


def _body(data: bytes, offset: int) -> bytes:
    _, _, _, rec_len = _header(data, offset)
    return data[offset + 8 : offset + 8 + rec_len]


def _edit_chain(current_user: bytes, ppt: bytes) -> tuple[dict[int, int], list[int]]:
    """Persist object directory and UserEditAtom offsets (newest first), per [MS-PPT] Section 2.1.2 Part 1."""
    offset = struct.unpack_from("<I", current_user, 16)[0]
    edits = []
    while True:
        _, _, rec_type, _ = _header(ppt, offset)
        assert rec_type == RT_USER_EDIT_ATOM
        edits.append(offset)
        offset = struct.unpack_from("<I", ppt, offset + 8 + 8)[0]
        if offset == 0:
            break
    directory: dict[int, int] = {}
    for edit in reversed(edits):
        directory_offset = struct.unpack_from("<I", ppt, edit + 8 + 12)[0]
        _, _, rec_type, rec_len = _header(ppt, directory_offset)
        assert rec_type == RT_PERSIST_DIRECTORY_ATOM
        pos, end = directory_offset + 8, directory_offset + 8 + rec_len
        while pos < end:
            packed = struct.unpack_from("<I", ppt, pos)[0]
            first, count = packed & 0xFFFFF, packed >> 20
            for index in range(count):
                directory[first + index] = struct.unpack_from("<I", ppt, pos + 4 + 4 * index)[0]
            pos += 4 + 4 * count
    return directory, edits


def _deck(path: Path) -> tuple[bytes, bytes, dict[int, int], list[int]]:
    streams = _streams(path)
    current_user, ppt = streams["Current User"], streams["PowerPoint Document"]
    directory, edits = _edit_chain(current_user, ppt)
    return current_user, ppt, directory, edits


def _persist_objects(path: Path) -> dict[int, bytes]:
    """Every persist object of an unencrypted deck, keyed by persist object identifier."""
    _, ppt, directory, _ = _deck(path)
    return {persist_id: ppt[offset : offset + 8 + _header(ppt, offset)[3]] for persist_id, offset in directory.items()}


def _modify_atom(ppt: bytes, document: int) -> int | None:
    """Offset of the ModifyPasswordAtom, by the exact path of [MS-PPT] Section 2.4.23.6."""
    doc_info = _child(ppt, document, RT_LIST)
    prog_tags = _child(ppt, doc_info, RT_PROG_TAGS) if doc_info is not None else None
    if prog_tags is None:
        return None
    _, _, _, rec_len = _header(ppt, prog_tags)
    for tag, _, _, tag_type, _ in _children(ppt, prog_tags + 8, prog_tags + 8 + rec_len):
        name = _child(ppt, tag, RT_CSTRING, 0) if tag_type == RT_PROG_BINARY_TAG else None
        if name is not None and _body(ppt, name).decode("utf-16-le") == "___PPT10":
            return _child(ppt, _child(ppt, tag, RT_BINARY_TAG_DATA_BLOB), RT_CSTRING, 3)
    return None


def _vba_storage(ppt: bytes, directory: dict[int, int]) -> bytes:
    """The inflated VBA project storage of a deck, via VBAInfoAtom.persistIdRef."""
    document = directory[1]
    atom = _child(ppt, _child(ppt, _child(ppt, document, RT_LIST), RT_VBA_INFO), RT_VBA_INFO_ATOM)
    persist_id = struct.unpack_from("<I", ppt, atom + 8)[0]
    offset = directory[persist_id]
    _, instance, rec_type, _ = _header(ppt, offset)
    assert rec_type == RT_EXTERNAL_OLE_OBJECT_STG
    body = _body(ppt, offset)
    if instance == 0:
        return body
    storage = zlib.decompress(body[4:])
    assert len(storage) == struct.unpack_from("<I", body, 0)[0]  # decompressedSize
    return storage


def _inner_streams(storage: bytes) -> dict[str, bytes]:
    with olefile.OleFileIO(io.BytesIO(storage)) as ole:
        return {"/".join(entry): ole.openstream(entry).read() for entry in ole.listdir(streams=True, storages=False)}


def _protection_values(project_stream: bytes) -> dict[str, bytes]:
    """Decoded CMG / DPB / GC payloads of a PROJECT stream's properties block."""
    values = {}
    for line in project_stream.decode("latin-1").split("[", 1)[0].splitlines():
        key, _, value = line.partition("=")
        if key in ("CMG", "DPB", "GC"):
            values[key] = vba.decode_data_encryption(value.strip('"'))
    return values


def _gates(path: Path) -> list[tuple[str, str]]:
    return [(gate.gate.value, gate.recovery.value) for gate in HANDLER.gates(path)]


def _png_is_valid(data: bytes) -> bool:
    """Signature, every chunk CRC, and the IDAT stream inflating: the image decodes."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return False
    pos, idat = 8, b""
    while pos < len(data):
        length = int.from_bytes(data[pos : pos + 4], "big")
        chunk_type, body = data[pos + 4 : pos + 8], data[pos + 8 : pos + 8 + length]
        if zlib.crc32(chunk_type + body) != int.from_bytes(data[pos + 8 + length : pos + 12 + length], "big"):
            return False
        if chunk_type == b"IDAT":
            idat += body
        pos += 12 + length
        if chunk_type == b"IEND":
            break
    return len(zlib.decompress(idat)) > 0


def _blips(pictures: bytes) -> list[tuple[int, bytes]]:
    """``(recType, image data)`` of each OfficeArt blip in a Pictures stream ([MS-ODRAW] Section 2.2.23)."""
    found = []
    for offset, _, instance, rec_type, rec_len in _children(pictures, 0, len(pictures)):
        skip = 16 * (2 if instance & 1 else 1) + (34 if rec_type in (0xF01A, 0xF01B, 0xF01C) else 1)
        found.append((rec_type, pictures[offset + 8 + skip : offset + 8 + rec_len]))
    return found


def _open_password(name: str) -> str:
    return PASSWORDS.get(f"encrypted/{name}", "Open1234_")


def _decrypt(name: str, out: Path) -> Path:
    """Decrypt an encrypted corpus deck; the handler falls back to the built-in default password."""
    HANDLER.decrypt(CORPUS / "encrypted" / name, out, _open_password(name))
    return out


def _libreoffice_loads(tmp_path: Path, files: list[Path]) -> None:
    """Assert LibreOffice opens every file (it renders each to PDF), or skip without LibreOffice."""
    soffice = shutil.which("soffice")
    if soffice is None:
        pytest.skip("LibreOffice is not installed")
    out_dir = tmp_path / "libreoffice-out"
    command = [soffice, f"-env:UserInstallation={(tmp_path / 'libreoffice-profile').as_uri()}", "--headless", "--convert-to", "pdf", "--outdir", str(out_dir)]
    result = subprocess.run([*command, *map(str, files)], capture_output=True, text=True, timeout=600, check=False)
    missing = [path.name for path in files if not (out_dir / f"{path.stem}.pdf").exists()]
    assert not missing, f"LibreOffice could not load {missing}: {result.stdout} {result.stderr}"


# --- Builders --------------------------------------------------------------------


def _rewrite(source: Path, out: Path, changes: dict[str, bytes | None]) -> Path:
    """Copy a compound file with streams replaced / added, or entries deleted (``None``)."""
    with olefile.OleFileIO(str(source)) as ole:
        tree = cfb.read_tree(ole)
    for name, data in changes.items():
        if data is None:
            assert tree.remove(name.split("/"))
        else:
            tree.put_stream(name.split("/"), data)
    out.write_bytes(cfb.serialize(tree))
    return out


def _rh(ver: int, instance: int, rec_type: int, rec_len: int) -> bytes:
    return struct.pack("<HHI", (instance << 4) | ver, rec_type, rec_len)


def _persist_directory(runs: list[tuple[int, list[int]]]) -> bytes:
    """A PersistDirectoryAtom from ``(first persistId, offsets)`` runs ([MS-PPT] Section 2.3.4 / 2.3.5)."""
    body = b"".join(struct.pack(f"<I{len(offsets)}I", first | (len(offsets) << 20), *offsets) for first, offsets in runs)
    return _rh(0, 0, RT_PERSIST_DIRECTORY_ATOM, len(body)) + body


def _add_vba_user_edit(base: Path, out: Path, storage: bytes) -> Path:
    """Append a second user edit that gives a deck a VBA project ([MS-PPT] Section 2.1.2).

    The edit holds a compressed VbaProjectStg record and a new version of the
    DocumentContainer whose DocInfoListContainer gains a VBAInfoContainer pointing at
    it, then its PersistDirectoryAtom and UserEditAtom. Nothing of the first edit moves.
    """
    current_user, ppt, directory, edits = _deck(base)
    seed = struct.unpack_from("<I", ppt, edits[0] + 8 + 20)[0]
    storage_id = seed + 1
    vba_info = _rh(0xF, 1, RT_VBA_INFO, 0x14) + _rh(2, 0, RT_VBA_INFO_ATOM, 0xC) + struct.pack("<III", storage_id, 1, 2)
    document = bytearray(ppt[directory[1] : directory[1] + 8 + _header(ppt, directory[1])[3]])
    doc_info = _child(bytes(document), 0, RT_LIST)
    doc_info_end = doc_info + 8 + _header(bytes(document), doc_info)[3]
    document[doc_info_end:doc_info_end] = vba_info
    for container in (0, doc_info):
        struct.pack_into("<I", document, container + 4, _header(bytes(document), container)[3] + len(vba_info))
    compressed = struct.pack("<I", len(storage)) + zlib.compress(storage)
    stream = bytearray(ppt)
    storage_offset = len(stream)
    stream += _rh(0, 1, RT_EXTERNAL_OLE_OBJECT_STG, len(compressed)) + compressed
    document_offset = len(stream)
    stream += document
    directory_offset = len(stream)
    stream += _persist_directory([(1, [document_offset]), (storage_id, [storage_offset])])
    edit_offset = len(stream)
    edit_body = bytearray(ppt[edits[0] + 8 : edits[0] + 8 + 0x1C])
    struct.pack_into("<IIII", edit_body, 8, edits[0], directory_offset, 1, storage_id)  # offsetLastEdit .. persistIdSeed
    stream += _rh(0, 0, RT_USER_EDIT_ATOM, 0x1C) + edit_body
    user = bytearray(current_user)
    struct.pack_into("<I", user, 16, edit_offset)
    return _rewrite(base, out, {"Current User": bytes(user), "PowerPoint Document": bytes(stream)})


def _locked_vba_storage() -> bytes:
    """The real password-locked project storage of the Excel 2013 sample (password ``Vba1234_``)."""
    with zipfile.ZipFile(CORPUS / "protected" / "xlsm-vba-locked-2013.xlsm") as package:
        return package.read("xl/vbaProject.bin")


class _EncryptedDeck:
    """The parts of an RC4-CryptoAPI encrypted deck, for re-arranging its ciphertext."""

    def __init__(self, name: str) -> None:
        self.path = CORPUS / "encrypted" / name
        self.password = _open_password(name)
        self.current_user, self.ppt, self.directory, edits = _deck(self.path)
        self.edit = edits[0]
        self.crypt_id = struct.unpack_from("<I", self.ppt, self.edit + 8 + 28)[0]
        header = rc4legacy.parse_rc4_cryptoapi_header(_body(self.ppt, self.directory[self.crypt_id]))
        self.salt, self.key_bits = header["salt"], header["key_size"] or 40

    def crypt(self, persist_id: int, data: bytes) -> bytes:
        """RC4 under the key for block number ``persist_id`` (the cipher is its own inverse)."""
        return rc4(rc4legacy.rc4_cryptoapi_derive_key(self.password, self.salt, self.key_bits, persist_id), data)

    def extent(self, persist_id: int) -> tuple[int, int]:
        """``(offset, length)`` of a persist object: 8 + recLen of its decrypted header."""
        offset = self.directory[persist_id]
        if persist_id == self.crypt_id:
            return offset, 8 + _header(self.ppt, offset)[3]
        return offset, 8 + _header(self.crypt(persist_id, self.ppt[offset : offset + 8]), 0)[3]

    def build(self, out: Path, objects: list[tuple[int, bytes]]) -> Path:
        """Write a deck whose stream is ``objects`` in order, then the directory and the UserEditAtom."""
        stream = bytearray()
        offsets = {}
        for persist_id, data in objects:
            offsets[persist_id] = len(stream)
            stream += data
        directory_offset = len(stream)
        stream += _persist_directory([(persist_id, [offset]) for persist_id, offset in sorted(offsets.items())])
        edit_offset = len(stream)
        edit = bytearray(self.ppt[self.edit : self.edit + 8 + 0x20])
        struct.pack_into("<I", edit, 8 + 12, directory_offset)
        struct.pack_into("<I", edit, 8 + 20, max(offsets))  # persistIdSeed >= every identifier
        stream += edit
        user = bytearray(self.current_user)
        struct.pack_into("<I", user, 16, edit_offset)
        return _rewrite(self.path, out, {"Current User": bytes(user), "PowerPoint Document": bytes(stream)})

    def ciphertext(self, persist_id: int) -> bytes:
        offset, length = self.extent(persist_id)
        return self.ppt[offset : offset + length]


# --- Finding 1: the modify password ------------------------------------------------


@pytest.mark.parametrize("name", MODIFY_DECKS)
def test_modify_password_is_reported_through_the_default_encryption(name: str) -> None:
    # PowerPoint encrypts a deck that has only a modify password under its built-in
    # default password, so the atom is always inside the encrypted stream.
    gates = HANDLER.gates(CORPUS / "encrypted" / name)
    assert [(gate.gate, gate.recovery) for gate in gates] == [(GateType.OPEN, RecoveryClass.DEFAULT), (GateType.MODIFY, RecoveryClass.READ)]
    assert repr(MODIFY_PASSWORD) in gates[1].note


@pytest.mark.parametrize("name", MODIFY_DECKS)
def test_modify_password_is_found_after_decrypt_and_deleted_by_bypass(tmp_path: Path, name: str) -> None:
    plain = _decrypt(name, tmp_path / "plain.ppt")
    _, ppt, directory, _ = _deck(plain)
    atom = _modify_atom(ppt, directory[1])
    assert atom is not None
    assert _body(ppt, atom).decode("utf-16-le") == MODIFY_PASSWORD

    gates = HANDLER.gates(plain)
    assert [(gate.gate, gate.recovery) for gate in gates] == [(GateType.MODIFY, RecoveryClass.READ)]
    assert repr(MODIFY_PASSWORD) in gates[0].note

    out = tmp_path / "bypassed.ppt"
    assert HANDLER.bypass(plain, out) > 0
    assert HANDLER.gates(out) == []
    assert MODIFY_PASSWORD.encode("utf-16-le") not in out.read_bytes()
    _, stripped, new_directory, _ = _deck(out)
    assert _modify_atom(stripped, new_directory[1]) is None
    assert len(stripped) == len(ppt) - (8 + 2 * len(MODIFY_PASSWORD))
    for offset in new_directory.values():
        _assert_tree(stripped, offset)
    # Only the DocumentContainer changed; the other persist objects are byte-identical.
    before, after = _persist_objects(plain), _persist_objects(out)
    assert {key: value for key, value in after.items() if key != 1} == {key: value for key, value in before.items() if key != 1}


def test_hyperlink_location_atom_is_not_a_modify_password(tmp_path: Path) -> None:
    # The LocationAtom of a slide hyperlink has the very header of a ModifyPasswordAtom
    # (RT_CString, recInstance 3); the fixture is an unprotected LibreOffice deck with one.
    _, ppt, directory, _ = _deck(HYPERLINK_DECK)
    hyperlink = _child(ppt, _child(ppt, directory[1], RT_EX_OBJ_LIST), RT_EX_HYPERLINK)
    assert _child(ppt, hyperlink, RT_CSTRING, 3) is not None
    assert _modify_atom(ppt, directory[1]) is None

    assert HANDLER.gates(HYPERLINK_DECK) == []
    out = tmp_path / "out.ppt"
    assert HANDLER.bypass(HYPERLINK_DECK, out) == 0
    assert out.read_bytes() == HYPERLINK_DECK.read_bytes()


def test_bypass_refuses_a_presentation_that_is_still_encrypted(tmp_path: Path) -> None:
    src = CORPUS / "encrypted" / "rc4cryptoapi_password.ppt"
    before = hashlib.sha256(src.read_bytes()).hexdigest()
    out = tmp_path / "out.ppt"
    with pytest.raises(NotImplementedError, match="decrypt it first"):
        HANDLER.bypass(src, out)
    assert not out.exists()
    assert hashlib.sha256(src.read_bytes()).hexdigest() == before


# --- Finding 2: all four encrypted parts --------------------------------------------


@pytest.mark.parametrize("name", ENCRYPTED_DECKS)
def test_decrypt_restores_every_part_of_a_presentation(tmp_path: Path, name: str) -> None:
    src = CORPUS / "encrypted" / name
    source = _streams(src)
    out = _decrypt(name, tmp_path / "plain.ppt")
    plain = _streams(out)

    assert HANDLER.is_encrypted(out) is False
    assert [gate for gate in _gates(out) if gate[0] == "open"] == []
    current_user, ppt, directory, edits = _deck(out)
    assert struct.unpack_from("<I", current_user, 12)[0] == 0xE391C05F  # headerToken: not encrypted
    assert len(edits) == 1
    assert _header(ppt, edits[0])[3] == 0x1C  # no encryptSessionPersistIdRef
    assert _header(ppt, directory[1])[2] == RT_DOCUMENT
    types = set()
    for offset in directory.values():
        _assert_tree(ppt, offset)
        types.add(_header(ppt, offset)[2])
    assert RT_CRYPT_SESSION10_CONTAINER not in types

    assert "EncryptedSummary" not in plain
    if "EncryptedSummary" in source:
        with olefile.OleFileIO(str(out)) as ole:
            ole.get_metadata()  # both property-set streams parse
        for stream in ("\x05SummaryInformation", "\x05DocumentSummaryInformation"):
            assert plain[stream][:2] == b"\xfe\xff"  # PropertySetStream.ByteOrder
    if source.get("Pictures"):
        assert plain["Pictures"] != source["Pictures"]
        assert len(_blips(plain["Pictures"])) > 0


def test_decrypt_yields_images_that_decode(tmp_path: Path) -> None:
    png = _blips(_streams(_decrypt("ppt_with_png_encrypted.ppt", tmp_path / "png.ppt"))["Pictures"])
    assert [rec_type for rec_type, _ in png] == [0xF01E, 0xF01E]
    assert all(_png_is_valid(data) for _, data in png)

    mixed = _blips(_streams(_decrypt("cryptoapi-proc2356.ppt", tmp_path / "mixed.ppt"))["Pictures"])
    assert sorted(rec_type for rec_type, _ in mixed) == [0xF01D, 0xF01D, 0xF01E, 0xF01E, 0xF01E, 0xF01E, 0xF01E]
    for rec_type, data in mixed:
        if rec_type == 0xF01E:
            assert _png_is_valid(data)
        else:
            assert data[:2] == b"\xff\xd8" and b"\xff\xd9" in data[-8:]  # JPEG SOI .. EOI


def test_decrypt_restores_the_document_properties(tmp_path: Path) -> None:
    out = _decrypt("cryptoapi-proc2356.ppt", tmp_path / "plain.ppt")
    with olefile.OleFileIO(str(out)) as ole:
        metadata = ole.get_metadata()
    assert metadata.title == b"RC4 CryptoAPI Encryption"
    assert metadata.author == b"Dominic Salemno"


def test_decrypt_with_a_wrong_password_writes_nothing(tmp_path: Path) -> None:
    out = tmp_path / "out.ppt"
    with pytest.raises(WrongPasswordError):
        HANDLER.decrypt(CORPUS / "encrypted" / "ppt_with_png_encrypted.ppt", out, "not-the-password")
    assert not out.exists()


def test_decrypt_of_an_unencrypted_presentation_is_not_a_wrong_password(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not encrypted") as raised:
        HANDLER.decrypt(PLAIN_DECK, tmp_path / "out.ppt", "anything")
    assert not isinstance(raised.value, WrongPasswordError)


def test_outputs_load_in_libreoffice(tmp_path: Path) -> None:
    files = [_decrypt(name, tmp_path / name) for name in ("ppt_with_png_encrypted.ppt", "ppt-open-rc4-2003.ppt", "Password_Protected-hello.ppt", "testPPT_protected_passtika.ppt", "ppt-modify-2003.ppt")]
    for src, name in ((files[-1], "modify-removed.ppt"), (VBA_DECK, "vba-unlocked-deck.ppt"), (LOCKED_XLS, "vba-unlocked-workbook.xls")):
        files.append(tmp_path / name)
        assert HANDLER.bypass(src, files[-1]) > 0
    rekeyed, _, _ = _rekeyed_master_deck(tmp_path / "rekeyed-encrypted.ppt")
    files.append(tmp_path / "rekeyed.ppt")
    HANDLER.decrypt(rekeyed, files[-1], PASSWORDS[f"encrypted/{REKEYED_DECK}"])
    _libreoffice_loads(tmp_path, files)


# --- Finding 3: VBA projects inside a presentation -----------------------------------


def _assert_ppt_vba_lock_is_handled(deck: Path, tmp_path: Path) -> None:
    _, ppt, directory, _ = _deck(deck)
    storage = _inner_streams(_vba_storage(ppt, directory))
    locked = _protection_values(storage["PROJECT"])
    assert locked["CMG"] != bytes(4) and len(locked["DPB"]) == 29

    gates = HANDLER.gates(deck)
    assert [(gate.gate, gate.recovery, gate.hashcat_mode) for gate in gates] == [(GateType.VBA_PROJECT, RecoveryClass.STRIP, 110)]
    (extracted,) = HANDLER.extract(deck)
    digest, salt = extracted.value.split(":")
    assert hashlib.sha1(VBA_PASSWORD.encode("cp1252") + bytes.fromhex(salt)).hexdigest() == digest
    assert extracted.opt_value == f"$office-vba$*sha1*{digest}*{salt}"

    out = tmp_path / "unlocked.ppt"
    assert HANDLER.bypass(deck, out) > 0
    assert HANDLER.gates(out) == []
    assert HANDLER.extract(out) == []
    _, new_ppt, new_directory, _ = _deck(out)
    for offset in new_directory.values():
        _assert_tree(new_ppt, offset)
    unlocked = _inner_streams(_vba_storage(new_ppt, new_directory))
    assert _protection_values(unlocked["PROJECT"]) == {"CMG": bytes(4), "DPB": b"\x00", "GC": b"\xff"}
    # The macro source and every other stream of the project are untouched.
    assert {key: value for key, value in unlocked.items() if key != "PROJECT"} == {key: value for key, value in storage.items() if key != "PROJECT"}
    # The locked storage record is replaced in the stream, not left behind as a dead copy.
    old_record = next(ppt[offset : offset + 8 + _header(ppt, offset)[3]] for offset in directory.values() if _header(ppt, offset)[2] == RT_EXTERNAL_OLE_OBJECT_STG)
    new_record = next(new_ppt[offset : offset + 8 + _header(new_ppt, offset)[3]] for offset in new_directory.values() if _header(new_ppt, offset)[2] == RT_EXTERNAL_OLE_OBJECT_STG)
    assert old_record[8:] not in new_ppt
    assert len(new_ppt) - len(ppt) == len(new_record) - len(old_record)


def test_vba_lock_in_a_presentation_is_reported_extracted_and_cleared(tmp_path: Path) -> None:
    # LibreOffice export: one user edit, the project in a compressed VbaProjectStg record.
    assert VBA_DECK.stat().st_size > 0
    _assert_ppt_vba_lock_is_handled(VBA_DECK, tmp_path)


def test_vba_lock_in_a_second_user_edit(tmp_path: Path) -> None:
    # The project and the DocumentContainer that references it sit in a later edit, so the
    # persist directory has to be merged across both and both edits re-pointed on rewrite.
    deck = _add_vba_user_edit(PLAIN_DECK, tmp_path / "two-edits.ppt", _locked_vba_storage())
    _, _, directory, edits = _deck(deck)
    assert len(edits) == 2 and directory[1] > edits[1]
    _assert_ppt_vba_lock_is_handled(deck, tmp_path)
    assert _persist_objects(tmp_path / "unlocked.ppt")[2] == _persist_objects(PLAIN_DECK)[2]


def test_presentation_without_a_vba_project_has_no_vba_gate() -> None:
    assert HANDLER.gates(PLAIN_DECK) == []
    assert HANDLER.extract(PLAIN_DECK) == []


# --- Finding 4: the lock state decides, not the presence of a project ----------------


@pytest.mark.parametrize(("rel", "storage"), UNLOCKED_VBA)
def test_unlocked_vba_project_is_not_a_gate(tmp_path: Path, rel: str, storage: str) -> None:
    src = CORPUS / rel
    project = _streams(src)[f"{storage}/PROJECT"]
    assert _protection_values(project) == {"CMG": bytes(4), "DPB": b"\x00", "GC": b"\xff"}  # the editor's unprotected state

    assert not vba.read_project_protection(project).locked
    assert vba.clear_project_protection(project) is None
    assert GateType.VBA_PROJECT not in [gate.gate for gate in HANDLER.gates(src)]
    assert [extracted for extracted in HANDLER.extract(src) if extracted.gate is GateType.VBA_PROJECT] == []
    out = tmp_path / "out.bin"
    HANDLER.bypass(src, out)
    assert _streams(out)[f"{storage}/PROJECT"] == project
    assert {name: data for name, data in _streams(out).items() if name.startswith(storage)} == {name: data for name, data in _streams(src).items() if name.startswith(storage)}


@pytest.mark.parametrize("rel", [rel for rel, _ in UNLOCKED_VBA if rel.lower().endswith(".xls")])
def test_bypass_leaves_a_workbook_with_an_unlocked_project_byte_identical(tmp_path: Path, rel: str) -> None:
    out = tmp_path / "out.xls"
    assert HANDLER.gates(CORPUS / rel) == []
    assert HANDLER.bypass(CORPUS / rel, out) == 0
    assert out.read_bytes() == (CORPUS / rel).read_bytes()


def test_locked_vba_project_is_cleared_to_the_unprotected_state(tmp_path: Path) -> None:
    source = _streams(LOCKED_XLS)
    locked = _protection_values(source["_VBA_PROJECT_CUR/PROJECT"])
    assert locked["CMG"] == bytes.fromhex("05000000") and len(locked["DPB"]) == 29 and locked["GC"] == b"\x00"

    gates = HANDLER.gates(LOCKED_XLS)
    assert [(gate.gate, gate.recovery, gate.hashcat_mode) for gate in gates] == [(GateType.VBA_PROJECT, RecoveryClass.STRIP, 110)]
    (extracted,) = HANDLER.extract(LOCKED_XLS)
    key, digest = locked["DPB"][4:8], locked["DPB"][8:28]  # grbit is FF FF FF: no byte was null-encoded
    assert locked["DPB"][1:4] == b"\xff\xff\xff"
    assert extracted.value == f"{digest.hex()}:{key.hex()}"

    out = tmp_path / "unlocked.xls"
    assert HANDLER.bypass(LOCKED_XLS, out) == 1
    assert HANDLER.gates(out) == []
    assert HANDLER.extract(out) == []
    result = _streams(out)
    project = result["_VBA_PROJECT_CUR/PROJECT"]
    assert _protection_values(project) == {"CMG": bytes(4), "DPB": b"\x00", "GC": b"\xff"}
    assert b"DPx" not in project
    assert {name: data for name, data in result.items() if name != "_VBA_PROJECT_CUR/PROJECT"} == {name: data for name, data in source.items() if name != "_VBA_PROJECT_CUR/PROJECT"}
    # Apart from the three values the stream is unchanged, line for line.
    keep = [line for line in source["_VBA_PROJECT_CUR/PROJECT"].splitlines() if line[:4] not in (b"CMG=", b"DPB=") and line[:3] != b"GC="]
    assert [line for line in project.splitlines() if line[:4] not in (b"CMG=", b"DPB=") and line[:3] != b"GC="] == keep


def test_cleared_values_carry_the_project_key_of_the_stream() -> None:
    # ProjKey is the checksum of the ID CLSID ([MS-OVBA] Section 2.4.3.1); the editor's own
    # values in a real unlocked project carry it, and so must rewritten ones.
    project = _streams(CORPUS / UNLOCKED_VBA[0][0])["_VBA_PROJECT_CUR/PROJECT"]
    project_id = project.split(b'ID="', 1)[1].split(b'"', 1)[0].decode("ascii")
    relocked = project.replace(project.split(b'GC="', 1)[1].split(b'"', 1)[0], vba.encode_data_encryption(b"\x00", 0x40, vba.project_key(project_id)).encode("ascii"))
    assert vba.read_project_protection(relocked).describe() == "project hidden"
    cleared = vba.clear_project_protection(relocked)
    assert cleared is not None
    for key in (b"CMG", b"DPB", b"GC"):
        value = bytes.fromhex(cleared.split(key + b'="', 1)[1].split(b'"', 1)[0].decode("ascii"))
        assert value[0] ^ value[2] == vba.project_key(project_id)
    assert _protection_values(cleared) == {"CMG": bytes(4), "DPB": b"\x00", "GC": b"\xff"}


def _real_project_with(**values: bytes) -> bytes:
    """The real locked PROJECT stream with some protection payloads replaced (same ProjKey, 0xAC)."""
    project = _streams(LOCKED_XLS)["_VBA_PROJECT_CUR/PROJECT"]
    for key, payload in values.items():
        old = project.split(f'{key}="'.encode(), 1)[1].split(b'"', 1)[0]
        project = project.replace(old, vba.encode_data_encryption(payload, 0x52, 0xAC).encode("ascii"))
    return project


def test_plaintext_project_password_is_read_out(tmp_path: Path) -> None:
    # Office 97 wrote the password itself, NUL-terminated, where later versions write the hash.
    project = _real_project_with(DPB=b"Secret97\x00")
    protection = vba.read_project_protection(project)
    assert protection.password is vba.PasswordStorage.PLAINTEXT
    assert protection.plaintext_password() == "Secret97"
    assert protection.hash_line() is None

    workbook = _rewrite(LOCKED_XLS, tmp_path / "plaintext.xls", {"_VBA_PROJECT_CUR/PROJECT": project})
    (gate,) = HANDLER.gates(workbook)
    assert (gate.gate, gate.recovery, gate.hashcat_mode) == (GateType.VBA_PROJECT, RecoveryClass.READ, None)
    assert "'Secret97'" in gate.note
    assert HANDLER.extract(workbook) == []
    assert HANDLER.bypass(workbook, tmp_path / "out.xls") == 1
    assert HANDLER.gates(tmp_path / "out.xls") == []


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ({"CMG": bytes(4), "DPB": b"\x00", "GC": b"\xff"}, "not protected"),
        ({"CMG": bytes.fromhex("04000000"), "DPB": b"\x00", "GC": b"\x00"}, "fVBEProtected, project hidden"),
        ({"CMG": bytes.fromhex("02000000"), "DPB": b"\x00", "GC": b"\xff"}, "fHostProtected"),
        ({"CMG": bytes(4), "GC": b"\xff"}, "SHA-1 password hash"),  # password set, project not locked for viewing
        ({"CMG": bytes(3), "DPB": b"\x00", "GC": b"\xff"}, "CMG value does not decode"),  # wrong data length
    ],
)
def test_project_lock_is_decided_from_the_decoded_values(values: dict[str, bytes], expected: str) -> None:
    project = _real_project_with(**values)
    protection = vba.read_project_protection(project)
    assert protection.describe() == expected
    assert protection.locked is (expected != "not protected")
    cleared = vba.clear_project_protection(project)
    assert (cleared is None) is (expected == "not protected")
    if cleared is not None:
        assert _protection_values(cleared) == {"CMG": bytes(4), "DPB": b"\x00", "GC": b"\xff"}


def test_value_that_breaks_the_data_encryption_framing_counts_as_a_lock() -> None:
    project = _streams(CORPUS / UNLOCKED_VBA[0][0])["_VBA_PROJECT_CUR/PROJECT"]
    value = project.split(b'DPB="', 1)[1].split(b'"', 1)[0]
    wrong_version = bytes([value[0]]) + (b"0" if value[1:2] != b"0" else b"1") + value[2:]  # Seed changes: Version != 2
    for broken in (wrong_version, value[:-2], b"ZZ" + value[2:]):
        damaged = vba.read_project_protection(project.replace(value, broken))
        assert damaged.locked and damaged.damaged == ("DPB",)
        assert vba.clear_project_protection(project.replace(value, broken)) is not None


def test_workspace_window_record_named_like_a_protection_key_is_left_alone() -> None:
    # [Workspace] holds one "ModuleName=left, top, right, bottom, state" line per module
    # ([MS-OVBA] Section 2.3.1.20); a module may be called DPB or CMG.
    locked = _streams(LOCKED_XLS)["_VBA_PROJECT_CUR/PROJECT"]
    assert b"[Workspace]\r\n" in locked
    project = locked + b"DPB=0, 0, 0, 0, C\r\nCMG=25, 25, 400, 300, Z\r\n"
    cleared = vba.clear_project_protection(project)
    assert cleared is not None
    assert cleared.endswith(b"DPB=0, 0, 0, 0, C\r\nCMG=25, 25, 400, 300, Z\r\n")
    assert not vba.read_project_protection(cleared).locked

    unlocked = _streams(CORPUS / UNLOCKED_VBA[0][0])["_VBA_PROJECT_CUR/PROJECT"] + b"DPB=0, 0, 0, 0, C\r\n"
    assert not vba.read_project_protection(unlocked).locked
    assert vba.clear_project_protection(unlocked) is None


def test_project_of_an_embedded_object_is_not_the_documents_project(tmp_path: Path) -> None:
    # An embedded workbook keeps its own project below its MBD storage; it sorts before
    # _VBA_PROJECT_CUR. Only a root-level project storage belongs to the document.
    locked = _streams(LOCKED_XLS)["_VBA_PROJECT_CUR/PROJECT"]
    src = CORPUS / UNLOCKED_VBA[0][0]
    with olefile.OleFileIO(str(src)) as ole:
        tree = cfb.read_tree(ole)
    project_storage = cfb.CfbNode(name="_VBA_PROJECT_CUR", is_storage=True, children=[cfb.CfbNode(name="PROJECT", data=locked), cfb.CfbNode(name="VBA", is_storage=True)])
    tree.children.append(cfb.CfbNode(name="MBD0001A2B3", is_storage=True, children=[project_storage]))
    workbook = tmp_path / "embedded.xls"
    workbook.write_bytes(cfb.serialize(tree))
    assert "MBD0001A2B3/_VBA_PROJECT_CUR/PROJECT" in _streams(workbook)
    assert HANDLER.gates(workbook) == []
    assert HANDLER.extract(workbook) == []


# --- Finding 5: rights management and signatures --------------------------------------


def test_rights_managed_document_is_reported_as_unrecoverable(tmp_path: Path) -> None:
    assert {"\x09DRMContent", "\x06DataSpaces", "WordDocument"} <= _entries(DRM_DOC)
    assert HANDLER.is_encrypted(DRM_DOC) is True
    (gate,) = HANDLER.gates(DRM_DOC)  # the placeholder document's own gates are not reported
    assert (gate.gate, gate.recovery) == (GateType.IRM, RecoveryClass.NONE)
    assert "\\x09DRMContent" in gate.where
    assert HANDLER.extract(DRM_DOC) == []
    out = tmp_path / "out.doc"
    with pytest.raises(NotImplementedError, match="rights-managed"):
        HANDLER.bypass(DRM_DOC, out)
    with pytest.raises(NotImplementedError, match="rights-managed"):
        HANDLER.decrypt(DRM_DOC, out, "anything")
    assert not out.exists()


def _lp_p4(text: str) -> bytes:
    """UNICODE-LP-P4 ([MS-OFFCRYPTO] Section 2.1.2)."""
    data = text.encode("utf-16-le")
    return struct.pack("<I", len(data)) + data + bytes(-len(data) % 4)


def _data_space_map(component: str, space: str) -> bytes:
    """DataSpaceMap with one entry of one stream reference component ([MS-OFFCRYPTO] Section 2.1.6)."""
    body = struct.pack("<II", 1, 0) + _lp_p4(component) + _lp_p4(space)
    return struct.pack("<III", 8, 1, 4 + len(body)) + body


def _data_space_definition(transform: str) -> bytes:
    """DataSpaceDefinition with one transform reference ([MS-OFFCRYPTO] Section 2.1.7)."""
    return struct.pack("<II", 8, 1) + _lp_p4(transform)


def _transform_info_header(transform_id: str, name: str) -> bytes:
    """TransformInfoHeader with reader/updater/writer version 1.0 ([MS-OFFCRYPTO] Section 2.1.8)."""
    identifier = _lp_p4(transform_id)
    return struct.pack("<II", 8 + len(identifier), 1) + identifier + _lp_p4(name) + struct.pack("<HH", 1, 0) * 3


def test_data_space_builders_reproduce_the_real_rights_managed_sample() -> None:
    real = _streams(DRM_DOC)
    assert _data_space_map("\x09DRMContent", "\x09DRMDataSpace") == real["\x06DataSpaces/DataSpaceMap"]
    assert _data_space_definition("\x09DRMTransform") == real["\x06DataSpaces/DataSpaceInfo/\x09DRMDataSpace"]
    header = _transform_info_header("{C73DFACD-061F-43B0-8B64-0C620D2A8B50}", "Microsoft.Metadata.DRMTransform")
    assert real["\x06DataSpaces/TransformInfo/\x09DRMTransform/\x06Primary"].startswith(header)


def _wrapper(tmp_path: Path, transform_id: str, transform_name: str) -> Path:
    """An OOXML-in-compound-file wrapper: EncryptedPackage routed through one data-space transform."""
    license_xml = b"<XrML/>"
    primary = _transform_info_header(transform_id, transform_name) + struct.pack("<II", 4, len(license_xml)) + license_xml + bytes(-len(license_xml) % 4)
    transform = cfb.CfbNode(name="DRMEncryptedTransform", is_storage=True, children=[cfb.CfbNode(name="\x06Primary", data=primary)])
    data_spaces = cfb.CfbNode(
        name="\x06DataSpaces",
        is_storage=True,
        children=[
            cfb.CfbNode(name="DataSpaceMap", data=_data_space_map("EncryptedPackage", "DRMEncryptedDataSpace")),
            cfb.CfbNode(name="DataSpaceInfo", is_storage=True, children=[cfb.CfbNode(name="DRMEncryptedDataSpace", data=_data_space_definition("DRMEncryptedTransform"))]),
            cfb.CfbNode(name="TransformInfo", is_storage=True, children=[transform]),
        ],
    )
    package = struct.pack("<Q", 4096) + bytes(range(256)) * 16  # Length, then ciphertext
    root = cfb.CfbNode(name="Root Entry", is_storage=True, children=[data_spaces, cfb.CfbNode(name="EncryptedPackage", data=package)])
    out = tmp_path / "wrapped.docx"
    out.write_bytes(cfb.serialize(root))
    return out


def test_rights_managed_ooxml_package_without_encryption_info(tmp_path: Path) -> None:
    # [MS-OFFCRYPTO] Section 2.2.1 / 2.2.4 / 2.2.10: EncryptedPackage, a DRM transform, and no EncryptionInfo.
    path = _wrapper(tmp_path, "{C73DFACD-061F-43B0-8B64-0C620D2A8B50}", "Microsoft.Metadata.DRMTransform")
    assert "EncryptionInfo" not in _entries(path)
    assert HANDLER.is_encrypted(path) is True
    (gate,) = HANDLER.gates(path)
    assert (gate.gate, gate.recovery) == (GateType.IRM, RecoveryClass.NONE)
    assert "EncryptedPackage" in gate.where
    with pytest.raises(NotImplementedError, match="rights-managed"):
        HANDLER.bypass(path, tmp_path / "out.docx")


def test_data_spaces_storage_alone_does_not_mean_rights_management(tmp_path: Path) -> None:
    # A password-encrypted package has the same storage with the encryption transform.
    real = CORPUS / "encrypted" / "example_password.docx"
    with olefile.OleFileIO(str(real)) as ole:
        assert O._irm_components(ole) == []
        assert O._rights_managed_streams(ole, {entry[0] for entry in ole.listdir()}) == []
    assert _gates(real) == [("open", "crack")]


def test_encrypted_package_without_its_descriptor_is_unreadable_not_clean(tmp_path: Path) -> None:
    # EncryptedPackage routed through the password-encryption transform, but the
    # EncryptionInfo stream that describes the key derivation is missing.
    orphan = _wrapper(tmp_path, "{FF9A3F03-56EF-4613-BDD5-5A41C1D07246}", "Microsoft.Container.EncryptionTransform")
    for operation in (HANDLER.gates, HANDLER.is_encrypted, HANDLER.extract):
        with pytest.raises(UnreadableFileError, match="EncryptedPackage"):
            operation(orphan)


def test_unparseable_data_spaces_storage_is_unreadable_not_clean(tmp_path: Path) -> None:
    path = _wrapper(tmp_path, "{C73DFACD-061F-43B0-8B64-0C620D2A8B50}", "Microsoft.Metadata.DRMTransform")
    broken = _rewrite(path, tmp_path / "broken.docx", {"\x06DataSpaces/DataSpaceMap": _data_space_map("EncryptedPackage", "DRMEncryptedDataSpace")[:30]})
    with pytest.raises(UnreadableFileError, match="DataSpaces"):
        HANDLER.gates(broken)
    with pytest.raises(UnreadableFileError, match="DataSpaces"):
        HANDLER.is_encrypted(broken)


def _signed(tmp_path: Path, *, stream: bool, storage: bool) -> Path:
    """The plain PowerPoint 2003 deck with signature parts added ([MS-PPT] Section 2.1.7 / 2.1.9).

    Only the presence and removal of the parts is under test, so their content is a
    stand-in. The base deck carries neither part, whatever its file name says.
    """
    assert not {"_signatures", "_xmlsignatures"} & _entries(PLAIN_DECK)
    with olefile.OleFileIO(str(PLAIN_DECK)) as ole:
        tree = cfb.read_tree(ole)
    if stream:
        tree.children.append(cfb.CfbNode(name="_signatures", data=bytes(range(200))))
    if storage:
        tree.children.append(cfb.CfbNode(name="_xmlsignatures", is_storage=True, children=[cfb.CfbNode(name="0", data=b"<Signature xmlns='http://www.w3.org/2000/09/xmldsig#'/>")]))
    out = tmp_path / f"signed-{int(stream)}{int(storage)}.ppt"
    out.write_bytes(cfb.serialize(tree))
    return out


@pytest.mark.parametrize(("stream", "storage", "where"), [(True, False, "_signatures"), (False, True, "_xmlsignatures"), (True, True, "_signatures + _xmlsignatures")])
def test_both_signature_forms_are_reported_and_removed(tmp_path: Path, stream: bool, storage: bool, where: str) -> None:
    signed = _signed(tmp_path, stream=stream, storage=storage)
    (gate,) = HANDLER.gates(signed)
    assert (gate.gate, gate.recovery, gate.where) == (GateType.SIGNATURE, RecoveryClass.NONE, where)

    kept = tmp_path / "kept.ppt"
    assert HANDLER.bypass(signed, kept) == 0  # signatures are removed only on request
    assert kept.read_bytes() == signed.read_bytes()

    out = tmp_path / "unsigned.ppt"
    assert HANDLER.bypass(signed, out, remove_signatures=True) == int(stream) + int(storage)
    assert HANDLER.gates(out) == []
    assert _entries(out) == _entries(PLAIN_DECK)
    assert _streams(out) == _streams(PLAIN_DECK)


def test_remove_signatures_on_an_unsigned_document_changes_nothing(tmp_path: Path) -> None:
    out = tmp_path / "out.ppt"
    assert HANDLER.bypass(PLAIN_DECK, out, remove_signatures=True) == 0
    assert out.read_bytes() == PLAIN_DECK.read_bytes()


# --- Finding 7: layouts other than PowerPoint's own -----------------------------------


def test_decrypt_sizes_each_object_from_its_own_header(tmp_path: Path) -> None:
    # The CryptSession10Container sits before the last object instead of after it. The
    # ciphertext is unchanged, because an object's key depends on its identifier alone.
    deck = _EncryptedDeck("ppt-open-rc4-2003.ppt")
    assert sorted(deck.directory) == [1, 2, 3, 4] and deck.crypt_id == 4
    moved = deck.build(tmp_path / "moved.ppt", [(1, deck.ciphertext(1)), (2, deck.ciphertext(2)), (4, deck.ciphertext(4)), (3, deck.ciphertext(3))])
    assert _deck(moved)[2][4] < _deck(moved)[2][3]

    reference = _persist_objects(_decrypt("ppt-open-rc4-2003.ppt", tmp_path / "reference.ppt"))
    HANDLER.decrypt(moved, tmp_path / "plain.ppt", deck.password)
    assert _persist_objects(tmp_path / "plain.ppt") == reference
    assert HANDLER.is_encrypted(tmp_path / "plain.ppt") is False


REKEYED_DECK = "Password_Protected-hello.ppt"
REKEYED_MASTER_ID = 207


def _rekeyed_master_deck(out: Path) -> tuple[Path, bytes, bytes]:
    """A real deck with its main master moved to a persist identifier under which its header misreads.

    Encrypted under identifier 207 the master's header happens to read as a
    CryptSession10Container. The DocumentContainer's master list is updated to the new
    identifier, so the deck stays consistent. Returns the deck with the plaintext
    master and DocumentContainer it holds.
    """
    deck = _EncryptedDeck(REKEYED_DECK)
    assert sorted(deck.directory) == [1, 2, 3, 4, 5, 6] and deck.crypt_id == 6
    master = deck.crypt(3, deck.ciphertext(3))
    assert _header(master, 0)[2] == RT_MAIN_MASTER
    assert _header(deck.crypt(REKEYED_MASTER_ID, master), 0)[2] == RT_CRYPT_SESSION10_CONTAINER
    document = bytearray(deck.crypt(1, deck.ciphertext(1)))
    master_list = _child(bytes(document), 0, RT_SLIDE_LIST_WITH_TEXT, 1)
    persist_atom = _child(bytes(document), master_list, RT_SLIDE_PERSIST_ATOM)
    assert struct.unpack_from("<I", document, persist_atom + 8)[0] == 3  # SlidePersistAtom.persistIdRef
    struct.pack_into("<I", document, persist_atom + 8, REKEYED_MASTER_ID)
    objects = [(1, deck.crypt(1, bytes(document))), (2, deck.ciphertext(2)), (REKEYED_MASTER_ID, deck.crypt(REKEYED_MASTER_ID, master))]
    objects += [(persist_id, deck.ciphertext(persist_id)) for persist_id in (4, 5, 6)]
    return deck.build(out, objects), master, bytes(document)


def test_decrypt_does_not_identify_records_from_ciphertext(tmp_path: Path) -> None:
    rekeyed, master, document = _rekeyed_master_deck(tmp_path / "rekeyed.ppt")
    HANDLER.decrypt(rekeyed, tmp_path / "plain.ppt", PASSWORDS[f"encrypted/{REKEYED_DECK}"])
    plain = _persist_objects(tmp_path / "plain.ppt")
    assert sorted(plain) == [1, 2, 4, 5, REKEYED_MASTER_ID]
    assert plain[REKEYED_MASTER_ID] == master
    assert plain[1] == document
    reference = _persist_objects(_decrypt(REKEYED_DECK, tmp_path / "reference.ppt"))
    assert {key: plain[key] for key in (2, 4, 5)} == {key: reference[key] for key in (2, 4, 5)}
    _, ppt, directory, _ = _deck(tmp_path / "plain.ppt")
    for offset in directory.values():
        _assert_tree(ppt, offset)


def test_second_block_comes_from_persist_object_one(tmp_path: Path) -> None:
    # hashcat decrypts the extra field of a 40-bit line with the block-1 key, which is the
    # key of persist object 1 -- here stored second in the stream.
    deck = _EncryptedDeck("ppt-open-rc4-2003.ppt")
    assert deck.key_bits == 40 and deck.directory[1] == 0
    (original,) = HANDLER.extract(deck.path)
    swapped = deck.build(tmp_path / "swapped.ppt", [(2, deck.ciphertext(2)), (1, deck.ciphertext(1)), (3, deck.ciphertext(3)), (4, deck.ciphertext(4))])
    assert _deck(swapped)[2][1] == len(deck.ciphertext(2))

    (extracted,) = HANDLER.extract(swapped)
    assert extracted.value == original.value
    assert extracted.value.split("*")[-1] == deck.ciphertext(1)[:32].hex()
    assert rc4(rc4legacy.rc4_cryptoapi_derive_key(deck.password, deck.salt, 40, 1), bytes.fromhex(extracted.value.split("*")[-1]))[2:4] == struct.pack("<H", RT_DOCUMENT)
    HANDLER.decrypt(swapped, tmp_path / "plain.ppt", deck.password)
    assert _persist_objects(tmp_path / "plain.ppt") == _persist_objects(_decrypt("ppt-open-rc4-2003.ppt", tmp_path / "reference.ppt"))


def test_second_block_is_left_out_when_persist_object_one_cannot_supply_it() -> None:
    edit = O._UserEdit(offset=100, offset_last_edit=0, offset_persist_directory=80, doc_persist_id_ref=2, encrypt_session_persist_id_ref=3)
    stream = bytes(200)
    assert O._ppt_second_block(stream, O._PptEditChain(edits=(edit,), directory={2: 0, 3: 40})) == b""  # no object 1
    assert O._ppt_second_block(stream, O._PptEditChain(edits=(edit,), directory={1: 60, 2: 0, 3: 40})) == b""  # 20 bytes before the directory
    assert len(O._ppt_second_block(stream, O._PptEditChain(edits=(edit,), directory={1: 0, 2: 40, 3: 60}))) == 32


# --- Unreadable structures ------------------------------------------------------------


def test_truncated_presentation_stream_is_unreadable_not_clean(tmp_path: Path) -> None:
    ppt = _streams(PLAIN_DECK)["PowerPoint Document"]
    broken = _rewrite(PLAIN_DECK, tmp_path / "truncated.ppt", {"PowerPoint Document": ppt[: len(ppt) // 2]})
    for operation in (HANDLER.gates, HANDLER.is_encrypted, HANDLER.extract):
        with pytest.raises(UnreadableFileError, match="PowerPoint"):
            operation(broken)
    with pytest.raises(UnreadableFileError, match="PowerPoint"):
        HANDLER.bypass(broken, tmp_path / "out.ppt")
    assert not (tmp_path / "out.ppt").exists()


def test_container_child_that_overruns_its_parent_is_unreadable(tmp_path: Path) -> None:
    current_user, ppt, directory, _ = _deck(PLAIN_DECK)
    doc_info = _child(ppt, directory[1], RT_LIST)
    damaged = bytearray(ppt)
    struct.pack_into("<I", damaged, doc_info + 4, 0x00FFFFFF)  # recLen far past the DocumentContainer
    broken = _rewrite(PLAIN_DECK, tmp_path / "overrun.ppt", {"PowerPoint Document": bytes(damaged)})
    with pytest.raises(UnreadableFileError, match="runs past the end of its container"):
        HANDLER.gates(broken)


def test_vba_reference_to_a_missing_persist_object_is_unreadable(tmp_path: Path) -> None:
    deck = _add_vba_user_edit(PLAIN_DECK, tmp_path / "two-edits.ppt", _locked_vba_storage())
    _, ppt, directory, _ = _deck(deck)
    atom = _child(ppt, _child(ppt, _child(ppt, directory[1], RT_LIST), RT_VBA_INFO), RT_VBA_INFO_ATOM)
    damaged = bytearray(ppt)
    struct.pack_into("<I", damaged, atom + 8, 999)  # VBAInfoAtom.persistIdRef
    broken = _rewrite(deck, tmp_path / "dangling.ppt", {"PowerPoint Document": bytes(damaged)})
    with pytest.raises(UnreadableFileError, match="persist object 999"):
        HANDLER.gates(broken)


# --- Project (.mpp) --------------------------------------------------------------------

_MPP_MASK_OFFSETS = (60, 30, 48, 2, 6, 14, 8, 22, 44, 12, 38, 10, 62, 16, 34, 24)
_AGILE_XML = b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><encryption xmlns="http://schemas.microsoft.com/office/2006/encryption"><keyData saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="AAAAAAAAAAAAAAAAAAAAAA=="/></encryption>'


def _props(items: list[tuple[int, bytes]]) -> bytes:
    """A Props stream: 16-byte header with the item count at offset 12, then size/key/attribute + value items."""
    body = b"".join(struct.pack("<iII", len(value), key, 0) + value + bytes(len(value) % 2) for key, value in items)
    return bytes(12) + struct.pack("<HH", len(items), 0) + body


def _mpp9_block(password: str, code: int) -> bytes:
    block = bytearray(64)
    for offset, char in zip(_MPP_MASK_OFFSETS, password, strict=False):
        block[offset] = ord(char)
    return bytes(byte ^ (0xFF - code) for byte in block)


def _project_file(tmp_path: Path, marker: str, props_name: str, items: list[tuple[int, bytes]]) -> Path:
    """A compound file with a Project format directory and its root Props stream; nothing else of a project."""
    root = cfb.CfbNode(name="Root Entry", is_storage=True, children=[cfb.CfbNode(name=marker, is_storage=True), cfb.CfbNode(name=props_name, data=_props(items))])
    out = tmp_path / f"{props_name}.mpp"
    out.write_bytes(cfb.serialize(root))
    return out


def test_mpp9_password_is_decoded_only_for_mpp9(tmp_path: Path) -> None:
    items = [(mpp.PROPS_KEY_PASSWORD_FLAG, b"\x03"), (mpp.PROPS_KEY_ENCRYPTION_CODE, b"\x42"), (mpp.PROPS_KEY_PASSWORD_DATA, _mpp9_block("Open9", 0x42)), (mpp.PROPS_KEY_WRITE_PASSWORD_DATA, _mpp9_block("Write9", 0x42))]
    props = mpp.parse_props(_props(items))
    assert mpp.open_password_state(props, mpp.MPP9_DIRECTORY) == mpp.PasswordState(present=True, password="Open9")
    assert mpp.write_password_state(props, mpp.MPP9_DIRECTORY) == mpp.PasswordState(present=True, password="Write9")
    for later in ("   112", mpp.MPP14_DIRECTORY):
        assert mpp.open_password_state(props, later) == mpp.PasswordState(present=True, handled=False)
        assert mpp.write_password_state(props, later) == mpp.PasswordState(present=True, handled=False)

    path = _project_file(tmp_path, mpp.MPP9_DIRECTORY, "Props9", items)
    assert _gates(path) == [("open", "decode"), ("modify", "decode")]
    assert HANDLER.is_encrypted(path) is False
    with pytest.raises(NotImplementedError, match="MPP9 password protection cannot be removed"):
        HANDLER.bypass(path, tmp_path / "out.mpp")


@pytest.mark.parametrize(("marker", "props_name", "label"), [("   112", "Props12", "MPP12"), ("   114", "Props14", "MPP14")])
def test_later_project_formats_are_reported_as_not_handled(tmp_path: Path, marker: str, props_name: str, label: str) -> None:
    # In MPP14 the password-data item holds an encryption descriptor, not the MPP9 block.
    items = [(mpp.PROPS_KEY_PASSWORD_FLAG, b"\x01"), (mpp.PROPS_KEY_PASSWORD_DATA, _AGILE_XML)]
    path = _project_file(tmp_path, marker, props_name, items)
    (gate,) = HANDLER.gates(path)
    assert (gate.gate, gate.recovery, gate.scheme, gate.hashcat_mode) == (GateType.OPEN, RecoveryClass.CRACK, None, None)
    assert f"{label} open password is set" in gate.note and "not handled" in gate.note
    assert "recovered" not in gate.note
    assert HANDLER.is_encrypted(path) is True
    assert HANDLER.extract(path) == []
    with pytest.raises(NotImplementedError, match=f"{label} password protection cannot be removed"):
        HANDLER.bypass(path, tmp_path / "out.mpp")


def test_project_flag_without_password_data(tmp_path: Path) -> None:
    flag_only = mpp.parse_props(_props([(mpp.PROPS_KEY_PASSWORD_FLAG, b"\x01")]))
    assert mpp.open_password_state(flag_only, mpp.MPP9_DIRECTORY) == mpp.PasswordState()
    assert mpp.open_password_state(flag_only, mpp.MPP14_DIRECTORY) == mpp.PasswordState()  # opens unprompted
    assert mpp.open_password_state(flag_only, "   112") == mpp.PasswordState(present=True, handled=False)
    unprotected = _project_file(tmp_path, mpp.MPP9_DIRECTORY, "Props9", [(mpp.PROPS_KEY_PASSWORD_FLAG, b"\x00")])
    assert HANDLER.gates(unprotected) == []
    assert HANDLER.bypass(unprotected, tmp_path / "out.mpp") == 0


def test_project_file_without_its_props_stream_is_unreadable(tmp_path: Path) -> None:
    root = cfb.CfbNode(name="Root Entry", is_storage=True, children=[cfb.CfbNode(name=mpp.MPP9_DIRECTORY, is_storage=True)])
    path = tmp_path / "no-props.mpp"
    path.write_bytes(cfb.serialize(root))
    with pytest.raises(UnreadableFileError, match="Props9"):
        HANDLER.gates(path)
