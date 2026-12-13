"""Structure-level tests for the OOXML handler and the ECMA-376 crypto module.

Each test pins one way the on-disk format has to be read: legacy BIFF12 protection
records, the two attribute spellings of a verifier, the KDF each element uses, the
switch that turns a protection element on, part discovery through content types and
relationships, hardened XML parsing, and agile decryption per its descriptor.

Real corpus files are used wherever one exists; their passwords come from
``tests/corpus/passwords.json``. Where the corpus has no sample (macro and dialog
sheets, Strict documents, AES-192, CFB), the input is built to the specification and
its XML is checked with the standard-library parser before the handler sees it.
"""

from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import struct
import subprocess
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import olefile
import pytest
from cryptography.hazmat.decrepit.ciphers.modes import CFB8
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from office_password_toolkit.crypto import ecma376, protection, vba
from office_password_toolkit.crypto.xor import password_verifier_method1
from office_password_toolkit.errors import UnreadableFileError, WrongPasswordError
from office_password_toolkit.formats import cfb, ooxml
from office_password_toolkit.formats.ole import OleHandler
from office_password_toolkit.formats.ooxml import OoxmlHandler
from office_password_toolkit.models import GateType, HashScheme, RecoveryClass

CORPUS = Path(__file__).parent / "corpus"
PROTECTED = CORPUS / "protected"
ENCRYPTED = CORPUS / "encrypted"
LAB = CORPUS / "lab"
PASSWORDS = json.loads((CORPUS / "passwords.json").read_text())
HANDLER = OoxmlHandler()


def _password(path: Path) -> str:
    return PASSWORDS[f"{path.parent.name}/{path.name}"]


def _gates(path: Path, gate: GateType) -> list:
    return [g for g in HANDLER.gates(path) if g.gate is gate]


def _verify_line(line: str, password: str) -> bool:
    """Check a ``$office-protect$`` line or a hashcat 25300 line against a password, independently of the handler."""
    if line.startswith("$office$2016$0$"):
        _, _, _, _, spin, salt_b64, digest_b64 = line.split("$")
        return protection.verify(password, base64.b64decode(salt_b64), int(spin), "SHA-512", base64.b64decode(digest_b64))
    prefix, hash_name, kdf, spin, salt_hex, digest_hex = line.split("*")
    assert prefix == "$office-protect$"
    salt, digest = bytes.fromhex(salt_hex), bytes.fromhex(digest_hex)
    if kdf == "iso":
        return protection.verify(password, salt, int(spin), hash_name, digest)
    assert kdf == "crypt"
    return protection.crypt_protection_hash(password, salt, int(spin), hash_name) == digest


# =============================================================================
# .xlsb: legacy and ISO protection records, read and removed
# =============================================================================

_XLSB_PROTECTION_RECORDS = {534, 535, 536, 548, 669, 676, 677, 678, 679, 680, 1103, 1104}


def _walk_biff12(data: bytes):
    """An independent BIFF12 record walk ([MS-XLSB] 2.1.4): yields ``(type, body)``."""
    pos = 0
    while pos < len(data):
        first = data[pos]
        pos += 1
        record_id = first & 0x7F
        if first & 0x80:
            record_id |= (data[pos] & 0x7F) << 7
            pos += 1
        size = 0
        for shift in range(4):
            byte = data[pos]
            pos += 1
            size |= (byte & 0x7F) << (7 * shift)
            if not byte & 0x80:
                break
        yield record_id, data[pos : pos + size]
        pos += size


def _walk_expected_gates(path: Path) -> collections.Counter:
    """What the record walk says is protected: one count per gate kind, decided from the lock fields."""
    expected: collections.Counter = collections.Counter()
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            if not name.endswith(".bin") or "vbaProject" in name:
                continue
            previous = None
            for record_id, body in _walk_biff12(zf.read(name)):
                if record_id == 534:  # BrtBookProtection: protpwdBook, protpwdRev, wFlags
                    flags = struct.unpack("<HHH", body)[2]
                    expected[GateType.PROTECT_WORKBOOK] += bool(flags & 0x3)
                    expected[GateType.SHARED_REVISIONS] += bool(flags & 0x4)
                elif record_id == 535:  # BrtSheetProtection: protpwd, fLocked, ...
                    expected[GateType.PROTECT_SHEET] += struct.unpack_from("<HI", body)[1] != 0
                elif record_id == 536:  # BrtRangeProtection
                    expected[GateType.ALLOW_EDIT_RANGES] += 1
                elif record_id == 548:  # BrtFileSharing: fReadOnlyRec, wResPass; a preceding 676 carries the strong hash
                    expected[GateType.MODIFY] += struct.unpack_from("<HH", body)[1] != 0 or previous == 676
                previous = record_id
    return +expected


_XLSB_FILES = sorted(p for folder in (PROTECTED, LAB) for p in folder.glob("*.xlsb") if zipfile.is_zipfile(p))


def test_xlsb_gates_agree_with_an_independent_record_walk() -> None:
    protected = 0
    for path in _XLSB_FILES:
        expected = _walk_expected_gates(path)
        found = collections.Counter(g.gate for g in HANDLER.gates(path) if g.gate not in (GateType.VBA_PROJECT, GateType.SIGNATURE))
        assert found == expected, path.name
        protected += bool(expected)
    # 198 of the corpus workbooks carry protection; none may read as unprotected.
    assert protected == 198


def test_xlsb_legacy_sheet_verifier_is_reported_as_collidable() -> None:
    # Excel 2010 writes only BrtSheetProtection (535): protpwd = F6FD, fLocked = 1.
    path = PROTECTED / "p-xlsb-sheet12-2010.xlsb"
    gates = _gates(path, GateType.PROTECT_SHEET)
    assert len(gates) == 1
    assert gates[0].recovery is RecoveryClass.COLLIDE
    assert "0xF6FD" in gates[0].note
    assert password_verifier_method1(_password(path)) == 0xF6FD
    assert HANDLER.extract(path) == []  # a 16-bit verifier is a collide target, not a hash line


@pytest.mark.parametrize(
    ("name", "gate", "verifier"),
    [
        ("o2010__p_xlsb_workbook_2010.xlsb", GateType.PROTECT_WORKBOOK, 0xD393),  # BrtBookProtection (534)
        ("o2007__p_xlsb_modify_2007.xlsb", GateType.MODIFY, 0xBCD2),  # BrtFileSharing (548)
    ],
)
def test_xlsb_legacy_workbook_records(name: str, gate: GateType, verifier: int) -> None:
    gates = _gates(LAB / name, gate)
    assert len(gates) == 1
    assert gates[0].recovery is RecoveryClass.COLLIDE
    assert f"0x{verifier:04X}" in gates[0].note


def test_xlsb_legacy_range_verifier() -> None:
    path = PROTECTED / "p-xlsb-range-r1-2007.xlsb"  # BrtRangeProtection (536), protPwd = F483
    gates = _gates(path, GateType.ALLOW_EDIT_RANGES)
    assert [g.recovery for g in gates] == [RecoveryClass.COLLIDE]
    assert "0xF483" in gates[0].note
    assert password_verifier_method1(_password(path)) == 0xF483


@pytest.mark.parametrize(
    "name",
    [
        "p-xlsb-sheet00-2016.xlsb",  # BrtSheetProtectionIso + BrtSheetProtection, SHA-512
        "xlsb-protect-sheet-iso-sha1-sdefault-2010.xlsb",  # SHA-1
        "p-xlsb-workbook-2016.xlsb",  # BrtBookProtectionIso + BrtBookProtection
        "p-xlsb-range-r1-2016.xlsb",  # BrtRangeProtectionIso + BrtRangeProtection
        "p-xlsb-modify-2016.xlsb",  # BrtFileSharingIso + BrtFileSharing
    ],
)
def test_xlsb_iso_hash_lines_verify_with_the_real_password(name: str) -> None:
    path = PROTECTED / name
    hashes = HANDLER.extract(path)
    assert hashes, name
    assert any(_verify_line(h.opt_value, _password(path)) for h in hashes)


_XLSB_BYPASS = [
    PROTECTED / "p-xlsb-sheet12-2010.xlsb",  # legacy sheet record only
    PROTECTED / "p-xlsb-sheet00-2016.xlsb",  # Iso + legacy sheet pair
    LAB / "o2010__p_xlsb_workbook_2010.xlsb",  # legacy book record
    PROTECTED / "p-xlsb-workbook-2016.xlsb",  # Iso + legacy book pair
    PROTECTED / "p-xlsb-range-r1-2007.xlsb",  # legacy range record (and a locked sheet)
    PROTECTED / "p-xlsb-range-r1-2016.xlsb",  # Iso + legacy range pair
    LAB / "o2007__p_xlsb_modify_2007.xlsb",  # legacy file-sharing record
    PROTECTED / "p-xlsb-modify-2016.xlsb",  # Iso + legacy file-sharing pair
]


@pytest.mark.parametrize("path", _XLSB_BYPASS, ids=lambda p: p.name)
def test_xlsb_bypass_removes_the_protection_records(path: Path, tmp_path: Path) -> None:
    before = path.read_bytes()
    out = tmp_path / path.name
    assert _walk_expected_gates(path)

    assert HANDLER.bypass(path, out) > 0

    assert path.read_bytes() == before  # the input is never modified
    assert HANDLER.gates(out) == []
    assert not _walk_expected_gates(out)  # the independent walk agrees nothing is locked
    with zipfile.ZipFile(path) as zin, zipfile.ZipFile(out) as zout:
        assert zout.testzip() is None
        assert zin.namelist() == zout.namelist()
        for name in zin.namelist():
            old, new = zin.read(name), zout.read(name)
            if old == new:
                continue
            # Only protection records may differ: every other record is intact and in order,
            # and the stream still frames cleanly from the first byte to the last.
            kept_old = [(rid, body) for rid, body in _walk_biff12(old) if rid not in _XLSB_PROTECTION_RECORDS]
            walked_new = list(_walk_biff12(new))
            assert kept_old == [(rid, body) for rid, body in walked_new if rid not in _XLSB_PROTECTION_RECORDS]
            for rid, body in walked_new:
                if rid in _XLSB_PROTECTION_RECORDS:
                    # Excel writes BrtSheetProtection for every sheet; unprotected it has no verifier and fLocked = 0.
                    assert rid == 535
                    assert struct.unpack_from("<HIII", body) == (0, 0, 1, 1)


def test_xlsb_bypass_output_opens_in_libreoffice(tmp_path: Path) -> None:
    soffice = shutil.which("soffice")
    if soffice is None:
        pytest.skip("LibreOffice is not installed")
    out = tmp_path / "unlocked.xlsb"
    HANDLER.bypass(PROTECTED / "p-xlsb-sheet00-2016.xlsb", out)
    profile = tmp_path / "profile"
    subprocess.run([soffice, "--headless", f"-env:UserInstallation=file://{profile}", "--convert-to", "xlsx", "--outdir", str(tmp_path), str(out)], check=True, capture_output=True, timeout=180)
    with zipfile.ZipFile(tmp_path / "unlocked.xlsx") as zf:
        sheet = zf.read("xl/worksheets/sheet1.xml")
    assert b"<sheetData" in sheet  # the rewritten workbook loaded and its cells were read
    assert b"sheetProtection" not in sheet  # and LibreOffice sees no sheet protection in it


def test_xlsb_without_protection_has_no_gate_and_nothing_to_remove(tmp_path: Path) -> None:
    path = PROTECTED / "xlsb-shared-revisions-iso-sha512-2016.xlsb"  # carries no protection record that is switched on
    assert not _walk_expected_gates(path)
    assert HANDLER.gates(path) == []
    assert HANDLER.bypass(path, tmp_path / "copy.xlsb") == 0


def test_xlsb_truncated_record_stream_is_unreadable(tmp_path: Path) -> None:
    src = PROTECTED / "p-xlsb-sheet12-2010.xlsb"
    out = tmp_path / "truncated.xlsb"
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(out, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == "xl/worksheets/sheet1.bin":
                # Cut in the middle of the BrtSheetProtection body: its header still promises 66 bytes.
                body = next(body for record_id, body in _walk_biff12(data) if record_id == 535)
                data = data[: data.index(body) + len(body) // 2]
            zout.writestr(info.filename, data)
    with pytest.raises(UnreadableFileError, match="truncated record stream"):
        HANDLER.gates(out)


def test_biff12_dialog_sheet_is_protected_by_its_object_flags() -> None:
    # [MS-XLSB] 2.4.794: on a dialog sheet fLocked is ignored; fObjects/fScenarios = 0 means protected.
    def record(f_locked: int, f_objects: int) -> bytes:
        body = struct.pack("<HIII", 0xF6FD, f_locked, f_objects, f_objects) + bytes(52)
        return bytes([0x97, 0x04, len(body)]) + body  # record 535, 66 body bytes

    locked = ooxml._analyze_biff12(record(1, 0), "xl/dialogsheets/sheet1.bin", dialog_sheet=True)
    assert [f.gate for f in locked.findings] == [GateType.PROTECT_SHEET]
    open_ = ooxml._analyze_biff12(record(1, 1), "xl/dialogsheets/sheet1.bin", dialog_sheet=True)
    assert open_.findings == []
    # The same bytes in a worksheet are read through fLocked instead.
    assert [f.gate for f in ooxml._analyze_biff12(record(1, 1), "xl/worksheets/sheet1.bin").findings] == [GateType.PROTECT_SHEET]


def test_biff12_chart_sheet_protection_record() -> None:
    # BrtCsProtection is record 669 ([MS-XLSB] 2.4.345): protpwd, fLocked, fObjects.
    body = struct.pack("<HII", 0xF6FD, 1, 0)
    data = bytes([0x9D, 0x05, len(body)]) + body
    assert list(_walk_biff12(data)) == [(669, body)]
    result = ooxml._analyze_biff12(data, "xl/chartsheets/sheet1.bin")
    assert [(f.gate, f.recovery) for f in result.findings] == [(GateType.PROTECT_SHEET, RecoveryClass.COLLIDE)]
    cleared = ooxml._apply_edits(data, result.edits)
    assert list(_walk_biff12(cleared)) == [(669, bytes(10))]
    assert ooxml._analyze_biff12(cleared, "xl/chartsheets/sheet1.bin").findings == []
    # Record 555 is BrtEndWebPubItems and has nothing to do with protection.
    assert ooxml._analyze_biff12(bytes([0xAB, 0x04, 0x00]), "xl/workbook.bin").findings == []


# =============================================================================
# PowerPoint modifyVerifier: both attribute spellings, unpadded base64
# =============================================================================

_PPTX_MODIFY = sorted(p for p in PROTECTED.glob("*.pptx") if "modify" in p.name)


def test_all_real_pptx_modify_files_are_covered() -> None:
    assert len(_PPTX_MODIFY) == 8


@pytest.mark.parametrize("path", _PPTX_MODIFY, ids=lambda p: p.name)
def test_pptx_modify_verifier_line_verifies(path: Path) -> None:
    hashes = [h for h in HANDLER.extract(path) if h.gate is GateType.MODIFY]
    assert len(hashes) == 1
    assert "*iso*" in hashes[0].opt_value  # PowerPoint hashes the password itself
    assert _verify_line(hashes[0].opt_value, _password(path))
    assert _verify_line(hashes[0].value, _password(path))


def test_pptx_2007_unpadded_base64_and_sid_hash() -> None:
    path = PROTECTED / "p-pptx-modify-2007.pptx"
    with zipfile.ZipFile(path) as zf:
        presentation = ET.fromstring(zf.read("ppt/presentation.xml"))
    verifier = next(el for el in presentation.iter() if el.tag.endswith("}modifyVerifier"))
    assert len(verifier.get("saltData")) % 4 != 0  # PowerPoint 2007 leaves the "=" padding off
    assert verifier.get("cryptAlgorithmSid") == "4"  # CALG SID 4 = SHA-1
    line = HANDLER.extract(path)[0].opt_value
    assert line.startswith(f"$office-protect$*sha1*iso*{verifier.get('spinCount')}*")


def test_pptx_sha512_default_shape_gets_the_hashcat_mode() -> None:
    hashes = HANDLER.extract(PROTECTED / "p-pptx-modify-2016.pptx")  # sid 14, spin 100000, 16-byte salt
    assert [(h.hashcat_mode, h.value.split("$")[1:4]) for h in hashes] == [(25300, ["office", "2016", "0"])]


# =============================================================================
# Excel 2007/2010 legacy 16-bit verifier attributes
# =============================================================================


@pytest.mark.parametrize(
    ("name", "gate", "verifier"),
    [
        ("p-xlsx-sheet00-2007.xlsx", GateType.PROTECT_SHEET, 0xF6FD),  # sheetProtection/@password
        ("p-xlsx-workbook-2010.xlsx", GateType.PROTECT_WORKBOOK, 0xD393),  # workbookProtection/@workbookPassword
        ("p-xlsx-modify-2007.xlsx", GateType.MODIFY, 0xBCD2),  # fileSharing/@reservationPassword
        ("p-xlsx-range-r1-2007.xlsx", GateType.ALLOW_EDIT_RANGES, 0xF483),  # protectedRange/@password
    ],
)
def test_legacy_verifier_attribute_is_a_collide_gate(name: str, gate: GateType, verifier: int) -> None:
    path = PROTECTED / name
    gates = _gates(path, gate)
    assert len(gates) == 1
    assert gates[0].recovery is RecoveryClass.COLLIDE
    assert gates[0].scheme is None
    assert gates[0].hashcat_mode is None
    assert f"0x{verifier:04X}" in gates[0].note
    # The documented password really produces this verifier ...
    assert protection.legacy_verifier_matches(_password(path), verifier)
    # ... and so does the stand-in password the note offers.
    stand_in = protection.legacy_verifier_collision(verifier)
    assert repr(stand_in) in gates[0].note
    assert password_verifier_method1(stand_in) == verifier


def test_legacy_verifier_collision_covers_every_value() -> None:
    for verifier in range(0x8000, 0x10000, 37):
        password = protection.legacy_verifier_collision(verifier)
        assert password is not None
        assert password.isascii()
        assert password.isprintable()
        assert password_verifier_method1(password) == verifier
    assert protection.legacy_verifier_collision(0) is None  # 0 means "no password"
    assert protection.legacy_verifier_collision(0x1234) is None  # the top bit of a real verifier is always set


# =============================================================================
# Word: the KDF follows the element, not the attribute spelling
# =============================================================================

_DOCX_MODIFY = sorted(p for p in PROTECTED.glob("*-docx-modify-*.docx")) + [PROTECTED / "docx-modify-2016.docx"]


def _settings_has(path: Path, needle: bytes) -> bool:
    with zipfile.ZipFile(path) as zf:
        return needle in zf.read("word/settings.xml")


# Several corpus files named "restrict" hold no protection element at all, so the set is
# chosen by content: every p-set document whose settings really carry a documentProtection hash.
_DOCX_RESTRICT = sorted(p for p in PROTECTED.glob("p-docx-restrict-*.docx") if _settings_has(p, b"<w:documentProtection") and _settings_has(p, b"w:hash="))


@pytest.mark.parametrize("path", _DOCX_MODIFY, ids=lambda p: p.name)
def test_word_write_protection_is_the_plain_iso_kdf(path: Path) -> None:
    hashes = [h for h in HANDLER.extract(path) if h.gate is GateType.MODIFY]
    assert len(hashes) == 1
    assert "*iso*" in hashes[0].opt_value
    assert _verify_line(hashes[0].opt_value, _password(path))
    assert _verify_line(hashes[0].value, _password(path))


@pytest.mark.parametrize("path", _DOCX_RESTRICT, ids=lambda p: p.name)
def test_word_document_protection_is_the_legacy_key_kdf(path: Path) -> None:
    hashes = [h for h in HANDLER.extract(path) if h.gate is GateType.RESTRICT_EDIT]
    assert len(hashes) == 1
    assert hashes[0].hashcat_mode is None
    assert "*crypt*" in hashes[0].value
    assert _verify_line(hashes[0].value, _password(path))


def test_word_real_file_sets_are_not_empty() -> None:
    assert len(_DOCX_MODIFY) >= 6
    assert len(_DOCX_RESTRICT) >= 6


# --- A minimal package builder for the cases no corpus file covers ---

_NS_CT = "http://schemas.openxmlformats.org/package/2006/content-types"
_NS_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_SML = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_SML_STRICT = "http://purl.oclc.org/ooxml/spreadsheetml/main"
_WML = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_WML_STRICT = "http://purl.oclc.org/ooxml/wordprocessingml/main"
_CT_RELS = "application/vnd.openxmlformats-package.relationships+xml"
_CT_WORKBOOK = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
_CT_WORKBOOK_MACRO = "application/vnd.ms-excel.sheet.macroEnabled.main+xml"
_CT_WORKSHEET = "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"
_CT_DOCUMENT = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
_CT_SETTINGS = "application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"


def _content_types(overrides: dict[str, str]) -> str:
    items = "".join(f'<Override PartName="/{name}" ContentType="{content_type}"/>' for name, content_type in overrides.items())
    return f'<Types xmlns="{_NS_CT}"><Default Extension="rels" ContentType="{_CT_RELS}"/><Default Extension="xml" ContentType="application/xml"/>{items}</Types>'


def _relationships(entries: list[tuple[str, str]]) -> str:
    items = "".join(f'<Relationship Id="rId{index}" Type="{rel_type}" Target="{target}"/>' for index, (rel_type, target) in enumerate(entries, start=1))
    return f'<Relationships xmlns="{_NS_REL}">{items}</Relationships>'


def _build(path: Path, parts: dict[str, str | bytes]) -> Path:
    """Write an OPC package; every XML part must parse with the standard-library parser first."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, body in parts.items():
            data = body.encode("utf-8") if isinstance(body, str) else body
            if name.endswith((".xml", ".rels")):
                ET.fromstring(data)
            zf.writestr(name, data)
    return path


def _workbook_package(path: Path, sheet_part: str, sheet_xml: str, *, sheet_type: str, rel_type: str, workbook_part: str = "xl/workbook.xml", workbook_extra: str = "") -> Path:
    """A one-sheet workbook whose parts may live under any names, wired by content types and relationships."""
    folder = workbook_part.rsplit("/", 1)[0]
    workbook = f'<workbook xmlns="{_SML}" xmlns:r="{_REL}">{workbook_extra}<sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>'
    return _build(
        path,
        {
            "[Content_Types].xml": _content_types({workbook_part: _CT_WORKBOOK_MACRO, sheet_part: sheet_type}),
            "_rels/.rels": _relationships([(f"{_REL}/officeDocument", workbook_part)]),
            workbook_part: workbook,
            f"{folder}/_rels/{workbook_part.rsplit('/', 1)[1]}.rels": _relationships([(rel_type, sheet_part[len(folder) + 1 :])]),
            sheet_part: sheet_xml,
        },
    )


def _word_package(path: Path, settings_inner: str, *, namespace: str = _WML, settings_part: str = "word/settings.xml") -> Path:
    """A Word document whose settings part holds ``settings_inner``."""
    return _build(
        path,
        {
            "[Content_Types].xml": _content_types({"word/document.xml": _CT_DOCUMENT, settings_part: _CT_SETTINGS}),
            "_rels/.rels": _relationships([(f"{_REL}/officeDocument", "word/document.xml")]),
            "word/document.xml": f'<w:document xmlns:w="{namespace}"><w:body/></w:document>',
            "word/_rels/document.xml.rels": _relationships([(f"{_REL}/settings", settings_part[len("word/") :])]),
            settings_part: f'<w:settings xmlns:w="{namespace}">{settings_inner}</w:settings>',
        },
    )


# The SHA-512 / spinCount 100000 vector of hashcat mode 25300 (password "hashcat").
_VECTOR_SALT = "876MLoKTq42+/DLp415iZQ=="
_VECTOR_HASH = "TNDvpvYyvlSUy97UOLKNhXynhUDDA7H8kLql0ISH5SxcP6hbthdjaTo4Z3/MU0dcR2SAd+AduYb3TB5CLZ8+ow=="
_ISO_ATTRS = f'w:algorithmName="SHA-512" w:hashValue="{_VECTOR_HASH}" w:saltValue="{_VECTOR_SALT}" w:spinCount="100000"'


def test_strict_document_protection_never_gets_the_sheet_protection_mode(tmp_path: Path) -> None:
    # algorithmName/hashValue spelling in the Strict namespace, in the exact 25300 shape.
    path = _word_package(tmp_path / "strict.docx", f'<w:documentProtection w:edit="readOnly" w:enforcement="1" {_ISO_ATTRS}/>', namespace=_WML_STRICT)
    gates = _gates(path, GateType.RESTRICT_EDIT)
    assert len(gates) == 1
    assert gates[0].hashcat_mode is None
    assert "no real sample has confirmed" in gates[0].note
    hashes = HANDLER.extract(path)
    assert [h.hashcat_mode for h in hashes] == [None]
    assert hashes[0].value.startswith("$office-protect$*sha512*crypt*100000*")


def test_iso_spelled_write_protection_is_plain_iso(tmp_path: Path) -> None:
    path = _word_package(tmp_path / "modify.docx", f"<w:writeProtection {_ISO_ATTRS}/>")
    hashes = HANDLER.extract(path)
    assert [(h.gate, h.hashcat_mode) for h in hashes] == [(GateType.MODIFY, 25300)]
    assert _verify_line(hashes[0].value, "hashcat")


# =============================================================================
# Parts are found through content types and relationships, not by name
# =============================================================================

_SHEET_LOCK = '<sheetProtection password="F6FD" sheet="1"/>'
_REL_MACROSHEET = "http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet"


def _assert_gate_then_clean(path: Path, tmp_path: Path, gate: GateType) -> None:
    assert [g.gate for g in HANDLER.gates(path)] == [gate]
    out = tmp_path / f"out-{path.name}"
    assert HANDLER.bypass(path, out) == 1
    assert HANDLER.gates(out) == []
    with zipfile.ZipFile(out) as zf:
        for name in zf.namelist():
            if name.endswith((".xml", ".rels")):
                ET.fromstring(zf.read(name))


def test_macro_sheet_protection_is_found_and_removed(tmp_path: Path) -> None:
    sheet = f'<xm:macrosheet xmlns:xm="http://schemas.microsoft.com/office/excel/2006/main" xmlns="{_SML}"><sheetData/>{_SHEET_LOCK}</xm:macrosheet>'
    path = _workbook_package(tmp_path / "macro.xlsm", "xl/macrosheets/sheet1.xml", sheet, sheet_type="application/vnd.ms-excel.macrosheet+xml", rel_type=_REL_MACROSHEET)
    _assert_gate_then_clean(path, tmp_path, GateType.PROTECT_SHEET)


def test_renamed_workbook_and_sheet_parts_are_found(tmp_path: Path) -> None:
    sheet = f'<worksheet xmlns="{_SML}"><sheetData/>{_SHEET_LOCK}</worksheet>'
    path = _workbook_package(tmp_path / "renamed.xlsx", "xl/sheets/s1.xml", sheet, sheet_type=_CT_WORKSHEET, rel_type=f"{_REL}/worksheet", workbook_part="xl/book.xml")
    _assert_gate_then_clean(path, tmp_path, GateType.PROTECT_SHEET)


def test_renamed_workbook_part_carries_workbook_protection(tmp_path: Path) -> None:
    sheet = f'<worksheet xmlns="{_SML}"><sheetData/></worksheet>'
    lock = '<workbookProtection workbookPassword="D393" lockStructure="1"/>'
    path = _workbook_package(tmp_path / "book.xlsx", "xl/sheets/s1.xml", sheet, sheet_type=_CT_WORKSHEET, rel_type=f"{_REL}/worksheet", workbook_part="xl/book.xml", workbook_extra=lock)
    _assert_gate_then_clean(path, tmp_path, GateType.PROTECT_WORKBOOK)


def test_sheet_found_by_relationship_when_its_content_type_is_generic(tmp_path: Path) -> None:
    sheet = f'<worksheet xmlns="{_SML}"><sheetData/>{_SHEET_LOCK}</worksheet>'
    path = _workbook_package(tmp_path / "generic.xlsx", "xl/worksheets/sheet1.xml", sheet, sheet_type="application/xml", rel_type=f"{_REL}/worksheet")
    assert [g.gate for g in HANDLER.gates(path)] == [GateType.PROTECT_SHEET]


def test_strict_namespace_sheet(tmp_path: Path) -> None:
    sheet = f'<worksheet xmlns="{_SML_STRICT}"><sheetData/>{_SHEET_LOCK}</worksheet>'
    path = _workbook_package(tmp_path / "strict.xlsx", "xl/worksheets/sheet1.xml", sheet, sheet_type=_CT_WORKSHEET, rel_type="http://purl.oclc.org/ooxml/officeDocument/relationships/worksheet")
    assert [g.gate for g in HANDLER.gates(path)] == [GateType.PROTECT_SHEET]


def test_renamed_settings_part_is_found(tmp_path: Path) -> None:
    path = _word_package(tmp_path / "renamed.docx", '<w:documentProtection w:edit="forms" w:enforcement="1"/>', settings_part="word/prefs.xml")
    _assert_gate_then_clean(path, tmp_path, GateType.RESTRICT_EDIT)


# =============================================================================
# A protection element is a gate only while its switch is on
# =============================================================================


@pytest.mark.parametrize("name", ["47889.xlsx", "62834.xlsx"])
def test_sheet_protection_without_the_sheet_flag_is_not_a_gate(name: str, tmp_path: Path) -> None:
    path = PROTECTED / name
    with zipfile.ZipFile(path) as zf:
        sheets = [zf.read(n) for n in zf.namelist() if n.startswith("xl/worksheets/") and n.endswith(".xml")]
    assert any(b"<sheetProtection" in sheet for sheet in sheets)  # the element is there ...
    assert not any(b'sheet="1"' in sheet for sheet in sheets)  # ... but it is not switched on
    assert _gates(path, GateType.PROTECT_SHEET) == []
    out = tmp_path / name
    assert HANDLER.bypass(path, out) == 0  # nothing to remove: the copy is faithful
    with zipfile.ZipFile(path) as zin, zipfile.ZipFile(out) as zout:
        assert all(zin.read(n) == zout.read(n) for n in zin.namelist())


@pytest.mark.parametrize(("spelling", "enforced"), [("1", True), ("true", True), ("on", True), ("0", False), ("false", False), ("off", False)])
def test_document_protection_enforcement_spellings(spelling: str, enforced: bool, tmp_path: Path) -> None:
    path = _word_package(tmp_path / "doc.docx", f'<w:documentProtection w:edit="readOnly" w:enforcement="{spelling}"/>')
    assert bool(_gates(path, GateType.RESTRICT_EDIT)) is enforced
    assert HANDLER.bypass(path, tmp_path / "out.docx") == int(enforced)


def test_document_protection_without_enforcement_attribute_is_enforced(tmp_path: Path) -> None:
    # The schema default is "off", but Word enforces the restriction when the attribute is missing ([MS-OI29500] 2.1.402 c).
    path = _word_package(tmp_path / "doc.docx", '<w:documentProtection w:edit="readOnly"/>')
    assert len(_gates(path, GateType.RESTRICT_EDIT)) == 1


def test_switched_off_document_protection_keeps_its_hash_out_of_every_answer(tmp_path: Path) -> None:
    attrs = f'w:cryptAlgorithmSid="14" w:cryptSpinCount="100000" w:hash="{_VECTOR_HASH}" w:salt="{_VECTOR_SALT}"'
    path = _word_package(tmp_path / "stopped.docx", f'<w:documentProtection w:edit="readOnly" w:enforcement="0" {attrs}/>')
    assert HANDLER.gates(path) == []
    assert HANDLER.extract(path) == []
    out = tmp_path / "out.docx"
    assert HANDLER.bypass(path, out) == 0
    with zipfile.ZipFile(out) as zf:
        assert b"documentProtection" in zf.read("word/settings.xml")  # left exactly as it was
    stored = HANDLER.inactive_verifiers(path)
    assert [g.gate for g in stored] == [GateType.RESTRICT_EDIT]
    assert "$office-protect$*sha512*crypt*100000*" in stored[0].note


@pytest.mark.parametrize(
    ("attrs", "expected"),
    [
        ('lockStructure="1"', [GateType.PROTECT_WORKBOOK]),
        ('lockWindows="true"', [GateType.PROTECT_WORKBOOK]),
        ('lockRevision="1"', [GateType.SHARED_REVISIONS]),
        ('lockStructure="1" lockRevision="1" revisionsPassword="D82F"', [GateType.PROTECT_WORKBOOK, GateType.SHARED_REVISIONS]),
        ('lockStructure="0"', []),
        ('lockStructure="false" lockWindows="0" workbookPassword="D393"', []),
        ('workbookPassword="D393"', []),
        ('lockStructure="1" revisionsPassword="D82F"', [GateType.PROTECT_WORKBOOK]),
    ],
)
def test_workbook_protection_lock_flags(attrs: str, expected: list[GateType], tmp_path: Path) -> None:
    sheet = f'<worksheet xmlns="{_SML}"><sheetData/></worksheet>'
    path = _workbook_package(tmp_path / "wb.xlsx", "xl/worksheets/sheet1.xml", sheet, sheet_type=_CT_WORKSHEET, rel_type=f"{_REL}/worksheet", workbook_extra=f"<workbookProtection {attrs}/>")
    assert [g.gate for g in HANDLER.gates(path)] == expected
    assert HANDLER.bypass(path, tmp_path / "out.xlsx") == int(bool(expected))


def test_revisions_password_is_a_collide_gate(tmp_path: Path) -> None:
    sheet = f'<worksheet xmlns="{_SML}"><sheetData/></worksheet>'
    lock = '<workbookProtection lockRevision="1" revisionsPassword="D82F"/>'
    path = _workbook_package(tmp_path / "rev.xlsx", "xl/worksheets/sheet1.xml", sheet, sheet_type=_CT_WORKSHEET, rel_type=f"{_REL}/worksheet", workbook_extra=lock)
    gates = HANDLER.gates(path)
    assert [(g.gate, g.recovery) for g in gates] == [(GateType.SHARED_REVISIONS, RecoveryClass.COLLIDE)]
    assert "0xD82F" in gates[0].note


@pytest.mark.parametrize(
    ("root", "content_type", "rel", "element", "locked"),
    [
        # A dialog sheet always has sheet="1"; objects/scenarios are its switch ([MS-OI29500] on 18.3.1.85).
        ("dialogsheet", "application/vnd.openxmlformats-officedocument.spreadsheetml.dialogsheet+xml", "dialogsheet", '<sheetProtection sheet="1" objects="1" scenarios="1" password="F6FD"/>', True),
        ("dialogsheet", "application/vnd.openxmlformats-officedocument.spreadsheetml.dialogsheet+xml", "dialogsheet", '<sheetProtection sheet="1" objects="0" scenarios="0"/>', False),
        # A chart sheet has no sheet attribute; content/objects are its switches.
        ("chartsheet", "application/vnd.openxmlformats-officedocument.spreadsheetml.chartsheet+xml", "chartsheet", '<sheetProtection content="1" password="F6FD"/>', True),
        ("chartsheet", "application/vnd.openxmlformats-officedocument.spreadsheetml.chartsheet+xml", "chartsheet", '<sheetProtection objects="true"/>', True),
        ("chartsheet", "application/vnd.openxmlformats-officedocument.spreadsheetml.chartsheet+xml", "chartsheet", '<sheetProtection password="F6FD"/>', False),
        ("worksheet", _CT_WORKSHEET, "worksheet", '<sheetProtection objects="1" scenarios="1" password="F6FD"/>', False),
    ],
)
def test_sheet_switch_depends_on_the_kind_of_sheet(root: str, content_type: str, rel: str, element: str, locked: bool, tmp_path: Path) -> None:
    sheet = f'<{root} xmlns="{_SML}">{element}</{root}>'
    path = _workbook_package(tmp_path / "kind.xlsx", f"xl/{rel}s/sheet1.xml", sheet, sheet_type=content_type, rel_type=f"{_REL}/{rel}")
    assert [g.gate for g in HANDLER.gates(path)] == ([GateType.PROTECT_SHEET] if locked else [])
    assert HANDLER.bypass(path, tmp_path / "out.xlsx") == int(locked)


def test_unreadable_switch_value_is_not_guessed(tmp_path: Path) -> None:
    sheet = f'<worksheet xmlns="{_SML}"><sheetData/><sheetProtection sheet="maybe"/></worksheet>'
    path = _workbook_package(tmp_path / "bad.xlsx", "xl/worksheets/sheet1.xml", sheet, sheet_type=_CT_WORKSHEET, rel_type=f"{_REL}/worksheet")
    with pytest.raises(UnreadableFileError, match="not a boolean"):
        HANDLER.gates(path)


def test_read_only_recommended_alone_is_not_a_modify_password(tmp_path: Path) -> None:
    sheet = f'<worksheet xmlns="{_SML}"><sheetData/></worksheet>'
    path = _workbook_package(tmp_path / "ro.xlsx", "xl/worksheets/sheet1.xml", sheet, sheet_type=_CT_WORKSHEET, rel_type=f"{_REL}/worksheet", workbook_extra='<fileSharing readOnlyRecommended="1" userName="someone"/>')
    assert HANDLER.gates(path) == []
    word = _word_package(tmp_path / "ro.docx", '<w:writeProtection w:recommended="1"/>')
    assert HANDLER.gates(word) == []


# =============================================================================
# Hardened XML: quoting, encodings, DTDs, and parts that do not parse
# =============================================================================


def _repack(src: Path, out: Path, replace: dict[str, bytes]) -> Path:
    """Copy a package, substituting the given members."""
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            zout.writestr(info.filename, replace.get(info.filename, zin.read(info.filename)))
    return out


def test_single_quoted_attributes_keep_their_hash(tmp_path: Path) -> None:
    src = PROTECTED / "p-xlsx-sheet00-2016.xlsx"
    with zipfile.ZipFile(src) as zf:
        sheet = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
    start = sheet.index("<sheetProtection")
    end = sheet.index(">", start)
    quoted = sheet[:start] + sheet[start:end].replace('"', "'") + sheet[end:]
    assert quoted != sheet
    assert ET.fromstring(quoted.encode()) is not None
    out = _repack(src, tmp_path / "single.xlsx", {"xl/worksheets/sheet1.xml": quoted.encode("utf-8")})
    assert [h.value for h in HANDLER.extract(out)] == [h.value for h in HANDLER.extract(src)]
    assert len(HANDLER.extract(out)) == 1


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-be"])
def test_utf16_settings_part_is_read_and_rewritten(encoding: str, tmp_path: Path) -> None:
    src = PROTECTED / "p-docx-restrict-forms-2016.docx"
    with zipfile.ZipFile(src) as zf:
        text = zf.read("word/settings.xml").decode("utf-8").replace('encoding="UTF-8"', 'encoding="UTF-16"')
    payload = text.encode(encoding)
    wide = payload if encoding == "utf-16" else b"\xfe\xff" + payload  # utf-16-be needs its byte-order mark spelled out
    assert ET.fromstring(wide) is not None
    path = _repack(src, tmp_path / "wide.docx", {"word/settings.xml": wide})

    assert [h.value for h in HANDLER.extract(path)] == [h.value for h in HANDLER.extract(src)]
    assert [g.gate for g in HANDLER.gates(path)] == [GateType.RESTRICT_EDIT]

    out = tmp_path / "out.docx"
    assert HANDLER.bypass(path, out) == 1
    assert HANDLER.gates(out) == []
    with zipfile.ZipFile(out) as zf:
        rewritten = zf.read("word/settings.xml")
    assert rewritten[:2] == wide[:2]  # still UTF-16 with the same byte-order mark
    assert "documentProtection" not in rewritten.decode("utf-16")
    assert ET.fromstring(rewritten) is not None
    assert len(rewritten) < len(wide)


def test_part_with_a_document_type_declaration_is_refused(tmp_path: Path) -> None:
    dtd = '<!DOCTYPE settings [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>'
    settings = f'<?xml version="1.0"?>{dtd}<w:settings xmlns:w="{_WML}"><w:documentProtection w:edit="readOnly" w:enforcement="1"/></w:settings>'
    path = _word_package(tmp_path / "base.docx", "")
    bad = _repack(path, tmp_path / "dtd.docx", {"word/settings.xml": settings.encode()})
    with pytest.raises(UnreadableFileError, match="document type declaration"):
        HANDLER.gates(bad)


def test_malformed_part_is_unreadable_not_unprotected(tmp_path: Path) -> None:
    src = PROTECTED / "p-xlsx-sheet00-2016.xlsx"
    with zipfile.ZipFile(src) as zf:
        sheet = zf.read("xl/worksheets/sheet1.xml")
    bad = _repack(src, tmp_path / "broken.xlsx", {"xl/worksheets/sheet1.xml": sheet[: sheet.index(b"<sheetProtection")]})
    out = tmp_path / "out.xlsx"
    for call in (lambda: HANDLER.gates(bad), lambda: HANDLER.extract(bad), lambda: HANDLER.bypass(bad, out)):
        with pytest.raises(UnreadableFileError, match="not well formed"):
            call()
    assert not out.exists()  # a refused bypass leaves no partial file behind


def test_not_a_package_is_unreadable_from_every_entry_point(tmp_path: Path) -> None:
    garbage = tmp_path / "garbage.xlsx"
    garbage.write_bytes(b"PK\x03\x04" + bytes(64))
    plain_zip = tmp_path / "plain.xlsx"
    with zipfile.ZipFile(plain_zip, "w") as zf:
        zf.writestr("hello.txt", "not an Office package")
    for path, message in ((garbage, "not a readable ZIP archive"), (plain_zip, r"no \[Content_Types\].xml")):
        for call in (lambda p=path: HANDLER.is_encrypted(p), lambda p=path: HANDLER.gates(p), lambda p=path: HANDLER.extract(p), lambda p=path: HANDLER.bypass(p, tmp_path / "o.xlsx")):
            with pytest.raises(UnreadableFileError, match=message):
                call()


def test_inflate_limit_is_reported_as_unreadable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = PROTECTED / "p-xlsx-sheet00-2016.xlsx"
    assert HANDLER.gates(path)
    monkeypatch.setattr(ooxml, "_INFLATE_CAP", 1500)
    with pytest.raises(UnreadableFileError, match="safety limit"):
        HANDLER.gates(path)
    with pytest.raises(UnreadableFileError, match="safety limit"):
        HANDLER.bypass(path, tmp_path / "o.xlsx")
    assert not (tmp_path / "o.xlsx").exists()


def test_inflate_limit_counts_only_what_is_read(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # A large unrelated member (a video, say) does not stop the gates from being read.
    src = PROTECTED / "p-xlsx-sheet00-2016.xlsx"
    with zipfile.ZipFile(src) as zf:
        parts = {info.filename: zf.read(info.filename) for info in zf.infolist()}
    parts["xl/media/movie.bin"] = bytes(3_000_000)
    with zipfile.ZipFile(tmp_path / "big.xlsx", "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in parts.items():
            zf.writestr(name, data)
    monkeypatch.setattr(ooxml, "_INFLATE_CAP", 1_000_000)
    assert [g.gate for g in HANDLER.gates(tmp_path / "big.xlsx")] == [GateType.PROTECT_SHEET]
    with pytest.raises(UnreadableFileError, match="safety limit"):  # bypass has to copy every member
        HANDLER.bypass(tmp_path / "big.xlsx", tmp_path / "o.xlsx")


# =============================================================================
# VBA project lock
# =============================================================================

_VBA_LOCKED = PROTECTED / "xlsm-vba-locked-2013.xlsm"


def _project_stream(path: Path) -> tuple[bytes, bytes]:
    with zipfile.ZipFile(path) as zf:
        blob = zf.read("xl/vbaProject.bin")
    with olefile.OleFileIO(io.BytesIO(blob)) as ole:
        return blob, ole.openstream("PROJECT").read()


def _with_project(text: str, **values: str) -> bytes:
    """Replace the quoted value of the named PROJECT properties (``CMG`` / ``DPB`` / ``GC``)."""
    for key, value in values.items():
        text, count = re.subn(rf'(?m)^{key}="[^"]*"', f'{key}="{value}"', text)
        assert count == 1
    return text.encode("latin-1")


def test_vba_lock_is_judged_per_field() -> None:
    """The OOXML handler reads the lock with the same code as the binary formats; each field counts on its own."""
    _, project = _project_stream(_VBA_LOCKED)
    text = project.decode("latin-1")
    assert vba.read_project_protection(project).locked
    assert vba.read_project_protection(_with_project(text, CMG="")).locked  # CMG does not decode; DPB still holds the hash
    assert vba.read_project_protection(_with_project(text, CMG="not-hex")).locked  # undecodable state is not "open"
    cleared = vba.clear_project_protection(project)
    assert cleared is not None
    assert not vba.read_project_protection(cleared).locked


def test_vba_project_with_undecodable_cmg_keeps_its_gate_and_hash(tmp_path: Path) -> None:
    blob, project = _project_stream(_VBA_LOCKED)
    expected = [h.value for h in HANDLER.extract(_VBA_LOCKED) if h.gate is GateType.VBA_PROJECT]
    assert len(expected) == 1
    tree = cfb.load(blob)
    tree.put_stream(["PROJECT"], _with_project(project.decode("latin-1"), CMG=""))
    path = _repack(_VBA_LOCKED, tmp_path / "damaged.xlsm", {"xl/vbaProject.bin": cfb.serialize(tree)})

    gates = _gates(path, GateType.VBA_PROJECT)
    assert [g.hashcat_mode for g in gates] == [110]
    assert "CMG value does not decode" in gates[0].note
    assert [h.value for h in HANDLER.extract(path) if h.gate is GateType.VBA_PROJECT] == expected
    out = tmp_path / "cleared.xlsm"
    assert HANDLER.bypass(path, out) >= 1
    assert _gates(out, GateType.VBA_PROJECT) == []


def test_cleared_vba_project_keeps_every_other_stream(tmp_path: Path) -> None:
    """Clearing the lock rebuilds the project storage; the macro code and every other stream must survive."""
    out = tmp_path / "cleared.xlsm"
    assert HANDLER.bypass(_VBA_LOCKED, out) >= 1
    with zipfile.ZipFile(_VBA_LOCKED) as before, zipfile.ZipFile(out) as after:
        assert after.testzip() is None
        old, new = before.read("xl/vbaProject.bin"), after.read("xl/vbaProject.bin")
    with olefile.OleFileIO(io.BytesIO(old)) as source, olefile.OleFileIO(io.BytesIO(new)) as rebuilt:
        assert sorted(rebuilt.listdir(storages=True)) == sorted(source.listdir(storages=True))
        for entry in source.listdir():
            if entry != ["PROJECT"]:
                assert rebuilt.openstream(entry).read() == source.openstream(entry).read()
        project = rebuilt.openstream("PROJECT").read()
    assert not vba.read_project_protection(project).locked
    kept = [line for line in project.splitlines() if not line.startswith((b"CMG=", b"DPB=", b"GC="))]
    original = [line for line in _project_stream(_VBA_LOCKED)[1].splitlines() if not line.startswith((b"CMG=", b"DPB=", b"GC="))]
    assert kept == original


def test_vba_password_stored_in_clear_is_read_out_and_stripped(tmp_path: Path) -> None:
    """Office 97 wrote the password itself where later versions write its hash."""
    blob, project = _project_stream(_VBA_LOCKED)
    key = vba.project_key(re.search(r'(?m)^ID="([^"]*)"', project.decode("latin-1")).group(1))
    clear = vba.encode_data_encryption(b"Secret97\x00", 0xA9, key)
    tree = cfb.load(blob)
    tree.put_stream(["PROJECT"], _with_project(project.decode("latin-1"), DPB=clear))
    path = _repack(_VBA_LOCKED, tmp_path / "clear.xlsm", {"xl/vbaProject.bin": cfb.serialize(tree)})
    (gate,) = _gates(path, GateType.VBA_PROJECT)
    assert (gate.recovery, gate.hashcat_mode) == (RecoveryClass.READ, None)
    assert "'Secret97'" in gate.note
    assert [h for h in HANDLER.extract(path) if h.gate is GateType.VBA_PROJECT] == []
    out = tmp_path / "out.xlsm"
    assert HANDLER.bypass(path, out) >= 1
    assert _gates(out, GateType.VBA_PROJECT) == []


def test_vba_part_that_is_not_a_compound_file_is_unreadable(tmp_path: Path) -> None:
    path = _repack(_VBA_LOCKED, tmp_path / "bad.xlsm", {"xl/vbaProject.bin": b"this is not an OLE storage" * 40})
    with pytest.raises(UnreadableFileError, match="VBA project"):
        HANDLER.gates(path)


# =============================================================================
# Signature removal leaves nothing pointing at the dropped parts
# =============================================================================

_SIGNED = sorted(p for p in PROTECTED.iterdir() if p.suffix in {".docx", ".xlsx", ".pptx"} and "signed" in p.name)


def test_signed_samples_exist() -> None:
    assert len(_SIGNED) >= 4


@pytest.mark.parametrize("path", _SIGNED, ids=lambda p: p.name)
def test_remove_signatures_leaves_no_dangling_declaration(path: Path, tmp_path: Path) -> None:
    assert _gates(path, GateType.SIGNATURE)
    with zipfile.ZipFile(path) as zf:
        assert b"/_xmlsignatures/" in zf.read("[Content_Types].xml")  # the overrides are there to begin with
    out = tmp_path / path.name
    assert HANDLER.bypass(path, out, remove_signatures=True) > 0
    with zipfile.ZipFile(out) as zf:
        names = set(zf.namelist())
        types = ET.fromstring(zf.read("[Content_Types].xml"))
        rels = ET.fromstring(zf.read("_rels/.rels"))
    overrides = [el.get("PartName") for el in types if el.tag == f"{{{_NS_CT}}}Override"]
    assert overrides  # the other declarations are untouched
    assert all(part_name.lstrip("/") in names for part_name in overrides)  # every declared part still exists
    assert not any(name.startswith("_xmlsignatures/") for name in names)
    assert not any("digital-signature" in el.get("Type", "") for el in rels)
    assert len(rels) > 0
    assert _gates(out, GateType.SIGNATURE) == []


# =============================================================================
# ECMA-376 agile descriptor: parsed as XML, by namespace
# =============================================================================


def _encryption_info(path: Path) -> bytes:
    with olefile.OleFileIO(str(path)) as ole:
        return ole.openstream("EncryptionInfo").read()


def _info(path: Path) -> ecma376.EncryptionInfo:
    return ecma376.parse_encryption_info(_encryption_info(path))


_AGILE_SAMPLE = ENCRYPTED / "example_password.docx"


def test_single_quoted_agile_descriptor_reads_like_the_original(tmp_path: Path) -> None:
    blob = _encryption_info(_AGILE_SAMPLE)
    quoted = blob[:8] + blob[8:].replace(b'"', b"'")  # same infoset, same size
    assert quoted != blob
    assert ET.fromstring(quoted[8:]) is not None
    assert ecma376.parse_encryption_info(quoted) == ecma376.parse_encryption_info(blob)

    # End to end: the same file with only its descriptor requoted is still an encrypted document.
    copy = tmp_path / "quoted.docx"
    shutil.copy(_AGILE_SAMPLE, copy)
    ole = olefile.OleFileIO(str(copy), write_mode=True)
    ole.write_stream("EncryptionInfo", quoted)
    ole.close()
    handler = OleHandler()
    assert [(g.gate, g.hashcat_mode) for g in handler.gates(copy)] == [(GateType.OPEN, 9600)]
    assert [h.value for h in handler.extract(copy)] == [h.value for h in handler.extract(_AGILE_SAMPLE)]
    out = tmp_path / "plain.docx"
    handler.decrypt(copy, out, _password(_AGILE_SAMPLE))
    assert zipfile.is_zipfile(out)


# --- the encrypted-package paths of the compound-file handler ------------------------------------


def _with_encryption_info(source: Path, out: Path, blob: bytes) -> Path:
    """Write a copy of an encrypted package with its EncryptionInfo stream replaced (any size)."""
    tree = cfb.load(source)
    tree.put_stream(["EncryptionInfo"], blob)
    out.write_bytes(cfb.serialize(tree))
    return out


def test_agile_descriptor_hashcat_cannot_load_gets_no_mode_and_still_decrypts(tmp_path: Path) -> None:
    """Spin count 200000 is legal and Office-written, but hashcat 9600 takes only 100000."""
    source = ENCRYPTED / "docx-open-agile-sha512-aes128-cbc-s200000-salt16-props-off-2016.docx"
    info = ecma376.parse_encryption_info(_encryption_info(source))
    assert (info.hash_algorithm, info.key_bits, info.spin_count) == ("SHA512", 256, 200000)
    handler = OleHandler()
    (gate,) = handler.gates(source)
    assert (gate.gate, gate.recovery, gate.scheme, gate.hashcat_mode) == (GateType.OPEN, RecoveryClass.CRACK, HashScheme.OFFICE_2013, None)
    assert "no hashcat mode" in gate.note
    (extracted,) = handler.extract(source)
    assert extracted.hashcat_mode is None
    assert extracted.value.startswith("$office-open$")
    assert not extracted.value.startswith("$office$*2013")
    out = tmp_path / "plain.docx"
    handler.decrypt(source, out, _password(source))
    assert zipfile.is_zipfile(out)


def test_certificate_only_package_is_encrypted_without_a_password(tmp_path: Path) -> None:
    """A descriptor with no password key encryptor is encrypted, not unprotected and not crackable."""
    encryption = "http://schemas.microsoft.com/office/2006/encryption"
    certificate = "http://schemas.microsoft.com/office/2006/keyEncryptor/certificate"
    common = 'saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512"'
    xml = f'<encryption xmlns="{encryption}" xmlns:c="{certificate}"><keyData {common} saltValue="AAAAAAAAAAAAAAAAAAAAAA=="/><keyEncryptors><keyEncryptor uri="{certificate}"><c:encryptedKey encryptedKeyValue="AAAA"/></keyEncryptor></keyEncryptors></encryption>'
    path = _with_encryption_info(_AGILE_SAMPLE, tmp_path / "certificate.docx", _encryption_info(_AGILE_SAMPLE)[:8] + xml.encode())
    handler = OleHandler()
    assert handler.is_encrypted(path)
    (gate,) = handler.gates(path)
    assert (gate.gate, gate.recovery, gate.hashcat_mode) == (GateType.OPEN, RecoveryClass.NONE, None)
    assert "no password key encryptor" in gate.note
    assert handler.extract(path) == []
    with pytest.raises(ecma376.UnsupportedEncryptionError):
        handler.decrypt(path, tmp_path / "out.docx", _password(_AGILE_SAMPLE))
    assert not (tmp_path / "out.docx").exists()


def test_extensible_encryption_is_an_open_gate_no_password_recovers(tmp_path: Path) -> None:
    """Version x.3 is extensible encryption: a provider module holds the key. It is not rights management."""
    blob = bytearray(_encryption_info(_AGILE_SAMPLE))
    struct.pack_into("<HH", blob, 0, 4, 3)
    path = _with_encryption_info(_AGILE_SAMPLE, tmp_path / "extensible.docx", bytes(blob))
    handler = OleHandler()
    (gate,) = handler.gates(path)
    assert (gate.gate, gate.recovery) == (GateType.OPEN, RecoveryClass.NONE)
    assert "extensible encryption" in gate.note
    assert handler.extract(path) == []
    with pytest.raises(NotImplementedError, match="extensible encryption"):
        handler.decrypt(path, tmp_path / "out.docx", "anything")


@pytest.mark.parametrize("blob", [struct.pack("<HHI", 9, 9, 0) + bytes(64), b"\x04\x00"], ids=["unknown-version", "two-bytes"])
def test_unrecognised_encryption_info_is_unreadable_not_unprotected(tmp_path: Path, blob: bytes) -> None:
    """The package is encrypted whatever the descriptor says, so "no gates" would be a wrong answer."""
    path = _with_encryption_info(_AGILE_SAMPLE, tmp_path / "unknown.docx", blob)
    handler = OleHandler()
    assert handler.is_encrypted(path)
    with pytest.raises(UnreadableFileError):
        handler.gates(path)
    with pytest.raises(UnreadableFileError):
        handler.extract(path)


def test_package_without_its_encrypted_stream_is_unreadable(tmp_path: Path) -> None:
    tree = cfb.load(_AGILE_SAMPLE)
    assert tree.remove(["EncryptedPackage"])
    path = tmp_path / "no-package.docx"
    path.write_bytes(cfb.serialize(tree))
    with pytest.raises(UnreadableFileError, match="EncryptedPackage"):
        OleHandler().decrypt(path, tmp_path / "out.docx", _password(_AGILE_SAMPLE))


def test_agile_descriptor_tolerates_bytes_after_the_root_element() -> None:
    blob = _encryption_info(_AGILE_SAMPLE)
    assert ecma376.parse_encryption_info(blob + bytes(32) + b"trailing container bytes") == ecma376.parse_encryption_info(blob)


def test_agile_descriptor_with_a_dtd_is_refused() -> None:
    blob = _encryption_info(_AGILE_SAMPLE)
    xml = blob[8:]
    root = xml.index(b"<encryption")
    hostile = blob[:8] + xml[:root] + b'<!DOCTYPE encryption [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>' + xml[root:]
    with pytest.raises(UnreadableFileError, match="document type declaration"):
        ecma376.parse_encryption_info(hostile)


def test_malformed_agile_descriptor_is_unreadable_not_a_value_error() -> None:
    blob = _encryption_info(_AGILE_SAMPLE)
    for broken in (blob[: len(blob) // 2], blob[:8] + b"<encryption", blob[:8]):
        with pytest.raises(UnreadableFileError):
            ecma376.parse_encryption_info(broken)
    missing = blob.replace(b' spinCount="100000"', b"")
    assert missing != blob
    with pytest.raises(UnreadableFileError, match="spinCount"):
        ecma376.parse_encryption_info(missing)


def test_certificate_only_descriptor_is_reported_as_unsupported() -> None:
    encryption = "http://schemas.microsoft.com/office/2006/encryption"
    certificate = "http://schemas.microsoft.com/office/2006/keyEncryptor/certificate"
    common = 'saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512"'
    xml = f'<encryption xmlns="{encryption}" xmlns:c="{certificate}"><keyData {common} saltValue="AAAAAAAAAAAAAAAAAAAAAA=="/><keyEncryptors><keyEncryptor uri="{certificate}"><c:encryptedKey encryptedKeyValue="AAAA" X509Certificate="AAAA" certVerifier="AAAA"/></keyEncryptor></keyEncryptors></encryption>'
    assert ET.fromstring(xml) is not None
    with pytest.raises(ecma376.UnsupportedEncryptionError, match="no password key encryptor") as raised:
        ecma376.parse_encryption_info(bytes.fromhex("0400040040000000") + xml.encode())
    assert not isinstance(raised.value, ValueError)  # a caller that routes on ValueError must not swallow it


def test_version_routing_still_raises_value_error() -> None:
    # Not ECMA-376 password encryption at all: the caller routes these elsewhere.
    for blob in (bytes.fromhex("0300030000000000") + bytes(64), bytes.fromhex("0100010000000000") + bytes(64)):
        with pytest.raises(ValueError, match="EncryptionInfo"):
            ecma376.parse_encryption_info(blob)


def test_truncated_standard_descriptor_is_unreadable() -> None:
    blob = _encryption_info(ENCRYPTED / "ecma376standard_password.docx")
    assert ecma376.parse_encryption_info(blob).kind is ecma376.EncryptionKind.STANDARD
    with pytest.raises(UnreadableFileError, match="truncated"):
        ecma376.parse_encryption_info(blob[:-20])


# =============================================================================
# One decision point for "does hashcat accept this descriptor"
# =============================================================================


@pytest.mark.parametrize(
    ("name", "mode"),
    [
        ("ecma376standard_password.docx", 9400),
        ("docx-open-agile-sha1-aes128-cbc-s100000-salt16-props-off-2016.docx", 9500),
        ("docx-open-agile-sha512-aes256-cbc-s100000-salt16-props-off-2016.docx", 9600),
        ("docx-open-agile-sha1-aes128-cbc-s50000-salt16-props-off-2016.docx", None),  # spinCount is pinned to 100000
        ("docx-open-agile-sha512-aes256-cbc-s200000-salt16-props-off-2016.docx", None),
        ("docx-open-agile-sha1-rc2-cbc-s100000-salt16-props-off-2016.docx", None),  # not AES
        ("docx-open-agile-sha1-3des112-cbc-s100000-salt16-props-off-2016.docx", None),
        ("docx-open-agile-sha256-aes256-cbc-s100000-salt16-props-off-2016.docx", None),  # no mode for SHA-256
    ],
)
def test_hashcat_mode_on_real_descriptors(name: str, mode: int | None) -> None:
    info = _info(ENCRYPTED / name)
    assert ecma376.hashcat_mode(info) == mode
    if mode is None:
        with pytest.raises(ValueError, match="no hashcat mode"):
            ecma376.office_hash_line(info)
        assert ecma376.unified_office_line(info).startswith("$office-open$*")
    else:
        assert ecma376.office_hash_line(info).startswith(f"$office$*{ {9400: 2007, 9500: 2010, 9600: 2013}[mode] }*")


def test_hashcat_mode_checks_every_pinned_parameter() -> None:
    import dataclasses

    agile = _info(ENCRYPTED / "docx-open-agile-sha512-aes256-cbc-s100000-salt16-props-off-2016.docx")
    assert ecma376.hashcat_mode(agile) == 9600
    for change in (
        {"spin_count": 99_999},
        {"salt": agile.salt[:8]},
        {"salt": agile.salt + bytes(16)},
        {"cipher_chaining": "ChainingModeCFB"},
        {"cipher_algorithm": "3DES"},
        {"key_bits": 192},
        {"key_bits": 128},
        {"hash_algorithm": "SHA384"},
        {"block_size": 8},
        {"enc_verifier": agile.enc_verifier + bytes(16)},
        {"enc_verifier_hash": agile.enc_verifier_hash[:24]},
    ):
        assert ecma376.hashcat_mode(dataclasses.replace(agile, **change)) is None, change
    standard = _info(ENCRYPTED / "ecma376standard_password.docx")
    assert ecma376.hashcat_mode(dataclasses.replace(standard, key_bits=256)) == 9400
    for change in ({"key_bits": 192}, {"hash_size": 32}, {"salt": standard.salt[:8]}):
        assert ecma376.hashcat_mode(dataclasses.replace(standard, **change)) is None, change


def test_hashcat_itself_agrees_with_hashcat_mode(tmp_path: Path) -> None:
    """Cross-check with the real parser: lines for accepted descriptors load, the old line for a rejected one does not."""
    hashcat = shutil.which("hashcat")
    if hashcat is None:
        pytest.skip("hashcat is not installed")

    def rejected(mode: int, line: str) -> bool:
        hashfile = tmp_path / f"m{mode}-{abs(hash(line))}.txt"
        hashfile.write_text(line + "\n")
        run = subprocess.run(
            [hashcat, "-m", str(mode), str(hashfile), "--left", "--session", f"opt{mode}", "--potfile-path", str(tmp_path / "pot"), "-o", str(tmp_path / "left.txt")],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            cwd=tmp_path,
        )
        return "exception" in (run.stdout + run.stderr).lower()

    for name, mode in (("ecma376standard_password.docx", 9400), ("docx-open-agile-sha1-aes128-cbc-s100000-salt16-props-off-2016.docx", 9500), ("example_password.docx", 9600)):
        assert not rejected(mode, ecma376.office_hash_line(_info(ENCRYPTED / name)))
    # The line a (hash, keyBits)-only rule would build for a spinCount-50000 file: hashcat refuses it.
    info = _info(ENCRYPTED / "docx-open-agile-sha1-aes128-cbc-s50000-salt16-props-off-2016.docx")
    naive = f"$office$*2010*{info.spin_count}*128*16*{info.salt.hex()}*{info.enc_verifier.hex()}*{info.enc_verifier_hash[:32].hex()}"
    assert rejected(9500, naive)


# =============================================================================
# Agile decryption follows keyBits, cipherChaining and dataIntegrity
# =============================================================================


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _aes(mode: str, key: bytes, iv: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv) if mode == "CBC" else CFB8(iv)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def _pad(data: bytes) -> bytes:
    return data + bytes(-len(data) % 16)


def _agile_package(bits: int, plain: bytes, *, mode: str = "CBC", label: str | None = None, integrity: str = "good", salt_size: int = 16) -> tuple[bytes, bytes]:
    """Encrypt ``plain`` per [MS-OFFCRYPTO] 2.3.4.10-2.3.4.15 with an independent AES (password "pw", SHA-512, spinCount 1000).

    Returns the ``EncryptionInfo`` and ``EncryptedPackage`` streams. ``mode`` is the
    chaining actually used, ``label`` the cipherChaining value written (they differ only
    to build a mislabelled file); ``integrity`` is "good", "bad" or "none". A salt
    shorter than the cipher block is padded with 0x36 to form the IV (Section 2.3.4.12).
    """
    spin = 1000
    salt, key_data_salt, verifier, secret = (os.urandom(size) for size in (salt_size, salt_size, 16, bits // 8))
    iv = salt.ljust(16, b"\x36")[:16]
    spun = _sha512(salt + "pw".encode("utf-16-le"))
    for index in range(spin):
        spun = _sha512(index.to_bytes(4, "little") + spun)
    keys = [_sha512(spun + bytes.fromhex(block_key))[: bits // 8] for block_key in ("fea7d2763b4b9e79", "d7aa0f6d3061344e", "146e0be7abacd0d6")]
    fields = {
        "saltValue": salt,
        "encryptedVerifierHashInput": _aes(mode, keys[0], iv, verifier),
        "encryptedVerifierHashValue": _aes(mode, keys[1], iv, _pad(_sha512(verifier))),
        "encryptedKeyValue": _aes(mode, keys[2], iv, _pad(secret)),
    }
    common = f'saltSize="{salt_size}" blockSize="16" keyBits="{bits}" hashSize="64" cipherAlgorithm="AES" cipherChaining="{label or "ChainingMode" + mode}" hashAlgorithm="SHA512"'
    body = b"".join(_aes(mode, secret, _sha512(key_data_salt + (offset // 4096).to_bytes(4, "little"))[:16], _pad(plain[offset : offset + 4096])) for offset in range(0, len(plain), 4096))
    package = len(plain).to_bytes(8, "little") + body
    data_integrity = ""
    if integrity != "none":
        hmac_key = os.urandom(64)
        mac = hmac.new(hmac_key, package, "sha512").digest() if integrity == "good" else bytes(64)
        enc_key = _aes(mode, secret, _sha512(key_data_salt + bytes.fromhex("5fb2ad010cb9e1f6"))[:16], hmac_key)
        enc_mac = _aes(mode, secret, _sha512(key_data_salt + bytes.fromhex("a0677f02b22c8433"))[:16], mac)
        data_integrity = f'<dataIntegrity encryptedHmacKey="{base64.b64encode(enc_key).decode()}" encryptedHmacValue="{base64.b64encode(enc_mac).decode()}"/>'
    attributes = " ".join(f'{name}="{base64.b64encode(value).decode()}"' for name, value in fields.items())
    xml = (
        '<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password">'
        f'<keyData {common} saltValue="{base64.b64encode(key_data_salt).decode()}"/>{data_integrity}'
        f'<keyEncryptors><keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><p:encryptedKey spinCount="{spin}" {common} {attributes}/></keyEncryptor></keyEncryptors></encryption>'
    )
    assert ET.fromstring(xml) is not None
    return bytes.fromhex("0400040040000000") + xml.encode(), package


_PLAIN = b"PK\x03\x04" + bytes(range(256)) * 36  # starts like a ZIP, spans three 4096-byte segments


def test_agile_decrypt_with_a_salt_shorter_than_the_block() -> None:
    """No corpus file has an 8-byte salt (the files named ``salt8`` have 16), so the case is built here."""
    blob, package = _agile_package(256, _PLAIN, salt_size=8)
    info = ecma376.parse_encryption_info(blob)
    assert info.salt_size == 8
    assert ecma376.hashcat_mode(info) is None  # hashcat's token is a 16-byte salt
    assert ecma376.verify_password(info, "pw") is True
    assert ecma376.verify_password(info, "wrong") is False
    assert ecma376.decrypt_package(info, "pw", package) == _PLAIN


@pytest.mark.parametrize("bits", [128, 192, 256])
@pytest.mark.parametrize("mode", ["CBC", "CFB"])
def test_agile_decrypt_honours_key_size_and_chaining(bits: int, mode: str) -> None:
    blob, package = _agile_package(bits, _PLAIN, mode=mode)
    info = ecma376.parse_encryption_info(blob)
    assert ecma376.verify_password(info, "pw") is True
    assert ecma376.verify_password(info, "wrong") is False
    assert ecma376.decrypt_package(info, "pw", package) == _PLAIN
    with pytest.raises(WrongPasswordError):
        ecma376.decrypt_package(info, "wrong", package)


def test_chaining_mode_is_not_ignored() -> None:
    # A CBC-encrypted file that claims cipher feedback must not verify as if the label were absent.
    blob, _ = _agile_package(256, _PLAIN, mode="CBC", label="ChainingModeCFB")
    assert ecma376.verify_password(ecma376.parse_encryption_info(blob), "pw") is False


def test_unimplemented_chaining_is_not_reported_as_a_wrong_password() -> None:
    blob, package = _agile_package(256, _PLAIN, label="ChainingModeXTS")
    info = ecma376.parse_encryption_info(blob)
    with pytest.raises(ecma376.UnsupportedEncryptionError, match="ChainingModeXTS"):
        ecma376.decrypt_package(info, "pw", package)
    with pytest.raises(ValueError, match="cipherChaining"):
        ecma376.verify_password(info, "pw")
    rc2 = ecma376.parse_encryption_info(_agile_package(256, _PLAIN, mode="CFB")[0].replace(b'cipherAlgorithm="AES"', b'cipherAlgorithm="RC2"'))
    with pytest.raises(ecma376.UnsupportedEncryptionError, match="AES only"):
        ecma376.decrypt_package(rc2, "pw", package)


def test_decrypted_package_is_validated_before_it_is_returned() -> None:
    # Plaintext that neither passes the HMAC nor looks like a package is never handed back.
    garbage = os.urandom(5000)
    for integrity in ("bad", "none"):
        blob, package = _agile_package(256, garbage, integrity=integrity)
        with pytest.raises(UnreadableFileError, match="refusing to return unverified plaintext"):
            ecma376.decrypt_package(ecma376.parse_encryption_info(blob), "pw", package)
    # With a valid HMAC the content needs no ZIP signature: the stream is exactly what was encrypted.
    blob, package = _agile_package(256, garbage, integrity="good")
    assert ecma376.decrypt_package(ecma376.parse_encryption_info(blob), "pw", package) == garbage
    # A package whose writer got the HMAC wrong is still returned when it is recognisably a ZIP.
    blob, package = _agile_package(256, _PLAIN, integrity="bad")
    assert ecma376.decrypt_package(ecma376.parse_encryption_info(blob), "pw", package) == _PLAIN


def test_truncated_encrypted_package_is_unreadable() -> None:
    blob, package = _agile_package(256, _PLAIN)
    info = ecma376.parse_encryption_info(blob)
    for damaged in (package[:-16], package[:-5], package[:4]):
        with pytest.raises(UnreadableFileError):
            ecma376.decrypt_package(info, "pw", damaged)


@pytest.mark.parametrize(
    "name",
    [
        "example_password.docx",  # SHA-512 / AES-256
        "docx-open-agile-sha1-rc2-cbc-s100000-salt16-props-off-2016.docx",
        "docx-open-agile-md5-desx-cbc-s100000-salt16-props-off-2016.docx",
        "docx-open-agile-sha384-3des-cbc-s100000-salt16-props-off-2016.docx",
    ],
)
def test_real_agile_files_pass_their_data_integrity_hmac(name: str) -> None:
    path = ENCRYPTED / name
    with olefile.OleFileIO(str(path)) as ole:
        info = ecma376.parse_encryption_info(ole.openstream("EncryptionInfo").read())
        package = ole.openstream("EncryptedPackage").read()
    password = _password(path)
    plain = ecma376.decrypt_package(info, password, package)
    assert zipfile.ZipFile(io.BytesIO(plain)).testzip() is None
    secret = ecma376._agile_secret_key(info, password)
    assert ecma376._integrity_verified(info, secret, package) is True
    tampered = package[:-1] + bytes([package[-1] ^ 0x01])
    assert ecma376._integrity_verified(info, secret, tampered) is False


# =============================================================================
# passwords.json: the q- and r- sets
# =============================================================================


@pytest.mark.parametrize(("prefix", "password"), [("q-", "Guard5678_"), ("r-", "Lock9999_")])
def test_q_and_r_set_passwords_verify_against_the_files(prefix: str, password: str) -> None:
    for name in (f"{prefix}xlsx-sheet00-2016.xlsx", f"{prefix}xlsb-sheet00-2016.xlsb", f"{prefix}docx-restrict-forms-2016.docx", f"{prefix}xlsx-modify-2016.xlsx"):
        path = PROTECTED / name
        assert _password(path) == password
        hashes = HANDLER.extract(path)
        assert hashes, name
        assert all(_verify_line(h.opt_value, password) for h in hashes), name
    legacy = PROTECTED / f"{prefix}xlsx-sheet00-2007.xlsx"
    assert _password(legacy) == password
    assert f"0x{password_verifier_method1(password):04X}" in _gates(legacy, GateType.PROTECT_SHEET)[0].note


@pytest.mark.parametrize("name", [f"{prefix}-{kind}-2007.{ext}" for prefix in "pqr" for kind, ext in (("xlsx-workbook", "xlsx"), ("xlsb-windows", "xlsb"))])
def test_default_password_workbooks_open_with_the_recorded_password(name: str) -> None:
    # Excel 2007 encrypts a workbook whose structure is password-protected, under its built-in default password.
    path = ENCRYPTED / name
    assert _password(path) == "VelvetSweatshop"
    assert ecma376.verify_password(_info(path), _password(path)) is True
    assert ecma376.verify_password(_info(path), "Open1234_") is False
