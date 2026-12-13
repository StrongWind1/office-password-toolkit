"""Round-2 gap tests for the OLE handler and XOR primitives.

Grouped by the audited gap each test closes. Where a real corpus file exists the test
is driven by it and cross-checked against msoffcrypto-tool at development time (the
expected bytes are baked here so the suite is self-contained). Where no real sample
exists the fixture is a synthetic-but-spec-valid structure built to the [MS-*] byte
layout, exercised through the same production parser a real file would hit.
"""

from __future__ import annotations

import hashlib
import io
import struct
import zipfile
from pathlib import Path

import olefile
import pytest

from office_password_toolkit.crypto import ecma376, vba
from office_password_toolkit.crypto import xor as xormod
from office_password_toolkit.formats import ole as O
from office_password_toolkit.formats.ole import OleHandler
from office_password_toolkit.models import GateType

CORPUS = Path(__file__).parent / "corpus" / "encrypted"
# Borrowed files promoted to first-party corpus.
HANDLER = OleHandler()


def _corpus(name: str) -> Path:
    # First-party corpus first, archived borrowed corpus as fallback (keeps the
    # suite green until office-corpus-gen fills the primary tree).
    for base in (CORPUS,):
        path = base / name
        if path.exists():
            return path
    pytest.skip(f"corpus file missing: {name}")


def _workbook_bytes(path: Path) -> bytes:
    ole = olefile.OleFileIO(str(path))
    name = "Workbook" if ole.exists("Workbook") else "Book"
    data = ole.openstream(name).read()
    ole.close()
    return data


def test_xor_extract_returns_empty() -> None:
    """XOR verifiers are not crackable -- extract() returns nothing, gates() reports DECODE."""
    path = _corpus("xor-encryption-abc.xls")
    assert HANDLER.extract(path) == []
    gates = HANDLER.gates(path)
    from office_password_toolkit.models import GateType, RecoveryClass

    assert any(g.gate is GateType.OPEN and g.recovery is RecoveryClass.DECODE for g in gates)


# --- Item 1: XOR "password to open" DECODE (decrypt) ---------------------------

# sha256 of the correctly decoded Workbook stream, cross-checked byte-for-byte against
# `msoffcrypto-tool xor-encryption-abc.xls out -p abc` at development time.
_ABC_DECODED_WORKBOOK_SHA256 = "37f88cd9ec3c3ce8119e8d99222f65ba2282bff4ed3a8123f03c7cf0e01db5b9"


def test_xls_xor_decrypt_matches_msoffcrypto(tmp_path: Path) -> None:
    src = _corpus("xor-encryption-abc.xls")
    out = tmp_path / "decoded.xls"
    HANDLER.decrypt(src, out, "abc")
    assert olefile.isOleFile(str(out))
    assert hashlib.sha256(_workbook_bytes(out)).hexdigest() == _ABC_DECODED_WORKBOOK_SHA256
    assert HANDLER.is_encrypted(out) is False


def test_xls_xor_decrypt_wrong_password_raises(tmp_path: Path) -> None:
    src = _corpus("xor-encryption-abc.xls")
    with pytest.raises(ValueError, match="incorrect password"):
        HANDLER.decrypt(src, tmp_path / "x.xls", "not-the-password")


def test_doc_method2_transform_round_trips() -> None:
    # No .doc XOR sample exists in the corpus, so exercise the Method 2 (Word) transform
    # and 32-bit verifier the decrypt path relies on (self-inverse, first 68 bytes kept).
    array = xormod.create_xor_array_method1("secret")
    body = bytes(range(256)) * 2
    once = xormod.xor_transform_method2(body, array, 68)
    assert xormod.xor_transform_method2(once, array, 68) == body
    assert O._doc_xor_password_ok("secret", xormod.password_verifier_method2("secret")) is True
    assert O._doc_xor_password_ok("wrong", xormod.password_verifier_method2("secret")) is False


# --- Item 2: bypass must decode-then-strip, never no-op --------------------------


@pytest.mark.parametrize("name", ["xor-encryption-abc.xls", "xor_password_123456789012345.xls"])
def test_xor_bypass_changes_file_and_removes_protection(tmp_path: Path, name: str) -> None:
    src = _corpus(name)
    before = hashlib.sha256(src.read_bytes()).hexdigest()
    out = tmp_path / "bypassed.xls"
    HANDLER.bypass(src, out)
    # Output is a valid OLE, actually differs from the input, and the input is untouched.
    assert olefile.isOleFile(str(out))
    assert _workbook_bytes(out) != _workbook_bytes(src)
    assert hashlib.sha256(src.read_bytes()).hexdigest() == before
    # The XOR "password to open" protection is gone (FilePass neutralised).
    assert HANDLER.is_encrypted(out) is False
    assert not HANDLER.gates(out)


def test_reconstruct_password_is_verifier_validated() -> None:
    # Password-free reconstruction with NOTHING known must still recover a short password
    # via the pad bytes + brute, proven by the 32-bit XorKey+verifier match.
    key = xormod.create_xor_key_method1("ab")
    verifier = xormod.password_verifier_method1("ab")
    recovered = xormod.reconstruct_password(key, verifier, [None] * 16, max_brute=2)
    assert recovered is not None
    assert xormod.create_xor_array_method1(recovered) == xormod.create_xor_array_method1("ab")


# --- Item 4: BOF.dt routes protect-WORKBOOK vs protect-SHEET --------------------

# Real Word / Excel 2003 files that carry protection but no password to open.
PROTECTED = Path(__file__).parent / "corpus" / "protected"


def _biff_record(rt: int, body: bytes) -> bytes:
    return struct.pack("<HH", rt, len(body)) + body


def _biff_bof(dt: int) -> bytes:
    return _biff_record(0x0809, struct.pack("<HH", 0x0600, dt) + bytes(12))


def test_password_record_routed_by_bof_dt(tmp_path: Path) -> None:
    # A real workbook with both locks: the Globals substream (BOF.dt=0x0005) holds the
    # workbook password "Book1234_", the worksheet substream (dt=0x0010) the sheet
    # password "Sheet1234_". Each is reported because the Protect record of its own
    # substream is set, and with the verifier stored beside that record.
    plain = tmp_path / "plain.xls"
    HANDLER.decrypt(_corpus("xls-composite-open-modify-sheet-workbook-2003.xls"), plain, "Open1234_")
    gates = {r.gate: r.verifier for r in O._xls_protection_records(_workbook_bytes(plain))}
    assert gates[GateType.PROTECT_WORKBOOK] == xormod.password_verifier_method1("Book1234_")
    assert gates[GateType.PROTECT_SHEET] == xormod.password_verifier_method1("Sheet1234_")


# --- Item 7: FeatProtection allow-edit-ranges ----------------------------------

# Real Excel 2003 files with one range protected by the password "Range1234_". The
# range password is FeatProtection.wPassword inside a Feat record (rt=0x0868).
_RANGE_VERIFIER = 0xF483


def _feat_record_offsets(workbook: bytes) -> list[int]:
    """Body offsets of the Feat (0x0868) records, found by a plain record walk."""
    found = []
    pos = 0
    while pos + 4 <= len(workbook):
        rt, size = struct.unpack_from("<HH", workbook, pos)
        if rt == 0x0868:
            found.append(pos + 4)
        pos += 4 + size
    return found


def test_featprotection_allow_edit_ranges_enumerated_and_stripped() -> None:
    workbook = _workbook_bytes(PROTECTED / "xls-allow-edit-ranges-2003.xls")
    assert xormod.password_verifier_method1("Range1234_") == _RANGE_VERIFIER
    ranges = [r for r in O._xls_protection_records(workbook) if r.gate is GateType.ALLOW_EDIT_RANGES]
    assert [r.verifier for r in ranges] == [_RANGE_VERIFIER]
    stripped = O._strip_xls_protection(workbook)
    assert stripped is not None
    assert len(stripped) == len(workbook)
    assert not O._xls_protection_records(stripped)  # range password and sheet lock both gone


def test_featprotection_with_refs() -> None:
    # The r1 and r2 samples protect different ranges; the verifier follows the Ref8U array in both.
    first = _workbook_bytes(PROTECTED / "p-xls-range-r1-2003.xls")
    second = _workbook_bytes(PROTECTED / "p-xls-range-r2-2003.xls")
    (at_first,), (at_second,) = _feat_record_offsets(first), _feat_record_offsets(second)
    assert first[at_first + 27 : at_first + 35] != second[at_second + 27 : at_second + 35]  # the Ref8U differs
    for workbook in (first, second):
        ranges = [r for r in O._xls_protection_records(workbook) if r.gate is GateType.ALLOW_EDIT_RANGES]
        assert [r.verifier for r in ranges] == [_RANGE_VERIFIER]


def test_featprotection_non_protection_isf_ignored() -> None:
    # The real record with its shared-feature type changed from ISFPROTECTION (2) to ISFFEC2 (3).
    workbook = bytearray(_workbook_bytes(PROTECTED / "xls-allow-edit-ranges-2003.xls"))
    (offset,) = _feat_record_offsets(bytes(workbook))
    assert struct.unpack_from("<H", workbook, offset + 12)[0] == 0x0002  # isf follows the 12-byte FrtHeader
    struct.pack_into("<H", workbook, offset + 12, 0x0003)
    assert GateType.ALLOW_EDIT_RANGES not in [r.gate for r in O._xls_protection_records(bytes(workbook))]


def test_filesharing_verifier_read_at_offset_two() -> None:
    # excel.md: FileSharing wResPass is at body+2 (not body+0).
    body = struct.pack("<HH", 0x0000, 0x4321)  # fReadOnlyRec, then wResPass
    workbook = _biff_bof(0x0005) + _biff_record(0x005B, body) + _biff_record(0x000A, b"")
    records = O._xls_protection_records(workbook)
    assert records[0].gate is GateType.MODIFY
    assert records[0].verifier == 0x4321


# --- Item 6: non-default agile tuple emits the generalized $office-open$ line ---


def _agile_info(hash_algorithm: str, key_bits: int) -> ecma376.EncryptionInfo:
    return ecma376.EncryptionInfo(
        kind=ecma376.EncryptionKind.AGILE,
        version_major=4,
        version_minor=4,
        salt=bytes(16),
        key_bits=key_bits,
        spin_count=100000,
        hash_algorithm=hash_algorithm,
        cipher_algorithm="AES",
        cipher_chaining="ChainingModeCBC",
        block_size=16,
        hash_size=48,
        enc_verifier=bytes(16),
        enc_verifier_hash=bytes(64),
    )


def test_non_default_agile_tuple_uses_unified_line() -> None:
    """A non-default agile tuple (not 9500/9600) emits the unified $office-open$ line."""
    info = _agile_info("SHA384", 192)
    assert O._modern_scheme(info) == (None, None)
    line = ecma376.unified_office_line(info)
    assert line.startswith("$office-open$*sha384*aes192*cbc*")


# --- Item 8: .doc restrict-editing (Dop) ---------------------------------------


def _word_fib_with_table(dop: bytes, sttb: bytes) -> tuple[bytes, bytes]:
    """Build a WordDocument FIB whose FibRgFcLcb points at a synthetic Table stream."""
    table = dop + sttb
    fib = bytearray()
    fib += struct.pack("<H", 0xA5EC) + bytes(30)  # FibBase
    csw = 14
    fib += struct.pack("<H", csw) + bytes(csw * 2)
    cslw = 22
    fib += struct.pack("<H", cslw) + bytes(cslw * 4)
    cb = 93
    fib += struct.pack("<H", cb)
    blob = bytearray(cb * 8)
    struct.pack_into("<II", blob, 31 * 8, 0, len(dop))  # fcDop / lcbDop
    struct.pack_into("<II", blob, 32 * 8, len(dop), len(sttb))  # fcSttbfAssoc / lcb
    fib += blob
    return bytes(fib), table


def test_dop_restrict_edit_parsed_and_stripped() -> None:
    # A real document protected for filling in forms with the password "Restrict1234_":
    # DopBase.fProtEnabled is set and lKeyProtDoc holds the Method 2 verifier.
    with olefile.OleFileIO(str(PROTECTED / "doc-restrict-forms-2013.doc")) as ole:
        word_document = ole.openstream("WordDocument").read()
        table_name = "1Table" if struct.unpack_from("<H", word_document, 10)[0] & 0x0200 else "0Table"
        table = ole.openstream(table_name).read()
    parsed = O._parse_dop_protection(word_document, table)
    assert parsed is not None
    assert parsed.l_key_prot_doc == xormod.password_verifier_method2("Restrict1234_")
    assert parsed.flags2 & (1 << 25)  # fProtEnabled ([MS-DOC] Section 2.7.2)
    assert parsed.protected is True
    stripped_table = O._strip_dop_protection(table, parsed)
    assert len(stripped_table) == len(table)
    reparsed = O._parse_dop_protection(word_document, stripped_table)
    assert reparsed is not None
    assert reparsed.l_key_prot_doc == 0
    assert reparsed.protected is False


# --- Item 9: .doc write-reservation cleartext (SttbfAssoc[0x11]) ----------------


def _sttbf_assoc(entries: dict[int, str], count: int = 18) -> bytes:
    out = bytearray(struct.pack("<HHH", 0xFFFF, count, 0))
    for i in range(count):
        text = entries.get(i, "")
        encoded = text.encode("utf-16-le")
        out += struct.pack("<H", len(text)) + encoded
    return bytes(out)


def test_sttbf_assoc_write_reservation_readable() -> None:
    sttb = _sttbf_assoc({0x11: "letmein"})
    word_document, table = _word_fib_with_table(bytes(84), sttb)  # an all-zero DopBase before the STTB
    assert O._sttbf_assoc_string(word_document, table, 0x11) == "letmein"


# --- Item 10: .ppt ModifyPasswordAtom ([MS-PPT] Section 2.4.7) -------------------


def test_ppt_modify_password_read_and_stripped(tmp_path: Path) -> None:
    # A real PowerPoint 2003 deck with a modify password. PowerPoint encrypts such a deck
    # under its built-in default password, so the atom is reached through a decrypt.
    plain = tmp_path / "plain.ppt"
    HANDLER.decrypt(_corpus("ppt-modify-2003.ppt"), plain, "")
    with olefile.OleFileIO(str(plain)) as ole:
        current_user, ppt = O._ppt_streams(ole)
    found = O._ppt_find_modify_password(ppt, O._ppt_build_chain(current_user, ppt))
    assert found is not None
    assert found.password == "Modify1234_"
    new_user, stripped = O._ppt_strip_modify_password(current_user, ppt, found)
    # The record is deleted, not blanked: the stream shrinks by its header and body.
    assert len(stripped) == len(ppt) - 8 - found.length
    assert O._ppt_find_modify_password(stripped, O._ppt_build_chain(new_user, stripped)) is None
    assert "Modify1234_".encode("utf-16-le") not in stripped


# --- Item 3: VBA project lock strip (PROJECT stream) ----------------------------


def _real_project_stream(rel: str) -> bytes:
    with olefile.OleFileIO(str(CORPUS.parent / rel)) as ole:
        return ole.openstream(["_VBA_PROJECT_CUR", "PROJECT"]).read()


def _protection_payloads(project: bytes) -> dict[str, bytes]:
    lines = project.decode("latin-1").split("[", 1)[0].splitlines()
    return {line.split("=")[0]: vba.decode_data_encryption(line.split('"')[1]) for line in lines if line.split("=")[0] in ("CMG", "DPB", "GC")}


def test_vba_project_strip_clears_state() -> None:
    # The PROJECT stream of a real Excel 2003 workbook whose project is locked for viewing.
    locked = _real_project_stream("protected/47034.xls")
    assert _protection_payloads(locked)["CMG"] == bytes.fromhex("05000000")
    modified = vba.clear_project_protection(locked)
    assert modified is not None
    # The three values are the ones the VBA editor writes for an unprotected project;
    # no key is renamed, so the editor reads all three.
    assert _protection_payloads(modified) == {"CMG": b"\x00\x00\x00\x00", "DPB": b"\x00", "GC": b"\xff"}
    assert b"DPx" not in modified
    assert not vba.read_project_protection(modified).locked


def test_vba_project_strip_none_when_no_protection() -> None:
    # A real unlocked project: all three lines are present, in their unprotected state.
    unlocked = _real_project_stream("lab/o2003_OFFICE11_SAMPLES_SOLVSAMP.XLS")
    assert _protection_payloads(unlocked) == {"CMG": b"\x00\x00\x00\x00", "DPB": b"\x00", "GC": b"\xff"}
    assert vba.clear_project_protection(unlocked) is None


# --- Guard: existing modern/RC4 decrypt still yields a valid container -----------


def test_modern_wrapper_decrypt_still_works(tmp_path: Path) -> None:
    src = _corpus("protect.xlsx")
    out = tmp_path / "plain.xlsx"
    HANDLER.decrypt(src, out, "VelvetSweatshop")
    with zipfile.ZipFile(io.BytesIO(out.read_bytes())) as archive:
        assert "[Content_Types].xml" in archive.namelist()
