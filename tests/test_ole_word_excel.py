# SPDX-License-Identifier: Apache-2.0
"""Legacy binary Word (.doc) and Excel (.xls): protection read from the real records.

Every case that can be is driven by a genuine Office-written corpus file and
checked against something that does not share code with the handler: a record or
FIB walk written out in this file, ``olefile``'s property-set reader, or hashcat.
The few synthetic inputs are built from a real file plus records laid out per
[MS-XLS] / [MS-DOC], and say so.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
from pathlib import Path

import olefile
import pytest

from office_password_toolkit.crypto import rc4legacy, xor
from office_password_toolkit.errors import UnreadableFileError, WrongPasswordError
from office_password_toolkit.formats import compound_file
from office_password_toolkit.formats import ole as O
from office_password_toolkit.formats.ole import OleHandler
from office_password_toolkit.models import GateType, RecoveryClass

CORPUS = Path(__file__).parent / "corpus"
PASSWORDS = json.loads((CORPUS / "passwords.json").read_text())
HANDLER = OleHandler()

# Open passwords of the lab samples, which passwords.json does not list. Each one
# is checked against the file's own verifier before it is used (see _open_password).
_LAB_OPEN_PASSWORDS = {"lab/o2003__word2.doc": "open123", "lab/o2003__word_api_test.doc": "Open1234_"}
_LAB_EXCEL_PASSWORD = "open123"
_CORPUS_OPEN_PASSWORD = "Open1234_"

# BIFF record types used by the independent walks below ([MS-XLS] Section 2.3).
_RT_BOF = 0x0809
_RT_EOF = 0x000A
_RT_PROTECT = 0x0012
_RT_PASSWORD = 0x0013
_RT_WINPROTECT = 0x0019
_RT_FILEPASS = 0x002F
_RT_FILESHARING = 0x005B
_RT_OBJPROTECT = 0x0063
_RT_BOUNDSHEET = 0x0085
_RT_WRITEPROTECT = 0x0086
_RT_SCENPROTECT = 0x00DD
_RT_RRTABID = 0x013D
_RT_FEAT = 0x0868


# --- helpers that do not go through the handler --------------------------------


def _corpus(name: str) -> Path:
    path = CORPUS / name
    if not path.exists():
        pytest.skip(f"corpus file missing: {name}")
    return path


def _stream(path: Path, name: str | list[str]) -> bytes:
    with olefile.OleFileIO(str(path)) as ole:
        return ole.openstream(name).read()


def _stream_names(path: Path) -> set[str]:
    with olefile.OleFileIO(str(path)) as ole:
        return {"/".join(entry) for entry in ole.listdir()}


def _records(stream: bytes) -> list[tuple[int, int, int]]:
    """(record type, body offset, body size) for each BIFF record."""
    out = []
    pos = 0
    while pos + 4 <= len(stream):
        rt, size = struct.unpack_from("<HH", stream, pos)
        out.append((rt, pos + 4, size))
        pos += 4 + size
    return out


def _record_values(stream: bytes, rt: int) -> list[bytes]:
    return [stream[offset : offset + size] for record, offset, size in _records(stream) if record == rt]


def _dop(path: Path) -> tuple[bytes, int, str]:
    """Locate the Dop through FibBase -> FibRgW -> FibRgLw -> FibRgFcLcb pair 31.

    Returns (Dop bytes, offset of the Dop in the Table stream, Table stream name).
    """
    word_document = _stream(path, "WordDocument")
    table_name = "1Table" if struct.unpack_from("<H", word_document, 10)[0] & 0x0200 else "0Table"
    csw = struct.unpack_from("<H", word_document, 32)[0]
    cslw_at = 34 + csw * 2
    cslw = struct.unpack_from("<H", word_document, cslw_at)[0]
    blob = cslw_at + 2 + cslw * 4 + 2
    fc_dop, lcb_dop = struct.unpack_from("<II", word_document, blob + 31 * 8)
    table = _stream(path, table_name)
    return table[fc_dop : fc_dop + lcb_dop], fc_dop, table_name


def _gates(path: Path, gate_type: GateType) -> list:
    return [gate for gate in HANDLER.gates(path) if gate.gate is gate_type]


def _open_password(rel: str) -> str:
    if rel in _LAB_OPEN_PASSWORDS:
        return _LAB_OPEN_PASSWORDS[rel]
    if rel.startswith("lab/") and rel.endswith(".xls"):
        return _LAB_EXCEL_PASSWORD
    return PASSWORDS.get(rel, _CORPUS_OPEN_PASSWORD)


def _legacy_files(suffix: str) -> list[str]:
    """Every OLE .doc / .xls in the corpus, as corpus-relative names."""
    found = []
    for folder in ("encrypted", "lab", "protected"):
        for path in sorted((CORPUS / folder).glob("*")):
            if path.suffix.lower() == suffix and olefile.isOleFile(str(path)):
                found.append(f"{folder}/{path.name}")
    return found


def _rc4_open(rel: str) -> O._Rc4Open | None:
    """The RC4 descriptor of a corpus file, or None when it is not RC4-encrypted."""
    path = CORPUS / rel
    with olefile.OleFileIO(str(path)) as ole:
        names = O._stream_names(ole)
        if O._has_stream(names, "EncryptionInfo"):
            return None
        return HANDLER._legacy_open_info(ole, O._classify_legacy(names))


def _capi_files(key_bits: int) -> list[str]:
    """Corpus .doc/.xls files encrypted with RC4 CryptoAPI at exactly ``key_bits``."""
    found = []
    for rel in _legacy_files(".doc") + _legacy_files(".xls"):
        info = _rc4_open(rel)
        if info is not None and not info.is_md5 and info.key_bits == key_bits:
            found.append(rel)
    return found


_CAPI_40 = _capi_files(40)
_CAPI_48 = _capi_files(48)
_CAPI_56 = _capi_files(56)
_CAPI_128 = _capi_files(128)


def _rc4(key: bytes, data: bytes) -> bytes:
    """Plain RC4, written out so the checks below do not lean on the toolkit's cipher."""
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 0xFF
        state[i], state[j] = state[j], state[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        out.append(byte ^ state[(state[i] + state[j]) & 0xFF])
    return bytes(out)


def _capi_key(password: str, salt: bytes, key_bits: int, block: int) -> bytes:
    """[MS-OFFCRYPTO] Section 2.3.5.2 key for one block."""
    h0 = hashlib.sha1(salt + password.encode("utf-16-le"), usedforsecurity=False).digest()
    hfinal = hashlib.sha1(h0 + struct.pack("<I", block), usedforsecurity=False).digest()
    key = hfinal[: key_bits // 8]
    return key + bytes(11) if key_bits == 40 else key


def _md5_key(password: str, salt: bytes, block: int) -> bytes:
    """[MS-OFFCRYPTO] Section 2.3.6.2 key for one block."""
    t0 = hashlib.md5(password.encode("utf-16-le"), usedforsecurity=False).digest()[:5]
    t1 = hashlib.md5((t0 + salt) * 16, usedforsecurity=False).digest()[:5]
    return hashlib.md5(t1 + struct.pack("<I", block), usedforsecurity=False).digest()


# ==============================================================================
# Word restrict-editing: DopBase.lKeyProtDoc sits at offset 78
# ==============================================================================

_RESTRICT_FORMS = "protected/doc-restrict-forms-2013.doc"

# Lab documents in which a restriction really is enforced (fLockAtn set, checked in
# test_enforced_restrictions_are_reported). Everything else must report none.
_PROTECTED_DOCS = {
    "encrypted/testWORD_protected_drm.doc",
    "lab/o2003__word1.doc",
    "lab/o2003__word2.doc",
    "lab/o2003_OFFICE11_1033_PROTTPLN.DOC",
    "lab/o2003_OFFICE11_1033_PROTTPLV.DOC",
    "lab/o2007_Office12_1033_PROTTPLN.DOC",
    "lab/o2007_Office12_1033_PROTTPLV.DOC",
}
_UNPROTECTED_DOCS = [rel for rel in _legacy_files(".doc") if rel.split("/")[0] in ("lab", "encrypted") and rel not in _PROTECTED_DOCS]


def test_restrict_verifier_is_the_dword_at_dopbase_offset_78() -> None:
    path = _corpus(_RESTRICT_FORMS)
    expected = xor.password_verifier_method2(PASSWORDS[_RESTRICT_FORMS])
    dop, _, _ = _dop(path)
    # The file itself proves the offset: the verifier of the known password is at +78.
    assert struct.unpack_from("<I", dop, 78)[0] == expected == 0xEA1B883D
    gates = _gates(path, GateType.RESTRICT_EDIT)
    assert len(gates) == 1
    assert f"lKeyProtDoc=0x{expected:08x}" in gates[0].note
    assert "forms" in gates[0].note


def _require_full_corpus() -> None:
    if not (CORPUS / "lab" / "o2003__clean_seed.doc").exists():
        pytest.skip("the lab corpus is not present")


def test_there_are_about_forty_unprotected_docs() -> None:
    _require_full_corpus()
    assert len(_UNPROTECTED_DOCS) >= 40


@pytest.mark.parametrize("rel", _UNPROTECTED_DOCS)
def test_unprotected_doc_has_no_restrict_gate(tmp_path: Path, rel: str) -> None:
    path = _corpus(rel)
    if any(gate.gate is GateType.OPEN for gate in HANDLER.gates(path)):
        decrypted = tmp_path / "plain.doc"
        HANDLER.decrypt(path, decrypted, _open_password(rel))
        path = decrypted
    assert _gates(path, GateType.RESTRICT_EDIT) == []


@pytest.mark.parametrize("rel", ["lab/o2003__clean_seed.doc", "lab/o2003__fresh_seed.doc", "lab/o2003_WINDOWS_SHELLNEW_WINWORD8.DOC", "protected/doc-signature-2003.doc"])
def test_bypass_leaves_an_unprotected_doc_byte_identical(tmp_path: Path, rel: str) -> None:
    path = _corpus(rel)
    out = tmp_path / "out.doc"
    assert HANDLER.bypass(path, out) == 0
    assert out.read_bytes() == path.read_bytes()


def test_bypass_zeroes_the_whole_verifier_and_only_the_protection_fields(tmp_path: Path) -> None:
    path = _corpus(_RESTRICT_FORMS)
    out = tmp_path / "out.doc"
    assert HANDLER.bypass(path, out) == 1
    before, fc_dop, table_name = _dop(path)
    after, _, _ = _dop(out)
    assert struct.unpack_from("<I", after, 78)[0] == 0
    assert struct.unpack_from("<I", after, 4)[0] & (1 << 25) == 0  # fProtEnabled
    assert after[82:84] == before[82:84]  # the saved view / zoom word is not touched
    assert HANDLER.gates(out) == []
    # Nothing else in the file moved: only the Table stream differs, and only inside the Dop.
    assert _stream(out, "WordDocument") == _stream(path, "WordDocument")
    old_table, new_table = _stream(path, table_name), _stream(out, table_name)
    changed = [index for index in range(len(old_table)) if old_table[index] != new_table[index]]
    assert changed
    assert all(fc_dop <= index < fc_dop + len(before) for index in changed)


def test_enforced_restrictions_are_reported() -> None:
    # Comments-only protection plus enforced formatting restrictions, with a password.
    word1 = _corpus("lab/o2003__word1.doc")
    dop, _, _ = _dop(word1)
    assert struct.unpack_from("<I", dop, 4)[0] & (1 << 20)  # fLockAtn
    assert dop[594] & 0x20  # Dop2003.fStyleLockEnforced
    note = _gates(word1, GateType.RESTRICT_EDIT)[0].note
    assert "comments only" in note
    assert "formatting restrictions" in note
    assert f"0x{struct.unpack_from('<I', dop, 78)[0]:08x}" in note
    # Read-only protection without a password (the rights-management placeholder template).
    template = _corpus("lab/o2003_OFFICE11_1033_PROTTPLN.DOC")
    dop, _, _ = _dop(template)
    assert struct.unpack_from("<I", dop, 78)[0] == 0
    note = _gates(template, GateType.RESTRICT_EDIT)[0].note
    assert "read-only" in note
    assert "no password" in note


def test_bypass_clears_the_dop2003_style_lock_and_enforcement_bits(tmp_path: Path) -> None:
    path = _corpus("lab/o2003__word1.doc")
    out = tmp_path / "out.doc"
    assert HANDLER.bypass(path, out) == 1
    before, _, _ = _dop(path)
    after, _, _ = _dop(out)
    assert before[594] == 0x22  # fStyleLock + fStyleLockEnforced
    assert before[598] & 0x08  # fEnforceDocProt
    assert after[78:82] == bytes(4)  # no half of the key is left behind
    assert struct.unpack_from("<I", after, 4)[0] & (1 << 20) == 0  # fLockAtn
    assert after[594] & 0x60 == 0  # fStyleLockEnforced, fFakeLockAtn
    assert after[598] & 0x08 == 0  # fEnforceDocProt
    assert HANDLER.gates(out) == []


def test_track_changes_is_not_protection(tmp_path: Path) -> None:
    # A real unprotected document with DopBase.fRevMarking (bit 15) switched on.
    seed = _corpus("lab/o2003__clean_seed.doc")
    tracked = tmp_path / "tracked.doc"
    shutil.copyfile(seed, tracked)
    dop, fc_dop, table_name = _dop(seed)
    table = bytearray(_stream(seed, table_name))
    flags = struct.unpack_from("<I", dop, 4)[0]
    assert flags & (1 << 15) == 0
    struct.pack_into("<I", table, fc_dop + 4, flags | (1 << 15))
    with olefile.OleFileIO(str(tracked), write_mode=True) as ole:
        ole.write_stream(table_name, bytes(table))
    assert HANDLER.gates(tracked) == []
    out = tmp_path / "out.doc"
    assert HANDLER.bypass(tracked, out) == 0
    assert out.read_bytes() == tracked.read_bytes()  # tracking is still on


@pytest.mark.parametrize("rel", ["protected/m-doc-restrict-comments-2003.doc", "protected/p-doc-restrict-reading-2003.doc"])
def test_a_verifier_without_any_lock_flag_restricts_nothing(tmp_path: Path, rel: str) -> None:
    # These files keep the verifier of "Restrict1234_" in the Dop, but fLockAtn,
    # fProtEnabled, fLockRev and Dop2003.fEnforceDocProt are all clear: Word opens
    # them unrestricted, so no gate is reported and nothing is rewritten.
    path = _corpus(rel)
    dop, _, _ = _dop(path)
    assert struct.unpack_from("<I", dop, 78)[0] == xor.password_verifier_method2(PASSWORDS[rel])
    assert struct.unpack_from("<I", dop, 4)[0] & ((1 << 20) | (1 << 25) | (1 << 30)) == 0
    assert dop[598] & 0x08 == 0
    assert HANDLER.gates(path) == []
    out = tmp_path / "out.doc"
    assert HANDLER.bypass(path, out) == 0
    assert out.read_bytes() == path.read_bytes()


# ==============================================================================
# CryptoAPI key sizes other than 40 and 128 have no hashcat mode
# ==============================================================================


def test_corpus_has_every_cryptoapi_key_size() -> None:
    _require_full_corpus()
    assert len(_CAPI_40) >= 30
    assert len(_CAPI_48) >= 3
    assert len(_CAPI_56) >= 28
    assert len(_CAPI_128) >= 20


@pytest.mark.parametrize("rel", _CAPI_48 + _CAPI_56)
def test_unsupported_key_size_is_reported_without_a_hashcat_mode(tmp_path: Path, rel: str) -> None:
    path = _corpus(rel)
    info = _rc4_open(rel)
    assert info is not None
    bits = info.key_bits
    (extracted,) = [item for item in HANDLER.extract(path) if item.gate is GateType.OPEN]
    assert extracted.hashcat_mode is None
    assert extracted.value.startswith(f"$office-open$*sha1*rc4-{bits}*stream*0*")
    assert "$oldoffice$" not in extracted.value
    (gate,) = _gates(path, GateType.OPEN)
    assert gate.hashcat_mode is None
    assert gate.scheme is None
    assert gate.recovery is RecoveryClass.CRACK
    assert f"{bits}-bit" in gate.note
    assert "no hashcat mode" in gate.note
    # The toolkit's own verify and decrypt are unaffected.
    password = _open_password(rel)
    assert info.verify(password) is True
    out = tmp_path / ("plain" + path.suffix)
    HANDLER.decrypt(path, out, password)
    assert HANDLER.is_encrypted(out) is False
    assert _gates(out, GateType.OPEN) == []


@pytest.mark.parametrize(("rel", "digit"), [("encrypted/xls-open-rc4capi-base-40-props-off-2003.xls", 3), ("encrypted/doc-open-rc4capi-enhanced-128-props-on-2003.doc", 4)])
def test_supported_key_sizes_keep_their_oldoffice_digit(rel: str, digit: int) -> None:
    (extracted,) = [item for item in HANDLER.extract(_corpus(rel)) if item.gate is GateType.OPEN]
    assert extracted.hashcat_mode == 9800
    assert extracted.value.startswith(f"$oldoffice${digit}*")
    assert _gates(_corpus(rel), GateType.OPEN)[0].hashcat_mode == 9800


def test_oldoffice_line_is_refused_for_key_sizes_hashcat_cannot_express() -> None:
    assert rc4legacy.rc4_cryptoapi_version_digit(40) == 3
    assert rc4legacy.rc4_cryptoapi_version_digit(128) == 4
    assert rc4legacy.rc4_cryptoapi_version_digit(56) is None
    assert rc4legacy.rc4_cryptoapi_version_digit(48) is None
    with pytest.raises(ValueError, match="56-bit"):
        rc4legacy.rc4_cryptoapi_hash_line(4, 56, bytes(16), bytes(16), bytes(20))


# ==============================================================================
# The 40-bit "second block" token must not cost the right password
# ==============================================================================


def _hashcat_second_block_zero_count(rel: str, token: bytes) -> int:
    """How many of the 32 bytes hashcat 9800 would see as zero for the right password.

    The kernel decrypts the token with the block-1 key and drops the candidate when
    fewer than ten bytes come out as 0x00.
    """
    info = _rc4_open(rel)
    assert info is not None
    return _rc4(_capi_key(_open_password(rel), info.salt, 40, 1), token).count(0)


def test_fixed_offset_second_block_would_reject_the_right_password() -> None:
    # Offset 1024 of this workbook lies in a FORMAT record: number-format text, no zeros.
    rel = "lab/o2003__excel12.xls"
    workbook = _stream(_corpus(rel), "Workbook")
    assert _hashcat_second_block_zero_count(rel, workbook[1024:1056]) < 10


@pytest.mark.parametrize("rel", _CAPI_40)
def test_forty_bit_line_never_carries_a_token_hashcat_would_reject(rel: str) -> None:
    (extracted,) = [item for item in HANDLER.extract(_corpus(rel)) if item.gate is GateType.OPEN]
    fields = extracted.value.split("*")
    assert fields[0] == "$oldoffice$3"
    assert [len(field) for field in fields[1:4]] == [32, 32, 40]
    for token in fields[4:]:
        assert _hashcat_second_block_zero_count(rel, bytes.fromhex(token)) >= 10


@pytest.mark.skipif(shutil.which("hashcat") is None, reason="hashcat is not installed")
def test_hashcat_cracks_every_emitted_cryptoapi_line(tmp_path: Path) -> None:
    lines: dict[str, str] = {}
    for rel in _CAPI_40 + _CAPI_128:
        (extracted,) = [item for item in HANDLER.extract(_corpus(rel)) if item.gate is GateType.OPEN]
        assert extracted.hashcat_mode == 9800
        lines[extracted.value] = _open_password(rel)
    hashes, words, cracked = tmp_path / "hashes.txt", tmp_path / "words.txt", tmp_path / "cracked.txt"
    hashes.write_text("\n".join(lines) + "\n")
    words.write_text("\n".join(sorted(set(lines.values()))) + "\n")
    # Everything hashcat writes goes to tmp_path: its own potfile and outfile, no
    # restore file, no log, and a session name no other run shares.
    session = f"opt-word-excel-{os.getpid()}"
    command = ["hashcat", "-m", "9800", "-a", "0", "--quiet", "--restore-disable", "--logfile-disable", "--session", session, "--potfile-path", str(tmp_path / "pot"), "-o", str(cracked), str(hashes), str(words)]
    result = subprocess.run(command, capture_output=True, text=True, cwd=tmp_path, check=False)
    if result.returncode not in (0, 1):
        pytest.skip(f"hashcat could not run here (exit {result.returncode}): {result.stderr.strip()[:200]}")
    found = dict(line.rsplit(":", 1) for line in cracked.read_text().splitlines()) if cracked.exists() else {}
    assert found == lines


# ==============================================================================
# Allow-edit ranges live in Feat (0x0868) / FeatProtection
# ==============================================================================

_RANGE_FILES = ["protected/xls-allow-edit-ranges-2003.xls", "protected/m-xls-range-2003.xls", "protected/p-xls-range-r1-2003.xls", "protected/p-xls-range-r2-2003.xls"]


def _feat_wpassword_offset(workbook: bytes) -> int:
    """Stream offset of FeatProtection.wPassword in the one ISFPROTECTION Feat record.

    FrtHeader(12) isf(2) reserved1(1) reserved2(4) cref(2) cbFeatData(4) reserved3(2)
    Ref8U[cref] fSD(4) wPassword(4) -- [MS-XLS] Section 2.4.111 / 2.5.124.
    """
    (offset,) = [body for rt, body, _ in _records(workbook) if rt == _RT_FEAT and struct.unpack_from("<H", workbook, body + 12)[0] == 2]
    cref = struct.unpack_from("<H", workbook, offset + 12 + 7)[0]
    return offset + 12 + 15 + cref * 8 + 4


@pytest.mark.parametrize("rel", _RANGE_FILES)
def test_range_password_is_reported_and_stripped(tmp_path: Path, rel: str) -> None:
    path = _corpus(rel)
    workbook = _stream(path, "Workbook")
    verifier = xor.password_verifier_method1(PASSWORDS[rel])
    at = _feat_wpassword_offset(workbook)
    assert struct.unpack_from("<I", workbook, at)[0] == verifier == 0xF483
    (gate,) = _gates(path, GateType.ALLOW_EDIT_RANGES)
    assert gate.recovery is RecoveryClass.COLLIDE
    assert f"0x{verifier:04x}" in gate.note
    out = tmp_path / "out.xls"
    assert HANDLER.bypass(path, out) == 1
    stripped = _stream(out, "Workbook")
    assert stripped[at : at + 4] == bytes(4)
    assert len(stripped) == len(workbook)
    assert HANDLER.gates(out) == []


def test_feat_of_another_shared_feature_type_is_not_a_range_password() -> None:
    # The real ISFPROTECTION record retyped as ISFFEC2 (ignored formula errors): same
    # FrtHeader and fixed fields, rgbFeat is then a 4-byte FeatFormulaErr2.
    workbook = bytearray(_stream(_corpus(_RANGE_FILES[0]), "Workbook"))
    (offset,) = [body for rt, body, _ in _records(bytes(workbook)) if rt == _RT_FEAT]
    struct.pack_into("<H", workbook, offset + 12, 0x0003)
    assert GateType.ALLOW_EDIT_RANGES not in {record.gate for record in O._xls_protection_records(bytes(workbook))}


def test_truncated_feat_record_is_unreadable() -> None:
    workbook = _stream(_corpus(_RANGE_FILES[0]), "Workbook")
    (located,) = [(body, size) for rt, body, size in _records(workbook) if rt == _RT_FEAT]
    body, size = located
    # Claim one more range than the record holds: wPassword would lie past its end.
    damaged = bytearray(workbook)
    struct.pack_into("<H", damaged, body + 12 + 7, 1 + (size - 12 - 15) // 8)
    with pytest.raises(UnreadableFileError, match="Feat record"):
        O._xls_protection_records(bytes(damaged))


# ==============================================================================
# Nothing is read from XOR-scrambled record bodies
# ==============================================================================


def test_xor_workbook_reports_no_gates_from_scrambled_bodies() -> None:
    path = _corpus("encrypted/xls-open-xor-2003.xls")
    raw = _stream(path, "Workbook")
    # Still obfuscated, the Password record reads as a non-zero "verifier".
    assert _record_values(raw, _RT_PASSWORD)[0] != bytes(2)
    gates = HANDLER.gates(path)
    assert [(gate.gate, gate.recovery) for gate in gates] == [(GateType.OPEN, RecoveryClass.DECODE)]


def test_gate_behind_xor_obfuscation_shows_the_real_verifier(tmp_path: Path) -> None:
    rel = "lab/o2003__excel10.xls"
    path = _corpus(rel)
    decoded = tmp_path / "decoded.xls"
    HANDLER.decrypt(path, decoded, _open_password(rel))
    (sharing,) = _record_values(_stream(decoded, "Workbook"), _RT_FILESHARING)
    real = struct.unpack_from("<H", sharing, 2)[0]
    (scrambled,) = _record_values(_stream(path, "Workbook"), _RT_FILESHARING)
    assert struct.unpack_from("<H", scrambled, 2)[0] != real
    (gate,) = _gates(path, GateType.MODIFY)
    assert f"0x{real:04x}" in gate.note
    # Bypass decodes, then strips what was behind the obfuscation.
    out = tmp_path / "out.xls"
    assert HANDLER.bypass(path, out) == 1
    assert HANDLER.gates(out) == []
    assert _record_values(_stream(out, "Workbook"), _RT_FILEPASS) == []


# ==============================================================================
# Every encrypted stream is decrypted
# ==============================================================================


def test_revision_log_is_decrypted(tmp_path: Path) -> None:
    rel = "lab/o2003__excel20.xls"
    path = _corpus(rel)
    out = tmp_path / "plain.xls"
    HANDLER.decrypt(path, out, _open_password(rel))
    log = _stream(out, "Revision Log")
    # RRTabId lists the three sheet ids 1, 2, 3; RRDInfo / FileLock / UsrExcl / RRDHead are never encrypted.
    assert _record_values(log, _RT_RRTABID) == [bytes.fromhex("010002000300")]
    assert _record_values(_stream(path, "Revision Log"), _RT_RRTABID) != [bytes.fromhex("010002000300")]
    assert [rt for rt, _, _ in _records(log)][-1] == _RT_EOF


@pytest.mark.parametrize(
    ("rel", "author", "application"),
    [
        ("encrypted/doc-open-csp-base-2003.doc", "Administrator", "Microsoft Office Word"),
        ("encrypted/doc-open-rc4capi-enhanced-56-props-on-2003.doc", "Administrator", "Microsoft Office Word"),
        ("encrypted/xls-open-rc4capi-strong-128-props-on-2003.xls", "Administrator", "Microsoft Excel"),
        ("lab/o2003__excel13.xls", "Administrator", "Microsoft Excel"),
    ],
)
def test_encrypted_properties_come_back_as_real_streams(tmp_path: Path, rel: str, author: str, application: str) -> None:
    path = _corpus(rel)
    assert "encryption" in _stream_names(path)
    assert "\x05SummaryInformation" not in _stream_names(path)
    out = tmp_path / ("plain" + path.suffix)
    HANDLER.decrypt(path, out, _open_password(rel))
    names = _stream_names(out)
    assert "encryption" not in names
    assert {"\x05SummaryInformation", "\x05DocumentSummaryInformation"} <= names
    # olefile parses both the rebuilt container and the property sets inside it.
    with olefile.OleFileIO(str(out)) as ole:
        meta = ole.get_metadata()
    assert meta.author == author.encode()
    assert meta.creating_application == application.encode()
    # Everything else survived the rebuild: same streams, same sizes, and the
    # streams the format never encrypts are byte-identical.
    replaced = {"encryption", "\x05SummaryInformation", "\x05DocumentSummaryInformation"}
    encrypted = {"WordDocument", "0Table", "1Table", "Data", "Workbook", "Revision Log"}
    assert names - replaced == _stream_names(path) - replaced
    for name in names - replaced:
        assert len(_stream(out, name)) == len(_stream(path, name))
        if name not in encrypted:
            assert _stream(out, name) == _stream(path, name)
    assert HANDLER.is_encrypted(out) is False
    assert _gates(out, GateType.OPEN) == []


def test_decrypt_without_encrypted_properties_keeps_the_container_layout(tmp_path: Path) -> None:
    rel = "encrypted/doc-open-rc4capi-enhanced-40-props-off-2003.doc"
    path = _corpus(rel)
    out = tmp_path / "plain.doc"
    HANDLER.decrypt(path, out, _open_password(rel))
    assert _stream_names(out) == _stream_names(path)
    assert out.stat().st_size == path.stat().st_size  # written in place, not rebuilt


def _encrypt_biff_stream(plain: bytes, block_key) -> bytes:
    """Encrypt a BIFF stream the way [MS-XLS] Section 2.2.10 describes.

    The keystream runs over every byte of the stream in 1024-byte blocks, but only
    record bodies are XORed with it; record headers stay in the clear.
    """
    keystream = b"".join(_rc4(block_key(block), bytes(1024)) for block in range(len(plain) // 1024 + 1))
    out = bytearray(plain)
    for _, offset, size in _records(plain):
        for index in range(offset, offset + size):
            out[index] ^= keystream[index]
    return bytes(out)


def test_pivot_cache_streams_are_decrypted(tmp_path: Path) -> None:
    # No encrypted sample with a PivotCache exists, so one is added to a real
    # RC4-encrypted workbook: a PIVOTCACHE stream (SXDB, SXDBEx, EOF) encrypted here,
    # independently, with the workbook's own key. The block counter restarts per stream.
    rel = "encrypted/xls-open-rc4-2003.xls"
    path = _corpus(rel)
    password = _open_password(rel)
    info = _rc4_open(rel)
    assert info is not None
    assert info.is_md5
    sxdb = struct.pack("<IHHHHHHHH", 3, 1, 0x0021, 0, 0, 0, 1, 1, 0xFFFF)
    sxdbex = struct.pack("<dI", 38000.5, 0)
    cache = struct.pack("<HH", 0x00C6, len(sxdb)) + sxdb + struct.pack("<HH", 0x0122, len(sxdbex)) + sxdbex + struct.pack("<HH", _RT_EOF, 0)
    encrypted = _encrypt_biff_stream(cache, lambda block: _md5_key(password, info.salt, block))
    assert encrypted != cache
    root = compound_file.read_tree(path)
    storage = compound_file.CompoundNode(name="_SX_DB_CUR")
    storage.put_stream("0001", encrypted)
    root.children.append(storage)
    with_cache = tmp_path / "with-cache.xls"
    compound_file.write_tree(root, with_cache)
    out = tmp_path / "plain.xls"
    HANDLER.decrypt(with_cache, out, password)
    assert _stream(out, ["_SX_DB_CUR", "0001"]) == cache
    assert HANDLER.is_encrypted(out) is False


def test_revision_log_of_an_xor_workbook_is_decoded(tmp_path: Path) -> None:
    # No XOR-obfuscated shared workbook exists in the corpus. The real, decrypted
    # Revision Log of excel20 is obfuscated here with Method 1 under the password of a
    # real XOR workbook and added to it. RRDInfo, FileLock, UsrExcl and RRDHead stay
    # in the clear, as [MS-XLS] Section 2.2.10 requires.
    shared = tmp_path / "shared.xls"
    HANDLER.decrypt(_corpus("lab/o2003__excel20.xls"), shared, _open_password("lab/o2003__excel20.xls"))
    log = _stream(shared, "Revision Log")
    rel = "encrypted/xor-encryption-abc.xls"
    array = xor.create_xor_array_method1(PASSWORDS[rel])
    obfuscated = bytearray(log)
    for rt, offset, size in _records(log):
        if rt not in (0x0196, 0x0195, 0x0194, 0x0138):
            obfuscated[offset : offset + size] = xor.xor_encode_method1(log[offset : offset + size], array, offset + size)
    assert bytes(obfuscated) != log
    root = compound_file.read_tree(_corpus(rel))
    root.put_stream("Revision Log", bytes(obfuscated))
    with_log = tmp_path / "with-log.xls"
    compound_file.write_tree(root, with_log)
    for password, name in ((PASSWORDS[rel], "keyed.xls"), ("", "keyless.xls")):
        out = tmp_path / name
        HANDLER.decrypt(with_log, out, password)
        assert _stream(out, "Revision Log") == log
    bypassed = tmp_path / "bypassed.xls"
    assert HANDLER.bypass(with_log, bypassed) == 2  # workbook and revision log
    assert _stream(bypassed, "Revision Log") == log


def _summary_descriptor(offset: int, size: int, block: int, name: str, *, is_stream: bool) -> bytes:
    """One EncryptedStreamDescriptor ([MS-OFFCRYPTO] Section 2.3.5.3)."""
    return struct.pack("<IIHBBI", offset, size, block, len(name), 1 if is_stream else 0, 0) + name.encode("utf-16-le") + b"\x00\x00"


def test_storage_inside_the_encrypted_summary_is_restored(tmp_path: Path) -> None:
    # Excel keeps embeddings in the encryption stream too, each storage saved as a
    # whole compound file ([MS-XLS] Section 2.2.10, [MS-OFFCRYPTO] Section 2.3.5.4). No
    # sample has one, so the encryption stream of a real workbook is rewritten here
    # per the spec's write steps: an embedding storage first (block 0), then the
    # file's own two property-set streams (blocks 1 and 2), each encrypted with the
    # workbook's key by the RC4 in this file.
    rel = "encrypted/xls-open-csp-base-2003.xls"
    path = _corpus(rel)
    password = _open_password(rel)
    info = _rc4_open(rel)
    assert info is not None

    def keyed(block: int, data: bytes) -> bytes:
        return _rc4(_capi_key(password, info.salt, info.key_bits, block), data)

    blob = _stream(path, "encryption")
    array_offset, array_size = struct.unpack("<II", keyed(0, blob[:8]))
    array = keyed(0, blob[array_offset : array_offset + array_size])
    assert struct.unpack_from("<I", array, 0)[0] == 2
    si_offset, si_size, si_block = struct.unpack_from("<IIH", array, 4)
    summary = keyed(si_block, blob[si_offset : si_offset + si_size])
    second = 4 + 16 + (len("\x05SummaryInformation") + 1) * 2
    dsi_offset, dsi_size, dsi_block = struct.unpack_from("<IIH", array, second)
    doc_summary = keyed(dsi_block, blob[dsi_offset : dsi_offset + dsi_size])

    embedding = compound_file.CompoundNode(name="Root Entry", clsid=bytes(range(16)))
    embedding.put_stream("\x01Ole", b"embedded object header")
    embedding.put_stream("Workbook", b"\x09\x08" + bytes(5000))
    parts = [("MBD00012345", False, compound_file.build_compound_file(embedding)), ("\x05SummaryInformation", True, summary), ("\x05DocumentSummaryInformation", True, doc_summary)]
    body = bytearray()
    descriptors = struct.pack("<I", len(parts))
    for block, (name, is_stream, data) in enumerate(parts):
        descriptors += _summary_descriptor(8 + len(body), len(data), block, name, is_stream=is_stream)
        body += keyed(block, data)
    packed = keyed(0, struct.pack("<II", 8 + len(body), len(descriptors))) + bytes(body) + keyed(0, descriptors)

    root = compound_file.read_tree(path)
    root.put_stream("encryption", packed)
    source = tmp_path / "with-embedding.xls"
    compound_file.write_tree(root, source)
    out = tmp_path / "plain.xls"
    HANDLER.decrypt(source, out, password)
    names = _stream_names(out)
    assert "encryption" not in names
    assert {"MBD00012345/\x01Ole", "MBD00012345/Workbook", "\x05SummaryInformation", "\x05DocumentSummaryInformation"} <= names
    assert _stream(out, ["MBD00012345", "\x01Ole"]) == b"embedded object header"
    assert _stream(out, ["MBD00012345", "Workbook"]) == b"\x09\x08" + bytes(5000)
    assert _stream(out, "\x05SummaryInformation") == summary
    with olefile.OleFileIO(str(out)) as ole:
        assert ole.get_type("MBD00012345") == olefile.STGTY_STORAGE
        assert ole.get_metadata().author == b"Administrator"
    assert HANDLER.is_encrypted(out) is False


def test_summary_stream_helpers_round_trip_on_a_real_stream() -> None:
    rel = "encrypted/xls-open-csp-base-2003.xls"
    info = _rc4_open(rel)
    assert info is not None
    blob = _stream(_corpus(rel), "encryption")
    password = _open_password(rel)
    plain = rc4legacy.decrypt_encrypted_summary(password, info.salt, info.key_bits, blob)
    assert len(plain) == len(blob)
    entries = rc4legacy.read_encrypted_summary(plain)
    assert [(entry.name, entry.is_stream) for entry in entries] == [("\x05SummaryInformation", True), ("\x05DocumentSummaryInformation", True)]
    # Independent check of the first stream: block 0 key, keystream restarting at offset 8.
    expected = _rc4(_capi_key(password, info.salt, info.key_bits, 0), blob[8 : 8 + len(entries[0].data)])
    assert entries[0].data == expected
    assert entries[0].data[:4] == b"\xfe\xff\x00\x00"  # property-set byte-order mark and version
    with pytest.raises(ValueError, match="descriptor array"):
        rc4legacy.read_encrypted_summary(blob)  # still encrypted: offsets are garbage


# ==============================================================================
# The gate behind the built-in default password
# ==============================================================================

_DEFAULT_PASSWORD_WORKBOOKS = [
    ("encrypted/xls-protect-workbook-structure-2003.xls", "structure"),
    ("encrypted/xls-protect-workbook-windows-2003.xls", "structure and windows"),
    ("encrypted/m-xls-workbook-2003.xls", "structure"),
    ("encrypted/p-xls-windows-2003.xls", "structure and windows"),
    ("lab/o2003__xls_workbook_2003.xls", "structure"),
]
_WORKBOOK_PROTECTION_PASSWORD = "Book1234_"


@pytest.mark.parametrize(("rel", "locked"), _DEFAULT_PASSWORD_WORKBOOKS)
def test_gate_behind_the_default_password_is_listed_and_stripped(tmp_path: Path, rel: str, locked: str) -> None:
    path = _corpus(rel)
    gates = HANDLER.gates(path)
    assert [(gate.gate, gate.recovery) for gate in gates] == [(GateType.OPEN, RecoveryClass.DEFAULT), (GateType.PROTECT_WORKBOOK, RecoveryClass.COLLIDE)]
    verifier = xor.password_verifier_method1(_WORKBOOK_PROTECTION_PASSWORD)
    assert f"workbook {locked} locked" in gates[1].note
    assert f"0x{verifier:04x}" in gates[1].note
    out = tmp_path / "out.xls"
    assert HANDLER.bypass(path, out) == 1
    assert HANDLER.is_encrypted(out) is False
    assert HANDLER.gates(out) == []
    workbook = _stream(out, "Workbook")
    assert _record_values(workbook, _RT_FILEPASS) == []
    globals_end = [index for index, (rt, _, _) in enumerate(_records(workbook)) if rt == _RT_EOF][0]
    in_globals = _records(workbook)[:globals_end]
    for rt in (_RT_PROTECT, _RT_WINPROTECT, _RT_PASSWORD):
        assert [workbook[offset : offset + size] for record, offset, size in in_globals if record == rt] == [bytes(2)]


def test_default_password_alone_is_still_removed(tmp_path: Path) -> None:
    path = _corpus("encrypted/xls-open-velvetsweatshop-2003.xls")
    assert [(gate.gate, gate.recovery) for gate in HANDLER.gates(path)] == [(GateType.OPEN, RecoveryClass.DEFAULT)]
    out = tmp_path / "out.xls"
    assert HANDLER.bypass(path, out) == 1
    assert HANDLER.is_encrypted(out) is False
    assert HANDLER.gates(out) == []


# ==============================================================================
# The lock is what the Protect records say, not "verifier != 0"
# ==============================================================================


def _sheet_records(workbook: bytes, rt: int) -> list[bytes]:
    """Bodies of ``rt`` records that lie outside the Globals substream."""
    records = _records(workbook)
    globals_end = [index for index, (record, _, _) in enumerate(records) if record == _RT_EOF][0]
    return [workbook[offset : offset + size] for record, offset, size in records[globals_end:] if record == rt]


@pytest.mark.parametrize("rel", ["lab/o2003_OFFICE11_1033_PROTTPLN.XLS", "lab/o2007_Office12_1033_PROTTPLV.XLS"])
def test_sheet_protected_without_a_password_is_seen_and_unlocked(tmp_path: Path, rel: str) -> None:
    path = _corpus(rel)
    workbook = _stream(path, "Workbook")
    assert _sheet_records(workbook, _RT_PROTECT) == [b"\x01\x00"]
    assert _sheet_records(workbook, _RT_PASSWORD) == []  # protected, but no password
    (gate,) = _gates(path, GateType.PROTECT_SHEET)
    assert gate.recovery is RecoveryClass.BYPASS
    assert "no password" in gate.note
    out = tmp_path / "out.xls"
    assert HANDLER.bypass(path, out) == 1
    assert _sheet_records(_stream(out, "Workbook"), _RT_PROTECT) == [bytes(2)]
    assert HANDLER.gates(out) == []


def test_bypass_clears_every_sheet_lock_record(tmp_path: Path) -> None:
    rel = "protected/xls-protect-sheet-2003.xls"
    path = _corpus(rel)
    workbook = _stream(path, "Workbook")
    verifier = xor.password_verifier_method1(PASSWORDS[rel])
    assert _sheet_records(workbook, _RT_PASSWORD) == [struct.pack("<H", verifier)]
    (gate,) = _gates(path, GateType.PROTECT_SHEET)
    assert gate.recovery is RecoveryClass.COLLIDE
    assert "contents, objects, scenarios" in gate.note
    assert f"0x{verifier:04x}" in gate.note
    out = tmp_path / "out.xls"
    assert HANDLER.bypass(path, out) == 1
    stripped = _stream(out, "Workbook")
    for rt in (_RT_PROTECT, _RT_OBJPROTECT, _RT_SCENPROTECT, _RT_PASSWORD):
        assert _sheet_records(workbook, rt)
        assert _sheet_records(stripped, rt) == [bytes(2)]
    assert HANDLER.gates(out) == []


def test_every_lock_of_a_fully_protected_workbook_is_listed_and_removed(tmp_path: Path) -> None:
    rel = "lab/o2003__excel20.xls"
    plain = tmp_path / "plain.xls"
    HANDLER.decrypt(_corpus(rel), plain, _open_password(rel))
    assert [gate.gate for gate in HANDLER.gates(plain)] == [GateType.PROTECT_WORKBOOK, GateType.SHARED_REVISIONS, GateType.MODIFY, GateType.PROTECT_SHEET]
    out = tmp_path / "out.xls"
    assert HANDLER.bypass(plain, out) == 1
    assert HANDLER.gates(out) == []


def test_write_reservation_strip_drops_the_writeprotect_record(tmp_path: Path) -> None:
    rel = "protected/xls-modify-2003.xls"
    path = _corpus(rel)
    workbook = _stream(path, "Workbook")
    verifier = xor.password_verifier_method1(PASSWORDS[rel])
    (sharing,) = _record_values(workbook, _RT_FILESHARING)
    assert struct.unpack_from("<H", sharing, 2)[0] == verifier
    assert len(_record_values(workbook, _RT_WRITEPROTECT)) == 1
    (gate,) = _gates(path, GateType.MODIFY)
    assert f"0x{verifier:04x}" in gate.note
    out = tmp_path / "out.xls"
    assert HANDLER.bypass(path, out) == 1
    stripped = _stream(out, "Workbook")
    assert _record_values(stripped, _RT_WRITEPROTECT) == []
    (sharing_after,) = _record_values(stripped, _RT_FILESHARING)
    assert sharing_after[:2] == sharing[:2]  # fReadOnlyRec is kept
    assert sharing_after[2:] == bytes(len(sharing) - 2)  # wResPass = 0, then iNoResPass = 0
    assert len(stripped) == len(workbook)
    assert HANDLER.gates(out) == []


def test_verifier_left_without_its_lock_flag_is_not_a_gate() -> None:
    # A real protected workbook with only the Protect flags switched off: the Password
    # records still hold verifiers, but nothing is locked any more.
    rel = "encrypted/xls-composite-open-modify-sheet-workbook-2003.xls"
    info = _rc4_open(rel)
    assert info is not None
    plain = bytearray(O._decrypt_xls_workbook(_open_password(rel), info, _stream(_corpus(rel), "Workbook")))
    assert {record.gate for record in O._xls_protection_records(bytes(plain))} >= {GateType.PROTECT_WORKBOOK, GateType.PROTECT_SHEET}
    for rt, offset, size in _records(bytes(plain)):
        if rt == _RT_PROTECT:
            plain[offset : offset + size] = bytes(size)
    left = {record.gate for record in O._xls_protection_records(bytes(plain))}
    assert GateType.PROTECT_WORKBOOK not in left
    assert GateType.PROTECT_SHEET not in left
    assert any(body != bytes(2) for body in _record_values(bytes(plain), _RT_PASSWORD))


# ==============================================================================
# Pre-97 encryption is named, not silently ignored
# ==============================================================================


def _excel95_obfuscated(tmp_path: Path, password: str) -> Path:
    """A real Excel 5.0/95 workbook, XOR-obfuscated here per the BIFF5 FilePass layout.

    FilePass is inserted after the Globals BOF with the Excel 5.0/95 body -- XorKey
    and verifier only, no wEncryptionType -- the sheet offsets in BoundSheet are
    moved up by the eight inserted bytes, and every record body is obfuscated with
    Method 1 except BOF, FilePass and the BoundSheet offset.
    """
    source = _corpus("lab/o2003_Templates_excel.xls")
    book = _stream(source, "Book")
    assert struct.unpack_from("<H", book, 4)[0] == 0x0500  # BOF.vers: BIFF5/7
    filepass = struct.pack("<HHHH", _RT_FILEPASS, 4, xor.create_xor_key_method1(password), xor.password_verifier_method1(password))
    first_end = 4 + struct.unpack_from("<H", book, 2)[0]
    grown = bytearray(book[:first_end] + filepass + book[first_end:])
    array = xor.create_xor_array_method1(password)
    for rt, offset, size in _records(bytes(grown)):
        if rt in (_RT_BOF, _RT_FILEPASS):
            continue
        clear = 0
        if rt == _RT_BOUNDSHEET:
            struct.pack_into("<I", grown, offset, struct.unpack_from("<I", grown, offset)[0] + len(filepass))
            clear = 4
        grown[offset + clear : offset + size] = xor.xor_encode_method1(bytes(grown[offset + clear : offset + size]), array, offset + size + clear)
    root = compound_file.read_tree(source)
    root.put_stream("Book", bytes(grown))
    out = tmp_path / "excel95-xor.xls"
    compound_file.write_tree(root, out)
    return out


def test_excel95_filepass_is_an_explicit_unsupported_open_gate(tmp_path: Path) -> None:
    path = _excel95_obfuscated(tmp_path, "abc")
    gates = HANDLER.gates(path)
    assert [gate.gate for gate in gates] == [GateType.OPEN]  # and nothing read from scrambled bodies
    assert gates[0].recovery is RecoveryClass.CRACK
    assert "does not handle" in gates[0].note
    assert "Excel 5.0/95" in gates[0].note
    assert f"0x{xor.create_xor_key_method1('abc'):04x}" in gates[0].note
    assert HANDLER.extract(path) == []
    with pytest.raises(NotImplementedError, match=r"Excel 5\.0/95"):
        HANDLER.decrypt(path, tmp_path / "plain.xls", "abc")
    with pytest.raises(NotImplementedError, match=r"Excel 5\.0/95"):
        HANDLER.bypass(path, tmp_path / "bypassed.xls")
    assert not (tmp_path / "bypassed.xls").exists()


def test_plain_excel95_workbook_is_still_read() -> None:
    path = _corpus("lab/o2003_Templates_excel.xls")
    assert HANDLER.is_encrypted(path) is False
    assert HANDLER.gates(path) == []


def _word6_with_flags(tmp_path: Path, set_bits: int) -> Path:
    """The real Word 6.0/95 template with extra FibBase flag bits set."""
    source = _corpus("lab/o2003_Templates_winword.doc")
    word_document = bytearray(_stream(source, "WordDocument"))
    assert struct.unpack_from("<H", word_document, 0)[0] == 0xA5DC
    struct.pack_into("<H", word_document, 10, struct.unpack_from("<H", word_document, 10)[0] | set_bits)
    out = tmp_path / "word6.doc"
    shutil.copyfile(source, out)
    with olefile.OleFileIO(str(out), write_mode=True) as ole:
        ole.write_stream("WordDocument", bytes(word_document))
    return out


def test_encrypted_word6_document_is_an_explicit_unsupported_open_gate(tmp_path: Path) -> None:
    path = _word6_with_flags(tmp_path, 0x0100)  # fEncrypted
    gates = HANDLER.gates(path)
    assert [gate.gate for gate in gates] == [GateType.OPEN]
    assert gates[0].recovery is RecoveryClass.CRACK
    assert "does not handle" in gates[0].note
    assert "Word 6.0/95" in gates[0].note
    with pytest.raises(NotImplementedError, match=r"Word 6\.0/95"):
        HANDLER.decrypt(path, tmp_path / "plain.doc", "abc")
    with pytest.raises(NotImplementedError):
        HANDLER.bypass(path, tmp_path / "bypassed.doc")


def test_plain_word6_document_reports_its_dopbase_state(tmp_path: Path) -> None:
    source = _corpus("lab/o2003_Templates_winword.doc")
    assert HANDLER.gates(source) == []
    out = tmp_path / "out.doc"
    assert HANDLER.bypass(source, out) == 0
    assert out.read_bytes() == source.read_bytes()
    # Its 84-byte Dop sits in the WordDocument stream at FIB pair 31 (offset 0x150).
    word_document = bytearray(_stream(source, "WordDocument"))
    fc_dop, lcb_dop = struct.unpack_from("<II", word_document, 0x150)
    assert lcb_dop == 84
    struct.pack_into("<I", word_document, fc_dop + 4, struct.unpack_from("<I", word_document, fc_dop + 4)[0] | (1 << 25))
    protected = tmp_path / "protected.doc"
    shutil.copyfile(source, protected)
    with olefile.OleFileIO(str(protected), write_mode=True) as ole:
        ole.write_stream("WordDocument", bytes(word_document))
    (gate,) = HANDLER.gates(protected)
    assert gate.gate is GateType.RESTRICT_EDIT
    assert "forms" in gate.note
    assert "not handled" in gate.note
    with pytest.raises(NotImplementedError, match=r"Word 6\.0/95"):
        HANDLER.bypass(protected, tmp_path / "bypassed.doc")


# ==============================================================================
# XOR passwords: 15-byte truncation and the two reductions
# ==============================================================================


def test_word_low_byte_reduction_follows_the_spec() -> None:
    # [MS-OFFCRYPTO] Section 2.3.7.4: low byte of each code unit, or the high byte when the low byte is zero.
    assert xor.reduce_password_low_byte("пароль") == b"?0@>;L"
    assert xor.reduce_password_low_byte("Āb") == b"\x01b"
    assert xor.password_verifier_method2(xor.reduce_password_low_byte("пароль")) == 0x086EDB73
    assert xor.reduce_password_low_byte("x" * 20) == b"x" * 15


def test_word_candidates_cover_both_approaches() -> None:
    candidates = xor.word_password_candidates("пароль")
    assert candidates[0] == b"?0@>;L"  # the approach writers must use comes first
    assert "пароль".encode("cp1251") in candidates  # ANSI conversion on a Cyrillic system
    assert b"??????" in candidates  # ANSI conversion on a Western system
    assert O._doc_xor_match("пароль", 0x086EDB73) == b"?0@>;L"
    assert O._doc_xor_match("пароль", xor.password_verifier_method2("пароль".encode("cp1251"))) == "пароль".encode("cp1251")
    assert O._doc_xor_match("пароль", 0x12345678) is None


def test_excel_candidates_use_ansi_code_pages_only() -> None:
    candidates = xor.excel_password_candidates("пароль")
    assert "пароль".encode("cp1251") in candidates
    assert b"?0@>;L" not in candidates
    assert all(len(candidate) <= 15 for candidate in xor.excel_password_candidates("я" * 40))
    assert xor.excel_password_candidates("abc") == (b"abc",)


def test_verifier_functions_take_reduced_bytes_and_plain_text_alike() -> None:
    assert xor.password_verifier_method1(b"abc") == xor.password_verifier_method1("abc") == 0xCC1A
    assert xor.create_xor_key_method1(b"abc") == 0x514A
    assert xor.create_xor_array_method1(b"abc") == xor.create_xor_array_method1("abc")


def test_password_longer_than_fifteen_characters_opens_an_xor_workbook(tmp_path: Path) -> None:
    rel = "encrypted/xor_password_123456789012345.xls"
    path = _corpus(rel)
    password = PASSWORDS[rel]
    assert len(password) == 15
    plain = tmp_path / "plain.xls"
    HANDLER.decrypt(path, plain, password)
    longer = tmp_path / "longer.xls"
    HANDLER.decrypt(path, longer, password + "-and-more")  # Excel keeps 15 bytes
    assert _stream(longer, "Workbook") == _stream(plain, "Workbook")
    with pytest.raises(WrongPasswordError):
        HANDLER.decrypt(path, tmp_path / "wrong.xls", "X" + password)


def test_password_longer_than_fifteen_characters_opens_an_xor_document(tmp_path: Path) -> None:
    # A real XOR-obfuscated document re-keyed here to a 15-character password, using
    # Method 2 (the transform is its own inverse) on WordDocument beyond byte 68 and on the Table stream.
    rel = "encrypted/doc-open-xor-2003.doc"
    path = _corpus(rel)
    plain = tmp_path / "plain.doc"
    HANDLER.decrypt(path, plain, _open_password(rel))
    password = "fifteen-chars-x"
    assert len(password) == 15
    array = xor.create_xor_array_method1(password)
    word_document = bytearray(_stream(path, "WordDocument")[:68] + xor.xor_transform_method2(_stream(plain, "WordDocument")[68:], array, 68))
    struct.pack_into("<I", word_document, 14, xor.password_verifier_method2(password))
    table_name = "1Table" if word_document[11] & 0x02 else "0Table"
    rekeyed = tmp_path / "rekeyed.doc"
    shutil.copyfile(path, rekeyed)
    with olefile.OleFileIO(str(rekeyed), write_mode=True) as ole:
        ole.write_stream("WordDocument", bytes(word_document))
        ole.write_stream(table_name, xor.xor_transform_method2(_stream(plain, table_name), array, 0))
    out = tmp_path / "out.doc"
    HANDLER.decrypt(rekeyed, out, password + "-and-more")
    assert _stream(out, "WordDocument") == _stream(plain, "WordDocument")
    assert _stream(out, table_name) == _stream(plain, table_name)
    with pytest.raises(WrongPasswordError):
        HANDLER.decrypt(rekeyed, tmp_path / "wrong.doc", "not-the-password")


# ==============================================================================
# Read-only recommended is not a modify password
# ==============================================================================


def test_read_only_recommended_alone_is_not_a_modify_gate(tmp_path: Path) -> None:
    seed = _corpus("lab/o2003__clean_seed.doc")
    word_document = bytearray(_stream(seed, "WordDocument"))
    flags = struct.unpack_from("<H", word_document, 10)[0]
    assert flags & 0x0C00 == 0
    struct.pack_into("<H", word_document, 10, flags | 0x0400)  # fReadOnlyRecommended
    recommended = tmp_path / "recommended.doc"
    shutil.copyfile(seed, recommended)
    with olefile.OleFileIO(str(recommended), write_mode=True) as ole:
        ole.write_stream("WordDocument", bytes(word_document))
    assert HANDLER.gates(recommended) == []
    out = tmp_path / "out.doc"
    assert HANDLER.bypass(recommended, out) == 0
    assert out.read_bytes() == recommended.read_bytes()


def test_write_reservation_is_still_read_and_cleared(tmp_path: Path) -> None:
    rel = "protected/doc-modify-2003.doc"
    path = _corpus(rel)
    (gate,) = HANDLER.gates(path)
    assert gate.gate is GateType.MODIFY
    assert repr(PASSWORDS[rel]) in gate.note
    out = tmp_path / "out.doc"
    assert HANDLER.bypass(path, out) == 1
    assert struct.unpack_from("<H", _stream(out, "WordDocument"), 10)[0] & 0x0800 == 0
    assert HANDLER.gates(out) == []


def test_excel_read_only_recommended_alone_is_not_a_modify_gate() -> None:
    # FileSharing with fReadOnlyRec = 1 and no write-reservation password: wResPass = 0
    # and iNoResPass = 0 ([MS-XLS] Section 2.4.118), and no WriteProtect record.
    workbook = bytearray(_stream(_corpus("protected/xls-modify-2003.xls"), "Workbook"))
    for rt, offset, size in _records(bytes(workbook)):
        if rt == _RT_WRITEPROTECT:
            struct.pack_into("<H", workbook, offset - 4, 0)
        if rt == _RT_FILESHARING:
            workbook[offset : offset + size] = struct.pack("<H", 1) + bytes(size - 2)
    assert O._xls_protection_records(bytes(workbook)) == []


# ==============================================================================
# Error contract -- unreadable is not "no protection", and bypass says what it cannot remove
# ==============================================================================


def _with_stream(tmp_path: Path, rel: str, name: str, data: bytes) -> Path:
    root = compound_file.read_tree(_corpus(rel))
    root.put_stream(name, data)
    out = tmp_path / ("damaged" + Path(rel).suffix)
    compound_file.write_tree(root, out)
    return out


def test_truncated_workbook_stream_is_unreadable_not_clean(tmp_path: Path) -> None:
    rel = "protected/xls-protect-sheet-2003.xls"
    workbook = _stream(_corpus(rel), "Workbook")
    cut = _records(workbook)[40][1] + 1  # one byte into the body of record 40
    path = _with_stream(tmp_path, rel, "Workbook", workbook[:cut])
    for call in (HANDLER.gates, HANDLER.is_encrypted, HANDLER.extract):
        with pytest.raises(UnreadableFileError, match="BIFF record"):
            call(path)
    with pytest.raises(UnreadableFileError):
        HANDLER.bypass(path, tmp_path / "out.xls")
    assert not (tmp_path / "out.xls").exists()


def test_stream_whose_sector_chain_ends_early_is_unreadable(tmp_path: Path) -> None:
    # The FAT chain of the Workbook stream is cut after its second sector. olefile
    # then returns 1024 bytes for a stream declared as 890436 without complaining.
    source = _corpus("lab/o2007_AutoIt3_Examples_Helpfile_Extras_Excel3.xls")
    data = bytearray(source.read_bytes())
    with olefile.OleFileIO(str(source)) as ole:
        entry = ole.root.kids_dict["workbook"]
        start, declared = entry.isectStart, entry.size
    first_fat_sector = struct.unpack_from("<I", data, 76)[0]  # header DIFAT[0]
    fat = 512 * (first_fat_sector + 1)
    assert start < 128  # the chain start is described by the first FAT sector
    second = struct.unpack_from("<I", data, fat + 4 * start)[0]
    struct.pack_into("<I", data, fat + 4 * second, 0xFFFFFFFE)  # ENDOFCHAIN
    damaged = tmp_path / "cut.xls"
    damaged.write_bytes(bytes(data))
    with olefile.OleFileIO(str(damaged)) as ole:
        assert len(ole.openstream("Workbook").read()) == 1024 < declared
    for call in (HANDLER.gates, HANDLER.is_encrypted, HANDLER.extract):
        with pytest.raises(UnreadableFileError, match="truncated"):
            call(damaged)


def test_workbook_without_a_bof_is_unreadable(tmp_path: Path) -> None:
    rel = "encrypted/xls-open-rc4-2003.xls"
    workbook = _stream(_corpus(rel), "Workbook")
    path = _with_stream(tmp_path, rel, "Workbook", workbook[20:])  # starts at the FilePass record
    with pytest.raises(UnreadableFileError, match="BOF"):
        HANDLER.gates(path)


def test_unknown_fib_is_unreadable_not_clean(tmp_path: Path) -> None:
    rel = "protected/doc-restrict-forms-2013.doc"
    word_document = bytearray(_stream(_corpus(rel), "WordDocument"))
    word_document[0:2] = b"\x00\x00"
    path = _with_stream(tmp_path, rel, "WordDocument", bytes(word_document))
    for call in (HANDLER.gates, HANDLER.is_encrypted, HANDLER.extract):
        with pytest.raises(UnreadableFileError, match="FIB"):
            call(path)


def test_dop_outside_the_table_stream_is_unreadable(tmp_path: Path) -> None:
    rel = "protected/doc-restrict-forms-2013.doc"
    _, _, table_name = _dop(_corpus(rel))
    path = _with_stream(tmp_path, rel, table_name, _stream(_corpus(rel), table_name)[:1000])
    with pytest.raises(UnreadableFileError, match="Dop"):
        HANDLER.gates(path)


def test_encrypted_document_with_a_damaged_header_is_unreadable(tmp_path: Path) -> None:
    rel = "encrypted/doc-open-rc4-2003.doc"
    word_document = _stream(_corpus(rel), "WordDocument")
    table_name = "1Table" if word_document[11] & 0x02 else "0Table"
    table = bytearray(_stream(_corpus(rel), table_name))
    table[0:4] = b"\x09\x00\x09\x00"  # not a version any RC4 scheme uses
    path = _with_stream(tmp_path, rel, table_name, bytes(table))
    for call in (HANDLER.gates, HANDLER.extract):
        with pytest.raises(UnreadableFileError, match="encryption header"):
            call(path)
    with pytest.raises(UnreadableFileError, match="encryption header"):
        HANDLER.decrypt(path, tmp_path / "plain.doc", _open_password(rel))
    assert HANDLER.is_encrypted(path) is True  # FibBase.fEncrypted alone answers this


@pytest.mark.parametrize("rel", ["encrypted/rc4cryptoapi_password.doc", "encrypted/doc-open-xor-2003.doc", "encrypted/rc4cryptoapi_password.xls", "encrypted/password.xls"])
def test_bypass_names_the_open_password_it_cannot_remove(tmp_path: Path, rel: str) -> None:
    path = _corpus(rel)
    before = path.read_bytes()
    out = tmp_path / "out.bin"
    with pytest.raises(NotImplementedError, match="password to open"):
        HANDLER.bypass(path, out)
    assert not out.exists()
    assert path.read_bytes() == before


def test_wrong_password_is_reported_as_such(tmp_path: Path) -> None:
    for rel in ("encrypted/rc4cryptoapi_password.doc", "encrypted/xor-encryption-abc.xls", "encrypted/doc-open-xor-2003.doc"):
        with pytest.raises(WrongPasswordError):
            HANDLER.decrypt(_corpus(rel), tmp_path / "out.bin", "definitely-wrong")


def test_xor_workbook_decodes_without_a_password(tmp_path: Path) -> None:
    # The scramble is keyless: with no password supplied the array is rebuilt from the file.
    rel = "encrypted/xor-encryption-abc.xls"
    keyless, keyed = tmp_path / "keyless.xls", tmp_path / "keyed.xls"
    HANDLER.decrypt(_corpus(rel), keyless, "")
    HANDLER.decrypt(_corpus(rel), keyed, PASSWORDS[rel])
    assert _stream(keyless, "Workbook") == _stream(keyed, "Workbook")


# ==============================================================================
# The compound-file writer used to restore the property streams
# ==============================================================================


@pytest.mark.parametrize("rel", ["lab/o2003__clean_seed.doc", "protected/47034.xls", "lab/o2007_AutoIt3_Examples_Helpfile_Extras_Excel3.xls", "encrypted/doc-open-csp-base-2003.doc"])
def test_rebuilt_compound_file_reads_back_identically(tmp_path: Path, rel: str) -> None:
    source = _corpus(rel)
    rebuilt = tmp_path / "rebuilt.bin"
    compound_file.write_tree(compound_file.read_tree(source), rebuilt)
    with olefile.OleFileIO(str(source)) as old, olefile.OleFileIO(str(rebuilt)) as new:
        assert sorted(new.listdir(storages=True)) == sorted(old.listdir(storages=True))
        for entry in old.listdir():
            assert new.openstream(entry).read() == old.openstream(entry).read()
        for entry in old.listdir(streams=False, storages=True):
            assert new.getclsid(entry) == old.getclsid(entry)
        assert new.root.clsid == old.root.clsid


def test_compound_file_writer_handles_large_and_nested_content() -> None:
    # More than 109 FAT sectors (about 7 MB) forces a DIFAT chain; small streams go to the mini stream.
    root = compound_file.CompoundNode(name="Root Entry")
    big = bytes(range(256)) * 32_000  # 8 MB
    root.put_stream("Big", big)
    root.put_stream("Empty", b"")
    inner = compound_file.CompoundNode(name="Inner")
    for index in range(40):
        inner.put_stream(f"s{index:02d}", bytes([index]) * (index * 211))
    deep = compound_file.CompoundNode(name="Deep")
    deep.put_stream("\x05Named", b"x" * 4096)
    inner.children.append(deep)
    root.children.append(inner)
    blob = compound_file.build_compound_file(root)
    with olefile.OleFileIO(blob) as ole:
        assert ole.num_difat_sectors >= 1
        assert ole.openstream("Big").read() == big
        assert ole.get_size("Empty") == 0
        for index in range(40):
            assert ole.openstream(["Inner", f"s{index:02d}"]).read() == bytes([index]) * (index * 211)
        assert ole.openstream(["Inner", "Deep", "\x05Named"]).read() == b"x" * 4096
    # A tree read back from the file serialises to a file with the same content.
    with olefile.OleFileIO(compound_file.build_compound_file(compound_file.read_tree(blob))) as ole:
        assert ole.openstream("Big").read() == big
        assert ole.openstream(["Inner", "Deep", "\x05Named"]).read() == b"x" * 4096
        assert len(ole.listdir()) == 43


def test_compound_file_writer_rejects_an_overlong_name() -> None:
    root = compound_file.CompoundNode(name="Root Entry")
    root.put_stream("n" * 32, b"data")
    with pytest.raises(ValueError, match="31 UTF-16 code units"):
        compound_file.build_compound_file(root)
