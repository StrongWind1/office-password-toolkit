"""Access Jet/ACE handler tests on engine-written databases.

Each test opens a real ``.mdb`` / ``.accdb`` from ``tests/corpus/``; passwords
are the ones the samples were created with. A page-0-only file is not a
database, so nothing here is built from a bare header. The catalog-driven parts
of the handler (VBA project, linked tables, page encoding, Money files) are
covered in ``test_access_structure.py``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from office_password_toolkit.crypto import ecma376, jet
from office_password_toolkit.errors import UnreadableFileError, WrongPasswordError
from office_password_toolkit.formats import access
from office_password_toolkit.formats.access import (
    ENCODING_KEY_SIZE,
    HEADER_PAGE_SIZE,
    OFFSET_ENCODING_KEY,
    AccessHandler,
    _ACE2007_BLOB_OFFSET,
    _ACE2007_ENC_OFFSET,
    _DEFAULT_ENCODING_KEY,
)
from office_password_toolkit.models import GateType, HashScheme, RecoveryClass

CORPUS = Path(__file__).parent / "corpus"
LAB = CORPUS / "lab"

JET3_PW = LAB / "o2003__mdb-jet3-v30-pw.mdb"  # Access 97 format, password "Jet3Pass_"
JET3_PLAIN = LAB / "o2003__mdb-jet3-v30-plain.mdb"
JET4_PW = LAB / "o2003__mdb-jet4-default-pw.mdb"  # Access 2000 format, password "DbOpen1234_"
JET4_PLAIN = LAB / "o2003__mdb-jet4-default-plain.mdb"
ACE_RC4 = LAB / "o12.0__accdb-pw.accdb"  # Access 2007, RC4 CryptoAPI
ACE_AGILE_2010 = LAB / "o2010__accdb_encrypted.accdb"  # Access 2010, agile SHA-1 / AES-128
ACE_AGILE_2013 = LAB / "o2016__accdb_encrypted.accdb"  # Access 2016, agile SHA-512 / AES-256
ACE_PLAIN = LAB / "o12.0__accdb-plain.accdb"
ACE_PASSWORD = "DbOpen1234_"


def _open_gates(path: Path) -> list:
    return [g for g in AccessHandler().gates(path) if g.gate is GateType.OPEN]


def _catalog_names(data: bytes) -> set[str]:
    ace = data[4:19] == access.ACE_ENGINE_SIGNATURE
    reader = jet.JetFile(data, jet.layout_for(data[jet.VERSION_OFFSET]), key=0 if ace else None)
    return {entry.name for entry in reader.catalog()}


# --- Jet .mdb DECODE ------------------------------------------------------


@pytest.mark.parametrize(("path", "password", "era"), [(JET3_PW, "Jet3Pass_", "Jet 3"), (JET4_PW, "DbOpen1234_", "Jet 4")])
def test_jet_decode_recovers_the_password(path: Path, password: str, era: str) -> None:
    handler = AccessHandler()
    decode = access.decode_jet_password(access.read_header(path))
    assert decode.recovered == password
    (gate,) = _open_gates(path)
    assert gate.recovery is RecoveryClass.DECODE
    assert era in gate.where
    assert password not in gate.note  # the note describes the method, not the secret
    assert handler.is_encrypted(path) is False  # stored in the header, not real crypto
    assert handler.extract(path) == []


@pytest.mark.parametrize("path", [JET3_PLAIN, JET4_PLAIN])
def test_jet_empty_password_has_no_open_gate(path: Path) -> None:
    assert access.decode_jet_password(access.read_header(path)).recovered == ""
    assert _open_gates(path) == []


@pytest.mark.parametrize(("path", "password"), [(JET3_PW, "Jet3Pass_"), (JET4_PW, "DbOpen1234_")])
def test_jet_decrypt_checks_the_password_and_clears_it(path: Path, password: str, tmp_path: Path) -> None:
    original = path.read_bytes()
    page_size = jet.layout_for(original[jet.VERSION_OFFSET]).page_size
    out = tmp_path / "out.mdb"
    AccessHandler().decrypt(path, out, password)
    data = out.read_bytes()
    assert data[page_size:] == original[page_size:]  # the body was never encrypted
    assert access.decode_jet_password(access.read_header(out)).recovered == ""
    assert path.read_bytes() == original  # THE ONE RULE: input untouched
    with pytest.raises(WrongPasswordError, match="does not match"):
        AccessHandler().decrypt(path, tmp_path / "bad.mdb", "wrong")
    assert not (tmp_path / "bad.mdb").exists()


def test_jet_bypass_removes_the_header_password(tmp_path: Path) -> None:
    out = tmp_path / "out.mdb"
    assert AccessHandler().bypass(JET4_PW, out) == 1
    assert _open_gates(out) == []
    assert _catalog_names(out.read_bytes()) == _catalog_names(JET4_PW.read_bytes())


def test_jet_bypass_copies_an_unprotected_database(tmp_path: Path) -> None:
    out = tmp_path / "out.mdb"
    assert AccessHandler().bypass(JET4_PLAIN, out) == 0
    assert out.read_bytes() == JET4_PLAIN.read_bytes()


# --- ACE .accdb open-password encryption ----------------------------------


def test_ace_agile_extract_emits_2013_line() -> None:
    handler = AccessHandler()
    assert handler.is_encrypted(ACE_AGILE_2013) is True
    (gate,) = _open_gates(ACE_AGILE_2013)
    assert gate.recovery is RecoveryClass.CRACK
    assert (gate.scheme, gate.hashcat_mode) == (HashScheme.OFFICE_2013, 9600)
    (extracted,) = [h for h in handler.extract(ACE_AGILE_2013) if h.gate is GateType.OPEN]
    assert extracted.hashcat_mode == 9600
    # The line is the one ecma376 emits for the structure stored at 0x299, and that structure verifies the password.
    page = ACE_AGILE_2013.read_bytes()[:HEADER_PAGE_SIZE]
    length = int.from_bytes(page[_ACE2007_ENC_OFFSET:_ACE2007_BLOB_OFFSET], "little")
    info = ecma376.parse_encryption_info(page[_ACE2007_BLOB_OFFSET : _ACE2007_BLOB_OFFSET + length])
    assert extracted.value == ecma376.office_hash_line(info)
    assert extracted.value.startswith("$office$*2013*100000*256*16*")
    assert ecma376.verify_password(info, ACE_PASSWORD)


def test_ace_agile_2010_is_labelled_9500() -> None:
    (gate,) = _open_gates(ACE_AGILE_2010)
    assert (gate.scheme, gate.hashcat_mode) == (HashScheme.OFFICE_2010, 9500)
    (extracted,) = AccessHandler().extract(ACE_AGILE_2010)
    assert (extracted.scheme, extracted.hashcat_mode) == (HashScheme.OFFICE_2010, 9500)
    assert extracted.value.startswith("$office$*2010*100000*128*16*")


@pytest.mark.parametrize("path", [ACE_AGILE_2013, ACE_AGILE_2010, ACE_RC4])
def test_ace_decrypt_gives_a_readable_database(path: Path, tmp_path: Path) -> None:
    original = path.read_bytes()
    out = tmp_path / "out.accdb"
    AccessHandler().decrypt(path, out, ACE_PASSWORD)
    result = out.read_bytes()
    # Page 0 has its encryption metadata cleared; the data pages come back as plaintext.
    assert result[OFFSET_ENCODING_KEY : OFFSET_ENCODING_KEY + ENCODING_KEY_SIZE] == _DEFAULT_ENCODING_KEY
    assert result[_ACE2007_ENC_OFFSET:_ACE2007_BLOB_OFFSET] == b"\x00\x00"
    assert len(result) == len(original)
    assert {"MSysObjects", "MSysACEs", "MSysAccessStorage"} <= _catalog_names(result)
    assert AccessHandler().is_encrypted(out) is False
    assert path.read_bytes() == original  # THE ONE RULE: input untouched


@pytest.mark.parametrize("path", [ACE_AGILE_2013, ACE_RC4])
def test_ace_decrypt_wrong_password_raises_and_writes_nothing(path: Path, tmp_path: Path) -> None:
    out = tmp_path / "out.accdb"
    with pytest.raises(WrongPasswordError, match="verifier check failed"):
        AccessHandler().decrypt(path, out, "not-the-password")
    assert not out.exists()  # honest failure: no corrupt output left behind


def test_ace_encoding_key_without_encryption_info_is_unreadable(tmp_path: Path) -> None:
    data = bytearray(ACE_RC4.read_bytes())
    data[_ACE2007_ENC_OFFSET:_ACE2007_BLOB_OFFSET] = b"\x00\x00"  # drop the structure, keep the encoding key
    path = tmp_path / "ace2007.accdb"
    path.write_bytes(bytes(data))
    with pytest.raises(UnreadableFileError, match="no usable encryption structure"):
        AccessHandler().decrypt(path, tmp_path / "out", "pw")


# --- ACE detection: gates() and is_encrypted() must agree -------------------


@pytest.mark.parametrize("name", ["o12.0__accdb-plain.accdb", "o2010__accdb_plain.accdb", "o19.0__accdb-empty-v06.accdb"])
def test_ace_unprotected_has_no_open_gate(name: str) -> None:
    handler = AccessHandler()
    assert handler.is_encrypted(LAB / name) is False
    assert _open_gates(LAB / name) == []


def test_ace_default_encoding_key_is_not_encrypted() -> None:
    # An unprotected .accdb stores the header-mask bytes (fb8abc4e) at 0x3E, which unmask to an all-zero key.
    page = ACE_PLAIN.read_bytes()[:HEADER_PAGE_SIZE]
    assert page[OFFSET_ENCODING_KEY : OFFSET_ENCODING_KEY + ENCODING_KEY_SIZE] == _DEFAULT_ENCODING_KEY
    assert access._encoding_key_set(page) is False
    assert access._encoding_key_set(ACE_RC4.read_bytes()[:HEADER_PAGE_SIZE]) is True


def test_ace_bypass_of_an_encrypted_database_raises(tmp_path: Path) -> None:
    with pytest.raises(NotImplementedError, match="decrypt the database first"):
        AccessHandler().bypass(ACE_RC4, tmp_path / "out.accdb")
    assert not (tmp_path / "out.accdb").exists()


# --- Non-Access input degrades cleanly ------------------------------------


def test_non_access_file_returns_empty(tmp_path: Path) -> None:
    path = tmp_path / "notadb.bin"
    path.write_bytes(b"PK\x03\x04this is not a jet database at all")
    handler = AccessHandler()
    assert handler.is_encrypted(path) is False
    assert handler.gates(path) == []
    assert handler.extract(path) == []
    with pytest.raises(ValueError, match="not a recognised Access"):
        handler.decrypt(path, tmp_path / "out", "pw")
