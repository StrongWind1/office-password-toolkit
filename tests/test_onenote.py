"""OneNote handler tests.

Every store here is a real revision store. The agile paths run on the corpus's
password-protected sections (``encrypted/onenote-section-pw-*.one``, password
``Open1234_``). The corpus has no section encrypted with the ECMA-376 standard or
the RC4 CryptoAPI scheme, so those two routes use a real protected section whose
key data is replaced by a real [MS-OFFCRYPTO] ``EncryptionInfo`` lifted out of
the encrypted OLE/OOXML corpus:

* standard SHA-1/AES (``ecma376standard_password.docx``) -> ``$office$*2007`` (9400),
* RC4 CryptoAPI SHA-1 (``rc4cryptoapi_password.doc``) -> ``$oldoffice$4`` (9800).

The replacement keeps the store valid: the descriptor is framed exactly as OneNote
frames it ([MS-ONESTORE] Section 2.5.19) and every ``ObjectDataEncryptionKeyV2FNDX``
node is pointed at it. The section's pages are still encrypted under the original
key, which hash extraction and password verification never look at.

The builders and the independent store reader come from
``tests/test_pst_onenote_structure.py``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from office_password_toolkit.crypto import ecma376, rc4legacy
from office_password_toolkit.formats.base import HandlerNotImplementedError
from office_password_toolkit.formats.onenote import OneNoteHandler
from office_password_toolkit.models import GateType, HashScheme, RecoveryClass
from tests.test_pst_onenote_structure import (
    ENCRYPTED_2013,
    ONE_PASSWORD,
    PLAIN_2013,
    PLAIN_2016,
    OneStore,
    frame_key_data,
    ole_stream,
    rc4_encryption_info,
    with_key_data,
)

DOCUMENT_PASSWORD = "Password1234_"  # the password of the two OLE/OOXML donor documents


def _section_with(info: bytes, tmp_path: Path) -> Path:
    """A real protected section whose key data is ``info``."""
    path = tmp_path / "section.one"
    path.write_bytes(with_key_data(ENCRYPTED_2013.read_bytes(), frame_key_data(info)))
    return path


def _rc4_blob_and_line() -> tuple[bytes, str]:
    """The real RC4 CryptoAPI EncryptionInfo of a corpus Word document and its canonical hash line."""
    blob = rc4_encryption_info()
    header = rc4legacy.parse_rc4_cryptoapi_header(blob)
    key_bits = int(header["key_size"]) or 40
    digit = 4 if key_bits == 128 else 3
    salt = header["salt"]
    enc_verifier = header["encrypted_verifier"]
    enc_hash = header["encrypted_verifier_hash"]
    assert isinstance(salt, bytes)
    assert isinstance(enc_verifier, bytes)
    assert isinstance(enc_hash, bytes)
    return blob, rc4legacy.rc4_cryptoapi_hash_line(digit, key_bits, salt, enc_verifier, enc_hash)


def _run_case(path: Path, scheme: HashScheme, mode: int, expected_line: str, prefix: str) -> None:
    """Assert gates + extract on ``path`` match the scheme."""
    handler = OneNoteHandler()
    assert handler.is_encrypted(path) is True

    gates = handler.gates(path)
    assert len(gates) == 1
    gate = gates[0]
    assert gate.gate is GateType.OPEN
    assert gate.recovery is RecoveryClass.CRACK
    assert gate.scheme is scheme
    assert gate.hashcat_mode == mode

    hashes = handler.extract(path)
    assert len(hashes) == 1
    assert hashes[0].scheme is scheme
    assert hashes[0].hashcat_mode == mode
    assert hashes[0].value == expected_line
    assert hashes[0].value.startswith(prefix)


def test_agile_section_routes_to_office_2013() -> None:
    # The expected line comes from the descriptor as the independent reader finds it.
    store = OneStore(ENCRYPTED_2013.read_bytes())
    info = store.encryption_info(store.key_nodes()[0])
    expected = ecma376.office_hash_line(ecma376.parse_encryption_info(info))
    _run_case(ENCRYPTED_2013, HashScheme.OFFICE_2013, 9600, expected, "$office$*2013*")


def test_standard_section_routes_to_office_2007(tmp_path: Path) -> None:
    blob = ole_stream("ecma376standard_password.docx", "EncryptionInfo")
    expected = ecma376.office_hash_line(ecma376.parse_encryption_info(blob))
    _run_case(_section_with(blob, tmp_path), HashScheme.OFFICE_2007, 9400, expected, "$office$*2007*")


def test_rc4_cryptoapi_section_routes_to_oldoffice(tmp_path: Path) -> None:
    blob, expected = _rc4_blob_and_line()
    _run_case(_section_with(blob, tmp_path), HashScheme.OLDOFFICE_RC4_SHA1, 9800, expected, "$oldoffice$4*")


def test_bare_encryption_xml_outside_the_key_data_is_not_extracted(tmp_path: Path) -> None:
    # A complete, real agile <encryption> descriptor sitting in a plain section's free
    # space is leftover bytes, not this section's key data.
    descriptor = ole_stream("example_password.docx", "EncryptionInfo")[8:].rstrip(b"\x00")
    assert descriptor.endswith(b"</encryption>")
    plain = PLAIN_2016.read_bytes()
    stp, cb = next(chunk for chunk in OneStore(plain).free_chunks() if chunk[1] >= len(descriptor))
    data = bytearray(plain)
    data[stp : stp + len(descriptor)] = descriptor
    path = tmp_path / "leftover.one"
    path.write_bytes(data)

    handler = OneNoteHandler()
    assert handler.is_encrypted(path) is False
    assert handler.gates(path) == []
    assert handler.extract(path) == []


def test_plaintext_onenote_reports_no_encryption() -> None:
    handler = OneNoteHandler()
    assert handler.is_encrypted(PLAIN_2013) is False
    assert handler.gates(PLAIN_2013) == []
    assert handler.extract(PLAIN_2013) == []


def test_non_onenote_file_is_ignored(tmp_path: Path) -> None:
    path = tmp_path / "notone.bin"
    path.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
    handler = OneNoteHandler()
    assert handler.is_encrypted(path) is False
    assert handler.gates(path) == []
    assert handler.extract(path) == []


def test_missing_file_does_not_crash(tmp_path: Path) -> None:
    handler = OneNoteHandler()
    assert handler.is_encrypted(tmp_path / "does_not_exist.one") is False


def test_unrecognized_scheme_reports_gate_without_line(tmp_path: Path) -> None:
    # Key data whose version words match no recoverable scheme (vMinor == 3 is
    # extensible/IRM). is_encrypted is True (the revisions are encrypted), the gate
    # is reported honestly, but extract emits no crackable line.
    path = _section_with(b"\x03\x00\x03\x00" + b"\x00" * 24, tmp_path)
    handler = OneNoteHandler()
    assert handler.is_encrypted(path) is True
    gates = handler.gates(path)
    assert len(gates) == 1
    assert gates[0].gate is GateType.OPEN
    assert gates[0].recovery is RecoveryClass.CRACK
    assert gates[0].scheme is None
    assert gates[0].hashcat_mode is None
    assert handler.extract(path) == []


def test_verify_password_agile_correct() -> None:
    assert OneNoteHandler().verify_password(ENCRYPTED_2013, ONE_PASSWORD) is True


def test_verify_password_agile_wrong() -> None:
    assert OneNoteHandler().verify_password(ENCRYPTED_2013, "wrong") is False


def test_verify_password_standard_correct(tmp_path: Path) -> None:
    path = _section_with(ole_stream("ecma376standard_password.docx", "EncryptionInfo"), tmp_path)
    assert OneNoteHandler().verify_password(path, DOCUMENT_PASSWORD) is True
    assert OneNoteHandler().verify_password(path, "wrong") is False


def test_verify_password_rc4_correct(tmp_path: Path) -> None:
    blob, _ = _rc4_blob_and_line()
    path = _section_with(blob, tmp_path)
    assert OneNoteHandler().verify_password(path, DOCUMENT_PASSWORD) is True
    assert OneNoteHandler().verify_password(path, "wrong") is False


def test_verify_password_on_a_plain_section_tests_nothing() -> None:
    # False is reserved for "tested and wrong". A plain section has no password to
    # test, and saying so must not read as "wrong password".
    with pytest.raises(ValueError, match="no password to test"):
        OneNoteHandler().verify_password(PLAIN_2013, "anything")


def test_bypass_and_decrypt_are_crack_only(tmp_path: Path) -> None:
    handler = OneNoteHandler()
    out = tmp_path / "out.one"
    with pytest.raises(HandlerNotImplementedError):
        handler.bypass(ENCRYPTED_2013, out)
    with pytest.raises(HandlerNotImplementedError):
        handler.decrypt(ENCRYPTED_2013, out, "whatever")
    assert not out.exists()
