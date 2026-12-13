"""OpenDocument packages read by their real structure.

Covers whole-package encryption, the ``manifest:key-size`` defaults, checksums
of padded AES-CBC members, which hash lines carry a hashcat mode, every kind of
protection (sheet, section, workbook structure, password to modify) with its
verifier, the namespace-aware strip, algorithm names outside the known set
(OpenPGP included), the per-member size limit and the legacy SHA-1 start keys.

Real files come from ``tests/corpus``. Four of them were written by LibreOffice
25.2 for these tests (``protected/*-lo.od?``):

* ``ods-structure-sheets-protected-lo.ods`` -- four sheets; ``Sheet1`` and
  ``Second`` protected with a password, ``NoPassword`` protected without one,
  ``Free`` not protected; workbook structure protected with a password.
* ``odt-sections-protected-lo.odt`` -- a table of contents, a protected section
  with a key and one without in the body, and a protected section with a
  SHA-256 key in the page header (``styles.xml``).
* ``odt-modify-password-lo.odt`` -- a password to modify.
* ``odt-toc-only-lo.odt`` -- a table of contents and nothing else.

Where a package is built here, it is a real corpus package with one aspect
changed, or it uses a builder whose output LibreOffice opens with the password
and refuses without it. Expected hash lines that hashcat cracked with the known
password are pinned as literals.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import re
import zipfile
import zlib
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest
from cryptography.hazmat.decrepit.ciphers.algorithms import Blowfish
from cryptography.hazmat.decrepit.ciphers.modes import CFB
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from office_password_toolkit.crypto import odf
from office_password_toolkit.errors import UnreadableFileError, WrongPasswordError
from office_password_toolkit.formats import odf as odf_format
from office_password_toolkit.formats.odf import OdfHandler
from office_password_toolkit.models import GateType, HashScheme, RecoveryClass

CORPUS = Path(__file__).parent / "corpus"
PASSWORDS = json.loads((CORPUS / "passwords.json").read_text())
HANDLER = OdfHandler()

MANIFEST_NS = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"
OFFICE_NS = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
TEXT_NS = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
AES_CBC = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
SHA256_START = "http://www.w3.org/2000/09/xmldsig#sha256"

ENCRYPTED = sorted(path.relative_to(CORPUS).as_posix() for path in (CORPUS / "encrypted").glob("*.od?"))
BLOWFISH = [
    "encrypted/odfver-1.ods",
    "encrypted/odfver-2.ods",
    "encrypted/odp-open-odf11-blowfish-lo.odp",
    "encrypted/ods-open-odf11-blowfish-lo.ods",
    "encrypted/odt-open-odf11-blowfish-lo.odt",
]
# Nine files that share the ODF corpus password and do not open with the
# password the Microsoft Office samples use.
ODF_PASSWORD_ONLY = [
    "encrypted/odfver-0.ods",
    "encrypted/odfver-1.ods",
    "encrypted/odfver-2.ods",
    "encrypted/odfver-4.ods",
    "encrypted/odfver-5.ods",
    "encrypted/odfver-7.ods",
    "encrypted/odp-open-odf12-aes.odp",
    "encrypted/ods-open-odf12-aes.ods",
    "encrypted/odt-open-odf12-aes.odt",
]

STRUCTURE = CORPUS / "protected" / "ods-structure-sheets-protected-lo.ods"
SECTIONS = CORPUS / "protected" / "odt-sections-protected-lo.odt"
MODIFY = CORPUS / "protected" / "odt-modify-password-lo.odt"
TOC_ONLY = CORPUS / "protected" / "odt-toc-only-lo.odt"
SHEET = CORPUS / "protected" / "ods-table-protected-lo.ods"
SECTION = CORPUS / "protected" / "odt-section-protected-lo.odt"
REAL_MODIFY = CORPUS / "lab" / "lo_Documents_test1.odt"
PLAIN = CORPUS / "lab" / "lo_Documents_plain.odt"
AES_FILE = CORPUS / "encrypted" / "odt-open-odf12-aescbc-lo.odt"
BLOWFISH_FILE = CORPUS / "encrypted" / "odt-open-odf11-blowfish-lo.odt"


# --- helpers ---------------------------------------------------------------


def _entries(path: Path) -> list[odf.OdfEntry]:
    with zipfile.ZipFile(path) as archive:
        return odf.parse_manifest(archive.read("META-INF/manifest.xml"))


def _whole_package(rel: str) -> bool:
    return [entry.full_path for entry in _entries(CORPUS / rel)] == ["encrypted-package"]


WHOLE_PACKAGE = [rel for rel in ENCRYPTED if _whole_package(rel)]


def _members(path: Path) -> list[tuple[str, int, bytes]]:
    with zipfile.ZipFile(path) as archive:
        return [(info.filename, info.compress_type, archive.read(info.filename)) for info in archive.infolist()]


def _write_zip(path: Path, members: list[tuple[str, int, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, method, data in members:
            info = zipfile.ZipInfo(name)
            info.compress_type = method
            archive.writestr(info, data)
    return path


def _rebuilt(path: Path, out: Path, changes: dict[str, bytes], extra: list[tuple[str, int, bytes]] | None = None) -> Path:
    """Copy a package, replacing the members named in ``changes`` and appending ``extra``."""
    members = [(name, method, changes.get(name, data)) for name, method, data in _members(path)]
    return _write_zip(out, members + (extra or []))


def _read(path: Path, name: str) -> bytes:
    with zipfile.ZipFile(path) as archive:
        return archive.read(name)


def _deflate(data: bytes) -> bytes:
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    return compressor.compress(data) + compressor.flush()


def _aes_member(plain: bytes, password: str, salt: bytes, iv: bytes) -> tuple[bytes, bytes]:
    """Encrypt one member as LibreOffice does for AES-256-CBC; return (stored bytes, checksum).

    W3C padding: only the last byte of the last block is the padding length; the
    filler before it is arbitrary, here 0xA5 so that it is not PKCS#7.
    """
    compressed = _deflate(plain)
    pad = 16 - len(compressed) % 16
    padded = compressed + b"\xa5" * (pad - 1) + bytes([pad])
    key = hashlib.pbkdf2_hmac("sha1", hashlib.sha256(password.encode()).digest(), salt, 100000, 32)
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize(), hashlib.sha256(compressed[:1024]).digest()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _aes_package(path: Path, content: bytes, password: str) -> Path:
    """Write a text document whose only encrypted member is ``content.xml`` (AES-256-CBC)."""
    mimetype = "application/vnd.oasis.opendocument.text"
    salt, iv = bytes(range(16)), bytes(range(16, 32))
    stored, checksum = _aes_member(content, password, salt, iv)
    manifest = (
        f'<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="{MANIFEST_NS}" manifest:version="1.2">'
        f'<manifest:file-entry manifest:full-path="/" manifest:version="1.2" manifest:media-type="{mimetype}"/>'
        f'<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml" manifest:size="{len(content)}">'
        f'<manifest:encryption-data manifest:checksum-type="{MANIFEST_NS}#sha256-1k" manifest:checksum="{_b64(checksum)}">'
        f'<manifest:algorithm manifest:algorithm-name="{AES_CBC}" manifest:initialisation-vector="{_b64(iv)}"/>'
        f'<manifest:key-derivation manifest:key-derivation-name="PBKDF2" manifest:key-size="32" manifest:iteration-count="100000" manifest:salt="{_b64(salt)}"/>'
        f'<manifest:start-key-generation manifest:start-key-generation-name="{SHA256_START}" manifest:key-size="32"/>'
        "</manifest:encryption-data></manifest:file-entry></manifest:manifest>"
    ).encode()
    return _write_zip(path, [("mimetype", zipfile.ZIP_STORED, mimetype.encode()), ("content.xml", zipfile.ZIP_STORED, stored), ("META-INF/manifest.xml", zipfile.ZIP_DEFLATED, manifest)])


def _text_content(paragraph: str) -> bytes:
    return (f'<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NS}" xmlns:text="{TEXT_NS}" office:version="1.2"><office:body><office:text><text:p>{paragraph}</text:p></office:text></office:body></office:document-content>').encode()


def _body_text(path: Path) -> str:
    """Return the text of a package's ``content.xml`` as an independent XML parser reads it."""
    return "".join(ET.fromstring(_read(path, "content.xml")).itertext())


def _gate_kinds(path: Path) -> list[GateType]:
    return [gate.gate for gate in HANDLER.gates(path)]


# --- passwords.json ---------------------------------------------------------


@pytest.mark.parametrize("rel", ENCRYPTED)
def test_listed_password_opens_every_encrypted_corpus_file(rel: str, tmp_path: Path) -> None:
    out = tmp_path / Path(rel).name
    HANDLER.decrypt(CORPUS / rel, out, PASSWORDS[rel])
    assert "content.xml" in zipfile.ZipFile(out).namelist()


@pytest.mark.parametrize("rel", ODF_PASSWORD_ONLY)
def test_office_corpus_password_does_not_open_these_files(rel: str, tmp_path: Path) -> None:
    assert PASSWORDS[rel] == "Odf1234_"
    with pytest.raises(WrongPasswordError):
        HANDLER.decrypt(CORPUS / rel, tmp_path / "out.odf", "Open1234_")


# --- whole-package encryption ----------------------------------------------


def test_corpus_has_thirteen_whole_package_files() -> None:
    assert len(ENCRYPTED) == 24
    assert len(WHOLE_PACKAGE) == 13


@pytest.mark.parametrize("rel", WHOLE_PACKAGE)
def test_whole_package_decrypt_writes_the_inner_document(rel: str, tmp_path: Path) -> None:
    src = CORPUS / rel
    before = src.read_bytes()
    out = tmp_path / Path(rel).name
    HANDLER.decrypt(src, out, PASSWORDS[rel])
    with zipfile.ZipFile(out) as archive:
        names = archive.namelist()
        assert names[0] == "mimetype"
        assert archive.getinfo("mimetype").compress_type == zipfile.ZIP_STORED
        assert archive.read("mimetype") == _read(src, "mimetype")
        assert "encrypted-package" not in names
        assert {"content.xml", "styles.xml", "META-INF/manifest.xml"} <= set(names)
        assert archive.testzip() is None
    assert HANDLER.is_encrypted(out) is False
    assert src.read_bytes() == before


@pytest.mark.parametrize("rel", ENCRYPTED)
def test_decrypted_document_holds_its_text(rel: str, tmp_path: Path) -> None:
    out = tmp_path / Path(rel).name
    HANDLER.decrypt(CORPUS / rel, out, PASSWORDS[rel])
    wanted = {"encrypted/testODTEncrypted.odt": "This should be encrypted.", "encrypted/encrypted_scriptsig_lo242.odt": "secret", "encrypted/encrypted_scriptsig_odf13.odt": "secret"}
    assert wanted.get(rel, "office-corpus-gen ODF sample") in _body_text(out)


def test_protection_inside_a_whole_package_shows_after_decrypt(tmp_path: Path) -> None:
    src = CORPUS / "encrypted" / "ods-table-odf12-lo.ods"
    assert _gate_kinds(src) == [GateType.OPEN]
    out = tmp_path / "decrypted.ods"
    HANDLER.decrypt(src, out, "Odf1234_")
    gates = HANDLER.gates(out)
    assert [gate.gate for gate in gates] == [GateType.PROTECT_SHEET]
    assert "Sheet1" in gates[0].where
    # The inner sheet key is the SHA-1 of the UTF-16LE password.
    assert [found.value for found in HANDLER.extract(out)] == ["$odf-protect$*sha1*digest*0**" + hashlib.sha1("Sheet1234_".encode("utf-16-le")).hexdigest()]
    stripped = tmp_path / "stripped.ods"
    assert HANDLER.bypass(out, stripped) == 1
    assert HANDLER.gates(stripped) == []


def test_section_inside_a_whole_package_shows_after_decrypt(tmp_path: Path) -> None:
    out = tmp_path / "decrypted.odt"
    HANDLER.decrypt(CORPUS / "encrypted" / "odt-section-odf12-lo.odt", out, "Odf1234_")
    assert _gate_kinds(out) == [GateType.SECTION]


def test_whole_package_wrong_password_writes_nothing(tmp_path: Path) -> None:
    out = tmp_path / "out.ods"
    with pytest.raises(WrongPasswordError):
        HANDLER.decrypt(CORPUS / "encrypted" / "ods-table-odf12-lo.ods", out, "Open1234_")
    assert not out.exists()


def test_unencrypted_inner_package_member_is_not_called_clean(tmp_path: Path) -> None:
    # LibreOffice opens a root member named "encrypted-package" as the document
    # whether or not the manifest encrypts it; what is inside is not examined here.
    odd = _rebuilt(PLAIN, tmp_path / "odd.odt", {}, [("encrypted-package", zipfile.ZIP_STORED, SHEET.read_bytes())])
    with pytest.raises(UnreadableFileError, match="encrypted-package"):
        HANDLER.gates(odd)
    with pytest.raises(UnreadableFileError, match="encrypted-package"):
        HANDLER.is_encrypted(odd)


# --- manifest:key-size defaults ---------------------------------------------


@pytest.mark.parametrize("rel", BLOWFISH)
def test_blowfish_key_size_defaults_to_sixteen(rel: str, tmp_path: Path) -> None:
    assert b"key-size" not in _read(CORPUS / rel, "META-INF/manifest.xml")
    entries = _entries(CORPUS / rel)
    assert {entry.key_size for entry in entries} == {16}
    assert {entry.start_key_size for entry in entries} == {20}
    assert {entry.start_key for entry in entries} == {""}
    out = tmp_path / Path(rel).name
    HANDLER.decrypt(CORPUS / rel, out, "Odf1234_")
    assert "office-corpus-gen ODF sample" in _body_text(out)


@pytest.mark.parametrize("rel", BLOWFISH)
def test_blowfish_lines_are_loadable_mode_18600(rel: str) -> None:
    hashes = HANDLER.extract(CORPUS / rel)
    assert len(hashes) == len(_entries(CORPUS / rel))
    for found in hashes:
        tokens = found.value.split("*")
        assert found.hashcat_mode == 18600
        assert tokens[:5] == ["$odf$", "0", "0", "100000", "16"]
        assert (tokens[6], tokens[8], tokens[10]) == ("8", "16", "0")


def test_blowfish_content_line_is_the_one_hashcat_cracked() -> None:
    # hashcat -m 18600 recovers "Odf1234_" from this line.
    first = HANDLER.extract(BLOWFISH_FILE)[0]
    assert first.value.startswith("$odf$*0*0*100000*16*c630c5c60e0ee9dedb2cd431f984afd1288229e2*8*c38e9860c992f6b9*16*c5711cc9b99ebb77898964fcbe735a0f*0*1b")
    assert len(first.value.split("*")[11]) == 2048


def test_aes_key_size_defaults_to_the_cipher_size() -> None:
    manifest = _read(AES_FILE, "META-INF/manifest.xml")
    without = re.sub(rb'(<manifest:key-derivation [^>]*?) manifest:key-size="32"', rb"\1", manifest)
    assert without != manifest
    entries = odf.parse_manifest(without)
    assert {entry.key_size for entry in entries} == {32}
    entry = next(found for found in entries if found.full_path == "content.xml")
    assert odf.verify(entry, "Odf1234_", _read(AES_FILE, "content.xml")) is True


def test_start_key_generation_key_size_defaults_to_twenty() -> None:
    manifest = _read(AES_FILE, "META-INF/manifest.xml")
    without = re.sub(rb'(<manifest:start-key-generation [^>]*?) manifest:key-size="32"', rb"\1", manifest)
    assert without != manifest
    assert {entry.start_key_size for entry in odf.parse_manifest(without)} == {20}
    assert {entry.start_key_size for entry in odf.parse_manifest(manifest)} == {32}


# --- checksums of padded members, extract order, hashcat modes ---------------


def test_every_corpus_member_verifies_with_its_own_checksum() -> None:
    checked = 0
    for rel in ENCRYPTED:
        with zipfile.ZipFile(CORPUS / rel) as archive:
            for entry in _entries(CORPUS / rel):
                assert odf.verify(entry, PASSWORDS[rel], archive.read(entry.full_path)) is True, (rel, entry.full_path)
                checked += 1
    assert checked == 69


def test_short_aes_members_verify_and_decrypt() -> None:
    # Members that compress to less than 1024 bytes: the checksum covers the data
    # without its padding.
    cases = [("encrypted/encrypted_scriptsig_odf13.odt", "Basic/Standard/Module1.xml"), ("encrypted/encrypted_scriptsig_odf13.odt", "Basic/Standard/script-lb.xml"), ("encrypted/encrypted_scriptsig_odf13.odt", "Basic/script-lc.xml"), ("encrypted/odfver-4.ods", "manifest.rdf")]
    for rel, member in cases:
        entry = next(found for found in _entries(CORPUS / rel) if found.full_path == member)
        stored = _read(CORPUS / rel, member)
        assert len(stored) <= 1024
        assert odf.verify(entry, PASSWORDS[rel], stored) is True
        assert odf.verify(entry, "not-it", stored) is False
        assert len(odf.decrypt_entry(entry, PASSWORDS[rel], stored)) == entry.size


def test_decrypt_rejects_a_member_that_does_not_verify(tmp_path: Path) -> None:
    # Every member is checked; a damaged one is not passed through.
    rel = "encrypted/encrypted_scriptsig_odf13.odt"
    member = "Basic/script-lc.xml"
    stored = bytearray(_read(CORPUS / rel, member))
    stored[0] ^= 0xFF
    broken = _rebuilt(CORPUS / rel, tmp_path / "broken.odt", {member: bytes(stored)})
    out = tmp_path / "out.odt"
    with pytest.raises(ValueError, match="damaged") as caught:
        HANDLER.decrypt(broken, out, "password")
    assert not isinstance(caught.value, WrongPasswordError)
    assert not out.exists()


def test_small_content_xml_decrypts(tmp_path: Path) -> None:
    content = _text_content("small member sample")
    package = _aes_package(tmp_path / "small.odt", content, "Odf1234_")
    assert len(_read(package, "content.xml")) < 1024
    out = tmp_path / "out.odt"
    HANDLER.decrypt(package, out, "Odf1234_")
    assert _read(out, "content.xml") == content
    with pytest.raises(WrongPasswordError):
        HANDLER.decrypt(package, tmp_path / "bad.odt", "odf1234_")
    # hashcat hashes the padding along with the data, so it cannot confirm this member.
    assert HANDLER.gates(package)[0].hashcat_mode is None
    assert [found.hashcat_mode for found in HANDLER.extract(package)] == [None]
    assert HANDLER.extract(package)[0].value.startswith("$odf$*sha256*pbkdf2*aes256*100000*0*0*")


@pytest.mark.parametrize(("compressed_length", "stored_length", "mode"), [(1007, 1008, None), (1008, 1024, None), (1023, 1024, None), (1024, 1040, 18400), (1039, 1040, 18400)])
def test_aes_padding_boundaries(compressed_length: int, stored_length: int, mode: int | None) -> None:
    # Find a plaintext that compresses to exactly the wanted length.
    plain = b""
    for size in range(compressed_length - 40, compressed_length + 40):
        candidate = hashlib.shake_256(b"boundary").digest(size)
        if len(_deflate(candidate)) == compressed_length:
            plain = candidate
            break
    assert plain
    salt, iv = bytes(16), bytes(range(16))
    stored, checksum = _aes_member(plain, "pw", salt, iv)
    assert len(stored) == stored_length
    entry = odf.OdfEntry(full_path="content.xml", media_type="text/xml", size=len(plain), checksum_type=f"{MANIFEST_NS}#sha256-1k", checksum=checksum, cipher=AES_CBC, iv=iv, key_derivation="PBKDF2", iterations=100000, key_size=32, salt=salt, start_key=SHA256_START, start_key_size=32, ciphertext=stored)
    assert odf.verify(entry, "pw", stored) is True
    assert odf.verify(entry, "pW", stored) is False
    assert odf.decrypt_entry(entry, "pw", stored) == plain
    assert odf.hashcat_mode(entry) == mode
    if mode is not None:
        # The first 1024 stored bytes, which is what a hash line carries, also verify.
        assert odf.verify(entry, "pw", stored[:1024]) is True


@pytest.mark.parametrize("rel", [rel for rel in ENCRYPTED if rel not in WHOLE_PACKAGE])
def test_extract_emits_content_xml_first(rel: str) -> None:
    entries = _entries(CORPUS / rel)
    hashes = HANDLER.extract(CORPUS / rel)
    content = next(entry for entry in entries if entry.full_path == "content.xml")
    assert len(hashes) == len(entries)
    assert content.checksum.hex() in hashes[0].value
    assert hashes[0].hashcat_mode in (18400, 18600)
    assert HANDLER.gates(CORPUS / rel)[0].hashcat_mode == hashes[0].hashcat_mode


def test_members_hashcat_cannot_crack_carry_no_mode() -> None:
    hashes = HANDLER.extract(CORPUS / "encrypted" / "odfver-4.ods")
    entries = {entry.checksum.hex(): entry.full_path for entry in _entries(CORPUS / "encrypted" / "odfver-4.ods")}
    modes = {next(path for checksum, path in entries.items() if checksum in found.value): found.hashcat_mode for found in hashes}
    assert modes == {"content.xml": 18400, "manifest.rdf": None, "styles.xml": 18400, "settings.xml": 18400, "meta.xml": 18400}
    # The mode-less member is emitted in the self-describing form only.
    short = next(found for found in hashes if found.hashcat_mode is None)
    assert short.value == short.opt_value
    assert short.value.startswith("$odf$*sha256*pbkdf2*aes256*")


def test_corpus_mode_counts() -> None:
    # hashcat cracked every one of these lines with the known password:
    # 28 in mode 18400 and 24 in mode 18600.
    modes = [found.hashcat_mode for rel in ENCRYPTED for found in HANDLER.extract(CORPUS / rel)]
    assert modes.count(18400) == 28
    assert modes.count(18600) == 24
    assert modes.count(None) == 17
    assert len(modes) == 69


def test_short_blowfish_member_keeps_its_mode() -> None:
    # Blowfish CFB has no padding, so hashcat confirms a member below 1024 bytes too.
    entry = next(found for found in _entries(BLOWFISH_FILE) if found.full_path == "manifest.rdf")
    stored = _read(BLOWFISH_FILE, "manifest.rdf")
    assert len(stored) == 993
    filled = dataclasses.replace(entry, ciphertext=stored)
    assert odf.hashcat_mode(filled) == 18600
    assert len(odf.odf_hash_line(filled).split("*")[11]) == 2 * 993


def test_iteration_count_outside_the_hashcat_token_gets_no_mode() -> None:
    entry = next(found for found in _entries(AES_FILE) if found.full_path == "content.xml")
    assert odf.hashcat_mode(entry, 1584) == 18400
    assert odf.hashcat_mode(dataclasses.replace(entry, iterations=999), 1584) is None
    assert odf.hashcat_mode(dataclasses.replace(entry, iterations=1000000), 1584) is None
    assert odf.hashcat_mode(dataclasses.replace(entry, salt=bytes(8)), 1584) is None


# --- protections and their verifiers -----------------------------------------


def test_real_modify_password_is_a_gate_with_a_hash() -> None:
    gates = HANDLER.gates(REAL_MODIFY)
    assert [(gate.gate, gate.recovery, gate.scheme, gate.hashcat_mode) for gate in gates] == [(GateType.MODIFY, RecoveryClass.STRIP, HashScheme.ODF_PROTECT, 12000)]
    assert "ModifyPasswordInfo" in gates[0].where
    hashes = HANDLER.extract(REAL_MODIFY)
    assert [(found.gate, found.hashcat_mode, found.value) for found in hashes] == [(GateType.MODIFY, 12000, "sha1:100000:ZbgkZQUNLGIrVsu3BK1uEg==:/00jNcJ6UitBkYNaeRf4EA==")]
    assert hashes[0].opt_value == "$odf-protect$*sha1*pbkdf2*100000*65b82465050d2c622b56cbb704ad6e12*ff4d2335c27a522b4191835a7917f810"
    assert HANDLER.is_encrypted(REAL_MODIFY) is False


def test_modify_password_hash_is_pbkdf2_of_the_utf8_password() -> None:
    # LibreOffice accepts "Modify1234_" for this record and hashcat -m 12000 cracks the line.
    value = HANDLER.extract(MODIFY)[0].value
    _, iterations, salt, digest = value.split(":")
    assert iterations == "100000"
    assert hashlib.pbkdf2_hmac("sha1", PASSWORDS["protected/odt-modify-password-lo.odt"].encode("utf-8"), base64.b64decode(salt), 100000, 16) == base64.b64decode(digest)


@pytest.mark.parametrize("path", [REAL_MODIFY, MODIFY])
def test_modify_password_strip_removes_only_the_record(path: Path, tmp_path: Path) -> None:
    out = tmp_path / "stripped.odt"
    assert HANDLER.bypass(path, out) == 1
    assert HANDLER.gates(out) == []
    before, after = _read(path, "settings.xml"), _read(out, "settings.xml")
    record = re.search(rb'<config:config-item-set config:name="ModifyPasswordInfo">.*?</config:config-item-set>', before, re.DOTALL)
    assert record is not None
    assert after == before[: record.start()] + before[record.end() :]
    ET.fromstring(after)
    assert _read(out, "content.xml") == _read(path, "content.xml")


def test_structure_and_each_sheet_are_reported() -> None:
    gates = HANDLER.gates(STRUCTURE)
    assert [gate.gate for gate in gates] == [GateType.PROTECT_WORKBOOK, GateType.PROTECT_SHEET, GateType.PROTECT_SHEET, GateType.PROTECT_SHEET]
    assert all(gate.recovery is RecoveryClass.STRIP for gate in gates)
    assert ["Sheet1" in gates[1].where, "Second" in gates[2].where, "NoPassword" in gates[3].where] == [True, True, True]
    # A key is reported as a hash; the sheet protected without a password has none.
    assert [gate.scheme for gate in gates] == [HashScheme.ODF_PROTECT, HashScheme.ODF_PROTECT, HashScheme.ODF_PROTECT, None]
    assert "no password verifier" in gates[3].note


def test_sheet_and_structure_keys_are_sha1_of_the_utf16le_password() -> None:
    hashes = HANDLER.extract(STRUCTURE)
    assert [found.gate for found in hashes] == [GateType.PROTECT_WORKBOOK, GateType.PROTECT_SHEET, GateType.PROTECT_SHEET]
    for found, password in zip(hashes, ["Struct1234_", "Sheet1234_", "Second1234_"], strict=True):
        assert found.value == "$odf-protect$*sha1*digest*0**" + hashlib.sha1(password.encode("utf-16-le")).hexdigest()
        assert found.opt_value == found.value
        # The password encoding behind a SHA-1 key is not recorded, so no single mode fits.
        assert found.hashcat_mode is None


def test_the_two_corpus_keys_use_different_password_encodings() -> None:
    # Same digest, same attribute, different encodings: hashcat needs mode 170 for
    # the sheet key and mode 100 for the section key.
    sheet = HANDLER.extract(SHEET)[0]
    section = HANDLER.extract(SECTION)[0]
    assert sheet.value.rsplit("*", 1)[1] == hashlib.sha1("Sheet1234_".encode("utf-16-le")).hexdigest()
    assert section.value.rsplit("*", 1)[1] == hashlib.sha1(b"Restrict1234_").hexdigest()
    assert (sheet.gate, section.gate) == (GateType.PROTECT_SHEET, GateType.SECTION)
    assert sheet.hashcat_mode is None
    assert section.hashcat_mode is None
    assert HANDLER.gates(SHEET)[0].scheme is HashScheme.ODF_PROTECT
    assert "170" in HANDLER.gates(SHEET)[0].note
    assert "100" in HANDLER.gates(SHEET)[0].note


def test_sections_in_body_and_page_header_are_reported() -> None:
    gates = HANDLER.gates(SECTIONS)
    assert [gate.gate for gate in gates] == [GateType.SECTION, GateType.SECTION, GateType.SECTION]
    assert sorted(gate.where.split(" ", 1)[0] for gate in gates) == ["content.xml", "content.xml", "styles.xml"]
    by_name = {re.search(r"section '([^']+)'", gate.where).group(1): gate for gate in gates}
    assert set(by_name) == {"HeaderSection", "WithPassword", "NoPassword"}
    assert by_name["NoPassword"].scheme is None
    assert by_name["WithPassword"].hashcat_mode is None
    # A SHA-256 key has one encoding LibreOffice accepts (UTF-8): hashcat mode 1400.
    assert by_name["HeaderSection"].hashcat_mode == 1400
    values = {found.value: found.hashcat_mode for found in HANDLER.extract(SECTIONS)}
    assert values == {
        hashlib.sha256(b"Header1234_").hexdigest(): 1400,
        "$odf-protect$*sha1*digest*0**" + hashlib.sha1("Section1234_".encode("utf-16-le")).hexdigest(): None,
    }


def test_table_of_contents_is_not_a_gate(tmp_path: Path) -> None:
    assert b'<text:table-of-content text:style-name="Sect1" text:protected="true"' in _read(TOC_ONLY, "content.xml")
    assert HANDLER.gates(TOC_ONLY) == []
    assert HANDLER.extract(TOC_ONLY) == []
    out = tmp_path / "out.odt"
    assert HANDLER.bypass(TOC_ONLY, out) == 0
    assert _read(out, "content.xml") == _read(TOC_ONLY, "content.xml")


def test_embedded_spreadsheet_protection_is_reported_and_stripped(tmp_path: Path) -> None:
    # LibreOffice opens this layout and reports the embedded sheets as protected.
    frame = b'<text:p><draw:frame draw:name="Object1" text:anchor-type="as-char" svg:width="8cm" svg:height="3cm"><draw:object xlink:href="./Object 1" xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/></draw:frame></text:p>'
    content = _read(PLAIN, "content.xml").replace(b"</office:text>", frame + b"</office:text>")
    entries = b'<manifest:file-entry manifest:full-path="Object 1/" manifest:version="1.4" manifest:media-type="application/vnd.oasis.opendocument.spreadsheet"/><manifest:file-entry manifest:full-path="Object 1/content.xml" manifest:media-type="text/xml"/><manifest:file-entry manifest:full-path="Object 1/styles.xml" manifest:media-type="text/xml"/>'
    manifest = _read(PLAIN, "META-INF/manifest.xml").replace(b"</manifest:manifest>", entries + b"</manifest:manifest>")
    extra = [("Object 1/content.xml", zipfile.ZIP_DEFLATED, _read(STRUCTURE, "content.xml")), ("Object 1/styles.xml", zipfile.ZIP_DEFLATED, _read(STRUCTURE, "styles.xml"))]
    package = _rebuilt(PLAIN, tmp_path / "embedded.odt", {"content.xml": content, "META-INF/manifest.xml": manifest}, extra)
    gates = HANDLER.gates(package)
    assert [gate.gate for gate in gates] == [GateType.PROTECT_WORKBOOK, GateType.PROTECT_SHEET, GateType.PROTECT_SHEET, GateType.PROTECT_SHEET]
    assert all(gate.where.startswith("Object 1/content.xml ") for gate in gates)
    out = tmp_path / "out.odt"
    assert HANDLER.bypass(package, out) == 4
    assert HANDLER.gates(out) == []
    assert _read(out, "content.xml") == content


def test_embedded_formula_is_not_mistaken_for_a_document(tmp_path: Path) -> None:
    # An embedded formula's content.xml is MathML, which carries none of these protections.
    math = b'<?xml version="1.0" encoding="UTF-8"?><math xmlns="http://www.w3.org/1998/Math/MathML"><mi>x</mi></math>'
    package = _rebuilt(PLAIN, tmp_path / "formula.odt", {}, [("Object 1/content.xml", zipfile.ZIP_DEFLATED, math)])
    assert HANDLER.gates(package) == []


@pytest.mark.parametrize(
    ("key", "algorithm", "algorithm_2", "token", "mode"),
    [
        (bytes(20), "", "", "sha1", None),
        (bytes(20), "http://www.w3.org/2000/09/xmldsig#sha1", "", "sha1", None),
        (bytes(32), "http://www.w3.org/2000/09/xmldsig#sha256", "", "sha256", 1400),
        (bytes(32), "http://www.w3.org/2001/04/xmlenc#sha256", "", "sha256", 1400),
        (bytes(32), "", "", "sha256", 1400),
        (bytes(2), "http://docs.oasis-open.org/office/ns/table/legacy-hash-excel", "", "xl", None),
        (bytes(20), "http://docs.oasis-open.org/office/ns/table/legacy-hash-excel", "http://www.w3.org/2000/09/xmldsig#sha1", "xl-sha1", None),
        (bytes(20), "http://www.w3.org/2000/09/xmldsig#sha256", "", "unknown", None),
        (bytes(20), "http://example.org/other#sha1", "", "unknown", None),
        (bytes(16), "", "", "unknown", None),
    ],
)
def test_protection_key_line(key: bytes, algorithm: str, algorithm_2: str, token: str, mode: int | None) -> None:
    line = odf.protection_key_line(key, algorithm, algorithm_2)
    assert line.opt_value == f"$odf-protect$*{token}*digest*0**{key.hex()}"
    assert line.hashcat_mode == mode
    assert line.value == (key.hex() if mode == 1400 else line.opt_value)


def test_modify_password_line_shapes() -> None:
    salt, digest = _b64(bytes(range(16))), _b64(bytes(range(16, 32)))
    pbkdf2 = odf.modify_password_line("PBKDF2", 100000, salt, digest)
    assert pbkdf2 is not None
    assert (pbkdf2.hashcat_mode, pbkdf2.value) == (12000, f"sha1:100000:{salt}:{digest}")
    # The record LibreOffice keeps for a document that came from OOXML: the
    # write-protection hash, which is hashcat 25300 in its SHA-512 shape.
    sha512 = odf.modify_password_line("SHA-512", 100000, salt, _b64(bytes(64)))
    assert sha512 is not None
    assert (sha512.hashcat_mode, sha512.office_protect) == (25300, True)
    assert sha512.value.startswith("$office$2016$0$100000$")
    assert sha512.opt_value.startswith("$office-protect$*sha512*iso*100000*")
    sha1 = odf.modify_password_line("SHA-1", 50000, salt, _b64(bytes(20)))
    assert sha1 is not None
    assert (sha1.hashcat_mode, sha1.value) == (None, sha1.opt_value)
    # An incomplete record yields no line rather than a line nothing can verify.
    assert odf.modify_password_line("PBKDF2", 0, salt, digest) is None
    assert odf.modify_password_line("PBKDF2", 100000, "", digest) is None
    assert odf.modify_password_line("PBKDF2", 100000, salt, "not base64!") is None
    assert odf.modify_password_line("", 100000, salt, digest) is None


# --- the strip removes exactly what was reported -----------------------------


def _changed_spans(before: bytes, after: bytes) -> list[bytes]:
    """Return the start tags of ``before`` that are not present, byte for byte, in ``after``."""
    return [tag for tag in re.findall(rb"<[^/!?][^>]*>", before) if tag not in after]


def test_structure_strip_clears_the_flag_and_every_key(tmp_path: Path) -> None:
    out = tmp_path / "out.ods"
    assert HANDLER.bypass(STRUCTURE, out) == 4
    assert HANDLER.gates(out) == []
    before, after = _read(STRUCTURE, "content.xml"), _read(out, "content.xml")
    assert b'<office:spreadsheet table:structure-protected="false">' in after
    assert b"protection-key" not in after
    assert after.count(b'table:protected="false"') == 3
    assert b'="true"' not in b"".join(re.findall(rb"<(?:office:spreadsheet|table:table )[^>]*>", after))
    # Only the four reported start tags differ.
    changed = _changed_spans(before, after)
    assert len(changed) == 4
    assert all(tag.startswith((b"<office:spreadsheet", b"<table:table ")) for tag in changed)
    assert _read(out, "styles.xml") == _read(STRUCTURE, "styles.xml")
    assert _read(out, "settings.xml") == _read(STRUCTURE, "settings.xml")
    assert zipfile.ZipFile(out).namelist()[0] == "mimetype"


def test_section_strip_leaves_the_table_of_contents_alone(tmp_path: Path) -> None:
    out = tmp_path / "out.odt"
    assert HANDLER.bypass(SECTIONS, out) == 3
    assert HANDLER.gates(out) == []
    before, after = _read(SECTIONS, "content.xml"), _read(out, "content.xml")
    toc = re.search(rb"<text:table-of-content [^>]*>", before)
    assert toc is not None
    assert b'text:protected="true"' in toc.group(0)
    assert toc.group(0) in after
    changed = _changed_spans(before, after)
    assert len(changed) == 2
    assert all(tag.startswith(b"<text:section ") for tag in changed)
    assert _changed_spans(_read(SECTIONS, "styles.xml"), _read(out, "styles.xml")) == [re.search(rb'<text:section [^>]*text:name="HeaderSection"[^>]*>', _read(SECTIONS, "styles.xml")).group(0)]


def test_protection_under_other_prefixes_is_found_and_stripped(tmp_path: Path) -> None:
    # The corpus sheet with content.xml passed through a generic XML tool: the
    # namespaces are the same, the prefixes are not.
    rewritten = ET.tostring(ET.fromstring(_read(SHEET, "content.xml")), encoding="utf-8", xml_declaration=True)
    assert b"table:protected" not in rewritten
    assert re.search(rb'ns\d+:protected="true"', rewritten)
    package = _rebuilt(SHEET, tmp_path / "prefixed.ods", {"content.xml": rewritten})
    gates = HANDLER.gates(package)
    assert [gate.gate for gate in gates] == [GateType.PROTECT_SHEET]
    assert [found.value for found in HANDLER.extract(package)] == [found.value for found in HANDLER.extract(SHEET)]
    out = tmp_path / "out.ods"
    assert HANDLER.bypass(package, out) == 1
    assert HANDLER.gates(out) == []
    after = _read(out, "content.xml")
    assert re.search(rb'ns\d+:protected="false"', after)
    assert b"protection-key" not in after
    assert "".join(ET.fromstring(after).itertext()) == "".join(ET.fromstring(rewritten).itertext())


def test_strip_handles_single_quotes_and_markup_characters_in_values(tmp_path: Path) -> None:
    content = _read(SHEET, "content.xml")
    tag = re.search(rb'<table:table table:name="Sheet1"[^>]*>', content)
    assert tag is not None
    # Single-quoted values, white space around "=", and ">" inside a value are all legal XML.
    odd = tag.group(0).replace(b'table:name="Sheet1"', b"table:name='a > b'").replace(b'table:protected="true"', b"table:protected = 'true'")
    package = _rebuilt(SHEET, tmp_path / "quoted.ods", {"content.xml": content.replace(tag.group(0), odd)})
    assert "a > b" in HANDLER.gates(package)[0].where
    out = tmp_path / "out.ods"
    assert HANDLER.bypass(package, out) == 1
    assert HANDLER.gates(out) == []
    after = _read(out, "content.xml")
    assert b'<table:table table:name=\'a > b\' table:style-name="ta1" table:protected="false">' in after
    ET.fromstring(after)


def test_other_namespaces_with_the_same_local_names_are_not_protection(tmp_path: Path) -> None:
    # Elements called "table" and "section" outside the OpenDocument namespaces.
    foreign = _read(PLAIN, "content.xml").replace(b"</office:text>", b'<text:p><x:table xmlns:x="urn:example:other" x:protected="true" x:protection-key="AAAA"/><x:section xmlns:x="urn:example:other" x:protected="true"/></text:p></office:text>')
    package = _rebuilt(PLAIN, tmp_path / "foreign.odt", {"content.xml": foreign})
    assert HANDLER.gates(package) == []
    out = tmp_path / "out.odt"
    assert HANDLER.bypass(package, out) == 0
    assert _read(out, "content.xml") == foreign


def test_protection_that_cannot_be_rewritten_is_refused_loudly(tmp_path: Path) -> None:
    # UTF-16 is a legal XML encoding. The element is found, but its tag cannot be
    # rewritten in place, so the strip says so instead of reporting success.
    utf16 = _read(SHEET, "content.xml").decode("utf-8").replace('encoding="UTF-8"', 'encoding="UTF-16"').encode("utf-16")
    package = _rebuilt(SHEET, tmp_path / "utf16.ods", {"content.xml": utf16})
    assert _gate_kinds(package) == [GateType.PROTECT_SHEET]
    out = tmp_path / "out.ods"
    with pytest.raises(NotImplementedError, match="cannot remove the protection"):
        HANDLER.bypass(package, out)


# --- algorithm names outside the known set -----------------------------------


def _with_manifest(tmp_path: Path, old: bytes, new: bytes, name: str = "altered.odt") -> Path:
    manifest = _read(AES_FILE, "META-INF/manifest.xml")
    assert old in manifest
    return _rebuilt(AES_FILE, tmp_path / name, {"META-INF/manifest.xml": manifest.replace(old, new)})


def test_openpgp_wrapped_key_is_not_a_password_gate(tmp_path: Path) -> None:
    # ODF 1.3 Part 2 Section 4.16.9: key-derivation-name "PGP", with the key in <manifest:encrypted-key>.
    manifest = _read(AES_FILE, "META-INF/manifest.xml")
    manifest = re.sub(rb"<manifest:key-derivation [^>]*/>", b'<manifest:key-derivation manifest:key-derivation-name="PGP"/>', manifest)
    manifest = re.sub(rb"<manifest:start-key-generation [^>]*/>", b"", manifest)
    key = b'<manifest:encrypted-key><manifest:encryption-method manifest:PGPAlgorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/><manifest:keyinfo><manifest:PGPData><manifest:PGPKeyID>AAAAAAAAAAA=</manifest:PGPKeyID></manifest:PGPData></manifest:keyinfo><manifest:CipherData><manifest:CipherValue>AAAA</manifest:CipherValue></manifest:CipherData></manifest:encrypted-key>'
    manifest = manifest.replace(b"<manifest:file-entry ", key + b"<manifest:file-entry ", 1)
    package = _rebuilt(AES_FILE, tmp_path / "pgp.odt", {"META-INF/manifest.xml": manifest})
    assert HANDLER.is_encrypted(package) is True
    gates = HANDLER.gates(package)
    assert [(gate.gate, gate.recovery, gate.scheme, gate.hashcat_mode) for gate in gates] == [(GateType.OPEN, RecoveryClass.NONE, None, None)]
    assert "OpenPGP" in gates[0].note
    assert HANDLER.extract(package) == []
    out = tmp_path / "out.odt"
    with pytest.raises(NotImplementedError, match="OpenPGP") as caught:
        HANDLER.decrypt(package, out, "Odf1234_")
    assert not isinstance(caught.value, ValueError)
    assert not out.exists()


@pytest.mark.parametrize(
    ("old", "new", "named"),
    [
        (b'manifest:key-derivation-name="PBKDF2"', b'manifest:key-derivation-name="scrypt"', "unrecognized key derivation 'scrypt'"),
        (b'manifest:key-derivation-name="PBKDF2"', b'manifest:key-derivation-name="not-argon2id"', "unrecognized key derivation 'not-argon2id'"),
        (b"xmlenc#aes256-cbc", b"xmlenc#aes256-cbc-v2", "unrecognized cipher"),
        (b"xmlenc#aes256-cbc", b"xmlenc#aes128-cbc", "unrecognized cipher"),
        (b"xmldsig#sha256", b"xmldsig#sha256-other", "unrecognized start-key generation"),
        (b"#sha256-1k", b"#sha256-1k-full", "unrecognized checksum type"),
        (b' manifest:iteration-count="100000"', b"", "iteration-count"),
    ],
)
def test_unknown_algorithm_is_reported_not_guessed(tmp_path: Path, old: bytes, new: bytes, named: str) -> None:
    package = _with_manifest(tmp_path, old, new)
    assert HANDLER.is_encrypted(package) is True
    gates = HANDLER.gates(package)
    assert [(gate.gate, gate.recovery, gate.hashcat_mode) for gate in gates] == [(GateType.OPEN, RecoveryClass.NONE, None)]
    assert named in gates[0].note
    assert HANDLER.extract(package) == []
    with pytest.raises(NotImplementedError, match=re.escape(named)) as caught:
        HANDLER.decrypt(package, tmp_path / "out.odt", "Odf1234_")
    assert not isinstance(caught.value, WrongPasswordError)


def test_known_names_are_all_accepted() -> None:
    base = next(found for found in _entries(AES_FILE) if found.full_path == "content.xml")
    assert odf.unsupported_reason(base) is None
    for kdf in ("PBKDF2", f"{MANIFEST_NS}#pbkdf2"):
        assert odf.unsupported_reason(dataclasses.replace(base, key_derivation=kdf)) is None
    for start in ("http://www.w3.org/2000/09/xmldsig#sha256", "http://www.w3.org/2001/04/xmlenc#sha256", "SHA1", "http://www.w3.org/2000/09/xmldsig#sha1", ""):
        assert odf.unsupported_reason(dataclasses.replace(base, start_key=start)) is None
    blowfish = next(found for found in _entries(BLOWFISH_FILE) if found.full_path == "content.xml")
    for cipher in ("Blowfish CFB", f"{MANIFEST_NS}#blowfish"):
        assert odf.unsupported_reason(dataclasses.replace(blowfish, cipher=cipher)) is None
    for checksum in ("SHA1/1K", f"{MANIFEST_NS}#sha1-1k"):
        assert odf.unsupported_reason(dataclasses.replace(blowfish, checksum_type=checksum)) is None
    assert odf.uses_openpgp(dataclasses.replace(base, key_derivation="PGP")) is True
    assert odf.uses_openpgp(base) is False


def test_argon2_without_its_costs_is_not_given_defaults() -> None:
    entry = _entries(CORPUS / "encrypted" / "odt-open-odf13-lo.odt")[0]
    assert (entry.argon2_iterations, entry.argon2_memory, entry.argon2_lanes) == (3, 65536, 4)
    assert odf.unsupported_reason(entry) is None
    for field in ("argon2_iterations", "argon2_memory", "argon2_lanes"):
        reason = odf.unsupported_reason(dataclasses.replace(entry, **{field: None}))
        assert reason is not None
        assert "Argon2id" in reason
    with pytest.raises(odf.OdfUnsupportedError):
        odf.verify(dataclasses.replace(entry, argon2_memory=None), "Odf1234_", b"")


def test_parameters_that_do_not_fit_the_cipher_are_refused() -> None:
    base = next(found for found in _entries(AES_FILE) if found.full_path == "content.xml")
    assert "initialisation vector" in (odf.unsupported_reason(dataclasses.replace(base, iv=bytes(8))) or "")
    assert "key size" in (odf.unsupported_reason(dataclasses.replace(base, key_size=16)) or "")
    assert "checksum" in (odf.unsupported_reason(dataclasses.replace(base, checksum=bytes(20))) or "")


# --- size limit per member, and unreadable packages --------------------------


def test_a_large_media_member_hides_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    media = ("Pictures/big.bin", zipfile.ZIP_DEFLATED, bytes(300_000))
    encrypted = _rebuilt(AES_FILE, tmp_path / "big-encrypted.odt", {}, [media])
    protected = _rebuilt(SHEET, tmp_path / "big-protected.ods", {}, [media])
    # Every member the handler has to read is far below this; the media member is far above it.
    monkeypatch.setattr(odf_format, "_MAX_MEMBER_BYTES", 100_000)
    assert sum(info.file_size for info in zipfile.ZipFile(encrypted).infolist()) > 100_000

    assert HANDLER.is_encrypted(encrypted) is True
    assert [(gate.gate, gate.hashcat_mode) for gate in HANDLER.gates(encrypted)] == [(GateType.OPEN, 18400)]
    assert [found.value for found in HANDLER.extract(encrypted)] == [found.value for found in HANDLER.extract(AES_FILE)]
    out = tmp_path / "decrypted.odt"
    HANDLER.decrypt(encrypted, out, "Odf1234_")
    assert "office-corpus-gen ODF sample" in _body_text(out)
    assert _read(out, "Pictures/big.bin") == bytes(300_000)

    assert _gate_kinds(protected) == [GateType.PROTECT_SHEET]
    stripped = tmp_path / "stripped.ods"
    assert HANDLER.bypass(protected, stripped) == 1
    assert HANDLER.gates(stripped) == []
    assert _read(stripped, "Pictures/big.bin") == bytes(300_000)


def test_a_body_that_must_be_read_and_is_over_the_limit_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The corpus sheet with content.xml grown by an XML comment, so that it is the
    # only member over the limit. It still parses and is still protected.
    grown = _read(SHEET, "content.xml").replace(b"<office:body>", b"<!--" + b"x" * 40_000 + b"--><office:body>")
    package = _rebuilt(SHEET, tmp_path / "grown.ods", {"content.xml": grown})
    assert _gate_kinds(package) == [GateType.PROTECT_SHEET]
    sizes = {info.filename: info.file_size for info in zipfile.ZipFile(package).infolist()}
    monkeypatch.setattr(odf_format, "_MAX_MEMBER_BYTES", 30_000)
    assert [name for name, size in sizes.items() if size > 30_000] == ["content.xml"]

    out = tmp_path / "out.ods"
    with pytest.raises(UnreadableFileError, match=r"'content\.xml' is \d+ bytes, over the 30000-byte limit"):
        HANDLER.gates(package)
    with pytest.raises(UnreadableFileError, match=r"'content\.xml'.*limit"):
        HANDLER.extract(package)
    with pytest.raises(UnreadableFileError, match=r"'content\.xml'.*limit"):
        HANDLER.bypass(package, out)
    assert not out.exists()
    # The manifest is small and readable, so this much is still known.
    assert HANDLER.is_encrypted(package) is False


def test_an_encrypted_member_over_the_limit_is_an_error_only_when_it_is_read_whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    content = _text_content(hashlib.shake_256(b"large").hexdigest(4000))
    package = _aes_package(tmp_path / "large.odt", content, "Odf1234_")
    sizes = {info.filename: info.file_size for info in zipfile.ZipFile(package).infolist()}
    monkeypatch.setattr(odf_format, "_MAX_MEMBER_BYTES", 2000)
    assert [name for name, size in sizes.items() if size > 2000] == ["content.xml"]

    # Detection reads the directory, and a hash line needs the first 1024 bytes only.
    assert HANDLER.is_encrypted(package) is True
    assert [(gate.gate, gate.hashcat_mode) for gate in HANDLER.gates(package)] == [(GateType.OPEN, 18400)]
    assert [found.hashcat_mode for found in HANDLER.extract(package)] == [18400]
    # Decryption has to read the member whole.
    out = tmp_path / "out.odt"
    with pytest.raises(UnreadableFileError, match=r"'content\.xml' is \d+ bytes, over the 2000-byte limit"):
        HANDLER.decrypt(package, out, "Odf1234_")
    assert not out.exists()
    monkeypatch.setattr(odf_format, "_MAX_MEMBER_BYTES", 1 << 30)
    HANDLER.decrypt(package, out, "Odf1234_")
    assert _read(out, "content.xml") == content


def test_not_a_zip_is_unreadable(tmp_path: Path) -> None:
    broken = tmp_path / "broken.odt"
    broken.write_bytes(AES_FILE.read_bytes()[:2000])
    for call in (HANDLER.is_encrypted, HANDLER.gates, HANDLER.extract):
        with pytest.raises(UnreadableFileError):
            call(broken)
    with pytest.raises(UnreadableFileError):
        HANDLER.bypass(broken, tmp_path / "o1.odt")
    with pytest.raises(UnreadableFileError):
        HANDLER.decrypt(broken, tmp_path / "o2.odt", "Odf1234_")
    assert not (tmp_path / "o1.odt").exists()
    assert not (tmp_path / "o2.odt").exists()


@pytest.mark.parametrize(
    "manifest",
    [
        b"<manifest:manifest",
        f'<manifest:manifest xmlns:manifest="{MANIFEST_NS}"><manifest:file-entry manifest:full-path="content.xml" manifest:size="x"><manifest:encryption-data/></manifest:file-entry></manifest:manifest>'.encode(),
        f'<manifest:manifest xmlns:manifest="{MANIFEST_NS}"><manifest:file-entry manifest:full-path="content.xml"><manifest:encryption-data manifest:checksum="***"/></manifest:file-entry></manifest:manifest>'.encode(),
    ],
)
def test_unparsable_manifest_is_unreadable(tmp_path: Path, manifest: bytes) -> None:
    package = _rebuilt(AES_FILE, tmp_path / "bad-manifest.odt", {"META-INF/manifest.xml": manifest})
    with pytest.raises(UnreadableFileError, match="manifest"):
        HANDLER.is_encrypted(package)
    with pytest.raises(UnreadableFileError, match="manifest"):
        HANDLER.gates(package)


def test_unparsable_body_is_unreadable_not_unprotected(tmp_path: Path) -> None:
    cut = _rebuilt(SHEET, tmp_path / "cut.ods", {"content.xml": _read(SHEET, "content.xml")[:3000]})
    assert HANDLER.is_encrypted(cut) is False
    with pytest.raises(UnreadableFileError, match=r"content\.xml"):
        HANDLER.gates(cut)
    with pytest.raises(UnreadableFileError, match=r"content\.xml"):
        HANDLER.bypass(cut, tmp_path / "out.ods")
    assert not (tmp_path / "out.ods").exists()
    other = _rebuilt(SHEET, tmp_path / "other.ods", {"content.xml": b'<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"/>'})
    with pytest.raises(UnreadableFileError, match="not an OpenDocument stream"):
        HANDLER.gates(other)


def test_encrypted_member_missing_from_the_archive_is_unreadable(tmp_path: Path) -> None:
    members = [member for member in _members(AES_FILE) if member[0] != "styles.xml"]
    package = _write_zip(tmp_path / "missing.odt", members)
    assert HANDLER.is_encrypted(package) is True
    with pytest.raises(UnreadableFileError, match="styles.xml"):
        HANDLER.extract(package)
    with pytest.raises(UnreadableFileError, match="styles.xml"):
        HANDLER.decrypt(package, tmp_path / "out.odt", "Odf1234_")
    assert not (tmp_path / "out.odt").exists()


def test_package_without_a_manifest_is_simply_not_encrypted(tmp_path: Path) -> None:
    members = [member for member in _members(SHEET) if member[0] != "META-INF/manifest.xml"]
    package = _write_zip(tmp_path / "no-manifest.ods", members)
    assert HANDLER.is_encrypted(package) is False
    assert _gate_kinds(package) == [GateType.PROTECT_SHEET]


def test_decrypt_of_an_unencrypted_package_is_a_plain_value_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not an encrypted ODF package") as caught:
        HANDLER.decrypt(PLAIN, tmp_path / "out.odt", "x")
    assert not isinstance(caught.value, WrongPasswordError)


# --- legacy SHA-1 start keys -------------------------------------------------


def test_staroffice_sha1_differs_only_for_four_lengths_per_block() -> None:
    for length in range(200):
        data = bytes(range(length))
        legacy = odf._staroffice_sha1(data)
        assert (legacy != hashlib.sha1(data).digest()) == (length % 64 in (52, 53, 54, 55)), length


# Digests LibreOffice 25.2 itself arrives at: for each, a Blowfish package keyed
# by PBKDF2 of this value opens in LibreOffice with the password ("Qx7" repeated,
# cut to the length) and is refused with one character fewer. For every length
# but 56 the value differs from SHA-1, so only LibreOffice's legacy digest of the
# password can have produced the key. The last entry was confirmed the same way.
STAROFFICE_SHA1_VECTORS = [
    (("Qx7" * 40)[:52], "0a72bfc4fcad07120418e13ce68e1320fa0a0dd4"),
    (("Qx7" * 40)[:53], "b665164ab73347cf6df747d61349598d9c3213f9"),
    (("Qx7" * 40)[:54], "2903112b4d3c7b72efaf24eafb6c1ff2d1df46a8"),
    (("Qx7" * 40)[:55], "a16697a4485f8614c89deb4f80bdd583a07e928a"),
    (("Qx7" * 40)[:56], "2e6954671c00a165c648cf3947bb29c26c18d965"),
    (("Qx7" * 40)[:116], "24eabdcdae2c60623f0fb7444c06f42022ddf5e5"),
    (("Qx7" * 40)[:119], "2c17cadefc2819b706335cf0021bf2d5633997ac"),
    ("P" * 53, "219cc3ffab3fa22ea083417d5c2510a4b2628708"),
]


@pytest.mark.parametrize(("password", "digest"), STAROFFICE_SHA1_VECTORS)
def test_staroffice_sha1_known_answers(password: str, digest: str) -> None:
    data = password.encode("utf-8")
    assert odf._staroffice_sha1(data).hex() == digest
    assert (hashlib.sha1(data).hexdigest() != digest) == (len(data) % 64 in (52, 53, 54, 55))


def test_start_key_order_follows_libreoffice() -> None:
    sha1_entry = next(found for found in _entries(BLOWFISH_FILE) if found.full_path == "content.xml")
    password = "ä" + "P" * 51  # 53 bytes in UTF-8, 52 in Windows-1252: every variant differs
    keys = odf._start_keys(sha1_entry, password)
    utf8, cp1252 = password.encode("utf-8"), password.encode("cp1252")
    assert [(found.key, found.legacy_sha1) for found in keys] == [
        (hashlib.sha1(utf8).digest(), False),
        (odf._staroffice_sha1(utf8), True),
        (hashlib.sha256(utf8).digest(), False),
        (odf._staroffice_sha1(cp1252), True),
    ]
    assert len({found.key for found in keys}) == 4
    # An ordinary ASCII password costs two key derivations, not four.
    assert len({found.key for found in odf._start_keys(sha1_entry, "Odf1234_")}) == 2
    sha256_entry = next(found for found in _entries(AES_FILE) if found.full_path == "content.xml")
    assert [(found.key, found.legacy_sha1) for found in odf._start_keys(sha256_entry, password)] == [(hashlib.sha256(utf8).digest(), False)]


def _blowfish_repackaged(tmp_path: Path, name: str, start_key: bytes, *, legacy_checksum: bool, small_meta_legacy: bool | None = None) -> Path:
    """Re-encrypt the corpus Blowfish document under ``start_key``.

    LibreOffice opens the packages this produces for each start-key variant with
    the matching password. ``small_meta_legacy`` swaps ``meta.xml`` for a member
    that compresses to 52 modulo 64 bytes and picks the SHA-1 used for its checksum.
    The legacy digest used for a checksum is the one the known-answer vectors
    above tie to LibreOffice.
    """
    manifest = _read(BLOWFISH_FILE, "META-INF/manifest.xml").decode()
    stored: dict[str, bytes] = {}
    for number, entry in enumerate(_entries(BLOWFISH_FILE)):
        plain = odf.decrypt_entry(entry, "Odf1234_", _read(BLOWFISH_FILE, entry.full_path))
        legacy = legacy_checksum
        if small_meta_legacy is not None and entry.full_path == "meta.xml":
            plain = _small_meta()
            legacy = small_meta_legacy
            manifest = re.sub(r'(manifest:full-path="meta.xml"[^>]*?manifest:size=")\d+', lambda match: match.group(1) + str(len(plain)), manifest)
        compressed = _deflate(plain)
        salt = hashlib.sha256(f"salt{number}{name}".encode()).digest()[:16]
        iv = hashlib.sha256(f"iv{number}{name}".encode()).digest()[:8]
        key = hashlib.pbkdf2_hmac("sha1", start_key, salt, entry.iterations, 16)
        encryptor = Cipher(Blowfish(key), CFB(iv)).encryptor()
        stored[entry.full_path] = encryptor.update(compressed) + encryptor.finalize()
        window = compressed[:1024]
        checksum = odf._staroffice_sha1(window) if legacy else hashlib.sha1(window).digest()
        for old, new in ((entry.checksum, checksum), (entry.salt, salt), (entry.iv, iv)):
            manifest = manifest.replace(_b64(old), _b64(new))
    stored["META-INF/manifest.xml"] = manifest.encode()
    return _rebuilt(BLOWFISH_FILE, tmp_path / name, stored)


def _small_meta() -> bytes:
    head = f'<?xml version="1.0" encoding="UTF-8"?>\n<office:document-meta xmlns:office="{OFFICE_NS}" xmlns:dc="http://purl.org/dc/elements/1.1/" office:version="1.1"><office:meta><dc:title>'.encode()
    for number in range(1, 400):
        candidate = head + hashlib.sha256(str(number).encode()).hexdigest()[: number % 60].encode() + b"</dc:title></office:meta></office:document-meta>"
        if len(_deflate(candidate)) % 64 == 52:
            return candidate
    raise AssertionError


LONG_PASSWORD = "P" * 53
CP1252_PASSWORD = "Pässwörd1234_"


# The legacy digest of the 53-character password, as LibreOffice derives it (see
# the vectors above). The Windows-1252 password is 13 bytes long, a length at
# which the legacy digest and SHA-1 agree.
LONG_PASSWORD_LEGACY_KEY = bytes.fromhex("219cc3ffab3fa22ea083417d5c2510a4b2628708")

# variant -> (start key, legacy checksum, password, a wrong password)
LEGACY_VARIANTS = {
    "staroffice-utf8": (LONG_PASSWORD_LEGACY_KEY, True, LONG_PASSWORD, "P" * 52),
    "sha1": (hashlib.sha1(LONG_PASSWORD.encode()).digest(), False, LONG_PASSWORD, "P" * 52),
    "sha256-undeclared": (hashlib.sha256(b"Sha256Start1234_").digest(), False, "Sha256Start1234_", "sha256start1234_"),
    "staroffice-cp1252": (hashlib.sha1(CP1252_PASSWORD.encode("cp1252")).digest(), True, CP1252_PASSWORD, "Password1234_"),
}


@pytest.mark.parametrize("variant", sorted(LEGACY_VARIANTS))
def test_legacy_start_key_variants_decrypt(tmp_path: Path, variant: str) -> None:
    start_key, legacy_checksum, password, wrong = LEGACY_VARIANTS[variant]
    package = _blowfish_repackaged(tmp_path, variant + ".odt", start_key, legacy_checksum=legacy_checksum)
    assert b"start-key-generation" not in _read(package, "META-INF/manifest.xml")
    out = tmp_path / ("out-" + variant + ".odt")
    HANDLER.decrypt(package, out, password)
    assert "office-corpus-gen ODF sample" in _body_text(out)
    with pytest.raises(WrongPasswordError):
        HANDLER.decrypt(package, tmp_path / "bad.odt", wrong)


def test_legacy_variants_are_reached_only_through_the_fallbacks() -> None:
    # Each key differs from the plain SHA-1 of the UTF-8 password, so a reader
    # that tries only that one cannot open the package.
    for variant in ("staroffice-utf8", "sha256-undeclared", "staroffice-cp1252"):
        start_key, _legacy, password, _wrong = LEGACY_VARIANTS[variant]
        assert start_key != hashlib.sha1(password.encode("utf-8")).digest(), variant


def test_legacy_checksum_goes_with_the_legacy_start_key(tmp_path: Path) -> None:
    key = LONG_PASSWORD_LEGACY_KEY
    assert len(_deflate(_small_meta())) < 1024
    paired = _blowfish_repackaged(tmp_path, "paired.odt", key, legacy_checksum=True, small_meta_legacy=True)
    out = tmp_path / "out.odt"
    HANDLER.decrypt(paired, out, LONG_PASSWORD)
    assert _read(out, "meta.xml") == _small_meta()
    # LibreOffice refuses this one too: under the legacy key it checks the short
    # member with the legacy SHA-1 only.
    unpaired = _blowfish_repackaged(tmp_path, "unpaired.odt", key, legacy_checksum=True, small_meta_legacy=False)
    with pytest.raises(ValueError, match=r"meta\.xml.*damaged") as caught:
        HANDLER.decrypt(unpaired, tmp_path / "out2.odt", LONG_PASSWORD)
    assert not isinstance(caught.value, WrongPasswordError)
