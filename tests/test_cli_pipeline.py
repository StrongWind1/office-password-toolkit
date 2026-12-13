# SPDX-License-Identifier: Apache-2.0
"""Tests for what the CLI tells the user versus what actually happened.

Each test pins one way the ``info`` / ``unlock`` / ``advanced`` commands used to
report success, absence of protection, or a wrong password for something else.
Real corpus files are used wherever one shows the behaviour.
"""

from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from office_password_toolkit import ContainerKind, Gate, GateType, HashScheme, Product, RecoveryClass, detect
from office_password_toolkit.cli import app as cli
from office_password_toolkit.constants import EXIT_CRACK_REQUIRED, EXIT_OK, EXIT_REFUSED, EXIT_UNRECOVERABLE, EXIT_UNSUPPORTED
from office_password_toolkit.detect import classify_container
from office_password_toolkit.formats.ole import OleHandler
from office_password_toolkit.models import ExtractedHash

runner = CliRunner()

_CORPUS = Path("tests/corpus")
_ENCRYPTED_DOCX = _CORPUS / "encrypted/docx-open-agile-2013.docx"
_ENCRYPTED_ACCDB = _CORPUS / "lab/o2016__accdb_encrypted.accdb"
_XOR_DOC = _CORPUS / "encrypted/doc-open-xor-2003.doc"
_ENCRYPTED_MODIFY_DOC = _CORPUS / "encrypted/m-doc-open-modify-2003.doc"
_JET_PASSWORD_MDB = _CORPUS / "lab/o2003__mdb-jet4-default-pw.mdb"
_MONEY_2008 = _CORPUS / "lab/money2008-pwd.mny"
_WORKGROUP = _CORPUS / "lab/o2003__system_uls_pw.mdw"
_PROTECTED_XLSX = _CORPUS / "protected/m-xlsx-sheet-2013.xlsx"
_PLAIN_ODT = _CORPUS / "lab/lo_Documents_plain.odt"
_ENCRYPTED_ODT = _CORPUS / "encrypted/odt-open-odf12-aescbc-lo.odt"
_PASSWORD = "Open1234_"


def _copy(src: Path, tmp_path: Path, name: str | None = None) -> Path:
    dst = tmp_path / (name or src.name)
    shutil.copyfile(src, dst)
    return dst


def _rezip(src: Path, dst: Path) -> Path:
    """Rewrite a ZIP package with its members in name order and all deflated, contents untouched."""
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        for name in sorted(zin.namelist()):
            zout.writestr(name, zin.read(name))
    return dst


class TestUnlockKeepsWhatItAchieved:
    def test_decrypted_file_is_written_when_the_inner_gate_cannot_be_stripped(self, tmp_path: Path) -> None:
        out = tmp_path / "out.accdb"
        result = runner.invoke(cli.app, ["unlock", str(_ENCRYPTED_ACCDB), "-p", "DbOpen1234_", "-o", str(out)])
        assert "Decrypted" in result.stderr
        assert out.exists()
        assert detect(out).encrypted is False
        assert result.exit_code == EXIT_OK

    def test_decrypted_file_is_written_when_bypass_changes_nothing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(cli, "bypass_file", lambda *_args, **_kwargs: 0)
        out = tmp_path / "out.docx"
        result = runner.invoke(cli.app, ["unlock", str(_ENCRYPTED_DOCX), "-p", _PASSWORD, "-o", str(out)])
        assert result.exit_code == EXIT_OK
        assert out.exists()
        assert zipfile.is_zipfile(out)


class TestUnlockDoesNotPretend:
    def test_still_encrypted_file_gets_a_hash_and_no_output(self, tmp_path: Path) -> None:
        out = tmp_path / "out.doc"
        result = runner.invoke(cli.app, ["unlock", str(_ENCRYPTED_MODIFY_DOC), "-o", str(out)])
        assert result.exit_code == EXIT_CRACK_REQUIRED
        assert not out.exists()
        assert result.stdout.startswith("$oldoffice$")

    def test_hash_announced_for_hashcat_is_in_hashcat_format(self, tmp_path: Path) -> None:
        result = runner.invoke(cli.app, ["unlock", str(_ENCRYPTED_DOCX), "-o", str(tmp_path / "o.docx")])
        assert "hashcat -m 9600" in result.stderr
        assert result.stdout.startswith("$office$*2013*")

    def test_protection_that_cannot_be_removed_is_reported(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(cli, "bypass_file", lambda *_args, **_kwargs: 0)
        out = tmp_path / "out.xlsx"
        result = runner.invoke(cli.app, ["unlock", str(_PROTECTED_XLSX), "-o", str(out)])
        assert result.exit_code == EXIT_UNSUPPORTED
        assert "could not be removed" in result.stderr
        assert not out.exists()

    def test_bypass_refusal_is_reported_with_its_reason(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        def refuse(*_args, **_kwargs):
            raise NotImplementedError("binary sheet records are not rewritten")

        monkeypatch.setattr(cli, "bypass_file", refuse)
        result = runner.invoke(cli.app, ["unlock", str(_PROTECTED_XLSX), "-o", str(tmp_path / "out.xlsx")])
        assert result.exit_code == EXIT_UNSUPPORTED
        assert "binary sheet records are not rewritten" in " ".join(result.stderr.split())

    def test_rights_managed_file_exits_unrecoverable(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        irm = Gate(gate=GateType.IRM, recovery=RecoveryClass.NONE)
        monkeypatch.setattr(OleHandler, "gates", lambda _self, _path: [irm])
        result = runner.invoke(cli.app, ["unlock", str(_XOR_DOC), "-o", str(tmp_path / "o.doc")])
        assert result.exit_code == EXIT_UNRECOVERABLE
        assert "not recoverable" in result.stderr

    def test_key_encrypted_file_is_not_a_crack_job(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        keyed = Gate(gate=GateType.OPEN, recovery=RecoveryClass.NONE, note="OpenPGP-wrapped key")
        monkeypatch.setattr(OleHandler, "gates", lambda _self, _path: [keyed])
        info = runner.invoke(cli.app, ["info", str(_XOR_DOC)])
        assert "not recoverable" in info.stderr
        assert "Crack with" not in info.stderr
        unlock = runner.invoke(cli.app, ["unlock", str(_XOR_DOC), "-o", str(tmp_path / "o.doc")])
        assert unlock.exit_code == EXIT_UNRECOVERABLE
        decrypt = runner.invoke(cli.app, ["advanced", "decrypt", str(_XOR_DOC), str(tmp_path / "d.doc"), "-p", "x"])
        assert decrypt.exit_code == EXIT_UNRECOVERABLE

    def test_unrecognised_file_is_not_called_unprotected(self, tmp_path: Path) -> None:
        rtf = tmp_path / "report.doc"
        rtf.write_bytes(rb"{\rtf1\ansi{\*\passwordhash 0100000}hello}")
        result = runner.invoke(cli.app, ["unlock", str(rtf)])
        assert result.exit_code == EXIT_UNSUPPORTED
        assert "Not a recognized Office file" in result.stderr
        assert "No protection" not in result.stderr


class TestPasswordsThatNeedNoCracking:
    def test_xor_document_opens_with_its_password(self, tmp_path: Path) -> None:
        out = tmp_path / "out.doc"
        result = runner.invoke(cli.app, ["unlock", str(_XOR_DOC), "-p", _PASSWORD, "-o", str(out)])
        assert result.exit_code == EXIT_OK
        assert out.exists()
        assert "Cannot decrypt" not in result.stderr

    def test_advanced_decrypt_accepts_an_xor_document(self, tmp_path: Path) -> None:
        out = tmp_path / "out.doc"
        result = runner.invoke(cli.app, ["advanced", "decrypt", str(_XOR_DOC), str(out), "-p", _PASSWORD])
        assert result.exit_code == EXIT_OK
        assert out.exists()

    def test_jet_password_is_recovered_without_a_decrypt_complaint(self, tmp_path: Path) -> None:
        src = _copy(_JET_PASSWORD_MDB, tmp_path)
        result = runner.invoke(cli.app, ["unlock", str(src)])
        assert result.exit_code == EXIT_OK
        assert "Database password recovered" in result.stderr
        assert "DbOpen1234_" in result.stderr
        assert "Cannot decrypt" not in result.stderr

    def test_no_password_is_printed_for_an_encrypted_money_file(self) -> None:
        result = runner.invoke(cli.app, ["advanced", "decode", str(_MONEY_2008)])
        assert result.exit_code == EXIT_UNSUPPORTED
        assert result.stdout == ""
        assert "password recovered" not in result.stderr


class TestBypassAndStripAreHonest:
    @pytest.mark.parametrize("command", ["bypass", "strip"])
    def test_encrypted_input_is_not_reported_as_done(self, command: str, tmp_path: Path) -> None:
        out = tmp_path / "out.docx"
        result = runner.invoke(cli.app, ["advanced", command, str(_ENCRYPTED_DOCX), str(out)])
        assert result.exit_code == EXIT_CRACK_REQUIRED
        assert "Encrypted" in result.stderr
        assert not out.exists()
        assert result.stdout == ""

    def test_strip_reports_success_only_when_something_changed(self, tmp_path: Path) -> None:
        out = tmp_path / "out.xlsx"
        result = runner.invoke(cli.app, ["advanced", "strip", str(_PROTECTED_XLSX), str(out)])
        assert result.exit_code == EXIT_OK
        assert "Stripped" in result.stderr
        assert out.read_bytes() != _PROTECTED_XLSX.read_bytes()

    def test_refused_bypass_leaves_no_file_behind(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        def refuse(_path, out, **_kwargs):
            Path(out).write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            raise NotImplementedError("not rewritable")

        monkeypatch.setattr(cli, "bypass_file", refuse)
        out = tmp_path / "out.xlsx"
        result = runner.invoke(cli.app, ["advanced", "bypass", str(_PROTECTED_XLSX), str(out)])
        assert result.exit_code == EXIT_UNSUPPORTED
        assert not out.exists()


class TestBatchBehaviour:
    def test_output_order_is_argument_order_with_one_stdout_line_per_input(self, tmp_path: Path) -> None:
        junk = tmp_path / "zzz.doc"
        junk.write_bytes(b"not an office file at all")
        result = runner.invoke(cli.app, ["info", "-j", "1", str(junk), str(_ENCRYPTED_DOCX), str(_PLAIN_ODT)])
        assert result.exit_code == EXIT_OK
        lines = result.stdout.split("\n")
        assert lines[0] == ""
        assert lines[1].startswith("$office-open$")
        assert lines[2] == ""
        assert "unrecognised" in result.stderr
        assert "3 files scanned" in result.stderr
        assert "not recognised — not examined" in result.stderr

    def test_files_sharing_a_basename_are_told_apart(self, tmp_path: Path) -> None:
        first = _copy(_ENCRYPTED_DOCX, tmp_path, "report.docx")
        (tmp_path / "sub").mkdir()
        second = _copy(_PROTECTED_XLSX, tmp_path / "sub", "report.docx")
        result = runner.invoke(cli.app, ["info", "-j", "1", str(first), str(second)])
        assert str(first) in result.stderr.replace("\n", "")
        assert str(second) in result.stderr.replace("\n", "")

    def test_only_unrecognised_input_is_not_a_clean_exit(self, tmp_path: Path) -> None:
        junk = tmp_path / "notes.doc"
        junk.write_bytes(b"plain text")
        result = runner.invoke(cli.app, ["info", str(junk)])
        assert result.exit_code == EXIT_UNSUPPORTED
        assert "not a recognized Office file" in result.stderr

    def test_a_refused_output_does_not_end_the_batch(self, tmp_path: Path) -> None:
        first = _copy(_PROTECTED_XLSX, tmp_path, "a.xlsx")
        second = _copy(_PROTECTED_XLSX, tmp_path, "b.xlsx")
        (tmp_path / "a.unlocked.xlsx").write_bytes(b"already here")
        result = runner.invoke(cli.app, ["unlock", str(first), str(second)])
        assert result.exit_code == EXIT_REFUSED
        assert (tmp_path / "b.unlocked.xlsx").exists()
        assert "2 files processed" in result.stderr


class TestLabelsAndTags:
    def test_weak_verifier_is_not_called_no_password(self) -> None:
        gate = Gate(gate=GateType.PROTECT_SHEET, recovery=RecoveryClass.COLLIDE, note="16-bit verifier 0xF6FD")
        assert cli._describe_protection_gates([gate]) == ["1 sheet protected (weak verifier) — strippable"]

    def test_flag_only_protection_is_called_no_password(self) -> None:
        gate = Gate(gate=GateType.PROTECT_SHEET, recovery=RecoveryClass.STRIP)
        assert cli._describe_protection_gates([gate]) == ["1 sheet protected (no password) — strippable"]

    def test_hash_without_a_hashcat_mode_is_not_given_an_algorithm_name(self) -> None:
        gate = Gate(gate=GateType.PROTECT_SHEET, recovery=RecoveryClass.STRIP, scheme=HashScheme.OFFICE_SHEETPROT)
        assert cli._describe_protection_gates([gate]) == ["1 sheet protected (password hash) — strippable"]

    def test_mixed_sheets_are_counted_by_kind(self) -> None:
        hashed = Gate(gate=GateType.PROTECT_SHEET, recovery=RecoveryClass.STRIP, scheme=HashScheme.OFFICE_SHEETPROT, hashcat_mode=25300)
        bare = Gate(gate=GateType.PROTECT_SHEET, recovery=RecoveryClass.STRIP)
        assert cli._describe_protection_gates([hashed, hashed, bare]) == ["3 sheets protected (2 with SHA-512 hashes, 1 without password) — strippable"]

    def test_decodable_open_password_is_not_a_crack_job(self) -> None:
        gate = Gate(gate=GateType.OPEN, recovery=RecoveryClass.DECODE)
        assert cli._action_hint([gate], Path("db.mdb")) == "Run: opt unlock db.mdb"

    def test_scheme_without_a_hashcat_mode_says_so(self) -> None:
        gate = Gate(gate=GateType.OPEN, recovery=RecoveryClass.CRACK)
        assert "No hashcat mode" in cli._action_hint([gate], Path("a.docx"))

    @pytest.mark.parametrize(
        ("container", "recovery", "expected"),
        [
            (ContainerKind.ACCESS, RecoveryClass.DECODE, "trivial:jet-password"),
            (ContainerKind.PST, RecoveryClass.STRIP, "trivial:pst-advisory"),
            (ContainerKind.OLE_CFB, RecoveryClass.DECODE, "trivial:xor-obfuscation"),
        ],
    )
    def test_open_gates_without_a_hash_scheme_are_tagged_by_container(self, container: ContainerKind, recovery: RecoveryClass, expected: str) -> None:
        assert cli._build_tags([Gate(gate=GateType.OPEN, recovery=recovery)], container) == [expected]

    def test_workgroup_accounts_are_counted(self) -> None:
        gates = [Gate(gate=GateType.OPEN, recovery=RecoveryClass.DECODE)] * 3
        assert cli._build_tags(gates, ContainerKind.ACCESS_MDW) == ["trivial:workgroup-password(3)"]

    def test_cleartext_modify_password_is_named_for_its_application(self) -> None:
        gate = Gate(gate=GateType.MODIFY, recovery=RecoveryClass.READ)
        assert cli._build_tags([gate], ContainerKind.OLE_CFB, Product.WORD) == ["trivial:cleartext-write"]
        assert cli._build_tags([gate], ContainerKind.OLE_CFB, Product.POWERPOINT) == ["trivial:cleartext-modify"]

    def test_json_never_tags_a_protected_file_as_open(self) -> None:
        result = runner.invoke(cli.app, ["info", "--json", str(_JET_PASSWORD_MDB)])
        assert '"scheme": "jet-password"' in result.stderr
        assert '"scheme": "open"' not in result.stderr

    def test_workgroup_file_is_an_access_product(self) -> None:
        assert detect(_WORKGROUP).product is Product.ACCESS


class TestHashSelection:
    def test_crackable_document_open_hash_leads_over_one_hashcat_cannot_load(self) -> None:
        short = ExtractedHash(scheme=HashScheme.ODF, hashcat_mode=None, value="short-member")
        body = ExtractedHash(scheme=HashScheme.ODF, hashcat_mode=18400, value="content-xml")
        assert cli._hash_lines([short, body], use_unified=False) == ["content-xml", "short-member"]

    def test_document_open_hash_leads(self) -> None:
        vba = ExtractedHash(scheme=HashScheme.VBA_SHA1, hashcat_mode=110, value="vba-line", gate=GateType.VBA_PROJECT)
        opening = ExtractedHash(scheme=HashScheme.OFFICE_2013, hashcat_mode=9600, value="open-line", opt_value="open-unified")
        assert cli._hash_lines([vba, opening], use_unified=False) == ["open-line", "vba-line"]
        assert cli._hash_lines([vba, opening], use_unified=True) == ["open-unified", "vba-line"]

    def test_json_carries_every_hash(self) -> None:
        result = runner.invoke(cli.app, ["info", "--json", str(_ENCRYPTED_DOCX)])
        assert '"hashes": [' in result.stderr


class TestWordlist:
    @pytest.mark.parametrize(
        "content",
        [
            b"nope\nOpen1234_\n",
            b"\xef\xbb\xbfOpen1234_\nnope\n",
            "nope\r\nOpen1234_\r\n".encode("utf-16"),
            b"nope\r\nOpen1234_\r\n",
        ],
        ids=["utf8", "utf8-bom-first-line", "utf16", "crlf"],
    )
    def test_correct_password_is_found_whatever_the_encoding(self, content: bytes, tmp_path: Path) -> None:
        wordlist = tmp_path / "words.txt"
        wordlist.write_bytes(content)
        out = tmp_path / "out.docx"
        result = runner.invoke(cli.app, ["advanced", "decrypt", str(_ENCRYPTED_DOCX), str(out), "--wordlist", str(wordlist)])
        assert result.exit_code == EXIT_OK
        assert out.exists()

    def test_lines_that_are_not_utf8_are_kept_and_reported(self, tmp_path: Path) -> None:
        wordlist = tmp_path / "words.txt"
        wordlist.write_bytes(b"caf\xe9\nplain\n")
        assert cli._read_wordlist(wordlist) == ["café", "plain"]

    def test_password_may_contain_unicode_line_separators(self, tmp_path: Path) -> None:
        wordlist = tmp_path / "words.txt"
        wordlist.write_bytes("one two\nthree\n".encode())
        assert cli._read_wordlist(wordlist) == ["one two", "three"]


class TestZipClassification:
    def test_package_with_reordered_members_is_still_odf(self, tmp_path: Path) -> None:
        rezipped = _rezip(_ENCRYPTED_ODT, tmp_path / "rezipped.odt")
        assert rezipped.read_bytes()[30:38] != b"mimetype"
        assert classify_container(rezipped) is ContainerKind.ODF_ZIP
        assert detect(rezipped).encrypted is True

    def test_reordered_ooxml_package_is_still_ooxml(self, tmp_path: Path) -> None:
        rezipped = _rezip(_PROTECTED_XLSX, tmp_path / "rezipped.xlsx")
        assert classify_container(rezipped) is ContainerKind.OOXML_ZIP

    def test_ordinary_archive_is_not_an_office_file(self, tmp_path: Path) -> None:
        archive = tmp_path / "backup.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("notes.txt", "hello")
        assert classify_container(archive) is ContainerKind.UNKNOWN

    def test_truncated_package_keeps_its_container_so_it_can_be_reported(self, tmp_path: Path) -> None:
        data = _PROTECTED_XLSX.read_bytes()
        truncated = tmp_path / "cut.xlsx"
        truncated.write_bytes(data[: len(data) // 2])
        assert classify_container(truncated) is ContainerKind.OOXML_ZIP


class TestOneNoteTableOfContents:
    def test_toc_file_is_recognised_and_unprotected(self) -> None:
        toc = sorted((_CORPUS / "lab").glob("*.onetoc2"))[0]
        assert detect(toc).container is ContainerKind.ONENOTE
        result = runner.invoke(cli.app, ["info", str(toc)])
        assert result.exit_code == EXIT_OK
        assert "No protection" in result.stderr


# --- detail: verifiers stored on protection that is switched off ---------------


def test_detail_lists_a_verifier_left_on_switched_off_protection(tmp_path: Path):
    """A sheet whose lock is off is not protected, but the hash of its old password is still in the file."""
    source = _CORPUS / "protected" / "p-xlsx-sheet00-2016.xlsx"
    path = tmp_path / "switched-off.xlsx"
    with zipfile.ZipFile(source) as zin, zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == "xl/worksheets/sheet1.xml":
                assert data.count(b' sheet="1"') == 1
                data = data.replace(b' sheet="1"', b' sheet="0"')
            zout.writestr(info.filename, data)

    summary = runner.invoke(cli.app, ["info", str(path)])
    assert summary.exit_code == EXIT_OK
    assert "No protection" in summary.stderr
    assert summary.stdout.strip() == ""

    detail = runner.invoke(cli.app, ["advanced", "detail", str(path)])
    assert detail.exit_code == EXIT_OK
    text = " ".join(detail.stderr.split())
    assert "gates: none present" in text
    assert "not enforced (switched off); stored verifier: $office-protect$" in text
