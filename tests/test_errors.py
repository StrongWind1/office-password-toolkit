# SPDX-License-Identifier: Apache-2.0
"""Tests for the shared error contract.

Three outcomes must never be confused: "no protection", "could not read the
file", and "wrong password". These tests pin the plumbing that keeps them apart
in the detection result and in every CLI command.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from office_password_toolkit import UnreadableFileError, WrongPasswordError, decrypt_file, detect
from office_password_toolkit.cli import app as cli
from office_password_toolkit.constants import EXIT_CRACK_REQUIRED, EXIT_ERROR, EXIT_OK, EXIT_UNSUPPORTED
from office_password_toolkit.formats.ole import OleHandler

runner = CliRunner()

_ENCRYPTED_DOC = Path("tests/corpus/encrypted/doc-open-rc4-2003.doc")
_ENCRYPTED_DOCX = Path("tests/corpus/encrypted/docx-open-agile-2013.docx")
_ENCRYPTED_ONE = Path("tests/corpus/encrypted/onenote-section-pw-2013.one")
_PASSWORD = "Open1234_"


def _raise(exc: Exception):
    def raiser(*_args, **_kwargs):
        raise exc

    return raiser


class TestExceptionTypes:
    def test_wrong_password_is_a_value_error(self) -> None:
        assert issubclass(WrongPasswordError, ValueError)

    def test_unreadable_is_not_a_value_error(self) -> None:
        # A broad ``except ValueError`` must not be able to swallow it.
        assert not issubclass(UnreadableFileError, ValueError)

    def test_real_wrong_password_raises_wrong_password_error(self, tmp_path: Path) -> None:
        with pytest.raises(WrongPasswordError):
            decrypt_file(_ENCRYPTED_DOCX, tmp_path / "out.docx", "definitely-not-the-password")


class TestDetectReportsUnreadable:
    def test_error_is_none_for_a_readable_file(self) -> None:
        result = detect(_ENCRYPTED_DOC)
        assert result.error is None
        assert result.encrypted is True

    def test_unreadable_container_sets_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(OleHandler, "is_encrypted", _raise(UnreadableFileError("directory is truncated")))
        result = detect(_ENCRYPTED_DOC)
        assert result.error == "directory is truncated"
        assert result.encrypted is False


class TestInfoDoesNotCallUnreadableFilesClean:
    def test_handler_failure_is_an_error_not_no_protection(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(OleHandler, "gates", _raise(ValueError("size limit exceeded")))
        result = runner.invoke(cli.app, ["info", str(_ENCRYPTED_DOC)])
        assert result.exit_code == EXIT_ERROR
        assert "No protection" not in result.stderr
        assert "size limit exceeded" in result.stderr
        assert "Could not read this file" in result.stderr

    def test_unreadable_from_handler_is_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(OleHandler, "gates", _raise(UnreadableFileError("compound file is truncated")))
        result = runner.invoke(cli.app, ["info", str(_ENCRYPTED_DOC)])
        assert result.exit_code == EXIT_ERROR
        assert "compound file is truncated" in result.stderr

    def test_detection_error_is_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(OleHandler, "is_encrypted", _raise(UnreadableFileError("sector chain is broken")))
        result = runner.invoke(cli.app, ["info", str(_ENCRYPTED_DOC)])
        assert result.exit_code == EXIT_ERROR
        assert "sector chain is broken" in result.stderr
        assert "No protection" not in result.stderr

    def test_batch_counts_the_error_and_still_reports_the_rest(self, monkeypatch: pytest.MonkeyPatch) -> None:
        real_gates = OleHandler.gates

        def gates(self, path):
            if path.name == _ENCRYPTED_DOC.name:
                raise UnreadableFileError("compound file is truncated")
            return real_gates(self, path)

        monkeypatch.setattr(OleHandler, "gates", gates)
        result = runner.invoke(cli.app, ["info", "-j", "1", str(_ENCRYPTED_DOC), str(_ENCRYPTED_DOCX)])
        assert result.exit_code == EXIT_ERROR
        assert "1 error" in result.stderr
        assert "unreadable" in result.stderr
        assert "$office-open$" in result.stdout

    def test_readable_file_still_exits_ok(self) -> None:
        result = runner.invoke(cli.app, ["info", str(_ENCRYPTED_DOC)])
        assert result.exit_code == EXIT_OK


class TestUnlockDoesNotCallUnreadableFilesClean:
    def test_unreadable_file_is_an_error(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(OleHandler, "gates", _raise(UnreadableFileError("compound file is truncated")))
        result = runner.invoke(cli.app, ["unlock", str(_ENCRYPTED_DOC), "-o", str(tmp_path / "out.doc")])
        assert result.exit_code == EXIT_ERROR
        assert "nothing to do" not in result.stderr
        assert "compound file is truncated" in result.stderr
        assert not (tmp_path / "out.doc").exists()


class TestAdvancedCommandsReportUnreadable:
    @pytest.mark.parametrize("command", ["detail", "verify", "collide"])
    def test_unreadable_file_exits_with_error(self, command: str, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(OleHandler, "gates", _raise(UnreadableFileError("compound file is truncated")))
        monkeypatch.setattr(OleHandler, "is_encrypted", lambda _self, _path: False)
        result = runner.invoke(cli.app, ["advanced", command, str(_ENCRYPTED_DOC)])
        assert result.exit_code == EXIT_ERROR
        assert "compound file is truncated" in result.stderr
        assert "unreadable" in result.stdout


class TestWrongPasswordIsDistinctFromFailure:
    def test_only_wrong_password_moves_to_the_next_candidate(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        tried: list[str] = []

        def fake_decrypt(_path, _out, password):
            tried.append(password)
            if password != "right":
                raise WrongPasswordError("no")

        monkeypatch.setattr(cli, "decrypt_file", fake_decrypt)
        assert cli._decrypt_with_candidates(_ENCRYPTED_DOCX, tmp_path / "o", ["a", "b", "right", "c"]) is True
        assert tried == ["a", "b", "right"]

    def test_other_failures_are_not_treated_as_a_wrong_password(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(cli, "decrypt_file", _raise(ValueError("key length must be greater than 0")))
        with pytest.raises(ValueError, match="key length"):
            cli._decrypt_with_candidates(_ENCRYPTED_DOCX, tmp_path / "o", ["a", "b"])

    def test_decrypt_command_reports_failure_not_crack_required(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(cli, "decrypt_file", _raise(ValueError("key length must be greater than 0")))
        result = runner.invoke(cli.app, ["advanced", "decrypt", str(_ENCRYPTED_DOCX), str(tmp_path / "o.docx"), "-p", _PASSWORD])
        assert result.exit_code == EXIT_UNSUPPORTED
        assert "Decryption failed" in result.stderr
        assert "cracking is required" not in result.stderr

    def test_decrypt_command_still_reports_crack_required_for_wrong_passwords(self, tmp_path: Path) -> None:
        result = runner.invoke(cli.app, ["advanced", "decrypt", str(_ENCRYPTED_DOCX), str(tmp_path / "o.docx"), "-p", "nope"])
        assert result.exit_code == EXIT_CRACK_REQUIRED
        assert "cracking is required" in result.stderr


class TestVerifyPassword:
    def test_correct_password_on_a_format_without_decrypt(self) -> None:
        # OneNote sections can be verified but not decrypted here; the password
        # must still be reported as correct.
        result = runner.invoke(cli.app, ["advanced", "verify", str(_ENCRYPTED_ONE), "-p", _PASSWORD])
        assert result.exit_code == EXIT_OK
        assert "password valid" in result.stdout

    def test_wrong_password_on_a_format_without_decrypt(self) -> None:
        result = runner.invoke(cli.app, ["advanced", "verify", str(_ENCRYPTED_ONE), "-p", "nope"])
        assert result.exit_code == EXIT_CRACK_REQUIRED
        assert "password invalid" in result.stdout

    def test_untestable_password_is_not_reported_as_invalid(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(cli, "decrypt_file", _raise(NotImplementedError("decryption is not implemented for this scheme")))
        result = runner.invoke(cli.app, ["advanced", "verify", str(_ENCRYPTED_DOCX), "-p", _PASSWORD])
        assert result.exit_code == EXIT_UNSUPPORTED
        assert "password not tested" in result.stdout
        assert "password invalid" not in result.stdout
