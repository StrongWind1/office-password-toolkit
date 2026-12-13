"""CLI smoke tests via typer's runner."""

from __future__ import annotations

from typing import TYPE_CHECKING

from typer.testing import CliRunner

from office_password_toolkit.cli.app import app
from office_password_toolkit.constants import MAGIC_OLE_CFB

if TYPE_CHECKING:
    from pathlib import Path

runner = CliRunner()

# A real Word document with no protection of any kind.
_PLAIN_DOC = "tests/corpus/lab/o2003__clean_seed.doc"


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "office-password-toolkit" in result.stdout


def test_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    # Top-level commands: info, unlock, advanced.
    for command in ("info", "unlock", "advanced"):
        assert command in result.stdout


def test_info_command():
    # info exits 0 on successful detection regardless of hash presence.
    result = runner.invoke(app, ["info", _PLAIN_DOC])
    assert result.exit_code == 0


def test_info_reports_a_stub_compound_file_as_unreadable(tmp_path: Path):
    """A file that is only the compound-file signature cannot be examined, so it is not "no protection"."""
    f = tmp_path / "legacy.doc"
    f.write_bytes(MAGIC_OLE_CFB + b"\x00" * 32)
    result = runner.invoke(app, ["info", str(f)])
    assert result.exit_code == 1
    assert "No protection" not in result.stderr
    assert "Could not read this file" in result.stderr


def test_info_no_hash_flag():
    # With --no-hash, info suppresses hash stdout and exits 0.
    result = runner.invoke(app, ["info", "--no-hash", _PLAIN_DOC])
    assert result.exit_code == 0
