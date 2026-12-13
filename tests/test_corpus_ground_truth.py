"""Ground truth: ``tests/corpus/passwords.json`` checked against the files it describes.

``passwords.json`` is what the rest of the suite trusts, so it is tested here on
its own terms: every entry must name a file that exists, and every open password
must be the one the file accepts while a wrong password is refused. Nothing in
this module reads ``INFO.md`` or any other page the toolkit writes about the
corpus; those record the toolkit's answers and cannot vouch for them.

Scope. Open passwords of compound-file documents (legacy RC4 and XOR, and
ECMA-376 packages) and Access databases are checked here; OpenDocument, OneNote
and Outlook entries are checked next to their handlers (``test_odf_structure``,
``test_pst_onenote_structure``). The agile parameter sweep is 3840 files that
differ only in their descriptor, so a fixed sample of it is verified; every
other open password is verified in full. Protection passwords are checked on a
fixed sample of the salted verifiers, by deriving the stored digest again.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import olefile
import pytest

from office_password_toolkit.crypto import ecma376, protection
from office_password_toolkit.decrypt import decrypt_file
from office_password_toolkit.defaults import default_passwords
from office_password_toolkit.detect import detect
from office_password_toolkit.errors import WrongPasswordError
from office_password_toolkit.formats import handler_for
from office_password_toolkit.formats.ole import OleHandler
from office_password_toolkit.models import ContainerKind, GateType, RecoveryClass

CORPUS = Path(__file__).parent / "corpus"
PASSWORDS: dict[str, str] = json.loads((CORPUS / "passwords.json").read_text())

_DECOY = "☃ not the password"
_SWEEP = re.compile(r"-open-agile-[a-z0-9]+-[a-z0-9]+-(?:cbc|cfb)-s\d+-salt\d+-props-(?:on|off)-2016\.")
_SWEEP_STEP = 97  # every 97th sweep file: 40 files spread over every hash, cipher and spin count

# PowerPoint encrypts a presentation that has only a modify password with its
# built-in password and stores the modify password in clear. The entry for these
# files is that modify password, not an open password.
_MODIFY_ONLY = {"encrypted/m-ppt-modify-2003.ppt", "encrypted/p-ppt-modify-2003.ppt", "encrypted/ppt-modify-2003.ppt"}


def _listed(directory: str) -> list[str]:
    """Return the files of one corpus directory that ``passwords.json`` has an entry for, in name order.

    The names come from the directory, not from the password list, so that a file
    path is never derived from the mapping that holds the passwords.
    """
    names = sorted(f"{directory}/{path.name}" for path in (CORPUS / directory).iterdir() if path.is_file())
    return [rel for rel in names if rel in PASSWORDS]


def _is_document(rel: str) -> bool:
    """Whether an entry is a compound-file document or an Access database (the scope of this module)."""
    return detect(CORPUS / rel).container in (ContainerKind.OLE_CFB, ContainerKind.ACCESS)


def _open_entries() -> list[str]:
    """Entries under ``encrypted/`` and ``lab/`` in scope: all of them outside the sweep, a fixed sample inside it."""
    listed = [rel for rel in _listed("encrypted") + _listed("lab") if rel not in _MODIFY_ONLY]
    sweep = [rel for rel in listed if _SWEEP.search(rel)]
    others = [rel for rel in listed if not _SWEEP.search(rel) and _is_document(rel)]
    return others + sweep[::_SWEEP_STEP]


def _encryption_info(path: Path) -> ecma376.EncryptionInfo | None:
    """Return the ECMA-376 descriptor of a compound file that wraps an encrypted package, else ``None``."""
    if not olefile.isOleFile(str(path)):
        return None
    with olefile.OleFileIO(str(path)) as ole:
        if not ole.exists("EncryptionInfo"):
            return None
        return ecma376.parse_encryption_info(ole.openstream("EncryptionInfo").read())


def _decrypts(path: Path, password: str, tmp_path: Path) -> bool:
    """Whether the toolkit decrypts the file when given ``password`` (it also tries the built-in passwords)."""
    try:
        decrypt_file(path, tmp_path / f"out{path.suffix}", password)
    except WrongPasswordError:
        return False
    return True


def test_every_entry_names_a_file_in_the_corpus() -> None:
    assert [rel for rel in PASSWORDS if not (CORPUS / rel).is_file()] == []


def test_sweep_sample_is_large_enough() -> None:
    sweep = [rel for rel in _listed("encrypted") if _SWEEP.search(rel)]
    assert len(sweep) == 3840
    assert len(sweep[::_SWEEP_STEP]) == 40


@pytest.mark.parametrize("rel", _open_entries())
def test_listed_open_password_is_the_one_the_file_accepts(rel: str, tmp_path: Path) -> None:
    path = CORPUS / rel
    password = PASSWORDS[rel]
    info = _encryption_info(path)
    if info is not None:
        # The verifier check tests exactly one password, so a pass is a statement about this password.
        assert ecma376.verify_password(info, password), f"{rel}: the listed password does not open the file"
        return
    assert _decrypts(path, password, tmp_path), f"{rel}: the listed password does not open the file"
    if password in default_passwords():
        return  # a built-in password: the file opens without asking, so nothing can be "refused"
    # Decryption tries the built-in passwords too, so a file that opens with one of them would
    # "accept" anything. A wrong password must be refused for the listed one to mean something.
    assert not _decrypts(path, _DECOY, tmp_path), f"{rel}: opens with any password, so the listed one proves nothing"


def test_verifier_check_refuses_a_wrong_password() -> None:
    """The one-password check used above is not vacuous: it refuses a wrong password on a real file."""
    info = _encryption_info(CORPUS / "encrypted" / "example_password.docx")
    assert info is not None
    assert ecma376.verify_password(info, PASSWORDS["encrypted/example_password.docx"]) is True
    assert ecma376.verify_password(info, _DECOY) is False


@pytest.mark.parametrize("rel", sorted(_MODIFY_ONLY))
def test_listed_modify_password_is_the_one_stored_in_the_presentation(rel: str) -> None:
    gates = OleHandler().gates(CORPUS / rel)
    (modify,) = [gate for gate in gates if gate.gate is GateType.MODIFY]
    assert repr(PASSWORDS[rel]) in modify.note
    (opened,) = [gate for gate in gates if gate.gate is GateType.OPEN]
    assert opened.recovery is RecoveryClass.DEFAULT


# --- protection passwords ------------------------------------------------------

_PROTECT_LINE = re.compile(r"^\$office-protect\$\*(?P<algorithm>[a-z0-9-]+)\*(?P<kdf>iso|crypt)\*(?P<spin>\d+)\*(?P<salt>[0-9a-f]*)\*(?P<digest>[0-9a-f]+)$")
_PROTECT_STEP = 8  # every eighth package that stores a salted verifier, across Word, Excel and PowerPoint


def _salted_verifiers(path: Path) -> list[re.Match[str]]:
    """Return the salted protection verifiers a package stores, as parsed self-describing lines."""
    handler = handler_for(detect(path).container)
    assert handler is not None
    lines = [extracted.opt_value or extracted.value for extracted in handler.extract(path)]
    return [match for match in map(_PROTECT_LINE.match, lines) if match is not None]


def _protection_entries() -> list[str]:
    """A fixed sample of the OOXML packages under ``protected/`` that store a salted verifier.

    Packages that hold only Excel's 16-bit verifier are left out: thousands of
    passwords satisfy one, so a match there would prove nothing about the entry.
    """
    packages = [rel for rel in _listed("protected") if detect(CORPUS / rel).container is ContainerKind.OOXML_ZIP]
    return [rel for rel in packages if _salted_verifiers(CORPUS / rel)][::_PROTECT_STEP]


@pytest.mark.parametrize("rel", _protection_entries())
def test_listed_protection_password_reproduces_a_stored_digest(rel: str) -> None:
    """A wrong password cannot reproduce a salted digest, so one match proves the entry."""
    password = PASSWORDS[rel]
    verifiers = _salted_verifiers(CORPUS / rel)
    derive = {"iso": protection.iso_protection_hash, "crypt": protection.crypt_protection_hash}
    assert any(derive[v["kdf"]](password, bytes.fromhex(v["salt"]), int(v["spin"]), v["algorithm"]) == bytes.fromhex(v["digest"]) for v in verifiers), f"{rel}: the listed password matches none of the {len(verifiers)} stored verifier(s)"
