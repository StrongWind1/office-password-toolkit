# SPDX-License-Identifier: Apache-2.0
"""Tests for the Jet ULS (User-Level Security) 3DES password codec.

Test vectors were generated on a Windows XP SP3 lab VM running Access 2003 SP3
via DAO.DBEngine.36 ``CreateUser`` calls.  The 40-byte ``MSysAccounts.Password``
fields were extracted from the resulting ``.mdw`` workgroup files with Jackcess
4.0.11 + jackcess-encrypt 4.0.4 (CryptCodecProvider).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from office_password_toolkit.crypto.ciphers import rc4, tripledes_ecb_encrypt
from office_password_toolkit.crypto.uls import (
    WORKGROUP_KEY,
    WorkgroupIdentity,
    decode_password,
    decode_pid,
    decode_workgroup_identity,
    encode_password,
    encode_sid,
    is_blank,
    is_mdw,
    parse_mdw,
)


# --- Single-character password vectors (passwords 'a' through 'p') ---------
# Created as users ua-up in Fresh.mdw on a lab VM (XP SP3, Access 2003).
# The password is the single lowercase letter; the engine uppercases it.

_SINGLE_CHAR_VECTORS: dict[str, str] = {
    "a": "acb29254de02720e" + "6952ad67f3d5e1e6" * 4,
    "b": "863e10ec9df6edd0" + "6952ad67f3d5e1e6" * 4,
    "c": "8f0982ca56c50bcf" + "6952ad67f3d5e1e6" * 4,
    "d": "8366753a91e9fe08" + "6952ad67f3d5e1e6" * 4,
    "e": "2b4696d796adadcd" + "6952ad67f3d5e1e6" * 4,
    "f": "5e22ab25bc6d839f" + "6952ad67f3d5e1e6" * 4,
    "g": "19c7d633cad0a0e8" + "6952ad67f3d5e1e6" * 4,
    "h": "3d63eab9578e0266" + "6952ad67f3d5e1e6" * 4,
    "i": "f9dc35ce891bfaa5" + "6952ad67f3d5e1e6" * 4,
    "j": "81a420ad1d5950c9" + "6952ad67f3d5e1e6" * 4,
    "k": "18cc1bd308c041b5" + "6952ad67f3d5e1e6" * 4,
    "l": "601b8238fe693220" + "6952ad67f3d5e1e6" * 4,
    "m": "9fade5de81f3599b" + "6952ad67f3d5e1e6" * 4,
    "n": "6f78050bb18782b0" + "6952ad67f3d5e1e6" * 4,
    "o": "61a723b552483d92" + "6952ad67f3d5e1e6" * 4,
    "p": "8382dc028d5af24e" + "6952ad67f3d5e1e6" * 4,
}

# --- Multi-character password vectors (from System-vectors.mdw) -------------

_MULTI_CHAR_VECTORS: dict[str, str] = {
    "TestPw1": "da203f8e0bd06174e697af638a2a22e4" + "6952ad67f3d5e1e6" * 3,
    "UserPw2": "64c80c84477acb532d92f726400acb9b" + "6952ad67f3d5e1e6" * 3,
    "P@ss!": "cf53e4e95cbefa15837eb22095b4b641" + "6952ad67f3d5e1e6" * 3,
}

# --- Blank password ---------------------------------------------------------

_BLANK_HEX: str = "6952ad67f3d5e1e6" * 5


class TestDecodePassword:
    """Verify 3DES-EDE2 decode against real vectors."""

    @pytest.mark.parametrize("password", sorted(_SINGLE_CHAR_VECTORS.keys()))
    def test_single_char(self, password: str) -> None:
        field = bytes.fromhex(_SINGLE_CHAR_VECTORS[password])
        assert decode_password(field) == password.upper()

    @pytest.mark.parametrize("password", sorted(_MULTI_CHAR_VECTORS.keys()))
    def test_multi_char(self, password: str) -> None:
        field = bytes.fromhex(_MULTI_CHAR_VECTORS[password])
        assert decode_password(field) == password

    def test_blank_password(self) -> None:
        field = bytes.fromhex(_BLANK_HEX)
        assert decode_password(field) == ""

    def test_blank_is_detected(self) -> None:
        field = bytes.fromhex(_BLANK_HEX)
        assert is_blank(field) is True

    def test_non_blank_is_detected(self) -> None:
        field = bytes.fromhex(_SINGLE_CHAR_VECTORS["a"])
        assert is_blank(field) is False


class TestEncodePassword:
    """Verify the encode (inverse) round-trips correctly."""

    @pytest.mark.parametrize("password", sorted(_SINGLE_CHAR_VECTORS.keys()))
    def test_single_char_roundtrip(self, password: str) -> None:
        field = bytes.fromhex(_SINGLE_CHAR_VECTORS[password])
        # DAO uppercased these before storing, so encode the uppercase version.
        encoded = encode_password(password.upper())
        assert encoded == field

    @pytest.mark.parametrize("password", sorted(_MULTI_CHAR_VECTORS.keys()))
    def test_multi_char_roundtrip(self, password: str) -> None:
        field = bytes.fromhex(_MULTI_CHAR_VECTORS[password])
        encoded = encode_password(password)
        assert encoded == field
        assert decode_password(encoded) == password

    def test_blank_roundtrip(self) -> None:
        encoded = encode_password("")
        assert encoded == bytes.fromhex(_BLANK_HEX)

    def test_case_preserving(self) -> None:
        lower = encode_password("testpw1")
        upper = encode_password("TESTPW1")
        mixed = encode_password("TestPw1")
        assert lower != upper
        assert decode_password(lower) == "testpw1"
        assert decode_password(upper) == "TESTPW1"
        assert decode_password(mixed) == "TestPw1"

    def test_decode_encode_identity(self) -> None:
        for password in ["Hello", "x", "LongPassword20ch"]:
            field = encode_password(password)
            decoded = decode_password(field)
            assert decoded == password


class TestJet3Password:
    """Verify Jet 3 (Access 95/97) password decode with 16-byte fields."""

    def test_jet3_roundtrip(self) -> None:
        for password in ["HELLO", "test", "x"]:
            encoded = encode_password(password, jet3=True)
            assert len(encoded) == 16
            decoded = decode_password(encoded, jet3=True)
            assert decoded == password

    def test_jet3_blank(self) -> None:
        blank = WORKGROUP_KEY * 2
        assert decode_password(blank, jet3=True) == ""


# --- Workgroup identity ------------------------------------------------------
# Admins group SID read from tests/corpus/lab/o2003__system_plain.mdw: a 0x01
# marker byte, 12 encrypted blocks, and the first 5 bytes of a 13th. A default
# workgroup stores each of its three identity fields as a single space.

_DEFAULT_ADMINS_SID = bytes.fromhex("01db879320814fab38df561a17236a4b1172cc76e4776cb172df561a17236a4b11df561a17236a4b11df561a17236a4b11df561a17236a4b1172cc76e4776cb172df561a17236a4b11df561a17236a4b11df561a17236a4b11df561a17236a4b11df561a1723")
_DEFAULT_IDENTITY = WorkgroupIdentity(workgroup_id=" ", owner_name=" ", organisation=" ")
_SYNTH_IDENTITY = WorkgroupIdentity(workgroup_id="WG-1234", owner_name="Example Owner", organisation="Example Org")


def _admins_sid(identity: WorkgroupIdentity) -> bytes:
    """Build an Admins SID as the engine does: marker byte, then the encrypted identity cut to 101 bytes.

    The three fields sit at fixed offsets in a space-padded buffer, each followed by a NUL.
    """
    from office_password_toolkit.crypto.uls import _WORKGROUP_IDENTITY_KEY

    plain = bytearray(b" " * 104)
    for offset, text in ((0x00, identity.workgroup_id), (0x15, identity.owner_name), (0x3D, identity.organisation)):
        plain[offset : offset + len(text) + 1] = text.encode("ascii") + b"\x00"
    cipher = b"".join(tripledes_ecb_encrypt(_WORKGROUP_IDENTITY_KEY, bytes(plain[i : i + 8])) for i in range(0, len(plain), 8))
    return b"\x01" + cipher[:101]


class TestWorkgroupIdentity:
    """Verify workgroup identity decode from the Admins group SID."""

    def test_engine_written_sid(self) -> None:
        assert decode_workgroup_identity(_DEFAULT_ADMINS_SID) == _DEFAULT_IDENTITY

    def test_builder_reproduces_engine_written_sid(self) -> None:
        assert _admins_sid(_DEFAULT_IDENTITY) == _DEFAULT_ADMINS_SID

    def test_known_identity(self) -> None:
        assert decode_workgroup_identity(_admins_sid(_SYNTH_IDENTITY)) == _SYNTH_IDENTITY

    def test_matches_parse_mdw(self) -> None:
        result = parse_mdw(_MDW_PLAIN.read_bytes())
        assert result is not None
        assert result.workgroup == decode_workgroup_identity(_DEFAULT_ADMINS_SID)

    @pytest.mark.parametrize("jet3", [True, False])
    def test_jet3_argument_is_deprecated_and_ignored(self, jet3: bool) -> None:
        with pytest.warns(DeprecationWarning, match="jet3"):
            assert decode_workgroup_identity(_DEFAULT_ADMINS_SID, jet3=jet3) == _DEFAULT_IDENTITY

    def test_sid_without_a_full_payload_returns_none(self) -> None:
        assert decode_workgroup_identity(_DEFAULT_ADMINS_SID[:96]) is None

    def test_builtin_two_byte_sid_returns_none(self) -> None:
        assert decode_workgroup_identity(b"\x02\x01") is None


class TestPidDecode:
    """Verify PID recovery from SID fields."""

    def test_builtin_short_sid(self) -> None:
        assert decode_pid(b"\x03\x01") == ""

    def test_empty_input(self) -> None:
        assert decode_pid(b"") == ""

    def test_real_corpus_user_pid(self) -> None:
        sid = bytes.fromhex("fe0d6c45be36ae669bf6ee043efe666e76700982de968e463d70")
        assert decode_pid(sid) == "CorpusPID1234"

    def test_real_test_user_pid(self) -> None:
        sid = bytes.fromhex("fe0c2aee39ccaf2335b0f39e938e25589f21f257e9149f")
        assert decode_pid(sid) == "TestPID45678"


class TestSidEncode:
    """Verify full SID generation from PID + account name (forward direction)."""

    def test_byte_identical_ua(self) -> None:
        from office_password_toolkit.crypto.uls import encode_sid

        expected = bytes.fromhex("fe0822143fb17177ad037a44")
        assert encode_sid("PIDA1234", "ua") == expected

    def test_byte_identical_corpus_user(self) -> None:
        from office_password_toolkit.crypto.uls import encode_sid

        expected = bytes.fromhex("fe0d6c45be36ae669bf6ee043efe666e76700982de968e463d70")
        assert encode_sid("CorpusPID1234", "corpus_user") == expected

    def test_byte_identical_test_user(self) -> None:
        from office_password_toolkit.crypto.uls import encode_sid

        expected = bytes.fromhex("fe0c2aee39ccaf2335b0f39e938e25589f21f257e9149f")
        assert encode_sid("TestPID45678", "test_user") == expected

    def test_roundtrip_encode_decode(self) -> None:
        from office_password_toolkit.crypto.uls import encode_sid

        for pid, name in [("MyPID1234", "admin"), ("ABCDE", "testuser"), ("LongPID567890", "user1")]:
            sid = encode_sid(pid, name)
            assert decode_pid(sid) == pid


class TestMdwDetection:
    """Verify MDW file signature detection."""

    def test_valid_signature(self) -> None:
        header = b"\x00\x01\x00\x00Jet System DB" + b"\x00" * 200
        assert is_mdw(header) is True

    def test_invalid_signature(self) -> None:
        header = b"\x00\x01\x00\x00Standard Jet DB" + b"\x00" * 200
        assert is_mdw(header) is False

    def test_too_short(self) -> None:
        assert is_mdw(b"\x00\x01") is False


_CORPUS = Path(__file__).parent / "corpus"
_MDW_PLAIN = _CORPUS / "lab" / "o2003__system_plain.mdw"
_MDW_ULS = _CORPUS / "lab" / "o2003__system_uls_pw.mdw"
_MDW_MANY = _CORPUS / "lab" / "o2003__system_uls_many.mdw"
_JET3_ACCOUNTS_TABLE = _CORPUS / "lab" / "o2003__mdb-jet3-v30-encoded-accounts.mdb"


# --- Synthetic workgroup builder ---------------------------------------------
# Writes a structurally valid Jet file: header with an encoding key, real
# table-definition pages, and RC4-encoded data pages. It exists to place the
# row states an engine only produces incidentally (relocated rows, deleted
# slots, pages owned by another table) at known positions.

_SYNTH_KEY = 0x5A3C9E17
_SLOT_DELETED = 0xC000
_SLOT_POINTER = 0x4000
_SLOT_RELOCATED = 0x8000
_ACCOUNTS_TABLE_PAGE = 2
_OTHER_TABLE_PAGE = 1


def _synth_row(layout, name, *, group=False, password=None, sid=b"\x03\x01"):
    """Serialise one MSysAccounts row with columns Name, SID, Password, FGroup."""
    width = layout.width
    fields = [name.encode(layout.encoding), sid, b"" if password is None else encode_password(password, jet3=width == 1)]
    offsets = [width]
    for field in fields:
        offsets.append(offsets[-1] + len(field))
    null_mask = 0b0011 | (0b0100 if password is not None else 0) | (0b1000 if group else 0)
    tail = b"".join(offset.to_bytes(width, "little") for offset in reversed(offsets)) + len(fields).to_bytes(width, "little") + bytes([null_mask])
    return (4).to_bytes(width, "little") + b"".join(fields) + tail


def _synth_table_page(layout, columns, row_count):
    """Build a table-definition page from ``(name, column_number, var_index)`` tuples."""
    page = bytearray(layout.page_size)
    page[0] = 0x02
    page[layout.table_row_count : layout.table_row_count + 4] = row_count.to_bytes(4, "little")
    page[layout.table_column_count : layout.table_column_count + 2] = len(columns).to_bytes(2, "little")
    for index, (_, number, var_index) in enumerate(columns):
        entry = layout.table_columns + index * layout.column_entry_size
        page[entry + layout.column_number : entry + layout.column_number + 2] = number.to_bytes(2, "little")
        page[entry + layout.column_var_index : entry + layout.column_var_index + 2] = var_index.to_bytes(2, "little")
    cursor = layout.table_columns + len(columns) * layout.column_entry_size
    for name, _, _ in columns:
        raw = name.encode(layout.encoding)
        page[cursor : cursor + layout.width + len(raw)] = len(raw).to_bytes(layout.width, "little") + raw
        cursor += layout.width + len(raw)
    return bytes(page)


def _synth_data_page(layout, owner, rows):
    """Build a data page from ``(slot_flags, body)`` tuples, packed down from the page end."""
    page = bytearray(layout.page_size)
    page[0:2] = b"\x01\x01"
    page[4:8] = owner.to_bytes(4, "little")
    page[layout.data_row_count : layout.data_row_count + 2] = len(rows).to_bytes(2, "little")
    end = layout.page_size
    for slot, (flags, body) in enumerate(rows):
        start = end - len(body)
        page[start:end] = body
        entry = layout.data_row_count + 2 + 2 * slot
        page[entry : entry + 2] = (start | flags).to_bytes(2, "little")
        end = start
    return bytes(page)


def _synth_file(layout, version, pages):
    """Assemble header page 0 plus RC4-encoded pages 1..n."""
    header = bytearray(layout.page_size)
    header[0x04 : 0x04 + 13] = b"Jet System DB"
    header[0x14] = version
    region = bytearray(90)
    region[0x3E - 0x18 : 0x3E - 0x18 + 4] = _SYNTH_KEY.to_bytes(4, "little")
    header[0x18 : 0x18 + 90] = rc4(b"\xc7\xda\x39\x6b", bytes(region))
    encoded = [rc4((_SYNTH_KEY ^ number).to_bytes(4, "little"), page) for number, page in enumerate(pages, start=1)]
    return bytes(header) + b"".join(encoded)


def _synth_workgroup(layout, version, *, declared_rows=5):
    """Five live accounts over three data pages, plus rows that must not be reported."""

    def row(name, **fields):
        return _synth_row(layout, name, **fields)

    relocated_to_page_5_row_0 = bytes([0]) + (5).to_bytes(3, "little")
    pages = [
        _synth_table_page(layout, [("Id", 0, 0), ("Name", 1, 0)], 1),
        _synth_table_page(layout, [("FGroup", 3, 3), ("Name", 0, 0), ("Password", 2, 2), ("SID", 1, 1)], declared_rows),
        _synth_data_page(
            layout,
            _ACCOUNTS_TABLE_PAGE,
            [
                (0, row("Admins", group=True, sid=_admins_sid(_SYNTH_IDENTITY))),
                (0, row("Users", group=True)),
                (_SLOT_DELETED, row("ghost", password="Dead")),
                (0, row("alice", password="Secret1", sid=encode_sid("PidAlice", "alice"))),
                (_SLOT_POINTER, relocated_to_page_5_row_0),
            ],
        ),
        _synth_data_page(layout, _ACCOUNTS_TABLE_PAGE, [(0, row("bob", password="Hunter2", sid=encode_sid("PidBob12", "bob")))]),
        _synth_data_page(layout, _ACCOUNTS_TABLE_PAGE, [(_SLOT_RELOCATED, row("moved", password="Moved3"))]),
        _synth_data_page(layout, _OTHER_TABLE_PAGE, [(0, row("intruder", password="Nope"))]),
    ]
    return _synth_file(layout, version, pages)


@pytest.fixture(params=["jet3", "jet4"])
def engine(request):
    """``(layout, header version byte)`` for each supported Jet engine."""
    from office_password_toolkit.crypto import uls

    return (uls._JET3, 0x00) if request.param == "jet3" else (uls._JET4, 0x01)


class TestSyntheticWorkgroup:
    """Verify page walking and row-state handling on a hand-built workgroup, for Jet 3 and Jet 4."""

    def test_reads_accounts_from_every_owned_page(self, engine) -> None:
        result = parse_mdw(_synth_workgroup(*engine))
        assert result is not None
        assert result.jet3 is (engine[1] == 0x00)
        assert [a.name for a in result.accounts] == ["Admins", "Users", "alice", "moved", "bob"]

    def test_deleted_row_is_skipped(self, engine) -> None:
        result = parse_mdw(_synth_workgroup(*engine))
        assert result is not None
        assert "ghost" not in {a.name for a in result.accounts}

    def test_relocated_row_is_reported_once(self, engine) -> None:
        result = parse_mdw(_synth_workgroup(*engine))
        assert result is not None
        assert [a.password for a in result.accounts if a.name == "moved"] == ["Moved3"]

    def test_page_of_another_table_is_ignored(self, engine) -> None:
        result = parse_mdw(_synth_workgroup(*engine))
        assert result is not None
        assert "intruder" not in {a.name for a in result.accounts}

    def test_group_flag_comes_from_the_row(self, engine) -> None:
        result = parse_mdw(_synth_workgroup(*engine))
        assert result is not None
        assert {a.name for a in result.accounts if a.is_group} == {"Admins", "Users"}

    def test_passwords_and_pids(self, engine) -> None:
        result = parse_mdw(_synth_workgroup(*engine))
        assert result is not None
        assert {a.name: (a.password, a.pid) for a in result.accounts if not a.is_group} == {
            "alice": ("Secret1", "PidAlice"),
            "moved": ("Moved3", ""),
            "bob": ("Hunter2", "PidBob12"),
        }

    def test_workgroup_identity_from_admins_sid(self, engine) -> None:
        result = parse_mdw(_synth_workgroup(*engine))
        assert result is not None
        assert result.workgroup == _SYNTH_IDENTITY

    def test_complete_enumeration_does_not_warn(self, engine, caplog: pytest.LogCaptureFixture) -> None:
        parse_mdw(_synth_workgroup(*engine))
        assert caplog.records == []

    def test_row_count_mismatch_warns(self, engine, caplog: pytest.LogCaptureFixture) -> None:
        result = parse_mdw(_synth_workgroup(*engine, declared_rows=9))
        assert result is not None
        assert len(result.accounts) == 5
        assert "declares 9 rows but 5 were decoded" in caplog.text

    def test_unsupported_engine_version_returns_none(self, engine) -> None:
        assert parse_mdw(_synth_workgroup(engine[0], 0x02)) is None

    def test_missing_accounts_table_returns_none(self, engine) -> None:
        layout, version = engine
        data = _synth_file(layout, version, [_synth_table_page(layout, [("Id", 0, 0), ("Name", 1, 0)], 1)])
        assert parse_mdw(data) is None


class TestJet3Vba:
    """A Jet 3 database has no VBA PROJECT stream; ``DPB=`` bytes lying in a page are not a project lock."""

    def test_stray_dpb_bytes_in_a_jet3_page_are_not_a_vba_gate(self, tmp_path: Path) -> None:
        from office_password_toolkit.crypto.uls import _JET3, _JetFile, _uint
        from office_password_toolkit.formats.access import AccessHandler
        from office_password_toolkit.models import GateType

        source = _CORPUS / "lab" / "o2003__db2.mdb"  # Access 97 format: modules live in MSysModules2
        data = bytearray(source.read_bytes())
        jet = _JetFile(bytes(data), _JET3)
        dpb_line = b'\r\nDPB="D0D224C725C725C7"\r\n'
        # Write the line into the unused gap of a data page: after its row-offset table, below its lowest row.
        for number in range(1, jet.page_count):
            page = jet.page(number)
            rows = _uint(page, _JET3.data_row_count, 2)
            gap = _JET3.data_row_count + 2 + 2 * rows
            if page[0] == 0x01 and rows and _uint(page, 2, 2) >= len(dpb_line):
                start = number * _JET3.page_size + gap
                data[start : start + len(dpb_line)] = dpb_line
                break
        else:
            pytest.fail("no data page with room for the stray line")
        path = tmp_path / "jet3_stray_dpb.mdb"
        path.write_bytes(bytes(data))
        assert dpb_line in path.read_bytes()
        assert GateType.VBA_PROJECT not in [gate.gate for gate in AccessHandler().gates(source)]
        assert GateType.VBA_PROJECT not in [gate.gate for gate in AccessHandler().gates(path)]
        assert AccessHandler().extract(path) == []


class TestMdwCorpus:
    """Verify MDW parsing against the two real .mdw files in tests/corpus/lab/."""

    def test_plain_mdw_parses(self) -> None:
        result = parse_mdw(_MDW_PLAIN.read_bytes())
        assert result is not None
        assert not result.jet3

    def test_plain_mdw_has_builtin_accounts(self) -> None:
        result = parse_mdw(_MDW_PLAIN.read_bytes())
        assert result is not None
        names = {a.name.lower() for a in result.accounts}
        assert "admin" in names

    def test_plain_mdw_no_passwords(self) -> None:
        result = parse_mdw(_MDW_PLAIN.read_bytes())
        assert result is not None
        pw_accounts = [a for a in result.accounts if a.password]
        assert pw_accounts == []

    def test_uls_mdw_parses(self) -> None:
        result = parse_mdw(_MDW_ULS.read_bytes())
        assert result is not None
        assert not result.jet3

    def test_uls_mdw_recovers_all_passwords(self) -> None:
        result = parse_mdw(_MDW_ULS.read_bytes())
        assert result is not None
        passwords = {a.name: a.password for a in result.accounts if a.password}
        assert passwords == {"admin": "TestPw1", "corpus_user": "UserPw2", "test_user": "P@ss!"}

    def test_uls_mdw_recovers_pids(self) -> None:
        result = parse_mdw(_MDW_ULS.read_bytes())
        assert result is not None
        pids = {a.name: a.pid for a in result.accounts if a.pid}
        assert pids["corpus_user"] == "CorpusPID1234"
        assert pids["test_user"] == "TestPID45678"

    def test_uls_mdw_classifies_groups(self) -> None:
        result = parse_mdw(_MDW_ULS.read_bytes())
        assert result is not None
        groups = {a.name for a in result.accounts if a.is_group}
        assert "Users" in groups
        assert "admin" not in groups

    def test_uls_mdw_identifies_builtins(self) -> None:
        result = parse_mdw(_MDW_ULS.read_bytes())
        assert result is not None
        builtins = {a.name for a in result.accounts if a.is_builtin}
        assert "admin" in builtins
        assert "corpus_user" not in builtins

    def test_plain_mdw_workgroup_identity_is_default(self) -> None:
        result = parse_mdw(_MDW_PLAIN.read_bytes())
        assert result is not None
        assert result.workgroup is not None
        assert result.workgroup.workgroup_id.strip() == ""
        assert result.workgroup.owner_name.strip() == ""
        assert result.workgroup.organisation.strip() == ""


# --- Large workgroup ---------------------------------------------------------
# o2003__system_uls_many.mdw was written by DAO 3.6 (Jet 4) on a lab VM: 28
# groups and 140 users were appended to a copy of o2003__system_plain.mdw, then
# every 7th user was deleted. DAO itself reports 123 users and 30 groups, and
# the stored passwords were confirmed by logging on through the engine.


def _many_password(index: int) -> str:
    return f"{index}-Pw!xQzKjLmNoPqRsTuV"[: (index - 1) % 20 + 1]


_MANY_USERS: dict[str, tuple[str, str]] = {f"user{i:03d}": (f"UsrPid{i:03d}", _many_password(i)) for i in range(1, 141) if i % 7}
_MANY_GROUPS: dict[str, str] = {f"grp{i:02d}": f"GrpPid{i:03d}" for i in range(1, 29)}
_MANY_DELETED: set[str] = {f"user{i:03d}" for i in range(7, 141, 7)}


class TestMdwLargeWorkgroup:
    """Verify a workgroup whose accounts span several data pages is enumerated in full."""

    def test_enumerates_every_user(self) -> None:
        result = parse_mdw(_MDW_MANY.read_bytes())
        assert result is not None
        users = [a.name for a in result.accounts if not a.is_group]
        assert len(users) == 123
        assert set(users) == {"admin", "Creator", "Engine", *_MANY_USERS}

    def test_enumerates_every_group(self) -> None:
        result = parse_mdw(_MDW_MANY.read_bytes())
        assert result is not None
        groups = [a.name for a in result.accounts if a.is_group]
        assert len(groups) == 30
        assert set(groups) == {"Admins", "Users", *_MANY_GROUPS}

    def test_recovers_every_password(self) -> None:
        result = parse_mdw(_MDW_MANY.read_bytes())
        assert result is not None
        passwords = {a.name: a.password for a in result.accounts if a.password}
        assert passwords == {name: password for name, (_, password) in _MANY_USERS.items()}

    def test_recovers_every_pid(self) -> None:
        result = parse_mdw(_MDW_MANY.read_bytes())
        assert result is not None
        pids = {a.name: a.pid for a in result.accounts if a.pid}
        assert pids == {**{name: pid for name, (pid, _) in _MANY_USERS.items()}, **_MANY_GROUPS}

    def test_deleted_users_are_not_reported(self) -> None:
        result = parse_mdw(_MDW_MANY.read_bytes())
        assert result is not None
        assert _MANY_DELETED.isdisjoint(a.name for a in result.accounts)

    def test_enumeration_is_complete(self, caplog: pytest.LogCaptureFixture) -> None:
        parse_mdw(_MDW_MANY.read_bytes())
        assert caplog.records == []

    def test_accounts_span_several_pages(self) -> None:
        from office_password_toolkit.crypto.uls import _ACCOUNT_COLUMNS, _JET4, _JetFile

        located = _JetFile(_MDW_MANY.read_bytes(), _JET4).find_table(_ACCOUNT_COLUMNS)
        assert located is not None
        assert len(located[1]) > 1


# --- Engine-written Jet 3 pages ----------------------------------------------
# The lab's Jet 4 engine cannot produce a Jet 3 workgroup file, but it can write
# an encoded Jet 3 database. o2003__mdb-jet3-v30-encoded-accounts.mdb holds a
# table with the MSysAccounts columns: 210 rows inserted through DAO 3.6, every
# 7th deleted, and every 25th given a longer SID so the engine relocated it.


def _jet3_table_expected() -> dict[str, tuple[bool, bytes | None, bytes]]:
    expected: dict[str, tuple[bool, bytes | None, bytes]] = {}
    for i in range(1, 211):
        if i % 7 == 0:
            continue
        is_group = i % 6 == 0
        password = None if is_group else f"P{i}_abcdefghijklmnop"[:16].encode()
        sid = f"G{i}-{'x' * 180}-end" if i % 25 == 0 else f"S{i}-ABCDEFGHIJKLMNOPQRSTUVWXYZ"[: 2 + i % 25]
        expected[f"acct{i:03d}"] = (is_group, password, sid.encode())
    return expected


class TestJet3EngineWrittenPages:
    """Verify the Jet 3 page, table-definition and row layout against real engine output."""

    @staticmethod
    def _open():
        from office_password_toolkit.crypto.uls import _ACCOUNT_COLUMNS, _JET3, _JetFile

        jet = _JetFile(_JET3_ACCOUNTS_TABLE.read_bytes(), _JET3)
        located = jet.find_table(_ACCOUNT_COLUMNS)
        assert located is not None
        return jet, *located

    def test_every_live_row_matches_what_the_engine_stored(self) -> None:
        jet, table, pages = self._open()
        columns = table.columns
        rows = {row.value(columns["Name"]).decode("cp1252"): (row.flag(columns["FGroup"]), row.value(columns["Password"]), row.value(columns["SID"])) for row in jet.rows(pages)}
        assert rows == _jet3_table_expected()

    def test_row_count_matches_table_definition(self) -> None:
        jet, table, pages = self._open()
        assert table.row_count == 180
        assert sum(1 for _ in jet.rows(pages)) == 180

    def test_pages_are_encoded(self) -> None:
        jet, _, pages = self._open()
        assert jet._key != 0
        assert len(pages) > 1

    def test_fixture_contains_relocated_and_deleted_rows(self) -> None:
        from office_password_toolkit.crypto.uls import _row_slot, _uint

        jet, _, pages = self._open()
        flags = []
        for number in pages:
            page = jet.page(number)
            flags += [_row_slot(jet.layout, page, slot)[0] for slot in range(_uint(page, jet.layout.data_row_count, 2))]
        assert flags.count(_SLOT_POINTER) == flags.count(_SLOT_RELOCATED) > 0
        assert flags.count(_SLOT_DELETED) == 30


class TestMdwParseExtended:
    """Verify MDW file parsing with extra .mdw files from lab VMs (skipped if absent)."""

    def test_parse_fresh_mdw(self) -> None:
        mdw_path = Path("/tmp/mdw_vectors/corpus/gen/Fresh.mdw")
        if not mdw_path.exists():
            pytest.skip("Lab MDW file not available")
        result = parse_mdw(mdw_path.read_bytes())
        assert result is not None
        assert not result.jet3
        passwords = {a.name: a.password for a in result.accounts if a.password}
        assert len(passwords) >= 16


class TestWorkgroupKey:
    """Verify workgroup key constant matches msjet40.dll."""

    def test_length(self) -> None:
        assert len(WORKGROUP_KEY) == 8

    def test_value(self) -> None:
        assert WORKGROUP_KEY == bytes.fromhex("6952ad67f3d5e1e6")
