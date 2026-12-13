# SPDX-License-Identifier: Apache-2.0
"""Microsoft Project password decode (Props-based XOR+permutation).

MPP files store password data in a binary Props stream within the OLE directory.
The root-level Props stream (``Props9``/``Props12``/``Props14``) is always plaintext
and contains the password flag, encryption code, and password data block. The
password itself is XOR-masked with ``0xFF - encryption_code`` and scattered across
16 fixed offsets in a 64-byte block (the PASSWORD_MASK permutation).

This is NOT real encryption -- the XOR key is embedded in the same file. Recovery
is instantaneous (DECODE class). The algorithm is ported from MPXJ's
``MPPUtility.decodePassword()`` and ``Props.java`` (LGPL-2.1).

No published [MS-*] spec exists for this format.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    import olefile

logger = logging.getLogger(__name__)

# --- Props key constants (MPXJ PropsKey enum, net.sf.mpxj.mpp.Props) ---

PROPS_KEY_PASSWORD_FLAG: Final = 0x35400000  # 1-byte flag: bit 0 = open password, bit 1 = write reservation
PROPS_KEY_PASSWORD_DATA: Final = 0x35400004  # 64-byte XOR-masked open-password block
PROPS_KEY_WRITE_PASSWORD_DATA: Final = 0x35400005  # 64-byte XOR-masked write-reservation password block
PROPS_KEY_ENCRYPTION_CODE: Final = 0x35400007  # 1-byte encryption code used to derive the XOR mask

# --- Props stream names per MPP version ---
# The OLE directory entry whose name is the space-padded version string holds the
# binary Props data. Keys are the raw directory names from MPP9/12/14 files.

MPP9_DIRECTORY: Final = "   19"  # format marker of MPP9 (Project 2000-2003)
MPP14_DIRECTORY: Final = "   114"  # format marker of MPP14 (Project 2010+)

_PROPS_STREAMS: Final[dict[str, str]] = {
    MPP9_DIRECTORY: "Props9",  # MPP9 (Project 2000-2003)
    "   112": "Props12",  # MPP12 (Project 2007)
    MPP14_DIRECTORY: "Props14",  # MPP14 (Project 2010+)
}

# --- Password decode constants (MPXJ MPPUtility.decodePassword) ---

_PASSWORD_BLOCK_SIZE: Final = 64  # fixed size of the XOR-masked password block
_PASSWORD_MASK: Final = (60, 30, 48, 2, 6, 14, 8, 22, 44, 12, 38, 10, 62, 16, 34, 24)  # byte offsets within the block where password characters are stored
_PROPS_HEADER_SIZE: Final = 16  # Props stream header length (includes magic + item count)
_PROPS_ITEM_PREFIX_SIZE: Final = 12  # per-item prefix: 4B size + 4B key + 4B attrib


def parse_props(data: bytes) -> dict[int, bytes]:
    """Parse a Props9/Props12/Props14 binary stream into key-value pairs.

    Layout (MPXJ Props.java): 16-byte header, LE u16 item count at offset 12.
    Each item: LE i32 size, LE i32 key, LE i32 attrib (ignored), then `size`
    bytes of value data with 1-byte alignment padding when size is odd.
    """
    if len(data) < _PROPS_HEADER_SIZE:
        return {}
    header_count = int.from_bytes(data[12:14], "little")
    result: dict[int, bytes] = {}
    offset = _PROPS_HEADER_SIZE
    for _ in range(header_count):
        if offset + _PROPS_ITEM_PREFIX_SIZE > len(data):
            break
        item_size = int.from_bytes(data[offset : offset + 4], "little", signed=True)
        item_key = int.from_bytes(data[offset + 4 : offset + 8], "little", signed=True)
        offset += _PROPS_ITEM_PREFIX_SIZE
        if item_size < 1 or offset + item_size > len(data):
            break
        result[item_key & 0xFFFFFFFF] = data[offset : offset + item_size]
        offset += item_size
        if item_size % 2 != 0:
            offset += 1
    logger.debug("props: %d items parsed from %d bytes", len(result), len(data))
    return result


def locate_props_stream(ole: olefile.OleFileIO, mpp_dir: str) -> bytes | None:
    """Read the root-level Props stream for the given MPP version directory."""
    stream_name = _PROPS_STREAMS.get(mpp_dir)
    if stream_name is None:
        return None
    try:
        if not ole.exists(stream_name):
            logger.debug("props stream %s not found", stream_name)
            return None
        return bytes(ole.openstream(stream_name).read())
    except (OSError, ValueError, KeyError):
        return None


def password_flag(props: dict[int, bytes]) -> int:
    """Read the PASSWORD_FLAG byte: bit 0 = open password, bit 1 = write reservation."""
    raw = props.get(PROPS_KEY_PASSWORD_FLAG)
    if raw is None or len(raw) < 1:
        return 0
    return raw[0]


def has_open_password(props: dict[int, bytes]) -> bool:
    """Whether bit 0 of PASSWORD_FLAG is set (open password present)."""
    return bool(password_flag(props) & 0x01)


def has_write_reservation(props: dict[int, bytes]) -> bool:
    """Whether bit 1 of PASSWORD_FLAG is set (write-reservation password present)."""
    return bool(password_flag(props) & 0x02)


def _decode_password_block(props: dict[int, bytes], props_key: int) -> str | None:
    """Shared XOR+permutation decode for both open and write-reservation passwords."""
    block_raw = props.get(props_key)
    if block_raw is None or len(block_raw) < _PASSWORD_BLOCK_SIZE:
        return None
    code_raw = props.get(PROPS_KEY_ENCRYPTION_CODE)
    code = code_raw[0] if code_raw is not None and len(code_raw) >= 1 else 0
    mask = (0xFF - code) & 0xFF if code != 0 else 0
    block = bytearray(block_raw[:_PASSWORD_BLOCK_SIZE])
    for i in range(_PASSWORD_BLOCK_SIZE):
        block[i] ^= mask
    chars: list[str] = []
    for offset in _PASSWORD_MASK:
        ch = block[offset]
        if ch == 0x00:
            break
        chars.append(chr(ch))
    password = "".join(chars)
    return password or None


def decode_mpp9_password(props: dict[int, bytes]) -> str | None:
    """Recover the MPP9 open password from the Props data (DECODE, not crack).

    Algorithm (MPXJ MPPUtility.decodePassword): read the ENCRYPTION_CODE byte,
    compute ``mask = 0xFF - code``, XOR-decode the 64-byte password block, then
    read single-byte characters at the 16 PASSWORD_MASK offsets until a null byte.
    Returns None if the password data is absent or too short.
    """
    if not has_open_password(props):
        return None
    result = _decode_password_block(props, PROPS_KEY_PASSWORD_DATA)
    if result is not None:
        logger.debug("mpp9 decode: recovered %d-char password", len(result))
    return result


def decode_mpp9_write_password(props: dict[int, bytes]) -> str | None:
    """Recover the MPP9 write-reservation password (same XOR+permutation at a different key)."""
    if not has_write_reservation(props):
        return None
    return _decode_password_block(props, PROPS_KEY_WRITE_PASSWORD_DATA)


def detect_mpp_version(ole: olefile.OleFileIO) -> str | None:
    """Return the MPP version directory name if this OLE file is a Project file."""
    try:
        top_streams = {entry[0] for entry in ole.listdir(streams=True, storages=True) if entry}
    except (OSError, ValueError):
        return None
    for mpp_dir in _PROPS_STREAMS:
        if mpp_dir in top_streams:
            return mpp_dir
    return None


# --- Version-aware password state ---------------------------------------------


@dataclass(frozen=True)
class PasswordState:
    """What a Project file's Props stream says about one of its two passwords.

    ``present`` is whether the password is in force. ``password`` is its value for
    the one format that stores it reversibly (MPP9). ``handled`` is ``False`` for the
    later formats, whose password scheme is not implemented: nothing can be decoded,
    extracted or removed for them.
    """

    present: bool = False
    password: str | None = None
    handled: bool = True


def format_label(mpp_dir: str) -> str:
    """Return the format name (``MPP9`` / ``MPP12`` / ``MPP14``) for a version directory."""
    return _PROPS_STREAMS[mpp_dir].replace("Props", "MPP")


def read_props(ole: olefile.OleFileIO, mpp_dir: str) -> dict[int, bytes]:
    """Read and parse the root Props stream of a Project file.

    Raises:
        ValueError: If the stream is absent, unreadable, or shorter than its header.

    """
    data = locate_props_stream(ole, mpp_dir)
    if data is None or len(data) < _PROPS_HEADER_SIZE:
        msg = f"Project file has no readable {_PROPS_STREAMS.get(mpp_dir, 'Props')} stream"
        raise ValueError(msg)
    return parse_props(data)


def open_password_state(props: dict[int, bytes], mpp_dir: str) -> PasswordState:
    """Report the open ("protection") password of a Project file.

    Only MPP9 stores the password in the reversible XOR+permutation block. For that
    format a set flag with no decodable password means no password is in force. The
    block has another meaning in later formats and is never decoded for them: MPP12
    is password-protected whenever the flag is set, and MPP14 whenever the flag is
    set and the password-data item exists (without it the file opens unprompted).
    """
    if not has_open_password(props):
        return PasswordState()
    if mpp_dir == MPP9_DIRECTORY:
        password = decode_mpp9_password(props)
        return PasswordState(present=password is not None, password=password)
    if mpp_dir == MPP14_DIRECTORY and PROPS_KEY_PASSWORD_DATA not in props:
        return PasswordState()
    return PasswordState(present=True, handled=False)


def write_password_state(props: dict[int, bytes], mpp_dir: str) -> PasswordState:
    """Report the write-reservation password of a Project file (decoded for MPP9 only)."""
    if not has_write_reservation(props):
        return PasswordState()
    if mpp_dir == MPP9_DIRECTORY:
        password = decode_mpp9_write_password(props)
        return PasswordState(present=password is not None, password=password)
    return PasswordState(present=True, handled=False)
