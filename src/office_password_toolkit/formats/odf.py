# SPDX-License-Identifier: Apache-2.0
"""OpenDocument handler -- ``.odt`` / ``.ods`` / ``.odp`` (ODF-ZIP container).

An ODF file is a plain PKZIP archive (stdlib :mod:`zipfile`), never OLE/CFB and
never an OPC package. The handler reads four things from it:

* **Document-open encryption** -- ``<manifest:encryption-data>`` blocks in
  ``META-INF/manifest.xml`` (OASIS *OpenDocument v1.3 Part 2: Packages*
  Section 4). Either each document member is encrypted in place, or one member
  named ``encrypted-package`` holds a complete inner package (LibreOffice 24.2
  and later). In the second form the decrypted member *is* the document, so
  :meth:`OdfHandler.decrypt` writes it out as the result. A package whose key
  is wrapped with OpenPGP, or that names an algorithm outside the known set, is
  reported as encrypted but not recoverable with a password.
* **Sheet, section and workbook-structure protection** -- the
  ``table:protected`` / ``text:protected`` / ``table:structure-protected``
  flags on ``<table:table>``, ``<text:section>`` and ``<office:spreadsheet>``
  (Part 3 Sections 9.1.2, 5.4 and 3.7), each with an optional
  ``*:protection-key`` digest of the password. They are looked for in
  ``content.xml`` and ``styles.xml`` of the document and of every embedded
  object. The body is plaintext, so each one can be stripped.
* **Password to modify** -- the ``ModifyPasswordInfo`` item set LibreOffice
  keeps in ``settings.xml``. It is a stored verifier, not encryption, and can
  be stripped as well.
* Nothing else: change-tracking keys, Basic library passwords and document
  signatures are not examined.

Protected elements are found with a namespace-aware parse, and the same parse
supplies the byte position of every element that :meth:`OdfHandler.bypass`
rewrites, so a strip touches exactly the elements :meth:`OdfHandler.gates`
reported. Members protected by document-open encryption are opaque until the
package is decrypted.

All crypto lives in :mod:`office_password_toolkit.crypto.odf`; this file is the
container glue -- ZIP reading, gate enumeration and the mimetype-first
repackage.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import io
import logging
import re
import shutil
import xml.parsers.expat
import zipfile
import zlib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from typing_extensions import override

from office_password_toolkit.crypto import odf
from office_password_toolkit.errors import UnreadableFileError, WrongPasswordError
from office_password_toolkit.formats.base import FormatHandler
from office_password_toolkit.models import ContainerKind, ExtractedHash, Gate, GateType, HashScheme, RecoveryClass

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

# --- Container constants ---

# Fixed member names inside an ODF package (Part 2 Section 3). ``mimetype`` must
# be the first entry and stored uncompressed; the manifest is always cleartext.
_MANIFEST_PATH: Final = "META-INF/manifest.xml"
_MIMETYPE_NAME: Final = "mimetype"
_CONTENT_NAME: Final = "content.xml"
_STYLES_NAME: Final = "styles.xml"
_SETTINGS_NAME: Final = "settings.xml"
# LibreOffice's whole-package encryption keeps the real package in this member.
_INNER_PACKAGE_NAME: Final = "encrypted-package"

# Largest member this handler loads into memory. It applies to each member that
# is actually read, never to the archive as a whole: members that are only
# copied to the output are streamed.
_MAX_MEMBER_BYTES: Final = 1024 * 1024 * 1024

# Bytes of an encrypted member a Blowfish / AES-CBC hash line carries.
_HASH_PREFIX_BYTES: Final = 1024

# What :mod:`zipfile` raises for a member it cannot deliver: a damaged entry, a
# bad CRC, a truncated stream, ZIP-level encryption, an unknown compression.
_MEMBER_READ_ERRORS: Final = (OSError, zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, NotImplementedError)

# --- XML names ---

_NS_OFFICE: Final = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
_NS_TABLE: Final = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"
_NS_TEXT: Final = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
_NS_CONFIG: Final = "urn:oasis:names:tc:opendocument:xmlns:config:1.0"
_NS_LOEXT: Final = "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0"

# expat joins namespace URI, local name and prefix with this character. U+001F
# cannot occur in an XML document, so it cannot occur in any of the three.
_NS_SEPARATOR: Final = "\x1f"
_PREFIX_PART: Final = 2  # index of the prefix in "uri SEP local SEP prefix"

_ATTR_KEY: Final = "protection-key"
_ATTR_KEY_ALGORITHM: Final = "protection-key-digest-algorithm"
_ATTR_KEY_ALGORITHM_2: Final = "protection-key-digest-algorithm-2"
_MODIFY_SET_NAME: Final = "ModifyPasswordInfo"

# One attribute inside a start tag: leading white space, name, ``=``, quoted value.
_TAG_NAME: Final = re.compile(rb"<[^\s/>]+")
_TAG_ATTRIBUTE: Final = re.compile(rb"""(\s+)([^\s=/>]+)\s*=\s*(?:"[^"]*"|'[^']*')""")
_TAG_CLOSE: Final = re.compile(rb"\s*/?>")


@dataclass(frozen=True)
class _Carrier:
    """An element type that can carry a protection flag and key."""

    gate: GateType
    flag: tuple[str, str]  # (namespace, local name) of the boolean attribute
    noun: str


# The elements reported as gates. The key attributes share the flag's namespace.
_CARRIERS: Final[dict[tuple[str, str], _Carrier]] = {
    (_NS_TABLE, "table"): _Carrier(GateType.PROTECT_SHEET, (_NS_TABLE, "protected"), "table"),
    (_NS_TEXT, "section"): _Carrier(GateType.SECTION, (_NS_TEXT, "protected"), "section"),
    (_NS_OFFICE, "spreadsheet"): _Carrier(GateType.PROTECT_WORKBOOK, (_NS_TABLE, "structure-protected"), "workbook structure"),
}

_GATE_NOTES: Final[dict[GateType, str]] = {
    GateType.PROTECT_SHEET: "ODF sheet protection -- the body is plaintext; strip the flag",
    GateType.SECTION: "ODF section protection -- the body is plaintext; strip the flag",
    GateType.PROTECT_WORKBOOK: "ODF workbook structure protection -- the body is plaintext; strip the flag",
    GateType.MODIFY: "ODF password to modify -- a verifier in settings.xml, the document is plaintext; strip the record",
}


@dataclass(frozen=True)
class _TagEdit:
    """A start tag whose flag attribute is cleared and whose key attributes are deleted."""

    offset: int
    flag: bytes  # the flag attribute's name as written, prefix included
    drop: frozenset[bytes]  # the key attributes' names as written


@dataclass(frozen=True)
class _SpanEdit:
    """A byte range that is deleted (a whole element)."""

    start: int
    end: int


@dataclass(frozen=True)
class _Protection:
    """One protected element found in a package member."""

    gate: GateType
    where: str
    verifier: odf.OdfHashLine | None
    edit: _TagEdit | _SpanEdit


@dataclass(frozen=True)
class _ScannedMember:
    """A plaintext XML member and the protections found in it."""

    name: str
    data: bytes
    protections: list[_Protection]


@dataclass(frozen=True)
class _RepackagePlan:
    """Inputs for a mimetype-first ODF rebuild.

    :attr:`replacements` maps a member name to the bytes that replace its stored
    content (decrypted plaintext, a rewritten XML stream, or the manifest
    without its ``<encryption-data>`` blocks); every other member is copied.
    """

    replacements: dict[str, bytes]


# --- ZIP reading ---


def _open_archive(path: Path) -> zipfile.ZipFile:
    """Open ``path`` as a ZIP archive, raising :class:`UnreadableFileError` when it is not one."""
    try:
        return zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as exc:
        msg = f"{path} could not be read as a ZIP package: {exc}"
        raise UnreadableFileError(msg) from exc


def _member_info(archive: zipfile.ZipFile, name: str) -> zipfile.ZipInfo:
    """Return the directory entry for ``name``, raising :class:`UnreadableFileError` when it is absent."""
    try:
        return archive.getinfo(name)
    except KeyError as exc:
        msg = f"package member {name!r} is named in the manifest but missing from the archive"
        raise UnreadableFileError(msg) from exc


def _read_member(archive: zipfile.ZipFile, name: str, limit: int | None = None) -> bytes:
    """Return the bytes of member ``name``, or its first ``limit`` bytes.

    A whole member larger than :data:`_MAX_MEMBER_BYTES` is refused. Every
    failure raises :class:`UnreadableFileError`: the caller needed this member,
    so "could not read" must not look like "nothing there".
    """
    info = _member_info(archive, name)
    if limit is None and info.file_size > _MAX_MEMBER_BYTES:
        msg = f"package member {name!r} is {info.file_size} bytes, over the {_MAX_MEMBER_BYTES}-byte limit for a member read into memory; it was not examined"
        raise UnreadableFileError(msg)
    try:
        with archive.open(info) as stream:
            return stream.read() if limit is None else stream.read(limit)
    except _MEMBER_READ_ERRORS as exc:
        msg = f"package member {name!r} could not be read: {exc}"
        raise UnreadableFileError(msg) from exc


def _member_name(entry: odf.OdfEntry) -> str:
    """Return the ZIP member name for a manifest entry (``manifest:full-path`` without a leading slash)."""
    return entry.full_path.lstrip("/")


def _load_entries(archive: zipfile.ZipFile) -> list[odf.OdfEntry]:
    """Parse the manifest into one :class:`~crypto.odf.OdfEntry` per encrypted member.

    A package without a manifest has no encryption data and yields ``[]``. A
    manifest that cannot be parsed raises :class:`UnreadableFileError`, as does
    an ``encrypted-package`` member the manifest does not mark as encrypted:
    LibreOffice would open that member as the document, and this handler does
    not look inside it.
    """
    names = set(archive.namelist())
    if _MANIFEST_PATH not in names:
        entries: list[odf.OdfEntry] = []
    else:
        try:
            entries = odf.parse_manifest(_read_member(archive, _MANIFEST_PATH))
        except (xml.parsers.expat.ExpatError, ValueError) as exc:
            msg = f"{_MANIFEST_PATH} could not be parsed: {exc}"
            raise UnreadableFileError(msg) from exc
    if _INNER_PACKAGE_NAME in names and all(_member_name(entry) != _INNER_PACKAGE_NAME for entry in entries):
        msg = f"the package holds an {_INNER_PACKAGE_NAME!r} member that the manifest does not mark as encrypted; the document inside it was not examined"
        raise UnreadableFileError(msg)
    return entries


def _extract_order(entries: list[odf.OdfEntry]) -> list[odf.OdfEntry]:
    """Return the encrypted entries with the canonical one first.

    ``content.xml`` (or the whole-package member) is the entry crackers key on
    and the one a password is confirmed against; the rest keep manifest order.
    """
    preferred = [entry for entry in entries if _member_name(entry) == _CONTENT_NAME]
    preferred += [entry for entry in entries if _member_name(entry) == _INNER_PACKAGE_NAME]
    return preferred + [entry for entry in entries if entry not in preferred]


# --- Document-open gate ---


def _profile_note(entry: odf.OdfEntry) -> str:
    """Describe the encryption of ``entry`` for the OPEN gate note."""
    start = "SHA-256" if entry.start_key in ("http://www.w3.org/2000/09/xmldsig#sha256", "http://www.w3.org/2001/04/xmlenc#sha256") else "SHA-1"
    kdf = "Argon2id" if odf.is_gap(entry) and entry.argon2_iterations is not None else f"PBKDF2-HMAC-SHA1 x{entry.iterations}"
    scope = "whole-package encryption (the document is the inner package in 'encrypted-package'); " if _member_name(entry) == _INNER_PACKAGE_NAME else ""
    return f"{scope}{start} start key + {kdf} + {entry.cipher}"


def _open_gate(archive: zipfile.ZipFile, entries: list[odf.OdfEntry]) -> Gate:
    """Build the document-open gate for an encrypted package.

    The gate is CRACK with a hashcat mode when some member's hash line is one a
    hashcat kernel confirms, CRACK without a mode when the password can only be
    tested by this toolkit, and NONE when no password can open the package (an
    OpenPGP-wrapped key) or its algorithms are not handled.
    """
    ordered = _extract_order(entries)
    primary = ordered[0]
    where = f"{_MANIFEST_PATH} <manifest:encryption-data> ({primary.full_path})"
    reason = odf.unsupported_reason(primary)
    if reason is not None:
        return Gate(gate=GateType.OPEN, recovery=RecoveryClass.NONE, where=where, note=f"encrypted, but not recoverable with a password by this toolkit: {reason}")
    modes = [odf.hashcat_mode(entry, _member_info(archive, _member_name(entry)).file_size) for entry in ordered]
    mode = next((found for found in modes if found is not None), None)
    suffix = f" (hashcat {mode})" if mode is not None else " -- decryptable with the password, no hashcat mode"
    return Gate(gate=GateType.OPEN, recovery=RecoveryClass.CRACK, scheme=HashScheme.ODF, hashcat_mode=mode, where=where, note=_profile_note(primary) + suffix)


def _open_hash(archive: zipfile.ZipFile, entry: odf.OdfEntry) -> ExtractedHash:
    """Build the hash line record for one encrypted member.

    An AES-GCM member is read whole, because its tag authenticates the whole
    stream; the other ciphers need the first 1024 stored bytes only. The
    hashcat-format line is emitted only together with a mode; a member hashcat
    cannot crack gets the self-describing line in both fields.
    """
    name = _member_name(entry)
    stored_size = _member_info(archive, name).file_size
    ciphertext = _read_member(archive, name) if odf.is_gap(entry) else _read_member(archive, name, _HASH_PREFIX_BYTES)
    filled = dataclasses.replace(entry, ciphertext=ciphertext)
    mode = odf.hashcat_mode(filled, stored_size)
    unified = odf.unified_odf_line(filled)
    value = odf.odf_hash_line(filled) if mode is not None else unified
    return ExtractedHash(scheme=HashScheme.ODF, hashcat_mode=mode, value=value, gate=GateType.OPEN, opt_value=unified)


# --- Protection scan (namespace-aware) ---


def _split_name(name: str) -> tuple[str, str, str]:
    """Split an expat name into ``(namespace URI, local name, prefix)``.

    With namespace processing and prefix reporting on, expat delivers
    ``uri SEP local SEP prefix``, ``uri SEP local`` for the default namespace,
    and the bare name for an unqualified one.
    """
    parts = name.split(_NS_SEPARATOR)
    if len(parts) == 1:
        return ("", parts[0], "")
    prefix = parts[_PREFIX_PART] if len(parts) > _PREFIX_PART else ""
    return (parts[0], parts[1], prefix)


class _Attributes:
    """The attributes of one start tag, addressable by ``(namespace, local name)``."""

    def __init__(self, attrs: dict[str, str]) -> None:
        """Index expat's attribute dict by expanded name."""
        self._values: dict[tuple[str, str], str] = {}
        self._written: dict[tuple[str, str], str] = {}
        for name, value in attrs.items():
            uri, local, prefix = _split_name(name)
            self._values[(uri, local)] = value
            self._written[(uri, local)] = f"{prefix}:{local}" if prefix else local

    def value(self, uri: str, local: str) -> str | None:
        """Return the attribute's value, or None when it is absent."""
        return self._values.get((uri, local))

    def written(self, uri: str, local: str) -> bytes | None:
        """Return the attribute's name as written in the document, or None when it is absent."""
        name = self._written.get((uri, local))
        return None if name is None else name.encode("utf-8")


def _decode_key(value: str | None) -> bytes | None:
    """Base64-decode a protection key; None when absent, empty or malformed."""
    if value is None or value == "":
        return None
    try:
        return base64.b64decode(value, validate=True) or None
    except ValueError:
        return None


class _ModifyCapture:
    """Collects the items of a ``ModifyPasswordInfo`` set while it is open."""

    def __init__(self, start: int, depth: int) -> None:
        """Remember where the set starts and how deep it sits."""
        self.start = start
        self.depth = depth
        self.items: dict[str, str] = {}
        self._item: str | None = None
        self._text: list[str] = []

    def open_item(self, name: str | None) -> None:
        """Start collecting the text of a ``<config:config-item>``."""
        self._item = name
        self._text = []

    def add_text(self, data: str) -> None:
        """Append character data to the open item."""
        if self._item is not None:
            self._text.append(data)

    def close_item(self) -> None:
        """Store the open item's text."""
        if self._item is not None:
            self.items[self._item] = "".join(self._text).strip()
        self._item = None

    def verifier(self) -> odf.OdfHashLine | None:
        """Format the collected record as a hash line, or None when it is incomplete."""
        count = self.items.get("iteration-count", "")
        iterations = int(count) if count.isascii() and count.isdigit() else 0
        return odf.modify_password_line(self.items.get("algorithm-name", ""), iterations, self.items.get("salt", ""), self.items.get("hash", ""))


class _ProtectionScanner:
    """Finds protected elements in one XML member.

    Driven by :mod:`xml.parsers.expat` with namespace processing, so an element
    is recognised by its namespace URI and local name whatever prefix the
    document uses. No tree is built and no external entity is resolved. For
    each protection it records the byte offset of the element, taken from the
    parser, which is what the strip later rewrites.
    """

    def __init__(self, parser: xml.parsers.expat.XMLParserType, member: str, data: bytes) -> None:
        """Bind to the running ``parser`` (for byte offsets) and the member being parsed."""
        self.protections: list[_Protection] = []
        self.root: tuple[str, str] | None = None
        self._parser = parser
        self._member = member
        self._data = data
        self._stack: list[tuple[str, str]] = []
        self._modify: _ModifyCapture | None = None

    def start_element(self, name: str, attrs: dict[str, str]) -> None:
        """Handle a start tag: note carriers of a protection flag and the modify-password set."""
        uri, local, prefix = _split_name(name)
        if self.root is None:
            self.root = (uri, local)
        parent = self._stack[-1] if self._stack else ("", "")
        self._stack.append((uri, local))
        attributes = _Attributes(attrs)
        if self._modify is not None:
            if (uri, local) == (_NS_CONFIG, "config-item"):
                self._modify.open_item(attributes.value(_NS_CONFIG, "name"))
            return
        if (uri, local) == (_NS_CONFIG, "config-item-set") and attributes.value(_NS_CONFIG, "name") == _MODIFY_SET_NAME:
            self._modify = _ModifyCapture(self._parser.CurrentByteIndex, len(self._stack))
            return
        carrier = _CARRIERS.get((uri, local))
        if carrier is not None and attributes.value(*carrier.flag) == "true":
            written = f"{prefix}:{local}" if prefix else local
            self._add_carrier(carrier, attributes, written, parent)

    def _add_carrier(self, carrier: _Carrier, attributes: _Attributes, written: str, parent: tuple[str, str]) -> None:
        """Record one element whose protection flag is set."""
        key_ns = carrier.flag[0]
        algorithm_2 = attributes.value(key_ns, _ATTR_KEY_ALGORITHM_2) or attributes.value(_NS_LOEXT, _ATTR_KEY_ALGORITHM_2) or ""
        key = _decode_key(attributes.value(key_ns, _ATTR_KEY))
        verifier = None if key is None else odf.protection_key_line(key, attributes.value(key_ns, _ATTR_KEY_ALGORITHM) or "", algorithm_2)
        drop = [attributes.written(key_ns, _ATTR_KEY), attributes.written(key_ns, _ATTR_KEY_ALGORITHM), attributes.written(key_ns, _ATTR_KEY_ALGORITHM_2), attributes.written(_NS_LOEXT, _ATTR_KEY_ALGORITHM_2)]
        flag = attributes.written(*carrier.flag) or b""
        noun = "sheet" if carrier.gate is GateType.PROTECT_SHEET and parent == (_NS_OFFICE, "spreadsheet") else carrier.noun
        label = attributes.value(key_ns, "name")
        described = f"{noun} {label!r}" if label is not None else noun
        edit = _TagEdit(offset=self._parser.CurrentByteIndex, flag=flag, drop=frozenset(name for name in drop if name is not None))
        self.protections.append(_Protection(gate=carrier.gate, where=f"{self._member} <{written}> {described}", verifier=verifier, edit=edit))

    def character_data(self, data: str) -> None:
        """Collect the text of a modify-password item."""
        if self._modify is not None:
            self._modify.add_text(data)

    def end_element(self, name: str) -> None:
        """Handle an end tag: close a modify-password item or the whole set."""
        _ = name
        capture = self._modify
        if capture is not None:
            if len(self._stack) == capture.depth:
                self._close_modify(capture)
            else:
                capture.close_item()
        self._stack.pop()

    def _close_modify(self, capture: _ModifyCapture) -> None:
        """Record the modify-password set that has just closed, with its byte span."""
        index = self._parser.CurrentByteIndex
        # For an empty-element tag the end event sits on the tag itself; otherwise
        # it sits on the "<" of the end tag, which has no attributes to step over.
        end = _start_tag_end(self._data, capture.start) if index == capture.start else self._data.find(b">", index) + 1
        where = f'{self._member} <config:config-item-set config:name="{_MODIFY_SET_NAME}">'
        self.protections.append(_Protection(gate=GateType.MODIFY, where=where, verifier=capture.verifier(), edit=_SpanEdit(start=capture.start, end=end)))
        self._modify = None


def _scan_member(member: str, data: bytes) -> _ProtectionScanner:
    """Parse one XML member and return the scanner holding what it found.

    Raises :class:`UnreadableFileError` when the member is not well-formed XML:
    its protection is then unknown, not absent.
    """
    parser = xml.parsers.expat.ParserCreate(namespace_separator=_NS_SEPARATOR)
    parser.namespace_prefixes = True
    parser.buffer_text = True
    scanner = _ProtectionScanner(parser, member, data)
    parser.StartElementHandler = scanner.start_element
    parser.EndElementHandler = scanner.end_element
    parser.CharacterDataHandler = scanner.character_data
    is_final = True  # the whole member is supplied at once
    try:
        parser.Parse(data, is_final)
    except xml.parsers.expat.ExpatError as exc:
        msg = f"package member {member!r} is not well-formed XML ({exc}); its protection could not be examined"
        raise UnreadableFileError(msg) from exc
    return scanner


def _scan_targets(archive: zipfile.ZipFile, hidden: set[str]) -> list[str]:
    """Return the plaintext members to scan for protection, in archive order.

    ``content.xml`` and ``styles.xml`` of the document and of every embedded
    object (sub-documents live in their own folders), plus the document's
    ``settings.xml``. Members under document-open encryption are left out.
    """
    targets: list[str] = []
    for name in archive.namelist():
        base = name.rsplit("/", 1)[-1]
        if name not in hidden and (name == _SETTINGS_NAME or base in (_CONTENT_NAME, _STYLES_NAME)):
            targets.append(name)
    return targets


def _scan_package(archive: zipfile.ZipFile, entries: list[odf.OdfEntry]) -> list[_ScannedMember]:
    """Scan every plaintext XML member that can carry protection.

    The document's own streams must be OpenDocument XML (a root element in the
    office namespace); anything else raises :class:`UnreadableFileError`. An
    embedded object's ``content.xml`` may legitimately be another vocabulary
    (MathML for a formula) and is then simply free of these protections.
    """
    hidden = {_member_name(entry) for entry in entries}
    scanned: list[_ScannedMember] = []
    for name in _scan_targets(archive, hidden):
        data = _read_member(archive, name)
        scanner = _scan_member(name, data)
        if "/" not in name and (scanner.root is None or scanner.root[0] != _NS_OFFICE):
            msg = f"package member {name!r} is not an OpenDocument stream (root element {scanner.root}); its protection could not be examined"
            raise UnreadableFileError(msg)
        scanned.append(_ScannedMember(name=name, data=data, protections=scanner.protections))
    return scanned


def _protection_gate(protection: _Protection) -> Gate:
    """Build the gate for one protected element."""
    verifier = protection.verifier
    note = _GATE_NOTES[protection.gate]
    if verifier is None:
        return Gate(gate=protection.gate, recovery=RecoveryClass.STRIP, where=protection.where, note=f"{note}; no password verifier is stored")
    return Gate(gate=protection.gate, recovery=RecoveryClass.STRIP, scheme=_verifier_scheme(verifier), hashcat_mode=verifier.hashcat_mode, where=protection.where, note=f"{note}; verifier: {verifier.description}")


def _verifier_scheme(verifier: odf.OdfHashLine) -> HashScheme:
    """Return the hash scheme a verifier line belongs to."""
    return HashScheme.OFFICE_SHEETPROT if verifier.office_protect else HashScheme.ODF_PROTECT


# --- XML rewriters (byte-accurate, no DOM round-trip) ---


def _start_tag_end(data: bytes, offset: int) -> int:
    """Return the offset just past the start tag that begins at ``offset``.

    Steps over the attributes one by one, so a ``>`` inside a quoted value does
    not end the tag early. Returns ``-1`` when the bytes at ``offset`` do not
    tokenise as a start tag (a document in an encoding that is not
    ASCII-compatible).
    """
    name = _TAG_NAME.match(data, offset)
    if name is None:
        return -1
    position = name.end()
    while (attribute := _TAG_ATTRIBUTE.match(data, position)) is not None:
        position = attribute.end()
    close = _TAG_CLOSE.match(data, position)
    return -1 if close is None else close.end()


def _rewrite_tag(data: bytes, edit: _TagEdit) -> tuple[int, int, bytes] | None:
    """Return ``(start, end, replacement)`` for the attribute list of one start tag.

    The flag attribute's value becomes ``false`` and the key attributes are
    removed; every other attribute is kept byte for byte. Returns None when the
    flag attribute is not found where the parser reported the element.
    """
    name = _TAG_NAME.match(data, edit.offset)
    if name is None:
        return None
    position = name.end()
    kept: list[bytes] = []
    cleared = False
    while (attribute := _TAG_ATTRIBUTE.match(data, position)) is not None:
        position = attribute.end()
        if attribute.group(2) == edit.flag:
            kept.append(attribute.group(1) + edit.flag + b'="false"')
            cleared = True
        elif attribute.group(2) not in edit.drop:
            kept.append(attribute.group(0))
    return (name.end(), position, b"".join(kept)) if cleared else None


def _strip_protections(member: _ScannedMember) -> bytes:
    """Return the member's XML with exactly the protections found in it removed.

    Each flag is set to ``false`` and its key attributes are deleted; a
    modify-password record is deleted as a whole element. Nothing else in the
    stream changes. The result is parsed again, and
    :class:`NotImplementedError` is raised when a protection is still there
    (the stream is not in an ASCII-compatible encoding, so its tags could not
    be rewritten in place).
    """
    splices: list[tuple[int, int, bytes]] = []
    for protection in member.protections:
        edit = protection.edit
        splice = (edit.start, edit.end, b"") if isinstance(edit, _SpanEdit) else _rewrite_tag(member.data, edit)
        if splice is None or splice[1] < splice[0]:
            msg = f"cannot remove the protection at {protection.where}: the element could not be located in the stream's bytes"
            raise NotImplementedError(msg)
        splices.append(splice)

    result = member.data
    for start, end, replacement in sorted(splices, reverse=True):
        result = result[:start] + replacement + result[end:]

    left = _scan_member(member.name, result).protections
    if left:
        msg = f"cannot remove the protection at {left[0].where}: it is still present after rewriting {member.name}"
        raise NotImplementedError(msg)
    return result


class _EncryptionDataSpanFinder:
    """Locate the byte spans of every ``<manifest:encryption-data>`` subtree.

    Uses expat's :attr:`CurrentByteIndex` to record the exact start/end offsets of
    each ``encryption-data`` element so we can splice them out of the original
    manifest bytes -- an XML-aware delete that never disturbs the surrounding
    prefixes, whitespace, or attribute quoting. The element is never nested, so a
    single pending-start marker is enough.
    """

    def __init__(self, parser: xml.parsers.expat.XMLParserType) -> None:
        """Bind to the running ``parser`` (needed for the byte-offset cursor)."""
        self.spans: list[tuple[int, int]] = []
        self._parser = parser
        self._pending_start: int | None = None

    def start_element(self, name: str, attrs: dict[str, str]) -> None:
        """Record the start offset when an ``encryption-data`` element opens."""
        _ = attrs
        if name.rsplit(":", 1)[-1] == "encryption-data":
            self._pending_start = self._parser.CurrentByteIndex

    def end_element(self, name: str) -> None:
        """Close the span at the end tag, capturing the full ``</...>`` sequence."""
        if name.rsplit(":", 1)[-1] == "encryption-data" and self._pending_start is not None:
            # CurrentByteIndex at end points at the "<" of the closing tag; add the
            # closing-tag width to cover "</manifest:encryption-data>".
            end = self._parser.CurrentByteIndex + len(f"</{name}>")
            self.spans.append((self._pending_start, end))
            self._pending_start = None


def _strip_encryption_data(manifest: bytes) -> bytes:
    """Return the manifest with every ``<manifest:encryption-data>`` block removed.

    Marks each member as stored-in-clear so a decrypted package round-trips as an
    ordinary ODF file. The ``manifest:size`` (plaintext length) attributes are left
    in place -- readers ignore them once the encryption block is gone.
    """
    parser = xml.parsers.expat.ParserCreate()
    finder = _EncryptionDataSpanFinder(parser)
    parser.StartElementHandler = finder.start_element
    parser.EndElementHandler = finder.end_element
    # expat's is_final flag is positional-only; pass it via a named local (ruff FBT003).
    is_final = True
    parser.Parse(manifest, is_final)

    # Splice the spans out back-to-front so earlier offsets stay valid.
    result = manifest
    for start, end in sorted(finder.spans, reverse=True):
        result = result[:start] + result[end:]
    return result


# --- Repackaging ---


def _target_info(info: zipfile.ZipInfo, *, replaced: bool) -> zipfile.ZipInfo:
    """Return the directory entry to write for a source entry.

    ``mimetype`` is always STORED, a replaced member is DEFLATE-compressed, and a
    copied member keeps its own method when that is STORED or DEFLATE.
    """
    target = zipfile.ZipInfo(info.filename, date_time=info.date_time)
    target.external_attr = info.external_attr
    if info.filename == _MIMETYPE_NAME:
        target.compress_type = zipfile.ZIP_STORED
    elif replaced or info.compress_type != zipfile.ZIP_STORED:
        target.compress_type = zipfile.ZIP_DEFLATED
    else:
        target.compress_type = zipfile.ZIP_STORED
    return target


def _copy_member(archive: zipfile.ZipFile, writer: zipfile.ZipFile, info: zipfile.ZipInfo, replacement: bytes | None) -> None:
    """Write one member to ``writer``: the replacement bytes, or a streamed copy of the source."""
    target = _target_info(info, replaced=replacement is not None)
    if replacement is not None or info.is_dir():
        writer.writestr(target, replacement or b"")
        return
    try:
        with archive.open(info) as source, writer.open(target, "w", force_zip64=info.file_size >= zipfile.ZIP64_LIMIT) as sink:
            shutil.copyfileobj(source, sink)
    except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, NotImplementedError) as exc:
        msg = f"package member {info.filename!r} could not be read: {exc}"
        raise UnreadableFileError(msg) from exc


def _repackage(archive: zipfile.ZipFile, out: Path, plan: _RepackagePlan) -> None:
    """Write the open package to ``out`` as a valid ODF-ZIP applying ``plan``'s edits.

    Enforces the two ODF packaging invariants: ``mimetype`` is written first and
    STORED; the other members follow in their original order. Members named in
    :attr:`_RepackagePlan.replacements` get their new bytes; the rest are
    streamed across, so their size is not limited. The input is never modified,
    and a failed write leaves no partial output behind.
    """
    infos = archive.infolist()
    ordered = [info for info in infos if info.filename == _MIMETYPE_NAME] + [info for info in infos if info.filename != _MIMETYPE_NAME]
    try:
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as writer:
            for info in ordered:
                _copy_member(archive, writer, info, plan.replacements.get(info.filename))
    except BaseException:
        with contextlib.suppress(OSError):
            out.unlink()
        raise


def _write_inner_package(inner: bytes, out: Path) -> None:
    """Write the decrypted ``encrypted-package`` member to ``out`` as the document.

    Raises ``ValueError`` when the plaintext is not a ZIP archive: the password
    was confirmed, so the member itself is damaged.
    """
    if not zipfile.is_zipfile(io.BytesIO(inner)):
        msg = f"the decrypted {_INNER_PACKAGE_NAME!r} member is not a ZIP package; the file is damaged"
        raise ValueError(msg)
    out.write_bytes(inner)


def _decrypt_members(archive: zipfile.ZipFile, ordered: list[odf.OdfEntry], password: str) -> dict[str, bytes]:
    """Decrypt every encrypted member, the canonical one first.

    A password the canonical member rejects raises
    :class:`~office_password_toolkit.errors.WrongPasswordError`. Once it is
    confirmed there, a later member that does not verify, or that inflates to a
    different length than ``manifest:size`` declares, raises ``ValueError``: the
    password is right and the member is damaged.
    """
    plaintexts: dict[str, bytes] = {}
    for position, entry in enumerate(ordered):
        name = _member_name(entry)
        ciphertext = _read_member(archive, name)
        try:
            plaintext = odf.decrypt_entry(entry, password, ciphertext)
        except WrongPasswordError as exc:
            if position == 0:
                raise
            msg = f"package member {name!r} does not verify with the password that opens {ordered[0].full_path!r}; the member is damaged"
            raise ValueError(msg) from exc
        if entry.size and len(plaintext) != entry.size:
            msg = f"package member {name!r} decrypted to {len(plaintext)} bytes, the manifest declares {entry.size}; the member is damaged"
            raise ValueError(msg)
        plaintexts[name] = plaintext
    return plaintexts


class OdfHandler(FormatHandler):
    """Handler for the OpenDocument ZIP container (``.odt`` / ``.ods`` / ``.odp``)."""

    container = ContainerKind.ODF_ZIP

    @override
    def is_encrypted(self, path: Path) -> bool:
        """Report document-open encryption: True iff the manifest has an encryption block.

        The manifest is cleartext, so no key is needed. Sheet, section and
        structure protection and a password to modify are not encryption and
        never set this True. Raises :class:`UnreadableFileError` when the package
        or its manifest cannot be parsed.
        """
        with _open_archive(path) as archive:
            return bool(_load_entries(archive))

    @override
    def gates(self, path: Path) -> list[Gate]:
        """Enumerate the document-open gate and every protection in plaintext members.

        One OPEN gate when the manifest carries encryption (see
        :func:`_open_gate` for its recovery class), then one gate per protected
        sheet or table, protected section, protected workbook structure and
        password to modify, in package order. A member under document-open
        encryption is opaque: what it protects shows up only after
        :meth:`decrypt`. Raises :class:`UnreadableFileError` when something that
        had to be read could not be.
        """
        with _open_archive(path) as archive:
            entries = _load_entries(archive)
            logger.debug("gates: %d encrypted entries", len(entries))
            gates = [_open_gate(archive, entries)] if entries else []
            for member in _scan_package(archive, entries):
                gates.extend(_protection_gate(protection) for protection in member.protections)
        return gates

    @override
    def extract(self, path: Path) -> list[ExtractedHash]:
        """Emit a hash line for every encrypted member and every stored password verifier.

        Encrypted members come first, ``content.xml`` (or the whole-package
        member) ahead of the others. A member carries a hashcat mode only when
        hashcat can crack its line (18400 / 18600, see
        :func:`crypto.odf.hashcat_mode`); otherwise it carries the
        self-describing ``$odf$*...`` line and no mode. A package no password
        can open (OpenPGP, unknown algorithm) yields no line for those members.
        Then follow the verifiers of protected sheets, sections and workbook
        structure (``$odf-protect$*...``; hashcat 1400 for a SHA-256 key) and of
        a password to modify (hashcat 12000 for PBKDF2).
        """
        with _open_archive(path) as archive:
            entries = _load_entries(archive)
            hashes = [_open_hash(archive, entry) for entry in _extract_order(entries) if odf.unsupported_reason(entry) is None]
            for member in _scan_package(archive, entries):
                for protection in member.protections:
                    verifier = protection.verifier
                    if verifier is not None:
                        hashes.append(ExtractedHash(scheme=_verifier_scheme(verifier), hashcat_mode=verifier.hashcat_mode, value=verifier.value, gate=protection.gate, opt_value=verifier.opt_value))
        return hashes

    @override
    def bypass(self, path: Path, out: Path, *, remove_signatures: bool = False) -> int:
        """Write a NEW package with every reported protection stripped.

        Removes exactly what :meth:`gates` reports besides the OPEN gate: each
        protection flag is cleared and its key deleted, and a modify-password
        record is deleted. Returns the number of protections removed. Members
        under document-open encryption are copied as they are, so an encrypted
        package comes out unchanged with a count of 0 -- decrypt it first. The
        input is never modified. Raises :class:`NotImplementedError` when a
        reported protection cannot be removed. ``remove_signatures`` is accepted
        for interface parity; this handler models no signature gate.
        """
        _ = remove_signatures
        with _open_archive(path) as archive:
            entries = _load_entries(archive)
            replacements: dict[str, bytes] = {}
            removed = 0
            for member in _scan_package(archive, entries):
                if member.protections:
                    replacements[member.name] = _strip_protections(member)
                    removed += len(member.protections)
            logger.debug("bypass: repackaging to %s (%d protections removed)", out, removed)
            _repackage(archive, out, _RepackagePlan(replacements=replacements))
        return removed

    @override
    def decrypt(self, path: Path, out: Path, password: str) -> None:
        """Decrypt the package with ``password`` and write a plaintext ODF file.

        With whole-package encryption the decrypted ``encrypted-package`` member
        is the document and is written out as it is. Otherwise every encrypted
        member is decrypted and verified, the ``<encryption-data>`` blocks are
        dropped from the manifest, and the package is rebuilt mimetype-first.
        Raises :class:`~office_password_toolkit.errors.WrongPasswordError` when
        the password does not open the canonical member, ``ValueError`` when the
        package is not encrypted or a member is damaged, and
        :class:`~crypto.odf.OdfUnsupportedError` when no password can open it.
        """
        with _open_archive(path) as archive:
            entries = _load_entries(archive)
            if not entries:
                msg = f"{path} is not an encrypted ODF package (no <manifest:encryption-data>)"
                raise ValueError(msg)
            ordered = _extract_order(entries)
            if _member_name(ordered[0]) == _INNER_PACKAGE_NAME:
                logger.debug("decrypt: whole-package encryption, writing the inner package to %s", out)
                _write_inner_package(_decrypt_members(archive, ordered[:1], password)[_INNER_PACKAGE_NAME], out)
                return
            replacements = _decrypt_members(archive, ordered, password)
            replacements[_MANIFEST_PATH] = _strip_encryption_data(_read_member(archive, _MANIFEST_PATH))
            logger.debug("decrypt: writing decrypted package to %s (%d members)", out, len(replacements))
            _repackage(archive, out, _RepackagePlan(replacements=replacements))
