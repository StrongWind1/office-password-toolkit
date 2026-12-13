# SPDX-License-Identifier: Apache-2.0
"""OOXML / OPC handler -- unencrypted ``.docx`` / ``.xlsx`` / ``.pptx`` / ``.xlsb`` packages.

An OPC package is a plain PKZIP archive of XML (or, for ``.xlsb``, binary
BIFF12) parts. This handler owns the *unencrypted* case only: a document-open
*encrypted* OOXML file is not a ZIP on disk -- Office re-wraps the whole package
inside an OLE/CFB container (``EncryptionInfo`` + ``EncryptedPackage`` streams)
that keeps the ``.docx``/``.xlsx``/``.pptx`` extension, and that physical layout is
handled by :class:`~office_password_toolkit.formats.ole.OleHandler`. So here
:meth:`OoxmlHandler.is_encrypted` is never ``True`` and :meth:`decrypt` does not
apply; the job of this module is the inner permission gates that ride inside
the plaintext package and the free ways to strip them.

How parts are found. Nothing is located by a fixed name. ``[Content_Types].xml``
gives every part its content type, ``_rels/.rels`` names the main document part,
and the main part's own relationships name its sheets, its settings part and its
VBA project. A part is examined when either source says it is one of the
protection-bearing kinds, so a renamed workbook or a macro sheet stored under any
path is still read.

Gates enumerated:

* Excel sheets (worksheet, chart sheet, macro sheet, dialog sheet), XML
  ``<sheetProtection>`` or BIFF12 ``BrtSheetProtection[Iso]`` /
  ``BrtCsProtection[Iso]`` -> Protect Sheet; ``<protectedRange>`` /
  ``BrtRangeProtection[Iso]`` -> Allow Edit Ranges.
* Excel workbook, ``<workbookProtection>`` / ``BrtBookProtection[Iso]`` ->
  Protect Workbook and the shared-revisions lock; ``<fileSharing>`` /
  ``BrtFileSharing[Iso]`` -> Modify.
* Word settings, ``<w:writeProtection>`` -> Modify and ``<w:documentProtection>``
  -> Restrict Editing.
* PowerPoint presentation, ``<p:modifyVerifier>`` -> Modify.
* The VBA project storage -> Macro project lock.
* Digital-signature parts -> Digital signature.

A protection element is a gate only while it is switched on. Each one carries
its own switch -- ``sheet`` (``objects`` on a dialog sheet, ``content`` /
``objects`` on a chart sheet), ``lockStructure`` / ``lockWindows`` /
``lockRevision``, ``w:enforcement``, or the ``fLocked`` / ``wFlags`` fields of
the BIFF12 records -- and a password verifier left behind on a switched-off
element protects nothing. Such a verifier is not reported as a gate, is not
extracted, and is not touched by :meth:`OoxmlHandler.bypass`; it is available
separately from :meth:`OoxmlHandler.inactive_verifiers`.

Three kinds of password verifier occur (see :mod:`~office_password_toolkit.crypto.protection`): the
salted, iterated ISO hash of the password; the same hash over Word's legacy
32-bit key (``documentProtection`` only); and Excel's legacy 16-bit verifier,
which is reported as collidable together with a password that satisfies it.
Only one exact ISO shape -- SHA-512, spinCount 100000, 16-byte salt -- has a
hashcat mode (25300); everything else is emitted as the self-describing
``$office-protect$`` line with no mode.

None of these gates encrypts anything, so the fast path is always to remove
them, which :meth:`OoxmlHandler.bypass` does on a fresh copy of the package: XML
elements are cut out by their exact byte span (every other byte of the part is
preserved, whatever its encoding), BIFF12 records are dropped or reset with
their framing intact, and the VBA project's protection state is rewritten.

All XML is read with expat in namespace mode. A document type declaration is
refused -- OPC forbids one, and without it no entity can be declared or
expanded -- and a part that is not well formed raises
:class:`~office_password_toolkit.errors.UnreadableFileError` rather than being
treated as a part with nothing in it.
"""

from __future__ import annotations

import io
import logging
import lzma
import posixpath
import re
import struct
import xml.parsers.expat
import zipfile
import zlib
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Final
from urllib.parse import unquote

import olefile
from typing_extensions import override

from office_password_toolkit.crypto import protection, vba
from office_password_toolkit.crypto.vba import unified_vba_line
from office_password_toolkit.errors import UnreadableFileError
from office_password_toolkit.formats.base import FormatHandler
from office_password_toolkit.models import (
    ContainerKind,
    ExtractedHash,
    Gate,
    GateType,
    HashScheme,
    RecoveryClass,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Iterator
    from pathlib import Path

logger = logging.getLogger(__name__)

# --- hashcat modes ---

# hashcat "MS Office 2016 - SheetProtection": the ISO verifier in its one accepted shape.
_MODE_25300: Final = 25300
# hashcat "sha1($pass.$salt)" -- reused for the VBA project verifier ([MS-OVBA] Section 2.4.4.4).
_MODE_VBA: Final = 110

# --- Safety limit ---

# Most uncompressed bytes one operation may inflate from a package. The sizes come
# from the central directory, so the limit is enforced before anything is read.
_INFLATE_CAP: Final = 1024 * 1024 * 1024

# --- OPC package vocabulary ([ECMA-376] Part 2) ---

# expat in namespace mode reports every name as "<namespace URI> <local name>".
_NS_SEPARATOR: Final = " "
_CONTENT_TYPES_PART: Final = "[Content_Types].xml"
_ROOT_RELS_PART: Final = "_rels/.rels"
_NS_CONTENT_TYPES: Final = "http://schemas.openxmlformats.org/package/2006/content-types"
_NS_RELATIONSHIPS: Final = "http://schemas.openxmlformats.org/package/2006/relationships"
_EXTERNAL_TARGET: Final = "external"
# Relationship-type URI prefixes: Transitional, Strict, and Microsoft's extensions.
_REL_TRANSITIONAL: Final = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
_REL_STRICT: Final = "http://purl.oclc.org/ooxml/officeDocument/relationships/"
_REL_MICROSOFT: Final = "http://schemas.microsoft.com/office/2006/relationships/"
_REL_SIGNATURE_ORIGIN: Final = "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin"
_CT_SIGNATURE: Final = "application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml"
_CT_SIGNATURE_PARTS: Final = frozenset(
    {
        _CT_SIGNATURE,
        "application/vnd.openxmlformats-package.digital-signature-origin",
        "application/vnd.openxmlformats-package.digital-signature-certificate",
    }
)
# Conventional folder of the signature parts; used when the content types do not declare them.
_SIGNATURE_FOLDER: Final = "_xmlsignatures/"
_XML_SUFFIX: Final = "+xml"

# --- Markup vocabularies: Transitional and Strict namespace of each ---

_NS_SPREADSHEET: Final = frozenset({"http://schemas.openxmlformats.org/spreadsheetml/2006/main", "http://purl.oclc.org/ooxml/spreadsheetml/main"})
_NS_WORD: Final = frozenset({"http://schemas.openxmlformats.org/wordprocessingml/2006/main", "http://purl.oclc.org/ooxml/wordprocessingml/main"})
_NS_PRESENTATION: Final = frozenset({"http://schemas.openxmlformats.org/presentationml/2006/main", "http://purl.oclc.org/ooxml/presentationml/main"})

# The lexical forms of a boolean attribute: xsd:boolean plus the "on"/"off" of ST_OnOff.
_BOOLEAN_TRUE: Final = frozenset({"1", "true", "on"})
_BOOLEAN_FALSE: Final = frozenset({"0", "false", "off"})


class _Kind(StrEnum):
    """The protection-bearing kinds of part this handler reads."""

    WORKBOOK = "workbook"
    WORKSHEET = "worksheet"
    CHARTSHEET = "chartsheet"
    DIALOGSHEET = "dialogsheet"
    MACROSHEET = "macrosheet"
    SETTINGS = "settings"
    PRESENTATION = "presentation"
    VBA = "vba"


_SHEET_KINDS: Final = frozenset({_Kind.WORKSHEET, _Kind.CHARTSHEET, _Kind.DIALOGSHEET, _Kind.MACROSHEET})

_CT_OOXML: Final = "application/vnd.openxmlformats-officedocument."
# Content types of the main part of a workbook or presentation. They are honoured
# only from an <Override>: an .xlsb declares its workbook type as the <Default> for
# every ".bin" part, so a default says nothing about which part is the workbook.
_MAIN_CONTENT_TYPES: Final[dict[str, _Kind]] = {
    _CT_OOXML + "spreadsheetml.sheet.main+xml": _Kind.WORKBOOK,
    _CT_OOXML + "spreadsheetml.template.main+xml": _Kind.WORKBOOK,
    "application/vnd.ms-excel.sheet.macroEnabled.main+xml": _Kind.WORKBOOK,
    "application/vnd.ms-excel.template.macroEnabled.main+xml": _Kind.WORKBOOK,
    "application/vnd.ms-excel.addin.macroEnabled.main+xml": _Kind.WORKBOOK,
    "application/vnd.ms-excel.sheet.binary.macroEnabled.main": _Kind.WORKBOOK,
    _CT_OOXML + "presentationml.presentation.main+xml": _Kind.PRESENTATION,
    _CT_OOXML + "presentationml.slideshow.main+xml": _Kind.PRESENTATION,
    _CT_OOXML + "presentationml.template.main+xml": _Kind.PRESENTATION,
    "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml": _Kind.PRESENTATION,
    "application/vnd.ms-powerpoint.slideshow.macroEnabled.main+xml": _Kind.PRESENTATION,
    "application/vnd.ms-powerpoint.template.macroEnabled.main+xml": _Kind.PRESENTATION,
    "application/vnd.ms-powerpoint.addin.macroEnabled.main+xml": _Kind.PRESENTATION,
}
# Content types of the parts a main part points at (XML and BIFF12 spellings).
_PART_CONTENT_TYPES: Final[dict[str, _Kind]] = {
    _CT_OOXML + "spreadsheetml.worksheet+xml": _Kind.WORKSHEET,
    _CT_OOXML + "spreadsheetml.chartsheet+xml": _Kind.CHARTSHEET,
    _CT_OOXML + "spreadsheetml.dialogsheet+xml": _Kind.DIALOGSHEET,
    "application/vnd.ms-excel.macrosheet+xml": _Kind.MACROSHEET,
    "application/vnd.ms-excel.intlmacrosheet+xml": _Kind.MACROSHEET,
    "application/vnd.ms-excel.worksheet": _Kind.WORKSHEET,
    "application/vnd.ms-excel.chartsheet": _Kind.CHARTSHEET,
    "application/vnd.ms-excel.dialogsheet": _Kind.DIALOGSHEET,
    "application/vnd.ms-excel.macrosheet": _Kind.MACROSHEET,
    "application/vnd.ms-excel.intlmacrosheet": _Kind.MACROSHEET,
    _CT_OOXML + "wordprocessingml.settings+xml": _Kind.SETTINGS,
    "application/vnd.ms-office.vbaProject": _Kind.VBA,
}
_REL_OFFICE_DOCUMENT: Final = frozenset({_REL_TRANSITIONAL + "officeDocument", _REL_STRICT + "officeDocument"})
# Relationship types by which a main part names the parts this handler reads.
_REL_KINDS: Final[dict[str, _Kind]] = {
    _REL_TRANSITIONAL + "worksheet": _Kind.WORKSHEET,
    _REL_STRICT + "worksheet": _Kind.WORKSHEET,
    _REL_TRANSITIONAL + "chartsheet": _Kind.CHARTSHEET,
    _REL_STRICT + "chartsheet": _Kind.CHARTSHEET,
    _REL_TRANSITIONAL + "dialogsheet": _Kind.DIALOGSHEET,
    _REL_STRICT + "dialogsheet": _Kind.DIALOGSHEET,
    _REL_MICROSOFT + "xlMacrosheet": _Kind.MACROSHEET,
    _REL_MICROSOFT + "xlIntlMacrosheet": _Kind.MACROSHEET,
    _REL_TRANSITIONAL + "settings": _Kind.SETTINGS,
    _REL_STRICT + "settings": _Kind.SETTINGS,
    _REL_MICROSOFT + "vbaProject": _Kind.VBA,
}

# --- VBA PROJECT-stream constants ([MS-OVBA]) ---

# The all-zero CLSID [MS-OVBA] Section 2.3.1.16 forces whenever DPB stores a
# password hash; its byte-sum gives the fixed ProjKey 0xAC used for re-encoding.
_ALL_ZERO_CLSID: Final = "{00000000-0000-0000-0000-000000000000}"
# Any seed works for the Data Encryption wrapper; picking one whose ``seed & 6``
# is zero yields zero filler bytes, i.e. the shortest possible encoding -- which
# keeps the rewritten (unprotected) PROJECT stream as short as it can be, since it
# has to fit back into the fixed-size CFB stream ([MS-OVBA] Section 2.4.3.2).
_VBA_MIN_SEED: Final = 0xA9
# The no-password DPB sentinel payload ([MS-OVBA] Section 2.3.1.16): Length 1, Data 0x00.
_DPB_SENTINEL: Final = b"\x00"
_VBA_PART_NAME: Final = "vbaproject.bin"

# --- Friendly notes attached to gates/hashes ---

_NOTE_25300: Final = "ISO SHA-512 verifier -- crackable with hashcat -m 25300, but the body is not encrypted so STRIP is the fast path"
_NOTE_GENERALIZED: Final = "ISO protection verifier; no hashcat mode -- generalized $office-protect$ line; body is not encrypted so STRIP is the fast path"
_NOTE_WORD_KEY: Final = "Word documentProtection verifier: the salted hash is taken over Word's legacy 32-bit key, not the password (kdf token crypt); no hashcat mode; STRIP is the fast path"
_NOTE_WORD_KEY_ISO: Final = (
    "Word documentProtection verifier in the algorithmName/hashValue spelling: emitted with kdf token crypt (hash over Word's legacy 32-bit key) because [MS-OI29500] 2.1.402 "
    "applies the parent element's pre-processing to hashValue and Word keeps only that key; no real sample has confirmed it, so no hashcat mode is assigned -- "
    "if the line does not crack, the alternative reading is the plain iso KDF; STRIP is the fast path"
)
_NOTE_INCOMPLETE: Final = "password verifier attributes are present but incomplete or undecodable, so no hash line; STRIP is the fast path"
_NOTE_SIGNATURE: Final = "digital signature carries no password secret; run `opt bypass --remove-signatures` to drop the signature parts and the integrity claim"
_NOTE_UNPARSED_RECORD: Final = "BIFF12 protection record whose body does not match its documented layout: reported as a gate because its lock state cannot be read; no hash line"
_NOTE_RANGE14: Final = "BIFF12 extended range-protection record (8192 or more ranges): detected, its verifier is not read; STRIP drops the record"
_NOTE_RANGE_OPEN: Final = "editable range with no password (open to everyone, or to the users in its access list, while the sheet is protected)"
_NOTE_VBA_HASH: Final = "VBA project locked; SHA-1 verifier -> hashcat -m 110 (or STRIP the DPB lock -- macro source is not encrypted)"
_NOTE_VBA_OTHER: Final = "VBA project locked with a cleartext/obfuscated DPB (no crackable verifier); STRIP the DPB lock"
_NOTE_VBA_UNDECODABLE: Final = "VBA project protection fields (CMG/DPB) do not decode -- an obfuscated or deliberately unviewable project; treated as locked; STRIP rewrites the fields"


@dataclass(frozen=True)
class _Finding:
    """A discovered gate plus, when one exists, its ready-to-crack hash line."""

    gate: GateType
    recovery: RecoveryClass
    where: str
    scheme: HashScheme | None = None
    hashcat_mode: int | None = None
    hash_line: str | None = None
    note: str = ""
    opt_hash_line: str | None = None


@dataclass(frozen=True)
class _Strong:
    """A salted, iterated protection verifier and the KDF that produced it."""

    algorithm: str  # hash name as stored (algorithmName) or resolved from cryptAlgorithmSid
    salt: bytes
    digest: bytes
    spin_count: int
    kdf: str = protection.KDF_ISO
    note: str = ""  # replaces the default note when the KDF needs explaining


@dataclass(frozen=True)
class _Verifier:
    """What a protection carrier stores about its password.

    At most one of ``strong`` and ``legacy`` is used: a carrier that has the
    salted hash ignores its 16-bit value, as Excel does. ``incomplete`` marks a
    carrier whose verifier attributes are present but cannot be assembled.
    """

    strong: _Strong | None = None
    legacy: int = 0  # 16-bit legacy verifier, 0 when absent
    incomplete: bool = False

    @property
    def present(self) -> bool:
        """Whether the carrier stores any password material at all."""
        return self.strong is not None or self.legacy != 0 or self.incomplete


_NO_VERIFIER: Final = _Verifier()


@dataclass(frozen=True)
class _Edit:
    """Replace bytes ``start``..``end`` of a part with ``replacement`` (empty to delete)."""

    start: int
    end: int
    replacement: bytes = b""


@dataclass
class _PartResult:
    """Everything one part contributes: its gates, how to remove them, and what is in the way."""

    findings: list[_Finding] = field(default_factory=list)
    edits: list[_Edit] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)  # gates bypass cannot remove, in words
    inactive: list[_Finding] = field(default_factory=list)  # verifiers on switched-off carriers


# --- Hardened XML reading ---


@dataclass(frozen=True)
class _Element:
    """One element of interest: its name, its attributes and its exact byte span in the part."""

    namespace: str
    local: str
    attrs: dict[str, str]  # by local name; only unqualified attributes and those in the element's own namespace
    start: int  # offset of the "<" of the start tag
    end: int  # offset just past the ">" that closes the element


def _own_attributes(namespace: str, attrs: dict[str, str]) -> dict[str, str]:
    """Key attributes by local name, keeping those that belong to the element's own vocabulary.

    SpreadsheetML attributes are unqualified, WordprocessingML ones are qualified
    with the element's namespace; an attribute from any other namespace (markup
    compatibility, extensions) is not part of the element's definition.
    """
    own: dict[str, str] = {}
    for name, value in attrs.items():
        attr_namespace, _, local = name.rpartition(_NS_SEPARATOR)
        if not attr_namespace or attr_namespace == namespace:
            own[local] = value
    return own


class _ElementCollector:
    """expat event sink that records selected elements with their byte spans.

    expat reports where each token starts. An element therefore ends where the
    token after its end tag begins, so the span of an element that has just
    closed is settled by whichever event comes next.
    """

    def __init__(self, parser: xml.parsers.expat.XMLParserType, wanted: frozenset[str], where: str) -> None:
        """Collect elements whose local name is in ``wanted`` from the part called ``where``."""
        self._parser = parser
        self._wanted = wanted
        self._where = where
        self._depth = 0
        self._open: list[tuple[int, _Element]] = []
        self._closing: _Element | None = None
        self.root: tuple[str, str] | None = None
        self.elements: list[_Element] = []

    def _settle(self, end: int) -> None:
        """Give the element that just closed its end offset."""
        if self._closing is not None:
            closed = self._closing
            self.elements.append(_Element(closed.namespace, closed.local, closed.attrs, closed.start, end))
            self._closing = None

    def start_element(self, name: str, attrs: dict[str, str]) -> None:
        """Note the root element and open a span for every wanted element."""
        position = self._parser.CurrentByteIndex
        self._settle(position)
        self._depth += 1
        namespace, _, local = name.rpartition(_NS_SEPARATOR)
        if self.root is None:
            self.root = (namespace, local)
        if local in self._wanted:
            self._open.append((self._depth, _Element(namespace, local, _own_attributes(namespace, attrs), position, position)))

    def end_element(self, name: str) -> None:
        """Close the innermost wanted element when its end tag arrives."""
        _ = name
        self._settle(self._parser.CurrentByteIndex)
        if self._open and self._open[-1][0] == self._depth:
            self._closing = self._open.pop()[1]
        self._depth -= 1

    def other(self, *_event: object) -> None:
        """Any other token (text, comment, processing instruction) still marks where the previous one ended."""
        self._settle(self._parser.CurrentByteIndex)

    def doctype(self, *_details: object) -> None:
        """Refuse a document type declaration ([ECMA-376] Part 2 forbids DTDs in package XML)."""
        msg = f"{self._where}: XML part contains a document type declaration, which an OPC package must not have"
        raise UnreadableFileError(msg)

    def finish(self, size: int) -> None:
        """Settle an element that closed at the very end of the part."""
        self._settle(size)


@dataclass(frozen=True)
class _XmlPart:
    """The parsed view of one XML part: its root element name and the elements of interest."""

    root_namespace: str
    root_local: str
    elements: list[_Element]


def _parse_xml(data: bytes, where: str, wanted: frozenset[str]) -> _XmlPart:
    """Parse an XML part and return the elements whose local name is in ``wanted``, in document order.

    The bytes go to expat as they are, so UTF-8 and UTF-16 parts (both allowed by
    OPC) are handled alike and the recorded offsets index the original bytes.
    Raises :class:`UnreadableFileError` when the part is not well-formed XML.
    """
    parser = xml.parsers.expat.ParserCreate(namespace_separator=_NS_SEPARATOR)
    collector = _ElementCollector(parser, wanted, where)
    parser.StartElementHandler = collector.start_element
    parser.EndElementHandler = collector.end_element
    parser.CharacterDataHandler = collector.other
    parser.CommentHandler = collector.other
    parser.ProcessingInstructionHandler = collector.other
    parser.StartDoctypeDeclHandler = collector.doctype
    # expat's is_final flag is positional-only; a named local keeps the literal out of the call.
    is_final = True
    try:
        parser.Parse(data, is_final)
    except xml.parsers.expat.ExpatError as exc:
        msg = f"{where}: XML part is not well formed ({exc})"
        raise UnreadableFileError(msg) from exc
    collector.finish(len(data))
    if collector.root is None:
        msg = f"{where}: XML part has no root element"
        raise UnreadableFileError(msg)
    return _XmlPart(collector.root[0], collector.root[1], sorted(collector.elements, key=lambda element: element.start))


def _flag(element: _Element, name: str, where: str, *, default: bool) -> bool:
    """Read a boolean attribute in any of its lexical forms (``1/0``, ``true/false``, ``on/off``).

    Raises :class:`UnreadableFileError` for any other value: guessing whether a
    protection switch is on would be answering without having read it.
    """
    raw = element.attrs.get(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in _BOOLEAN_TRUE:
        return True
    if value in _BOOLEAN_FALSE:
        return False
    msg = f"{where}: <{element.local}> attribute {name}={raw!r} is not a boolean"
    raise UnreadableFileError(msg)


def _apply_edits(data: bytes, edits: list[_Edit]) -> bytes:
    """Apply ``edits`` to ``data``; an edit that lies inside another one is subsumed by it."""
    result = bytearray(data)
    floor = len(data) + 1
    for edit in sorted(edits, key=lambda item: (item.start, -item.end), reverse=True):
        if edit.end > floor:
            continue
        result[edit.start : edit.end] = edit.replacement
        floor = edit.start
    return bytes(result)


# --- The OPC package: members, content types, relationships ---

# Everything zipfile and its decompressors raise for a damaged, encrypted or unsupported member.
_MEMBER_ERRORS: Final = (zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError, OSError, RuntimeError, NotImplementedError, ValueError)


@dataclass(frozen=True)
class _Relationship:
    """One internal ``<Relationship>``: its type URI, the member it targets, and its element."""

    rel_type: str
    member: str | None  # archive member the target resolves to, None when no such member exists
    element: _Element


def _member_key(part_name: str) -> str:
    """Normalise a part name or relationship target to the form archive members are looked up by.

    Part names are compared case-insensitively and may carry percent-escapes
    ([ECMA-376] Part 2); archive member names have neither a leading slash nor escapes.
    """
    return unquote(part_name).lstrip("/").lower()


class _Package:
    """Read-only view of an OPC package with content-type and relationship lookup.

    Every read is charged against an inflate budget taken from the central
    directory, so a package that would expand past the safety limit is refused
    before the oversized member is decompressed.
    """

    def __init__(self, archive: zipfile.ZipFile) -> None:
        """Index the archive and load ``[Content_Types].xml``."""
        self._archive = archive
        self._budget = _INFLATE_CAP
        self.infos = archive.infolist()
        self.names = [info.filename for info in self.infos]
        self._sizes = {info.filename: info.file_size for info in self.infos}
        self._members = {name.lower(): name for name in self.names}
        self._defaults: dict[str, str] = {}
        self._overrides: dict[str, str] = {}
        self._load_content_types()

    def member(self, part_name: str) -> str | None:
        """Return the archive member a part name refers to, or ``None`` if the package has no such part."""
        return self._members.get(_member_key(part_name))

    def read(self, name: str) -> bytes:
        """Inflate one member, enforcing the safety limit and reporting a damaged member as unreadable."""
        size = self._sizes[name]
        if size > self._budget:
            msg = f"package would inflate past the {_INFLATE_CAP}-byte safety limit at {name} ({size} bytes declared); refusing it (oversized package or zip bomb)"
            raise UnreadableFileError(msg)
        self._budget -= size
        try:
            return self._archive.read(name)
        except _MEMBER_ERRORS as exc:
            msg = f"{name}: archive member cannot be read ({type(exc).__name__}: {exc})"
            raise UnreadableFileError(msg) from exc

    def _load_content_types(self) -> None:
        """Read the ``<Default>`` and ``<Override>`` declarations of ``[Content_Types].xml``."""
        name = self.member(_CONTENT_TYPES_PART)
        if name is None:
            msg = f"ZIP archive has no {_CONTENT_TYPES_PART} part, so it is not an Office Open XML (OPC) package"
            raise UnreadableFileError(msg)
        for element in _parse_xml(self.read(name), name, frozenset({"Default", "Override"})).elements:
            if element.namespace != _NS_CONTENT_TYPES:
                continue
            content_type = element.attrs.get("ContentType", "").strip().lower()
            if element.local == "Default":
                self._defaults[element.attrs.get("Extension", "").lower()] = content_type
            else:
                self._overrides[_member_key(element.attrs.get("PartName", ""))] = content_type

    def override_type(self, name: str) -> str | None:
        """Return the content type an ``<Override>`` declares for exactly this part (lower-cased), if any."""
        return self._overrides.get(name.lower())

    def content_type(self, name: str) -> str | None:
        """Return the part's content type (lower-cased): its ``<Override>``, else the ``<Default>`` for its extension."""
        declared = self.override_type(name)
        if declared is not None:
            return declared
        return self._defaults.get(posixpath.splitext(name)[1].lstrip(".").lower())

    def relationships(self, source: str | None) -> list[_Relationship]:
        """Return the internal relationships of ``source`` (``None`` for the package itself).

        A part without a relationships part has none. Targets are resolved against
        the source part's folder; external targets are skipped.
        """
        folder, _, base = (source or "").rpartition("/")
        rels_name = self.member(posixpath.join(folder, "_rels", base + ".rels"))
        if rels_name is None:
            return []
        found: list[_Relationship] = []
        for element in _parse_xml(self.read(rels_name), rels_name, frozenset({"Relationship"})).elements:
            if element.namespace != _NS_RELATIONSHIPS or element.attrs.get("TargetMode", "").lower() == _EXTERNAL_TARGET:
                continue
            target = element.attrs.get("Target", "")
            resolved = target if target.startswith("/") else posixpath.join(folder, target)
            found.append(_Relationship(element.attrs.get("Type", ""), self.member(posixpath.normpath(resolved)), element))
        return found


_MAIN_KINDS: Final = {content_type.lower(): kind for content_type, kind in _MAIN_CONTENT_TYPES.items()}
_PART_KINDS: Final = {content_type.lower(): kind for content_type, kind in _PART_CONTENT_TYPES.items()}


def _related_parts(package: _Package) -> dict[str, _Kind]:
    """Follow the relationships Office itself follows: package -> main part -> sheets, settings, VBA project."""
    parts: dict[str, _Kind] = {}
    for root_rel in package.relationships(None):
        main = root_rel.member
        if root_rel.rel_type not in _REL_OFFICE_DOCUMENT or main is None:
            continue
        main_kind = _MAIN_KINDS.get(package.content_type(main) or "")
        if main_kind is not None:
            parts[main] = main_kind
        for rel in package.relationships(main):
            kind = _REL_KINDS.get(rel.rel_type)
            if kind is not None and rel.member is not None:
                parts.setdefault(rel.member, kind)
    return parts


def _declared_parts(package: _Package) -> dict[str, _Kind]:
    """Classify members by the content type ``[Content_Types].xml`` declares for them."""
    parts: dict[str, _Kind] = {}
    for name in package.names:
        kind = _MAIN_KINDS.get(package.override_type(name) or "") or _PART_KINDS.get(package.content_type(name) or "")
        if kind is not None:
            parts[name] = kind
    return parts


def _discover(package: _Package) -> dict[str, _Kind]:
    """Return every protection-bearing part of the package with its kind, main parts first.

    The relationship walk and the declared content types are combined, so a part
    is read when either identifies it. One exception keeps a false gate out: a
    Word package can hold a second settings part for its glossary document, and
    only the settings part the main document points at governs protection -- a
    settings part known by content type alone is used only when the main
    document names none.
    """
    parts = _related_parts(package)
    has_related_settings = _Kind.SETTINGS in parts.values()
    for name, kind in _declared_parts(package).items():
        if kind is _Kind.SETTINGS and has_related_settings:
            continue
        parts.setdefault(name, kind)
    # A VBA project keeps its conventional name even in packages that declare it loosely.
    for name in package.names:
        if posixpath.basename(name).lower() == _VBA_PART_NAME:
            parts.setdefault(name, _Kind.VBA)
    return parts


# --- From a stored verifier to a finding ---


@dataclass(frozen=True)
class _Carrier:
    """Where a gate lives and what kind it is; ``bare_note`` describes it when it stores no password."""

    gate: GateType
    where: str
    bare_note: str = ""


def _strong_finding(carrier: _Carrier, strong: _Strong) -> _Finding:
    """Turn a salted, iterated verifier into a finding with its hash line.

    The hashcat 25300 line is emitted only for the plain ISO KDF in the exact
    shape that mode accepts. Every other verifier gets the self-describing
    ``$office-protect$`` line and no mode; the ``OFFICE_SHEETPROT`` scheme labels
    the protection-verifier family and the line prefix tells the two apart.
    """
    opt = protection.protect_line(strong.algorithm, strong.kdf, strong.spin_count, strong.salt, strong.digest)
    line = protection.sheet_protection_line(strong.algorithm, strong.spin_count, strong.salt, strong.digest) if strong.kdf == protection.KDF_ISO else None
    if line is not None:
        return _Finding(carrier.gate, RecoveryClass.STRIP, carrier.where, HashScheme.OFFICE_SHEETPROT, _MODE_25300, line, _NOTE_25300, opt)
    note = strong.note or (_NOTE_WORD_KEY if strong.kdf == protection.KDF_CRYPT else _NOTE_GENERALIZED)
    return _Finding(carrier.gate, RecoveryClass.STRIP, carrier.where, HashScheme.OFFICE_SHEETPROT, None, opt, note, opt)


def _legacy_finding(carrier: _Carrier, verifier: int) -> _Finding:
    """Turn a 16-bit legacy verifier into a collidable finding that names a password satisfying it."""
    collision = protection.legacy_verifier_collision(verifier)
    detail = "it is not a value any password produces, so no password unlocks it" if collision is None else f"any password with the same verifier unlocks it, for example {collision!r}"
    note = f"16-bit legacy verifier 0x{verifier:04X} ([MS-OFFCRYPTO] 2.3.7.1): {detail}; or STRIP the protection"
    return _Finding(carrier.gate, RecoveryClass.COLLIDE, carrier.where, note=note)


def _gate_finding(carrier: _Carrier, verifier: _Verifier) -> _Finding:
    """Build the finding for a gate from whatever password material its carrier stores."""
    if verifier.strong is not None:
        return _strong_finding(carrier, verifier.strong)
    if verifier.legacy:
        return _legacy_finding(carrier, verifier.legacy)
    note = _NOTE_INCOMPLETE if verifier.incomplete else carrier.bare_note
    return _Finding(carrier.gate, RecoveryClass.STRIP, carrier.where, note=note)


def _add(result: _PartResult, carrier: _Carrier, verifier: _Verifier, *, active: bool) -> None:
    """Record a carrier: as a gate when it is switched on, else as an inactive verifier if it stores one."""
    if active:
        result.findings.append(_gate_finding(carrier, verifier))
    elif verifier.present:
        result.inactive.append(_gate_finding(carrier, verifier))


def _assemble(raw: tuple[str | None, str | None, str | None, str | None], kdf: str = protection.KDF_ISO, note: str = "") -> _Verifier:
    """Assemble a salted verifier from raw ``(algorithm, spin count, salt, hash)`` attribute values.

    All four absent means the carrier stores no such verifier. The salt alone
    may be absent (an unsalted hash). Anything else that is missing, or a value
    that does not decode, makes the verifier ``incomplete``.
    """
    algorithm, spin, salt, digest = raw
    if algorithm is None and spin is None and salt is None and digest is None:
        return _NO_VERIFIER
    if algorithm is None or spin is None or digest is None or not algorithm.strip():
        return _Verifier(incomplete=True)
    try:
        strong = _Strong(algorithm.strip(), protection.decode_base64(salt or ""), protection.decode_base64(digest), int(spin), kdf, note)
    except ValueError:
        return _Verifier(incomplete=True)
    return _Verifier(strong=strong) if strong.digest and strong.spin_count >= 0 else _Verifier(incomplete=True)


def _sid_name(sid: str | None) -> str | None:
    """Map a ``cryptAlgorithmSid`` attribute to a hash name (``""`` when it is not a number)."""
    if sid is None:
        return None
    try:
        number = int(sid)
    except ValueError:
        return ""
    return protection.sid_algorithm(number) or f"sid{number}"


# --- SpreadsheetML: sheets and workbook ---

_SHEET_ELEMENTS: Final = frozenset({"sheetProtection", "protectedRanges", "protectedRange"})
_WORKBOOK_ELEMENTS: Final = frozenset({"workbookProtection", "fileSharing"})
_MAX_VERIFIER16: Final = 0xFFFF


def _prefixed(prefix: str, name: str) -> str:
    """Attribute name of one verifier family: ``""`` -> ``saltValue``, ``"workbook"`` -> ``workbookSaltValue``."""
    return prefix + name if prefix else name[0].lower() + name[1:]


def _excel_verifier(element: _Element, prefix: str, legacy_name: str) -> _Verifier:
    """Read an Excel carrier's password material: the salted ISO hash if present, else the 16-bit value.

    ``prefix`` selects the attribute family (``""``, ``"workbook"`` or
    ``"revisions"``) and ``legacy_name`` the ``ST_UnsignedShortHex`` attribute
    (``password``, ``workbookPassword``, ``revisionsPassword``,
    ``reservationPassword``) that Excel 2007 and 2010 write instead.
    """
    attrs = element.attrs
    strong = _assemble((attrs.get(_prefixed(prefix, "AlgorithmName")), attrs.get(_prefixed(prefix, "SpinCount")), attrs.get(_prefixed(prefix, "SaltValue")), attrs.get(_prefixed(prefix, "HashValue"))))
    legacy = attrs.get(legacy_name)
    if strong.present or legacy is None:
        return strong
    try:
        value = int(legacy.strip(), 16)
    except ValueError:
        return _Verifier(incomplete=True)
    if not 0 <= value <= _MAX_VERIFIER16:
        return _Verifier(incomplete=True)
    return _Verifier(legacy=value)


def _sheet_switched_on(element: _Element, root_local: str, where: str) -> bool:
    """Whether a ``<sheetProtection>`` actually protects its sheet.

    The switch depends on the kind of sheet. A worksheet or macro sheet is
    protected by ``sheet``. A chart sheet has no ``sheet`` attribute: ``content``
    and ``objects`` are its switches. A dialog sheet always carries
    ``sheet="1"`` and is protected exactly when ``objects`` and ``scenarios``
    are set ([MS-OI29500] note a on Part 1 Section 18.3.1.85; [MS-XLSB] 2.4.794).
    """
    if root_local == "chartsheet":
        return _flag(element, "content", where, default=False) or _flag(element, "objects", where, default=False)
    if root_local == "dialogsheet":
        return _flag(element, "objects", where, default=False) or _flag(element, "scenarios", where, default=False)
    return _flag(element, "sheet", where, default=False)


def _analyze_sheet_xml(data: bytes, where: str) -> _PartResult:
    """Read sheet protection and editable ranges from a worksheet, chart sheet, macro sheet or dialog sheet part."""
    part = _parse_xml(data, where, _SHEET_ELEMENTS)
    result = _PartResult()
    containers: list[_Edit] = []
    has_ranges = False
    for element in part.elements:
        if element.namespace not in _NS_SPREADSHEET:
            continue
        span = _Edit(element.start, element.end)
        if element.local == "sheetProtection":
            switched_on = _sheet_switched_on(element, part.root_local, where)
            _add(result, _Carrier(GateType.PROTECT_SHEET, f"{where} <sheetProtection>"), _excel_verifier(element, "", "password"), active=switched_on)
            if switched_on:
                result.edits.append(span)
        elif element.local == "protectedRange":
            has_ranges = True
            _add(result, _Carrier(GateType.ALLOW_EDIT_RANGES, f"{where} <protectedRange>", _NOTE_RANGE_OPEN), _excel_verifier(element, "", "password"), active=True)
            result.edits.append(span)
        else:
            containers.append(span)
    if has_ranges:
        result.edits.extend(containers)
    return result


def _analyze_workbook_xml(data: bytes, where: str) -> _PartResult:
    """Read workbook-structure, shared-revisions and write-reservation gates from the workbook part."""
    result = _PartResult()
    for element in _parse_xml(data, where, _WORKBOOK_ELEMENTS).elements:
        if element.namespace not in _NS_SPREADSHEET:
            continue
        span = _Edit(element.start, element.end)
        if element.local == "fileSharing":
            # readOnlyRecommended alone is a prompt, not a password: only a stored verifier makes this a gate.
            verifier = _excel_verifier(element, "", "reservationPassword")
            if verifier.present:
                _add(result, _Carrier(GateType.MODIFY, f"{where} <fileSharing>"), verifier, active=True)
                result.edits.append(span)
            continue
        structure_on = _flag(element, "lockStructure", where, default=False) or _flag(element, "lockWindows", where, default=False)
        revision_on = _flag(element, "lockRevision", where, default=False)
        _add(result, _Carrier(GateType.PROTECT_WORKBOOK, f"{where} <workbookProtection>"), _excel_verifier(element, "workbook", "workbookPassword"), active=structure_on)
        _add(result, _Carrier(GateType.SHARED_REVISIONS, f"{where} <workbookProtection revisions*>"), _excel_verifier(element, "revisions", "revisionsPassword"), active=revision_on)
        if structure_on or revision_on:
            result.edits.append(span)
    return result


# --- WordprocessingML settings ---

_SETTINGS_ELEMENTS: Final = frozenset({"writeProtection", "documentProtection"})


def _word_verifier(element: _Element, *, document_protection: bool) -> _Verifier:
    """Read a Word protection element's verifier and decide which KDF produced it.

    The KDF follows the element, not the attribute spelling. ``writeProtection``
    stores the plain ISO hash of the password in either spelling.
    ``documentProtection`` stores the hash of Word's legacy 32-bit key: Word keeps
    only that key (it is what a ``.doc`` stores), so it cannot produce anything
    else when it rewrites the element with ``algorithmName``/``hashValue``, and
    [MS-OI29500] 2.1.402 says ``hashValue`` is computed after the parent element's
    pre-processing. The CryptoAPI spelling wins when both are present
    ([MS-OI29500] 2.1.1775).
    """
    attrs = element.attrs
    kdf = protection.KDF_CRYPT if document_protection else protection.KDF_ISO
    crypt = _assemble((_sid_name(attrs.get("cryptAlgorithmSid")), attrs.get("cryptSpinCount"), attrs.get("salt"), attrs.get("hash")), kdf)
    if crypt.strong is not None or ("hash" in attrs or "cryptSpinCount" in attrs):
        return crypt
    note = _NOTE_WORD_KEY_ISO if document_protection else ""
    iso = _assemble((attrs.get("algorithmName"), attrs.get("spinCount"), attrs.get("saltValue"), attrs.get("hashValue")), kdf, note)
    return iso if iso.present else crypt


def _analyze_settings_xml(data: bytes, where: str) -> _PartResult:
    """Read the modify-password and restrict-editing gates from a Word settings part."""
    result = _PartResult()
    for element in _parse_xml(data, where, _SETTINGS_ELEMENTS).elements:
        if element.namespace not in _NS_WORD:
            continue
        span = _Edit(element.start, element.end)
        if element.local == "writeProtection":
            # w:recommended alone only suggests opening read-only; the gate is the stored verifier.
            verifier = _word_verifier(element, document_protection=False)
            if verifier.present:
                _add(result, _Carrier(GateType.MODIFY, f"{where} <w:writeProtection>"), verifier, active=True)
                result.edits.append(span)
            continue
        # Word enforces the restriction unless w:enforcement is explicitly off ([MS-OI29500] 2.1.402 c).
        enforced = _flag(element, "enforcement", where, default=True)
        _add(result, _Carrier(GateType.RESTRICT_EDIT, f"{where} <w:documentProtection>"), _word_verifier(element, document_protection=True), active=enforced)
        if enforced:
            result.edits.append(span)
    return result


# --- PresentationML ---

_PRESENTATION_ELEMENTS: Final = frozenset({"modifyVerifier"})


def _modify_verifier(element: _Element) -> _Verifier:
    """Read a PowerPoint ``<p:modifyVerifier>`` in either attribute spelling.

    PowerPoint writes ``cryptAlgorithmSid`` / ``spinCount`` / ``saltData`` /
    ``hashData``; the ISO spelling is ``algorithmName`` / ``spinValue`` /
    ``saltValue`` / ``hashValue``. Both hold the plain ISO hash of the password
    ([MS-OI29500] 2.1.1104 b).
    """
    attrs = element.attrs
    if "hashData" in attrs or "cryptAlgorithmSid" in attrs:
        verifier = _assemble((_sid_name(attrs.get("cryptAlgorithmSid")), attrs.get("spinCount"), attrs.get("saltData"), attrs.get("hashData")))
    else:
        verifier = _assemble((attrs.get("algorithmName"), attrs.get("spinValue", attrs.get("spinCount")), attrs.get("saltValue"), attrs.get("hashValue")))
    return verifier if verifier.present else _Verifier(incomplete=True)


def _analyze_presentation_xml(data: bytes, where: str) -> _PartResult:
    """Read the modify-password gate from a PowerPoint presentation part."""
    result = _PartResult()
    for element in _parse_xml(data, where, _PRESENTATION_ELEMENTS).elements:
        if element.namespace not in _NS_PRESENTATION:
            continue
        _add(result, _Carrier(GateType.MODIFY, f"{where} <p:modifyVerifier>"), _modify_verifier(element), active=True)
        result.edits.append(_Edit(element.start, element.end))
    return result


# --- .xlsb: the BIFF12 record stream ([MS-XLSB] Section 2.1.4) ---

# A record is a type number, a size, then that many body bytes. Both numbers are
# stored seven bits per byte, low group first, with the high bit of each byte
# saying that another byte follows: at most two bytes of type, four of size.
_BIFF12_CONTINUE: Final = 0x80
_BIFF12_LOW7: Final = 0x7F
_BIFF12_TYPE_MAX_BYTES: Final = 2
_BIFF12_SIZE_MAX_BYTES: Final = 4
_BIFF12_BEGIN_BOOK: Final = 0x83  # first byte of a workbook part (BrtBeginBook, record 131)
_BIFF12_BEGIN_SHEET: Final = 0x81  # first byte of a sheet part (BrtBeginSheet, record 129)

# Protection records ([MS-XLSB] Section 2.4). Each strong-hash "Iso" record must be
# immediately followed by its legacy sibling, which then carries a zero verifier
# and the same lock fields; Excel 2007 and 2010 write the legacy record alone.
_BRT_BOOK_PROTECTION: Final = 534  # 2.4.311: protpwdBook, protpwdRev, wFlags
_BRT_SHEET_PROTECTION: Final = 535  # 2.4.794: protpwd, fLocked, 15 option DWORDs (worksheet, macro sheet, dialog sheet)
_BRT_RANGE_PROTECTION: Final = 536  # 2.4.765: protPwd, sqRfX, title and security descriptor
_BRT_FILE_SHARING: Final = 548  # 2.4.678: fReadOnlyRec, wResPass, stUserName
_BRT_CS_PROTECTION: Final = 669  # 2.4.345: protpwd, fLocked, fObjects (chart sheet)
_BRT_FILE_SHARING_ISO: Final = 676  # 2.4.679
_BRT_BOOK_PROTECTION_ISO: Final = 677  # 2.4.312
_BRT_SHEET_PROTECTION_ISO: Final = 678  # 2.4.795
_BRT_CS_PROTECTION_ISO: Final = 679  # 2.4.346
_BRT_RANGE_PROTECTION_ISO: Final = 680  # 2.4.767
_BRT_RANGE_PROTECTION14: Final = 1103  # 2.4.766: BrtRangeProtection for 8192 or more ranges, future-record framed
_BRT_RANGE_PROTECTION_ISO14: Final = 1104  # 2.4.768


class _Family(StrEnum):
    """The protection a BIFF12 record pair expresses."""

    BOOK = "book"
    SHEET = "sheet"
    CHART = "chart"
    RANGE = "range"
    RANGE14 = "range14"
    SHARING = "sharing"


_ISO_RECORDS: Final[dict[int, _Family]] = {
    _BRT_BOOK_PROTECTION_ISO: _Family.BOOK,
    _BRT_SHEET_PROTECTION_ISO: _Family.SHEET,
    _BRT_CS_PROTECTION_ISO: _Family.CHART,
    _BRT_RANGE_PROTECTION_ISO: _Family.RANGE,
    _BRT_RANGE_PROTECTION_ISO14: _Family.RANGE14,
    _BRT_FILE_SHARING_ISO: _Family.SHARING,
}
_LEGACY_RECORDS: Final[dict[int, _Family]] = {
    _BRT_BOOK_PROTECTION: _Family.BOOK,
    _BRT_SHEET_PROTECTION: _Family.SHEET,
    _BRT_CS_PROTECTION: _Family.CHART,
    _BRT_RANGE_PROTECTION: _Family.RANGE,
    _BRT_RANGE_PROTECTION14: _Family.RANGE14,
    _BRT_FILE_SHARING: _Family.SHARING,
}
_RECORD_NAMES: Final[dict[int, str]] = {
    _BRT_BOOK_PROTECTION: "BrtBookProtection",
    _BRT_SHEET_PROTECTION: "BrtSheetProtection",
    _BRT_RANGE_PROTECTION: "BrtRangeProtection",
    _BRT_FILE_SHARING: "BrtFileSharing",
    _BRT_CS_PROTECTION: "BrtCsProtection",
    _BRT_FILE_SHARING_ISO: "BrtFileSharingIso",
    _BRT_BOOK_PROTECTION_ISO: "BrtBookProtectionIso",
    _BRT_SHEET_PROTECTION_ISO: "BrtSheetProtectionIso",
    _BRT_CS_PROTECTION_ISO: "BrtCsProtectionIso",
    _BRT_RANGE_PROTECTION_ISO: "BrtRangeProtectionIso",
    _BRT_RANGE_PROTECTION14: "BrtRangeProtection14",
    _BRT_RANGE_PROTECTION_ISO14: "BrtRangeProtectionIso14",
}

# --- Record body layouts ---

_XL_U16: Final = 2
_XL_U32: Final = 4
_XL_NULL_STRING: Final = 0xFFFFFFFF  # XLNullableWideString NULL marker ([MS-XLSB] 2.5.167)
_UNCHECKED_RFX_SIZE: Final = 16  # UncheckedRfX = rwFirst/rwLast/colFirst/colLast, 4 x u32 ([MS-XLSB] 2.5.154)
# BookProtectionFlags ([MS-XLSB] 2.5.7).
_BOOK_LOCK_STRUCTURE: Final = 0x0001
_BOOK_LOCK_WINDOWS: Final = 0x0002
_BOOK_LOCK_REVISION: Final = 0x0004
_BOOK_PROTECTION_FORMAT: Final = "<HHH"  # protpwdBook, protpwdRev, wFlags
_SHEET_PROTECTION_HEAD: Final = "<HIII"  # protpwd, fLocked, fObjects, fScenarios (12 more option DWORDs follow)
_SHEET_PROTECTION_SIZE: Final = 66  # protpwd(2) + 16 DWORDs
_CS_PROTECTION_FORMAT: Final = "<HII"  # protpwd, fLocked, fObjects
# Offsets of ipdPasswordData in the fixed-prefix Iso records.
_ISO_OFF_SHEET: Final = 68  # dwSpinCount(4) + 16 option DWORDs
_ISO_OFF_CS: Final = 12  # dwSpinCount(4) + fLocked(4) + fObjects(4)
_ISO_OFF_BOOK: Final = 10  # dwBookSpinCount(4) + dwRevSpinCount(4) + wFlags(2)
_FILE_SHARING_ISO_PREFIX: Final = 6  # dwSpinCount(4) + fReadOnlyRec(2) before stUserName
_FILE_SHARING_VERIFIER_OFFSET: Final = 2  # wResPass follows fReadOnlyRec(2)
# In BrtSheetProtection the option fields say what stays allowed, so 1 means "not locked".
_OPTION_ALLOWED: Final = 1


@dataclass(frozen=True)
class _Record:
    """One BIFF12 record located in its part: its type and the offsets of its header, body and end."""

    record_id: int
    start: int
    body_start: int
    end: int


def _biff12_number(data: bytes, pos: int, max_bytes: int, where: str) -> tuple[int, int]:
    """Read one seven-bits-per-byte record-header number, returning ``(value, next offset)``."""
    value = 0
    for index in range(max_bytes):
        if pos >= len(data):
            msg = f"{where}: BIFF12 record header runs past the end of the part (truncated record stream)"
            raise UnreadableFileError(msg)
        byte = data[pos]
        pos += 1
        value |= (byte & _BIFF12_LOW7) << (7 * index)
        if not byte & _BIFF12_CONTINUE:
            return value, pos
    msg = f"{where}: BIFF12 record header before offset {pos} has more than {max_bytes} continuation bytes (not a BIFF12 record stream)"
    raise UnreadableFileError(msg)


def _biff12_walk(data: bytes, where: str) -> Iterator[_Record]:
    """Yield every record of a BIFF12 part.

    Raises :class:`UnreadableFileError` when a header or a body runs past the end
    of the part: a stream that cannot be walked to its end may hide a protection
    record in the part that was not reached.
    """
    pos = 0
    size = len(data)
    while pos < size:
        start = pos
        record_id, pos = _biff12_number(data, pos, _BIFF12_TYPE_MAX_BYTES, where)
        length, pos = _biff12_number(data, pos, _BIFF12_SIZE_MAX_BYTES, where)
        if pos + length > size:
            msg = f"{where}: BIFF12 record {record_id} at offset {start} declares {length} body bytes but only {size - pos} remain (truncated record stream)"
            raise UnreadableFileError(msg)
        yield _Record(record_id, start, pos, pos + length)
        pos += length


def _biff12_records(data: bytes, where: str = "BIFF12 part") -> Iterator[tuple[int, bytes]]:
    """Yield ``(record type, body)`` for every record in a BIFF12 part."""
    for record in _biff12_walk(data, where):
        yield record.record_id, data[record.body_start : record.end]


def _biff12_record_ids(data: bytes) -> set[int]:
    """Return the set of record-type numbers present in a BIFF12 part."""
    return {record_id for record_id, _ in _biff12_records(data)}


def _read_u16(body: bytes, off: int) -> tuple[int, int]:
    """Read a 2-byte little-endian unsigned field, returning ``(value, next offset)``."""
    end = off + _XL_U16
    if end > len(body):
        msg = "record body ends inside a 16-bit field"
        raise ValueError(msg)
    return int.from_bytes(body[off:end], "little"), end


def _read_u32(body: bytes, off: int) -> tuple[int, int]:
    """Read a 4-byte little-endian unsigned field, returning ``(value, next offset)``."""
    end = off + _XL_U32
    if end > len(body):
        msg = "record body ends inside a 32-bit field"
        raise ValueError(msg)
    return int.from_bytes(body[off:end], "little"), end


def _read_lpbytebuf(body: bytes, off: int) -> tuple[bytes, int]:
    """Read an ``LPByteBuf`` ([MS-XLSB] Section 2.5.91): 4-byte LE length prefix, then that many raw bytes."""
    length, off = _read_u32(body, off)
    end = off + length
    if end > len(body):
        msg = "LPByteBuf length runs past the record end"
        raise ValueError(msg)
    return body[off:end], end


def _read_wide_string(body: bytes, off: int) -> tuple[str, int]:
    """Read an ``XLNullableWideString`` ([MS-XLSB] Section 2.5.167): 4-byte character count (0xFFFFFFFF = NULL), then UTF-16LE."""
    count, off = _read_u32(body, off)
    if count == _XL_NULL_STRING:
        return "", off
    end = off + 2 * count
    if end > len(body):
        msg = "wide string runs past the record end"
        raise ValueError(msg)
    return body[off:end].decode("utf-16-le"), end


def _read_iso_data(body: bytes, off: int, spin_count: int) -> tuple[_Verifier, int]:
    """Read an ``IsoPasswordData`` ([MS-XLSB] Section 2.5.80) at ``off``, returning ``(verifier, end offset)``.

    Member order: ``rgbHash`` (LPByteBuf), ``rgbSalt`` (LPByteBuf), ``szAlgName``
    (XLNullableWideString). The spin count lives at the front of the carrier
    record and is supplied by the caller. An empty ``rgbHash`` means no password.
    """
    rgb_hash, off = _read_lpbytebuf(body, off)
    rgb_salt, off = _read_lpbytebuf(body, off)
    algorithm, off = _read_wide_string(body, off)
    if not rgb_hash:
        return _NO_VERIFIER, off
    if not algorithm.strip():
        return _Verifier(incomplete=True), off
    return _Verifier(strong=_Strong(algorithm.strip(), rgb_salt, rgb_hash, spin_count)), off


def _last_iso_data(body: bytes, off: int, spin_count: int) -> _Verifier:
    """Read the ``IsoPasswordData`` that ends a record, requiring it to end exactly at the record end.

    Left-over or missing bytes mean the offset computed for this record was
    wrong; refusing here keeps a hash line from being built out of misaligned bytes.
    """
    verifier, end = _read_iso_data(body, off, spin_count)
    if end != len(body):
        msg = f"IsoPasswordData ended at {end} but the record body is {len(body)} bytes"
        raise ValueError(msg)
    return verifier


def _range_iso_offset(body: bytes) -> int:
    """Compute the ipdPasswordData offset of a BrtRangeProtectionIso record ([MS-XLSB] Section 2.4.767).

    Prefix: ``dwSpinCount``(4) + ``sqRfX`` (an UncheckedSqRfX: a signed 4-byte range
    count then that many 16-byte ranges) + ``RangeProtectionTitleSDRel`` (an
    XLWideString title then a 4-byte security-descriptor size and that many bytes).
    """
    crfx = int.from_bytes(body[_XL_U32 : 2 * _XL_U32], "little", signed=True)  # -1 = null, 0 = empty
    off = 2 * _XL_U32 + max(crfx, 0) * _UNCHECKED_RFX_SIZE
    title_chars, off = _read_u32(body, off)
    sd_size, off = _read_u32(body, off + 2 * title_chars)
    return off + sd_size  # pSDRel is present only when dwsdRel > 0


@dataclass(frozen=True)
class _Lock:
    """What one protection record (or an Iso/legacy pair) says: is it on, and what verifier does it hold."""

    active: bool = False
    verifier: _Verifier = _NO_VERIFIER
    unparsed: bool = False

    def merged(self, other: _Lock) -> _Lock:
        """Combine an Iso record with its legacy sibling: either may switch the lock on; the first verifier wins."""
        return _Lock(self.active or other.active, self.verifier if self.verifier.present else other.verifier, self.unparsed or other.unparsed)


_UNPARSED: Final = _Lock(unparsed=True)


@dataclass
class _Biff12Scan:
    """State of one walk over a BIFF12 part: the part itself, the results so far, and a pending Iso record."""

    data: bytes
    where: str
    dialog_sheet: bool
    result: _PartResult = field(default_factory=_PartResult)
    pending: tuple[_Family, _Record] | None = None

    def body(self, record: _Record) -> bytes:
        """Return a record's body bytes."""
        return self.data[record.body_start : record.end]

    def carrier(self, gate: GateType, records: tuple[_Record | None, _Record | None], bare_note: str = "") -> _Carrier:
        """Name the gate after the Iso record when there is one, else after the legacy record."""
        record = records[0] or records[1]
        name = _RECORD_NAMES.get(record.record_id, "record") if record is not None else "record"
        return _Carrier(gate, f"{self.where} ({name})", bare_note)

    def drop(self, record: _Record | None) -> None:
        """Schedule a whole record, header included, for removal."""
        if record is not None:
            self.result.edits.append(_Edit(record.start, record.end))

    def replace_body(self, record: _Record, body: bytes) -> None:
        """Schedule a same-length replacement of a record's body, which leaves its framing untouched."""
        self.result.edits.append(_Edit(record.body_start, record.end, body))

    def settle(self, carrier: _Carrier, lock: _Lock) -> bool:
        """Record the gate (or the inactive verifier) a lock describes; return whether it has to be removed."""
        if lock.unparsed:
            self.result.findings.append(_Finding(carrier.gate, RecoveryClass.STRIP, carrier.where, note=_NOTE_UNPARSED_RECORD))
            return True
        _add(self.result, carrier, lock.verifier, active=lock.active)
        return lock.active

    def sheet_locked(self, f_locked: int, f_objects: int, f_scenarios: int) -> bool:
        """Apply the sheet-kind rule of BrtSheetProtection ([MS-XLSB] Section 2.4.794).

        ``fLocked`` switches protection on for a worksheet or macro sheet. For a
        dialog sheet ``fLocked`` is undefined and the sheet is protected when
        ``fObjects`` / ``fScenarios`` are 0.
        """
        if self.dialog_sheet:
            return f_objects != _OPTION_ALLOWED or f_scenarios != _OPTION_ALLOWED
        return f_locked != 0


def _legacy_verifier(value: int) -> _Verifier:
    """Wrap a 16-bit ``protpwd``-style field: 0 means no password."""
    return _Verifier(legacy=value) if value else _NO_VERIFIER


def _sheet_iso_lock(scan: _Biff12Scan, record: _Record | None) -> _Lock:
    """Read BrtSheetProtectionIso: dwSpinCount, fLocked and 15 option DWORDs, IsoPasswordData."""
    if record is None:
        return _Lock()
    body = scan.body(record)
    try:
        spin_count, off = _read_u32(body, 0)
        f_locked, off = _read_u32(body, off)
        f_objects, off = _read_u32(body, off)
        f_scenarios, _ = _read_u32(body, off)
        verifier = _last_iso_data(body, _ISO_OFF_SHEET, spin_count)
    except ValueError:
        return _UNPARSED
    return _Lock(scan.sheet_locked(f_locked, f_objects, f_scenarios), verifier)


def _emit_sheet(scan: _Biff12Scan, iso: _Record | None, legacy: _Record | None) -> None:
    """Handle BrtSheetProtection with its optional Iso record.

    Removal drops the Iso record and resets the legacy one in place to the state
    Excel writes for an unprotected sheet -- no verifier, ``fLocked`` 0, objects
    and scenarios editable -- leaving its length and every other option as stored.
    """
    lock = _sheet_iso_lock(scan, iso)
    body = scan.body(legacy) if legacy is not None else b""
    resettable = len(body) == _SHEET_PROTECTION_SIZE
    f_locked = 0
    if resettable:
        protpwd, f_locked, f_objects, f_scenarios = struct.unpack_from(_SHEET_PROTECTION_HEAD, body)
        lock = lock.merged(_Lock(scan.sheet_locked(f_locked, f_objects, f_scenarios), _legacy_verifier(protpwd)))
    elif legacy is not None:
        lock = lock.merged(_UNPARSED)
    if not scan.settle(scan.carrier(GateType.PROTECT_SHEET, (iso, legacy)), lock):
        return
    scan.drop(iso)
    if legacy is None:
        return
    if not resettable:
        scan.result.blockers.append(f"{scan.where}: BrtSheetProtection body is {len(body)} bytes, not the documented {_SHEET_PROTECTION_SIZE}, so it cannot be reset safely")
        return
    head = struct.pack(_SHEET_PROTECTION_HEAD, 0, f_locked if scan.dialog_sheet else 0, _OPTION_ALLOWED, _OPTION_ALLOWED)
    scan.replace_body(legacy, head + body[len(head) :])


def _chart_iso_lock(scan: _Biff12Scan, record: _Record | None) -> _Lock:
    """Read BrtCsProtectionIso: dwSpinCount, fLocked, fObjects, IsoPasswordData."""
    if record is None:
        return _Lock()
    body = scan.body(record)
    try:
        spin_count, off = _read_u32(body, 0)
        f_locked, off = _read_u32(body, off)
        f_objects, _ = _read_u32(body, off)
        verifier = _last_iso_data(body, _ISO_OFF_CS, spin_count)
    except ValueError:
        return _UNPARSED
    return _Lock(f_locked != 0 or f_objects != 0, verifier)


def _emit_chart(scan: _Biff12Scan, iso: _Record | None, legacy: _Record | None) -> None:
    """Handle BrtCsProtection with its optional Iso record (chart sheet: ``fLocked`` or ``fObjects`` set means protected)."""
    lock = _chart_iso_lock(scan, iso)
    body = scan.body(legacy) if legacy is not None else b""
    resettable = len(body) == struct.calcsize(_CS_PROTECTION_FORMAT)
    if resettable:
        protpwd, f_locked, f_objects = struct.unpack(_CS_PROTECTION_FORMAT, body)
        lock = lock.merged(_Lock(f_locked != 0 or f_objects != 0, _legacy_verifier(protpwd)))
    elif legacy is not None:
        lock = lock.merged(_UNPARSED)
    if not scan.settle(scan.carrier(GateType.PROTECT_SHEET, (iso, legacy)), lock):
        return
    scan.drop(iso)
    if legacy is not None and resettable:
        scan.replace_body(legacy, bytes(len(body)))
    elif legacy is not None:
        scan.result.blockers.append(f"{scan.where}: BrtCsProtection body is {len(body)} bytes, not the documented {struct.calcsize(_CS_PROTECTION_FORMAT)}, so it cannot be reset safely")


def _book_iso_locks(scan: _Biff12Scan, record: _Record | None) -> tuple[_Lock, _Lock]:
    """Read BrtBookProtectionIso into its (structure/windows, revisions) locks.

    Layout: dwBookSpinCount, dwRevSpinCount, wFlags, then two IsoPasswordData
    blocks back to back, the structure/windows password first.
    """
    if record is None:
        return _Lock(), _Lock()
    body = scan.body(record)
    try:
        book_spin, off = _read_u32(body, 0)
        rev_spin, off = _read_u32(body, off)
        flags, _ = _read_u16(body, off)
        book_verifier, off = _read_iso_data(body, _ISO_OFF_BOOK, book_spin)
        rev_verifier = _last_iso_data(body, off, rev_spin)
    except ValueError:
        return _UNPARSED, _UNPARSED
    return _Lock(bool(flags & (_BOOK_LOCK_STRUCTURE | _BOOK_LOCK_WINDOWS)), book_verifier), _Lock(bool(flags & _BOOK_LOCK_REVISION), rev_verifier)


def _emit_book(scan: _Biff12Scan, iso: _Record | None, legacy: _Record | None) -> None:
    """Handle BrtBookProtection with its optional Iso record: workbook structure/windows and the revisions lock.

    An unprotected workbook has neither record, so removal drops both.
    """
    structure, revisions = _book_iso_locks(scan, iso)
    if legacy is not None:
        body = scan.body(legacy)
        if len(body) == struct.calcsize(_BOOK_PROTECTION_FORMAT):
            pwd_book, pwd_rev, flags = struct.unpack(_BOOK_PROTECTION_FORMAT, body)
            structure = structure.merged(_Lock(bool(flags & (_BOOK_LOCK_STRUCTURE | _BOOK_LOCK_WINDOWS)), _legacy_verifier(pwd_book)))
            revisions = revisions.merged(_Lock(bool(flags & _BOOK_LOCK_REVISION), _legacy_verifier(pwd_rev)))
        else:
            structure = structure.merged(_UNPARSED)
    records = (iso, legacy)
    remove = scan.settle(scan.carrier(GateType.PROTECT_WORKBOOK, records), structure)
    if not structure.unparsed and scan.settle(scan.carrier(GateType.SHARED_REVISIONS, records), revisions):
        remove = True
    if remove:
        scan.drop(iso)
        scan.drop(legacy)


def _emit_range(scan: _Biff12Scan, iso: _Record | None, legacy: _Record | None) -> None:
    """Handle BrtRangeProtection with its optional Iso record: one editable range, with or without a password."""
    lock = _Lock(active=True)
    try:
        if iso is not None:
            body = scan.body(iso)
            spin_count, _ = _read_u32(body, 0)
            lock = _Lock(active=True, verifier=_last_iso_data(body, _range_iso_offset(body), spin_count))
        if legacy is not None and not lock.verifier.present:
            lock = _Lock(active=True, verifier=_legacy_verifier(_read_u16(scan.body(legacy), 0)[0]))
    except ValueError:
        lock = _UNPARSED
    scan.settle(scan.carrier(GateType.ALLOW_EDIT_RANGES, (iso, legacy), _NOTE_RANGE_OPEN), lock)
    scan.drop(iso)
    scan.drop(legacy)


def _emit_range14(scan: _Biff12Scan, iso: _Record | None, legacy: _Record | None) -> None:
    """Handle the future-record-framed range protection pair: reported, removable, verifier not read."""
    carrier = scan.carrier(GateType.ALLOW_EDIT_RANGES, (iso, legacy))
    scan.result.findings.append(_Finding(carrier.gate, RecoveryClass.STRIP, carrier.where, note=_NOTE_RANGE14))
    scan.drop(iso)
    scan.drop(legacy)


def _emit_sharing(scan: _Biff12Scan, iso: _Record | None, legacy: _Record | None) -> None:
    """Handle BrtFileSharing with its optional Iso record: the write-reservation (modify) password.

    A record that only carries the read-only-recommended flag and a user name is
    not a password gate and is left in place.
    """
    lock = _Lock()
    try:
        if iso is not None:
            body = scan.body(iso)
            spin_count, _ = _read_u32(body, 0)
            _, name_end = _read_wide_string(body, _FILE_SHARING_ISO_PREFIX)
            lock = _Lock(verifier=_last_iso_data(body, name_end, spin_count))
        if legacy is not None and not lock.verifier.present:
            lock = _Lock(verifier=_legacy_verifier(_read_u16(scan.body(legacy), _FILE_SHARING_VERIFIER_OFFSET)[0]))
    except ValueError:
        lock = _UNPARSED
    lock = _Lock(lock.verifier.present, lock.verifier, lock.unparsed)
    if lock.active or lock.unparsed:
        scan.settle(scan.carrier(GateType.MODIFY, (iso, legacy)), lock)
        scan.drop(iso)
        scan.drop(legacy)


_EMITTERS: Final[dict[_Family, Callable[[_Biff12Scan, _Record | None, _Record | None], None]]] = {
    _Family.BOOK: _emit_book,
    _Family.SHEET: _emit_sheet,
    _Family.CHART: _emit_chart,
    _Family.RANGE: _emit_range,
    _Family.RANGE14: _emit_range14,
    _Family.SHARING: _emit_sharing,
}


def _flush_pending(scan: _Biff12Scan) -> None:
    """Handle an Iso record that was not followed by its legacy sibling, on its own."""
    if scan.pending is not None:
        family, record = scan.pending
        scan.pending = None
        _EMITTERS[family](scan, record, None)


def _analyze_biff12(data: bytes, where: str, *, dialog_sheet: bool = False) -> _PartResult:
    """Read every protection record of a ``.xlsb`` workbook or sheet part.

    An Iso record is held until the next record arrives: if that is its legacy
    sibling the two are read as one protection, otherwise each stands alone.
    """
    scan = _Biff12Scan(data, where, dialog_sheet)
    for record in _biff12_walk(data, where):
        iso_family = _ISO_RECORDS.get(record.record_id)
        legacy_family = _LEGACY_RECORDS.get(record.record_id)
        if iso_family is not None:
            _flush_pending(scan)
            scan.pending = (iso_family, record)
        elif legacy_family is not None and scan.pending is not None and scan.pending[0] is legacy_family:
            iso = scan.pending[1]
            scan.pending = None
            _EMITTERS[legacy_family](scan, iso, record)
        else:
            _flush_pending(scan)
            if legacy_family is not None:
                _EMITTERS[legacy_family](scan, None, record)
    _flush_pending(scan)
    return scan.result


def _scan_biff12(data: bytes, where: str) -> list[_Finding]:
    """Return the gates a ``.xlsb`` workbook or worksheet part carries."""
    return _analyze_biff12(data, where).findings


# --- VBA project lock ([MS-OVBA]) ---


def _ini_value(text: str, key: str) -> str | None:
    """Read a quoted ``KEY="value"`` line from the INI-style PROJECT stream, or ``None``."""
    match = re.search(r"(?m)^" + re.escape(key) + r'\s*=\s*"([^"]*)"', text)
    return str(match.group(1)) if match else None


def _decoded(value: str) -> bytes | None:
    """Decode one Data Encryption field ([MS-OVBA] Section 2.4.3.3), or ``None`` when it is not a valid one."""
    try:
        return vba.decode_data_encryption(value)
    except (ValueError, IndexError):
        return None


def _vba_locked(cmg: str | None, dpb: str | None) -> bool:
    """Return whether the VBA project is protected.

    An unprotected project has a ``CMG`` (ProjectProtectionState, [MS-OVBA]
    Section 2.3.1.15) that decodes to all zero bits and a ``DPB`` (ProjectPassword,
    Section 2.3.1.16) that decodes to the no-password sentinel. Each field is
    judged on its own: the project is protected when either one says so, and also
    when either one is present but does not decode -- that is how an obfuscated
    or deliberately "unviewable" project looks, and it is certainly not open.
    """
    if cmg is not None:
        state = _decoded(cmg)
        if state is None or any(state):
            return True
    if dpb is not None:
        password = _decoded(dpb)
        if password is None or password != _DPB_SENTINEL:
            return True
    return False


def _project_text(data: bytes, where: str) -> str:
    """Return the PROJECT stream of a VBA project storage.

    Raises :class:`UnreadableFileError` when the part is not a compound file or
    has no PROJECT stream: whether such a project is locked cannot be told.
    """
    try:
        ole = olefile.OleFileIO(io.BytesIO(data))
    except (OSError, ValueError, IndexError, struct.error) as exc:
        msg = f"{where}: VBA project part is not a readable compound file ({exc})"
        raise UnreadableFileError(msg) from exc
    try:
        if not ole.exists("PROJECT"):
            msg = f"{where}: VBA project storage has no PROJECT stream"
            raise UnreadableFileError(msg)
        return str(ole.openstream("PROJECT").read().decode("latin-1"))
    except (OSError, ValueError, KeyError, IndexError, struct.error) as exc:
        msg = f"{where}: the PROJECT stream of the VBA project cannot be read ({exc})"
        raise UnreadableFileError(msg) from exc
    finally:
        ole.close()


def _unprotected_project_lines() -> tuple[str, str, str]:
    """Return minimal-length unprotected ``CMG``/``DPB``/``GC`` values ([MS-OVBA] Section 2.3.1.15-17)."""
    proj_key = vba.project_key(_ALL_ZERO_CLSID)  # 0xAC, the hash-case ProjKey
    cmg = vba.encode_data_encryption(b"\x00\x00\x00\x00", _VBA_MIN_SEED, proj_key)  # no protection bits set
    dpb = vba.encode_data_encryption(_DPB_SENTINEL, _VBA_MIN_SEED, proj_key)  # no-password sentinel
    gc = vba.encode_data_encryption(b"\xff", _VBA_MIN_SEED, proj_key)  # project visible
    return cmg, dpb, gc


def _cleared_project_stream(original: bytes) -> bytes | None:
    """Return a PROJECT stream with its protection triple set to the unprotected state, at the original length.

    The stream is rewritten inside a compound file whose streams cannot change
    size, so the result is padded back with trailing spaces (whitespace the INI
    reader ignores). Returns ``None`` when the cleared text would be longer than
    the stream, or when the fields are written in a form the rewrite cannot find
    and the project would still be locked.
    """
    text = original.decode("latin-1")
    cmg, dpb, gc = _unprotected_project_lines()
    replacement = {"CMG": cmg, "DPB": dpb, "GC": gc}

    def _substitute(match: re.Match[str]) -> str:
        """Replace one protection line with its cleared value."""
        key = match.group(1)
        return f'{key}="{replacement[key]}"'

    rewritten = re.sub(r'(?m)^(CMG|DPB|GC)\s*=\s*"[^"]*"', _substitute, text)
    if len(rewritten) > len(text) or _vba_locked(_ini_value(rewritten, "CMG"), _ini_value(rewritten, "DPB")):
        return None
    return rewritten.encode("latin-1") + b" " * (len(text) - len(rewritten))


def _rewrite_vba_project(data: bytes) -> bytes | None:
    """Return the VBA project storage with its lock cleared, or ``None`` when that cannot be done in place."""
    buffer = io.BytesIO(data)
    try:
        ole = olefile.OleFileIO(buffer, write_mode=True)
    except (OSError, ValueError, IndexError, struct.error):
        return None
    try:
        cleared = _cleared_project_stream(ole.openstream("PROJECT").read())
        if cleared is None:
            return None
        ole.write_stream("PROJECT", cleared)
        return buffer.getvalue()
    except (OSError, ValueError, KeyError, IndexError, struct.error):
        return None
    finally:
        ole.close()


def _vba_finding(cmg: str | None, dpb: str | None, where: str) -> _Finding:
    """Describe a locked VBA project: its hashcat 110 line when ``DPB`` holds a password hash, else why not."""
    line: str | None = None
    opt: str | None = None
    if dpb is not None and _decoded(dpb) is not None:
        line = vba.extract_vba_hash(dpb)
        opt = unified_vba_line(dpb)
    if line is not None:
        return _Finding(GateType.VBA_PROJECT, RecoveryClass.STRIP, where, HashScheme.VBA_SHA1, _MODE_VBA, line, _NOTE_VBA_HASH, opt)
    undecodable = any(value is not None and _decoded(value) is None for value in (cmg, dpb))
    return _Finding(GateType.VBA_PROJECT, RecoveryClass.STRIP, where, note=_NOTE_VBA_UNDECODABLE if undecodable else _NOTE_VBA_OTHER)


def _analyze_vba(data: bytes, where: str) -> _PartResult:
    """Read the macro project lock and plan the rewrite that clears it."""
    text = _project_text(data, where)
    cmg = _ini_value(text, "CMG")
    dpb = _ini_value(text, "DPB")
    result = _PartResult()
    if not _vba_locked(cmg, dpb):
        return result
    result.findings.append(_vba_finding(cmg, dpb, where))
    cleared = _rewrite_vba_project(data)
    if cleared is None:
        result.blockers.append(f"{where}: the VBA project lock (its PROJECT stream cannot be rewritten in place with cleared CMG/DPB/GC fields)")
    else:
        result.edits.append(_Edit(0, len(data), cleared))
    return result


# --- Package-level scan ---

_XML_ANALYZERS: Final[dict[_Kind, Callable[[bytes, str], _PartResult]]] = {
    _Kind.WORKBOOK: _analyze_workbook_xml,
    _Kind.WORKSHEET: _analyze_sheet_xml,
    _Kind.CHARTSHEET: _analyze_sheet_xml,
    _Kind.DIALOGSHEET: _analyze_sheet_xml,
    _Kind.MACROSHEET: _analyze_sheet_xml,
    _Kind.SETTINGS: _analyze_settings_xml,
    _Kind.PRESENTATION: _analyze_presentation_xml,
}


def _is_biff12(package: _Package, name: str, data: bytes) -> bool:
    """Decide whether a workbook or sheet part is a BIFF12 record stream rather than XML.

    The declared content type decides. When it names neither form, the first
    byte does: a BIFF12 part opens with BrtBeginBook or BrtBeginSheet, XML with
    ``<``, white space or a byte-order mark.
    """
    content_type = package.content_type(name) or ""
    if content_type.endswith(_XML_SUFFIX):
        return False
    if content_type in _MAIN_KINDS or content_type in _PART_KINDS:
        return True
    return data[:1] in (bytes([_BIFF12_BEGIN_BOOK]), bytes([_BIFF12_BEGIN_SHEET]))


def _analyze_part(package: _Package, name: str, kind: _Kind, data: bytes) -> _PartResult:
    """Run the analyzer that fits a part's kind and encoding."""
    if kind is _Kind.VBA:
        return _analyze_vba(data, name)
    if kind in (_Kind.WORKBOOK, *_SHEET_KINDS) and _is_biff12(package, name, data):
        return _analyze_biff12(data, name, dialog_sheet=kind is _Kind.DIALOGSHEET)
    return _XML_ANALYZERS[kind](data, name)


def _signature_members(package: _Package) -> list[str]:
    """Return the members that make up the package's digital signatures (origin, signatures, certificates, their relationships)."""
    members = [name for name in package.names if (package.content_type(name) or "") in _CT_SIGNATURE_PARTS or name.lower().startswith(_SIGNATURE_FOLDER)]
    related = [package.member(posixpath.join(posixpath.dirname(name), "_rels", posixpath.basename(name) + ".rels")) for name in members]
    return members + [name for name in related if name is not None and name not in members]


def _signature_finding(package: _Package) -> _Finding | None:
    """Return the digital-signature gate when the package holds at least one signature part."""
    for name in package.names:
        in_folder = name.lower().startswith(_SIGNATURE_FOLDER) and name.lower().endswith(".xml")
        if package.content_type(name) == _CT_SIGNATURE or in_folder:
            return _Finding(GateType.SIGNATURE, RecoveryClass.NONE, posixpath.dirname(name) + "/", note=_NOTE_SIGNATURE)
    return None


@contextmanager
def _opened(path: Path) -> Generator[_Package, None, None]:
    """Open ``path`` as an OPC package, reporting a damaged archive as unreadable."""
    with path.open("rb") as stream:
        try:
            archive = zipfile.ZipFile(stream)
        except _MEMBER_ERRORS as exc:
            msg = f"not a readable ZIP archive ({type(exc).__name__}: {exc})"
            raise UnreadableFileError(msg) from exc
        with archive:
            yield _Package(archive)


def _scan(path: Path) -> list[_PartResult]:
    """Analyze every protection-bearing part of the package at ``path``; the signature gate comes last."""
    with _opened(path) as package:
        results = [_analyze_part(package, name, kind, package.read(name)) for name, kind in _discover(package).items()]
        signature = _signature_finding(package)
    if signature is not None:
        results.append(_PartResult(findings=[signature]))
    logger.debug("scan: %d parts analyzed", len(results))
    return results


# --- Bypass: remove every gate on a fresh copy of the package ---


def _plan_signature_removal(package: _Package, plan: dict[str, bytes | None]) -> None:
    """Plan the removal of every signature part and of what points at them.

    Dropping the parts alone would leave the package pointing at parts that no
    longer exist, so the digital-signature origin relationship is cut from the
    package relationships and the ``<Override>`` declarations of the dropped
    parts are cut from ``[Content_Types].xml``. Nothing else in either part changes.
    """
    dropped = _signature_members(package)
    if not dropped:
        return
    for name in dropped:
        plan[name] = None
    rels_name = package.member(_ROOT_RELS_PART)
    if rels_name is not None:
        edits = [_Edit(rel.element.start, rel.element.end) for rel in package.relationships(None) if rel.rel_type == _REL_SIGNATURE_ORIGIN or rel.member in dropped]
        if edits:
            plan[rels_name] = _apply_edits(package.read(rels_name), edits)
    types_name = package.member(_CONTENT_TYPES_PART)
    if types_name is None:
        return
    data = package.read(types_name)
    overrides = [element for element in _parse_xml(data, types_name, frozenset({"Override"})).elements if element.namespace == _NS_CONTENT_TYPES]
    edits = [_Edit(element.start, element.end) for element in overrides if package.member(element.attrs.get("PartName", "")) in dropped]
    if edits:
        plan[types_name] = _apply_edits(data, edits)


def _plan_bypass(package: _Package, *, remove_signatures: bool) -> dict[str, bytes | None]:
    """Work out the new content of every member bypass has to change (``None`` drops the member).

    Raises ``NotImplementedError`` naming every gate that cannot be removed, before
    anything is written.
    """
    plan: dict[str, bytes | None] = {}
    blockers: list[str] = []
    for name, kind in _discover(package).items():
        data = package.read(name)
        result = _analyze_part(package, name, kind, data)
        blockers.extend(result.blockers)
        if result.edits:
            plan[name] = _apply_edits(data, result.edits)
    if blockers:
        msg = "bypass cannot remove: " + "; ".join(blockers)
        raise NotImplementedError(msg)
    if remove_signatures:
        _plan_signature_removal(package, plan)
    return plan


def _write_package(package: _Package, out: Path, plan: dict[str, bytes | None]) -> None:
    """Copy the package to ``out``, substituting the planned members; a failed copy leaves no partial file."""
    try:
        with zipfile.ZipFile(out, "w") as target:
            for info in package.infos:
                if info.filename in plan:
                    data = plan[info.filename]
                    if data is None:
                        logger.debug("bypass: dropping %s", info.filename)
                        continue
                    logger.debug("bypass: rewrote %s", info.filename)
                else:
                    data = package.read(info.filename)
                target.writestr(info, data)
    except BaseException:
        out.unlink(missing_ok=True)
        raise


def _extracted(finding: _Finding) -> ExtractedHash | None:
    """Turn a finding into an :class:`ExtractedHash` when it carries a hash line."""
    if finding.hash_line is None or finding.scheme is None:
        return None
    return ExtractedHash(finding.scheme, finding.hashcat_mode, finding.hash_line, finding.gate, opt_value=finding.opt_hash_line)


class OoxmlHandler(FormatHandler):
    """Handler for the OPC/ZIP (Office Open XML) container.

    Owns the *unencrypted* package: enumerates the inner permission gates (sheet /
    workbook / document / range / revisions protection, write-reservation, VBA lock,
    signatures) in ``.docx``/``.xlsx``/``.pptx`` XML parts and ``.xlsb`` BIFF12
    parts, extracts their verifiers, and strips every non-encrypting gate onto a
    fresh copy. Document-open encryption is never seen here (an encrypted OOXML
    file is physically OLE/CFB).

    Every entry point raises :class:`UnreadableFileError` when the archive, the
    package structure or a part that has to be read cannot be parsed, or when the
    package exceeds the inflate limit.
    """

    container = ContainerKind.OOXML_ZIP

    @override
    def is_encrypted(self, path: Path) -> bool:
        """Report ``False`` for a readable package: an OPC/ZIP package carries no document-open ciphertext.

        A modern Office file with an open password is re-wrapped as OLE/CFB and is
        classified/handled by the OLE handler, so nothing this handler sees is
        document-open encrypted. The archive is still opened, so a file that is not
        a readable OPC package is reported as unreadable instead of as "not encrypted".
        """
        with _opened(path):
            return False

    @override
    def gates(self, path: Path) -> list[Gate]:
        """Enumerate every permission/password gate that is switched on in the package."""
        findings = [finding for result in _scan(path) for finding in result.findings]
        logger.debug("gates: %d findings from scan", len(findings))
        return [Gate(finding.gate, finding.recovery, finding.scheme, finding.hashcat_mode, finding.where, finding.note) for finding in findings]

    @override
    def extract(self, path: Path) -> list[ExtractedHash]:
        """Return the crackable hash lines of every gate :meth:`gates` reports.

        Emits the hashcat 25300 line for an ISO verifier of the shape that mode
        accepts, the self-describing ``$office-protect$`` line (no hashcat mode) for
        every other salted verifier, and the VBA (110) line. A gate with no
        password, and a gate held by a 16-bit legacy verifier (a collide target, see
        the gate's note), keep their gate but emit no line.
        """
        hashes = [extracted for result in _scan(path) for finding in result.findings if (extracted := _extracted(finding)) is not None]
        logger.debug("extract: %d hash lines", len(hashes))
        return hashes

    def inactive_verifiers(self, path: Path) -> list[Gate]:
        """Return the password verifiers stored on protection elements that are switched off.

        A sheet whose ``sheet`` flag is off, a workbook with no lock flag set or a
        document with ``w:enforcement="0"`` is not protected, yet may still carry
        the hash of a password that was once set. These are not gates and are left
        out of :meth:`gates`, :meth:`extract` and :meth:`bypass`; each is returned
        here as a :class:`Gate`-shaped record whose ``note`` holds the hash line or
        the 16-bit verifier.
        """
        gates: list[Gate] = []
        for result in _scan(path):
            for finding in result.inactive:
                detail = finding.opt_hash_line or finding.note
                gates.append(Gate(finding.gate, finding.recovery, finding.scheme, finding.hashcat_mode, finding.where, f"not enforced (switched off); stored verifier: {detail}"))
        return gates

    @override
    def bypass(self, path: Path, out: Path, *, remove_signatures: bool = False) -> int:
        """Write a NEW package to ``out`` with every non-encrypting gate removed.

        The input is opened read-only and never modified. Each member is copied
        through with its original metadata; the parts that carry a gate are
        rewritten -- XML elements cut out, ``.xlsb`` protection records dropped or
        reset, the VBA project's protection state cleared -- and everything else
        passes untouched. Protection elements that are switched off are not gates
        and are left as they are.

        When ``remove_signatures`` is set, the signature parts are dropped together
        with the origin relationship and their content-type declarations -- the
        package comes out validly unsigned. This is opt-in and destructive: it
        invalidates the signature and cannot be undone.

        Returns the number of members rewritten or dropped; ``0`` means there was
        nothing to remove, and then ``out`` is a faithful copy. Raises
        ``NotImplementedError`` (and writes nothing) when a gate is present that
        cannot be removed.
        """
        with _opened(path) as package:
            plan = _plan_bypass(package, remove_signatures=remove_signatures)
            _write_package(package, out, plan)
        logger.debug("bypass: %d members changed in %s", len(plan), out)
        return len(plan)

    @override
    def decrypt(self, path: Path, out: Path, password: str) -> None:
        """Not applicable: an OPC/ZIP package is never document-open encrypted.

        Encrypted Office files are physically OLE/CFB and decrypted by the OLE
        handler; this raises rather than pretend to decrypt a plaintext package.
        """
        _ = (path, out, password)
        msg = "OOXML/OPC packages are never document-open encrypted; an encrypted Office file is physically OLE/CFB (use the OLE handler)"
        raise ValueError(msg)
