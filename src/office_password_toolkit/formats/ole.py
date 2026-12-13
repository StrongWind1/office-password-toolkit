# SPDX-License-Identifier: Apache-2.0
"""OLE/CFB handler -- legacy ``.doc``/``.xls``/``.ppt`` and the encrypted-OOXML wrapper.

This is the widest handler in the toolkit: a single [MS-CFB] compound file can be
either (a) a *modern* encrypted Office package -- the whole OPC ZIP re-wrapped in
an OLE container carrying an ``EncryptionInfo`` + ``EncryptedPackage`` stream pair
([MS-OFFCRYPTO] Section 2.3.4) -- or (b) a *legacy* binary Word/Excel/PowerPoint
97-2003 document. The routing is decided by opening the container, never by the
file extension (an encrypted ``.docx`` is on disk an OLE file).

Design decisions worth stating up front:

* **Detection is stream-driven.** ``EncryptionInfo`` present -> modern wrapper.
  Otherwise the root streams identify the application: ``WordDocument`` -> ``.doc``,
  ``Workbook``/``Book`` -> ``.xls``, ``PowerPoint Document`` -> ``.ppt``.
* **is_encrypted means "needs a key".** Only the schemes whose body cannot be read
  without deriving a key from the password return ``True`` here: RC4+MD5,
  RC4-CryptoAPI, and the ECMA-376 wrapper. The legacy XOR "password to open" is a
  keyless scramble (``RecoveryClass.DECODE`` per ``docs/reference/gates.md``) and,
  like the protection-only verifiers, reports ``False`` -- it is still surfaced as
  an Open gate by :meth:`OleHandler.gates`.
* **The input file is never modified.** ``bypass`` and ``decrypt`` copy the input
  to the caller-supplied output and edit only the copy (``olefile`` ``write_stream``
  performs same-size stream overwrites in place). An edit that resizes, adds or
  deletes a stream is written as a rebuilt compound file (``formats/cfb.py``).

The wire layouts and hash-line grammars are ported from the [MS-OFFCRYPTO],
[MS-DOC], [MS-XLS] and [MS-PPT] specs; the concrete stream/record offsets were
cross-checked byte-for-byte against ``office2john`` and ``msoffcrypto-tool``.
"""

from __future__ import annotations

import contextlib
import io
import itertools
import logging
import shutil
import struct
import zlib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, cast

import olefile
from typing_extensions import override

from office_password_toolkit.constants import (
    DEFAULT_PASSWORD_EXCEL,
    DEFAULT_PASSWORD_POWERPOINT,
)
from office_password_toolkit.crypto import ecma376, rc4legacy, vba, xor
from office_password_toolkit.crypto import mpp as mpp_crypto
from office_password_toolkit.crypto.rc4legacy import Rc4Scheme, Rc4StreamParams
from office_password_toolkit.errors import UnreadableFileError, WrongPasswordError
from office_password_toolkit.formats import cfb
from office_password_toolkit.formats.base import FormatHandler, HandlerNotImplementedError
from office_password_toolkit.models import (
    ContainerKind,
    ExtractedHash,
    Gate,
    GateType,
    HashScheme,
    RecoveryClass,
)

if TYPE_CHECKING:
    from collections.abc import Generator
    from pathlib import Path

logger = logging.getLogger(__name__)

# --- Stream names ([MS-CFB] directory entries) ---------------------------------
_ENCRYPTION_INFO: Final = "EncryptionInfo"  # modern wrapper descriptor ([MS-OFFCRYPTO] Section 2.3.4.5/2.3.4.10)
_ENCRYPTED_PACKAGE: Final = "EncryptedPackage"  # modern wrapper ciphertext ([MS-OFFCRYPTO] Section 2.3.4.4)
_WORD_DOCUMENT: Final = "WordDocument"  # [MS-DOC] main stream (holds the FIB)
_WORKBOOK_STREAMS: Final = ("Workbook", "Book")  # [MS-XLS] BIFF8 / older BIFF stream
_PPT_DOCUMENT: Final = "PowerPoint Document"  # [MS-PPT] presentation stream
_CURRENT_USER: Final = "Current User"  # [MS-PPT] edit-chain entry point
_SIGNATURES: Final = "_signatures"  # CryptoAPI digital-signature stream ([MS-OFFCRYPTO] Section 2.5.1)
_XML_SIGNATURES: Final = "_xmlsignatures"  # XML digital-signature storage ([MS-OFFCRYPTO] Section 2.5.2)
_PPT_PICTURES: Final = "Pictures"  # [MS-PPT] Section 2.1.3: the OfficeArt delay stream holding the images
_PPT_ENCRYPTED_SUMMARY: Final = "EncryptedSummary"  # [MS-PPT] Section 2.1.6: encrypted property-set streams
_DATA_SPACES: Final = "\x06DataSpaces"  # [MS-OFFCRYPTO] Section 2.1: data-space storage
_DRM_CONTENT: Final = "\x09DRMContent"  # [MS-OFFCRYPTO] Section 2.2.10: rights-managed binary document

# --- Encryption version words ([MS-OFFCRYPTO] Section 2.1.4 / 2.3.5.1) ---------
_VERSION_MINOR_EXTENSIBLE: Final = 0x0003  # extensible/IRM -- not password-recoverable
_VERSION_MINOR_STANDARD: Final = 0x0002  # ECMA-376 standard (and CryptoAPI RC4) wrapper

# --- FibBase bit layout ([MS-DOC] Section 2.5.2) -------------------------------
_FIB_WIDENT: Final = 0xA5EC  # magic that opens every Word 97+ FIB
# Word 6.0/95 FIB magic. [MS-DOC] does not cover this single-stream layout; the flag
# word and lKey sit at the same offsets, and the Dop is a bare 84-byte DopBase.
_FIB_WIDENT_WORD6: Final = 0xA5DC
_FIB_WORD6_FCLCB_OFFSET: Final = 0x58  # first (fc, lcb) pair of a Word 6.0/95 FIB; same pair order as FibRgFcLcb97
_FIB_FLAGS_OFFSET: Final = 10  # offset of the 16-bit flag word in FibBase
_FIB_IKEY_OFFSET: Final = 14  # offset of IKey/lKey (u32): XOR verifier or header size
_FIB_BIT_FENCRYPTED: Final = 8  # fEncrypted
_FIB_BIT_FWHICHTBLSTM: Final = 9  # fWhichTblStm (0 -> 0Table, 1 -> 1Table)
_FIB_BIT_FREADONLY: Final = 10  # fReadOnlyRecommended
_FIB_BIT_FWRITERESERVATION: Final = 11  # fWriteReservation (modify password present)
_FIB_BIT_FOBFUSCATION: Final = 15  # fObfuscation (XOR "password to open")
_FIB_BASE_LEN: Final = 32  # length of the packed FibBase
_FIB_LEN: Final = 0x44  # length of the un-encrypted FIB prefix (68 bytes)

# --- FibRgFcLcb97 pair indices ([MS-DOC] Section 2.5.6) ------------------------
# Each entry is an (fc u32, lcb u32) pair; the blob follows FibBase + FibRgW + FibRgLw.
_FCLCB_INDEX_DOP: Final = 31  # fcDop / lcbDop
_FCLCB_INDEX_STTBF_ASSOC: Final = 32  # fcSttbfAssoc / lcbSttbfAssoc
_FCLCB_PAIR_LEN: Final = 8  # fc(4) + lcb(4)

# --- DopBase restrict-editing fields ([MS-DOC] Section 2.7.2) ------------------
# lKeyProtDoc is the 32-bit legacy document-protection verifier; the three lock bits
# sit in the second 32-bit flag dword at DopBase offset 4. fRevMarking (bit 15 of the
# same dword) only says that change tracking is on; it is not a protection flag.
_DOP_BASE_LEN: Final = 84  # size of DopBase, the part every Dop version starts with
_DOP_FLAGS2_OFFSET: Final = 4  # second bitfield dword inside DopBase
_DOP_LKEYPROTDOC_OFFSET: Final = 78  # lKeyProtDoc (u32) inside DopBase; the saved view/zoom word follows at 82
_DOP_BIT_FLOCKATN: Final = 20  # a - fLockAtn: comments-only, or read-only with Dop2003.fTreatLockAtnAsReadOnly
_DOP_BIT_FPROTENABLED: Final = 25  # f - fProtEnabled: form fields only
_DOP_BIT_FLOCKREV: Final = 30  # k - fLockRev: every edit is tracked
_DOP_PROTECTION_BITS: Final = (_DOP_BIT_FLOCKATN, _DOP_BIT_FPROTENABLED, _DOP_BIT_FLOCKREV)

# --- Dop2003 protection fields ([MS-DOC] Section 2.7.7) ------------------------
# Dop2003 appends 22 bytes to the 594-byte Dop2002. Its first dword holds the
# formatting-restriction ("style lock") bits; the next byte holds the Word 2003+
# statement of the enforced editing restriction.
_DOP2003_FLAGS_OFFSET: Final = 594  # u32: fTreatLockAtnAsReadOnly .. fStyleLockQFSet
_DOP2003_MODE_OFFSET: Final = 598  # u8: fEnforceDocProt (bit 3) and iDocProtCur (bits 4-6)
_DOP2003_LEN: Final = 616  # a Dop at least this long carries the Dop2003 fields
_DOP2003_BIT_FTREATLOCKATNASREADONLY: Final = 0  # A - fLockAtn means read-only, not comments
_DOP2003_BIT_FSTYLELOCKENFORCED: Final = 5  # F - formatting restrictions are enforced
_DOP2003_BIT_FFAKELOCKATN: Final = 6  # G - fLockAtn only stands in for the style lock in older readers
_DOP2003_BIT_FENFORCEDOCPROT: Final = 3  # R - enforce the mode in iDocProtCur
_DOP2003_IDOCPROTCUR_SHIFT: Final = 4
_DOP2003_IDOCPROTCUR_MASK: Final = 0x7
# iDocProtCur values: which editing restriction fEnforceDocProt enforces.
_DOCPROT_REVISIONS: Final = 0
_DOCPROT_COMMENTS: Final = 1
_DOCPROT_FORMS: Final = 2
_DOCPROT_READ_ONLY: Final = 3

# --- SttbfAssoc ([MS-DOC] Section 2.9.276) ------------------------------------
_STTB_EXTEND_MARKER: Final = 0xFFFF  # fExtend: strings are Unicode (UTF-16LE)
_STTB_HEADER_LEN: Final = 6  # fExtend(2) + cData(2) + cbExtra(2)
_ASSOC_WRITE_RESERVATION_INDEX: Final = 0x11  # SttbfAssoc entry holding the modify password

# --- BIFF record types ([MS-XLS] Section 2.3) ---------------------------------
_RT_BOF: Final = 0x0809  # Beginning Of File (must not be encrypted)
_RT_FILEPASS: Final = 0x002F  # FilePass -- selects the open-encryption scheme
_RT_EOF: Final = 0x000A  # closes the substream opened by the matching BOF
_RT_PROTECT: Final = 0x0012  # fLock: the sheet / the workbook structure is protected ([MS-XLS] Section 2.4.207)
_RT_PASSWORD: Final = 0x0013  # 16-bit sheet/workbook protection verifier
_RT_WINPROTECT: Final = 0x0019  # fLockWn: the workbook windows are locked ([MS-XLS] Section 2.4.347)
_RT_FILESHARING: Final = 0x005B  # write-reservation (modify) 16-bit verifier
_RT_OBJPROTECT: Final = 0x0063  # fLockObj: objects on a protected sheet ([MS-XLS] Section 2.4.183)
_RT_WRITEPROTECT: Final = 0x0086  # empty record whose presence marks the file write-protected ([MS-XLS] Section 2.4.350)
_RT_SCENPROTECT: Final = 0x00DD  # fScenProtect: scenarios on a protected sheet ([MS-XLS] Section 2.4.245)
_RT_PROT4REV: Final = 0x01AF  # fRevLock: the shared-workbook revision log may not be removed ([MS-XLS] Section 2.4.205)
_RT_PROT4REVPASS: Final = 0x01BC  # shared-revisions 16-bit verifier
_RT_FEAT: Final = 0x0868  # Feat: one shared-feature instance ([MS-XLS] Section 2.4.111); 0x0867 is FeatHdr
_FRT_HEADER_LEN: Final = 12  # FrtHeader that opens every future record: rt(2) + grbitFrt(2) + reserved(8)
_FEAT_ISF_PROTECTION: Final = 0x0002  # SharedFeatureType ISFPROTECTION: an allow-edit range
_FEAT_CREF_OFFSET: Final = 7  # cref follows isf(2) + reserved1(1) + reserved2(4)
_FEAT_FIXED_LEN: Final = 15  # isf(2) + reserved1(1) + reserved2(4) + cref(2) + cbFeatData(4) + reserved3(2); refs follow
_FEAT_REF8_SIZE: Final = 8  # each Ref8U is rwFirst(2) + rwLast(2) + colFirst(2) + colLast(2)
_FEAT_FSD_SIZE: Final = 4  # FeatProtection.fSD + reserved (u32, [MS-XLS] Section 2.5.124)
_FEAT_WPASSWORD_SIZE: Final = 4  # FeatProtection.wPassword: the 16-bit verifier in a 32-bit field
_RT_BOUNDSHEET8: Final = 0x0085  # sheet directory (lbPlyPos must stay plaintext)
_PROTECTION_RECORDS: Final = frozenset({_RT_PROTECT, _RT_PASSWORD, _RT_WINPROTECT, _RT_FILESHARING, _RT_OBJPROTECT, _RT_WRITEPROTECT, _RT_SCENPROTECT, _RT_PROT4REV, _RT_PROT4REVPASS})

# BOF.vers ([MS-XLS] Section 2.4.21). Only BIFF8 is specified by [MS-XLS]; an Excel
# 5.0/95 ``Book`` stream says 0x0500 and its FilePass has no wEncryptionType word.
_BOF_VERS_BIFF8: Final = 0x0600
_BOF_VERS_BIFF5: Final = 0x0500  # Excel 5.0 and Excel 95 (BIFF5 / BIFF7)
_BOF_MIN_LEN: Final = 4  # vers(2) + dt(2) are all this handler reads
_LEGACY_FILEPASS_LEN: Final = 4  # Excel 5.0/95 FilePass: key(2) + verifier(2)

# BIFF streams other than the workbook that [MS-XLS] Section 2.2.10 encrypts.
_REVISION_STREAM: Final = "Revision Log"  # shared-workbook change log ([MS-XLS] Section 2.1.7.14)
_PIVOT_CACHE_STORAGE: Final = "_SX_DB_CUR"  # one BIFF stream per PivotCache ([MS-XLS] Section 2.1.7.12)
# The RC4 CryptoAPI encrypted summary stream of Word and Excel ([MS-OFFCRYPTO] Section 2.3.5.4).
_ENCRYPTED_SUMMARY: Final = "encryption"

# BOF.dt (docType, [MS-XLS] Section 2.4.21) distinguishes the substream a record
# lives in. A Password record (0x13) in the globals substream is protect-WORKBOOK;
# in a worksheet substream it is protect-SHEET.
_BOF_DT_OFFSET: Final = 2  # dt sits at offset 2 in the BOF body (after vers)
_BOF_DT_GLOBALS: Final = 0x0005  # workbook globals substream
_BOF_DT_WORKSHEET: Final = 0x0010  # worksheet or dialog-sheet substream
_BOUNDSHEET8_PLAINTEXT_PREFIX: Final = 4  # lbPlyPos: first 4 bytes stay in the clear
_XLS_XORKEY_OFFSET: Final = 2  # XorKey u16 offset inside the BIFF8 FilePass body; verificationBytes (u16) follows it
# Records that [MS-XLS] Section 2.4.117 forbids from being obfuscated/encrypted.
_BIFF_UNENCRYPTED: Final = frozenset(
    {_RT_BOF, _RT_FILEPASS, 0x0194, 0x0195, 0x00E1, 0x0196, 0x0138},
)  # BOF, FilePass, UsrExcl, FileLock, InterfaceHdr, RRDInfo, RRDHead

# FilePass wEncryptionType discriminators ([MS-XLS] Section 2.4.117).
_FILEPASS_XOR: Final = 0x0000
_FILEPASS_RC4: Final = 0x0001

# --- PowerPoint record types ([MS-PPT] Section 2.13.24 et al.) -----------------
_RT_USEREDITATOM: Final = 0x0FF5
_RT_PERSISTDIRECTORYATOM: Final = 0x1772
_RT_CRYPTSESSION10CONTAINER: Final = 0x2F14
_PPT_RH_LEN: Final = 8  # RecordHeader length
_USEREDITATOM_ENCRYPTED_LEN: Final = 0x20  # recLen when encryptSessionPersistIdRef is present
_USEREDITATOM_PLAIN_LEN: Final = 0x1C  # recLen once the encryption reference is dropped
_CURRENTUSER_EDIT_OFFSET: Final = 16  # offset of offsetToCurrentEdit in CurrentUserAtom
_CURRENTUSER_HEADER_TOKEN_OFFSET: Final = 12  # offset of headerToken in CurrentUserAtom
_CURRENTUSER_TOKEN_PLAIN: Final = 0xE391C05F  # headerToken value for an unencrypted document
_RT_CSTRING: Final = 0x0FBA  # RecordHeader.recType for a CString atom ([MS-PPT] Section 2.13.24)
_MODIFY_PASSWORD_INSTANCE: Final = 0x003  # ModifyPasswordAtom rh.recInstance ([MS-PPT] Section 2.4.7)
_RT_DOCUMENT: Final = 0x03E8  # DocumentContainer ([MS-PPT] Section 2.4.1)
_RT_LIST: Final = 0x07D0  # DocInfoListContainer ([MS-PPT] Section 2.4.4)
_RT_PROGTAGS: Final = 0x1388  # DocProgTagsContainer ([MS-PPT] Section 2.4.23.1)
_RT_PROGBINARYTAG: Final = 0x138A  # DocProgBinaryTagContainer ([MS-PPT] Section 2.4.23.3)
_RT_BINARYTAGDATABLOB: Final = 0x138B  # second record of a binary tag extension pair
_RT_VBAINFO: Final = 0x03FF  # VBAInfoContainer ([MS-PPT] Section 2.4.10)
_RT_VBAINFOATOM: Final = 0x0400  # VBAInfoAtom ([MS-PPT] Section 2.4.11)
_RT_EXTERNALOLEOBJECTSTG: Final = 0x1011  # VbaProjectStg / ExOleObjStg ([MS-PPT] Section 2.10.40)
_PPT10_TAG_NAME: Final = "___PPT10"  # tagName of the PP10DocBinaryTagExtension ([MS-PPT] Section 2.4.23.6)
_STG_COMPRESSED_INSTANCE: Final = 0x001  # VbaProjectStgCompressedAtom rh.recInstance ([MS-PPT] Section 2.10.42)
_STG_SIZE_FIELD_LEN: Final = 4  # VbaProjectStgCompressedAtom.decompressedSize
_VBAINFOATOM_LEN: Final = 12  # persistIdRef(4) + fHasMacros(4) + version(4)
_USEREDITATOM_BODY_LEN: Final = 0x1C  # the fixed fields that precede encryptSessionPersistIdRef
_USEREDIT_LAST_EDIT_OFFSET: Final = 8  # offsetLastEdit inside the UserEditAtom body; docPersistIdRef follows the two offsets
_USEREDIT_DIRECTORY_OFFSET: Final = 12  # offsetPersistDirectory inside the UserEditAtom body
_USEREDIT_ENCRYPT_REF_OFFSET: Final = 28  # encryptSessionPersistIdRef inside the UserEditAtom body
_PERSIST_ID_MASK: Final = 0xFFFFF  # PersistDirectoryEntry.persistId is the low 20 bits
_PERSIST_COUNT_SHIFT: Final = 20  # PersistDirectoryEntry.cPersist is the high 12 bits
_PERSIST_COUNT_MAX: Final = 0xFFF
_PPT_SECOND_BLOCK_PERSIST_ID: Final = 1  # the persist object whose key is derived from block number 1
# A VBA project storage is deflated inside the stream; refuse to inflate past this size.
_PPT_VBA_MAX_INFLATED: Final = 256 * 1024 * 1024

# --- OfficeArt blip records in the Pictures stream ([MS-ODRAW] Section 2.2.23) ---
_OFFICEART_FBSE: Final = 0xF007  # OfficeArtFBSE: a store entry that may embed a blip
_BLIP_UID_LEN: Final = 16  # rgbUid1 / rgbUid2
_BLIP_METAFILE_HEADER_LEN: Final = 34  # OfficeArtMetafileHeader ([MS-ODRAW] Section 2.2.31)
_BLIP_TAG_LEN: Final = 1  # the tag byte of the bitmap blip records
# recType -> (recInstance with one UID, length of the field that follows the UIDs). A set low
# bit in recInstance (JPEG: either of two bases) means a second UID is present.
_BLIP_LAYOUT: Final[dict[int, tuple[tuple[int, ...], int]]] = {
    0xF01A: ((0x3D4,), _BLIP_METAFILE_HEADER_LEN),  # OfficeArtBlipEMF
    0xF01B: ((0x216,), _BLIP_METAFILE_HEADER_LEN),  # OfficeArtBlipWMF
    0xF01C: ((0x542,), _BLIP_METAFILE_HEADER_LEN),  # OfficeArtBlipPICT
    0xF01D: ((0x46A, 0x6E2), _BLIP_TAG_LEN),  # OfficeArtBlipJPEG (RGB, CMYK)
    0xF02A: ((0x46A, 0x6E2), _BLIP_TAG_LEN),  # OfficeArtBlipJPEG, alternate record type
    0xF01E: ((0x6E0,), _BLIP_TAG_LEN),  # OfficeArtBlipPNG
    0xF01F: ((0x7A8,), _BLIP_TAG_LEN),  # OfficeArtBlipDIB
    0xF029: ((0x6E4,), _BLIP_TAG_LEN),  # OfficeArtBlipTIFF
}

# --- RC4 CryptoAPI encrypted summary stream ([MS-OFFCRYPTO] Section 2.3.5.3 / 2.3.5.4) ---
_SUMMARY_HEADER_LEN: Final = 8  # StreamDescriptorArrayOffset(4) + StreamDescriptorArraySize(4)
_SUMMARY_DESCRIPTOR_FIXED_LEN: Final = 16  # StreamOffset(4) StreamSize(4) Block(2) NameSize(1) flags(1) Reserved2(4)
_SUMMARY_FLAG_STREAM: Final = 0x01  # fStream: the encrypted data is a stream, not a storage

# --- Legacy RC4 scheme version words -------------------------------------------
_RC4_MD5_VERSION: Final = (1, 1)  # (vMajor, vMinor) for RC4+MD5 ([MS-OFFCRYPTO] Section 2.3.6.1)

# --- Small structural widths ---------------------------------------------------
_ENC_VERSION_LEN: Final = 4  # EncryptionVersionInfo: vMajor(u16) + vMinor(u16)
_U16_LEN: Final = 2  # width of a 16-bit field (wEncryptionType, a verifier)
_XOR_FILEPASS_LEN: Final = 6  # wEncryptionType(2) + XorKey(2) + verifier(2)
_XOR_ARRAY_SLOTS: Final = 16  # the obfuscation array is always 16 bytes ([MS-OFFCRYPTO] Section 2.3.7.2)
_RC4_MD5_HEADER_LEN: Final = 48  # salt(16) + encVerifier(16) + encVerifierHash(16)

# --- Hashcat oldoffice version digits ------------------------------------------
# For RC4+MD5 the digit is metadata only (the crypto is identical): office2john
# assigns 0 = Excel, 1 = Word. For RC4-CryptoAPI the digit carries the key size --
# hashcat reads 3 as a 40-bit and 4 as a 128-bit key -- so it comes from
# rc4legacy.rc4_cryptoapi_version_digit(), which has no digit for any other size.
_DIGIT_MD5_XLS: Final = 0
_DIGIT_MD5_DOC: Final = 1
_DIGIT_CAPI_40: Final = 3
_KEY_BITS_STEP: Final = 8  # CryptoAPI RC4 key sizes run from 40 to 128 bits in steps of 8
_KEY_BITS_40: Final = 40
_KEY_BITS_128: Final = 128
_KEY_BITS_256: Final = 256
# Above this KDF work factor, read-only triage skips the default-password probe.
# Office's own default-encrypted files use spinCount 100000, so a far higher count
# is either hostile or not a default-encryption case worth probing during `opt info`.
_MAX_DEFAULT_PROBE_SPIN: Final = 1_000_000

# In-place RC4 re-key block sizes differ per app: 512 for Word streams, 1024 for
# the Excel Workbook stream (empirically pinned against msoffcrypto-tool).
_DOC_BLOCK_SIZE: Final = 512
_XLS_BLOCK_SIZE: Final = 1024
# office2john reads a 32-byte "second block" for 40-bit CryptoAPI (the -m 9800
# meet-in-the-middle field); the source offset is app-specific.
_SECOND_BLOCK_LEN: Final = 32
_DOC_SECOND_BLOCK_OFFSET: Final = 512
_XLS_SECOND_BLOCK_OFFSET: Final = 1024

# Exceptions raised by olefile / struct while parsing hostile input. Caught
# everywhere detection must degrade rather than crash.
_PARSE_ERRORS: Final = (OSError, ValueError, struct.error, KeyError, IndexError)


class _LegacyApp:
    """Legacy binary applications, keyed by their signature stream or directory."""

    DOC: Final = "doc"
    XLS: Final = "xls"
    PPT: Final = "ppt"
    MPP: Final = "mpp"


# MPP version-specific OLE directory names (MPXJ MPP9Reader/MPP12Reader/MPP14Reader).
_MPP_DIRECTORIES: Final[dict[str, str]] = {
    "   19": "mpp9",
    "   112": "mpp12",
    "   114": "mpp14",
}


@dataclass(frozen=True)
class _Rc4Open:
    """A parsed legacy RC4 document-open descriptor (both MD5 and CryptoAPI).

    Bundled so the extractor/gate/decrypt helpers take a single value instead of
    six positional arguments. ``digit`` is the ``$oldoffice$`` version digit, or
    ``None`` for a CryptoAPI key size hashcat cannot express (anything but 40 and
    128 bits). ``second_block`` is the optional sixth token of a 40-bit CryptoAPI
    line: 32 ciphertext bytes that hashcat decrypts with the block-1 key and
    accepts only when at least ten of them come out as zero. It is empty unless the
    caller knows that plaintext is zero-rich; a caller that cannot know must leave
    it empty, or the correct password is rejected.
    """

    scheme: Rc4Scheme
    salt: bytes
    key_bits: int
    enc_verifier: bytes
    enc_verifier_hash: bytes
    digit: int | None
    second_block: bytes = b""

    @property
    def is_md5(self) -> bool:
        """Whether this is the Office 97/2000 RC4+MD5 scheme (always 40-bit)."""
        return self.scheme is Rc4Scheme.MD5

    @property
    def is_forty_bit(self) -> bool:
        """Whether the effective RC4 key is 40 bits (the KEYSPACE shortcut applies)."""
        return self.is_md5 or self.key_bits == _KEY_BITS_40

    def hash_line(self) -> str:
        """Format the line to hand out for this descriptor.

        That is the ``$oldoffice$`` line hashcat 9700/9800 consumes, or -- for a
        CryptoAPI key size without a hashcat mode -- the self-describing
        ``$office-open$`` line, which names the key size.
        """
        if self.digit is None:
            return rc4legacy.unified_rc4_office_line(self.scheme, self.salt, self.key_bits, self.enc_verifier, self.enc_verifier_hash)
        if self.is_md5:
            return rc4legacy.rc4_md5_hash_line(self.digit, self.salt, self.enc_verifier, self.enc_verifier_hash)
        base = rc4legacy.rc4_cryptoapi_hash_line(self.digit, self.key_bits, self.salt, self.enc_verifier, self.enc_verifier_hash)
        # hashcat 9800's "alternative format" (module_09800.c) accepts the six-token line.
        return f"{base}*{self.second_block.hex()}" if self.second_block else base

    @property
    def hash_scheme(self) -> HashScheme:
        """The :class:`HashScheme` (9700 for MD5, 9800 for CryptoAPI-SHA1)."""
        return HashScheme.OLDOFFICE_RC4_MD5 if self.is_md5 else HashScheme.OLDOFFICE_RC4_SHA1

    @property
    def hashcat_mode(self) -> int | None:
        """The hashcat ``-m`` mode for this scheme, or ``None`` when no mode handles the key size."""
        if self.digit is None:
            return None
        return 9700 if self.is_md5 else 9800

    def verify(self, password: str) -> bool:
        """Return whether ``password`` opens the document."""
        if self.is_md5:
            return rc4legacy.rc4_md5_verify(password, self.salt, self.enc_verifier, self.enc_verifier_hash)
        return rc4legacy.rc4_cryptoapi_verify(password, self.salt, self.key_bits, self.enc_verifier, self.enc_verifier_hash)


# --- Low-level OLE / binary helpers --------------------------------------------


def _stream_names(ole: olefile.OleFileIO) -> set[str]:
    """Return the set of root-level stream/storage names in ``ole``."""
    names: set[str] = set()
    for entry in ole.listdir(streams=True, storages=True):
        if entry:
            names.add(entry[0])
    if logger.isEnabledFor(logging.DEBUG):
        logger.debug("streams: %s", ", ".join(sorted(names)))
    return names


def _resolve_stream(ole: olefile.OleFileIO, parts: list[str]) -> list[str] | None:
    """Return the actual stream path matching ``parts`` case-insensitively, or ``None``.

    A few non-Microsoft producers write the wrapper streams uppercase
    (``ENCRYPTIONINFO``), which a case-sensitive lookup would miss and mis-report as
    unencrypted.
    """
    if ole.exists("/".join(parts)):
        return parts
    target = [part.lower() for part in parts]
    for entry in ole.listdir(streams=True, storages=True):
        if [part.lower() for part in entry] == target:
            return [str(p) for p in entry]
    return None


def _has_stream(names: set[str], target: str) -> bool:
    """Case-insensitive membership test for a root-level stream name."""
    lowered = target.lower()
    return any(name.lower() == lowered for name in names)


def _read_stream(ole: olefile.OleFileIO, path: str | list[str]) -> bytes | None:
    """Read a whole stream by path (case-insensitive leaf), or ``None`` if absent."""
    parts = [path] if isinstance(path, str) else path
    actual = _resolve_stream(ole, parts)
    if actual is None:
        return None
    try:
        with ole.openstream(actual) as stream:
            return cast("bytes", stream.read())
    except _PARSE_ERRORS:
        return None


def _classify_legacy(names: set[str]) -> str | None:
    """Identify the legacy application from the root stream names (case-insensitive)."""
    if _has_stream(names, _WORD_DOCUMENT):
        logger.debug("legacy app: doc")
        return _LegacyApp.DOC
    if any(_has_stream(names, wb) for wb in _WORKBOOK_STREAMS):
        logger.debug("legacy app: xls")
        return _LegacyApp.XLS
    if _has_stream(names, _PPT_DOCUMENT):
        logger.debug("legacy app: ppt")
        return _LegacyApp.PPT
    for mpp_dir, mpp_ver in _MPP_DIRECTORIES.items():
        if _has_stream(names, mpp_dir):
            logger.debug("legacy app: mpp (%s)", mpp_ver)
            return _LegacyApp.MPP
    logger.debug("legacy app: unrecognised")
    return None


def _bit(value: int, index: int) -> int:
    """Extract a single bit from ``value``."""
    return (value >> index) & 1


# --- Strict stream access for the Word / Excel paths ---------------------------


def _read_stream_strict(ole: olefile.OleFileIO, path: str | list[str]) -> bytes | None:
    """Read a whole stream, or return ``None`` only when the stream does not exist.

    A stream that is listed but cannot be read in full means the container is
    damaged, so that raises :class:`UnreadableFileError`. ``olefile`` hands back a
    short buffer without complaint when a sector chain ends before the size the
    directory entry declares, hence the explicit length check.
    """
    parts = [path] if isinstance(path, str) else path
    actual = _resolve_stream(ole, parts)
    if actual is None:
        return None
    label = "/".join(actual)
    try:
        declared = int(ole.get_size(actual))
        with ole.openstream(actual) as stream:
            data = cast("bytes", stream.read())
    except _PARSE_ERRORS as exc:
        msg = f"stream {label!r} cannot be read: {exc}"
        raise UnreadableFileError(msg) from exc
    if len(data) != declared:
        msg = f"stream {label!r} is truncated: {len(data)} of {declared} bytes are present"
        raise UnreadableFileError(msg)
    return data


def _require_stream(ole: olefile.OleFileIO, path: str | list[str]) -> bytes:
    """Read a stream the format requires; a missing one makes the file unreadable."""
    data = _read_stream_strict(ole, path)
    if data is None:
        label = path if isinstance(path, str) else "/".join(path)
        msg = f"required stream {label!r} is missing"
        raise UnreadableFileError(msg)
    return data


# --- FIB (Word) parsing ([MS-DOC] Section 2.5.1) -------------------------------


@dataclass(frozen=True)
class _FibInfo:
    """The FibBase fields that drive Word gate detection ([MS-DOC] Section 2.5.2).

    ``word6`` marks a Word 6.0/95 FIB. Its flag word and ``lKey`` are read from the
    same offsets, but the document is a single stream (no Table stream) in a layout
    [MS-DOC] does not specify.
    """

    f_encrypted: int
    f_obfuscation: int
    f_which_tbl_stm: int
    f_read_only: int
    f_write_reservation: int
    l_key: int
    word6: bool = False

    @property
    def table_stream(self) -> str:
        """The Table stream that carries the encryption header / Dop / Sttbf."""
        return "1Table" if self.f_which_tbl_stm else "0Table"


def _parse_fib(word_document: bytes) -> _FibInfo | None:
    """Parse FibBase from the head of the ``WordDocument`` stream.

    Returns ``None`` when the stream is shorter than the clear FIB prefix or does
    not open with a Word 97+ or Word 6.0/95 ``wIdent``.
    """
    if len(word_document) < _FIB_LEN:
        return None
    w_ident = struct.unpack_from("<H", word_document, 0)[0]
    if w_ident not in (_FIB_WIDENT, _FIB_WIDENT_WORD6):
        return None
    flags = struct.unpack_from("<H", word_document, _FIB_FLAGS_OFFSET)[0]
    l_key = struct.unpack_from("<I", word_document, _FIB_IKEY_OFFSET)[0]
    return _FibInfo(
        f_encrypted=_bit(flags, _FIB_BIT_FENCRYPTED),
        f_obfuscation=_bit(flags, _FIB_BIT_FOBFUSCATION),
        f_which_tbl_stm=_bit(flags, _FIB_BIT_FWHICHTBLSTM),
        f_read_only=_bit(flags, _FIB_BIT_FREADONLY),
        f_write_reservation=_bit(flags, _FIB_BIT_FWRITERESERVATION),
        l_key=l_key,
        word6=w_ident == _FIB_WIDENT_WORD6,
    )


def _require_fib(ole: olefile.OleFileIO) -> tuple[bytes, _FibInfo]:
    """Read the ``WordDocument`` stream and its FIB, or raise :class:`UnreadableFileError`."""
    word_document = _require_stream(ole, _WORD_DOCUMENT)
    fib = _parse_fib(word_document)
    if fib is None:
        w_ident = struct.unpack_from("<H", word_document, 0)[0] if len(word_document) >= _U16_LEN else 0
        msg = f"WordDocument stream ({len(word_document)} bytes, wIdent 0x{w_ident:04X}) does not hold a Word 97+ or Word 6.0/95 FIB"
        raise UnreadableFileError(msg)
    return word_document, fib


def _rc4_open_from_versioned(blob: bytes, md5_digit: int, second_block: bytes) -> _Rc4Open | None:
    """Build an :class:`_Rc4Open` from a stream that starts with the version words.

    Both the Word Table stream and the PowerPoint CryptSession10 payload begin
    with ``EncryptionVersionInfo`` (vMajor, vMinor) followed by either the RC4+MD5
    verifier or the RC4-CryptoAPI header.
    """
    if len(blob) < _ENC_VERSION_LEN:
        return None
    v_major, v_minor = struct.unpack_from("<HH", blob, 0)
    if (v_major, v_minor) == _RC4_MD5_VERSION:
        # RC4+MD5: salt(16) || encVerifier(16) || encVerifierHash(16) right after the words.
        if len(blob) < _ENC_VERSION_LEN + _RC4_MD5_HEADER_LEN:
            return None
        return _Rc4Open(
            scheme=Rc4Scheme.MD5,
            salt=blob[4:20],
            key_bits=_KEY_BITS_128,
            enc_verifier=blob[20:36],
            enc_verifier_hash=blob[36:52],
            digit=md5_digit,
        )
    return _rc4_open_from_cryptoapi(blob, second_block)


def _rc4_open_from_cryptoapi(blob: bytes, second_block: bytes) -> _Rc4Open | None:
    """Build an :class:`_Rc4Open` from an RC4-CryptoAPI header blob.

    The blob starts at ``EncryptionVersionInfo``; the provided crypto parser owns
    the field layout ([MS-OFFCRYPTO] Section 2.3.5.1). A ``keySize`` of 0 means
    40-bit per the spec. Returns ``None`` when the header cannot be parsed or
    declares a key size outside the 40..128-bit, 8-bit-step range the spec allows.
    """
    try:
        info = rc4legacy.parse_rc4_cryptoapi_header(blob)
    except (ValueError, struct.error):
        return None
    key_bits = cast("int", info["key_size"]) or _KEY_BITS_40
    if not _KEY_BITS_40 <= key_bits <= _KEY_BITS_128 or key_bits % _KEY_BITS_STEP:
        return None
    # Only 40 and 128 bits have a $oldoffice$ digit; 48, 56, ... have no hashcat mode.
    digit = rc4legacy.rc4_cryptoapi_version_digit(key_bits)
    return _Rc4Open(
        scheme=Rc4Scheme.CRYPTOAPI,
        salt=cast("bytes", info["salt"]),
        key_bits=key_bits,
        enc_verifier=cast("bytes", info["encrypted_verifier"]),
        enc_verifier_hash=cast("bytes", info["encrypted_verifier_hash"]),
        digit=digit,
        second_block=second_block if digit == _DIGIT_CAPI_40 else b"",
    )


def _doc_open(ole: olefile.OleFileIO, fib: _FibInfo) -> _Rc4Open | None:
    """Extract the Word document-open RC4 descriptor from the Table stream.

    Returns ``None`` for an unencrypted document, for XOR obfuscation and for Word
    6.0/95 (which predates RC4). No second-block token is attached: nothing in the
    file says what plaintext lies at Table-stream offset 512, so the sixth token
    could make hashcat reject the correct password.

    Raises:
        UnreadableFileError: If the document says it is RC4-encrypted but its Table
            stream is missing or does not start with a readable encryption header.

    """
    if not fib.f_encrypted or fib.f_obfuscation or fib.word6:
        return None
    table = _require_stream(ole, fib.table_stream)
    open_info = _rc4_open_from_versioned(table, _DIGIT_MD5_DOC, b"")
    if open_info is None:
        msg = f"the {fib.table_stream} stream of this encrypted document does not start with a readable RC4 encryption header"
        raise UnreadableFileError(msg)
    return open_info


# --- Word Table-stream structures ([MS-DOC] Section 2.5.6 / 2.7.2 / 2.9.276) ---


def _fclcb_pair(word_document: bytes, index: int) -> tuple[int, int] | None:
    """Return the ``(fc, lcb)`` pair at ``index`` of FibRgFcLcb97 ([MS-DOC] Section 2.5.6).

    The blob's position is not fixed: it follows the FibBase, the variable ``FibRgW``
    (``csw`` u16 values) and ``FibRgLw`` (``cslw`` u32 values), each length prefixed. We
    read ``csw``/``cslw``/``cbRgFcLcb`` from the FIB rather than assuming Word-97 sizes,
    so the same code locates ``fcDop`` (index 31) and ``fcSttbfAssoc`` (index 32) in any
    nFib. Returns ``None`` when the stream is too short or the index is out of range.
    """
    csw_offset = _FIB_BASE_LEN
    if len(word_document) < csw_offset + _U16_LEN:
        return None
    csw = struct.unpack_from("<H", word_document, csw_offset)[0]
    cslw_offset = csw_offset + _U16_LEN + csw * _U16_LEN
    if len(word_document) < cslw_offset + _U16_LEN:
        return None
    cslw = struct.unpack_from("<H", word_document, cslw_offset)[0]
    cbrgfclcb_offset = cslw_offset + _U16_LEN + cslw * 4
    if len(word_document) < cbrgfclcb_offset + _U16_LEN:
        return None
    cb_rg_fc_lcb = struct.unpack_from("<H", word_document, cbrgfclcb_offset)[0]
    blob = cbrgfclcb_offset + _U16_LEN
    if index >= cb_rg_fc_lcb:
        return None
    pair = blob + index * _FCLCB_PAIR_LEN
    if len(word_document) < pair + _FCLCB_PAIR_LEN:
        return None
    fc, lcb = struct.unpack_from("<II", word_document, pair)
    return int(fc), int(lcb)


def _word6_fclcb_pair(word_document: bytes, index: int) -> tuple[int, int] | None:
    """Return the ``(fc, lcb)`` pair at ``index`` of a Word 6.0/95 FIB, or ``None`` if out of range.

    Word 6.0/95 stores its pairs at a fixed offset, in the order FibRgFcLcb97 later
    kept, and the offsets point into the ``WordDocument`` stream itself.
    """
    pair = _FIB_WORD6_FCLCB_OFFSET + index * _FCLCB_PAIR_LEN
    if len(word_document) < pair + _FCLCB_PAIR_LEN:
        return None
    fc, lcb = struct.unpack_from("<II", word_document, pair)
    return int(fc), int(lcb)


@dataclass(frozen=True)
class _DopProtection:
    """The restrict-editing state read from the ``Dop`` ([MS-DOC] Section 2.7.2 / 2.7.7).

    ``flags2`` is the DopBase dword holding fLockAtn, fProtEnabled and fLockRev.
    ``style_flags`` and ``mode`` are the two Dop2003 fields that carry formatting
    restrictions and the Word 2003+ enforcement state; both are ``None`` when the
    Dop is older than Dop2003. ``table_offset`` is where the Dop starts in the
    stream that holds it.
    """

    l_key_prot_doc: int
    flags2: int
    table_offset: int
    style_flags: int | None = None
    mode: int | None = None

    def _style_bit(self, bit: int) -> bool:
        """Whether Dop2003 flag ``bit`` is set (false when there is no Dop2003)."""
        return self.style_flags is not None and bool(_bit(self.style_flags, bit))

    @property
    def enforced_mode(self) -> int | None:
        """``iDocProtCur`` when ``fEnforceDocProt`` is set, else ``None``."""
        if self.mode is None or not _bit(self.mode, _DOP2003_BIT_FENFORCEDOCPROT):
            return None
        return (self.mode >> _DOP2003_IDOCPROTCUR_SHIFT) & _DOP2003_IDOCPROTCUR_MASK

    @property
    def style_lock_enforced(self) -> bool:
        """Whether formatting restrictions are enforced (``Dop2003.fStyleLockEnforced``)."""
        return self._style_bit(_DOP2003_BIT_FSTYLELOCKENFORCED)

    def _annotation_lock(self) -> str | None:
        """Name the restriction ``fLockAtn`` / ``iDocProtCur`` 1 or 3 enforce, if any."""
        mode = self.enforced_mode
        # With fFakeLockAtn, fLockAtn only makes pre-2003 readers honour a style lock.
        stands_in_for_style_lock = self._style_bit(_DOP2003_BIT_FFAKELOCKATN) and self.style_lock_enforced
        locked = bool(_bit(self.flags2, _DOP_BIT_FLOCKATN)) and not stands_in_for_style_lock
        if not locked and mode not in (_DOCPROT_COMMENTS, _DOCPROT_READ_ONLY):
            return None
        read_only = mode == _DOCPROT_READ_ONLY or (mode is None and self._style_bit(_DOP2003_BIT_FTREATLOCKATNASREADONLY))
        return "read-only" if read_only else "comments only"

    @property
    def restrictions(self) -> list[str]:
        """The restrictions that are enforced, in words; empty for an unprotected document.

        A stored ``lKeyProtDoc`` alone restricts nothing: it only names the password
        that lifts a restriction the flags enforce, and documents exist that carry
        a verifier while no flag is set.
        """
        mode = self.enforced_mode
        found: list[str] = []
        if _bit(self.flags2, _DOP_BIT_FPROTENABLED) or mode == _DOCPROT_FORMS:
            found.append("filling in forms only")
        if _bit(self.flags2, _DOP_BIT_FLOCKREV) or mode == _DOCPROT_REVISIONS:
            found.append("tracked changes only")
        annotation = self._annotation_lock()
        if annotation is not None:
            found.append(annotation)
        if self.style_lock_enforced:
            found.append("formatting restrictions")
        return found

    @property
    def protected(self) -> bool:
        """Whether any editing or formatting restriction is enforced."""
        return bool(self.restrictions)


def _dop_protection_at(stream: bytes, fc_dop: int, lcb_dop: int) -> _DopProtection | None:
    """Read the protection fields of the ``Dop`` at ``stream[fc_dop : fc_dop + lcb_dop]``.

    Returns ``None`` when the Dop is shorter than DopBase or does not fit the stream.
    """
    if lcb_dop < _DOP_BASE_LEN or fc_dop + lcb_dop > len(stream):
        return None
    flags2 = struct.unpack_from("<I", stream, fc_dop + _DOP_FLAGS2_OFFSET)[0]
    l_key = struct.unpack_from("<I", stream, fc_dop + _DOP_LKEYPROTDOC_OFFSET)[0]
    if lcb_dop < _DOP2003_LEN:
        return _DopProtection(l_key_prot_doc=l_key, flags2=flags2, table_offset=fc_dop)
    style_flags = struct.unpack_from("<I", stream, fc_dop + _DOP2003_FLAGS_OFFSET)[0]
    return _DopProtection(l_key_prot_doc=l_key, flags2=flags2, table_offset=fc_dop, style_flags=style_flags, mode=stream[fc_dop + _DOP2003_MODE_OFFSET])


def _parse_dop_protection(word_document: bytes, table: bytes) -> _DopProtection | None:
    """Read the restrict-editing state of a Word 97+ document from the Table-stream ``Dop``."""
    located = _fclcb_pair(word_document, _FCLCB_INDEX_DOP)
    if located is None:
        return None
    return _dop_protection_at(table, *located)


def _require_dop(word_document: bytes, table: bytes) -> _DopProtection:
    """Locate and read the ``Dop`` of a Word 97+ document, or raise :class:`UnreadableFileError`."""
    dop = _parse_dop_protection(word_document, table)
    if dop is None:
        msg = "the document properties (Dop) cannot be located through FibRgFcLcb97.fcDop / lcbDop"
        raise UnreadableFileError(msg)
    return dop


def _strip_dop_protection(table: bytes, dop: _DopProtection) -> bytes:
    """Return a copy of the stream holding the ``Dop`` with every restriction switched off.

    Zeroes all four bytes of ``lKeyProtDoc``, clears fLockAtn / fProtEnabled / fLockRev
    and, in a Dop2003, clears fStyleLockEnforced, fFakeLockAtn and fEnforceDocProt.
    fRevMarking is left alone: it is the change-tracking switch, not a restriction.
    The fields that only select what a restriction would cover (fStyleLock,
    fTreatLockAtnAsReadOnly, iDocProtCur) are kept too; on their own they enforce
    nothing.
    """
    data = bytearray(table)
    struct.pack_into("<I", data, dop.table_offset + _DOP_LKEYPROTDOC_OFFSET, 0)
    flags2 = dop.flags2
    for bit in _DOP_PROTECTION_BITS:
        flags2 &= ~(1 << bit)
    struct.pack_into("<I", data, dop.table_offset + _DOP_FLAGS2_OFFSET, flags2)
    if dop.style_flags is not None and dop.mode is not None:
        style_flags = dop.style_flags & ~(1 << _DOP2003_BIT_FSTYLELOCKENFORCED) & ~(1 << _DOP2003_BIT_FFAKELOCKATN)
        struct.pack_into("<I", data, dop.table_offset + _DOP2003_FLAGS_OFFSET, style_flags)
        data[dop.table_offset + _DOP2003_MODE_OFFSET] = dop.mode & ~(1 << _DOP2003_BIT_FENFORCEDOCPROT)
    return bytes(data)


def _doc_restrict_gate(dop: _DopProtection, *, word6: bool = False) -> Gate:
    """Build the restrict-editing gate for an enforced ``Dop`` protection."""
    what = ", ".join(dop.restrictions)
    verifier = f"lKeyProtDoc=0x{dop.l_key_prot_doc:08x} (32-bit password verifier)" if dop.l_key_prot_doc else "no password (lKeyProtDoc=0)"
    if word6:
        return Gate(gate=GateType.RESTRICT_EDIT, recovery=RecoveryClass.STRIP, where="WordDocument stream Dop (Word 6.0/95 DopBase)", note=f"{what}; {verifier} -- {_WORD6_REPORT_ONLY}")
    note = f"{what}; {verifier} -- clear the lock flags and the verifier (the body is never encrypted)"
    return Gate(gate=GateType.RESTRICT_EDIT, recovery=RecoveryClass.STRIP, where="Table stream Dop: DopBase.lKeyProtDoc + fLockAtn/fProtEnabled/fLockRev, Dop2003 enforcement bits", note=note)


_WORD6_REPORT_ONLY: Final = "Word 6.0/95 document: this protection is reported but removing it is not handled"
_WORD6_ENCRYPTED: Final = "Word 6.0/95 XOR obfuscation is not handled: the document cannot be decoded"
_DOC_OPEN_PROTECTED: Final = "the document has a password to open (encryption or XOR obfuscation), which bypass cannot remove -- decrypt it with the password first"


def _doc_obfuscation_gate(fib: _FibInfo) -> Gate | None:
    """Build the Open gate of a Word document that is encrypted but not with RC4, or ``None``."""
    if not fib.f_encrypted:
        return None
    if fib.word6:
        note = f"encrypted in a format this toolkit does not handle: Word 6.0/95 XOR obfuscation (lKey=0x{fib.l_key:08x})"
        return Gate(gate=GateType.OPEN, recovery=RecoveryClass.CRACK, where="WordDocument FibBase (Word 6.0/95, fEncrypted=1)", note=note)
    if fib.f_obfuscation:
        return Gate(gate=GateType.OPEN, recovery=RecoveryClass.DECODE, where="WordDocument FibBase (fObfuscation=1); lKey verifier", note="keyless XOR scramble -- rebuild the array, or COLLIDE the 32-bit verifier")
    return None


def _word6_protection_gates(word_document: bytes, fib: _FibInfo) -> list[Gate]:
    """Report the protection of an unencrypted Word 6.0/95 document.

    The FibBase flag word and the Dop -- a bare 84-byte DopBase inside the
    ``WordDocument`` stream -- use the bit positions Word 97 kept, so the state can
    be read. Nothing else about this layout is handled.

    Raises:
        UnreadableFileError: If the Dop cannot be located through the FIB.

    """
    gates: list[Gate] = []
    if fib.f_write_reservation:
        gates.append(Gate(gate=GateType.MODIFY, recovery=RecoveryClass.STRIP, where="WordDocument FibBase.fWriteReservation (Word 6.0/95)", note=f"write-reservation password set -- {_WORD6_REPORT_ONLY}"))
    located = _word6_fclcb_pair(word_document, _FCLCB_INDEX_DOP)
    dop = None if located is None else _dop_protection_at(word_document, *located)
    if dop is None:
        msg = "the document properties (Dop) of this Word 6.0/95 document cannot be located through the FIB"
        raise UnreadableFileError(msg)
    if dop.protected:
        gates.append(_doc_restrict_gate(dop, word6=True))
    return gates


def _doc_xor_match(password: str, l_key: int) -> bytes | None:
    """Return the single-byte form of ``password`` whose Method 2 verifier equals ``lKey``.

    [MS-OFFCRYPTO] Section 2.3.7.4 makes a reader try both the low-byte reduction
    and the ANSI code-page conversion, each truncated to 15 bytes, and accept the
    password when either matches. Returns ``None`` when none does.
    """
    for candidate in xor.word_password_candidates(password):
        if xor.password_verifier_method2(candidate) == l_key:
            return candidate
    return None


def _sttbf_assoc_string(word_document: bytes, table: bytes, index: int) -> str | None:
    """Return one SttbfAssoc string ([MS-DOC] Section 2.9.276), decoded from UTF-16LE.

    SttbfAssoc is an extended (Unicode) STTB with ``fExtend=0xFFFF`` and ``cbExtra=0``.
    Entry ``0x11`` holds the write-reservation ("password to modify") string in clear.
    Returns ``None`` when the table cannot be located or ``index`` is out of range.
    """
    located = _fclcb_pair(word_document, _FCLCB_INDEX_STTBF_ASSOC)
    if located is None:
        return None
    fc, lcb = located
    if lcb < _STTB_HEADER_LEN or fc + lcb > len(table):
        return None
    blob = table[fc : fc + lcb]
    if struct.unpack_from("<H", blob, 0)[0] != _STTB_EXTEND_MARKER:
        return None  # only the Unicode SttbfAssoc form is defined
    return _sttb_entry(blob, struct.unpack_from("<H", blob, 2)[0], index)


def _sttb_entry(blob: bytes, count: int, index: int) -> str | None:
    """Walk an extended (Unicode) STTB body and return entry ``index`` as text."""
    if index >= count:
        return None
    pos = _STTB_HEADER_LEN
    for i in range(count):
        if pos + _U16_LEN > len(blob):
            return None
        cch = struct.unpack_from("<H", blob, pos)[0]
        pos += _U16_LEN
        string_bytes = blob[pos : pos + cch * 2]
        pos += cch * 2
        if i == index:
            return string_bytes.decode("utf-16-le", errors="replace")
    return None


# --- BIFF (Excel) parsing ([MS-XLS] Section 2.1.7) -----------------------------


def _iter_biff(data: bytes) -> list[tuple[int, int, int]]:
    """Return ``(record_type, data_offset, size)`` for every BIFF record in ``data``.

    Fewer than four trailing bytes are stream padding and are ignored.

    Raises:
        UnreadableFileError: If a record declares more bytes than the stream still
            holds, which means the stream is truncated or damaged.

    """
    records: list[tuple[int, int, int]] = []
    pos = 0
    length = len(data)
    while pos + 4 <= length:
        rt, size = struct.unpack_from("<HH", data, pos)
        body = pos + 4
        if body + size > length:
            msg = f"BIFF record 0x{rt:04X} at offset {pos} declares {size} bytes but only {length - body} remain in the stream"
            raise UnreadableFileError(msg)
        records.append((rt, body, size))
        pos = body + size
    return records


def _find_filepass(data: bytes) -> tuple[int, int] | None:
    """Return ``(data_offset, size)`` of the FilePass record, or ``None``."""
    for rt, offset, size in _iter_biff(data):
        if rt == _RT_FILEPASS:
            return offset, size
    return None


def _biff_version(workbook: bytes) -> int:
    """Return ``BOF.vers`` of the record that opens the stream ([MS-XLS] Section 2.4.21).

    Raises:
        UnreadableFileError: If the stream does not start with a BOF record.

    """
    if len(workbook) >= 4 + _BOF_MIN_LEN:
        rt, size = struct.unpack_from("<HH", workbook, 0)
        if rt == _RT_BOF and size >= _BOF_MIN_LEN:
            return int(struct.unpack_from("<H", workbook, 4)[0])
    msg = "the workbook stream does not start with a BOF record"
    raise UnreadableFileError(msg)


@dataclass(frozen=True)
class _FilePass:
    """A decoded FilePass record ([MS-XLS] Section 2.4.117).

    ``open_info`` is set for RC4; otherwise the record is XOR obfuscation and
    ``key`` / ``verifier`` are its two words. ``pre_biff8`` marks the Excel 5.0/95
    form of the record, which has no ``wEncryptionType`` word. [MS-XLS] does not
    specify that format and this handler does not decode it.
    """

    key: int = 0
    verifier: int = 0
    open_info: _Rc4Open | None = None
    pre_biff8: bool = False


def _biff8_filepass(body: bytes) -> _FilePass:
    """Decode a BIFF8 FilePass body: ``wEncryptionType`` then XORObfuscation or an RC4 header."""
    kind = struct.unpack_from("<H", body, 0)[0] if len(body) >= _U16_LEN else None
    if kind == _FILEPASS_XOR and len(body) >= _XOR_FILEPASS_LEN:
        key, verifier = struct.unpack_from("<HH", body, _XLS_XORKEY_OFFSET)
        return _FilePass(key=int(key), verifier=int(verifier))
    if kind == _FILEPASS_RC4:
        # No second-block token: nothing in the file says what plaintext lies at
        # Workbook offset 1024, and a FORMAT or FONT record there (number-format
        # text, no zero bytes) makes hashcat reject the correct password.
        open_info = _rc4_open_from_versioned(body[_U16_LEN:], _DIGIT_MD5_XLS, b"")
        if open_info is not None:
            return _FilePass(open_info=open_info)
    msg = f"the FilePass record ({len(body)} bytes) does not hold a readable XOR or RC4 encryption header"
    raise UnreadableFileError(msg)


def _xls_filepass(workbook: bytes) -> _FilePass | None:
    """Decode the workbook's FilePass record, or return ``None`` when there is none.

    The record layout depends on the BIFF version in the opening BOF: BIFF8 starts
    with ``wEncryptionType``; Excel 5.0/95 stores just the XOR key and verifier.

    Raises:
        UnreadableFileError: If the stream or the FilePass record cannot be parsed.

    """
    located = _find_filepass(workbook)
    if located is None:
        return None
    offset, size = located
    body = workbook[offset : offset + size]
    version = _biff_version(workbook)
    if version == _BOF_VERS_BIFF8:
        return _biff8_filepass(body)
    if version != _BOF_VERS_BIFF5 or size < _LEGACY_FILEPASS_LEN:
        msg = f"the FilePass record ({size} bytes) of a stream with BOF.vers 0x{version:04X} is in no known layout"
        raise UnreadableFileError(msg)
    key, verifier = struct.unpack_from("<HH", body, 0)
    return _FilePass(key=int(key), verifier=int(verifier), pre_biff8=True)


def _xls_open(workbook: bytes) -> _Rc4Open | None:
    """Extract the Excel RC4 document-open descriptor from the Workbook stream.

    Returns ``None`` for XOR obfuscation (keyless) and for unencrypted workbooks;
    those are surfaced separately by the gate enumerator.
    """
    filepass = _xls_filepass(workbook)
    return None if filepass is None else filepass.open_info


def _require_workbook(ole: olefile.OleFileIO) -> tuple[str, bytes]:
    """Read the ``Workbook`` (BIFF8) or ``Book`` (Excel 5.0/95) stream, with its actual name.

    Raises:
        UnreadableFileError: If neither stream exists or the one present cannot be read.

    """
    for name in _WORKBOOK_STREAMS:
        actual = _resolve_stream(ole, [name])
        if actual is not None:
            return actual[0], _require_stream(ole, actual)
    msg = "neither a Workbook nor a Book stream is present"
    raise UnreadableFileError(msg)


def _xls_encrypted_stream_paths(ole: olefile.OleFileIO, workbook_name: str) -> list[list[str]]:
    """Paths of every BIFF stream that [MS-XLS] Section 2.2.10 obfuscates or encrypts.

    That is the workbook stream, the shared-workbook ``Revision Log`` and each
    PivotCache stream inside the ``_SX_DB_CUR`` storage. All of them consist of BIFF
    records and follow the same rules: record headers and the exempt records stay
    in the clear and the RC4 block counter restarts at zero in every stream.
    """
    paths = [[workbook_name]]
    for entry in ole.listdir(streams=True, storages=False):
        lowered = [str(part).lower() for part in entry]
        if lowered == [_REVISION_STREAM.lower()] or (len(lowered) > 1 and lowered[:-1] == [_PIVOT_CACHE_STORAGE.lower()]):
            paths.append([str(part) for part in entry])
    return paths


@dataclass(frozen=True)
class _BiffCipher:
    """What it takes to read the encrypted BIFF streams of one workbook.

    Either an RC4 descriptor together with a password that verified against it, or
    the 16-byte XOR obfuscation array.
    """

    xor_array: bytes = b""
    password: str = ""
    open_info: _Rc4Open | None = None

    def decode(self, stream: bytes) -> bytes:
        """Return one BIFF stream in plaintext, with any FilePass record blanked."""
        if self.open_info is not None:
            return _decrypt_xls_workbook(self.password, self.open_info, stream)
        return _decode_xls_xor(stream, self.xor_array)


def _decode_xls_streams(ole: olefile.OleFileIO, workbook_name: str, cipher: _BiffCipher) -> dict[str, bytes]:
    """Decode every encrypted BIFF stream of a workbook; the keys are stream paths."""
    return {"/".join(path): cipher.decode(_require_stream(ole, path)) for path in _xls_encrypted_stream_paths(ole, workbook_name)}


def _xls_xor_match(password: str, key: int, verifier: int) -> bytes | None:
    """Return the single-byte form of ``password`` that reproduces the stored XorKey and verifier.

    [MS-XLS] Section 2.2.9 has Excel convert the password to the ANSI code page of
    the writing system and keep 15 bytes, so every code-page reduction is tried.
    Returns ``None`` when no reduction matches both 16-bit values.
    """
    for candidate in xor.excel_password_candidates(password):
        if xor.create_xor_key_method1(candidate) == key and xor.password_verifier_method1(candidate) == verifier:
            return candidate
    return None


def _xls_xor_cipher(filepass: _FilePass, password: str) -> _BiffCipher:
    """Build the XOR cipher for a password, trying the built-in default passwords too.

    Raises:
        WrongPasswordError: If no candidate reproduces the stored key and verifier.

    """
    for candidate in _default_candidates(_LegacyApp.XLS, password):
        reduced = _xls_xor_match(candidate, filepass.key, filepass.verifier)
        if reduced is not None:
            return _BiffCipher(xor_array=xor.create_xor_array_method1(reduced))
    msg = "incorrect password: no candidate matched the XOR verifier"
    raise WrongPasswordError(msg)


def _xls_keyless_cipher(workbook: bytes, filepass: _FilePass) -> _BiffCipher | None:
    """Find a way into an encrypted workbook that needs no password from the user.

    XOR obfuscation: the array is rebuilt from the stored XorKey, the fixed PadArray
    and known-plaintext Globals records, and accepted only on a full 32-bit
    key-plus-verifier match. RC4: the fixed password Excel applies on its own when a
    workbook is protected but has no password to open. Returns ``None`` when neither
    works, and always for the Excel 5.0/95 FilePass.
    """
    if filepass.pre_biff8:
        return None
    if filepass.open_info is not None:
        if filepass.open_info.verify(DEFAULT_PASSWORD_EXCEL):
            return _BiffCipher(password=DEFAULT_PASSWORD_EXCEL, open_info=filepass.open_info)
        return None
    password = xor.reconstruct_password(filepass.key, filepass.verifier, _xls_xor_known_array(workbook))
    return None if password is None else _BiffCipher(xor_array=xor.create_xor_array_method1(password))


def _xls_plain_workbook(workbook: bytes) -> bytes | None:
    """Return the workbook stream with readable record bodies, or ``None`` if that takes a password."""
    filepass = _xls_filepass(workbook)
    if filepass is None:
        return workbook
    cipher = _xls_keyless_cipher(workbook, filepass)
    return None if cipher is None else cipher.decode(workbook)


def _xls_obfuscation_gate(workbook: bytes) -> Gate | None:
    """Build the Open gate of a workbook whose FilePass is not RC4, or ``None`` if it has no such FilePass."""
    filepass = _xls_filepass(workbook)
    if filepass is None or filepass.open_info is not None:
        return None
    if filepass.pre_biff8:
        note = f"encrypted in a format this toolkit does not handle: Excel 5.0/95 XOR obfuscation (FilePass key=0x{filepass.key:04x}, verifier=0x{filepass.verifier:04x})"
        return Gate(gate=GateType.OPEN, recovery=RecoveryClass.CRACK, where="Book stream FilePass record (Excel 5.0/95, no wEncryptionType)", note=note)
    return Gate(gate=GateType.OPEN, recovery=RecoveryClass.DECODE, where="Workbook FilePass record (XOR obfuscation)", note="keyless scramble -- rebuild the 16-byte array from known plaintext, or COLLIDE the 16-bit verifier")


# --- Legacy XOR obfuscation decode ([MS-OFFCRYPTO] Section 2.3.7.3, xor-obfuscation.md) ---

# Well-known BIFF8 Globals records whose body is a fixed constant when Excel writes a
# workbook. These are used ONLY to narrow the password-free obfuscation-array search
# (see :func:`xor.reconstruct_password`); the final proof is always the 32-bit
# XorKey+verifier match, so a wrong guess here can never yield a wrong decode.
_XLS_XOR_KNOWN_PLAINTEXT: Final[dict[int, bytes]] = {
    0x0042: b"\xb0\x04",  # CodePage = 1200 ([MS-XLS] Section 2.4.52)
    0x0022: b"\x00\x00",  # Date1904 ([MS-XLS] Section 2.4.77)
    0x000E: b"\x01\x00",  # CalcPrecision ([MS-XLS] Section 2.4.53)
    0x0040: b"\x00\x00",  # Backup ([MS-XLS] Section 2.4.14)
    0x008D: b"\x00\x00",  # HideObj ([MS-XLS] Section 2.4.145)
    0x00DA: b"\x00\x00",  # BookBool ([MS-XLS] Section 2.4.20)
    0x01B7: b"\x00\x00",  # RefreshAll ([MS-XLS] Section 2.4.216)
    0x013D: b"\x01\x00",  # RRTabId, single sheet ([MS-XLS] Section 2.4.230)
    0x008C: b"\x01\x00\x01\x00",  # Country ([MS-XLS] Section 2.4.68)
}


def _rol5(value: int) -> int:
    """Rotate an 8-bit value left by five bits (inverse of the decode's ``ror5``)."""
    return ((value << 5) | (value >> 3)) & 0xFF


def _xls_xor_known_array(workbook: bytes) -> list[int | None]:
    """Pin obfuscation-array bytes from well-known Globals records ([MS-XLS] Section 2.2.10).

    For each trusted fixed-body record we invert the Method 1 decode
    (``plain = ror5(cipher XOR array[idx])`` implies ``array[idx] = cipher XOR ror5(plain)``)
    at every byte position, seeding the per-record array index from the record's end
    offset ([MS-OFFCRYPTO] Section 2.3.7.3, cross-checked against msoffcrypto-tool). The
    result is a 16-slot array with ``None`` where nothing was pinned.
    """
    known: list[int | None] = [None] * _XOR_ARRAY_SLOTS
    for rt, offset, size in _iter_biff(workbook):
        plaintext = _XLS_XOR_KNOWN_PLAINTEXT.get(rt)
        if plaintext is None or len(plaintext) != size:
            continue
        idx = (offset + size) % _XOR_ARRAY_SLOTS
        for i in range(size):
            if known[idx] is None:
                known[idx] = workbook[offset + i] ^ _rol5(plaintext[i])
            idx = (idx + 1) % _XOR_ARRAY_SLOTS
    return known


def _decode_xls_xor(workbook: bytes, xor_array: bytes) -> bytes:
    """Decode an XOR-obfuscated Workbook stream and neutralise its FilePass record.

    Implements the Excel side of [MS-XLS] Section 2.2.10 / [MS-OFFCRYPTO] Section 2.3.7.3:
    record framing (``rt``/``size``) and the exempt records stay in the clear, every
    other record body is run through the Method 1 transform, and the per-record array
    index is seeded from the record's end offset modulo 16. The BoundSheet8 ``lbPlyPos``
    prefix stays plaintext but still advances the index. Finally the FilePass record is
    blanked (``rt`` -> 0, body zeroed) exactly as msoffcrypto-tool does, so the output
    workbook is a valid, unencrypted stream of identical length.
    """
    out = bytearray(workbook)
    for rt, offset, size in _iter_biff(workbook):
        if rt in _BIFF_UNENCRYPTED:
            continue
        seed = offset + size  # per-record XorArrayIndex seed (record end offset)
        body = workbook[offset : offset + size]
        if rt == _RT_BOUNDSHEET8:
            keep = _BOUNDSHEET8_PLAINTEXT_PREFIX
            if size < keep:
                msg = f"BoundSheet8 record at offset {offset - 4} is {size} bytes, shorter than its lbPlyPos field"
                raise UnreadableFileError(msg)
            out[offset + keep : offset + size] = xor.xor_decode_method1(body[keep:], xor_array, seed + keep)
        else:
            out[offset : offset + size] = xor.xor_decode_method1(body, xor_array, seed)
    located = _find_filepass(workbook)
    if located is not None:
        _neutralize_filepass(out, located)
    return bytes(out)


def _neutralize_filepass(out: bytearray, located: tuple[int, int]) -> None:
    """Blank a FilePass record in place: zero its ``rt`` and its whole body."""
    body_offset, size = located
    struct.pack_into("<H", out, body_offset - 4, 0)  # rt -> 0 (record becomes a no-op)
    out[body_offset : body_offset + size] = bytes(size)


# --- Workbook, sheet and range protection ([MS-XLS] Section 2.2.9, 2.4.207 et al.) ---

# Every password here is a 16-bit CreatePasswordVerifier_Method1 output
# ([MS-OFFCRYPTO] Section 2.3.7.1) -- collidable. Whether something is protected is
# stated by the flag records (Protect, WinProtect, Prot4Rev, WriteProtect), not by
# the verifier: protection without a password has a verifier of zero.
_XLS_FILESHARING_VERIFIER_OFFSET: Final = 2  # wResPass sits at body+2 in FileSharing, after fReadOnlyRec


@dataclass
class _Substream:
    """The protection records of one BIFF substream (a BOF record up to its EOF).

    ``records`` maps a record type to the ``(body offset, size)`` of its first
    occurrence; ``feats`` lists every Feat record of the substream.
    """

    dt: int
    index: int
    records: dict[int, tuple[int, int]]
    feats: list[tuple[int, int]]

    def word(self, data: bytes, rt: int, at: int = 0) -> int:
        """Return the 16-bit field at body offset ``at`` of record ``rt``; 0 when the record is absent."""
        located = self.records.get(rt)
        if located is None:
            return 0
        offset, size = located
        if size < at + _U16_LEN:
            msg = f"BIFF record 0x{rt:04X} at offset {offset - 4} is {size} bytes, too short for the field at +{at}"
            raise UnreadableFileError(msg)
        return int(struct.unpack_from("<H", data, offset + at)[0])

    def runs(self, *record_types: int) -> tuple[tuple[int, int], ...]:
        """The ``(body offset, size)`` of each listed record that is present."""
        return tuple(self.records[rt] for rt in record_types if rt in self.records)


def _biff_substreams(data: bytes) -> list[_Substream]:
    """Collect the protection records of every substream, in stream order.

    A stack follows the BOF/EOF nesting: an embedded chart is a complete substream
    inside its worksheet, and the worksheet's Feat records come after it.
    """
    found: list[_Substream] = []
    open_substreams: list[_Substream] = []
    for rt, offset, size in _iter_biff(data):
        if rt == _RT_BOF:
            if size < _BOF_MIN_LEN:
                msg = f"BOF record at offset {offset - 4} is {size} bytes, too short to name its substream type"
                raise UnreadableFileError(msg)
            dt = int(struct.unpack_from("<H", data, offset + _BOF_DT_OFFSET)[0])
            open_substreams.append(_Substream(dt=dt, index=len(found), records={}, feats=[]))
            found.append(open_substreams[-1])
        elif rt == _RT_EOF:
            if open_substreams:
                open_substreams.pop()
        elif open_substreams and rt == _RT_FEAT:
            open_substreams[-1].feats.append((offset, size))
        elif open_substreams and rt in _PROTECTION_RECORDS:
            open_substreams[-1].records.setdefault(rt, (offset, size))
    return found


@dataclass(frozen=True)
class _XlsProtection:
    """One enforced protection of a workbook, and what a strip has to change.

    ``verifier`` is the 16-bit password verifier, 0 when the protection has no
    password. ``clear`` lists the ``(offset, size)`` byte runs a strip zeroes;
    ``drop`` lists body offsets of records a strip neutralises by zeroing their
    record type (used for records whose mere presence is the protection).
    """

    gate: GateType
    verifier: int
    where: str
    detail: str
    clear: tuple[tuple[int, int], ...]
    drop: tuple[int, ...] = ()


def _write_reservation(data: bytes, sub: _Substream) -> _XlsProtection | None:
    """Build the modify-password protection from WriteProtect / FileSharing, if the file has one.

    ``FileSharing.fReadOnlyRec`` alone is only the "read-only recommended" prompt:
    it carries no password and is neither reported nor changed. A strip zeroes
    ``wResPass`` and the user name after it (leaving the ``iNoResPass`` = 0 the
    record must then hold) and neutralises the WriteProtect record, whose presence
    is what marks the file write-protected.
    """
    verifier = sub.word(data, _RT_FILESHARING, _XLS_FILESHARING_VERIFIER_OFFSET)
    marker = sub.records.get(_RT_WRITEPROTECT)
    if not verifier and marker is None:
        return None
    clear: tuple[tuple[int, int], ...] = ()
    sharing = sub.records.get(_RT_FILESHARING)
    if sharing is not None:
        clear = ((sharing[0] + _XLS_FILESHARING_VERIFIER_OFFSET, sharing[1] - _XLS_FILESHARING_VERIFIER_OFFSET),)
    drop = () if marker is None else (marker[0],)
    return _XlsProtection(GateType.MODIFY, verifier, "Globals substream: WriteProtect / FileSharing records (wResPass)", "write reservation (password to modify)", clear, drop)


def _workbook_protection(data: bytes, sub: _Substream) -> list[_XlsProtection]:
    """Protections declared in the Globals substream ([MS-XLS] Section 2.1.7.20.3, PROTECTION rule)."""
    found: list[_XlsProtection] = []
    locked = [name for name, rt in (("structure", _RT_PROTECT), ("windows", _RT_WINPROTECT)) if sub.word(data, rt)]
    if locked:
        clear = sub.runs(_RT_PROTECT, _RT_WINPROTECT, _RT_PASSWORD)
        found.append(_XlsProtection(GateType.PROTECT_WORKBOOK, sub.word(data, _RT_PASSWORD), "Globals substream: Protect / WinProtect / Password records", f"workbook {' and '.join(locked)} locked", clear))
    if sub.word(data, _RT_PROT4REV):
        clear = sub.runs(_RT_PROT4REV, _RT_PROT4REVPASS)
        found.append(_XlsProtection(GateType.SHARED_REVISIONS, sub.word(data, _RT_PROT4REVPASS), "Globals substream: Prot4Rev / Prot4RevPass records", "shared-workbook change history locked", clear))
    write_reservation = _write_reservation(data, sub)
    if write_reservation is not None:
        found.append(write_reservation)
    return found


def _feat_protection_password(data: bytes, offset: int, size: int) -> tuple[int, int] | None:
    """Locate ``FeatProtection.wPassword`` in a Feat record ([MS-XLS] Section 2.4.111 / 2.5.124).

    After the 12-byte FrtHeader a Feat holds isf(2), reserved1(1), reserved2(4),
    cref(2), cbFeatData(4), reserved3(2) and ``cref`` Ref8U ranges of 8 bytes. For
    ISFPROTECTION the FeatProtection follows: fSD(4), wPassword(4), stTitle and an
    optional security descriptor. Returns ``(stream offset of wPassword, value)``,
    or ``None`` for a Feat of another shared-feature type.

    Raises:
        UnreadableFileError: If the record ends before the fields it declares.

    """
    base = offset + _FRT_HEADER_LEN
    end = offset + size
    if base + _FEAT_FIXED_LEN > end:
        msg = f"Feat record at offset {offset - 4} is {size} bytes, too short for its fixed fields"
        raise UnreadableFileError(msg)
    if struct.unpack_from("<H", data, base)[0] != _FEAT_ISF_PROTECTION:
        return None
    cref = struct.unpack_from("<H", data, base + _FEAT_CREF_OFFSET)[0]
    at = base + _FEAT_FIXED_LEN + cref * _FEAT_REF8_SIZE + _FEAT_FSD_SIZE
    if at + _FEAT_WPASSWORD_SIZE > end:
        msg = f"Feat record at offset {offset - 4} declares {cref} ranges but ends before FeatProtection.wPassword"
        raise UnreadableFileError(msg)
    return at, int(struct.unpack_from("<I", data, at)[0])


def _sheet_protection(data: bytes, sub: _Substream) -> list[_XlsProtection]:
    """Protections declared in one sheet substream: the sheet lock and its range passwords."""
    where = f"sheet substream {sub.index} (BOF.dt=0x{sub.dt:04X})"
    found: list[_XlsProtection] = []
    if sub.word(data, _RT_PROTECT):
        locked = ["contents", *(name for name, rt in (("objects", _RT_OBJPROTECT), ("scenarios", _RT_SCENPROTECT)) if sub.word(data, rt))]
        clear = sub.runs(_RT_PROTECT, _RT_OBJPROTECT, _RT_SCENPROTECT, _RT_PASSWORD)
        found.append(_XlsProtection(GateType.PROTECT_SHEET, sub.word(data, _RT_PASSWORD), f"{where}: Protect / ObjProtect / ScenarioProtect / Password records", f"sheet {', '.join(locked)} locked", clear))
    for offset, size in sub.feats:
        located = _feat_protection_password(data, offset, size)
        if located is not None and located[1]:
            clear = ((located[0], _FEAT_WPASSWORD_SIZE),)
            found.append(_XlsProtection(GateType.ALLOW_EDIT_RANGES, located[1], f"{where}: Feat record (rt=0x868, ISFPROTECTION) FeatProtection.wPassword", "range that unlocks with its own password", clear))
    return found


def _xls_protection_records(workbook: bytes) -> list[_XlsProtection]:
    """Enumerate every enforced protection in a plaintext workbook stream.

    Walks the BIFF substreams: the Globals substream (``BOF.dt=0x0005``) carries the
    workbook lock, the shared-revisions lock and the write reservation; every other
    substream is a sheet and carries the sheet lock and the allow-edit ranges. A
    verifier left behind without its lock flag protects nothing and is not listed.
    """
    found: list[_XlsProtection] = []
    for sub in _biff_substreams(workbook):
        found.extend(_workbook_protection(workbook, sub) if sub.dt == _BOF_DT_GLOBALS else _sheet_protection(workbook, sub))
    return found


def _strip_xls_protection(workbook: bytes) -> bytes | None:
    """Switch off every enforced protection, or return ``None`` if there is none.

    All edits keep the stream length and the record framing, so the stream can be
    written back in place: lock flags and verifiers are zeroed (zero is "not
    locked" / "no password" in each of these records) and a WriteProtect record is
    neutralised by zeroing its record type.
    """
    records = _xls_protection_records(workbook)
    if not records:
        return None
    data = bytearray(workbook)
    for record in records:
        for offset, size in record.clear:
            data[offset : offset + size] = bytes(size)
        for body_offset in record.drop:
            struct.pack_into("<H", data, body_offset - 4, 0)
        logger.debug("strip: cleared %s (%s)", record.gate.value, record.detail)
    return bytes(data)


def _xls_gate(record: _XlsProtection) -> Gate:
    """Turn one enforced workbook protection into its gate."""
    if record.verifier:
        note = f"{record.detail}; 16-bit password verifier 0x{record.verifier:04x} -- mint a colliding password, or clear the records"
        return Gate(gate=record.gate, recovery=RecoveryClass.COLLIDE, where=record.where, note=note)
    return Gate(gate=record.gate, recovery=RecoveryClass.BYPASS, where=record.where, note=f"{record.detail}; no password -- clear the records")


# --- PowerPoint parsing ([MS-PPT] Section 2.1.2) -------------------------------


@contextlib.contextmanager
def _reading(what: str) -> Generator[None]:
    """Report a parse failure inside ``what`` as an unreadable file.

    Without this, a structure that cannot be followed would surface as a generic
    parse error and be taken for "nothing found".
    """
    try:
        yield
    except _PARSE_ERRORS as exc:
        msg = f"{what} cannot be parsed: {exc}"
        raise UnreadableFileError(msg) from exc


@dataclass(frozen=True)
class _PptRecord:
    """One record located in a buffer by its RecordHeader ([MS-PPT] Section 2.3.1)."""

    offset: int
    rec_ver: int
    rec_instance: int
    rec_type: int
    rec_len: int

    @property
    def body(self) -> int:
        """Offset of the first byte after the 8-byte header."""
        return self.offset + _PPT_RH_LEN

    @property
    def end(self) -> int:
        """Offset one past the last byte of the record."""
        return self.body + self.rec_len


def _ppt_record_at(data: bytes, offset: int, limit: int) -> _PptRecord:
    """Parse the RecordHeader at ``offset``; the whole record must end at or before ``limit``."""
    if offset < 0 or offset + _PPT_RH_LEN > limit:
        msg = f"PowerPoint record header at offset {offset} lies outside its container"
        raise UnreadableFileError(msg)
    ver_instance, rec_type, rec_len = struct.unpack_from("<HHI", data, offset)
    record = _PptRecord(offset=offset, rec_ver=ver_instance & 0xF, rec_instance=ver_instance >> 4, rec_type=rec_type, rec_len=rec_len)
    if record.end > limit:
        msg = f"PowerPoint record 0x{rec_type:04X} at offset {offset} runs past the end of its container"
        raise UnreadableFileError(msg)
    return record


def _ppt_children(data: bytes, parent: _PptRecord) -> list[_PptRecord]:
    """Return the records that make up the body of the container ``parent``."""
    children: list[_PptRecord] = []
    pos = parent.body
    while pos + _PPT_RH_LEN <= parent.end:
        child = _ppt_record_at(data, pos, parent.end)
        children.append(child)
        pos = child.end
    return children


def _ppt_child(data: bytes, parent: _PptRecord | None, rec_type: int) -> _PptRecord | None:
    """Return the first direct child of ``parent`` whose recType is ``rec_type``, or ``None``."""
    if parent is None:
        return None
    return next((child for child in _ppt_children(data, parent) if child.rec_type == rec_type), None)


def _ppt_streams(ole: olefile.OleFileIO) -> tuple[bytes, bytes]:
    """Read the ``Current User`` and ``PowerPoint Document`` streams every presentation must have."""
    current_user = _read_stream(ole, _CURRENT_USER)
    ppt = _read_stream(ole, _PPT_DOCUMENT)
    if current_user is None or ppt is None:
        msg = "presentation has no readable Current User / PowerPoint Document stream pair"
        raise UnreadableFileError(msg)
    return current_user, ppt


def _ppt_offset_to_current_edit(current_user: bytes) -> int:
    """Read ``offsetToCurrentEdit`` from the CurrentUserAtom ([MS-PPT] Section 2.3.2)."""
    if len(current_user) < _CURRENTUSER_EDIT_OFFSET + 4:
        msg = "Current User stream is too short to hold a CurrentUserAtom"
        raise UnreadableFileError(msg)
    return int(struct.unpack_from("<I", current_user, _CURRENTUSER_EDIT_OFFSET)[0])


@dataclass(frozen=True)
class _UserEdit:
    """The UserEditAtom fields that locate a user edit's records ([MS-PPT] Section 2.3.3)."""

    offset: int
    offset_last_edit: int
    offset_persist_directory: int
    doc_persist_id_ref: int
    encrypt_session_persist_id_ref: int | None


def _ppt_parse_user_edit(ppt: bytes, offset: int) -> _UserEdit:
    """Parse the UserEditAtom at ``offset`` in the PowerPoint Document stream."""
    record = _ppt_record_at(ppt, offset, len(ppt))
    if record.rec_type != _RT_USEREDITATOM or record.rec_len < _USEREDITATOM_BODY_LEN:
        msg = f"no UserEditAtom at offset {offset} of the PowerPoint Document stream"
        raise UnreadableFileError(msg)
    last_edit, directory, doc_ref = struct.unpack_from("<III", ppt, record.body + _USEREDIT_LAST_EDIT_OFFSET)
    enc_ref: int | None = None
    if record.rec_len >= _USEREDITATOM_ENCRYPTED_LEN:
        # A PersistIdRef of zero is the null reference ([MS-PPT] Section 2.2.21).
        enc_ref = int(struct.unpack_from("<I", ppt, record.body + _USEREDIT_ENCRYPT_REF_OFFSET)[0]) or None
    return _UserEdit(offset=offset, offset_last_edit=int(last_edit), offset_persist_directory=int(directory), doc_persist_id_ref=int(doc_ref), encrypt_session_persist_id_ref=enc_ref)


def _ppt_persist_slots(ppt: bytes, directory_offset: int) -> list[tuple[int, int]]:
    """Return ``(persistId, position of its stream-offset field)`` for one PersistDirectoryAtom.

    The atom is a sequence of PersistDirectoryEntry runs ([MS-PPT] Section 2.3.5): a
    packed ``persistId``/``cPersist`` word followed by ``cPersist`` stream offsets.
    """
    record = _ppt_record_at(ppt, directory_offset, len(ppt))
    if record.rec_type != _RT_PERSISTDIRECTORYATOM:
        msg = f"no PersistDirectoryAtom at offset {directory_offset} of the PowerPoint Document stream"
        raise UnreadableFileError(msg)
    slots: list[tuple[int, int]] = []
    pos = record.body
    while pos + 4 <= record.end:
        packed = int(struct.unpack_from("<I", ppt, pos)[0])
        first_id = packed & _PERSIST_ID_MASK
        count = packed >> _PERSIST_COUNT_SHIFT
        pos += 4
        slots.extend((first_id + index, pos + 4 * index) for index in range(count))
        pos += 4 * count
    if pos != record.end:
        msg = f"PersistDirectoryAtom at offset {directory_offset} holds a truncated PersistDirectoryEntry"
        raise UnreadableFileError(msg)
    return slots


@dataclass(frozen=True)
class _PptEditChain:
    """Every user edit of a presentation, newest first, and the merged persist object directory."""

    edits: tuple[_UserEdit, ...]
    directory: dict[int, int]

    @property
    def current_edit_offset(self) -> int:
        """Stream offset of the most recent UserEditAtom."""
        return self.edits[0].offset

    @property
    def doc_persist_id_ref(self) -> int:
        """Persist object identifier of the live DocumentContainer."""
        return self.edits[0].doc_persist_id_ref

    @property
    def encrypt_session_persist_id_ref(self) -> int | None:
        """Persist object identifier of the CryptSession10Container, or ``None`` when not encrypted."""
        return self.edits[0].encrypt_session_persist_id_ref


def _ppt_build_chain(current_user: bytes, ppt: bytes) -> _PptEditChain:
    """Walk the UserEditAtom chain and build the persist object directory ([MS-PPT] Section 2.1.2, Part 1)."""
    offset = _ppt_offset_to_current_edit(current_user)
    edits: list[_UserEdit] = []
    seen: set[int] = set()
    while offset not in seen:
        seen.add(offset)
        edit = _ppt_parse_user_edit(ppt, offset)
        edits.append(edit)
        if edit.offset_last_edit == 0:
            break
        offset = edit.offset_last_edit
    else:
        msg = "UserEditAtom chain of the PowerPoint Document stream loops back on itself"
        raise UnreadableFileError(msg)
    # Merge oldest-first so newer PersistDirectoryAtoms override older offsets.
    directory: dict[int, int] = {}
    for edit in reversed(edits):
        for persist_id, position in _ppt_persist_slots(ppt, edit.offset_persist_directory):
            directory[persist_id] = int(struct.unpack_from("<I", ppt, position)[0])
    return _PptEditChain(edits=tuple(edits), directory=directory)


def _ppt_second_block(ppt: bytes, chain: _PptEditChain) -> bytes:
    """Return the 32 ciphertext bytes hashcat checks with the block-1 key, or ``b""``.

    A persist object is encrypted with the key for block number = its persist object
    identifier ([MS-PPT] Section 2.3.7), so the bytes that decrypt under block 1 are the
    start of persist object 1, wherever the directory places it. The field is left out
    when that object is absent, is the encryption container itself, or has fewer than 32
    bytes before the next record the directory or the edit chain locates.
    """
    offset = chain.directory.get(_PPT_SECOND_BLOCK_PERSIST_ID)
    if offset is None or chain.encrypt_session_persist_id_ref == _PPT_SECOND_BLOCK_PERSIST_ID:
        return b""
    boundaries = [*chain.directory.values(), len(ppt)]
    for edit in chain.edits:
        boundaries += [edit.offset, edit.offset_persist_directory]
    limit = min((boundary for boundary in boundaries if boundary > offset), default=offset)
    if offset + _SECOND_BLOCK_LEN > limit:
        return b""
    return ppt[offset : offset + _SECOND_BLOCK_LEN]


def _ppt_open(current_user: bytes, ppt: bytes) -> _Rc4Open | None:
    """Extract the PowerPoint RC4-CryptoAPI document-open descriptor, or ``None`` when not encrypted.

    The CryptSession10Container is the persist object the current UserEditAtom names in
    ``encryptSessionPersistIdRef`` ([MS-PPT] Section 2.3.7); its header is stored in clear.
    """
    chain = _ppt_build_chain(current_user, ppt)
    reference = chain.encrypt_session_persist_id_ref
    if reference is None:
        return None
    container_offset = chain.directory.get(reference)
    if container_offset is None:
        msg = f"encryptSessionPersistIdRef names persist object {reference}, which is not in the persist directory"
        raise UnreadableFileError(msg)
    container = _ppt_record_at(ppt, container_offset, len(ppt))
    if container.rec_type != _RT_CRYPTSESSION10CONTAINER:
        msg = f"persist object {reference} is not a CryptSession10Container"
        raise UnreadableFileError(msg)
    open_info = _rc4_open_from_cryptoapi(ppt[container.body : container.end], _ppt_second_block(ppt, chain))
    if open_info is None:
        msg = "CryptSession10Container does not hold an RC4 CryptoAPI encryption header"
        raise UnreadableFileError(msg)
    return open_info


def _ppt_document_container(ppt: bytes, chain: _PptEditChain) -> _PptRecord:
    """Return the live DocumentContainer, located through ``docPersistIdRef`` ([MS-PPT] Section 2.1.2, Part 2)."""
    offset = chain.directory.get(chain.doc_persist_id_ref)
    if offset is None:
        msg = f"docPersistIdRef names persist object {chain.doc_persist_id_ref}, which is not in the persist directory"
        raise UnreadableFileError(msg)
    document = _ppt_record_at(ppt, offset, len(ppt))
    if document.rec_type != _RT_DOCUMENT:
        msg = f"the document persist object holds record 0x{document.rec_type:04X}, not a DocumentContainer"
        raise UnreadableFileError(msg)
    return document


# --- PowerPoint stream edits ----------------------------------------------------


@dataclass(frozen=True)
class _PptSplice:
    """A byte range of the PowerPoint Document stream to replace.

    ``ancestors`` are the header offsets of every container record that encloses the
    range; their ``recLen`` changes with the size of the range.
    """

    start: int
    end: int
    replacement: bytes = b""
    ancestors: tuple[int, ...] = ()

    @property
    def delta(self) -> int:
        """How many bytes the stream grows (negative: shrinks)."""
        return len(self.replacement) - (self.end - self.start)

    def moved(self, offset: int) -> int:
        """Map a stream offset at or after the end of the range to its new place."""
        return offset + self.delta if offset >= self.end else offset


def _ppt_offset_fields(ppt: bytes, chain: _PptEditChain) -> list[int]:
    """Return the position of every field in the stream that holds an absolute stream offset.

    These are ``offsetLastEdit`` and ``offsetPersistDirectory`` of each UserEditAtom and
    every PersistOffsetEntry of each PersistDirectoryAtom ([MS-PPT] Section 2.3.3-2.3.6).
    """
    fields: list[int] = []
    for edit in chain.edits:
        body = edit.offset + _PPT_RH_LEN
        if edit.offset_last_edit:
            fields.append(body + _USEREDIT_LAST_EDIT_OFFSET)
        fields.append(body + _USEREDIT_DIRECTORY_OFFSET)
        fields.extend(position for _, position in _ppt_persist_slots(ppt, edit.offset_persist_directory))
    return fields


def _ppt_splice(current_user: bytes, ppt: bytes, change: _PptSplice) -> tuple[bytes, bytes]:
    """Replace one byte range and return the new ``(Current User, PowerPoint Document)`` streams.

    Records after the range move, so every absolute offset that points past it is
    re-pointed: the offset fields inside the stream, and ``offsetToCurrentEdit`` in the
    CurrentUserAtom. The ``recLen`` of each enclosing container is adjusted by the size
    change.
    """
    chain = _ppt_build_chain(current_user, ppt)
    out = bytearray(ppt[: change.start] + change.replacement + ppt[change.end :])
    for position in _ppt_offset_fields(ppt, chain):
        value = int(struct.unpack_from("<I", ppt, position)[0])
        if change.start <= position < change.end or change.start < value < change.end:
            msg = "a persist directory offset points into the record being rewritten"
            raise UnreadableFileError(msg)
        struct.pack_into("<I", out, change.moved(position), change.moved(value))
    for header in change.ancestors:
        rec_len = int(struct.unpack_from("<I", out, header + 4)[0])
        struct.pack_into("<I", out, header + 4, rec_len + change.delta)
    user = bytearray(current_user)
    struct.pack_into("<I", user, _CURRENTUSER_EDIT_OFFSET, change.moved(chain.current_edit_offset))
    return bytes(user), bytes(out)


# --- PowerPoint ModifyPasswordAtom ([MS-PPT] Section 2.4.7) --------------------


@dataclass(frozen=True)
class _PptModifyPassword:
    """A located ModifyPasswordAtom: where it sits, its body length and its cleartext value.

    ``ancestors`` are the header offsets of the containers that enclose the atom, from
    the DocumentContainer down to the BinaryTagDataBlob.
    """

    offset: int
    length: int
    password: str
    ancestors: tuple[int, ...]


def _ppt10_data_blob(ppt: bytes, tag: _PptRecord) -> _PptRecord | None:
    """Return the BinaryTagDataBlob of ``tag`` when it is the PP10DocBinaryTagExtension pair.

    A DocProgBinaryTagContainer holds a tagName CString followed by its data blob; the
    extension is identified by the tag name ``___PPT10`` ([MS-PPT] Section 2.4.23.4).
    """
    children = _ppt_children(ppt, tag)
    name = next((child for child in children if child.rec_type == _RT_CSTRING and child.rec_instance == 0), None)
    blob = next((child for child in children if child.rec_type == _RT_BINARYTAGDATABLOB), None)
    if name is None or blob is None:
        return None
    if ppt[name.body : name.end].decode("utf-16-le", errors="replace") != _PPT10_TAG_NAME:
        return None
    return blob


def _ppt_find_modify_password(ppt: bytes, chain: _PptEditChain) -> _PptModifyPassword | None:
    """Locate the ModifyPasswordAtom of the live document ([MS-PPT] Section 2.4.7).

    The atom is a ``RT_CString`` with ``recInstance=0x003``, but so are the LocationAtom
    of a hyperlink and the ClipboardNameAtom of an embedded object; only its position
    identifies it. It is a direct child of the PP10DocBinaryTagExtension data blob,
    reached by the exact path ``DocumentContainer -> DocInfoListContainer ->
    DocProgTagsContainer -> DocProgBinaryTagContainer -> BinaryTagDataBlob``. Returns
    ``None`` when the document has no modify password.
    """
    document = _ppt_document_container(ppt, chain)
    doc_info = _ppt_child(ppt, document, _RT_LIST)
    prog_tags = _ppt_child(ppt, doc_info, _RT_PROGTAGS)
    if doc_info is None or prog_tags is None:
        return None
    for tag in _ppt_children(ppt, prog_tags):
        blob = _ppt10_data_blob(ppt, tag) if tag.rec_type == _RT_PROGBINARYTAG else None
        if blob is None:
            continue
        for atom in _ppt_children(ppt, blob):
            if atom.rec_type == _RT_CSTRING and atom.rec_instance == _MODIFY_PASSWORD_INSTANCE:
                password = ppt[atom.body : atom.end].decode("utf-16-le", errors="replace")
                ancestors = (document.offset, doc_info.offset, prog_tags.offset, tag.offset, blob.offset)
                return _PptModifyPassword(offset=atom.offset, length=atom.rec_len, password=password, ancestors=ancestors)
    return None


def _ppt_strip_modify_password(current_user: bytes, ppt: bytes, atom: _PptModifyPassword) -> tuple[bytes, bytes]:
    """Delete the ModifyPasswordAtom and return the new ``(Current User, PowerPoint Document)`` streams.

    The record is removed outright, which is the state PowerPoint writes for a document
    without a modify password; the enclosing containers shrink by its size.
    """
    change = _PptSplice(start=atom.offset, end=atom.offset + _PPT_RH_LEN + atom.length, ancestors=atom.ancestors)
    return _ppt_splice(current_user, ppt, change)


# --- PowerPoint VBA project storage ([MS-PPT] Section 2.4.11 / 2.10.40) --------


def _ppt_vba_storage(ppt: bytes, chain: _PptEditChain) -> _PptRecord | None:
    """Locate the VbaProjectStg record of the live document, or ``None`` when it has no VBA project.

    PowerPoint keeps the project storage as a top-level record of the PowerPoint Document
    stream, not as a compound-file storage. The path is ``DocumentContainer ->
    DocInfoListContainer -> VBAInfoContainer -> VBAInfoAtom``, whose ``persistIdRef`` is
    looked up in the persist object directory.
    """
    document = _ppt_document_container(ppt, chain)
    vba_info = _ppt_child(ppt, _ppt_child(ppt, document, _RT_LIST), _RT_VBAINFO)
    atom = _ppt_child(ppt, vba_info, _RT_VBAINFOATOM)
    if atom is None:
        return None
    if atom.rec_len < _VBAINFOATOM_LEN:
        msg = "VBAInfoAtom is shorter than its fixed fields"
        raise UnreadableFileError(msg)
    persist_id = int(struct.unpack_from("<I", ppt, atom.body)[0])
    if persist_id == 0:
        return None  # null reference: the document declares no project storage
    offset = chain.directory.get(persist_id)
    if offset is None:
        msg = f"VBAInfoAtom names persist object {persist_id}, which is not in the persist directory"
        raise UnreadableFileError(msg)
    storage = _ppt_record_at(ppt, offset, len(ppt))
    if storage.rec_type != _RT_EXTERNALOLEOBJECTSTG:
        msg = f"persist object {persist_id} holds record 0x{storage.rec_type:04X}, not a VbaProjectStg"
        raise UnreadableFileError(msg)
    return storage


def _ppt_vba_storage_bytes(ppt: bytes, storage: _PptRecord) -> bytes:
    """Return the compound file held by a VbaProjectStg record, inflating the compressed form.

    ``recInstance`` 0 is the storage verbatim; 1 is a 4-byte ``decompressedSize`` followed
    by a zlib stream ([MS-PPT] Section 2.10.41 / 2.10.42).
    """
    body = ppt[storage.body : storage.end]
    if storage.rec_instance != _STG_COMPRESSED_INSTANCE:
        return body
    if len(body) < _STG_SIZE_FIELD_LEN:
        msg = "VbaProjectStgCompressedAtom is shorter than its decompressedSize field"
        raise UnreadableFileError(msg)
    inflater = zlib.decompressobj()
    try:
        raw = inflater.decompress(body[_STG_SIZE_FIELD_LEN:], _PPT_VBA_MAX_INFLATED)
    except zlib.error as exc:
        msg = f"VbaProjectStg storage does not inflate: {exc}"
        raise UnreadableFileError(msg) from exc
    if inflater.unconsumed_tail:
        msg = f"VbaProjectStg storage inflates past the {_PPT_VBA_MAX_INFLATED}-byte limit"
        raise UnreadableFileError(msg)
    if not inflater.eof:
        msg = "VbaProjectStg storage is a truncated zlib stream"
        raise UnreadableFileError(msg)
    return raw


def _ppt_pack_vba_storage(storage: _PptRecord, compound_file: bytes) -> bytes:
    """Serialise ``compound_file`` as a VbaProjectStg record of the same form as ``storage``."""
    body = compound_file
    if storage.rec_instance == _STG_COMPRESSED_INSTANCE:
        body = struct.pack("<I", len(compound_file)) + zlib.compress(compound_file)
    return struct.pack("<HHI", (storage.rec_instance << 4) | storage.rec_ver, storage.rec_type, len(body)) + body


# --- VBA project lock ([MS-OVBA] Section 2.3.1) --------------------------------

_VBA_PROJECT_STREAM: Final = "PROJECT"  # ProjectProperties text stream ([MS-OVBA] Section 2.3.1)
_VBA_STORAGE: Final = "VBA"  # storage holding the dir stream and the modules ([MS-OVBA] Section 2.3.4)
_VBA_HASHCAT_MODE: Final = 110  # sha1($pass.$salt)


@dataclass(frozen=True)
class _VbaProject:
    """A VBA project found in a document: where it is, its PROJECT stream and its decoded lock.

    ``path`` is the compound-file path of the PROJECT stream, or ``None`` when the
    project storage is held inside a PowerPoint record instead of the compound file.
    """

    where: str
    stream: bytes
    protection: vba.ProjectProtection
    path: str | None = None


def _cfb_vba_projects(ole: olefile.OleFileIO) -> list[_VbaProject]:
    """Find the VBA projects stored as storages of the compound file.

    A project root storage holds a ``PROJECT`` stream and a ``VBA`` storage ([MS-OVBA]
    Section 2.2.1). Word names it ``Macros`` and Excel ``_VBA_PROJECT_CUR``; both are
    children of the root storage. Only that level is searched: a project deeper in the
    tree belongs to an embedded object, not to this document.
    """
    projects: list[_VbaProject] = []
    for entry in sorted(ole.listdir(streams=False, storages=True)):
        if len(entry) != 1:
            continue
        project_path = _resolve_stream(ole, [entry[0], _VBA_PROJECT_STREAM])
        if project_path is None or _resolve_stream(ole, [entry[0], _VBA_STORAGE]) is None:
            continue
        if ole.get_type(project_path) != olefile.STGTY_STREAM:
            continue
        stream = _read_stream(ole, project_path)
        if stream is None:
            msg = f"VBA PROJECT stream {'/'.join(project_path)} cannot be read"
            raise UnreadableFileError(msg)
        path = "/".join(project_path)
        projects.append(_VbaProject(where=f"{path} stream (CMG / DPB / GC)", stream=stream, protection=vba.read_project_protection(stream), path=path))
    return projects


def _storage_project_stream(compound_file: bytes) -> bytes | None:
    """Return the ``PROJECT`` stream at the root of a project storage serialised as a compound file."""
    try:
        with olefile.OleFileIO(io.BytesIO(compound_file)) as inner:
            path = _resolve_stream(inner, [_VBA_PROJECT_STREAM])
            stream = _read_stream(inner, path) if path is not None else None
    except _PARSE_ERRORS as exc:
        msg = f"VbaProjectStg does not hold a readable compound file: {exc}"
        raise UnreadableFileError(msg) from exc
    return stream


def _ppt_vba_project(ppt: bytes, chain: _PptEditChain) -> _VbaProject | None:
    """Return the VBA project a presentation carries in its VbaProjectStg record, or ``None``."""
    storage = _ppt_vba_storage(ppt, chain)
    if storage is None:
        return None
    stream = _storage_project_stream(_ppt_vba_storage_bytes(ppt, storage))
    if stream is None:
        return None
    return _VbaProject(where="PowerPoint Document VbaProjectStg record (via VBAInfoAtom) -> PROJECT stream (CMG / DPB / GC)", stream=stream, protection=vba.read_project_protection(stream))


def _vba_gate(project: _VbaProject) -> Gate | None:
    """Build the VBA-project-lock gate for ``project``, or ``None`` when the project is not locked."""
    protection = project.protection
    if not protection.locked:
        return None
    state = protection.describe()
    if protection.password is vba.PasswordStorage.HASH:
        note = f"{state} -- macro source is not encrypted: strip the lock, or crack the SHA-1 verifier for the literal password"
        return Gate(gate=GateType.VBA_PROJECT, recovery=RecoveryClass.STRIP, scheme=HashScheme.VBA_SHA1, hashcat_mode=_VBA_HASHCAT_MODE, where=project.where, note=note)
    password = protection.plaintext_password()
    if password is not None:
        raw = "" if protection.plaintext.isascii() else f" (bytes {protection.plaintext.hex()} in the project code page, shown as Windows-1252)"
        note = f"project password (stored in clear): {password!r}{raw} -- read it, or strip the lock ({state})"
        return Gate(gate=GateType.VBA_PROJECT, recovery=RecoveryClass.READ, where=project.where, note=note)
    return Gate(gate=GateType.VBA_PROJECT, recovery=RecoveryClass.STRIP, where=project.where, note=f"{state} -- no password is stored: strip the lock")


def _vba_hash(project: _VbaProject) -> ExtractedHash | None:
    """Return the hashcat ``-m 110`` line of a hash-protected project, or ``None``."""
    line = project.protection.hash_line()
    if line is None:
        return None
    return ExtractedHash(scheme=HashScheme.VBA_SHA1, hashcat_mode=_VBA_HASHCAT_MODE, value=line, gate=GateType.VBA_PROJECT, opt_value=project.protection.unified_line())


def _clear_storage_project(compound_file: bytes) -> bytes | None:
    """Rewrite a project storage (compound-file bytes) with its lock cleared, or ``None`` when it is not locked."""
    try:
        with olefile.OleFileIO(io.BytesIO(compound_file)) as inner:
            path = _resolve_stream(inner, [_VBA_PROJECT_STREAM])
            stream = _read_stream(inner, path) if path is not None else None
            cleared = vba.clear_project_protection(stream) if stream is not None else None
            if path is None or cleared is None:
                return None
            tree = cfb.read_tree(inner)
    except _PARSE_ERRORS as exc:
        msg = f"VbaProjectStg does not hold a readable compound file: {exc}"
        raise UnreadableFileError(msg) from exc
    tree.put_stream(path, cleared)
    return cfb.serialize(tree)


def _ppt_clear_vba(current_user: bytes, ppt: bytes) -> tuple[bytes, bytes] | None:
    """Clear the lock of the project in the VbaProjectStg record; ``None`` when there is nothing to clear.

    The project storage is inflated, its ``PROJECT`` stream rewritten, and the storage
    re-serialised and deflated into a new record that replaces the old one in the stream.
    """
    chain = _ppt_build_chain(current_user, ppt)
    storage = _ppt_vba_storage(ppt, chain)
    if storage is None:
        return None
    rebuilt = _clear_storage_project(_ppt_vba_storage_bytes(ppt, storage))
    if rebuilt is None:
        return None
    change = _PptSplice(start=storage.offset, end=storage.end, replacement=_ppt_pack_vba_storage(storage, rebuilt))
    return _ppt_splice(current_user, ppt, change)


# --- Rights management ([MS-OFFCRYPTO] Section 2.1 / 2.2) ----------------------

_DATA_SPACE_MAP: Final = "DataSpaceMap"  # maps protected streams to data space definitions (Section 2.1.6)
_DATA_SPACE_INFO: Final = "DataSpaceInfo"  # storage of DataSpaceDefinition streams (Section 2.1.7)
_TRANSFORM_INFO: Final = "TransformInfo"  # storage with one sub-storage per transform (Section 2.2.3 / 2.2.4)
_TRANSFORM_PRIMARY: Final = "\x06Primary"  # stream that opens with the TransformInfoHeader (Section 2.1.8)
# TransformInfoHeader.TransformID of the rights-management transform (Section 2.2.3 / 2.2.4).
_IRM_TRANSFORM_ID: Final = "{C73DFACD-061F-43B0-8B64-0C620D2A8B50}"
_STRUCTURE_ERRORS: Final = (ValueError, struct.error)


def _read_u32(data: bytes, pos: int) -> tuple[int, int]:
    """Read a little-endian u32 at ``pos``; return ``(value, next position)``."""
    if pos < 0 or pos + 4 > len(data):
        msg = f"data-space structure is truncated at offset {pos}"
        raise ValueError(msg)
    return int(struct.unpack_from("<I", data, pos)[0]), pos + 4


def _read_unicode_lp_p4(data: bytes, pos: int) -> tuple[str, int]:
    """Read a UNICODE-LP-P4 string ([MS-OFFCRYPTO] Section 2.1.2); return ``(text, next position)``.

    A 4-byte byte length, the UTF-16LE text, then padding to a multiple of four bytes.
    """
    length, pos = _read_u32(data, pos)
    if length % 2 or pos + length > len(data):
        msg = f"length-prefixed string at offset {pos - 4} does not fit its structure"
        raise ValueError(msg)
    return data[pos : pos + length].decode("utf-16-le"), pos + length + (-length % 4)


def _data_space_map(blob: bytes) -> list[tuple[tuple[str, ...], str]]:
    """Parse a DataSpaceMap ([MS-OFFCRYPTO] Section 2.1.6) into ``(reference components, data space name)`` pairs."""
    header_length, _ = _read_u32(blob, 0)
    entry_count, _ = _read_u32(blob, 4)
    entries: list[tuple[tuple[str, ...], str]] = []
    pos = header_length
    for _ in range(entry_count):
        entry_start = pos
        entry_length, pos = _read_u32(blob, pos)
        component_count, pos = _read_u32(blob, pos)
        components: list[str] = []
        for _ in range(component_count):
            _component_type, pos = _read_u32(blob, pos)
            name, pos = _read_unicode_lp_p4(blob, pos)
            components.append(name)
        space, _ = _read_unicode_lp_p4(blob, pos)
        entries.append((tuple(components), space))
        pos = entry_start + entry_length
    return entries


def _data_space_transforms(blob: bytes) -> list[str]:
    """Parse a DataSpaceDefinition ([MS-OFFCRYPTO] Section 2.1.7) into its transform reference names."""
    header_length, _ = _read_u32(blob, 0)
    reference_count, _ = _read_u32(blob, 4)
    names: list[str] = []
    pos = header_length
    for _ in range(reference_count):
        name, pos = _read_unicode_lp_p4(blob, pos)
        names.append(name)
    return names


def _transform_id(blob: bytes) -> str:
    """Return ``TransformID`` from a TransformInfoHeader ([MS-OFFCRYPTO] Section 2.1.8).

    The header is ``TransformLength`` (4), ``TransformType`` (4), then the identifier
    as a UNICODE-LP-P4 string.
    """
    return _read_unicode_lp_p4(blob, 8)[0]


def _require_data_space_stream(ole: olefile.OleFileIO, parts: list[str]) -> bytes:
    """Read a stream the data-space structures say must exist."""
    data = _read_stream(ole, parts)
    if data is None:
        msg = f"data-space stream {_printable('/'.join(parts))} is missing or cannot be read"
        raise ValueError(msg)
    return data


def _printable(name: str) -> str:
    r"""Render a stream name with its control-character prefix spelled out (``\x09DRMContent``)."""
    return "".join(char if char.isprintable() else f"\\x{ord(char):02x}" for char in name)


def _irm_components(ole: olefile.OleFileIO) -> list[str]:
    r"""Return the streams the ``\x06DataSpaces`` storage routes through the rights-management transform.

    Follows DataSpaceMap -> DataSpaceInfo/<data space> -> TransformInfo/<transform>/\x06Primary and
    compares each TransformID with the rights-management identifier. A password-encrypted
    package also has a ``\x06DataSpaces`` storage, with a different transform, so the
    storage alone decides nothing.
    """
    protected: list[str] = []
    for components, space in _data_space_map(_require_data_space_stream(ole, [_DATA_SPACES, _DATA_SPACE_MAP])):
        definition = _require_data_space_stream(ole, [_DATA_SPACES, _DATA_SPACE_INFO, space])
        for transform in _data_space_transforms(definition):
            primary = _require_data_space_stream(ole, [_DATA_SPACES, _TRANSFORM_INFO, transform, _TRANSFORM_PRIMARY])
            if _transform_id(primary).upper() == _IRM_TRANSFORM_ID:
                protected.append("/".join(components))
    return protected


def _rights_managed_streams(ole: olefile.OleFileIO, names: set[str]) -> list[str]:
    r"""Return the rights-managed content streams of a document; empty when it is not rights-managed.

    Two independent signals ([MS-OFFCRYPTO] Section 2.2): a data-space map that routes
    content through the rights-management transform (``EncryptedPackage`` for an OOXML
    document, ``\x09DRMContent`` for a binary one), and the ``\x09DRMContent`` stream itself,
    whose name is reserved for rights-managed binary documents.

    A file with an ``EncryptionInfo`` stream is a password-encrypted package and is never
    examined here. An ``EncryptedPackage`` that neither that stream nor a
    rights-management transform accounts for cannot be identified, and is refused.
    """
    if _has_stream(names, _ENCRYPTION_INFO):
        return []
    protected: list[str] = []
    has_content = _has_stream(names, _DRM_CONTENT)
    if _has_stream(names, _DATA_SPACES):
        try:
            protected = _irm_components(ole)
        except _STRUCTURE_ERRORS as exc:
            if not has_content:
                msg = f"{_printable(_DATA_SPACES)} storage cannot be parsed: {exc}"
                raise UnreadableFileError(msg) from exc
    if has_content and _DRM_CONTENT not in protected:
        protected.append(_DRM_CONTENT)
    if not protected and _has_stream(names, _ENCRYPTED_PACKAGE):
        msg = f"{_ENCRYPTED_PACKAGE} stream has neither an {_ENCRYPTION_INFO} stream nor a rights-management transform; its encryption cannot be identified"
        raise UnreadableFileError(msg)
    return protected


def _irm_gate(protected: list[str]) -> Gate:
    """Build the rights-management gate for the protected streams ``protected``."""
    where = " + ".join(_printable(name) for name in protected)
    note = "rights-managed (IRM): the content is AES-encrypted with a key the rights-management server issues to licensed users -- there is no password to recover, and nothing here can be stripped"
    return Gate(gate=GateType.IRM, recovery=RecoveryClass.NONE, where=f"{where} via the {_printable(_DATA_SPACES)} rights-management transform", note=note)


# --- Modern (ECMA-376 wrapper) helpers -----------------------------------------


def _modern_scheme(info: ecma376.EncryptionInfo) -> tuple[HashScheme | None, int | None]:
    """Map a parsed EncryptionInfo to its ``(HashScheme, hashcat_mode)``.

    The scheme names the family. Whether a hashcat mode exists for the exact
    parameters (key size, spin count, salt size, chaining mode) is decided in one
    place, :func:`ecma376.hashcat_mode`; the mode is ``None`` when hashcat has no
    mode that loads the descriptor. An agile tuple outside both named families
    has neither.
    """
    mode = ecma376.hashcat_mode(info)
    if info.kind is ecma376.EncryptionKind.STANDARD:
        return HashScheme.OFFICE_2007, mode
    algo = info.hash_algorithm.upper().replace("-", "")
    if algo == "SHA1" and info.key_bits == _KEY_BITS_128:
        return HashScheme.OFFICE_2010, mode
    if algo == "SHA512" and info.key_bits == _KEY_BITS_256:
        return HashScheme.OFFICE_2013, mode
    return None, None


def _default_candidates(app: str | None, password: str) -> list[str]:
    """Ordered password candidates for decrypt: the caller's, then app defaults.

    The empty string and the spec-fixed defaults (VelvetSweatshop for Excel,
    ``/01Hannes Ruescher/01`` for PowerPoint) cover the auto-encrypted files that
    round-trip an encrypted stream while opening with no prompt.
    """
    candidates = [password, ""]
    if app in (_LegacyApp.XLS, None):
        candidates.append(DEFAULT_PASSWORD_EXCEL)
    if app in (_LegacyApp.PPT, None):
        candidates.append(DEFAULT_PASSWORD_POWERPOINT)
    seen: set[str] = set()
    ordered: list[str] = []
    for candidate in candidates:
        if candidate not in seen:
            seen.add(candidate)
            ordered.append(candidate)
    return ordered


# --- In-place stream decryption (legacy) ---------------------------------------


def _rc4_params(open_info: _Rc4Open, block_size: int) -> Rc4StreamParams:
    """Build the per-app stream-walk parameters for :func:`rc4legacy.decrypt_stream`."""
    return Rc4StreamParams(scheme=open_info.scheme, key_bits=open_info.key_bits, block_size=block_size)


def _clear_fib_encryption(word_document: bytes) -> bytes:
    """Return the 68-byte FIB prefix with fEncrypted/fObfuscation and lKey cleared.

    Both the RC4 and XOR decode paths must mark the decoded WordDocument stream as
    plaintext ([MS-DOC] Section 2.5.2): the encryption flags are turned off and the
    ``IKey``/``lKey`` field is zeroed so nothing re-reads the (now stale) verifier.
    """
    header = bytearray(word_document[:_FIB_LEN])
    flags = struct.unpack_from("<H", header, _FIB_FLAGS_OFFSET)[0]
    flags &= ~(1 << _FIB_BIT_FENCRYPTED)
    flags &= ~(1 << _FIB_BIT_FOBFUSCATION)
    struct.pack_into("<H", header, _FIB_FLAGS_OFFSET, flags)
    struct.pack_into("<I", header, _FIB_IKEY_OFFSET, 0)
    return bytes(header)


def _doc_xor_password_ok(password: str, l_key: int) -> bool:
    """Whether ``password`` reproduces the stored Word 32-bit lKey verifier."""
    return _doc_xor_match(password, l_key) is not None


def _decrypt_summary_stream(ole: olefile.OleFileIO, password: str, open_info: _Rc4Open) -> dict[str, bytes]:
    """Decrypt the ``encryption`` stream of an RC4 CryptoAPI document in place, if it has one.

    RC4 CryptoAPI can keep the property-set streams (and, in Excel, a few more
    streams and storages) inside this stream ([MS-OFFCRYPTO] Section 2.3.5.4). The
    returned override is the stream at its original size with every region in
    plaintext; :func:`_restore_encrypted_summary` then moves the content back into
    real streams. RC4+MD5 has no such stream.

    Raises:
        UnreadableFileError: If the stream cannot be read or does not parse.

    """
    actual = _resolve_stream(ole, [_ENCRYPTED_SUMMARY])
    if actual is None or open_info.is_md5:
        return {}
    packed = _require_stream(ole, actual)
    try:
        plain = rc4legacy.decrypt_encrypted_summary(password, open_info.salt, open_info.key_bits, packed)
    except (ValueError, struct.error) as exc:
        msg = f"the encrypted summary stream {actual[0]!r} cannot be parsed: {exc}"
        raise UnreadableFileError(msg) from exc
    return {"/".join(actual): plain}


def _summary_node(entry: rc4legacy.EncryptedSummaryEntry) -> cfb.CfbNode:
    """Turn one unpacked summary entry into the stream or storage it restores."""
    if entry.is_stream:
        return cfb.CfbNode(name=entry.name, data=entry.data)
    storage = cfb.load(entry.data)  # a storage travels as a whole compound file
    storage.name = entry.name
    return storage


def _restore_encrypted_summary(out: Path, edits: dict[str, bytes]) -> None:
    """Move the content of a decrypted ``encryption`` stream back into real streams.

    While the properties are encrypted the document carries an empty placeholder
    DocumentSummaryInformation stream and no SummaryInformation stream. Putting
    the real streams back and dropping ``encryption`` adds and removes directory
    entries, which an in-place overwrite cannot do, so the container at ``out`` is
    rebuilt. ``edits`` are the stream overrides just written to ``out``; when no
    decrypted ``encryption`` stream is among them nothing happens.

    Raises:
        UnreadableFileError: If the decrypted stream does not hold a valid directory
            of streams, so the properties cannot be restored.

    """
    name = next((key for key in edits if key.lower() == _ENCRYPTED_SUMMARY), None)
    if name is None:
        return
    try:
        nodes = [_summary_node(entry) for entry in rc4legacy.read_encrypted_summary(edits[name])]
    except _PARSE_ERRORS as exc:
        msg = f"the decrypted {name!r} stream does not hold a readable directory of streams: {exc}"
        raise UnreadableFileError(msg) from exc
    root = cfb.load(out)
    root.remove([name])
    for node in nodes:
        root.remove([node.name])
        root.children.append(node)
    logger.debug("decrypt legacy: rebuilding the container to restore %d stream(s) from %r", len(nodes), name)
    out.write_bytes(cfb.serialize(root))


def _decrypt_doc_streams(ole: olefile.OleFileIO, password: str, open_info: _Rc4Open) -> dict[str, bytes]:
    """Decrypt every stream an RC4-encrypted Word document encrypts ([MS-DOC] Section 2.2.6.2 / 2.2.6.3).

    That is ``WordDocument`` beyond its 68-byte clear prefix, the Table stream, the
    ``Data`` stream when present and, for RC4 CryptoAPI with encrypted properties,
    the ``encryption`` stream.
    """
    params = _rc4_params(open_info, _DOC_BLOCK_SIZE)
    word_document, fib = _require_fib(ole)
    # Rebuild the FIB prefix in the clear, then splice in the decrypted body from 0x44 on.
    decrypted = rc4legacy.decrypt_stream(password, open_info.salt, word_document, params)
    result: dict[str, bytes] = {_WORD_DOCUMENT: _clear_fib_encryption(word_document) + decrypted[_FIB_LEN:]}
    table = _require_stream(ole, fib.table_stream)
    result[fib.table_stream] = rc4legacy.decrypt_stream(password, open_info.salt, table, params)
    data = _read_stream_strict(ole, "Data")
    if data is not None:
        result["Data"] = rc4legacy.decrypt_stream(password, open_info.salt, data, params)
    result.update(_decrypt_summary_stream(ole, password, open_info))
    return result


def _decode_doc_xor_document(ole: olefile.OleFileIO, password: str) -> dict[str, bytes] | None:
    """Decode an XOR-obfuscated Word document ([MS-DOC] Section 2.2.6.1) with ``password``.

    Returns the decoded ``WordDocument``, Table and ``Data`` streams, or ``None``
    when the document is not XOR-obfuscated.

    Raises:
        WrongPasswordError: If no reduction of the password reproduces ``lKey``.
        NotImplementedError: For an encrypted Word 6.0/95 document.

    """
    word_document, fib = _require_fib(ole)
    if fib.f_encrypted and fib.word6:
        raise NotImplementedError(_WORD6_ENCRYPTED)
    if not (fib.f_encrypted and fib.f_obfuscation):
        return None
    reduced = next((match for match in (_doc_xor_match(candidate, fib.l_key) for candidate in _default_candidates(_LegacyApp.DOC, password)) if match is not None), None)
    if reduced is None:
        msg = "incorrect password: candidate did not match the XOR lKey verifier"
        raise WrongPasswordError(msg)
    array = xor.create_xor_array_method1(reduced)
    # The first 68 bytes are stored untransformed; rebuild the FIB with the
    # encryption flags cleared and transform the rest at its true stream offset.
    result: dict[str, bytes] = {_WORD_DOCUMENT: _clear_fib_encryption(word_document) + xor.xor_transform_method2(word_document[_FIB_LEN:], array, _FIB_LEN)}
    result[fib.table_stream] = xor.xor_transform_method2(_require_stream(ole, fib.table_stream), array, 0)
    data = _read_stream_strict(ole, "Data")
    if data is not None:
        result["Data"] = xor.xor_transform_method2(data, array, 0)
    return result


def _doc_bypass_edits(ole: olefile.OleFileIO) -> dict[str, bytes]:
    """Stream overrides that lift the write reservation and the editing restrictions of a Word document.

    ``FibBase.fReadOnlyRecommended`` is only a prompt and is left as it is.

    Raises:
        NotImplementedError: If the document has a password to open, or is a
            protected Word 6.0/95 document; neither can be removed here.

    """
    word_document, fib = _require_fib(ole)
    if fib.f_encrypted:
        raise NotImplementedError(_DOC_OPEN_PROTECTED)
    if fib.word6:
        if _word6_protection_gates(word_document, fib):
            raise NotImplementedError(_WORD6_REPORT_ONLY)
        return {}
    edits: dict[str, bytes] = {}
    if fib.f_write_reservation:
        logger.debug("bypass doc: clearing fWriteReservation flag")
        data = bytearray(word_document)
        flags = struct.unpack_from("<H", data, _FIB_FLAGS_OFFSET)[0]
        struct.pack_into("<H", data, _FIB_FLAGS_OFFSET, flags & ~(1 << _FIB_BIT_FWRITERESERVATION))
        edits[_WORD_DOCUMENT] = bytes(data)
    table = _require_stream(ole, fib.table_stream)
    dop = _require_dop(word_document, table)
    if dop.protected:
        logger.debug("bypass doc: stripping Dop protection (lKeyProtDoc=0x%08x)", dop.l_key_prot_doc)
        edits[fib.table_stream] = _strip_dop_protection(table, dop)
    return edits


def _decrypt_xls_workbook(password: str, open_info: _Rc4Open, workbook: bytes) -> bytes:
    """Decrypt one RC4-encrypted BIFF stream, keeping what the format stores in the clear.

    The RC4 keystream runs over every byte of the stream in 1024-byte blocks
    ([MS-XLS] Section 2.2.10), so the whole stream is first decrypted by position.
    Then everything that was never encrypted is put back: each record header, the
    bodies of the exempt records, the ``lbPlyPos`` prefix of BoundSheet8 and any
    padding after the last record. A FilePass record is blanked (record type 0,
    body zeroed), which leaves an unencrypted stream of identical length.

    Raises:
        UnreadableFileError: If the record chain is damaged.

    """
    out = bytearray(rc4legacy.decrypt_stream(password, open_info.salt, workbook, _rc4_params(open_info, _XLS_BLOCK_SIZE)))
    end = 0
    for rt, offset, size in _iter_biff(workbook):
        end = offset + size
        out[offset - 4 : offset] = workbook[offset - 4 : offset]
        if rt == _RT_FILEPASS:
            _neutralize_filepass(out, (offset, size))
        elif rt in _BIFF_UNENCRYPTED:
            out[offset:end] = workbook[offset:end]
        elif rt == _RT_BOUNDSHEET8:
            if size < _BOUNDSHEET8_PLAINTEXT_PREFIX:
                msg = f"BoundSheet8 record at offset {offset - 4} is {size} bytes, shorter than its lbPlyPos field"
                raise UnreadableFileError(msg)
            out[offset : offset + _BOUNDSHEET8_PLAINTEXT_PREFIX] = workbook[offset : offset + _BOUNDSHEET8_PLAINTEXT_PREFIX]
    out[end:] = workbook[end:]
    return bytes(out)


def _decrypt_xls_streams(ole: olefile.OleFileIO, password: str, open_info: _Rc4Open) -> dict[str, bytes]:
    """Decrypt every stream an RC4-encrypted workbook encrypts ([MS-XLS] Section 2.2.10).

    That is the workbook stream, the ``Revision Log``, the PivotCache streams and,
    for RC4 CryptoAPI with encrypted properties, the ``encryption`` stream.
    """
    name, _ = _require_workbook(ole)
    result = _decode_xls_streams(ole, name, _BiffCipher(password=password, open_info=open_info))
    result.update(_decrypt_summary_stream(ole, password, open_info))
    return result


_PRE_BIFF8_ENCRYPTED: Final = "Excel 5.0/95 XOR obfuscation is not handled: the workbook cannot be decoded"
_XLS_OPEN_PROTECTED: Final = "the workbook has a password to open that cannot be recovered from the file, which bypass cannot remove -- decrypt it with the password first"
_XLS_SUMMARY_NEEDS_DECRYPT: Final = "the workbook opens with the built-in default password but keeps its properties in an encrypted stream; decrypt it first (no password needed), then bypass the result"


def _decode_xls_xor_document(ole: olefile.OleFileIO, password: str) -> dict[str, bytes] | None:
    """Decode an XOR-obfuscated workbook with ``password``; ``None`` when it has no FilePass.

    Without a password (the empty string) the obfuscation array is rebuilt from the
    file itself when that is possible, since the scramble is keyless.

    Raises:
        WrongPasswordError: If the password does not match the stored verifier.
        NotImplementedError: For the Excel 5.0/95 FilePass.

    """
    name, workbook = _require_workbook(ole)
    filepass = _xls_filepass(workbook)
    if filepass is None:
        return None
    if filepass.pre_biff8:
        raise NotImplementedError(_PRE_BIFF8_ENCRYPTED)
    try:
        cipher = _xls_xor_cipher(filepass, password)
    except WrongPasswordError:
        keyless = None if password else _xls_keyless_cipher(workbook, filepass)
        if keyless is None:
            raise
        cipher = keyless
    return _decode_xls_streams(ole, name, cipher)


def _xls_bypass_edits(ole: olefile.OleFileIO) -> dict[str, bytes]:
    """Stream overrides that lift every removable protection of a workbook.

    A workbook that is XOR-obfuscated, or RC4-encrypted with the password Excel
    applies by itself, is decoded first -- all of its encrypted streams -- and the
    protection behind it is then stripped.

    Raises:
        NotImplementedError: If the workbook needs a password to open that the file
            does not give away, or keeps its properties in an encrypted stream.

    """
    name, workbook = _require_workbook(ole)
    filepass = _xls_filepass(workbook)
    if filepass is None:
        stripped = _strip_xls_protection(workbook)
        return {} if stripped is None else {name: stripped}
    cipher = _xls_keyless_cipher(workbook, filepass)
    if cipher is None:
        raise NotImplementedError(_PRE_BIFF8_ENCRYPTED if filepass.pre_biff8 else _XLS_OPEN_PROTECTED)
    if cipher.open_info is not None and not cipher.open_info.is_md5 and _resolve_stream(ole, [_ENCRYPTED_SUMMARY]) is not None:
        raise NotImplementedError(_XLS_SUMMARY_NEEDS_DECRYPT)
    logger.debug("bypass xls: decoding %s before stripping", "RC4 with the default password" if cipher.open_info is not None else "XOR obfuscation")
    edits = _decode_xls_streams(ole, name, cipher)
    stripped = _strip_xls_protection(edits[name])
    if stripped is not None:
        edits[name] = stripped
    return edits


# --- PowerPoint stream decryption ([MS-PPT] Section 2.3.7) ---------------------


def _ppt_rc4(password: str, open_info: _Rc4Open, block: int, data: bytes) -> bytes:
    """RC4-decrypt ``data`` as one run under the key for ``block`` ([MS-OFFCRYPTO] Section 2.3.5.2)."""
    params = Rc4StreamParams(scheme=Rc4Scheme.CRYPTOAPI, key_bits=open_info.key_bits, block_size=max(len(data), 1), first_block=block)
    return rc4legacy.decrypt_stream(password, open_info.salt, data, params)


def _ppt_decrypt_objects(password: str, open_info: _Rc4Open, chain: _PptEditChain, ppt: bytes) -> bytes:
    """Return the PowerPoint Document stream with every persist object decrypted in place.

    Each persist object is one RC4 run keyed by its persist object identifier, covering
    exactly ``8 + recLen`` bytes from its directory offset, where ``recLen`` is read from
    the object's own decrypted header. The CryptSession10Container is the object named
    by ``encryptSessionPersistIdRef``; it, the UserEditAtom and the PersistDirectoryAtom
    are stored in clear and are left untouched.
    """
    out = bytearray(ppt)
    spans: list[tuple[int, int]] = []
    for persist_id, offset in chain.directory.items():
        if persist_id == chain.encrypt_session_persist_id_ref:
            continue
        if offset + _PPT_RH_LEN > len(ppt):
            msg = f"persist object {persist_id} at offset {offset} lies outside the PowerPoint Document stream"
            raise UnreadableFileError(msg)
        header = _ppt_rc4(password, open_info, persist_id, ppt[offset : offset + _PPT_RH_LEN])
        end = offset + _PPT_RH_LEN + int(struct.unpack_from("<I", header, 4)[0])
        if end > len(ppt):
            msg = f"persist object {persist_id} at offset {offset} decrypts to a record that runs past the end of the stream"
            raise UnreadableFileError(msg)
        out[offset:end] = _ppt_rc4(password, open_info, persist_id, ppt[offset:end])
        spans.append((offset, end))
    spans.sort()
    if any(following[0] < current[1] for current, following in itertools.pairwise(spans)):
        msg = "persist objects of the PowerPoint Document stream overlap"
        raise UnreadableFileError(msg)
    return bytes(out)


def _ppt_pack_persist_directory(directory: dict[int, int]) -> bytes:
    """Serialise a persist object directory as one PersistDirectoryAtom ([MS-PPT] Section 2.3.4)."""
    body = bytearray()
    identifiers = sorted(directory)
    start = 0
    while start < len(identifiers):
        stop = start + 1
        while stop < len(identifiers) and identifiers[stop] == identifiers[stop - 1] + 1 and stop - start < _PERSIST_COUNT_MAX:
            stop += 1
        body += struct.pack("<I", identifiers[start] | ((stop - start) << _PERSIST_COUNT_SHIFT))
        for persist_id in identifiers[start:stop]:
            body += struct.pack("<I", directory[persist_id])
        start = stop
    return struct.pack("<HHI", 0, _RT_PERSISTDIRECTORYATOM, len(body)) + bytes(body)


def _ppt_rebuild_plain(plain: bytes, chain: _PptEditChain) -> tuple[bytes, int]:
    """Lay the decrypted persist objects out as an unencrypted stream; return it with its edit offset.

    The result is the shape PowerPoint writes for an unencrypted document: the persist
    objects in their original order without the CryptSession10Container, one
    PersistDirectoryAtom, and one UserEditAtom of ``recLen`` 0x1C, which has no
    ``encryptSessionPersistIdRef`` ([MS-PPT] Section 2.3.3).
    """
    out = bytearray()
    directory: dict[int, int] = {}
    for persist_id, offset in sorted(chain.directory.items(), key=lambda item: item[1]):
        if persist_id == chain.encrypt_session_persist_id_ref:
            continue
        record = _ppt_record_at(plain, offset, len(plain))
        directory[persist_id] = len(out)
        out += plain[offset : record.end]
    directory_offset = len(out)
    out += _ppt_pack_persist_directory(directory)
    edit_offset = len(out)
    body_start = chain.current_edit_offset + _PPT_RH_LEN
    body = bytearray(plain[body_start : body_start + _USEREDITATOM_BODY_LEN])
    struct.pack_into("<II", body, _USEREDIT_LAST_EDIT_OFFSET, 0, directory_offset)
    out += struct.pack("<HHI", 0, _RT_USEREDITATOM, _USEREDITATOM_PLAIN_LEN) + bytes(body)
    return bytes(out), edit_offset


def _ppt_plain_current_user(current_user: bytes, edit_offset: int) -> bytes:
    """Return the CurrentUserAtom marked unencrypted and pointing at ``edit_offset`` ([MS-PPT] Section 2.3.2)."""
    out = bytearray(current_user)
    struct.pack_into("<II", out, _CURRENTUSER_HEADER_TOKEN_OFFSET, _CURRENTUSER_TOKEN_PLAIN, edit_offset)
    return bytes(out)


def _blip_field_widths(rec_type: int, rec_instance: int, rec_len: int) -> list[int]:
    """Return the widths of the fields that follow the header of an OfficeArt blip record.

    One or two 16-byte UIDs (the low bit of ``recInstance`` selects two), then the
    34-byte metafile header or the 1-byte tag, then the image data ([MS-ODRAW] Section
    2.2.24-2.2.30).
    """
    if rec_type == _OFFICEART_FBSE:
        msg = "the Pictures stream holds an OfficeArtFBSE record; decrypting that record form is not supported"
        raise NotImplementedError(msg)
    layout = _BLIP_LAYOUT.get(rec_type)
    if layout is None or (rec_instance & ~1) not in layout[0]:
        msg = f"Pictures stream record 0x{rec_type:04X} (instance 0x{rec_instance:03X}) is not an OfficeArt blip after decryption"
        raise UnreadableFileError(msg)
    widths = [_BLIP_UID_LEN] * (1 + (rec_instance & 1)) + [layout[1]]
    if sum(widths) > rec_len:
        msg = f"OfficeArt blip 0x{rec_type:04X} is shorter than its fixed fields"
        raise UnreadableFileError(msg)
    return [*widths, rec_len - sum(widths)]


def _ppt_decrypt_pictures(password: str, open_info: _Rc4Open, pictures: bytes) -> bytes:
    """Decrypt the ``Pictures`` stream ([MS-PPT] Section 2.3.7).

    The stream is an array of OfficeArt blip records. Every field of a record -- the
    header, each UID, the metafile header or tag byte, and the image data -- is
    encrypted on its own under the key for block 0, so the cipher restarts at each
    field boundary.
    """
    out = bytearray()
    pos = 0
    while pos + _PPT_RH_LEN <= len(pictures):
        header = _ppt_rc4(password, open_info, 0, pictures[pos : pos + _PPT_RH_LEN])
        ver_instance, rec_type, rec_len = struct.unpack("<HHI", header)
        widths = _blip_field_widths(rec_type, ver_instance >> 4, rec_len)
        end = pos + _PPT_RH_LEN + rec_len
        if end > len(pictures):
            msg = f"OfficeArt blip at offset {pos} of the Pictures stream runs past the end of the stream"
            raise UnreadableFileError(msg)
        out += header
        pos += _PPT_RH_LEN
        for width in widths:
            out += _ppt_rc4(password, open_info, 0, pictures[pos : pos + width])
            pos += width
    return bytes(out) + pictures[pos:]


@dataclass(frozen=True)
class _SummaryStream:
    """One EncryptedStreamDescriptor of the encrypted summary stream ([MS-OFFCRYPTO] Section 2.3.5.3)."""

    offset: int
    size: int
    block: int
    is_stream: bool
    name: str


def _summary_descriptors(array: bytes) -> list[_SummaryStream]:
    """Parse the decrypted ``EncryptedStreamDescriptorCount`` + descriptor array."""
    count, pos = _read_u32(array, 0)
    descriptors: list[_SummaryStream] = []
    for _ in range(count):
        if pos + _SUMMARY_DESCRIPTOR_FIXED_LEN > len(array):
            msg = "EncryptedStreamDescriptor array is truncated"
            raise ValueError(msg)
        offset, size, block, name_size, flags = struct.unpack_from("<IIHBB", array, pos)
        pos += _SUMMARY_DESCRIPTOR_FIXED_LEN
        name_end = pos + 2 * name_size
        if name_end + 2 > len(array):
            msg = "EncryptedStreamDescriptor name is truncated"
            raise ValueError(msg)
        name = array[pos:name_end].decode("utf-16-le")
        descriptors.append(_SummaryStream(offset=offset, size=size, block=block, is_stream=bool(flags & _SUMMARY_FLAG_STREAM), name=name))
        pos = name_end + 2  # the name is followed by a UTF-16 terminator
    return descriptors


def _ppt_decrypt_summary(password: str, open_info: _Rc4Open, blob: bytes) -> dict[str, bytes]:
    r"""Decrypt the property-set streams held in ``EncryptedSummary`` ([MS-OFFCRYPTO] Section 2.3.5.4).

    The stream opens with the offset and size of the descriptor array. That 8-byte
    header and the array (a count, then one descriptor per stream) are each encrypted
    as their own run under block 0; each described stream is encrypted under its
    descriptor's block number. Returns
    ``{stream name: content}``, normally ``\x05SummaryInformation`` and
    ``\x05DocumentSummaryInformation``.
    """
    try:
        header = _ppt_rc4(password, open_info, 0, blob[:_SUMMARY_HEADER_LEN])
        array_offset, _ = _read_u32(header, 0)
        array_size, _ = _read_u32(header, 4)
        if array_offset < _SUMMARY_HEADER_LEN or array_offset + array_size > len(blob):
            msg = "descriptor array lies outside the stream"
            raise ValueError(msg)
        descriptors = _summary_descriptors(_ppt_rc4(password, open_info, 0, blob[array_offset : array_offset + array_size]))
    except _STRUCTURE_ERRORS as exc:
        msg = f"{_PPT_ENCRYPTED_SUMMARY} stream cannot be parsed: {exc}"
        raise UnreadableFileError(msg) from exc
    streams: dict[str, bytes] = {}
    for descriptor in descriptors:
        if not descriptor.is_stream:
            msg = f"{_PPT_ENCRYPTED_SUMMARY} holds the encrypted storage {descriptor.name!r}; restoring storages is not supported"
            raise NotImplementedError(msg)
        if not descriptor.name or "/" in descriptor.name or descriptor.offset + descriptor.size > len(blob):
            msg = f"{_PPT_ENCRYPTED_SUMMARY} descriptor {descriptor.name!r} lies outside the stream"
            raise UnreadableFileError(msg)
        streams[descriptor.name] = _ppt_rc4(password, open_info, descriptor.block, blob[descriptor.offset : descriptor.offset + descriptor.size])
    return streams


# --- Gate construction ---------------------------------------------------------


def _rc4_open_gate(app: str, open_info: _Rc4Open, opens_with_default: str | None) -> Gate:
    """Build the Open-password gate for a legacy RC4 scheme."""
    where = {
        _LegacyApp.DOC: "WordDocument FibBase + Table stream encryption header",
        _LegacyApp.XLS: "Workbook FilePass record (rt=0x2F)",
        _LegacyApp.PPT: "CryptSession10Container via Current User -> UserEditAtom",
    }[app]
    mode = open_info.hashcat_mode
    # A key size without a hashcat mode has no hash-line scheme either: the gate is a
    # gap, like an agile tuple no mode ingests.
    scheme = None if mode is None else open_info.hash_scheme
    if opens_with_default is not None:
        return Gate(gate=GateType.OPEN, recovery=RecoveryClass.DEFAULT, scheme=scheme, hashcat_mode=mode, where=where, note=f"opens with the default password {opens_with_default!r}")
    if mode is None:
        note = f"{open_info.key_bits}-bit RC4 (CryptoAPI) -- GAP: no hashcat mode handles a {open_info.key_bits}-bit key (9800 covers 40 and 128 bits only); verifying and decrypting with a known password still work"
        return Gate(gate=GateType.OPEN, recovery=RecoveryClass.CRACK, where=where, note=note)
    recovery = RecoveryClass.KEYSPACE if open_info.is_forty_bit else RecoveryClass.CRACK
    note = "40-bit RC4 -- brute the 2^40 key directly (faster than the password)" if open_info.is_forty_bit else f"{open_info.key_bits}-bit RC4 -- extract and crack the SHA-1 verifier"
    return Gate(gate=GateType.OPEN, recovery=recovery, scheme=scheme, hashcat_mode=mode, where=where, note=note)


def _signature_gate(names: set[str]) -> Gate | None:
    """Build the digital-signature gate when a binary-format signature part is present.

    A binary document carries its signatures in the ``_signatures`` stream (CryptoAPI
    form, [MS-OFFCRYPTO] Section 2.5.1), the ``_xmlsignatures`` storage (XML-DSig form,
    Section 2.5.2), or both.
    """
    found = [name for name in (_SIGNATURES, _XML_SIGNATURES) if _has_stream(names, name)]
    if not found:
        return None
    return Gate(gate=GateType.SIGNATURE, recovery=RecoveryClass.NONE, where=" + ".join(found), note="public-key integrity -- run `opt bypass --remove-signatures` to drop the claim; never recoverable")


def _mpp_gate(gate_type: GateType, state: mpp_crypto.PasswordState, label: str) -> Gate | None:
    """Build the gate for one Project password (open or write-reservation), or ``None`` when it is not set."""
    if not state.present:
        return None
    kind = "open" if gate_type is GateType.OPEN else "write-reservation"
    if state.password is not None:
        note = f"DECODE: {label} {kind} password recovered directly from the Props stream ({len(state.password)} chars)"
        return Gate(gate=gate_type, recovery=RecoveryClass.DECODE, where=f"{label} Props stream password block (XOR mask + fixed permutation)", note=note)
    note = f"{label} {kind} password is set, but this Project format is not handled: its password scheme is not implemented, so nothing can be decoded, extracted or removed (only MPP9 / Project 2000-2003 is supported)"
    return Gate(gate=gate_type, recovery=RecoveryClass.CRACK, where=f"{label} Props stream PASSWORD_FLAG", note=note)


# --- Container output ----------------------------------------------------------


@contextlib.contextmanager
def _open_container(path: Path) -> Generator[olefile.OleFileIO, None, None]:
    """Open a compound file; one that cannot be opened is unreadable, not unprotected."""
    try:
        ole = olefile.OleFileIO(str(path))
    except _PARSE_ERRORS as exc:
        raise UnreadableFileError(_unreadable(exc)) from exc
    with ole:
        yield ole


def _unreadable(exc: BaseException) -> str:
    """Word a container parse failure for :class:`UnreadableFileError`."""
    return f"compound file cannot be read: {exc}"


def _write_container(path: Path, out: Path, edits: dict[str, bytes | None]) -> None:
    """Apply stream ``edits`` to the copy of ``path`` already at ``out``.

    ``edits`` maps a ``/``-joined entry path to its new content, or to ``None`` to delete
    the stream or storage. When every edit keeps an existing stream at its size the
    bytes are overwritten in place, leaving the rest of the file untouched. Any other
    edit needs a different sector layout, so the whole compound file is rebuilt from
    the storage tree of ``path``.
    """
    try:
        with olefile.OleFileIO(str(path)) as ole:
            in_place = all(data is not None and _same_size_stream(ole, name, data) for name, data in edits.items())
            tree = None if in_place else cfb.read_tree(ole)
    except _PARSE_ERRORS as exc:
        raise UnreadableFileError(_unreadable(exc)) from exc
    if tree is None:
        with olefile.OleFileIO(str(out), write_mode=True) as out_ole:
            for name, data in edits.items():
                logger.debug("writing %s in place (%d bytes)", name, len(data or b""))
                out_ole.write_stream(name.split("/"), data)
        return
    for name, data in edits.items():
        logger.debug("rebuilding container: %s %s", "deleting" if data is None else "storing", name)
        if data is None:
            tree.remove(name.split("/"))
        else:
            tree.put_stream(name.split("/"), data)
    out.write_bytes(cfb.serialize(tree))


def _same_size_stream(ole: olefile.OleFileIO, name: str, data: bytes) -> bool:
    """Whether ``name`` is an existing stream whose size equals ``len(data)``."""
    parts = name.split("/")
    if not ole.exists(parts) or ole.get_type(parts) != olefile.STGTY_STREAM:
        return False
    return int(ole.get_size(parts)) == len(data)


class OleHandler(FormatHandler):
    """Handler for the OLE Compound File Binary container ([MS-CFB])."""

    container = ContainerKind.OLE_CFB

    # --- Public API ------------------------------------------------------------

    @override
    def is_encrypted(self, path: Path) -> bool:
        """Report document-open encryption that needs a key (see module docstring)."""
        try:
            with olefile.OleFileIO(str(path)) as ole:
                names = _stream_names(ole)
                if _has_stream(names, _ENCRYPTION_INFO):
                    logger.debug("is_encrypted: EncryptionInfo present (modern wrapper)")
                    return True  # modern wrapper: the OPC package is AES-encrypted
                result = self._legacy_needs_key(ole, names)
                logger.debug("is_encrypted: legacy_needs_key=%s", result)
                return result
        except _PARSE_ERRORS as exc:
            raise UnreadableFileError(_unreadable(exc)) from exc

    @override
    def gates(self, path: Path) -> list[Gate]:
        """Enumerate every password/permission gate present in ``path``."""
        try:
            with olefile.OleFileIO(str(path)) as ole:
                names = _stream_names(ole)
                if _has_stream(names, _ENCRYPTION_INFO):
                    logger.debug("gates: routing=modern")
                    gates = self._modern_gates(ole)
                    logger.debug("gates: %d gates enumerated", len(gates))
                    return gates
                logger.debug("gates: routing=legacy")
                gates = self._legacy_gates(ole, names)
                logger.debug("gates: %d gates enumerated", len(gates))
                return gates
        except _PARSE_ERRORS as exc:
            raise UnreadableFileError(_unreadable(exc)) from exc

    @override
    def extract(self, path: Path) -> list[ExtractedHash]:
        """Extract crackable hash lines (open hash + VBA 110)."""
        try:
            with olefile.OleFileIO(str(path)) as ole:
                names = _stream_names(ole)
                if _has_stream(names, _ENCRYPTION_INFO):
                    logger.debug("extract: routing=modern")
                    hashes = self._modern_hashes(ole)
                else:
                    logger.debug("extract: routing=legacy")
                    hashes = self._legacy_hashes(ole, names)
                logger.debug("extract: %d hashes", len(hashes))
                return hashes
        except _PARSE_ERRORS as exc:
            raise UnreadableFileError(_unreadable(exc)) from exc

    @override
    def bypass(self, path: Path, out: Path, *, remove_signatures: bool = False) -> int:
        """Copy ``path`` to ``out`` with removable (non-encrypting) protection cleared.

        The edits are computed from the input BEFORE ``out`` is written, so an honest
        failure (e.g. an XOR-obfuscated workbook whose array cannot be reconstructed)
        raises out of here instead of silently leaving a byte-identical copy behind.

        When ``remove_signatures`` is set, the ``_signatures`` stream and the
        ``_xmlsignatures`` storage are deleted, leaving an unsigned document -- opt-in
        and destructive.

        Edits that keep every stream at its size are written in place on a copy; an
        edit that resizes, adds or deletes a stream is written as a rebuilt compound
        file.
        """
        try:
            with olefile.OleFileIO(str(path)) as ole:
                names = _stream_names(ole)
                app = _classify_legacy(names)
        except _PARSE_ERRORS as exc:
            # A copy of a file that could not be read is not a bypass of anything.
            raise UnreadableFileError(_unreadable(exc)) from exc
        edits = self._bypass_edits(path, app, remove_signatures=remove_signatures)  # may raise ValueError on an honest failure
        logger.debug("bypass: app=%s edits=%d", app or "unknown", len(edits))
        shutil.copyfile(str(path), str(out))
        if not edits:
            return 0  # nothing removable -- a faithful copy is still the correct output
        _write_container(path, out, edits)
        return len(edits)

    @override
    def decrypt(self, path: Path, out: Path, password: str) -> None:
        """Decrypt the document-open gate to ``out`` (raises ``WrongPasswordError`` if the password is wrong)."""
        with _open_container(path) as ole:
            names = _stream_names(ole)
            if _has_stream(names, _ENCRYPTION_INFO):
                logger.debug("decrypt: routing=modern")
                self._decrypt_modern(ole, out, password)
                return
            app = _classify_legacy(names)
            logger.debug("decrypt: routing=legacy app=%s", app)
            if _rights_managed_streams(ole, names):
                msg = "rights-managed (IRM) content is encrypted with a key issued by the rights-management server; it cannot be decrypted with a password"
                raise NotImplementedError(msg)
            if app == _LegacyApp.PPT:
                self._decrypt_ppt(ole, path, out, password)
                return
            self._decrypt_legacy(ole, path, out, password, app)

    # --- Modern wrapper --------------------------------------------------------

    def _modern_info(self, ole: olefile.OleFileIO) -> ecma376.EncryptionInfo | None:
        """Parse the EncryptionInfo stream, or ``None`` for CryptoAPI-RC4/IRM."""
        blob = _read_stream(ole, _ENCRYPTION_INFO)
        if blob is None:
            return None
        try:
            return ecma376.parse_encryption_info(blob)
        except ValueError:
            return None

    def _modern_gates(self, ole: olefile.OleFileIO) -> list[Gate]:
        """Build the Open gate for a modern encrypted package."""
        try:
            info = self._modern_info(ole)
        except ecma376.UnsupportedEncryptionError as exc:
            # A valid descriptor with no password key encryptor: encrypted, and not with a password.
            return [Gate(gate=GateType.OPEN, recovery=RecoveryClass.NONE, where=_ENCRYPTION_INFO, note=str(exc))]
        if info is None:
            return self._modern_gate_fallback(ole)
        scheme, mode = _modern_scheme(info)
        opens_with_default = self._modern_default(info)
        if opens_with_default is not None:
            return [Gate(gate=GateType.OPEN, recovery=RecoveryClass.DEFAULT, scheme=scheme, hashcat_mode=mode, where=_ENCRYPTION_INFO, note=f"opens with the default password {opens_with_default!r}")]
        recovery = RecoveryClass.CRACK
        note = "" if mode is not None else "no hashcat mode loads these encryption parameters; only the self-describing hash line exists"
        return [Gate(gate=GateType.OPEN, recovery=recovery, scheme=scheme, hashcat_mode=mode, where=_ENCRYPTION_INFO, note=note)]

    def _wrapped_rc4(self, ole: olefile.OleFileIO) -> _Rc4Open | None:
        """Read an EncryptionInfo stream that is not ECMA-376 password encryption.

        Returns the RC4 CryptoAPI parameters, or ``None`` for extensible encryption
        ([MS-OFFCRYPTO] Section 2.3.4.6), where a third-party provider module holds
        the key and there is no password verifier to read.

        Raises:
            UnreadableFileError: The stream cannot be read or is none of the
                defined forms. The package is encrypted either way, so it must
                never be reported as unprotected.

        """
        blob = _read_stream(ole, _ENCRYPTION_INFO)
        if blob is None or len(blob) < _ENC_VERSION_LEN:
            msg = f"the {_ENCRYPTION_INFO} stream cannot be read, so the encryption of this package cannot be identified"
            raise UnreadableFileError(msg)
        v_major, v_minor = struct.unpack_from("<HH", blob, 0)
        if v_minor == _VERSION_MINOR_EXTENSIBLE:
            return None
        open_info = _rc4_open_from_cryptoapi(blob, b"")
        if open_info is None:
            msg = f"the {_ENCRYPTION_INFO} stream (version {v_major}.{v_minor}) is not a recognised encryption descriptor; the package is encrypted but its parameters cannot be read"
            raise UnreadableFileError(msg)
        return open_info

    def _modern_gate_fallback(self, ole: olefile.OleFileIO) -> list[Gate]:
        """Gate for the RC4 CryptoAPI and extensible-encryption cases parse_encryption_info rejects."""
        open_info = self._wrapped_rc4(ole)
        if open_info is None:
            note = "extensible encryption: the package key comes from a third-party encryption provider, not from a password this tool can test"
            return [Gate(gate=GateType.OPEN, recovery=RecoveryClass.NONE, where=_ENCRYPTION_INFO, note=note)]
        return [Gate(gate=GateType.OPEN, recovery=RecoveryClass.CRACK, scheme=open_info.hash_scheme, hashcat_mode=open_info.hashcat_mode, where=_ENCRYPTION_INFO, note="CryptoAPI-RC4 inside a modern wrapper")]

    def _modern_default(self, info: ecma376.EncryptionInfo) -> str | None:
        """Return the default password that opens ``info``, or ``None``.

        Skips the probe when the KDF work factor is implausibly high: read-only
        triage must not run an attacker-controlled spin loop (a crafted file could
        set spinCount into the hundreds of millions). Office default-encrypted files
        use spinCount 100000, well under the bound.
        """
        if info.spin_count > _MAX_DEFAULT_PROBE_SPIN:
            return None
        for candidate in ("", DEFAULT_PASSWORD_EXCEL, DEFAULT_PASSWORD_POWERPOINT):
            try:
                if ecma376.verify_password(info, candidate):
                    return candidate
            except ValueError:
                return None
        return None

    def _modern_hashes(self, ole: olefile.OleFileIO) -> list[ExtractedHash]:
        """Emit the ``$office$`` (or CryptoAPI ``$oldoffice$``) line for the wrapper."""
        try:
            info = self._modern_info(ole)
        except ecma376.UnsupportedEncryptionError:
            return []  # no password wraps the package key, so there is no password hash
        if info is None:
            return self._modern_hash_fallback(ole)
        scheme, mode = _modern_scheme(info)
        opt_line = ecma376.unified_office_line(info)
        if scheme is None or mode is None:
            # No hashcat mode loads this descriptor, so only the self-describing line exists;
            # OFFICE_2013 is the agile family label for a tuple with no name of its own.
            return [ExtractedHash(scheme=scheme or HashScheme.OFFICE_2013, hashcat_mode=None, value=opt_line, gate=GateType.OPEN, opt_value=opt_line)]
        return [ExtractedHash(scheme=scheme, hashcat_mode=mode, value=ecma376.office_hash_line(info), gate=GateType.OPEN, opt_value=opt_line)]

    def _modern_hash_fallback(self, ole: olefile.OleFileIO) -> list[ExtractedHash]:
        """Emit a CryptoAPI-RC4 ``$oldoffice$`` line for the rare wrapped-RC4 case (none for extensible encryption)."""
        open_info = self._wrapped_rc4(ole)
        if open_info is None:
            return []
        opt_line = rc4legacy.unified_rc4_office_line(open_info.scheme, open_info.salt, open_info.key_bits, open_info.enc_verifier, open_info.enc_verifier_hash)
        return [ExtractedHash(scheme=open_info.hash_scheme, hashcat_mode=open_info.hashcat_mode, value=open_info.hash_line(), gate=GateType.OPEN, opt_value=opt_line)]

    def _decrypt_modern(self, ole: olefile.OleFileIO, out: Path, password: str) -> None:
        """Decrypt the modern wrapper to the plaintext OPC ZIP at ``out``."""
        logger.debug("decrypt modern: parsing EncryptionInfo")
        info = self._modern_info(ole)
        if info is None:
            msg = "the package uses RC4 CryptoAPI or extensible encryption, not ECMA-376 password encryption; decrypting it is not supported"
            raise NotImplementedError(msg)
        package = _read_stream(ole, _ENCRYPTED_PACKAGE)
        if package is None:
            msg = f"the package has an {_ENCRYPTION_INFO} stream but no readable {_ENCRYPTED_PACKAGE} stream"
            raise UnreadableFileError(msg)
        logger.debug("decrypt modern: EncryptedPackage is %d bytes", len(package))
        for candidate in _default_candidates(None, password):
            try:
                plaintext = ecma376.decrypt_package(info, candidate, package)
            except WrongPasswordError:
                continue
            logger.debug("decrypt modern: password accepted, writing %d bytes to %s", len(plaintext), out)
            out.write_bytes(plaintext)
            return
        msg = "incorrect password: no candidate opened the package"
        raise WrongPasswordError(msg)

    # --- Legacy binary ---------------------------------------------------------

    def _legacy_needs_key(self, ole: olefile.OleFileIO, names: set[str]) -> bool:
        """Whether a legacy document carries a keyed (RC4) open scheme."""
        app = _classify_legacy(names)
        if _rights_managed_streams(ole, names):
            return True  # the content is ciphertext whose key the rights-management server holds
        if app == _LegacyApp.DOC:
            fib = _require_fib(ole)[1]
            return bool(fib.f_encrypted and not fib.f_obfuscation and not fib.word6)
        if app == _LegacyApp.XLS:
            return _xls_open(_require_workbook(ole)[1]) is not None
        if app == _LegacyApp.PPT:
            return self._ppt_open_info(ole) is not None
        if app == _LegacyApp.MPP:
            mpp_dir, props = self._mpp_props(ole)
            state = mpp_crypto.open_password_state(props, mpp_dir)
            return state.present and not state.handled  # the MPP9 password is a keyless decode
        return False

    def _ppt_open_info(self, ole: olefile.OleFileIO) -> _Rc4Open | None:
        """Read the two PowerPoint streams and parse the open descriptor."""
        with _reading("PowerPoint Document stream"):
            return _ppt_open(*_ppt_streams(ole))

    def _ppt_plain_document(self, ole: olefile.OleFileIO) -> tuple[bytes, bytes] | None:
        """Return the Current User stream and the PowerPoint Document stream with its persist objects in clear.

        An unencrypted presentation is returned as stored. One encrypted under the
        built-in default password -- which PowerPoint applies on its own when only a
        modify password is set -- is decrypted in memory, keeping every offset. ``None``
        means the persist objects are encrypted under a password that is not known here.
        """
        with _reading("PowerPoint Document stream"):
            current_user, ppt = _ppt_streams(ole)
            open_info = _ppt_open(current_user, ppt)
            if open_info is None:
                return current_user, ppt
            password = self._legacy_default(_LegacyApp.PPT, open_info)
            if password is None:
                return None
            return current_user, _ppt_decrypt_objects(password, open_info, _ppt_build_chain(current_user, ppt), ppt)

    def _legacy_open_info(self, ole: olefile.OleFileIO, app: str | None) -> _Rc4Open | None:
        """Dispatch to the per-app RC4 open-descriptor parser."""
        if app == _LegacyApp.DOC:
            return _doc_open(ole, _require_fib(ole)[1])
        if app == _LegacyApp.XLS:
            return _xls_open(_require_workbook(ole)[1])
        if app == _LegacyApp.PPT:
            return self._ppt_open_info(ole)
        # MPP uses a proprietary Props-based password scheme, not [MS-OFFCRYPTO] RC4.
        return None

    def _legacy_open_gate(self, ole: olefile.OleFileIO, app: str) -> Gate | None:
        """Build the Open gate for a legacy document (RC4 or XOR)."""
        open_info = self._legacy_open_info(ole, app)
        if open_info is not None:
            logger.debug("open gate: %s keyBits=%d", open_info.scheme.value, open_info.key_bits)
            opens_with = self._legacy_default(app, open_info)
            if opens_with is not None:
                logger.debug("open gate: opens with default password")
            return _rc4_open_gate(app, open_info, opens_with)
        if app == _LegacyApp.XLS:
            return _xls_obfuscation_gate(_require_workbook(ole)[1])
        if app == _LegacyApp.DOC:
            return _doc_obfuscation_gate(_require_fib(ole)[1])
        if app == _LegacyApp.MPP:
            return self._mpp_open_gate(ole)
        return None

    def _mpp_props(self, ole: olefile.OleFileIO) -> tuple[str, dict[int, bytes]]:
        """Return the format marker and the parsed Props stream of a Project file."""
        mpp_dir = mpp_crypto.detect_mpp_version(ole)
        if mpp_dir is None:
            msg = "Project file has no readable format directory"
            raise UnreadableFileError(msg)
        try:
            return mpp_dir, mpp_crypto.read_props(ole, mpp_dir)
        except ValueError as exc:
            raise UnreadableFileError(str(exc)) from exc

    def _mpp_open_gate(self, ole: olefile.OleFileIO) -> Gate | None:
        """Build the open-password gate of a Project file.

        MPP9 stores the password reversibly in its Props stream (DECODE). MPP12 and
        MPP14 use a scheme that is not implemented; they are reported as protected
        and not handled, never decoded with the MPP9 algorithm.
        """
        mpp_dir, props = self._mpp_props(ole)
        return _mpp_gate(GateType.OPEN, mpp_crypto.open_password_state(props, mpp_dir), mpp_crypto.format_label(mpp_dir))

    def _mpp_protection_gates(self, ole: olefile.OleFileIO) -> list[Gate]:
        """Build the write-reservation gate of a Project file (decoded for MPP9 only)."""
        mpp_dir, props = self._mpp_props(ole)
        gate = _mpp_gate(GateType.MODIFY, mpp_crypto.write_password_state(props, mpp_dir), mpp_crypto.format_label(mpp_dir))
        return [gate] if gate is not None else []

    def _bypass_mpp(self, ole: olefile.OleFileIO) -> None:
        """Refuse a Project file that carries a password: none of its password forms can be removed."""
        mpp_dir, props = self._mpp_props(ole)
        states = (mpp_crypto.open_password_state(props, mpp_dir), mpp_crypto.write_password_state(props, mpp_dir))
        if any(state.present for state in states):
            msg = f"{mpp_crypto.format_label(mpp_dir)} password protection cannot be removed: rewriting Project Props streams is not supported"
            raise NotImplementedError(msg)

    def _legacy_default(self, app: str, open_info: _Rc4Open) -> str | None:
        """Return the default password that opens ``open_info`` for ``app``."""
        for candidate in _default_candidates(app, ""):
            if not candidate:
                continue
            if open_info.verify(candidate):
                return candidate
        return None

    def _legacy_gates(self, ole: olefile.OleFileIO, names: set[str]) -> list[Gate]:
        """Collect every gate on a legacy binary document."""
        app = _classify_legacy(names)
        rights_managed = _rights_managed_streams(ole, names)
        if rights_managed:
            # Every other stream of a rights-managed file is a placeholder document shown to
            # applications that cannot open the protected content; its gates describe nothing real.
            return [_irm_gate(rights_managed)]
        gates: list[Gate] = []
        if app is not None:
            open_gate = self._legacy_open_gate(ole, app)
            if open_gate is not None:
                gates.append(open_gate)
            gates.extend(self._legacy_protection_gates(ole, app))
        gates.extend(gate for gate in map(_vba_gate, self._vba_projects(ole, app)) if gate is not None)
        signature_gate = _signature_gate(names)
        if signature_gate is not None:
            gates.append(signature_gate)
        return gates

    def _vba_projects(self, ole: olefile.OleFileIO, app: str | None) -> list[_VbaProject]:
        """Return every VBA project of the document, whichever way its host stores it.

        Word and Excel keep the project as a storage of the compound file. PowerPoint
        keeps it in a record of the PowerPoint Document stream, which is readable only
        when that stream is (see :meth:`_ppt_plain_document`).
        """
        with _reading("VBA project"):
            projects = _cfb_vba_projects(ole)
            if app == _LegacyApp.PPT:
                plain = self._ppt_plain_document(ole)
                project = _ppt_vba_project(plain[1], _ppt_build_chain(*plain)) if plain is not None else None
                if project is not None:
                    projects.append(project)
            return projects

    def _legacy_protection_gates(self, ole: olefile.OleFileIO, app: str) -> list[Gate]:
        """Enumerate the non-encrypting protection gates per legacy app."""
        if app == _LegacyApp.XLS:
            return self._xls_protection_gates(ole)
        if app == _LegacyApp.DOC:
            return self._doc_protection_gates(ole)
        if app == _LegacyApp.PPT:
            return self._ppt_protection_gates(ole)
        if app == _LegacyApp.MPP:
            return self._mpp_protection_gates(ole)
        return []

    def _ppt_protection_gates(self, ole: olefile.OleFileIO) -> list[Gate]:
        """PowerPoint modify-password gate from the cleartext ModifyPasswordAtom ([MS-PPT] Section 2.4.7).

        A presentation with a modify password is always encrypted, under the built-in
        default password when the user set no open password, so the atom is looked up
        in the decrypted stream whenever the default password opens it.
        """
        plain = self._ppt_plain_document(ole)
        if plain is None:
            return []  # encrypted under an unknown password: nothing below the open gate is readable yet
        with _reading("PowerPoint Document stream"):
            atom = _ppt_find_modify_password(plain[1], _ppt_build_chain(*plain))
        if atom is None or not atom.length:
            return []
        where = "ModifyPasswordAtom in the PP10DocBinaryTagExtension of the DocumentContainer (PowerPoint Document stream)"
        return [Gate(gate=GateType.MODIFY, recovery=RecoveryClass.READ, where=where, note=f"modify password (cleartext): {atom.password!r} -- read it, or STRIP the atom")]

    def _xls_protection_gates(self, ole: olefile.OleFileIO) -> list[Gate]:
        """Workbook, sheet, range, shared-revisions and write-reservation gates of a workbook.

        The gates are read from plaintext record bodies only. A workbook that is
        XOR-obfuscated or RC4-encrypted with the built-in default password is decoded
        in memory first, so the protection behind that open gate is listed too; one
        that needs a real password yields nothing here until it is decrypted.
        """
        plain = _xls_plain_workbook(_require_workbook(ole)[1])
        if plain is None:
            return []  # the record bodies are unreadable until the workbook is decrypted
        records = _xls_protection_records(plain)
        logger.debug("xls protection: %d records", len(records))
        return [_xls_gate(record) for record in records]

    def _doc_protection_gates(self, ole: olefile.OleFileIO) -> list[Gate]:
        """Word write-reservation (cleartext) and restrict-editing (Dop) gates.

        ``FibBase.fReadOnlyRecommended`` on its own is the "open read-only?" prompt:
        it involves no password and is not a gate.
        """
        word_document, fib = _require_fib(ole)
        if fib.f_encrypted:
            return []  # encrypted/obfuscated: the Table-stream fields are unreadable until decoded
        if fib.word6:
            return _word6_protection_gates(word_document, fib)
        table = _require_stream(ole, fib.table_stream)
        gates: list[Gate] = []
        if fib.f_write_reservation:
            gates.append(self._doc_write_reservation_gate(word_document, table))
        dop = _require_dop(word_document, table)
        if dop.protected:
            gates.append(_doc_restrict_gate(dop))
        return gates

    def _doc_write_reservation_gate(self, word_document: bytes, table: bytes) -> Gate:
        """Build the modify gate, reading the cleartext SttbfAssoc[0x11] string when present."""
        note = "the modify password is stored in clear -- read it (or clear fWriteReservation)"
        password = _sttbf_assoc_string(word_document, table, _ASSOC_WRITE_RESERVATION_INDEX)
        if password is not None:
            note = f"modify password (cleartext): {password!r}"
        return Gate(gate=GateType.MODIFY, recovery=RecoveryClass.READ, where="Table stream SttbfAssoc[0x11] (cleartext UTF-16LE); FibBase.fWriteReservation", note=note)

    def _legacy_hashes(self, ole: olefile.OleFileIO, names: set[str]) -> list[ExtractedHash]:
        """Emit the open ``$oldoffice$`` hash line, XOR verifier lines, and VBA 110."""
        app = _classify_legacy(names)
        hashes: list[ExtractedHash] = []
        if _rights_managed_streams(ole, names):
            return hashes  # rights-managed content has no password-derived verifier
        open_info = self._legacy_open_info(ole, app)
        if open_info is not None:
            opt_line = rc4legacy.unified_rc4_office_line(open_info.scheme, open_info.salt, open_info.key_bits, open_info.enc_verifier, open_info.enc_verifier_hash)
            hashes.append(ExtractedHash(scheme=open_info.hash_scheme, hashcat_mode=open_info.hashcat_mode, value=open_info.hash_line(), gate=GateType.OPEN, opt_value=opt_line))
        hashes.extend(extracted for extracted in map(_vba_hash, self._vba_projects(ole, app)) if extracted is not None)
        return hashes

    # --- Legacy decrypt --------------------------------------------------------

    def _decrypt_legacy(self, ole: olefile.OleFileIO, path: Path, out: Path, password: str, app: str | None) -> None:
        """Decrypt a legacy RC4 or XOR-obfuscated document, writing a NEW OLE copy to ``out``."""
        open_info = self._legacy_open_info(ole, app)
        if open_info is None:
            logger.debug("decrypt legacy: no RC4 open info, trying XOR decode for app=%s", app)
            edits = self._decrypt_legacy_xor(ole, app, password)
            if edits is None:
                operation = f"legacy decryption for {app or 'unknown'}"
                raise HandlerNotImplementedError(operation, "ole-cfb")
        else:
            logger.debug("decrypt legacy: app=%s scheme=%s keyBits=%d", app, open_info.scheme.value, open_info.key_bits)
            used = self._pick_legacy_password(open_info, app, password)
            logger.debug("decrypt legacy: password accepted")
            edits = self._decrypt_legacy_streams(ole, app, used, open_info)
        shutil.copyfile(str(path), str(out))
        with olefile.OleFileIO(str(out), write_mode=True) as out_ole:
            for stream_path, data in edits.items():
                logger.debug("decrypt legacy: writing stream %s (%d bytes)", stream_path, len(data))
                out_ole.write_stream(stream_path.split("/"), data)
        _restore_encrypted_summary(out, edits)

    def _decrypt_legacy_xor(self, ole: olefile.OleFileIO, app: str | None, password: str) -> dict[str, bytes] | None:
        """Decode a keyless XOR-obfuscated open gate with the supplied password.

        XOR obfuscation is a DECODE, not a keyed decrypt ([MS-OFFCRYPTO] Section 2.3.7):
        the 16-byte array is derived straight from the password, so once the password is
        confirmed against the stored verifier the body is reversible. Returns the decoded
        stream overrides, ``None`` when the document is not XOR-obfuscated (so the caller
        falls through to ``HandlerNotImplementedError``), or raises ``ValueError`` when the
        password does not match the stored verifier.
        """
        if app == _LegacyApp.XLS:
            return _decode_xls_xor_document(ole, password)
        if app == _LegacyApp.DOC:
            return _decode_doc_xor_document(ole, password)
        return None

    def _pick_legacy_password(self, open_info: _Rc4Open, app: str | None, password: str) -> str:
        """Return the first candidate password that verifies, or raise ``ValueError``."""
        for candidate in _default_candidates(app, password):
            if open_info.verify(candidate):
                return candidate
        msg = "incorrect password: no candidate opened the document"
        raise WrongPasswordError(msg)

    def _decrypt_legacy_streams(self, ole: olefile.OleFileIO, app: str | None, password: str, open_info: _Rc4Open) -> dict[str, bytes]:
        """Produce the decrypted stream overrides for the legacy app."""
        if app == _LegacyApp.DOC:
            return _decrypt_doc_streams(ole, password, open_info)
        if app == _LegacyApp.XLS:
            return _decrypt_xls_streams(ole, password, open_info)
        return {}

    def _decrypt_ppt(self, ole: olefile.OleFileIO, path: Path, out: Path, password: str) -> None:
        """Decrypt a presentation to ``out`` ([MS-PPT] Section 2.3.7).

        Every encrypted part is restored: the persist objects of the PowerPoint
        Document stream, the images of the ``Pictures`` stream, and the two property-set
        streams held in ``EncryptedSummary``. The output is a rebuilt compound file,
        because the streams change size and ``EncryptedSummary`` is replaced by the
        streams it contained.
        """
        current_user, ppt = _ppt_streams(ole)
        open_info = self._ppt_open_info(ole)
        if open_info is None:
            msg = "the presentation is not encrypted: there is nothing to decrypt"
            raise ValueError(msg)
        used = self._pick_legacy_password(open_info, _LegacyApp.PPT, password)
        with _reading("encrypted presentation"):
            chain = _ppt_build_chain(current_user, ppt)
            plain, edit_offset = _ppt_rebuild_plain(_ppt_decrypt_objects(used, open_info, chain, ppt), chain)
            edits: dict[str, bytes | None] = {_CURRENT_USER: _ppt_plain_current_user(current_user, edit_offset), _PPT_DOCUMENT: plain}
            edits.update(self._ppt_side_stream_edits(ole, used, open_info))
        shutil.copyfile(str(path), str(out))
        _write_container(path, out, edits)

    def _ppt_side_stream_edits(self, ole: olefile.OleFileIO, password: str, open_info: _Rc4Open) -> dict[str, bytes | None]:
        """Decrypt the ``Pictures`` stream and turn ``EncryptedSummary`` back into its property-set streams."""
        edits: dict[str, bytes | None] = {}
        for name in (_PPT_PICTURES, _PPT_ENCRYPTED_SUMMARY):
            actual = _resolve_stream(ole, [name])
            if actual is None:
                continue
            data = _read_stream(ole, actual)
            if data is None:
                msg = f"{name} stream cannot be read"
                raise UnreadableFileError(msg)
            if name == _PPT_PICTURES:
                edits[actual[0]] = _ppt_decrypt_pictures(password, open_info, data)
            else:
                edits[actual[0]] = None
                edits.update(_ppt_decrypt_summary(password, open_info, data))
        return edits

    # --- Legacy bypass ---------------------------------------------------------

    def _bypass_edits(self, path: Path, app: str | None, *, remove_signatures: bool = False) -> dict[str, bytes | None]:
        """Compute the stream edits that clear removable protection.

        Combines the app-specific protection strip with the VBA project lock strip (a
        macro project can live in a .doc/.xls/.ppt alike), plus -- when
        ``remove_signatures`` is set -- deletion of the digital signatures. A value of
        ``None`` deletes the entry.
        """
        edits: dict[str, bytes | None] = {}
        with olefile.OleFileIO(str(path)) as ole:
            if _rights_managed_streams(ole, _stream_names(ole)):
                msg = "rights-managed (IRM) protection cannot be removed: the content is encrypted with a key held by the rights-management server"
                raise NotImplementedError(msg)
            if app == _LegacyApp.XLS:
                edits.update(self._bypass_xls(ole))
            elif app == _LegacyApp.DOC:
                edits.update(self._bypass_doc(ole))
            elif app == _LegacyApp.PPT:
                edits.update(self._bypass_ppt(ole))
            elif app == _LegacyApp.MPP:
                self._bypass_mpp(ole)
            edits.update(self._bypass_vba(ole))
            if remove_signatures:
                logger.debug("bypass: removing digital signatures")
                edits.update(self._bypass_signatures(ole))
        for stream_path, data in edits.items():
            logger.debug("bypass edit: stream=%s %s", stream_path, "deleted" if data is None else f"{len(data)} bytes")
        return edits

    def _bypass_signatures(self, ole: olefile.OleFileIO) -> dict[str, bytes | None]:
        """Delete the ``_signatures`` stream and the ``_xmlsignatures`` storage of a binary document.

        Both carry nothing but the signatures ([MS-OFFCRYPTO] Section 2.5.1 / 2.5.2), so
        removing the entries leaves an ordinary unsigned document. A file with neither
        yields no edit.
        """
        edits: dict[str, bytes | None] = {}
        for name in (_SIGNATURES, _XML_SIGNATURES):
            actual = _resolve_stream(ole, [name])
            if actual is not None:
                edits[actual[0]] = None
        return edits

    def _bypass_ppt(self, ole: olefile.OleFileIO) -> dict[str, bytes | None]:
        """Delete the ModifyPasswordAtom and clear the VBA project lock of a presentation.

        Both live inside the PowerPoint Document stream, so a presentation that is
        still encrypted has to be decrypted first.
        """
        if self._ppt_open_info(ole) is not None:
            msg = "the presentation is encrypted with an open password; decrypt it first -- a modify password or VBA project lock inside the encrypted stream cannot be removed in place"
            raise NotImplementedError(msg)
        with _reading("PowerPoint Document stream"):
            current_user, ppt = original = _ppt_streams(ole)
            atom = _ppt_find_modify_password(ppt, _ppt_build_chain(current_user, ppt))
            if atom is not None and atom.length:
                logger.debug("bypass ppt: deleting ModifyPasswordAtom")
                current_user, ppt = _ppt_strip_modify_password(current_user, ppt, atom)
            cleared = _ppt_clear_vba(current_user, ppt)
            if cleared is not None:
                logger.debug("bypass ppt: clearing the VBA project lock in the VbaProjectStg record")
                current_user, ppt = cleared
        if (current_user, ppt) == original:
            return {}
        return {_CURRENT_USER: current_user, _PPT_DOCUMENT: ppt}

    def _bypass_vba(self, ole: olefile.OleFileIO) -> dict[str, bytes | None]:
        """Clear the lock of every VBA project stored as a compound-file storage ([MS-OVBA])."""
        edits: dict[str, bytes | None] = {}
        with _reading("VBA project"):
            projects = _cfb_vba_projects(ole)
        for project in projects:
            cleared = vba.clear_project_protection(project.stream)
            if cleared is not None and project.path is not None:
                logger.debug("bypass vba: clearing CMG/DPB/GC in %s", project.path)
                edits[project.path] = cleared
        return edits

    def _bypass_xls(self, ole: olefile.OleFileIO) -> dict[str, bytes]:
        """Strip removable Workbook protection, decoding a keyless open gate first if present."""
        return _xls_bypass_edits(ole)

    def _bypass_doc(self, ole: olefile.OleFileIO) -> dict[str, bytes]:
        """Clear the write-reservation flag and strip the restrict-editing Dop state."""
        return _doc_bypass_edits(ole)
