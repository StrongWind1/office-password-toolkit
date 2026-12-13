# SPDX-License-Identifier: Apache-2.0
"""Protection password verifiers of the OOXML family ([MS-OFFCRYPTO] Section 2.4.2.4 and 2.3.7).

This module implements the password *verifiers* that gate document-level
editing across the OOXML (``.docx``/``.xlsx``/``.pptx``) and binary (``.xlsb``)
Office family: "password to modify", Protect Sheet, Protect Workbook, Allow Edit
Ranges, and Word Restrict Editing. They are verifiers only -- the package body
is plaintext ZIP, so a hash confirms a password but decrypts nothing.

Three constructions exist, and which one applies depends on the *element* that
carries the hash, not only on how its attributes are spelled:

* ``iso`` -- the salted, iterated hash of the password itself. Used by every
  Excel carrier, by PowerPoint ``modifyVerifier`` and by Word ``writeProtection``.
  The salt, spin count, algorithm and hash sit in the clear, spelled either
  ``algorithmName``/``saltValue``/``hashValue``/``spinCount`` (or a
  ``Brt*ProtectionIso`` binary record) or, in the older CryptoAPI spelling,
  ``cryptAlgorithmSid`` plus ``salt``/``hash``/``cryptSpinCount`` (Word) or
  ``saltData``/``hashData``/``spinCount`` (PowerPoint).
* ``crypt`` -- the same salted, iterated hash, but fed the legacy 32-bit Word
  key instead of the password. Used by Word ``documentProtection``, which keeps
  only that 32-bit key so the protection survives a round trip through ``.doc``.
* the legacy 16-bit verifier ([MS-OFFCRYPTO] Section 2.3.7.1) that Excel 2007 and
  2010 store in ``password``/``workbookPassword``/``revisionsPassword``/
  ``reservationPassword`` and the legacy ``.xlsb`` protection records. It has
  only 2^15 distinct values, so a colliding password is constructed directly.

Key design decision -- iterator placement. The ISO write-protection KDF
*appends* the little-endian round counter to the previous digest
(``Hn = H(Hn-1 || LE32(i))``) and has **no** block key. This is the mirror image
of the document-*open* agile KDF ([MS-OFFCRYPTO] Section 2.3.4.11), which
*prepends* the counter (``Hn = H(LE32(i) || Hn-1)``) and finalises with a block
key. Both start from ``H(salt || password)``, but reversing the per-round order
silently produces a wrong digest -- the single most common implementation error
in this family. The self-test vectors in this module's tests pin the APPEND
order for both SHA-512 and SHA-1.

hashcat mode 25300 ("MS Office 2016 - SheetProtection") implements exactly this
KDF but hard-pins the SHA-512 + spinCount 100000 + 16-byte-salt shape; every
other ``algorithmName``/``spinCount``/salt length is a coverage gap that must be
verified with this standalone code instead.
"""

from __future__ import annotations

import logging
from base64 import b64decode, b64encode
from typing import TYPE_CHECKING, Final

from office_password_toolkit.crypto import hashes
from office_password_toolkit.crypto.xor import password_verifier_method1, password_verifier_method2

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

# --- Algorithm dispatch ---

# The reserved algorithm set per [MS-OFFCRYPTO] Section 2.4.2.4 / [MS-OE376] Section 2.1.438.
# _canonical_algorithm() normalises the many wire variants ("SHA-512", "SHA512", "sha 512", ...)
# onto these keys; _resolve_hash() maps them to hashes.new() constructors.
_SUPPORTED_ALGORITHMS: Final[frozenset[str]] = frozenset({"SHA-1", "SHA-256", "SHA-384", "SHA-512", "MD5", "MD4", "MD2"})

# The counter appended each round is a 4-byte little-endian unsigned int
# ([MS-OFFCRYPTO] Section 1.3.6: all container integers are little-endian).
_COUNTER_WIDTH: Final = 4
_COUNTER_ORDER: Final = "little"

# --- 25300 hash-line constraints ---

# hashcat 25300 pins this exact shape (module_25300.c): SHA-512 digest (64 B),
# 16-byte salt, spinCount fixed at 100000.
_MODE_25300_SPIN_COUNT: Final = 100_000
_MODE_25300_SALT_LEN: Final = 16
_MODE_25300_DIGEST_LEN: Final = 64
# Signature literal; the trailing ``0`` is the SHEETPROTECTION subtype discriminator.
_MODE_25300_SIGNATURE: Final = "$office$2016$0"

# --- Generalized protection hash-line formats ---

# hashcat 25300 only ingests the SHA-512/spin-100000/16-byte-salt shape, so every
# other ISO primitive/spin/salt is a coverage gap. iso-protection-hash.md Section 7
# proposes a generalized line that also carries the primitive and an arbitrary salt:
#   $office-protect$*<hashfunc>*<kdf>*<spinCount>*<salt_hex>*<hash_hex>
# algo_id and the digest byte width per primitive are pinned by the [MS-OFFCRYPTO]
# Section 2.4.2.4 reserved-value table (widths repeated in iso-protection-hash.md
# Section 6). The width lets a caller check the hash is the primitive it claims.
_PROTECT_ALGO_PROFILES: Final[dict[str, tuple[int, int]]] = {
    "SHA-1": (0, 20),
    "SHA-256": (1, 32),
    "SHA-384": (2, 48),
    "SHA-512": (3, 64),
    "MD5": (4, 16),
    "MD4": (5, 16),
    "MD2": (6, 16),
}
# spinCount and salt bounds shared by every ISO carrier ([MS-OFFCRYPTO] Section 2.4.2.4).
_SPIN_COUNT_MAX: Final = 10_000_000
_SALT_LEN_MAX: Final = 65_536

# The two KDF tokens of the generalized line. ``iso`` hashes the password itself;
# ``crypt`` hashes the legacy 32-bit Word key (see :func:`crypt_protection_verify`).
#   $office-protect$*<hashfunc>*<kdf>*<spinCount>*<salt_hex>*<hash_hex>
KDF_ISO: Final = "iso"
KDF_CRYPT: Final = "crypt"

# The CryptoAPI spelling names the hash by ``cryptAlgorithmSid``, an ALG_SID
# ([MS-OE376] Section 2.1.410 note h). PowerPoint and Word only ever write these
# seven values ([MS-OI29500] Section 2.1.1104 note e).
_CRYPT_SID_CANONICAL: Final[dict[int, str]] = {
    1: "MD2",
    2: "MD4",
    3: "MD5",
    4: "SHA-1",  # Word and PowerPoint 2007 default
    12: "SHA-256",
    13: "SHA-384",
    14: "SHA-512",
}
# crypt* schema clamps the iteration count tighter than ISO ([MS-OE376] Section 2.1.410 note j).
_CRYPT_SPIN_MAX: Final = 5_000_000

# base64 encodes three bytes as four characters; "=" pads the last group.
_BASE64_QUANTUM: Final = 4

# Word keeps only the first 15 characters of a document-protection password.
_WORD_KEY_MAX_CHARS: Final = 15

# --- Legacy 16-bit verifier ([MS-OFFCRYPTO] Section 2.3.7.1) ---

# The verifier is a 15-bit rotate-and-XOR fold of the password bytes, XORed with
# the password length and then with this constant. The constant's top bit is set
# and nothing else can change it, so every verifier a password produces is >= 0x8000.
_VERIFIER16_FINAL: Final = 0xCE4B
_VERIFIER16_MAX: Final = 0xFFFF
_FOLD_BITS: Final = 15
_FOLD_MASK: Final = 0x7FFF
# A colliding password is built from characters 0x40..0x5F ("@", "A".."Z", "[",
# "\", "]", "^", "_"): their low five bits are free and their top two are fixed.
# Character k of a password is rotated left k times before it is folded in, so
# the free bits of characters 1, 6 and 11 land on fold bits 1..5, 6..10 and
# 11..14 plus 0 -- each of the 15 bits exactly once. An 11-character password
# with those three characters chosen and "A" everywhere else therefore reaches
# every verifier value directly, with no search.
_COLLISION_LENGTH: Final = 11
_COLLISION_FREE_POSITIONS: Final = (1, 6, 11)
_COLLISION_BASE_CHAR: Final = 0x40
_COLLISION_FILL_CHAR: Final = 0x41
_COLLISION_FREE_MASK: Final = 0x1F


def _canonical_algorithm(algorithm_name: str) -> str:
    """Normalise an XML ``algorithmName`` string onto a canonical spec key.

    Real files and third-party producers spell the primitive several ways --
    ``"SHA-512"``, ``"SHA512"``, ``"sha 512"`` -- so we strip separators and
    case before matching. Returns the canonical key used by ``_HASH_CTORS`` /
    ``_UNSUPPORTED_ALGORITHMS`` (e.g. ``"SHA-512"``), or the upper-cased original
    when unrecognised so the caller can report it verbatim.
    """
    squashed = "".join(ch for ch in algorithm_name.upper() if ch.isalnum())
    lookup: dict[str, str] = {
        "SHA1": "SHA-1",
        "SHA256": "SHA-256",
        "SHA384": "SHA-384",
        "SHA512": "SHA-512",
        "MD5": "MD5",
        "MD2": "MD2",
        "MD4": "MD4",
    }
    return lookup.get(squashed, algorithm_name.upper())


def _resolve_hash(algorithm_name: str) -> Callable[[bytes], hashes._HashLike]:
    """Resolve an ``algorithmName`` to a hashlib-compatible constructor.

    All algorithms (SHA-1/256/384/512, MD5, MD4, MD2) are routed through
    ``hashes.new()`` which handles both stdlib hashlib and the toolkit's own
    pure-Python MD4/MD2 implementations transparently.
    """
    canonical = _canonical_algorithm(algorithm_name)
    if canonical not in _SUPPORTED_ALGORITHMS:
        msg = f"Unknown algorithmName {algorithm_name!r}; not a reserved ISO write-protection primitive ([MS-OFFCRYPTO] Section 2.4.2.4)"
        raise ValueError(msg)
    hashlib_name = canonical.lower().replace("-", "")
    return lambda data, _name=hashlib_name: hashes.new(_name, data)


def iso_protection_hash(password: str, salt: bytes, spin_count: int, algorithm_name: str) -> bytes:
    """Compute the ISO write-protection verifier digest ([MS-OFFCRYPTO] Section 2.4.2.4).

    Steps, generalised over ``algorithmName``:

    1. Encode ``password`` as UTF-16LE (2 bytes/char, no BOM, no NUL) -- the
       encoding used by every MS Office password scheme.
    2. ``H0 = H(salt || pw)`` -- salt is **prepended** to the password.
    3. For ``i`` in ``0 .. spin_count-1``: ``Hn = H(Hn-1 || LE32(i))`` -- the
       4-byte little-endian round counter is **appended** after the prior digest,
       with **no** block key. The last counter value is ``spin_count - 1``.
    4. Return ``Hfinal`` (the final digest), compared against ``hashValue``.

    Args:
        password: Candidate password (Unicode string).
        salt: Raw salt bytes (base64-decoded ``saltValue``).
        spin_count: Iteration count from ``spinCount``; the loop runs exactly
            this many rounds. The initial hash is not counted as a round.
        algorithm_name: The ``algorithmName`` attribute selecting ``H()``.

    Returns:
        The verifier digest ``Hfinal`` (natural, big-endian digest byte order).

    """
    logger.debug("ISO protection hash: algo=%s spinCount=%d saltLen=%d", algorithm_name, spin_count, len(salt))
    hash_ctor = _resolve_hash(algorithm_name)
    # UTF-16LE password bytes, no BOM and no NUL terminator ([MS-OFFCRYPTO] Section 2.4.2.4).
    pw = password.encode("utf-16-le")
    # Initial hash: salt PREPENDED to the password. H0 = H(salt || pw).
    digest = hash_ctor(salt + pw).digest()
    # Spin loop: counter APPENDED as 4-byte LE, no block key. Hn = H(Hn-1 || LE32(i)).
    for i in range(spin_count):
        digest = hash_ctor(digest + i.to_bytes(_COUNTER_WIDTH, _COUNTER_ORDER)).digest()
    return digest


def verify(password: str, salt: bytes, spin_count: int, algorithm_name: str, expected_hash: bytes) -> bool:
    """Return True when ``password`` reproduces ``expected_hash`` under the ISO KDF.

    Recomputes the verifier via :func:`iso_protection_hash` and compares the full
    digest width in constant time. Because the compare is over a full-width
    cryptographic digest, false positives are cryptographically negligible.
    """
    got = iso_protection_hash(password, salt, spin_count, algorithm_name)
    result = hashes.compare_digest(got, expected_hash)
    logger.debug("ISO protection verify: %s (algo=%s)", "pass" if result else "fail", algorithm_name)
    return result


def decode_base64(value: str) -> bytes:
    """Decode a base64 attribute value, tolerating whitespace and omitted ``=`` padding.

    PowerPoint 2007 writes ``saltData`` and ``hashData`` without the trailing
    padding characters (``saltData="711Ne1/Jbp/QW8SkdJDhWw"``), which a strict
    decoder rejects. Raises ``ValueError`` (``binascii.Error``) for anything that
    is not base64 at all.
    """
    compact = "".join(value.split())
    return b64decode(compact + "=" * (-len(compact) % _BASE64_QUANTUM), validate=True)


def sid_algorithm(crypt_algorithm_sid: int) -> str | None:
    """Return the canonical hash name for a CryptoAPI ``cryptAlgorithmSid``, or ``None`` if it is not one Office writes."""
    return _CRYPT_SID_CANONICAL.get(crypt_algorithm_sid)


def sheet_protection_line(algorithm_name: str, spin_count: int, salt: bytes, digest: bytes) -> str | None:
    """Return the hashcat 25300 line for an ``iso`` verifier of exactly the shape that mode accepts, else ``None``.

    hashcat 25300 (module_25300.c) hard-pins SHA-512, spinCount 100000, a 16-byte
    salt and a 64-byte digest. Any carrier whose hash is the plain ISO KDF over the
    password qualifies when it has that shape, whichever element or attribute
    spelling stored it. A verifier computed with the ``crypt`` KDF must never be
    passed here: the line would load and could not be cracked.
    """
    if _canonical_algorithm(algorithm_name) != "SHA-512" or spin_count != _MODE_25300_SPIN_COUNT:
        return None
    if len(salt) != _MODE_25300_SALT_LEN or len(digest) != _MODE_25300_DIGEST_LEN:
        return None
    return f"{_MODE_25300_SIGNATURE}${spin_count}${b64encode(salt).decode('ascii')}${b64encode(digest).decode('ascii')}"


def hash_line_25300(salt_b64: str, hash_b64: str, spin_count: int = _MODE_25300_SPIN_COUNT) -> str:
    """Format a hashcat mode 25300 line, valid ONLY for the SHA-512 sheet-protection shape.

    Emits ``$office$2016$0$<spin>$<saltb64>$<hashb64>``. hashcat 25300
    (module_25300.c) hard-pins SHA-512, spinCount 100000, and a 16-byte salt, so
    this raises ValueError for any other shape. Callers use this only when the
    material matches that shape; otherwise they report the gate as a GAP with no
    crackable line (SHA-1, non-100000 spin counts, and other salt lengths have no
    hashcat mode).

    Args:
        salt_b64: Base64 ``saltValue`` (must decode to exactly 16 bytes).
        hash_b64: Base64 ``hashValue`` (must decode to exactly 64 bytes, SHA-512).
        spin_count: Iteration count; must be exactly 100000 for mode 25300.

    """
    # spinCount is fixed at 100000 by the 25300 parser (module_25300.c:164).
    if spin_count != _MODE_25300_SPIN_COUNT:
        msg = f"hashcat 25300 requires spinCount == {_MODE_25300_SPIN_COUNT}, got {spin_count}"
        raise ValueError(msg)
    # Salt must decode to exactly 16 bytes (module_25300.c:181).
    salt = decode_base64(salt_b64)
    if len(salt) != _MODE_25300_SALT_LEN:
        msg = f"hashcat 25300 requires a {_MODE_25300_SALT_LEN}-byte salt, saltValue decodes to {len(salt)} bytes"
        raise ValueError(msg)
    # Hash must decode to exactly 64 bytes, which hard-wires SHA-512 (module_25300.c:199).
    digest = decode_base64(hash_b64)
    if len(digest) != _MODE_25300_DIGEST_LEN:
        msg = f"hashcat 25300 requires a {_MODE_25300_DIGEST_LEN}-byte SHA-512 hash, hashValue decodes to {len(digest)} bytes"
        raise ValueError(msg)
    # Re-encode from the decoded bytes so the emitted line uses canonical base64.
    return f"{_MODE_25300_SIGNATURE}${spin_count}${b64encode(salt).decode('ascii')}${b64encode(digest).decode('ascii')}"


# --- Word documentProtection: the ``crypt`` KDF ---


def word_legacy_key(password: str) -> int:
    """Return the 32-bit legacy key Word derives from a document-protection password.

    Word reduces the password before any strong hashing ([ECMA-376] Part 4,
    documentProtection ``hash`` attribute): it keeps the first 15 characters, maps
    each UTF-16 code unit to one byte (the low byte, or the high byte when the low
    byte is zero), and runs the result through ``CreatePasswordVerifier_Method2``
    ([MS-OFFCRYPTO] Section 2.3.7.4) -- the same 32-bit value a ``.doc`` stores in
    ``lKeyProtDoc``. An empty password gives key 0.
    """
    units = password.encode("utf-16-le")
    reduced = bytes(units[index] or units[index + 1] for index in range(0, len(units), 2))[:_WORD_KEY_MAX_CHARS]
    if not reduced:
        return 0
    return password_verifier_method2(reduced.decode("latin-1"))


def crypt_protection_hash(password: str, salt: bytes, spin_count: int, algorithm_name: str) -> bytes:
    """Compute the Word ``documentProtection`` verifier digest (the ``crypt`` KDF).

    The legacy 32-bit key (:func:`word_legacy_key`) is written as four bytes in
    little-endian order, rendered as eight upper-case hex digits, encoded UTF-16LE
    and then hashed exactly like an ISO verifier: the salt is prepended for the
    initial hash and the round counter is appended in every spin round.
    """
    hash_ctor = _resolve_hash(algorithm_name)
    key_text = word_legacy_key(password).to_bytes(_COUNTER_WIDTH, "little").hex().upper()
    digest = hash_ctor(salt + key_text.encode("utf-16-le")).digest()
    for i in range(spin_count):
        digest = hash_ctor(digest + i.to_bytes(_COUNTER_WIDTH, _COUNTER_ORDER)).digest()
    return digest


def crypt_protection_verify(password: str, crypt_algorithm_sid: int, spin_count: int, salt_b64: str, hash_b64: str) -> bool:
    """Verify a password against a Word ``<w:documentProtection>`` hash in the CryptoAPI spelling.

    ``cryptAlgorithmSid`` names the hash, ``w:salt`` / ``w:hash`` carry the base64
    salt and digest, and ``cryptSpinCount`` the rounds; the digest is the ``crypt``
    KDF of :func:`crypt_protection_hash`.

    This is the construction of ``documentProtection`` only. ``<w:writeProtection>``
    and PowerPoint ``<p:modifyVerifier>`` use the same attribute spelling but hash
    the password itself: verify those with :func:`verify` and the algorithm from
    :func:`sid_algorithm`.
    """
    canonical = sid_algorithm(crypt_algorithm_sid)
    if canonical is None:
        msg = f"cryptAlgorithmSid {crypt_algorithm_sid} is not a Word-supported primitive"
        raise ValueError(msg)
    got = crypt_protection_hash(password, decode_base64(salt_b64), spin_count, canonical)
    return hashes.compare_digest(got, decode_base64(hash_b64))


# --- Unified $office-protect$ line (docs/reference/hash-formats.md) ---


def protect_line(algorithm_name: str, kdf: str, spin_count: int, salt: bytes, digest: bytes) -> str:
    """Emit the self-describing ``$office-protect$*...`` line for a salted, iterated protection verifier.

    Grammar (docs/reference/hash-formats.md):
    ``$office-protect$*<hashfunc>*<kdf>*<iters>*<salt_hex>*<hash_hex>``

    ``kdf`` is :data:`KDF_ISO` when the stored digest is the ISO KDF of the password
    ([MS-OFFCRYPTO] Section 2.4.2.4: salt prepended, counter appended, no block key)
    and :data:`KDF_CRYPT` when it is the same KDF over the legacy 32-bit Word key
    (:func:`crypt_protection_hash`). The token records how the digest was computed,
    not which attribute spelling stored it.
    """
    hash_token = _canonical_algorithm(algorithm_name).lower().replace("-", "")
    return f"$office-protect$*{hash_token}*{kdf}*{spin_count}*{salt.hex()}*{digest.hex()}"


def unified_protect_line(algorithm_name: str, kdf: str, spin_count: int, salt_b64: str, hash_b64: str) -> str:
    """Emit the ``$office-protect$*...`` line from base64 attribute values (see :func:`protect_line`)."""
    return protect_line(algorithm_name, kdf, spin_count, decode_base64(salt_b64), decode_base64(hash_b64))


# --- Legacy 16-bit verifier ([MS-OFFCRYPTO] Section 2.3.7.1) ---


def legacy_verifier_matches(password: str, verifier: int) -> bool:
    """Return whether ``password`` produces the 16-bit legacy ``verifier`` Excel stores."""
    return password_verifier_method1(password) == verifier


def _rotate_fold(value: int, count: int) -> int:
    """Rotate a value left ``count`` times inside the verifier's 15-bit register."""
    shift = count % _FOLD_BITS
    return ((value << shift) | (value >> (_FOLD_BITS - shift))) & _FOLD_MASK


def legacy_verifier_collision(verifier: int) -> str | None:
    """Return a printable password whose 16-bit legacy verifier equals ``verifier``.

    The verifier keeps 15 bits of state, so about 32768 values exist and every
    one of them is reached by many passwords. Rather than search, this solves for
    one directly: in an 11-character password the free bits of characters 1, 6
    and 11 map one-to-one onto the 15 state bits (see ``_COLLISION_FREE_POSITIONS``).

    The result is not the original password, only one Excel accepts in its place.
    Returns ``None`` for a value no password can produce: 0 means "no password",
    and the top bit of a real verifier is always set.
    """
    if not 0 < verifier <= _VERIFIER16_MAX or (verifier ^ _VERIFIER16_FINAL) > _FOLD_MASK:
        return None
    chars = [_COLLISION_BASE_CHAR if position in _COLLISION_FREE_POSITIONS else _COLLISION_FILL_CHAR for position in range(1, _COLLISION_LENGTH + 1)]
    folded = _COLLISION_LENGTH
    for position, char in enumerate(chars, start=1):
        folded ^= _rotate_fold(char, position)
    # The bits still wrong after the fixed part are exactly the bits the free characters must supply.
    need = folded ^ verifier ^ _VERIFIER16_FINAL
    for position in _COLLISION_FREE_POSITIONS:
        chars[position - 1] |= _rotate_fold(need, _FOLD_BITS - position) & _COLLISION_FREE_MASK
    password = bytes(chars).decode("ascii")
    return password if legacy_verifier_matches(password, verifier) else None
