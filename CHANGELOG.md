# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.3.0] - 2026-12-13

### Added

- `UnreadableFileError` and `WrongPasswordError` are exported from the package. A file that cannot be parsed raises the first; a password that was tested and found wrong raises the second, which is a `ValueError`.
- `opt advanced detail` lists password verifiers left on protection that is switched off.
- `$odf-protect$` hash lines for OpenDocument protection verifiers.

### Changed

- Self-describing hash lines use one namespace: `$office$*<hash>*...` is now `$office-open$`, `$protect$` is `$office-protect$`, `$vba$` is `$office-vba$` and `$msisam$` is `$office-msisam$`. Lines in hashcat's own formats (`$office$*2007` / `*2010` / `*2013`, `$oldoffice$`, `$odf$`, `$office$2016$`) are unchanged.
- The KDF token in `$office-protect$` lines is `crypt` where it was `word2007`.
- Supports Python 3.15: `requires-python` is `>=3.11,<3.16` and CI tests 3.11 through 3.15.

### Deprecated

- The `jet3` argument of `decode_workgroup_identity()` is ignored and emits a `DeprecationWarning`; the Admins SID is decoded the same way for every Jet version.

### Fixed

- Outlook stores shorter than the size their header records are reported as truncated and are never rewritten. `unlock` used to read the password from the intact front of such a file and write another truncated store as a success.
- `tests/corpus/passwords.json`: six entries named files that were never in the corpus, 27 gave a password for a file or a lock that holds none, and `encrypted/58616.xlsx` listed a password that does not open it (it opens with the built-in one). 145 files that hold a password had no entry. Every open password is now checked against its file by `tests/test_corpus_ground_truth.py`.
- `tests/corpus/INFO.md` is regenerated from the corrected parsers by `tools/regen_corpus_docs.py` and says that it is tool output, not ground truth. `tests/corpus/MANIFEST.md` lists the file names that do not match their content: 3120 files of the agile sweep (none uses CFB chaining, an 8-byte salt or AES-192), 16 PowerPoint files named 56- or 128-bit that are 40-bit, eight ODF 1.4 files named `odf12` / `odf13`, and 50 files under `protected/` that carry no protection.
- OOXML packages: protection parts are found through `[Content_Types].xml` and the relationships, not by fixed part names, so renamed workbooks, macro sheets, chart sheets and dialog sheets are read. A part that is not well-formed XML is reported as unreadable instead of as a part with no protection.
- `.xlsb`: sheet, workbook, range and file-sharing protection stored in the legacy BIFF12 records is found and removed; only the ISO records were read before.
- A protection element is a gate only while its own switch is on (`sheet`, `lockStructure` / `lockWindows` / `lockRevision`, `w:enforcement`, the BIFF12 lock flags). Switched-off elements are no longer reported or rewritten; a password hash left on one is listed by `advanced detail`.
- PowerPoint `modifyVerifier`, Word `writeProtection` and Excel `fileSharing` verifiers get hash lines, and Excel's legacy 16-bit verifier attributes are reported as collidable. Word `documentProtection` lines carry the KDF Word uses there (over the legacy 32-bit key), and hashcat mode 25300 is only named for the one shape it accepts; a line labelled with the wrong KDF loaded and could never crack.
- ECMA-376 open encryption: the hashcat mode is decided from every parameter hashcat pins (cipher, chaining mode, key size, spin count, salt size, verifier size), in one place shared by Word / Excel / PowerPoint, Access and OneNote. Descriptors hashcat cannot load get the self-describing line and no mode, instead of a `$office$` line that hashcat rejects or cannot crack.
- ECMA-376 decryption handles key sizes below the hash size, CFB chaining and separate key-encryptor and data ciphers, verifies the data-integrity HMAC, and distinguishes a wrong password from a damaged package. The encryption descriptor is parsed as XML (namespace-aware, any quoting, no document type).
- A package encrypted for certificates only, or with extensible encryption, is reported as encrypted with a key that is not a password. An `EncryptionInfo` stream that cannot be recognised makes the file unreadable; both used to read as "No protection".
- Removing digital signatures from an OOXML package also removes their content-type overrides and relationships, so the result has no reference to a missing part.
- VBA project locks in `.docm` / `.xlsm` / `.pptm` are read and cleared by the same code as the binary formats: hidden projects, host- and VBE-protection bits, damaged fields and passwords stored in clear are all recognised, and the project storage is rebuilt so a lock is cleared whatever the length of its fields.
- Word `.doc`: editing restrictions are read from the correct document-properties field (the verifier is at offset 78 of the properties, not 80). Unprotected documents are no longer reported as restricted or rewritten by `unlock` / `bypass`, protected ones are fully cleared including formatting restrictions, and change tracking and "read-only recommended" are no longer reported as protection.
- Legacy RC4 files with 48- or 56-bit keys are no longer given a hashcat 9800 line that can never crack; they are reported as having no hashcat mode and still decrypt with a known password. 40-bit `.doc` / `.xls` hash lines no longer carry the optional token that made hashcat reject the correct password on some workbooks.
- Excel `.xls`: range passwords are found and removed (the record id and layout were wrong); sheets and workbooks protected without a password are reported from the real lock records and unlocked by `bypass`; protection behind XOR obfuscation or the built-in default password is listed and removed; and XOR-obfuscated workbooks no longer show gates read from scrambled bytes.
- Decrypting `.doc` / `.xls` also decrypts the shared-workbook revision log and pivot caches and restores encrypted document properties as real streams.
- Encrypted Excel 5.0/95 and Word 6.0/95 files are reported as encrypted in an unsupported format instead of unprotected.
- XOR-obfuscated files open with passwords longer than 15 characters and with non-Latin passwords, following the specification's reduction rules.
- A compound file that cannot be opened (truncated, damaged, or only a signature) is reported as unreadable by every command; it used to read as "No protection", and `bypass` used to copy it.
- PST/OST: decoded stores carry valid header checksums; the decode step used to change the header and leave its checksum stale, so strict readers rejected every output.
- PST/OST: `.ost` files in the Outlook 2013+ 4K-page layout are read with the right page geometry. Stores with compressed blocks are reported and never rewritten.
- PST/OST: a store with no password is no longer reported as "bypassed" with an identical copy; `opt unlock` still writes its decoded copy.
- PST/OST: the password is found when the message store's heap spans several blocks or uses a multi-level property tree, and a store whose password cannot be examined says so instead of showing no password gate.
- PST/OST: a store that fails a checksum on a structure that would be rewritten is refused instead of being rewritten around the damage.
- OneNote: encryption is read from the section's revision store, so page text or an attachment that looks like encryption data no longer makes a plain section appear encrypted, and key data left in freed space is ignored.
- OneNote: table-of-contents files and unprotected sections report no protection; server-packaged sections are reported as unreadable.
- PowerPoint 97-2003: a modify password is found, including in decks PowerPoint encrypted with its built-in default password, and `unlock` / `bypass` remove it. The atom is located by its record path; a slide hyperlink is no longer reported as a modify password or damaged by `bypass`.
- PowerPoint 97-2003: `decrypt` also decrypts the images and restores the document properties, and the output is written as one unencrypted edit, so decrypted presentations open in other readers. Decryption and hash extraction no longer depend on PowerPoint's own record order, and the 40-bit hash line carries the second block of the right object.
- PowerPoint 97-2003: a locked VBA project is reported, its hashcat 110 hash extracted, and the lock removed.
- VBA projects in `.doc` / `.xls`: only a project that is actually locked is reported, an unlocked one is left byte-identical by `bypass`, and removing a lock writes the state the VBA editor itself writes. A project password stored in clear is shown.
- Rights-managed (IRM) documents are detected from their data-space transform and reported as encrypted and not recoverable, never as strippable. Binary documents signed with `_xmlsignatures` are reported as signed, and `--remove-signatures` removes both signature forms.
- Microsoft Project: the Project 2000-2003 password decode is no longer applied to later formats, which are reported as password-protected and not handled.
- `bypass` on a still-encrypted presentation, a rights-managed file or a password-protected Project file fails with a reason instead of copying the file.
- ODF: decrypting a LibreOffice whole-package encrypted document writes the document itself instead of its encrypted wrapper, so sheet and section protection inside it is found and can be stripped. This shape is what current LibreOffice writes by default.
- ODF: files encrypted with Blowfish decrypt with the correct password and their hash lines load in hashcat mode 18600; a missing `manifest:key-size` now takes the specification default instead of 0.
- ODF: a correct password is no longer rejected for members that compress to under 1 KB (the checksum is taken over the unpadded data), `content.xml` is the first hash emitted, and a hashcat mode is given only to lines hashcat can crack.
- ODF: a password to modify is detected and its hash extracted (hashcat 12000); workbook structure protection is detected; every protected sheet and section is reported individually, including in page headers and embedded objects; and their protection keys are extracted as hash lines.
- ODF: stripping protection removes exactly what was reported, clears the structure-protection flag, works with any namespace prefixes, and no longer alters a table of contents.
- ODF: a document encrypted for an OpenPGP key or with an unrecognised algorithm is reported as not recoverable with a password instead of as a crackable hash.
- ODF: a large media member no longer makes a package appear unencrypted or unprotected, and damaged packages are reported as unreadable.
- ODF: documents that rely on the legacy StarOffice / OpenOffice.org SHA-1 start key decrypt.
- Access: the VBA project lock is read from the live project through the database catalog and reported only when the project is actually protected. A raw search for `DPB=` used to pick up stale copies on unused pages and flag every database that merely contained a project.
- Access: page-encoded Jet databases are read through their decoded pages, so their VBA lock and linked-table passwords are no longer missed. They are reported with a "page encoding" gate, not as password-protected, and `bypass` / `unlock` write the decoded database.
- Access: `bypass` and `unlock` remove a Jet database password and unlock a locked VBA project in `.mdb` and `.accdb`; they used to copy the file unchanged.
- Access: linked-table passwords are read from the catalog in Jet 3, Jet 4 and `.accdb`, and are no longer cut short or padded with neighbouring bytes.
- Access 2010 `.accdb` files are labelled SHA-1 / AES-128 and hashcat 9500; a hashcat mode is shown only when hashcat accepts the line. The encryption provider is taken from the encryption structure, and unsupported providers are reported instead of hidden.
- Money 2000/2001 files are decoded to a readable database (pages 1-14 are RC4-encoded with a header-derived key); they used to be reported as unencrypted and copied through unreadable.
- Money 2002+ decrypted output is a standard Jet database and no longer reports as encrypted.
- Jet 3 database passwords are decoded in the database's own code page, and a trailing space is kept.
- Truncated or unreadable Access and workgroup files raise an error instead of reading as "no protection".
- `opt unlock` discarded a successful decryption when the decrypted file still carried a gate it could not strip: it printed "Decrypted", exited 0 and wrote nothing. The decrypted file is now always written, with a note about what remains.
- `opt unlock` no longer writes an `.unlocked` file that is still encrypted. A file that cannot be opened gets no output; its hash goes to stdout in the format of the hashcat mode announced for it.
- Protection that is present but cannot be removed is now reported as such (exit 2). A bypass that changed nothing used to be read as "nothing to strip". `opt advanced strip` no longer reports success when nothing changed, and `bypass` / `strip` on an encrypted file say that it is encrypted (exit 4) and leave no output behind.
- XOR-obfuscated `.doc` files can be opened with their password through `opt unlock -p` and `opt advanced decrypt -p`; both used to refuse because the file is not "encrypted".
- Files that are not Office files are reported as not recognised by `opt unlock` and in batch `opt info`, where they were reported as "No protection" or silently dropped. Batch output keeps the argument order with one stdout line per input, and inputs that share a basename are listed by path.
- ZIP packages are classified from their directory instead of their first bytes: an ODF package whose members were rewritten in another order is still ODF, and an ordinary `.zip` is no longer called an Office file. OneNote table-of-contents files (`.onetoc2`) are recognised.
- Wordlists with a UTF-8 or UTF-16 byte-order mark, or with lines that are not UTF-8, are read correctly. Previously the first candidate kept the mark and other bytes were replaced, so the right password was reported as not found.
- A recoverable password is no longer followed by "Cannot decrypt without password", and nothing is printed as a "recovered password" for Money files that use real encryption.
- Labels and tags: a 16-bit verifier is no longer described as "(no password)", a hash with no hashcat mode is no longer labelled SHA-512, an open password that needs no cracking no longer says "Crack with hashcat", and the `status:scheme` tags never use the bare word `open` for a protected file (`jet-password`, `workgroup-password(N)`, `pst-advisory`, `xor-obfuscation`).
- Exit codes: `opt unlock` exits 5 for rights-managed files, one refused output no longer ends a batch, and `opt info` exits 2 when no input is a recognised Office file.
- A file that could not be parsed was reported as "No protection" with exit 0, because the CLI turned every gate-enumeration failure into an empty gate list. `opt info`, `opt unlock` and the `advanced` commands now report such a file as unreadable and exit 1. Handlers signal this with the new `UnreadableFileError`, and `detect()` carries the reason in `DetectResult.error`.
- A correct password was reported as wrong whenever decryption failed for any other reason, because one `ValueError` carried both meanings. A wrong password is now `WrongPasswordError` (a `ValueError` subclass); only that moves on to the next candidate, and every other failure is reported as a decryption failure. `opt advanced verify -p` uses a handler's own password check when it has one, so a OneNote password is no longer reported as invalid.
- Workgroup (`.mdw`) account enumeration read a single data page at a fixed file offset, so only the first ~40 accounts of a larger workgroup were returned (#2). `parse_mdw` now locates the `MSysAccounts` table through its table definition and reads every data page it owns, on both Jet 3 and Jet 4, and warns if the decoded count differs from the row count the table declares. Group membership now comes from the `FGroup` column: the `Admins` group is reported as a group, and `Engine` / `Creator` as users.
- `decode_workgroup_identity()` skipped two bytes of the Admins group SID unless it was called with `jet3=True`, so with its default arguments it returned garbage for every engine-written SID. The encrypted identity starts one byte into the SID; the function now always uses that offset and `parse_mdw` calls it instead of slicing the SID itself. The `jet3` argument is deprecated and ignored.

## [0.2.0] - 2026-09-14

### Added

**3-command CLI restructure:**

- `opt info` — read-only triage with hash extraction: hash lines to stdout, `status:scheme` summary to stderr (`encrypted:agile-sha512`, `removable:sheets(3)`, `trivial:xor-obfuscation`, etc.)
- `opt unlock` — try everything: info -> decode -> decrypt -> collide -> bypass -> info, zero-config recovery pipeline
- `opt advanced` — 8 expert subcommands for individual operations (`extract`, `decode`, `collide`, `bypass`, `decrypt`, and others)

**Product detection:**

- Detects Word, Excel, PowerPoint, OneNote, Outlook, Access, Visio, Project, and Publisher from internal OLE/OOXML streams
- Extension fallback for encrypted OOXML files where stream inspection fails
- `detect_product()` exported in the public API

**Multi-file and directory input:**

- `opt info *.xlsx folder/ file1.docx` — glob, directory walk, and multi-path in a single invocation

**Output modes:**

- `--debug` — detailed container/gate/scheme analysis on stderr
- `--json` — structured output for programmatic consumption
- Clean ASCII output when piped (Rich auto-detects TTY, no ANSI escape sequences in non-interactive use)

**ODF 1.3 decryption:**

- Argon2id + AES-256-GCM decryption support via `argon2-cffi`

**Crypto abstraction layer:**

- `crypto/ciphers.py` — centralised cipher module; all `cryptography` library imports confined to this single file. Provides RC4 (pure-Python, RFC 6229-verified), AES-CBC/ECB/GCM, Blowfish-CFB, 3DES-CBC/ECB, RC2-CBC, DESX-CBC (per draft-ietf-ipsec-ciph-desx-00), and string-based agile dispatchers.
- `crypto/hashes.py` — centralised hash/KDF module; all `argon2-cffi` imports confined here. Pure-Python MD4 (RFC 1320) and MD2 (RFC 1319), unified `digest()`/`new()` dispatch over hashlib + legacy hashes, PBKDF2-HMAC-SHA1, Argon2id, and `compare_digest`.
- Protocol modules (`ecma376`, `odf`, `rc4legacy`, `protection`, etc.) import from `ciphers`/`hashes` instead of reaching into third-party libraries directly.

**Public API exports:**

- `FormatHandler`, `HandlerNotImplementedError`, and `detect_product` now exported from the top-level package

### Changed

- CLI restructured from 7 top-level commands to 3: `info` absorbs `extract` (hash lines go to stdout automatically), `advanced` absorbs `decode`, `collide`, `bypass`, `decrypt`
- Dropped `pycryptodome` dependency — sole usage (2-key 3DES-ECB in ULS password decode) replaced by `cryptography`'s TripleDES, which accepts 16-byte keys directly with identical output
- Four independent RC4 implementations (`rc4legacy`, `msisam`, `uls`, `formats/access`) consolidated into one canonical pure-Python implementation in `ciphers.py`
- All `hashlib` calls in production code routed through `hashes.digest()` or `hashes.new()` — `hashlib` now imported only in `hashes.py` and the algorithm-availability probe in `ecma376.py`
- AES-ECB implementation switched from CBC(IV=0)+XOR workaround to direct ECB mode (the workaround avoided a ruff S305 warning that is now suppressed in the centralised cipher module)
- Per-file ruff ignores in `pyproject.toml` audited and reduced from 8 entries to 6 — stale suppressions for `ecma376.py` removed after cipher code moved to `ciphers.py`
- `pytest` treats `DeprecationWarning` as error

### Fixed

- `_SCHEME_TO_TAG` missing `HashScheme.MSISAM` entry — MSISAM files rendered as `encrypted:open` instead of `encrypted:msisam` in CLI output
- Operator precedence in `unified_odf_line` — `or` / ternary grouped correctly by accident but was fragile; explicit parentheses added
- `_resolve_hash` return type narrowed to `_LegacyHashWrapper` but `hashes.new()` returns `hashlib._Hash` for standard algorithms — widened to correct union type
- Type errors in `uls.py` (`bytearray` passed where `bytes` typed) and `ooxml.py` (redundant `None` check on `unified_protect_line_from_sid`)
- `TypeError` used instead of `ValueError` for `isinstance` guard in ACE 2007 verifier (TRY004)
- `__main__.py` missing `__name__` guard
- Exception class in `extract`/`decrypt`/`bypass` docstrings referenced `NotImplementedError` instead of `HandlerNotImplementedError`
- Dead code removed: `_UNSUPPORTED_ALGORITHMS` (protection.py), `_block_size_for` (ecma376.py), unreachable `len(blob)==0` guard (access.py), `_AES_BLOCK` constant (ciphers.py)
- `Final` type annotations added to 7 constants in `formats/odf.py`
- Missing comments and docstrings added across 5 crypto modules (~30 constants + 5 functions)
- Duplicate comment block in `pyproject.toml` ruff per-file-ignores
- ANSI escape sequences leaked into piped output (Rich now detects TTY before emitting control codes)
- TripleDES deprecation warnings from `cryptography` library on short keys

## [0.1.0] - 2026-07-02

Initial release. `opt` triages a file, extracts crackable hashes, bypasses free gates, and decrypts document-open encryption with a known or default password — handing the GPU work to hashcat.

### Added

**5 CLI commands:**

- `opt info` — read-only triage: per-gate breakdown to stderr, machine-readable summary to stdout with plain-English name, cheapest recovery action, hashcat mode, and byte location
- `opt extract` — emit one hash line per crackable gate
- `opt bypass` — strip or clear every non-encrypting gate into a new file (sheet/workbook/document/write/range/revisions protection, VBA project lock, PST advisory password, ODF body protection, legacy `.xls` protection and file-sharing records)
- `opt decrypt` — write a plaintext copy using a known or default password
- `opt unlock` — the four wired together: info -> decrypt/extract -> bypass -> info

**Container detection:**

- Magic-byte detection for OLE/CFB, OOXML/ZIP, OpenDocument, OneNote, Outlook PST, and Access — format and type resolved by content, not extension
- Modern OOXML packages carrying a document-open password recognised by OLE `EncryptionInfo` re-wrap rather than by being a ZIP

**13 hashcat-compatible hash formats:**

- ECMA-376 standard: `9400` (SHA-1 x50000 + AES-ECB)
- ECMA-376 agile: `9500` (SHA-1 spin + AES-CBC), `9600` (SHA-512 spin + AES-CBC)
- Legacy RC4: `9700`/`9800` (RC4+MD5 / RC4-CryptoAPI+SHA-1), with `9710`/`9720`/`9810`/`9820` colliders
- ODF: `18400` (1.2 PBKDF2 + AES-256-CBC), `18600` (1.1 Blowfish-CFB)
- OneNote: emitted as `9600`
- ISO protection: `25300` (SHA-512, spinCount 100000, 16-byte salt)
- VBA project: `110` (SHA-1 verifier)

**Decryption:**

- ECMA-376 standard (SHA-1 x50000 + AES-ECB), ECMA-376 agile (SHA-1/SHA-512 spin + AES-CBC), legacy RC4 (RC4+MD5 and RC4-CryptoAPI+SHA-1), ODF (Blowfish-CFB 1.1, PBKDF2 + AES-256-CBC 1.2)
- Default passwords tried silently: empty string, `VelvetSweatshop` (Excel), `/01Hannes Ruescher/01` (PowerPoint), per `[MS-OFFCRYPTO]` section 2.4.2.3

**Legacy scramble recovery:**

- XOR-obfuscation decode and 16/32-bit verifier collision for `.doc`/`.xls` open scramble — content recovered with no password and no crack

**Safety invariant:**

- Every writing command opens input read-only and produces a new file: output path refused when it equals input (by real path), existing output refused without `--force`, write is an atomic rename from a temp file
- Exit codes: `0` success, `1` error, `2` unsupported gate/scheme, `3` no gate, `4` crack required, `5` unrecoverable (signature/IRM), `6` refused for safety

**Dependencies:**

- `typer`, `rich`, `olefile`, `cryptography` (AES/Blowfish/3DES/RC2/hashes/PBKDF2), `typing-extensions` (`@override` backport for 3.11 floor), `argon2-cffi` (ODF 1.3 Argon2id KDF)

### Known limitations

- ODF 1.3 (Argon2id + AES-256-GCM) detected but no hashcat mode — extraction reports a gap rather than emitting an unusable line
- Mode `25300` ingests only the modern Office default shape (SHA-512, spinCount 100000, 16-byte salt); other primitives, spin counts, or salt lengths are gaps; `bypass` is still the fast path since the body is unencrypted
- Non-default agile tuples (SHA-256/SHA-384, AES-192/3DES/RC2, non-100000 spin) and SHA-1/SHA-256 forms of the ISO protection hash are recognised but have no single hashcat profile
- Access (`.mdb`/`.accdb`), Microsoft Project (`.mpp`), and Office 95 and earlier are outside the spec corpus — handling is community reverse-engineering and marked UNCONFIRMED; the ACE `.accdb` agile-reuse mapping to mode `9600` is unverified
- Digital signatures and IRM/RMS (including Outlook EDP/WIP variant) carry no in-file password secret and are not password-recoverable; reported as such with exit `5`

[0.3.0]: https://github.com/StrongWind1/office-password-toolkit/releases/tag/v0.3.0
[0.2.0]: https://github.com/StrongWind1/office-password-toolkit/releases/tag/v0.2.0
[0.1.0]: https://github.com/StrongWind1/office-password-toolkit/releases/tag/v0.1.0
