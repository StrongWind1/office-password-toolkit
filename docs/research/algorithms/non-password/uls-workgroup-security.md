# Jet User-Level Security (ULS) — Workgroup Password and Identity Decode

🟢 **Cleartext / Decode** — 3DES-encrypted passwords and workgroup identity in Access `.mdw` workgroup files

## Overview

- Jet User-Level Security (ULS) is the per-user access-control system for Microsoft Access 97 through Access 2003. It was retired with Access 2007 (ACE engine) but `.mdw` files persist in legacy environments
- Passwords, workgroup identity (WID/owner/organisation), and Personal IDs (PID) are stored in the `MSysAccounts` system table of the workgroup information file (`.mdw` / `.mda`)
- All three are recoverable without brute-forcing — the 3DES keys are fixed constants embedded in `msjet40.dll`, and the PID obfuscation is a reversible positional transform
- No published `[MS-*]` Open Specification exists for ULS or the `.mdw` format; all content is **UNCONFIRMED** reverse-engineering from `msjet40.dll` disassembly and thewd-hub `aspwsupport.cpp` (v1.01)
- Used by: `.mdw` / `.mda` (Jet 3 = Access 95/97, Jet 4 = Access 2000-2003)
- Recovery class: **DECODE** — passwords are 3DES-encrypted with a fixed key; instant recovery
- Toolkit module: `crypto/uls.py`, `formats/mdw.py`

## Three Independent Ciphers

ULS uses three separate cryptographic constructions, each with its own fixed key:

### 1. User Passwords (3DES-EDE2-ECB)

```mermaid
flowchart LR
  A["MSysAccounts\nPassword field\n(5 × 8-byte blocks)"] --> B["3DES-ECB decrypt\nkey: kjhggautnitremvk"]
  B --> C["Strip null padding\n+ workgroup-key sentinels"]
  C --> D["Cleartext password\n(UTF-16LE, Jet 4)\n(cp1252, Jet 3)"]
```

- **Cipher:** Two-key Triple DES (EDE2) in ECB mode
- **Key:** `kjhggautnitremvk` (16 bytes / 128 bits) — hardcoded in `msjet40.dll`
- **Block size:** 8 bytes (DES block)
- **Field size:** 40 bytes (5 blocks) for Jet 4; 16 bytes (2 blocks) for Jet 3
- **Encoding:** UTF-16LE for Jet 4 (Access 2000+); cp1252 single-byte for Jet 3 (Access 95/97)
- **Sentinel:** Unused blocks contain the workgroup key constant `6952AD67F3D5E1E6`; decryption stops at the first sentinel block
- **Recovery:** Deterministic — the key is fixed and public. No password or secret needed.

### 2. Workgroup Identity (3DES-EDE2-ECB)

```mermaid
flowchart LR
  A["Admins group SID\n(marker byte +\n12 × 8-byte blocks)"] --> B["3DES-ECB decrypt\nkey: rkatpvjgjshcsabn"]
  B --> C["Split into 3 fields:\nWID (0x15 B)\nOwner (0x28 B)\nOrg (0x28 B)"]
  C --> D["Null-terminated\nASCII strings"]
```

- **Cipher:** Two-key Triple DES (EDE2) in ECB mode
- **Key:** `rkatpvjgjshcsabn` (16 bytes / 128 bits) — hardcoded in `msjet40.dll`
- **Admins SID:** 102 bytes — a `0x01` marker byte, 12 complete cipher blocks (96 bytes), and the first 5 bytes of a 13th block. The built-in `Users` group and `admin` user have 2-byte SIDs (`02 01`, `03 01`); accounts created with a PID have SIDs that start with `0xFE`
- **Payload offset:** the encrypted identity starts one byte into the SID, directly after the marker. Confirmed on engine-written Jet 4 workgroups, where re-encrypting the decoded identity reproduces the stored SID byte for byte; the toolkit applies the same offset to Jet 3
- **Layout:** a 101-byte buffer padded with spaces, holding three ASCII fields at fixed offsets, each terminated by a NUL. An empty field is stored as a single space, so a default workgroup decodes to three one-space strings:
  - Workgroup ID (WID): bytes 0x00-0x14 (21 bytes)
  - Owner Name: bytes 0x15-0x3C (40 bytes)
  - Organisation: bytes 0x3D-0x64 (40 bytes). Bytes 0x60-0x64 fall in the cut 13th block and cannot be decrypted, so only the first 35 bytes of the organisation are recoverable

### 3. Personal ID / PID (Custom Obfuscation)

```mermaid
flowchart LR
  A["Account SID field"] --> B["Parse header\n(FF marker or\nbase_value byte)"]
  B --> C["Positional XOR\n(magic 0x7FA52EBD)"]
  C --> D["Circular bit-shift\n(sub_value % 7 + 1)"]
  D --> E["Split-and-swap\n(half-buffer reverse)"]
  E --> F["Stride extraction\n(every 1+increment)"]
  F --> G["Recovered PID\n(ASCII string)"]
```

- **NOT 3DES** — a custom reversible obfuscation, not a standard cipher
- **Magic constant:** `0x7FA52EBD` — used to derive the per-position XOR byte: `(magic // sub_value) * position & 0xFF`
- **Three layers (applied in order, reversed for decode):**
  1. **Positional XOR:** Each byte XORed with `(xor_value * index) & 0xFF`
  2. **Circular bit-shift:** Right-rotate by `(sub_value % 7) + 1` bits across the entire buffer
  3. **Split-and-swap:** Buffer split at midpoint, halves exchanged
- After reversing, PID characters are extracted at stride positions: `recovered[i] = reversed_buf[i * (1 + increment)]`
- **Parameters:** `base_value` = PID length (from SID header), `sub_value` = total_length - base_value

## MDW File Structure

The `.mdw` workgroup file is an ordinary paged Jet database with its own signature. Accounts are rows of the `MSysAccounts` system table and, like the rows of any Jet table, they are spread over as many data pages as the table needs.

| Region | Offset | Description |
|---|---|---|
| Signature | 0x04 | `Jet System DB` (13 bytes) — identifies the file as a workgroup database |
| Engine version | 0x14 | `0x00` = Jet 3 (Access 95/97, 2048-byte pages); `0x01` = Jet 4 (Access 2000-2003, 4096-byte pages) |
| RC4-obfuscated header | 0x18 | 90 bytes, key `C7 DA 39 6B` — contains the 4-byte page-encoding key at offset 0x3E |
| Pages 1..n | page number × page size | Each page is RC4-encrypted with `encoding key XOR page number` (4 bytes, little-endian); a zero encoding key means the pages are stored plain |

### Account Enumeration

1. **Find the table definition.** Pages of type `0x02` are table definitions and carry the table's column list. `MSysAccounts` is the table with the columns `FGroup`, `Name`, `Password`, and `SID` (Jet 4 adds `OLDSID`). It is page 6 in every Jet 4 workgroup examined, but the toolkit identifies it by its columns, not by position.
2. **Collect its data pages.** Every data page (type `0x01`) stores the page number of the table definition that owns it at offset 0x04. A default workgroup has one `MSysAccounts` page (file offset 0x15000 in Jet 4, 0xE000 in Jet 3). A page holds a few dozen accounts, and the engine allocates further pages elsewhere in the file as the workgroup grows: the 153-account lab workgroup uses pages 21, 29, 33, and 41.
3. **Walk each page's row-offset table.** The row count sits at 0x08 (Jet 3) or 0x0C (Jet 4), followed by one 2-byte entry per row. The low 13 bits are the row's offset. Rows are packed downwards from the end of the page, so a row ends where the previous entry's row starts.
4. **Apply the two flag bits.** `0x8000 | 0x4000` marks a deleted row. `0x4000` alone marks a row the engine relocated: the slot holds a 4-byte pointer (row number, then a 3-byte page number) to the row's new location, and that location is itself flagged `0x8000` so that a sequential scan does not report the row twice.
5. **Split the row.** A row starts with its column count and ends with a null mask, preceded by the variable-column count and one offset per variable-length column (1-byte values in Jet 3, 2-byte in Jet 4). `Name`, `SID`, and `Password` are variable-length columns; `FGroup` is a boolean and is stored only as its null-mask bit.
6. **Cross-check the count.** The table definition records the table's live row count. The toolkit logs a warning when the number of decoded accounts differs from it.

The `Admins` group row is special: its SID is not an obfuscated PID but the 3DES-encrypted workgroup identity described above, starting one byte into the field.

Toolkit versions up to 0.2.0 decrypted only the default `MSysAccounts` page at its fixed offset, so any workgroup that had outgrown that page was truncated.

## Sources

| Source | Role |
|---|---|
| `msjet40.dll` disassembly | Original reverse-engineering of the 3DES keys, field layouts, and PID obfuscation |
| thewd-hub `aspwsupport.cpp` (v1.01) | Independent confirmation of all three decode algorithms; PID recovery algorithm ported from `recoverPID()` |
| mdbtools `HACKING`, Jackcess `JetFormat` / `TableImpl` | Page, table-definition, and row layout for Jet 3 and Jet 4, including the row-offset flag bits |
| Lab `.mdw` files (Access 2000, 2003, 2013) | Empirical verification: passwords, WIDs, PIDs confirmed byte-identical to the values entered in Access |
| Lab workgroup with 123 users and 30 groups (DAO 3.6) | Multi-page enumeration: account names, passwords, and PIDs match the values DAO created and reports |
| Lab encoded Jet 3 database (DAO 3.6, `dbVersion30`) | Jet 3 page key, table definition, row layout, deleted slots, and relocated rows confirmed against engine output |

## Known Limitations

- Jet 3 (Access 95/97): the page, table-definition, and row layout is confirmed against an encoded Jet 3 database written by the Jet engine, and the 16-byte password field against synthetic vectors, but the corpus holds no engine-written Jet 3 workgroup file — the Jet 4 engine can neither create one nor convert a workgroup file down to version 3.0
- Jet 3 rows of 256 bytes or more use a jump table that is not parsed; `MSysAccounts` rows cannot reach that size
- Group membership is detected (Admins/Users/Guests) but individual object-level permissions (table/query/form ACLs) are not parsed — the toolkit recovers credentials, not the permission graph
- PID recovery is exact for standard-length PIDs (4-20 chars) but has not been tested with edge-case lengths outside that range
