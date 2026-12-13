# SPDX-License-Identifier: Apache-2.0
"""Regenerate ``tests/corpus/INFO.md`` from the toolkit's own triage of the corpus.

The page records what the toolkit reports for every file under
``tests/corpus`` (``encrypted``, ``protected``, ``generated`` and ``lab``), so
that a change in behaviour shows up as a reviewable diff.

It is tool output, not ground truth.  A wrong answer from the toolkit is
written down here as faithfully as a right one, so nothing may be validated
against this page.  Ground truth is ``tests/corpus/passwords.json`` together
with the tests that compare results against independent readers.

Run from the repository root::

    uv run python tools/regen_corpus_docs.py
"""

from __future__ import annotations

import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from office_password_toolkit import UnreadableFileError, detect, handler_for

_CORPUS = Path("tests/corpus")
_SECTIONS = ("encrypted", "protected", "generated", "lab")
_OUTPUT = _CORPUS / "INFO.md"
_HEADER = """# Corpus info pages

What `opt advanced detail` reports for every file in the first-party corpus ({total} files). Regenerate with `uv run python tools/regen_corpus_docs.py`.

This page is a snapshot of the toolkit's output, kept so that a change in behaviour appears as a diff. It is not ground truth: a wrong answer is recorded here exactly like a right one. Ground truth is `passwords.json` and the tests that check results against independent readers.
"""


def _describe(path: Path) -> list[str]:
    """Return the summary line for one corpus file followed by one line per gate."""
    relative = path.relative_to(_CORPUS).as_posix()
    result = detect(path)
    extension = result.extension or "(none)"
    if result.error is not None:
        return [f"{relative}\t{result.container.value}\t{extension}\tunreadable: {result.error}"]
    state = "encrypted" if result.encrypted else "not encrypted"
    lines = [f"{relative}\t{result.container.value}\t{extension}\t{state}"]
    handler = handler_for(result.container)
    if handler is None:
        return [*lines, "  gates: no handler for this container"]
    try:
        gates = handler.gates(path)
    except UnreadableFileError as exc:
        return [*lines, f"  gates: unreadable: {exc}"]
    if not gates:
        return [*lines, "  gates: none present"]
    for gate in gates:
        mode = f" (hashcat -m {gate.hashcat_mode})" if gate.hashcat_mode is not None else ""
        where = f" @ {gate.where}" if gate.where else ""
        note = f" -- {gate.note}" if gate.note else ""
        lines.append(f"  {gate.display_name}: {gate.recovery.value}{mode}{where}{note}")
    return lines


def _section(name: str, pool: ProcessPoolExecutor) -> tuple[int, list[str]]:
    """Return the file count and the rendered block for one corpus directory.

    Probing an encrypted file for a default password runs its key derivation, so
    the files are described in worker processes; ``map`` keeps them in name order.
    """
    files = sorted(p for p in (_CORPUS / name).iterdir() if p.is_file() and not p.name.startswith("."))
    body = [line for lines in pool.map(_describe, files, chunksize=16) for line in lines]
    block = ["", f"## {name}/ ({len(files)} files)", "", "```text", *body, "```"]
    return len(files), block


def main() -> int:
    """Write ``tests/corpus/INFO.md`` and report how many files it covers."""
    if not _CORPUS.is_dir():
        sys.stderr.write("run this from the repository root\n")
        return 1
    total = 0
    blocks: list[str] = []
    with ProcessPoolExecutor() as pool:
        for name in _SECTIONS:
            count, block = _section(name, pool)
            total += count
            blocks.extend(block)
    _OUTPUT.write_text(_HEADER.format(total=total) + "\n".join(blocks) + "\n", encoding="utf-8")
    sys.stdout.write(f"wrote {_OUTPUT} ({total} files)\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
