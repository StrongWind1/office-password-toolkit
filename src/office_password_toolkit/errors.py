# SPDX-License-Identifier: Apache-2.0
"""Exceptions shared by the format handlers and the CLI.

They exist so that three different outcomes can never be confused with each
other: "this file has no protection", "this file could not be read", and "that
password is wrong".

Import rules: this module imports only from the standard library.
"""

from __future__ import annotations


class UnreadableFileError(Exception):
    """The file was recognised but could not be parsed, so its protection is unknown.

    Raised for truncated or damaged containers, for structures a handler cannot
    follow, and for files refused by a safety limit. A handler raises this from
    ``is_encrypted``, ``gates``, ``extract``, ``bypass`` and ``decrypt`` instead
    of returning ``False`` or an empty list, which would read as "not protected".

    Deliberately not a :class:`ValueError`, so that a broad ``except ValueError``
    cannot swallow it by accident.
    """


class WrongPasswordError(ValueError):
    """The supplied password was tested against the file and does not open it.

    Raised only after the password has actually been checked against the file's
    verifier. Every other reason a decrypt cannot proceed (unsupported scheme,
    missing parameter, damaged data) must raise something else, so that a correct
    password is never reported as wrong.

    A :class:`ValueError` subclass, because handlers have always raised
    ``ValueError`` for a wrong password and callers may depend on that.
    """
