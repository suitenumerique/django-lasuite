"""User related utils."""

import string

_ASCII_LOWERCASE_TABLE = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def normalize_email(email: str | None) -> str:
    """
    Strip an email and lowercase its ASCII letters only.

    Emails are meant to be stored in this form and compared exactly.

    Non-ASCII letters are left untouched: Unicode case mappings are not
    one-to-one (the Kelvin sign U+212A lowercases to "k"), so applying them
    would let two distinct addresses match each other.

    A missing email, `None` or blank, is returned as an empty string.
    """
    return (email or "").strip().translate(_ASCII_LOWERCASE_TABLE)
