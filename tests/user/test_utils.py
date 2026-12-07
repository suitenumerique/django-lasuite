"""Tests for user utils."""

import pytest

from lasuite.user.utils import normalize_email


@pytest.mark.parametrize(
    ("email", "expected"),
    [
        ("John.Doe@example.com", "john.doe@example.com"),
        ("john.doe@Example.COM", "john.doe@example.com"),
        ("JOHN.DOE+TAG@SUB.EXAMPLE.COM", "john.doe+tag@sub.example.com"),
        ("  John.Doe@Example.COM ", "john.doe@example.com"),
        ("\tJohn.Doe@Example.COM\r\n", "john.doe@example.com"),
    ],
)
def test_normalize_email_ascii(email, expected):
    """ASCII letters are lowercased in the whole address, once it is stripped."""
    assert normalize_email(email) == expected


@pytest.mark.parametrize(
    ("email", "expected"),
    [
        # `str.upper()` turns it into "I"
        (
            "D\N{LATIN SMALL LETTER DOTLESS I}sk@Example.com",
            "d\N{LATIN SMALL LETTER DOTLESS I}sk@example.com",
        ),
        # `str.upper()` turns it into "S"
        (
            "Di\N{LATIN SMALL LETTER LONG S}k@Example.com",
            "di\N{LATIN SMALL LETTER LONG S}k@example.com",
        ),
        # `str.lower()` turns it into "k"
        (
            "Dis\N{KELVIN SIGN}@Example.com",
            "dis\N{KELVIN SIGN}@example.com",
        ),
        # `str.lower()` turns it into "i" followed by a combining dot above
        (
            "\N{LATIN CAPITAL LETTER I WITH DOT ABOVE}lker@Example.com",
            "\N{LATIN CAPITAL LETTER I WITH DOT ABOVE}lker@example.com",
        ),
        ("Élise@Example.com", "Élise@example.com"),
        ("John@EXÄMPLE.COM", "john@exÄmple.com"),
    ],
)
def test_normalize_email_non_ascii(email, expected):
    """Non-ASCII letters are kept as is, whatever Unicode case mappings make of them."""
    assert normalize_email(email) == expected


@pytest.mark.parametrize("email", [None, "", " ", "\t\r\n"])
def test_normalize_email_blank(email):
    """A missing or blank email is normalized to an empty string."""
    assert normalize_email(email) == ""


@pytest.mark.parametrize(
    "email",
    [
        "john.doe@example.com",
        "john.doe+tag@sub.example.com",
        "Élise@example.com",
        "dis\N{KELVIN SIGN}@example.com",
    ],
)
def test_normalize_email_already_normalized(email):
    """A normalized email is left unchanged, so that normalizing is idempotent."""
    assert normalize_email(email) == email
