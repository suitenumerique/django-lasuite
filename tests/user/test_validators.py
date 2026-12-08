"""Tests for user validators."""

import pytest
from django.core.exceptions import ValidationError
from django.db import models

from lasuite.user.validators import sub_validator

INVALID_SUB_MESSAGE = "Enter a valid sub. This value should be printable ASCII only, with 255 characters or less."


@pytest.mark.parametrize(
    ("sub", "is_valid"),
    [
        # cases from suitenumerique/docs PR #1295
        ("valid_sub.@+-:=/", True),
        ("invalid süb", False),
        # Auth0 emits "provider|user-id" subject identifiers
        ("auth0|644c0bc8f1874ef6d339fb34", True),
        ("google-oauth2|103547991597142817347", True),
        # Keycloak-style UUID
        ("f:550e8400-e29b-41d4-a716-446655440000:jdoe", True),
        # base64/URN-style identifiers
        ("dGVzdC1zdWItdmFsdWU=", True),
        ("urn:example:user/42", True),
        # legacy format still accepted
        ("user@example.com", True),
        # space (U+0020) is printable ASCII and remains allowed
        ("sub with space", True),
        # non-ASCII values are rejected
        ("émilie", False),
        # lone surrogates cannot even be encoded to UTF-8 for a database lookup
        ("bad\ud800sub", False),
        # ASCII control characters (U+0000-U+001F, U+007F) are rejected:
        # NUL passes isascii() but cannot be stored in PostgreSQL text
        # fields, and the others invite log injection and interop issues
        ("nul\x00sub", False),
        ("\x00", False),
        ("tab\tsub", False),
        ("newline\nsub", False),
        ("del\x7fsub", False),
        # 255 characters at most
        ("a" * 255, True),
        ("a" * 256, False),
    ],
)
def test_sub_validator(sub, is_valid):
    """
    The validator should accept any printable ASCII string of 255 characters or less.

    This is what OpenID Connect Core 1.0 §2 and RFC 7519 §4.1.2 require, control characters aside.
    """
    if is_valid:
        sub_validator(sub)
    else:
        with pytest.raises(ValidationError) as exc_info:
            sub_validator(sub)
        assert exc_info.value.messages == [INVALID_SUB_MESSAGE]


@pytest.mark.parametrize(
    "sub",
    [
        # a missing or empty sub
        None,
        "",
        # a sub which is not a string: numbers are not cast, for the caller to decide
        12345,
        1.5,
        True,
        b"valid_sub",
        ["valid_sub"],
        {"sub": "valid_sub"},
    ],
)
def test_sub_validator_not_a_non_empty_string(sub):
    """
    Anything that is not a non-empty string should be rejected when the validator is called directly.

    It should fail with a validation error like any invalid sub, rather than crash on an unexpected type.
    """
    with pytest.raises(ValidationError) as exc_info:
        sub_validator(sub)
    assert exc_info.value.messages == [INVALID_SUB_MESSAGE]


def test_sub_validator_printable_ascii_characters():
    """Each of the 95 printable ASCII characters, from space to tilde, should be accepted."""
    sub_validator("".join(chr(codepoint) for codepoint in range(0x20, 0x7F)))


@pytest.mark.parametrize("codepoint", [*range(0x20), 0x7F])
def test_sub_validator_ascii_control_characters(codepoint):
    """Each of the 33 ASCII control characters should be rejected."""
    with pytest.raises(ValidationError) as exc_info:
        sub_validator(f"sub{chr(codepoint)}")
    assert exc_info.value.messages == [INVALID_SUB_MESSAGE]


@pytest.mark.parametrize(
    ("sub", "expected"),
    [
        ("auth0|644c0bc8f1874ef6d339fb34", "auth0|644c0bc8f1874ef6d339fb34"),
        # the field casts the value to a string before validating it
        (12345, "12345"),
        # the validators of a field do not run on empty values
        (None, None),
        ("", ""),
    ],
)
def test_sub_validator_model_field_valid(sub, expected):
    """The validator should accept valid subs when set on a model field, as the products do."""
    field = models.CharField("sub", max_length=255, validators=[sub_validator], blank=True, null=True)

    assert field.clean(sub, None) == expected


@pytest.mark.parametrize("sub", ["invalid süb", "newline\nsub"])
def test_sub_validator_model_field_invalid(sub):
    """The validator should reject invalid subs when set on a model field, as the products do."""
    field = models.CharField("sub", max_length=255, validators=[sub_validator], blank=True, null=True)

    with pytest.raises(ValidationError) as exc_info:
        field.clean(sub, None)
    assert exc_info.value.messages == [INVALID_SUB_MESSAGE]
