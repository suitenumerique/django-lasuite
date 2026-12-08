"""Tests for user exceptions."""

from lasuite.user.exceptions import DuplicateEmailError


def test_duplicate_email_error():
    """The message and the email are kept on the exception, which reads as its message."""
    error = DuplicateEmailError("This email is already used.", email="john.doe@example.com")

    assert error.message == "This email is already used."
    assert error.email == "john.doe@example.com"
    assert str(error) == "This email is already used."


def test_duplicate_email_error_defaults():
    """The message and the email are optional."""
    error = DuplicateEmailError()

    assert error.message is None
    assert error.email is None
