"""User related validators."""

from django.core.exceptions import ValidationError
from django.utils.translation import gettext_lazy as _


def sub_validator(value):
    """
    Validate that the sub is printable ASCII only, with 255 characters or less.

    OpenID Connect Core 1.0 (section 2) allows any ASCII (RFC 20) string of
    at most 255 characters, so no character whitelist is applied: providers
    legitimately emit "|" (Auth0), ":" (Keycloak), "=", "/", etc. As a
    deliberate hardening beyond the spec, ASCII control characters
    (U+0000-U+001F and U+007F) are rejected: no known provider emits them,
    NUL cannot be stored in PostgreSQL text fields, and the others invite
    log-injection and interoperability issues. For ASCII values,
    ``isprintable()`` is false exactly for those control characters, while
    space (U+0020) remains allowed.

    On a model field, Django casts the value to a string and does not run the
    validators on empty values. Called directly, for instance on the sub claim
    of a token before looking the user up, the validator rejects anything that
    is not a non-empty string, so a missing or malformed claim fails with a
    ``ValidationError``. A caller accepting numeric subs has to cast those
    numbers itself, and only those: ``str(None)`` would be a valid sub.
    """
    msg = _("Enter a valid sub. This value should be printable ASCII only, with 255 characters or less.")

    if not isinstance(value, str) or not value:
        raise ValidationError(msg)

    if len(value) > 255:  # noqa: PLR2004
        raise ValidationError(msg)

    if not value.isascii() or not value.isprintable():
        raise ValidationError(msg)
