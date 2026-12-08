"""Tests for user managers."""

import pytest
from django.contrib.auth import get_user_model

from lasuite.user.exceptions import DuplicateEmailError
from lasuite.user.managers import UserManager
from tests import factories

pytestmark = pytest.mark.django_db

User = get_user_model()


@pytest.fixture(name="manager")
def manager_fixture():
    """Bind the manager to the user model of the test project, which does not declare it."""
    manager = UserManager()
    manager.model = User
    return manager


@pytest.mark.parametrize("fallback", [True, False])
@pytest.mark.parametrize("email", [None, "john.doe@example.com", "jane.doe@example.com", "unknown@example.com"])
def test_get_user_by_sub_or_email_sub(manager, django_assert_num_queries, settings, fallback, email):
    """A user is found by its sub in a single query, whatever the email, even the one of another user."""
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = fallback
    settings.OIDC_ALLOW_DUPLICATE_EMAILS = False
    user = factories.UserFactory(email="john.doe@example.com")
    factories.UserFactory(email="jane.doe@example.com")

    with django_assert_num_queries(1):
        assert manager.get_user_by_sub_or_email(user.sub, email) == user


@pytest.mark.parametrize("sub", [None, ""])
def test_get_user_by_sub_or_email_missing_sub(manager, django_assert_num_queries, settings, sub):
    """A missing sub matches nobody, not even the users stored without one: only the email is looked up."""
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = True
    factories.UserFactory(sub=None, email="pending@example.com")
    factories.UserFactory(sub=None, email="invited@example.com")
    factories.UserFactory(sub="", email="blank@example.com")
    user = factories.UserFactory(email="john.doe@example.com")

    with django_assert_num_queries(0):
        assert manager.get_user_by_sub_or_email(sub, None) is None
    with django_assert_num_queries(1):
        assert manager.get_user_by_sub_or_email(sub, "unknown@example.com") is None
    with django_assert_num_queries(1):
        assert manager.get_user_by_sub_or_email(sub, "john.doe@example.com") == user


@pytest.mark.parametrize("email", ["disk@example.com", "DISK@EXAMPLE.COM", "  Disk@Example.com\n"])
def test_get_user_by_sub_or_email_email(manager, django_assert_num_queries, settings, email):
    """When no user has the sub, a user is found by its email, whatever its ASCII case, once it is stripped."""
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = True
    user = factories.UserFactory(email="disk@example.com")
    factories.UserFactory(email="other@example.com")

    with django_assert_num_queries(2):
        assert manager.get_user_by_sub_or_email("unknown-sub", email) == user


@pytest.mark.parametrize("fallback", [True, False])
@pytest.mark.parametrize(
    "email",
    [
        # `str.upper()`, like the UPPER() of PostgreSQL, turns it into "I"
        "d\N{LATIN SMALL LETTER DOTLESS I}sk@example.com",
        # `str.upper()`, like the UPPER() of PostgreSQL, turns it into "S"
        "di\N{LATIN SMALL LETTER LONG S}k@example.com",
        # `str.lower()` turns it into "k"
        "dis\N{KELVIN SIGN}@example.com",
    ],
)
def test_get_user_by_sub_or_email_email_lookalike_letter(manager, settings, fallback, email):
    """An email differing by a non-ASCII letter is another email: it is neither matched nor a duplicate."""
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = fallback
    settings.OIDC_ALLOW_DUPLICATE_EMAILS = False
    factories.UserFactory(email="disk@example.com")

    assert manager.get_user_by_sub_or_email("unknown-sub", email) is None


@pytest.mark.parametrize("fallback", [True, False])
@pytest.mark.parametrize("email", [None, "", " ", "\t\n"])
def test_get_user_by_sub_or_email_blank_email(manager, django_assert_num_queries, settings, fallback, email):
    """A missing or blank email is not looked up: it matches nobody, not even the users stored without one."""
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = fallback
    settings.OIDC_ALLOW_DUPLICATE_EMAILS = False
    factories.UserFactory(email="")
    factories.UserFactory(email=None)

    with django_assert_num_queries(1):
        assert manager.get_user_by_sub_or_email("unknown-sub", email) is None


def test_get_user_by_sub_or_email_email_stored_not_normalized(manager, settings):
    """
    Emails are compared exactly: a user whose email is not stored normalized is not found.

    The models using this manager are expected to normalize the email of their users when saving them.
    """
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = True
    factories.UserFactory(email="John.Doe@example.com")

    assert manager.get_user_by_sub_or_email("unknown-sub", "john.doe@example.com") is None
    assert manager.get_user_by_sub_or_email("unknown-sub", "John.Doe@example.com") is None


def test_get_user_by_sub_or_email_email_active_preferred(manager, settings):
    """An active user is preferred over the inactive ones sharing its email."""
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = True
    factories.UserFactory(email="john.doe@example.com", is_active=False)
    active_user = factories.UserFactory(email="john.doe@example.com")
    factories.UserFactory(email="john.doe@example.com", is_active=False)

    assert manager.get_user_by_sub_or_email("unknown-sub", "JOHN.DOE@example.com") == active_user


@pytest.mark.parametrize("count", [1, 2])
def test_get_user_by_sub_or_email_email_inactive_only(manager, settings, count):
    """
    If only inactive users have the email, one of them is returned.

    The caller can then refuse the login, instead of creating another user with this email.
    """
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = True
    inactive_users = factories.UserFactory.create_batch(count, email="john.doe@example.com", is_active=False)

    user = manager.get_user_by_sub_or_email("unknown-sub", "John.Doe@example.com")

    assert user in inactive_users
    assert user.is_active is False


def test_get_user_by_sub_or_email_email_several_active(manager, settings):
    """If several active users share the email, none can be picked safely and the lookup is refused."""
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = True
    factories.UserFactory(email="john.doe@example.com")
    factories.UserFactory(email="john.doe@example.com")
    factories.UserFactory(email="john.doe@example.com", is_active=False)

    with pytest.raises(DuplicateEmailError) as exc_info:
        manager.get_user_by_sub_or_email("unknown-sub", "John.Doe@example.com")

    assert exc_info.value.message == "Several active users are associated with this email."
    assert exc_info.value.email == "john.doe@example.com"


@pytest.mark.parametrize("is_active", [True, False])
@pytest.mark.parametrize("email", ["john.doe@example.com", "JOHN.DOE@example.com", " John.Doe@Example.com "])
def test_get_user_by_sub_or_email_no_fallback_duplicate_email(manager, settings, is_active, email):
    """
    Without the email fallback, a user is not found by its email and the lookup is refused.

    Creating a user would duplicate the email, whatever its ASCII case and whether its user is active or not.
    """
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = False
    settings.OIDC_ALLOW_DUPLICATE_EMAILS = False
    factories.UserFactory(email="john.doe@example.com", is_active=is_active)

    with pytest.raises(DuplicateEmailError) as exc_info:
        manager.get_user_by_sub_or_email("unknown-sub", email)

    assert exc_info.value.message == (
        "We couldn't find a user with this sub but the email is already associated with a registered user."
    )
    assert exc_info.value.email == "john.doe@example.com"


def test_get_user_by_sub_or_email_no_fallback_duplicate_email_by_default(manager, settings):
    """Duplicate emails are refused when the `OIDC_ALLOW_DUPLICATE_EMAILS` setting is not defined."""
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = False
    assert not hasattr(settings, "OIDC_ALLOW_DUPLICATE_EMAILS")
    factories.UserFactory(email="john.doe@example.com")

    with pytest.raises(DuplicateEmailError):
        manager.get_user_by_sub_or_email("unknown-sub", "john.doe@example.com")


def test_get_user_by_sub_or_email_no_fallback_allow_duplicate_email(manager, django_assert_num_queries, settings):
    """Without the email fallback, no user is found when duplicate emails are allowed: the email is not looked up."""
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = False
    settings.OIDC_ALLOW_DUPLICATE_EMAILS = True
    factories.UserFactory(email="john.doe@example.com")

    with django_assert_num_queries(1):
        assert manager.get_user_by_sub_or_email("unknown-sub", "john.doe@example.com") is None


def test_get_user_by_sub_or_email_no_fallback_unknown_email(manager, django_assert_num_queries, settings):
    """Without the email fallback, no user is found and nothing is refused when the email is not used yet."""
    settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = False
    settings.OIDC_ALLOW_DUPLICATE_EMAILS = False
    factories.UserFactory(email="john.doe@example.com")

    with django_assert_num_queries(2):
        assert manager.get_user_by_sub_or_email("unknown-sub", "unknown@example.com") is None
