"""User related managers."""

from django.conf import settings
from django.contrib.auth import models as auth_models
from django.utils.translation import gettext_lazy as _

from lasuite.user.exceptions import DuplicateEmailError
from lasuite.user.utils import normalize_email


class UserManager(auth_models.UserManager):
    """Manager for the user models identified by a sub, with an email to fall back on."""

    def get_user_by_sub_or_email(self, sub, email):
        """
        Fetch an existing user by its sub, or by its email when no user has this sub.

        The email is normalized with `normalize_email` and compared exactly: the
        emails of the users are meant to be stored in this form. A missing sub
        or email matches nobody, not even the users stored without one.

        When `OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION` is enabled, the user
        with this email is returned, an active one first: an inactive user is
        returned for the caller to refuse it, instead of creating another user.
        If several active users share the email, none can be picked safely and
        a `DuplicateEmailError` is raised.

        When it is disabled, no user is returned. A `DuplicateEmailError` is
        raised if the email is already used, as creating a user would duplicate
        it, unless `OIDC_ALLOW_DUPLICATE_EMAILS` is enabled.
        """
        if sub:
            try:
                return self.get(sub=sub)
            except self.model.DoesNotExist:
                pass

        normalized_email = normalize_email(email)
        if not normalized_email:
            return None

        if settings.OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION:
            users = self.filter(email=normalized_email).order_by("-is_active")[:2]
            if len(users) > 1 and users[1].is_active:
                raise DuplicateEmailError(
                    _("Several active users are associated with this email."),
                    email=normalized_email,
                )
            return users[0] if users else None

        if not getattr(settings, "OIDC_ALLOW_DUPLICATE_EMAILS", False) and self.filter(email=normalized_email).exists():
            raise DuplicateEmailError(
                _("We couldn't find a user with this sub but the email is already associated with a registered user."),
                email=normalized_email,
            )

        return None
