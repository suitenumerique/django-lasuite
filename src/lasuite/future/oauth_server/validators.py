"""DOT request validator that also requires an active consent."""

from oauth2_provider.oauth2_validators import OAuth2Validator

from .services import get_active_consent


class ConsentOAuth2Validator(OAuth2Validator):
    """
    Refuse to refresh tokens once the user's consent is revoked or expired.

    DOT rotates refresh tokens with a sliding lifetime; the consent adds the
    absolute one, and lets the product cut a client off without touching DOT.
    """

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        """Check the refresh token as DOT does, then the consent and the account."""
        if not super().validate_refresh_token(refresh_token, client, request, *args, **kwargs):
            return False
        user = request.user
        return bool(user and user.is_active and get_active_consent(user, client))
