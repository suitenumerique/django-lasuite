"""DOT request validator that also requires an active consent."""

from oauth2_provider.oauth2_validators import OAuth2Validator

from .services import get_active_consent, is_user_allowed


class ConsentOAuth2Validator(OAuth2Validator):
    """
    Refuse refreshing tokens once the user's consent is revoked or expired.

    DOT rotates refresh tokens with a sliding lifetime; the consent adds the
    absolute one, and lets the product cut a client off without touching DOT.
    """

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        """Check the authorization code as DOT does, then that the user is still allowed."""
        return super().validate_code(client_id, code, client, request, *args, **kwargs) and is_user_allowed(
            request.user
        )

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        """Check the refresh token as DOT does, then the user and a consent older than the token."""
        if not super().validate_refresh_token(refresh_token, client, request, *args, **kwargs):
            return False
        user = request.user
        issued_at = request.refresh_token_instance.created
        return bool(is_user_allowed(user) and get_active_consent(user, client, issued_at=issued_at))
