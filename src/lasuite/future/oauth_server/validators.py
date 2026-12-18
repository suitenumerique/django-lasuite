"""DOT request validator that also requires an active consent."""

from oauth2_provider.oauth2_validators import OAuth2Validator

from .permissions import ALLOWED_GRANT_TYPES
from .services import get_active_consent, is_user_allowed


class ConsentOAuth2Validator(OAuth2Validator):
    """
    Refuse grants without user, and refreshing tokens once the user's consent is revoked or expired.

    DOT rotates refresh tokens with a sliding lifetime; the consent adds the
    absolute one, and lets the product cut a client off without touching DOT.
    """

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        """Check the authorization code as DOT does, then that the user is still allowed."""
        return super().validate_code(client_id, code, client, request, *args, **kwargs) and is_user_allowed(
            request.user
        )

    def validate_grant_type(self, client_id, grant_type, client, request, *args, **kwargs):
        """
        Allow only the authorization code and refresh token grants, whatever the client's type.

        Every token must have a user who consented. A client_credentials client, for
        instance one created by hand in the admin, would get tokens without user.
        """
        if grant_type not in ALLOWED_GRANT_TYPES:
            return False
        return super().validate_grant_type(client_id, grant_type, client, request, *args, **kwargs)

    def validate_user(self, username, password, client, request, *args, **kwargs):
        """
        Never check a user's password: the password grant is not supported.

        oauthlib calls this before validate_grant_type, so DOT's implementation,
        which calls authenticate(), would tell right passwords from wrong ones.
        """
        return False

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        """Check the refresh token as DOT does, then the user and a consent older than the token."""
        if not super().validate_refresh_token(refresh_token, client, request, *args, **kwargs):
            return False
        user = request.user
        issued_at = request.refresh_token_instance.created
        return bool(is_user_allowed(user) and get_active_consent(user, client, issued_at=issued_at))
