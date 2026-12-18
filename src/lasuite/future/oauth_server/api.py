"""
API used by the product's frontend: the consent page and the user's connected applications.

These views use the product's default DRF authentication (its session), so they
are protected against CSRF like the rest of its API.
"""

from urllib.parse import urlsplit

from django.shortcuts import get_object_or_404
from oauth2_provider.exceptions import OAuthToolkitError
from oauth2_provider.models import get_application_model
from rest_framework import mixins, serializers, status, viewsets
from rest_framework.exceptions import NotFound, PermissionDenied
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .conf import get_consent_handler
from .models import AuthorizationRequest, Consent
from .services import (
    AuthorizationRequestNotPendingError,
    ConsentNotActiveError,
    approve,
    deny,
    is_user_allowed,
    replace_resources,
    revoke_consent,
)

NOT_PENDING = "This authorization request is no longer pending."


class ClientSerializer(serializers.ModelSerializer):
    """What the user needs to recognise a client."""

    origin = serializers.CharField(source="registration_source", read_only=True)
    verified_domain = serializers.SerializerMethodField()

    class Meta:  # noqa: D106
        model = get_application_model()
        fields = ["client_id", "name", "origin", "verified_domain"]
        read_only_fields = fields

    def get_verified_domain(self, application):
        """Return the domain that published the client's metadata document; None if nothing proves it."""
        if application.registration_source == application.RegistrationSource.CIMD:
            return urlsplit(application.client_id).hostname
        return None


class AuthorizationRequestSerializer(serializers.ModelSerializer):
    """An authorization request, as shown on the consent page."""

    client = ClientSerializer(source="application", read_only=True)
    redirect_domain = serializers.SerializerMethodField()
    requires_resources = serializers.SerializerMethodField()

    class Meta:  # noqa: D106
        model = AuthorizationRequest
        fields = ["id", "client", "redirect_domain", "scope", "status", "expires_at", "requires_resources"]
        read_only_fields = fields

    def get_redirect_domain(self, authorization_request):
        """Return the domain the user goes back to, which receives the authorization code."""
        return urlsplit(authorization_request.credentials["redirect_uri"]).hostname

    def get_requires_resources(self, _authorization_request):
        """Return whether the user must choose at least one resource."""
        return get_consent_handler().requires_resources


class ConsentDecisionSerializer(serializers.Serializer):  # pylint: disable=abstract-method
    """The user's answer on the consent page."""

    decision = serializers.ChoiceField(choices=["allow", "deny"])
    resources = serializers.JSONField(required=False, default=list)


class ConsentSerializer(serializers.ModelSerializer):
    """A client the user connected, with what it may access."""

    client = ClientSerializer(source="application", read_only=True)
    resources = serializers.SerializerMethodField()

    class Meta:  # noqa: D106
        model = Consent
        fields = ["id", "client", "created_at", "last_used_at", "expires_at", "resources"]
        read_only_fields = fields

    def get_resources(self, consent):
        """Return the resources shared with the client, described by the product."""
        return get_consent_handler().describe_resources(consent)


class ConsentResourcesSerializer(serializers.Serializer):  # pylint: disable=abstract-method
    """A new selection of resources for an existing consent."""

    resources = serializers.JSONField()


def _validated_resources(user, resources):
    handler = get_consent_handler()
    validated = handler.validate_resources(user, resources)
    if handler.requires_resources and not validated:
        raise serializers.ValidationError({"resources": "Choose at least one resource."})
    return handler, validated


def _pending_request_or_404(request, request_id):
    authorization_request = get_object_or_404(
        AuthorizationRequest.objects.select_related("application"), pk=request_id, user=request.user
    )
    if not authorization_request.is_pending:
        raise serializers.ValidationError({"detail": NOT_PENDING})
    return authorization_request


def _check_user_allowed(user):
    if not is_user_allowed(user):
        raise PermissionDenied("You are not allowed to connect applications.")


class ConsentRequestView(APIView):
    """Show an authorization request to its user, then record the decision."""

    permission_classes = [IsAuthenticated]

    def get(self, request, request_id):
        """Describe the pending request: which client asks, and where the user goes back to."""
        authorization_request = _pending_request_or_404(request, request_id)
        _check_user_allowed(request.user)
        return Response(AuthorizationRequestSerializer(authorization_request).data)

    def post(self, request, request_id):
        """
        Approve or deny the request and return the URL to send the user back to the client.

        On approval, every chosen resource is validated by the product before the
        consent is recorded and DOT issues the code.
        """
        authorization_request = _pending_request_or_404(request, request_id)
        decision = ConsentDecisionSerializer(data=request.data)
        decision.is_valid(raise_exception=True)

        try:
            if decision.validated_data["decision"] == "deny":
                return Response({"redirect_to": deny(request, authorization_request)})

            _check_user_allowed(request.user)
            handler, resources = _validated_resources(request.user, decision.validated_data["resources"])
            redirect_to = approve(request._request, authorization_request, resources, handler)  # noqa: SLF001
        except AuthorizationRequestNotPendingError as error:
            raise serializers.ValidationError({"detail": NOT_PENDING}) from error
        except OAuthToolkitError as error:
            raise serializers.ValidationError({"detail": error.oauthlib_error.description}) from error
        return Response({"redirect_to": redirect_to})


class ConsentViewSet(mixins.ListModelMixin, mixins.DestroyModelMixin, viewsets.GenericViewSet):
    """The applications the user connected: list them, change what they access, revoke them."""

    permission_classes = [IsAuthenticated]
    serializer_class = ConsentSerializer
    pagination_class = None

    def get_queryset(self):
        """Only the active consents of the current user."""
        return (
            Consent.objects.active()
            .filter(user=self.request.user)
            .select_related("application")
            .order_by("-created_at")
        )

    def partial_update(self, request, *args, **kwargs):
        """Replace the resources shared with the client; its tokens stay valid."""
        consent = self.get_object()
        payload = ConsentResourcesSerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        handler, resources = _validated_resources(request.user, payload.validated_data["resources"])
        try:
            consent = replace_resources(consent, resources, handler)
        except ConsentNotActiveError as error:
            raise NotFound from error
        return Response(ConsentSerializer(consent).data)

    def destroy(self, request, *args, **kwargs):
        """Revoke the consent and all the tokens of the client for this user."""
        revoke_consent(self.get_object())
        return Response(status=status.HTTP_204_NO_CONTENT)
