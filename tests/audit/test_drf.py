"""Tests for the audit of DRF views through ``AuditViewMixin``."""

# pylint: disable=missing-function-docstring,unused-argument

from unittest import mock

import pytest
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from rest_framework import (
    authentication,
    decorators,
    exceptions,
    routers,
    viewsets,
)
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory
from rest_framework.views import APIView

from lasuite.future.logging import audit
from lasuite.future.logging.audit.testing import find_events
from tests.factories import UserFactory

pytestmark = pytest.mark.django_db


class ThingViewSet(audit.AuditViewMixin, viewsets.ViewSet):
    """A viewset auditing ``list`` and ``create`` but not ``destroy``."""

    authentication_classes = [authentication.BasicAuthentication]
    permission_classes = []
    audit_actions = {"list": "thing.list", "create": "thing.create"}
    error = None
    error_body = {"error": "Already exists."}

    def list(self, request):
        """Return the list response."""
        if self.error is not None:
            raise self.error
        self.audit_details = {"total": 3}
        return Response([])

    def create(self, request):
        """Return the configured error response."""
        return Response(self.error_body, status=409)

    def destroy(self, request, pk=None):
        """Return a successful delete response."""
        return Response(status=204)


GRANT = audit.Action(
    "thing.grant",
    category=audit.EventCategory.IAM,
    types=(audit.EventType.CREATION,),
)


class GrantViewSet(audit.AuditViewMixin, viewsets.ViewSet):
    """A viewset whose extra action declares its audit on the route."""

    authentication_classes = [authentication.BasicAuthentication]
    permission_classes = []
    error = None

    @decorators.action(detail=False, methods=["post"], audit_action=GRANT)
    def grant(self, request):
        """Run the audited extra action."""
        if self.error is not None:
            raise self.error
        return Response({})

    @decorators.action(detail=False, methods=["post"])
    def ping(self, request):
        """Run an unaudited extra action."""
        return Response({})


class ListingViewSet(ThingViewSet):
    """A ``ThingViewSet`` keeping the details it was built with."""

    def list(self, request):
        """Return the list response."""
        return Response([])


def test_success_is_audited_with_the_view_details(audit_events):
    """A successful action is recorded with its type and the view's details."""
    view = ThingViewSet.as_view({"get": "list"})

    response = view(APIRequestFactory().get("/things/", REMOTE_ADDR="1.2.3.4"))

    assert response.status_code == 200

    [event] = find_events(audit_events, "thing.list")

    assert event["event"]["category"] == ["api"]
    assert event["event"]["type"] == ["access"]
    assert event["event"]["outcome"] == "success"
    assert event["event"]["duration"] >= 0
    assert event["lasuite"]["details"] == {"total": 3}
    assert event["client"] == {"ip": "1.2.3.4"}
    assert event["url"] == {"path": "/things/"}
    assert event["http"] == {
        "request": {"method": "GET"},
        "response": {"status_code": 200},
    }


def test_missing_credentials_are_audited_as_authentication_denial(audit_events):
    """A 401 is a denial in the authentication category."""
    view = ThingViewSet.as_view({"get": "list"}, error=exceptions.NotAuthenticated())

    response = view(APIRequestFactory().get("/things/"))

    assert response.status_code == 401

    [event] = find_events(audit_events, "thing.list")

    assert event["event"]["category"] == ["api", "authentication"]
    assert event["event"]["type"] == ["access", "denied"]
    assert event["event"]["reason"] == "authentication_failed"
    assert event["event"]["duration"] >= 0
    assert event["lasuite"]["outcome"] == "denied"
    assert event["lasuite"]["actor"] == {"type": "anonymous"}
    assert event["http"]["response"] == {"status_code": 401}
    assert "error" not in event
    assert event["log"]["level"] == "warning"
    assert "details" not in event["lasuite"]


@pytest.mark.parametrize(
    ("error", "status_code", "outcome", "reason"),
    [
        (
            exceptions.AuthenticationFailed("bad"),
            401,
            "denied",
            "authentication_failed",
        ),
        (exceptions.PermissionDenied("scope"), 403, "denied", "permission_denied"),
        (DjangoPermissionDenied("nope"), 403, "denied", "permission_denied"),
        (exceptions.Throttled(wait=10), 429, "denied", "rate_limited"),
        (
            exceptions.ValidationError({"name": ["x"]}),
            400,
            "failure",
            "validation_error",
        ),
        (exceptions.NotFound(), 404, "failure", "not_found"),
        (exceptions.MethodNotAllowed("PUT"), 405, "failure", None),
    ],
)
def test_errors_are_audited_from_the_status_code(audit_events, error, status_code, outcome, reason):
    """The outcome and the reason are derived from the response status."""
    view = ThingViewSet.as_view({"get": "list"}, error=error)

    response = view(APIRequestFactory().get("/things/"))

    assert response.status_code == status_code

    [event] = find_events(audit_events, "thing.list")

    assert event["lasuite"]["outcome"] == outcome
    assert event["event"].get("reason") == reason
    assert event["http"]["response"] == {"status_code": status_code}


@pytest.mark.parametrize("include_message", [False, True])
def test_error_message_of_a_view_response(audit_events, include_message):
    """A view opts in explicitly before its error text can be recorded."""
    view = ThingViewSet.as_view({"post": "create"}, audit_include_error_message=include_message)

    response = view(APIRequestFactory().post("/things/"))

    assert response.status_code == 409

    [event] = find_events(audit_events, "thing.create")

    assert event["event"]["type"] == ["creation"]
    assert event["event"]["reason"] == "conflict"
    assert event["lasuite"]["outcome"] == "failure"
    if include_message:
        assert event["error"] == {"message": "Already exists."}
    else:
        assert "error" not in event
        assert "Already exists." not in str(event)


def test_error_message_of_an_oauth2_error_response(audit_events):
    """An OAuth 2.0 error reports its description rather than its code."""
    view = ThingViewSet.as_view(
        {"post": "create"},
        audit_include_error_message=True,
        error_body={"error": "server_error", "error_description": "Already exists."},
    )

    response = view(APIRequestFactory().post("/things/"))

    assert response.status_code == 409

    [event] = find_events(audit_events, "thing.create")

    assert event["error"] == {"message": "Already exists."}


class GrantView(audit.AuditViewMixin, APIView):
    """Audit the POST handler on a plain APIView."""

    authentication_classes = [authentication.BasicAuthentication]
    permission_classes = []
    audit_methods = {"post": GRANT, "delete": GRANT}
    error = None

    def post(self, request):
        """Return the configured grant outcome."""
        if self.error is not None:
            raise self.error
        return Response({})

    def get(self, request):
        """Serve the unaudited read."""
        return Response({})


@pytest.mark.parametrize("error", [None, exceptions.NotAuthenticated()])
def test_apiview_audits_declared_methods(audit_events, error):
    """Audit the POST, including a request rejected before its handler runs."""
    view = GrantView.as_view(error=error)
    response = view(APIRequestFactory().post("/grants/"))

    [event] = find_events(audit_events, GRANT)
    assert response.status_code == (200 if error is None else 401)
    assert event["http"]["response"]["status_code"] == response.status_code
    assert event["lasuite"]["outcome"] == ("success" if error is None else "denied")


@pytest.mark.parametrize(("method", "status_code"), [("get", 200), ("options", 200), ("delete", 405)])
def test_apiview_skips_unlisted_or_unimplemented_methods(audit_events, method, status_code):
    """A declaration does not implement a missing handler or cover other methods."""
    response = GrantView.as_view()(getattr(APIRequestFactory(), method)("/grants/"))

    assert response.status_code == status_code
    assert audit_events == []


def test_actions_missing_from_the_map_are_not_audited(audit_events):
    """Only the actions listed in ``audit_actions`` emit events."""
    view = ThingViewSet.as_view({"delete": "destroy"})

    response = view(APIRequestFactory().delete("/things/1/"), pk="1")

    assert response.status_code == 204
    assert audit_events == []


def test_unhandled_exception_is_audited_as_internal_error(audit_events):
    """An exception DRF does not handle is recorded, by class only, then raised."""
    view = ThingViewSet.as_view({"get": "list"}, error=RuntimeError("user@example.com is broken"))

    with pytest.raises(RuntimeError, match="is broken"):
        view(APIRequestFactory().get("/things/"))

    [event] = find_events(audit_events, "thing.list")

    assert event["event"]["type"] == ["access"]
    assert event["event"]["reason"] == "internal_error"
    assert event["event"]["duration"] >= 0
    assert event["lasuite"]["outcome"] == "failure"
    assert event["http"]["response"] == {"status_code": 500}
    assert event["error"] == {"type": "builtins.RuntimeError"}
    assert event["log"]["level"] == "error"
    assert "user@example.com" not in str(event)


def test_extra_actions_cannot_be_mapped_by_method_name():
    """Renaming a method must not silently stop auditing it."""
    with pytest.raises(TypeError, match="grant"):

        class MappedViewSet(audit.AuditViewMixin, viewsets.ViewSet):  # pylint: disable=unused-variable
            """Maps an extra action in ``audit_actions``."""

            audit_actions = {"list": "thing.list", "grant": "thing.grant"}


def test_extra_action_is_audited_from_its_route(audit_events):
    """The ``audit_action`` of a routed ``@action`` names the event."""
    router = routers.SimpleRouter()
    router.register("things", GrantViewSet, basename="thing")
    [route] = [url for url in router.urls if url.name == "thing-grant"]

    response = route.callback(APIRequestFactory().post("/things/grant/"))

    assert response.status_code == 200

    [event] = find_events(audit_events, GRANT)

    assert event["event"]["category"] == ["iam"]
    assert event["event"]["type"] == ["creation"]


def test_extra_action_is_audited_without_a_router(audit_events):
    """A view built by hand reads ``audit_action`` from its handler."""
    view = GrantViewSet.as_view({"post": "grant"})

    response = view(APIRequestFactory().post("/things/grant/"))

    assert response.status_code == 200
    assert len(find_events(audit_events, GRANT)) == 1


def test_extra_action_without_audit_action_is_not_audited(audit_events):
    """An ``@action`` that does not name an audit action emits nothing."""
    view = GrantViewSet.as_view({"post": "ping"})

    response = view(APIRequestFactory().post("/things/ping/"))

    assert response.status_code == 200
    assert audit_events == []


def test_unauthenticated_extra_action_is_an_authentication_denial(audit_events):
    """
    A 401 also files the event under ``authentication``, whatever the spec.

    Neither category expects the ``denied`` type, so it is not added.
    """
    view = GrantViewSet.as_view({"post": "grant"}, error=exceptions.NotAuthenticated())

    response = view(APIRequestFactory().post("/things/grant/"))

    assert response.status_code == 401

    [event] = find_events(audit_events, GRANT)

    assert event["event"]["category"] == ["iam", "authentication"]
    assert event["event"]["type"] == ["creation"]
    assert event["event"]["outcome"] == "failure"
    assert event["lasuite"]["outcome"] == "denied"


@pytest.mark.parametrize("method", ["options", "get"])
def test_requests_reaching_no_extra_action_are_not_audited(audit_events, method):
    """
    An OPTIONS request, or a method the route refuses, audits nothing.

    The router hands the route's ``audit_action`` to every view it builds, the
    ones answering those requests included.
    """
    router = routers.SimpleRouter()
    router.register("things", GrantViewSet, basename="thing")
    [route] = [url for url in router.urls if url.name == "thing-grant"]

    response = route.callback(getattr(APIRequestFactory(), method)("/things/grant/"))

    assert response.status_code == (200 if method == "options" else 405)
    assert audit_events == []


def test_details_never_override_event_fields(audit_events):
    """A detail named after an event field is dropped, never raising."""
    view = ListingViewSet.as_view(
        {"get": "list"},
        audit_details={"request": None, "outcome": "failure", "total": 3},
    )

    response = view(APIRequestFactory().get("/things/"))

    assert response.status_code == 200

    [event] = find_events(audit_events, "thing.list")

    assert event["event"]["outcome"] == "success"
    assert event["url"] == {"path": "/things/"}
    assert event["lasuite"]["details"] == {"total": 3}


def test_assigned_user_target_is_reported(audit_events):
    """The account an action is about can be assigned apart from its target."""
    user = UserFactory(email="user@example.com")
    view = ListingViewSet.as_view({"get": "list"}, audit_user_target=user)

    response = view(APIRequestFactory().get("/things/"))

    assert response.status_code == 200

    [event] = find_events(audit_events, "thing.list")

    assert event["user"] == {"target": {"id": str(user.pk), "domain": "example.com"}}


def test_failing_audit_never_fails_the_response(audit_events):
    """An error assembling the event is logged, and the response is kept."""
    view = ThingViewSet.as_view({"get": "list"})

    with mock.patch.object(ThingViewSet, "get_audit_fields", side_effect=RuntimeError("boom")):
        response = view(APIRequestFactory().get("/things/"))

    assert response.status_code == 200
    assert audit_events == []


def test_skipped_response_is_not_audited(audit_events):
    """The skip flag suppresses an event for an otherwise audited action."""
    view = ListingViewSet.as_view({"get": "list"}, audit_skip=True)

    response = view(APIRequestFactory().get("/things/"))

    assert response.status_code == 200
    assert audit_events == []
