"""Tests for the audited Django admin site."""

import pytest
from django.contrib import admin
from django.contrib.admin.models import LogEntry
from django.contrib.auth.models import Group
from django.db import transaction
from django.http import HttpResponse
from django.test import RequestFactory

from lasuite.future.logging.audit.admin import AuditedAdminSite, AuditedModelAdminMixin
from lasuite.future.logging.audit.request import AuditLogMiddleware
from tests.factories import UserFactory


@pytest.mark.django_db
def test_admin_group_creation_and_deletion(
    audit_events, django_capture_on_commit_callbacks, isolated_request_id, monkeypatch
):
    """The default site audits writes and preserves the target across deletion."""
    assert isinstance(admin.site, AuditedAdminSite)
    model_admin = admin.site.get_model_admin(Group)
    request = RequestFactory().post("/admin/auth/group/")
    request.user = UserFactory()
    group = Group.objects.create(name="Editors")
    group_id = str(group.pk)
    ticks = iter((100, 125, 150))
    monkeypatch.setattr("lasuite.future.logging.audit.request.monotonic_ns", lambda: next(ticks))

    def view(request):
        model_admin.log_addition(request, group, "Added")
        model_admin.log_deletions(request, [group])
        model_admin.delete_model(request, group)
        return HttpResponse()

    with django_capture_on_commit_callbacks(execute=True):
        AuditLogMiddleware(view)(request)
        assert audit_events == []

    added, deleted = audit_events
    assert added["event"]["action"] == "admin.group.create"
    assert added["event"]["category"] == ["iam"]
    assert added["event"]["duration"] == 25
    assert deleted["event"]["action"] == "admin.group.delete"
    assert deleted["event"]["duration"] == 50
    assert deleted["entity"]["target"]["id"] == group_id
    assert not Group.objects.filter(pk=group_id).exists()
    assert LogEntry.objects.filter(object_id=group_id).count() == 2


@pytest.mark.django_db
def test_admin_rollback_discards_write_and_action_events(audit_events, django_capture_on_commit_callbacks):
    """Success events must not outlive a rollback."""
    model_admin = admin.site.get_model_admin(Group)
    request = RequestFactory().post("/admin/auth/group/")
    request.user = UserFactory()
    with django_capture_on_commit_callbacks(execute=True), transaction.atomic():
        group = Group.objects.create(name="Rolled back")
        model_admin.log_addition(request, group, "Added")
        model_admin.audit_action(request, "modify_groups", 1)
        transaction.set_rollback(True)

    assert audit_events == []


class CustomGroupAdmin(AuditedModelAdminMixin, admin.ModelAdmin):
    """Delete objects individually so each outcome can be audited."""

    def delete_queryset(self, request, queryset):
        """Delete in order and stop at the first failure."""
        for obj in queryset:
            with self.audit_deletion(request, obj):
                if obj.name == "Blocked":
                    raise RuntimeError("private storage details")
                obj.delete()


@pytest.mark.django_db(transaction=True)
def test_custom_bulk_deletion_audits_only_attempted_objects(audit_events):
    """Keep earlier successes and identify the specific failed object."""
    model_admin = CustomGroupAdmin(Group, admin.site)
    request = RequestFactory().post("/admin/auth/group/")
    request.user = UserFactory()
    deleted, blocked, unattempted = [Group.objects.create(name=name) for name in ("Allowed", "Blocked", "Unattempted")]
    groups = Group.objects.filter(pk__in=[deleted.pk, blocked.pk, unattempted.pk]).order_by("name")
    with pytest.raises(RuntimeError, match="private storage details"):
        model_admin.delete_queryset(request, groups)

    success, failure = audit_events
    assert success["event"]["outcome"] == "success"
    assert success["entity"]["target"]["id"] == str(deleted.pk)
    assert failure["event"]["outcome"] == "failure"
    assert failure["entity"]["target"]["id"] == str(blocked.pk)
    assert failure["error"] == {"type": "builtins.RuntimeError"}
    assert Group.objects.filter(pk=unattempted.pk).exists()
    assert "private storage details" not in str(audit_events)


@pytest.mark.django_db
def test_admin_failed_action_records_exception_type_only(audit_events):
    """Unexpected action exceptions can contain data that is unsafe to log."""
    model_admin = admin.site.get_model_admin(Group)
    request = RequestFactory().post("/admin/auth/group/")
    request.user = UserFactory()

    model_admin.audit_action(request, "modify_groups", 1, error=ValueError("private payload"))

    [event] = audit_events
    assert event["event"]["outcome"] == "failure"
    assert event["error"] == {"type": "builtins.ValueError"}
    assert "private payload" not in str(event)
