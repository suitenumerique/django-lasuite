"""Tests for opt-in management command audit events."""

from io import StringIO
from unittest.mock import Mock

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import transaction

from lasuite.future.logging.audit.management import AuditedCommand
from lasuite.future.logging.audit.testing import find_events


class ExampleCommand(AuditedCommand):
    """Exercise safe command details and a deferred resource event."""

    def add_arguments(self, parser):
        """Declare both safe and sensitive command options."""
        parser.add_argument("--dry-run", action="store_true")
        parser.add_argument("--secret")
        parser.add_argument("--fail", action="store_true")
        parser.add_argument("--resource", action="store_true")

    def handle(self, *args, **options):
        """Report progress and exercise a requested failure or resource update."""
        self.audit_details["processed"] = 0 if options["dry_run"] else 1
        if options["fail"]:
            raise CommandError(options["secret"])
        if options["resource"]:
            self.audit_event(
                "example.resource.update",
                target={"id": "resource-1", "sub_type": "resource"},
                after_commit=True,
            )
        return "done"


def test_command_summary_preserves_output_and_uses_a_fresh_run_id(audit_events):
    """An empty preview and a live run both report their own outcome."""
    command = ExampleCommand()
    stdout = StringIO()
    assert call_command(command, dry_run=True, secret="private argument", stdout=stdout) == "done"
    call_command(command, stdout=stdout)
    first, second = find_events(audit_events, "management.command")
    assert first["event"]["duration"] >= 0
    assert second["event"]["duration"] >= 0
    first_details, second_details = (event["lasuite"]["details"] for event in (first, second))
    assert first_details["dry_run"] is True
    assert first_details["processed"] == 0
    assert second_details["dry_run"] is False
    assert first_details["command"] == "test_management"
    assert first_details["run_id"] != second_details["run_id"]
    assert first["lasuite"]["actor"]["type"] == "system"
    assert stdout.getvalue() == "done\ndone\n"
    assert "private argument" not in str(audit_events)


def test_command_failure_excludes_arguments_and_error_text(audit_events):
    """Report the exception class without swallowing the original exception."""
    with pytest.raises(CommandError, match="private argument"):
        call_command(ExampleCommand(), fail=True, secret="private argument")

    [event] = find_events(audit_events, "management.command")
    assert event["event"]["outcome"] == "failure"
    assert event["event"]["duration"] >= 0
    assert event["error"] == {"type": "django.core.management.base.CommandError"}
    assert event["lasuite"]["details"]["processed"] == 1
    assert "private argument" not in str(event)


@pytest.mark.parametrize(
    ("code", "outcome"),
    [(None, "success"), (0, "success"), (1, "failure"), ("private exit message", "failure")],
)
def test_command_summary_preserves_system_exit(audit_events, monkeypatch, code, outcome):
    """Record the exit outcome and propagate the original SystemExit."""
    command = ExampleCommand()
    exit_error = SystemExit(code)
    monkeypatch.setattr(command, "handle", Mock(side_effect=exit_error))

    with pytest.raises(SystemExit) as caught:
        call_command(command)

    assert caught.value is exit_error
    [event] = find_events(audit_events, "management.command")
    assert event["event"]["outcome"] == outcome
    if outcome == "failure":
        assert event["error"] == {"type": "builtins.SystemExit"}
    else:
        assert "error" not in event
    assert "private exit message" not in str(event)


@pytest.mark.django_db(transaction=True)
def test_resource_events_wait_for_commit_and_keep_the_original_run_id(audit_events):
    """Commit callbacks correlate to the run that registered them."""
    command = ExampleCommand()
    with transaction.atomic():
        call_command(command, resource=True, stdout=StringIO())
        call_command(command, stdout=StringIO())
        assert not find_events(audit_events, "example.resource.update")

    first, _second = find_events(audit_events, "management.command")
    [resource] = find_events(audit_events, "example.resource.update")
    assert "duration" not in resource["event"]
    assert resource["lasuite"]["details"]["run_id"] == first["lasuite"]["details"]["run_id"]
    assert resource["entity"]["target"]["id"] == "resource-1"

    with transaction.atomic():
        call_command(command, resource=True, stdout=StringIO())
        transaction.set_rollback(True)
    assert find_events(audit_events, "example.resource.update") == [resource]
