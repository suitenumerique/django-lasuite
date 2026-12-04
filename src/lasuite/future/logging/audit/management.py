"""Opt-in audit logging for Django management commands."""

import logging
from time import monotonic_ns
from uuid import uuid4

from django.core.management.base import BaseCommand
from django.db import transaction

from .emitter import log
from .enums import Outcome
from .request import RequestContext
from .utils import exception_type

_logger = logging.getLogger(__name__)


class AuditedCommand(BaseCommand):
    """Audit command outcomes and correlate resource events from the same run."""

    def __init__(self, *args, **kwargs):
        """Initialize the instance before its first command run."""
        super().__init__(*args, **kwargs)
        self.audit_run_id = None
        self.audit_details = {}

    def execute(self, *args, **options):
        """Record a summary without logging arguments or changing the command result."""
        self.audit_run_id = str(uuid4())
        self.audit_details = {"dry_run": options.get("dry_run", False)}
        error_type = None
        started_at_ns = monotonic_ns()
        try:
            return super().execute(*args, **options)
        except SystemExit as error:
            code = error.code
            if code is not None and (not isinstance(code, int) or code != 0):
                error_type = exception_type(error)
            raise
        except (Exception, KeyboardInterrupt) as error:
            error_type = exception_type(error)
            raise
        finally:
            fields = self.audit_details | {"duration": monotonic_ns() - started_at_ns}
            self.audit_event("management.command", error_type=error_type, **fields)

    @property
    def audit_context(self):
        """Return the command name and run ID for correlating events outside this command."""
        return {"command": self.__module__.rsplit(".", 1)[-1], "run_id": self.audit_run_id}

    def audit_event(self, action, *, error_type=None, after_commit=False, using=None, **fields):
        """
        Emit allow-listed fields now or after the named database transaction commits.

        A safe exception type marks a failure. The run identity is captured at
        registration time because a commit callback may execute after the
        command returns. Audit emission errors leave the command result intact.
        """
        fields.update(self.audit_context)

        def emit():
            try:
                log(
                    action,
                    request=RequestContext(),
                    outcome=Outcome.FAILURE if error_type else Outcome.SUCCESS,
                    error_type=error_type,
                    **fields,
                )
            except Exception as error:  # noqa: BLE001 - auditing must not change the command result
                _logger.error("Could not emit management audit event (%s)", exception_type(error))

        if after_commit:
            transaction.on_commit(emit, using=using)
        else:
            emit()
