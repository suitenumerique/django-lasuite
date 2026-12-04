# Audit logging

`lasuite.future.logging.audit` emits one Elastic Common Schema (ECS) JSON record per event
through Python's `audit` logger. The audit app connects Django's successful
login, failed login, and logout signals. You can also audit selected DRF
actions, Django admin writes, and operations in service code.

## Configure Django

Install a version of Django LaSuite that includes the audit app.

```sh
pip install 'django-lasuite[future-audit]'
```

Add `"lasuite.future.logging.audit"` to `INSTALLED_APPS` alongside Django's auth app.
Add `"lasuite.future.logging.audit.request.AuditLogMiddleware"` immediately after
`"dockerflow.django.middleware.DockerflowMiddleware"` in `MIDDLEWARE`.
If Dockerflow is already configured, use the existing entry. The audit app
requires no database migrations of its own.

If you use Sentry's Python logging integration, exclude the `audit` logger
in your Sentry startup configuration. The integration can capture audit
records as breadcrumbs and, when `event_level` is set to `ERROR`, report
audit records at `ERROR` or higher as Sentry events. This can happen even
with `propagate` set to `False` in Python's logging configuration.

Use the functions below from `sentry_sdk.integrations.logging`. These filters
leave the configured audit handler active.

| Sentry Python SDK | Exclude breadcrumbs and error events | Exclude Sentry Logs if enabled |
| --- | --- | --- |
| 2.x | `ignore_logger("audit")` | `ignore_logger_for_sentry_logs("audit")` |
| 3.x | `ignore_logger_for_events("audit")` | `ignore_logger("audit")` |

See [Sentry's logging integration documentation](https://docs.sentry.io/platforms/python/integrations/logging/#ignoring-a-logger).

Give the service a name and merge these entries into your logging settings.

```python
AUDIT_LOG_SERVICE_NAME = "dictaphone-backend"
AUDIT_LOG_SERVICE_NODE_ROLES = ["web"]  # Optional. Celery could use ["worker"].
AUDIT_LOG_DATA_STREAM_NAMESPACE = "default"  # Optional. Use a value without hyphens.

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "audit_json": {"()": "lasuite.future.logging.audit.formatter.AuditJsonFormatter"},
    },
    "handlers": {
        "audit_console": {
            "class": "logging.StreamHandler",
            "formatter": "audit_json",
            "stream": "ext://sys.stdout",
        },
    },
    "loggers": {
        "audit": {
            "handlers": ["audit_console"],
            "level": "INFO",
            "propagate": False,
        },
    },
}
```

Set `AUDIT_LOG_SERVICE_NODE_ROLES` per process to filter audit events by
`service.node.roles` while keeping the same service name and dataset. Django
accepts a list of role strings or a comma-separated string. If the Django
setting is absent, use the comma-separated environment variable
`AUDIT_LOG_SERVICE_NODE_ROLES=web,worker`. Surrounding whitespace and empty
entries are ignored. Events omit the field when the role list is empty.

The middleware generates a request ID and adds an `X-Request-ID` response
header when the response has no such header. Set
`REQUEST_ID_TRUST_HEADER = True` only if your ingress overwrites the incoming
request ID. Use `DOCKERFLOW_REQUEST_ID_HEADER_NAME` to change the header.
The audit event and Dockerflow's request summary use the same ID.
The client IP comes from `REMOTE_ADDR` by default. Set
`REST_FRAMEWORK["NUM_PROXIES"]` to the number of trusted proxies if they
manage the `X-Forwarded-For` chain.

Set `AUDIT_LOG_PERSONAL_DATA = True` in Django settings to include available
email addresses and full names under `user` and `user.target`. These fields
are omitted by default. Without a Django setting, use the environment variable
`AUDIT_LOG_PERSONAL_DATA=true` (or `1`). Audit details and registered fields
still follow the values the application supplies.

## Register target fields and authentication methods

Create `audit_registry.py` in an installed app. Django LaSuite discovers it
at startup. For example, in Dictaphone's `core/audit_registry.py`:

```python
from lasuite.future.logging import audit

from .authentication.backends import OIDCAuthenticationBackend
from .models import File

audit.register(File, fields=("upload_state",), admin_values=("upload_state",))
audit.register_auth_method(OIDCAuthenticationBackend, "oidc")
```

A model target is identified by its model name and primary key. Use
`fields` to add safe attributes to the target, and `admin_values` to
record changes to specific field values in the admin. For an access grant or
similar model, `user_target="user"` also identifies the account affected.
The account appears under `user.target`. When it has an OIDC subject, the
event records it in `lasuite.user_target.sub`.

## Audit operations

If your project does not already install DRF, use
`pip install 'django-lasuite[future-audit,drf]'` to audit DRF views and actions.

Put `AuditViewMixin` before the DRF base class on your existing viewset.
For example, a file viewset can declare:

```python
from lasuite.future.logging import audit
from rest_framework import viewsets


class FileViewSet(audit.AuditViewMixin, viewsets.ModelViewSet):
    audit_actions = {"create": "file.create", "destroy": "file.delete"}
    # Keep the viewset's queryset, serializers, and permissions here.
```

For a custom route, add `audit_action="file.upload.complete"` to its DRF
`@action(...)` decorator. The mixin records the HTTP status and derives the
outcome from it. It captures objects retrieved through object permission
checks. Set `self.audit_target` in a custom action or after creation when
the view needs to supply the affected object.

On a plain DRF `APIView`, put `AuditViewMixin` before `APIView` and declare
`audit_methods = {"post": "document.publish"}` using lowercase HTTP methods.
Only implemented, declared methods are audited, including requests rejected
before the handler runs.

Response error text is excluded by default. Override `get_audit_fields()` to
record a known safe diagnostic code. Set `audit_include_error_message = True`
only when the view's error texts are safe to log.

An audited DRF view or action can skip its audit event for the current request
by setting `self.audit_skip = True`. To keep denied requests in the audit log,
set the flag only after the relevant permission checks pass.

To audit writes through Django's default admin site, replace
`"django.contrib.admin"` in `INSTALLED_APPS` with
`"lasuite.future.logging.audit.apps.AuditedAdminConfig"`. Keep the `admin.site.urls` route.
If you use `lasuite.admin` for header colors, keep it in `INSTALLED_APPS`.
Successful admin writes and actions are recorded after the database commits.
Unexpected deletion and action errors record the exception class.

A `ModelAdmin` that inherits `AuditedModelAdminMixin` directly and overrides
`delete_model()` or `delete_queryset()` without calling `super()` should wrap
each custom delete with `with self.audit_deletion(request, obj)`. The helper
preserves the target ID across deletion and records the outcome for that object.
Call it around each attempted deletion in a custom bulk handler.

Use `audit.log()` directly from a service, plain Django view, or worker.
For example, after a worker completes a transcription:

```python
from lasuite.future.logging import audit

audit.log("file.transcription.complete", target=file)
```

During a request, the middleware supplies the request context automatically.
Pass `request=request` when you have a DRF request and want the authenticator
included. Outside a request, the default actor is the system.

`event.duration` is an integer in nanoseconds. DRF measures from dispatch
through response finalization or an unhandled exception. Management command
summaries measure command execution. With `AuditLogMiddleware`, other
request events measure elapsed time from middleware entry to the audit event.
Successful admin writes capture their duration before waiting for commit.
Pass `duration=` to `audit.log()` or `self.audit_event()` when you have measured
an operation separately. Events without a timing source omit the field.

Use stable action names and allow-list details. Registered values, custom
details, and enabled DRF error messages can appear verbatim in the output.
Keep credentials, signed URLs, and sensitive content out of these fields.

## Audit management commands

Subclass `lasuite.future.logging.audit.management.AuditedCommand` in a Django
management command. It emits a `management.command` event when execution
returns or raises. The event includes `command`, `run_id`, and `dry_run` in
`lasuite.details`. Add allow-listed counters to `self.audit_details`.
Command arguments and exception messages are excluded. Parsing failures that
prevent execution emit no event.

Inside `handle()`, call `self.audit_event()` to record resource outcomes.
Use `after_commit=True` for events about committed changes, with `using` if
the operation writes to a database other than the default. Pass
`self.audit_context` to downstream tasks when they need to correlate their
events with the command run.

## Verify the setup

Trigger an audited action and look for its name in `event.action` in the JSON
log. For HTTP requests, compare `http.request.id` with the response header.
In tests, use `lasuite.future.logging.audit.testing.capture_audit()` to collect event
documents inside a `with` block.

## Use with FastAPI or another Python application

If you use Sentry's Python logging integration, exclude the `audit` logger
using the [Sentry guidance above](#configure-django).

Install `django-lasuite` for standalone logging. The base package installs
Django, and the standalone logger runs without Django settings. Set
`AUDIT_LOG_SERVICE_NAME` in the environment and apply the logging dictionary
above with `logging.config.dictConfig(LOGGING)`. Use the optional
`AUDIT_LOG_SERVICE_NODE_ROLES` environment variable to label the emitting
process. Use `RequestContext` to pass
HTTP metadata from your framework. For example, in a FastAPI handler:

```python
from fastapi import Request

from lasuite.future.logging import audit


def audit_document_read(request: Request, document_id: str, user_id: str) -> None:
    audit.log(
        "document.read",
        request=audit.RequestContext(
            method=request.method,
            path=request.url.path,
            client_ip=request.client.host if request.client else None,
        ),
        actor={"id": user_id},
        target={"id": document_id, "sub_type": "document"},
    )
```

When personal-data logging is enabled, actor and account-target mappings can
supply `email` and `full_name`.
