"""
Record every labelling act in the append-only journal.

An act of classification is attributed to a person, and the person's clearance
is snapshotted at the moment of the act.

The journal is written by the same methods that write the label, so stamping a
document through ``set_label`` or ``label_bulk_set`` will automatically take
care of the audit traces.

A write that bypasses both cannot be audited.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .label import Label
from .models import LabelAuditAction, LabelAuditEvent, LabelAuditSource

logger = logging.getLogger("lasuite.labels")


@dataclass(frozen=True)
class Trace:
    """What the caller knows about the act: who, from where, and why."""

    actor: Any = None
    source: str = LabelAuditSource.MANUAL
    actor_clearance: Label | None = None
    reason_code: str = ""
    justification: str = ""
    request_id: str = ""


@dataclass(frozen=True)
class Act:
    """What the library knows about the act: what was done, and where."""

    action: str
    model_label: str
    profile_version: int = 0
    profile_code: str = ""
    trace: Trace = field(default_factory=Trace)


def action_for(previous: Label | None, new: Label | None) -> str:
    """Name the act from the direction of the change."""
    if previous is None:
        return LabelAuditAction.ASSIGN
    if new is None:
        return LabelAuditAction.LOWER
    if previous == new:
        return LabelAuditAction.ASSIGN
    if previous.leq(new):
        return LabelAuditAction.RAISE
    return LabelAuditAction.LOWER


def encode(label: Label | None) -> dict[str, Any] | None:
    """Return the stored form of a label, or nothing."""
    return None if label is None else label.encode()


def _actor(trace: Trace) -> Any:
    """Return the actor as a foreign key, complaining if it cannot be one."""
    if trace.actor is None:
        return None
    if getattr(trace.actor, "pk", None):
        return trace.actor
    logger.warning("labels: the actor of a labelling act has no primary key and is not linked")
    return None


def _actor_reference(trace: Trace) -> str:
    """Return a durable name for the actor."""
    actor = trace.actor
    if actor is None:
        return ""
    for attribute in ("sub", "username", "email"):
        value = getattr(actor, attribute, "")
        if value:
            return str(value)[:255]
    return str(actor)[:255]


def _fields(act: Act, object_id: Any, previous: Label | None, label: Label | None) -> dict[str, Any]:
    trace = act.trace
    return {
        "action": act.action,
        "source": trace.source,
        "model_label": act.model_label,
        "object_id": str(object_id),
        "actor": _actor(trace),
        "actor_reference": _actor_reference(trace),
        "actor_clearance": encode(trace.actor_clearance),
        "previous": encode(previous),
        "label": encode(label),
        "profile_version": act.profile_version,
        "profile_code": act.profile_code,
        "reason_code": trace.reason_code,
        "justification": trace.justification,
        "request_id": trace.request_id,
    }


def record(act: Act, *, object_id: Any, previous: Label | None = None, label: Label | None = None):
    """Append one act to the journal."""
    return LabelAuditEvent.objects.create(**_fields(act, object_id, previous, label))


def record_many(act: Act, *, object_ids: Iterable[Any], label: Label | None = None) -> int:
    """Append one act per object with a single insert."""
    events = [LabelAuditEvent(**_fields(act, object_id, None, label)) for object_id in object_ids]
    LabelAuditEvent.objects.bulk_create(events)
    return len(events)
