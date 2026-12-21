"""Test the append-only labelling journal."""

import pytest
from django.contrib.auth import get_user_model

from lasuite.labels import audit
from lasuite.labels.audit import Act, Trace, action_for
from lasuite.labels.label import Label
from lasuite.labels.models import LabelAuditAction, LabelAuditEvent, LabelAuditSource


@pytest.fixture
def label(profile):
    """Return a label of the active profile."""
    return Label(profile.to_lattice(), {"tier": "DR", "compartments": frozenset(), "sf": False})


@pytest.fixture
def higher(profile):
    """Return a more restrictive label of the active profile."""
    return Label(profile.to_lattice(), {"tier": "S", "compartments": frozenset(), "sf": False})


@pytest.fixture
def actor(db):
    """Return the person the acts are attributed to."""
    return get_user_model().objects.create(sub="alice", email="alice@example.com")


def test_the_direction_names_the_act(label, higher):
    """The journal computes the action from the labels."""
    assert action_for(None, label) == LabelAuditAction.ASSIGN
    assert action_for(label, None) == LabelAuditAction.LOWER
    assert action_for(label, label) == LabelAuditAction.ASSIGN
    assert action_for(label, higher) == LabelAuditAction.RAISE
    assert action_for(higher, label) == LabelAuditAction.LOWER


@pytest.mark.django_db
def test_recording_who_what_and_when(profile, label, actor):
    """An act records the actor, the label and the profile identity."""
    event = audit.record(
        Act(
            action=LabelAuditAction.ASSIGN,
            model_label="labels_app.LabeledDocument",
            profile_version=profile.version,
            profile_code=profile.code,
            trace=Trace(
                actor=actor,
                actor_clearance=label,
                reason_code="labels.act.classified",
                justification="A person classified the document.",
                request_id="req-1",
            ),
        ),
        object_id="doc-1",
        previous=None,
        label=label,
    )

    assert event.action == LabelAuditAction.ASSIGN
    assert event.model_label == "labels_app.LabeledDocument"
    assert event.object_id == "doc-1"
    assert event.actor == actor
    assert event.actor_reference == "alice"
    assert event.actor_clearance == label.encode()
    assert event.previous is None
    assert event.label == label.encode()
    assert event.profile_version == profile.version
    assert event.profile_code == profile.code
    assert event.reason_code == "labels.act.classified"
    assert event.justification == "A person classified the document."
    assert event.request_id == "req-1"
    assert event.source == LabelAuditSource.MANUAL


@pytest.mark.django_db
def test_recording_an_act_without_a_label(profile):
    """A profile load has no document label."""
    audit.record(
        Act(action=LabelAuditAction.LOAD, model_label="labels.LabelProfile"),
        object_id="igi1300",
    )

    event = LabelAuditEvent.objects.get()
    assert event.label is None
    assert event.previous is None
    assert event.actor is None
    assert event.actor_reference == ""


@pytest.mark.django_db
def test_record_many_writes_one_event_per_object(profile, label, actor):
    """A bulk act writes one event for each object."""
    count = audit.record_many(
        Act(
            action=LabelAuditAction.ASSIGN,
            model_label="labels_app.LabeledDocument",
            profile_version=profile.version,
            profile_code=profile.code,
            trace=Trace(actor=actor, source=LabelAuditSource.LOAD, request_id="req-2"),
        ),
        object_ids=["one", "two", "three"],
        label=label,
    )

    events = LabelAuditEvent.objects.order_by("object_id")
    assert count == 3
    assert [event.object_id for event in events] == ["one", "three", "two"]
    assert [event.label for event in events] == [label.encode()] * 3
    assert {event.profile_code for event in events} == {profile.code}
    assert {event.source for event in events} == {LabelAuditSource.LOAD}
    assert {event.request_id for event in events} == {"req-2"}


@pytest.mark.django_db
def test_the_journal_keeps_the_actor_when_the_account_goes(profile, label, actor):
    """The journal keeps the actor reference after user deletion."""
    audit.record(
        Act(
            action=LabelAuditAction.ASSIGN,
            model_label="labels_app.LabeledDocument",
            trace=Trace(actor=actor),
        ),
        object_id="doc-1",
        label=label,
    )
    event = LabelAuditEvent.objects.get()

    actor.delete()
    event.refresh_from_db()

    assert event.actor is None
    assert event.actor_reference == "alice"
