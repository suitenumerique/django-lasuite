"""Test the append-only labelling journal."""

from io import StringIO

import pytest
from django.contrib.auth import get_user_model
from django.core.management import call_command
from test_project.labels_app.models import LabeledDocument

from lasuite.labels import audit
from lasuite.labels.audit import Act, Trace, action_for
from lasuite.labels.label import Label
from lasuite.labels.mixins import LabelState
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


@pytest.mark.django_db
def test_stamping_records_who_what_and_when(profile, label, actor):
    """set_label writes the label and its trace."""
    document = LabeledDocument.objects.create(title="report")

    document.set_label(label, trace=Trace(actor=actor, actor_clearance=label))

    event = LabelAuditEvent.objects.get()
    assert event.action == LabelAuditAction.ASSIGN
    assert event.model_label == "labels_app.LabeledDocument"
    assert event.object_id == str(document.pk)
    assert event.actor == actor
    assert event.actor_clearance == label.encode()
    assert event.previous is None
    assert event.label == label.encode()
    assert event.profile_version == profile.version
    assert event.profile_code == profile.code
    assert event.source == LabelAuditSource.MANUAL


@pytest.mark.django_db
def test_raising_records_the_previous_label(profile, label, higher, actor):
    """The journal records the previous label."""
    document = LabeledDocument.objects.create(title="report", label=label.encode())

    document.set_label(higher, trace=Trace(actor=actor))

    event = LabelAuditEvent.objects.latest("created_at")
    assert event.action == LabelAuditAction.RAISE
    assert event.previous == label.encode()
    assert event.label == higher.encode()


@pytest.mark.django_db
def test_clearing_records_a_lowering(profile, label, actor):
    """Clearing a label records a lowering act."""
    document = LabeledDocument.objects.create(title="report", label=label.encode())

    document.set_label(None, trace=Trace(actor=actor, reason_code="labels.act.cleared"))

    event = LabelAuditEvent.objects.latest("created_at")
    assert event.action == LabelAuditAction.LOWER
    assert event.label is None
    assert event.reason_code == "labels.act.cleared"


@pytest.mark.django_db
def test_re_stamping_the_same_label_writes_no_new_event(profile, label):
    """An unchanged label is not a new act."""
    document = LabeledDocument.objects.create(title="report")

    document.set_label(label)
    document.set_label(label)

    assert LabelAuditEvent.objects.count() == 1
    assert LabelAuditEvent.objects.get().action == LabelAuditAction.ASSIGN


@pytest.mark.django_db
def test_a_bulk_stamp_records_one_act_per_row(profile, label, actor):
    """A bulk stamp writes one event per row."""
    documents = [LabeledDocument.objects.create(title=f"doc-{index}") for index in range(3)]

    LabeledDocument.objects.label_bulk_set(
        [document.pk for document in documents],
        label,
        trace=Trace(actor=actor, source=LabelAuditSource.LOAD),
    )

    events = LabelAuditEvent.objects.filter(action=LabelAuditAction.ASSIGN)
    assert events.count() == 3
    assert {event.object_id for event in events} == {str(document.pk) for document in documents}
    assert {event.profile_code for event in events} == {profile.code}
    assert {event.source for event in events} == {LabelAuditSource.LOAD}


@pytest.mark.django_db
def test_a_write_that_bypasses_the_library_is_reported(profile, label):
    """labels_verify reports and repairs drift."""
    document = LabeledDocument.objects.create(title="raw", label=label.encode())
    LabeledDocument.objects.filter(pk=document.pk).update(label_state=LabelState.PROVISIONAL)

    out = StringIO()
    call_command("labels_verify", stdout=out)
    assert "1 need attention" in out.getvalue()

    call_command("labels_verify", "--fix", stdout=StringIO())
    document.refresh_from_db()
    assert document.label_state == LabelState.TAGGED


@pytest.mark.django_db
def test_a_repair_does_not_resurrect_a_settled_state(profile, label):
    """labels_verify keeps exempt rows."""
    document = LabeledDocument.objects.create(title="exempt", label=label.encode())
    LabeledDocument.objects.filter(pk=document.pk).update(label_state=LabelState.EXEMPT, label_atoms_text="|stale|")

    call_command("labels_verify", "--fix", stdout=StringIO())

    document.refresh_from_db()
    assert document.label_state == LabelState.EXEMPT
    assert document.label_atoms == ["tier:DR", "tier:U"]


@pytest.mark.django_db
def test_a_stamp_and_its_trace_are_written_together(profile, label, monkeypatch):
    """A failed journal write rolls back the label."""
    document = LabeledDocument.objects.create(title="atomic")

    def explode(*args, **kwargs):
        raise RuntimeError("the journal is unavailable")

    monkeypatch.setattr(audit, "record", explode)

    with pytest.raises(RuntimeError):
        document.set_label(label)

    document.refresh_from_db()
    assert document.label is None
    assert LabelAuditEvent.objects.count() == 0


@pytest.mark.django_db
def test_a_bulk_stamp_and_its_traces_are_written_together(profile, label, monkeypatch):
    """A failed bulk journal write rolls back the bulk update."""
    document = LabeledDocument.objects.create(title="atomic")

    def explode(*args, **kwargs):
        raise RuntimeError("the journal is unavailable")

    monkeypatch.setattr(audit, "record_many", explode)

    with pytest.raises(RuntimeError):
        LabeledDocument.objects.label_bulk_set([document.pk], label)

    document.refresh_from_db()
    assert document.label is None


@pytest.mark.django_db
def test_stamping_keeps_the_actor_when_the_account_goes(profile, label):
    """set_label keeps the actor reference after user deletion."""
    user = get_user_model().objects.create(sub="bob", email="bob@example.com")
    document = LabeledDocument.objects.create(title="x")

    document.set_label(label, trace=Trace(actor=user))
    event = LabelAuditEvent.objects.get()

    user.delete()
    event.refresh_from_db()

    assert event.actor is None
    assert event.actor_reference == "bob"
