"""Test label derivation, bulk writes, queries and drift repair."""

from io import StringIO

import pytest
from django import forms
from django.core.management import call_command
from django.db import connection
from test_project.labels_app.models import LabeledDocument

from lasuite.labels import audit
from lasuite.labels.exceptions import LabelValueError
from lasuite.labels.label import Label
from lasuite.labels.lattice import Lattice
from lasuite.labels.mixins import LabelState, labelled_models
from lasuite.labels.models import LabelAuditEvent

from .conftest import TIER_VALUES, republish


@pytest.fixture
def lattice(profile):
    """Return the active lattice."""
    return profile.to_lattice()


@pytest.fixture
def label(lattice):
    """Return a stamped label, used by most tests."""
    return Label(lattice, {"tier": "DR", "compartments": frozenset({"legal"}), "sf": False})


@pytest.mark.django_db
def test_a_new_row_is_provisional(profile):
    """An unstamped row is provisional."""
    document = LabeledDocument.objects.create(title="untouched")

    assert document.label is None
    assert document.label_state == LabelState.PROVISIONAL
    assert document.label_primary_rank is None
    assert document.label_atoms == []
    assert document.label_profile_version == 0
    assert document.label_profile_code == ""


@pytest.mark.django_db
def test_setting_a_label_derives_every_column(profile, label):
    """The mixin derives all columns on save."""
    document = LabeledDocument.objects.create(title="report")

    document.set_label(label)

    assert document.label_state == LabelState.TAGGED
    assert document.label_primary_rank == 1
    assert document.label_atoms == ["compartments:legal", "tier:DR", "tier:U"]
    assert document.label_profile_version == profile.version
    assert document.label_profile_code == profile.code
    assert document.label_object == label


@pytest.mark.django_db
def test_a_label_written_directly_is_derived_on_save(profile, label):
    """A direct field assignment derives the columns on save."""
    document = LabeledDocument.objects.create(title="direct", label=label.encode())

    assert document.label_primary_rank == 1
    assert document.label_state == LabelState.TAGGED


@pytest.mark.django_db
def test_an_unparsable_label_is_refused(profile):
    """A label outside the profile is refused."""
    with pytest.raises(LabelValueError):
        LabeledDocument.objects.create(title="broken", label={"v": 1, "values": {"tier": "NOPE"}})


@pytest.mark.django_db
def test_removing_a_label_returns_the_row_to_provisional(profile, label):
    """Clearing a label resets the derived columns."""
    document = LabeledDocument.objects.create(title="cleared", label=label.encode())

    document.set_label(None)

    assert document.label is None
    assert document.label_state == LabelState.PROVISIONAL
    assert document.label_primary_rank is None
    assert document.label_atoms == []


@pytest.mark.django_db
def test_bulk_set_derives_like_save(profile, label):
    """Bulk writes derive the same columns as save()."""
    first = LabeledDocument.objects.create(title="one")
    second = LabeledDocument.objects.create(title="two")

    updated = LabeledDocument.objects.label_bulk_set([first.pk, second.pk], label)

    assert updated == 2
    for document in (first, second):
        document.refresh_from_db()
        assert document.label_atoms == ["compartments:legal", "tier:DR", "tier:U"]
        assert document.label_state == LabelState.TAGGED
        assert document.label_primary_rank == 1


@pytest.mark.django_db
def test_bulk_set_refuses_a_label_with_unknown_values(profile):
    """A label from another profile is refused."""
    foreign = Lattice.from_spec(
        [
            {"code": "compartments", "join": "union", "values": [{"code": "other"}]},
            {"code": "sf", "join": "or"},
            {
                "code": "tier",
                "join": "max",
                "is_primary": True,
                "values": [{"code": "U", "rank": 0}, {"code": "DR", "rank": 1}, {"code": "S", "rank": 2}],
            },
        ]
    )
    document = LabeledDocument.objects.create(title="x")

    with pytest.raises(LabelValueError, match="does not belong to the active profile"):
        LabeledDocument.objects.label_bulk_set(
            [document.pk], Label(foreign, {"tier": "DR", "compartments": frozenset({"other"}), "sf": False})
        )


@pytest.mark.django_db
def test_bulk_set_accepts_a_label_of_an_equivalent_lattice(profile, label):
    """A label from an equivalent lattice is accepted and re-derived."""
    reordered = Lattice.from_spec(
        [
            {"code": "sf", "join": "or"},
            {
                "code": "tier",
                "join": "max",
                "is_primary": True,
                "values": TIER_VALUES,
            },
            {
                "code": "compartments",
                "join": "union",
                "values": [{"code": "legal"}, {"code": "rh"}],
            },
        ]
    )
    document = LabeledDocument.objects.create(title="x")

    LabeledDocument.objects.label_bulk_set([document.pk], Label(reordered, label.values), trace=audit.Trace())

    document.refresh_from_db()
    assert document.label_atoms == ["compartments:legal", "tier:DR", "tier:U"]


@pytest.mark.django_db
def test_set_label_accepts_a_label_of_an_equivalent_lattice(profile, label):
    """set_label normalises an equivalent label before it stores it."""
    reordered = Lattice.from_spec(
        [
            {"code": "sf", "join": "or"},
            {
                "code": "compartments",
                "join": "union",
                "values": [{"code": "legal"}, {"code": "rh"}],
            },
            {
                "code": "tier",
                "join": "max",
                "is_primary": True,
                "values": TIER_VALUES,
            },
        ]
    )
    document = LabeledDocument.objects.create(title="x")

    document.set_label(Label(reordered, label.values))

    assert document.label == label.encode()
    assert document.label_atoms == ["compartments:legal", "tier:DR", "tier:U"]


@pytest.mark.django_db
def test_bulk_set_refuses_a_label_from_another_algebra(profile):
    """A label from another lattice is refused."""
    foreign = Label(
        Lattice.from_spec([{"code": "level", "join": "or"}]),
        {"level": True},
    )

    with pytest.raises(LabelValueError, match="does not belong to the active profile"):
        LabeledDocument.objects.label_bulk_set([], foreign)


@pytest.mark.django_db
def test_at_least_filters_on_the_atom_column(profile, label):
    """The atom column filters at-least queries."""
    low = LabeledDocument.objects.create(
        title="low", label=Label(profile.to_lattice(), {"tier": "U", "compartments": frozenset(), "sf": False}).encode()
    )
    high = LabeledDocument.objects.create(title="high", label=label.encode())

    minimum = Label(profile.to_lattice(), {"tier": "DR", "compartments": frozenset(), "sf": False})

    assert list(LabeledDocument.objects.at_least(minimum)) == [high]
    assert list(LabeledDocument.objects.at_least(minimum)) != [low]


@pytest.mark.django_db
def test_a_row_labelled_under_an_older_profile_is_stale(profile, label):
    """A profile version change marks the row stale."""
    document = LabeledDocument.objects.create(title="stale", label=label.encode())
    republish(profile, version=2)

    assert document.label_is_stale


@pytest.mark.django_db
def test_a_row_labelled_under_another_profile_is_stale(profile, label):
    """A profile code change marks the row stale."""
    document = LabeledDocument.objects.create(title="stale-code", label=label.encode())
    document.label_profile_code = "another-profile"

    assert document.label_is_stale


@pytest.mark.django_db
def test_a_custom_manager_keeps_the_label_helpers(profile, label):
    """A custom manager keeps the label helpers."""
    document = LabeledDocument.objects.create(title="composed", label=label.encode())

    assert list(LabeledDocument.objects.with_title("composed").at_least(label)) == [document]


@pytest.mark.django_db
def test_the_registry_lists_the_declared_models():
    """The registry lists the declared labelled models."""
    assert [model.__name__ for model in labelled_models()] == ["LabeledDocument"]


@pytest.mark.django_db
def test_verify_reports_and_repairs_drift(profile, label):
    """labels_verify reports and repairs drift."""
    document = LabeledDocument.objects.create(title="drifted", label=label.encode())
    LabeledDocument.objects.filter(pk=document.pk).update(label_atoms_text="|nonsense|")

    out = StringIO()
    call_command("labels_verify", stdout=out)
    assert "1 need attention" in out.getvalue()

    call_command("labels_verify", "--fix", stdout=StringIO())
    document.refresh_from_db()
    assert document.label_atoms == ["compartments:legal", "tier:DR", "tier:U"]

    out = StringIO()
    call_command("labels_verify", stdout=out)
    assert "0 need attention" in out.getvalue()


@pytest.mark.django_db
def test_bulk_set_does_not_audit_rows_that_do_not_exist(profile, label):
    """Bulk writes audit only updated rows."""
    document = LabeledDocument.objects.create(title="real")
    missing = 10**9

    updated = LabeledDocument.objects.label_bulk_set([document.pk, missing], label)

    assert updated == 1
    assert LabelAuditEvent.objects.count() == 1
    assert LabelAuditEvent.objects.get().object_id == str(document.pk)


@pytest.mark.django_db
def test_a_state_beyond_tagging_is_preserved(profile, label):
    """A settled state is preserved."""
    document = LabeledDocument.objects.create(title="quarantined")
    LabeledDocument.objects.filter(pk=document.pk).update(label_state="quarantined")
    document = LabeledDocument.objects.get(pk=document.pk)

    document.set_label(label)

    document.refresh_from_db()
    assert document.label_state == "quarantined"


@pytest.mark.django_db
def test_the_queue_index_reaches_the_database(profile):
    """The test model declares the queue index."""
    with connection.cursor() as cursor:
        constraints = connection.introspection.get_constraints(cursor, LabeledDocument._meta.db_table)

    assert "labels_app_doc_provisional" in constraints


@pytest.mark.django_db
def test_saving_only_the_label_keeps_the_derived_columns(profile, label):
    """Saving only the label still derives the columns."""
    document = LabeledDocument.objects.create(title="x")
    document.label = label.encode()

    document.save(update_fields=["label"])

    document.refresh_from_db()
    assert document.label_state == LabelState.TAGGED
    assert document.label_primary_rank == 1
    assert document.label_atoms == ["compartments:legal", "tier:DR", "tier:U"]


@pytest.mark.django_db
def test_a_corrupt_row_can_be_restamped(profile, label):
    """A corrupt row can be restamped."""
    document = LabeledDocument.objects.create(title="corrupt")
    LabeledDocument.objects.filter(pk=document.pk).update(
        label={"v": 1, "values": {"tier": "GONE", "compartments": [], "sf": False}}
    )
    document = LabeledDocument.objects.get(pk=document.pk)

    document.set_label(label)

    document.refresh_from_db()
    assert document.label_state == LabelState.TAGGED
    assert document.label_atoms == ["compartments:legal", "tier:DR", "tier:U"]


@pytest.mark.django_db
def test_at_least_ignores_a_label_from_another_algebra(profile, label):
    """at_least ignores labels from another lattice."""
    LabeledDocument.objects.create(title="x", label=label.encode())
    foreign = Label(Lattice.from_spec([{"code": "level", "join": "or"}]), {"level": True})

    assert LabeledDocument.objects.at_least(foreign).count() == 0


@pytest.mark.django_db
def test_a_model_form_cannot_write_the_bookkeeping_columns(profile, label):
    """A model form does not expose bookkeeping columns."""

    class DocumentForm(forms.ModelForm):
        """What an application writes when it does not use DRF."""

        class Meta:  # noqa: D106
            model = LabeledDocument
            fields = "__all__"  # noqa: DJ007  (the pattern under test)

    form = DocumentForm(data={"title": "x", "label": label.encode()})

    assert not set(form.fields) & {"label", "label_state", "label_atoms_text"}

    document = form.save()
    document.refresh_from_db()
    assert document.label is None
    assert document.label_state == LabelState.PROVISIONAL
