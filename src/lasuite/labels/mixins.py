"""
Fields and invariants for a model that carries a label.

A labelled row stores its label twice:

- once as readable values
- once as a flat set of atoms.

The second form is what an indexed column compares, so the two must never
differ.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

from django.apps import apps as django_apps
from django.conf import settings
from django.db import models, transaction
from django.db.models import Q
from django.utils.translation import gettext_lazy as _

from . import audit
from .compile import active_profile
from .exceptions import LabelError, LabelValueError
from .label import Label
from .lattice import ATOM_SEPARATOR, Lattice
from .models import LabelAuditAction

#: The field a caller writes, and the columns derived from it.
LABEL_FIELDS = ("label",)
DERIVED_FIELDS = (
    "label_state",
    "label_primary_rank",
    "label_atoms_text",
    "label_profile_version",
    "label_profile_code",
)


def encode_atoms(atoms: Iterable[str]) -> str:
    """Serialise an atom set into its canonical delimited form."""
    ordered = sorted(atoms)
    if not ordered:
        return ""
    return f"{ATOM_SEPARATOR}{ATOM_SEPARATOR.join(ordered)}{ATOM_SEPARATOR}"


def decode_atoms(text: str | None) -> list[str]:
    """Read the atom set back, ignoring empty segments."""
    return [atom for atom in (text or "").split(ATOM_SEPARATOR) if atom]


class LabelState(models.TextChoices):
    """Where a row stands in the tagging process."""

    PROVISIONAL = "provisional", _("Not labelled yet")
    TAGGED = "tagged", _("Labelled")
    EXEMPT = "exempt", _("Explicitly exempted")


def labelled_models() -> list[type[models.Model]]:
    """Return the models this instance declares as labelled."""
    models = []
    for label in getattr(settings, "LABELS_LABELLED_MODELS", None) or ():
        try:
            model = django_apps.get_model(label)
        except LookupError as err:
            raise LabelError(f"LABELS_LABELLED_MODELS names an unknown model: {label}") from err
        models.append(model)
    return models


class LabeledQuerySetMixin:
    """Keep derived columns in step, for composition with application querysets."""

    def provisional(self):
        """Return the rows that have no label of their own yet."""
        return self.filter(label_state=LabelState.PROVISIONAL)

    def atoms_q(self, label: Label):
        """Return the containment predicate for a label's atoms."""
        predicate = Q()
        for atom in sorted(label.atoms):
            predicate &= Q(label_atoms_text__contains=f"{ATOM_SEPARATOR}{atom}{ATOM_SEPARATOR}")
        return predicate

    def at_least(self, label: Label):
        """Return the rows whose own label is at least as restrictive as ``label``."""
        return self.filter(self.atoms_q(label))

    def label_bulk_set(self, pks: Iterable[Any], label: Label, *, trace: audit.Trace | None = None) -> int:
        """Stamp many rows at once, deriving the columns exactly as save() does."""
        pks = list(pks)
        compiled = active_profile()
        try:
            # Rebuild against the active algebra rather than trusting the caller's
            # atoms and rank: a label from a profile with the same operators and
            # different values would otherwise be written and become unreadable.
            label = Label(compiled.lattice, label.values)
        except LabelValueError as err:
            raise LabelValueError("the label does not belong to the active profile") from err
        existing = list(self.model.objects.filter(pk__in=pks).values_list("pk", flat=True))
        with transaction.atomic():
            updated = self.filter(pk__in=existing).update(
                label=label.encode(),
                label_state=LabelState.TAGGED,
                label_primary_rank=label.primary_rank,
                label_atoms_text=encode_atoms(label.atoms),
                label_profile_version=compiled.version,
                label_profile_code=compiled.code,
            )
            audit.record_many(
                audit.Act(
                    action=LabelAuditAction.ASSIGN,
                    model_label=self.model._meta.label,  # noqa: SLF001  (Django introspection)
                    profile_version=compiled.version,
                    profile_code=compiled.code,
                    trace=trace or audit.Trace(),
                ),
                object_ids=existing,
                label=label,
            )
        return updated


class LabeledQuerySet(LabeledQuerySetMixin, models.QuerySet):
    """A standalone queryset for applications without a custom base."""


class LabeledManager(models.Manager.from_queryset(LabeledQuerySet)):
    """Manager exposing the labelled queryset."""


class LabeledMixin(models.Model):
    """Add a label, its derived columns, and their invariants to a model."""

    label = models.JSONField(
        help_text=_("the label, as values, or null when the row was never stamped"),
        null=True,
        blank=True,
        editable=False,
    )
    label_state = models.CharField(
        help_text=_("where the row stands in the tagging process"),
        max_length=16,
        choices=LabelState.choices,
        default=LabelState.PROVISIONAL,
        editable=False,
    )
    label_profile_version = models.PositiveIntegerField(
        help_text=_("the profile version the label was written under"),
        default=0,
        editable=False,
    )
    label_profile_code = models.CharField(
        help_text=_("the profile code the label was written under"),
        max_length=64,
        blank=True,
        default="",
        editable=False,
    )
    label_primary_rank = models.IntegerField(
        help_text=_("rank of the primary dimension, derived, meant to be indexed"),
        null=True,
        blank=True,
        db_index=True,
        editable=False,
    )
    label_atoms_text = models.TextField(
        help_text=_("namespaced atoms of the label, derived, meant to be indexed"),
        default="",
        blank=True,
        editable=False,
    )

    class Meta:
        """
        Declare the mixin abstract.

        The partial index the queue needs is deliberately *not* declared here:
        Django does not copy a Meta from an abstract base to a model that
        declares its own.
        """

        abstract = True

    def save(self, *args, **kwargs):
        """Derive the columns before writing, whatever the caller did."""
        self.validate_label()
        update_fields = kwargs.get("update_fields")
        if update_fields is not None and set(update_fields) & set(LABEL_FIELDS):
            # Writing the label without its derived columns is how a row drifts:
            # the label says one thing and the atom column another.
            kwargs["update_fields"] = list(set(update_fields) | set(DERIVED_FIELDS))
        super().save(*args, **kwargs)

    def validate_label(self):
        """Parse the stored label and refresh every derived column."""
        settled = self.label_state not in (LabelState.PROVISIONAL, LabelState.TAGGED)
        if self.label is None:
            self.label_state = self.label_state if settled else LabelState.PROVISIONAL
            self.label_primary_rank = None
            self.label_atoms_text = ""
            self.label_profile_version = 0
            self.label_profile_code = ""
            return
        compiled = active_profile()
        label = Label.parse(compiled.lattice, self.label)
        self.label_state = self.label_state if settled else LabelState.TAGGED
        self.label_primary_rank = label.primary_rank
        self.label_atoms_text = encode_atoms(label.atoms)
        self.label_profile_version = compiled.version
        self.label_profile_code = compiled.code

    def clean(self):
        """Validate the label when a form or the admin saves the row."""
        super().clean()
        self.validate_label()

    @property
    def label_object(self) -> Label | None:
        """Return the label as a value object, or nothing."""
        if self.label is None:
            return None
        return Label.parse(active_profile().lattice, self.label)

    @property
    def label_atoms(self) -> list[str]:
        """Return the atoms of the label as a list."""
        return decode_atoms(self.label_atoms_text)

    @property
    def label_is_stale(self) -> bool:
        """Tell whether the row was labelled under another profile or version."""
        if self.label is None:
            return False
        try:
            compiled = active_profile()
        except LabelError:
            return True
        return self.label_profile_code != compiled.code or self.label_profile_version != compiled.version

    def set_label(self, label: Label | None, *, save: bool = True, trace: audit.Trace | None = None):
        """Stamp the row, deriving the columns, and leave a trace."""
        trace = trace or audit.Trace()
        previous = self._previous_label()
        compiled = active_profile()
        target = None if label is None else Label(compiled.lattice, label.values)
        self.label = None if target is None else target.encode()
        self.validate_label()
        if save:
            fields = [
                "label",
                "label_state",
                "label_primary_rank",
                "label_atoms_text",
                "label_profile_version",
                "label_profile_code",
            ]
            if any(field.name == "updated_at" for field in self._meta.fields):  # noqa: SLF001 (Django introspection)
                fields.append("updated_at")
            with transaction.atomic():
                self.save(update_fields=fields)
                if previous != target:
                    audit.record(
                        audit.Act(
                            action=audit.action_for(previous, target),
                            model_label=self._meta.label,  # noqa: SLF001 (Django introspection)
                            profile_version=self.label_profile_version,
                            profile_code=compiled.code,
                            trace=trace,
                        ),
                        object_id=self.pk,
                        previous=previous,
                        label=target,
                    )

    def _previous_label(self) -> Label | None:
        """
        Read the current label, tolerating one this profile cannot read.
        """
        if self.label is None:
            return None
        try:
            return self.label_object
        except LabelValueError:
            return None

    def label_atoms_for(self, lattice: Lattice) -> Sequence[str]:
        """Return the atoms this row requires under a given algebra."""
        if self.label is None:
            return []
        return sorted(Label.parse(lattice, self.label).atoms)
