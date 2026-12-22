"""Verify that every derived label column still matches its label."""

from __future__ import annotations

from django.core.management.base import BaseCommand

from ...compile import active_profile
from ...label import Label
from ...mixins import encode_atoms, labelled_models


class Command(BaseCommand):
    """Re-derive the columns of every labelled row and report the drift."""

    help = "Recompute label_primary_rank and label_atoms from label, and report drift."

    def add_arguments(self, parser):
        """Offer a repair mode and a scope."""
        parser.add_argument(
            "--fix",
            action="store_true",
            help="rewrite the rows whose derived columns disagree with their label",
        )
        parser.add_argument(
            "--model",
            default=None,
            help="restrict the run to one model, e.g. labels_app.LabeledDocument",
        )

    def handle(self, *args, **options):
        """Walk the labelled models and compare what is stored with what is derived."""
        compiled = active_profile()
        drift = 0
        checked = 0
        for model in labelled_models():
            if options["model"] and model._meta.label != options["model"]:  # noqa: SLF001
                continue
            for row in model.objects.exclude(label=None).iterator():
                checked += 1
                try:
                    label = Label.parse(compiled.lattice, row.label)
                except Exception as err:  # noqa: BLE001 (a broken row is the finding)
                    drift += 1
                    self.stderr.write(f"{model._meta.label}:{row.pk}: cannot parse: {err}")  # noqa: SLF001
                    continue
                expected = (label.primary_rank, encode_atoms(label.atoms))
                actual = (row.label_primary_rank, row.label_atoms_text)
                untraced = row.label_state == "provisional"
                if (
                    not untraced
                    and expected == actual
                    and row.label_profile_version == compiled.version
                    and row.label_profile_code == compiled.code
                ):
                    continue
                drift += 1
                self.stdout.write(f"{model._meta.label}:{row.pk}: {actual} should be {expected}")  # noqa: SLF001
                if options["fix"]:
                    repaired = {
                        "label_primary_rank": expected[0],
                        "label_atoms_text": expected[1],
                        "label_profile_version": compiled.version,
                        "label_profile_code": compiled.code,
                    }
                    if untraced:
                        repaired["label_state"] = "tagged"
                    model.objects.filter(pk=row.pk).update(**repaired)
        self.stdout.write(f"checked {checked} labelled rows, {drift} need attention")
