"""A labelled model, used as the reference implementation of the mixin."""

from django.db import models
from django.db.models import Q

from lasuite.labels.mixins import LabeledMixin, LabeledQuerySetMixin, LabelState


class DocumentQuerySet(LabeledQuerySetMixin, models.QuerySet):
    """A custom queryset that also keeps the label helpers."""

    def with_title(self, title):
        """Filter by title."""
        return self.filter(title=title)


class DocumentManager(models.Manager.from_queryset(DocumentQuerySet)):
    """A custom manager, as an application would declare."""


class LabeledDocument(LabeledMixin, models.Model):
    """A document carrying a label, as an application would declare."""

    title = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)

    objects = DocumentManager()

    class Meta:
        """Order by title, and index what the untagged queue filters on."""

        ordering = ["title"]
        indexes = [
            models.Index(
                fields=["label_state"],
                name="labels_app_doc_provisional",
                condition=Q(label_state=LabelState.PROVISIONAL),
            ),
        ]

    def __str__(self):
        """Identify the document in failures."""
        return self.title
