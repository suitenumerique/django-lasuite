"""Configuration of the labels test application."""

from django.apps import AppConfig


class LabelsAppConfig(AppConfig):
    """Declare the test application under a stable label."""

    name = "test_project.labels_app"
    label = "labels_app"
    default_auto_field = "django.db.models.BigAutoField"
