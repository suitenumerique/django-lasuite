"""Delete expired authorization data: DOT's tokens, then the La Suite consents."""

from django.core.management import call_command
from django.core.management.base import BaseCommand

from lasuite.future.oauth_server.services import purge_expired


class Command(BaseCommand):
    """Run the purge, for instance from a daily cron job."""

    help = "Delete expired OAuth tokens, codes, authorization requests and old consents."

    def handle(self, *args, **options):
        """Clear DOT's expired tokens, then purge requests and consents."""
        call_command("cleartokens")
        for name, count in purge_expired().items():
            self.stdout.write(f"{name}: {count}")
