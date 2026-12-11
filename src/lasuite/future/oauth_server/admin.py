"""Admin of the consents; DOT registers its own admin for clients and tokens."""

from django.contrib import admin

from .models import Consent
from .services import revoke_consent


@admin.register(Consent)
class ConsentAdmin(admin.ModelAdmin):
    """Consents are given by users only; the admin can revoke them."""

    list_display = ["user", "application", "created_at", "last_used_at", "expires_at", "revoked_at"]
    list_filter = ["application"]
    readonly_fields = ["user", "application", "created_at", "last_used_at", "expires_at", "revoked_at"]
    actions = ["revoke"]

    def has_add_permission(self, request):
        """Consents only come from users."""
        return False

    @admin.action(description="Revoke the selected consents")
    def revoke(self, request, queryset):
        """Revoke consents and the tokens of their clients."""
        for consent in queryset:
            revoke_consent(consent)
