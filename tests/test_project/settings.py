"""Django settings for test project."""

import os
from pathlib import Path

# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent.parent

# SECURITY WARNING: keep the secret key used in production secret!
SECRET_KEY = "django-insecure-test-key-for-development-only"  # noqa: S105

# SECURITY WARNING: don't run with debug turned on in production!
DEBUG = True

ALLOWED_HOSTS = ["*"]

# Application definition
INSTALLED_APPS = [
    "lasuite.admin",
    "lasuite.future.logging.audit",
    "lasuite.future.logging.audit.apps.AuditedAdminConfig",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "lasuite.malware_detection",
    "lasuite.oidc_login",
    "oauth2_provider",
    "lasuite.future.oauth_server",
    "lasuite.future.mcp",
    "test_project.user",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "test_project.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [
            os.path.join(BASE_DIR, "templates"),
        ],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "test_project.wsgi.application"

# Database
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "db.sqlite3",
    }
}

# Storage
STORAGES = {
    "default": {
        "BACKEND": "django.core.files.storage.InMemoryStorage",
    },
    "staticfiles": {
        "BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage",
    },
}

# Internationalization
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

# Static files (CSS, JavaScript, Images)
STATIC_URL = "/static/"

# Default primary key field type
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Logging Configuration
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "verbose": {
            "format": "{levelname} {asctime} {module} {message}",
            "style": "{",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "verbose",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "INFO",
    },
}


# Test variables
AUTH_USER_MODEL = "user.User"

AUTHENTICATION_BACKENDS = [
    "lasuite.oidc_login.backends.OIDCAuthenticationBackend",
]

#  - OIDC module
OIDC_AUTHENTICATE_CLASS = "lasuite.oidc_login.views.OIDCAuthenticationRequestView"
OIDC_CALLBACK_CLASS = "lasuite.oidc_login.views.OIDCAuthenticationCallbackView"

OIDC_OP_TOKEN_ENDPOINT = None
OIDC_OP_USER_ENDPOINT = None
OIDC_OP_LOGOUT_ENDPOINT = None
OIDC_OP_AUTHORIZATION_ENDPOINT = None
OIDC_RP_CLIENT_ID = "lasuite"
OIDC_RP_CLIENT_SECRET = "lasuite"
OIDC_USERINFO_FULLNAME_FIELDS = ["first_name", "last_name"]
OIDC_FALLBACK_TO_EMAIL_FOR_IDENTIFICATION = True

#  - OIDC resource server module
OIDC_RS_AUDIENCE_CLAIM = "client_id"
OIDC_RS_BACKEND_CLASS = "lasuite.oidc_resource_server.backend.ResourceServerBackend"
OIDC_RS_ENCRYPTION_ENCODING = "A256GCM"
OIDC_RS_ENCRYPTION_ALGO = "RSA-OAEP"
OIDC_RS_SIGNING_ALGO = "ES256"
OIDC_RS_SCOPES = ["groups"]

# Django Admin
ADMIN_HEADER_BACKGROUND = "#0f5132"
ADMIN_HEADER_COLOR = "#ffffff"

# Audit logging
AUDIT_LOG_SERVICE_NAME = "test-project"

#  - OAuth server and MCP modules
from lasuite.future.oauth_server.conf import oauth2_provider_settings  # noqa: E402

LOGIN_URL = "/login/"
# DOT's migrations depend on these swappable settings: declare them explicitly.
OAUTH2_PROVIDER_APPLICATION_MODEL = "oauth2_provider.Application"
OAUTH2_PROVIDER_ACCESS_TOKEN_MODEL = "oauth2_provider.AccessToken"
OAUTH2_PROVIDER_REFRESH_TOKEN_MODEL = "oauth2_provider.RefreshToken"
OAUTH2_PROVIDER_ID_TOKEN_MODEL = "oauth2_provider.IDToken"
OAUTH2_PROVIDER_GRANT_MODEL = "oauth2_provider.Grant"
OAUTH2_PROVIDER_DEVICE_GRANT_MODEL = "oauth2_provider.DeviceGrant"
OAUTH2_PROVIDER = oauth2_provider_settings(
    issuer="http://testserver",
    resource="http://testserver/mcp",
    resource_name="Test project",
    cimd_allowed_hosts=["client.example"],
    allow_http_loopback=True,
)
OAUTH_SERVER_RESOURCES = ["http://testserver/mcp"]
OAUTH_SERVER_ALLOWED_REDIRECT_URIS = ["https://client.example/callback", "http://localhost:*"]
OAUTH_SERVER_CONSENT_HANDLER = "test_project.mcp_consent.FolderConsentHandler"
MCP_SERVER_NAME = "test-project"
MCP_SERVER_INSTRUCTIONS = "Start with list_folders."
