# Hand-written data migration: every MCP Application shows the consent page.
# In practice that changes the curated `mcp-sql` one; a dynamically-registered
# row with `skip_authorization=True` predates the check that stopped them.
#
# The curated client's registered redirect is `http://127.0.0.1`, for which DOT accepts any
# port. With `skip_authorization=True` (migration 0005), a crafted
# `/o/authorize/` link opened by a signed-in user was answered with a code
# sent straight to a port the link's author chose, for `mcp:sql` or a tool
# surface's scope. The consent page is a CSRF-protected POST, which following
# a link cannot complete.

from django.db import migrations
from django.db.models import Q


def require_consent(apps, schema_editor):
    from mcp_sql.conf import mcp_sql_settings

    Application = apps.get_model("oauth2_provider", "Application")
    Application.objects.filter(
        Q(name=mcp_sql_settings.APPLICATION_NAME)
        | Q(name__startswith=mcp_sql_settings.APPLICATION_NAME_PREFIX)
    ).update(skip_authorization=False)


def skip_consent(apps, schema_editor):
    """Restore the curated row as migration 0005 created it."""
    from mcp_sql.conf import mcp_sql_settings

    Application = apps.get_model("oauth2_provider", "Application")
    Application.objects.filter(name=mcp_sql_settings.APPLICATION_NAME).update(
        skip_authorization=True
    )


class Migration(migrations.Migration):
    dependencies = [
        ("mcp_sql", "0013_refresh_token_family"),
    ]

    operations = [
        migrations.RunPython(require_consent, reverse_code=skip_consent),
    ]
