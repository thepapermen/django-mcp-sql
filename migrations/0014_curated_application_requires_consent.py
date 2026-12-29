# Hand-written data migration: the curated `mcp-sql` Application shows the
# consent page, like every other client.
#
# Its registered redirect is `http://127.0.0.1`, for which DOT accepts any
# port. With `skip_authorization=True` (migration 0005), a crafted
# `/o/authorize/` link opened by a signed-in user was answered with a code
# sent straight to a port the link's author chose, for `mcp:sql` or a tool
# surface's scope. The consent page is a CSRF-protected POST, which following
# a link cannot complete.

from django.db import migrations


def _set_skip_authorization(apps, value):
    from mcp_sql.conf import mcp_sql_settings

    Application = apps.get_model("oauth2_provider", "Application")
    Application.objects.filter(name=mcp_sql_settings.APPLICATION_NAME).update(
        skip_authorization=value
    )


def require_consent(apps, schema_editor):
    _set_skip_authorization(apps, value=False)


def skip_consent(apps, schema_editor):
    _set_skip_authorization(apps, value=True)


class Migration(migrations.Migration):
    dependencies = [
        ("mcp_sql", "0013_refresh_token_family"),
    ]

    operations = [
        migrations.RunPython(require_consent, reverse_code=skip_consent),
    ]
