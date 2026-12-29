"""Create `MCPRefreshTokenFamily`; REVOKE the read role's SELECT on it.

Same posture as 0002 and 0008 for the audit tables: an
`ALTER DEFAULT PRIVILEGES ... GRANT SELECT` for `mcp_readonly_role` would
otherwise let the agent read it. The DO/EXCEPTION wrapper covers a database
where the role does not exist yet.
"""

from django.db import migrations
from django.db import models

REVOKE_REFRESH_FAMILY_FROM_READONLY = """
DO $$
BEGIN
    REVOKE SELECT ON mcp_sql_mcprefreshtokenfamily FROM mcp_readonly_role;
EXCEPTION
    WHEN undefined_object THEN
        NULL;
END
$$;
"""


class Migration(migrations.Migration):
    dependencies = [
        ("mcp_sql", "0012_mcpauthrejectionlog_client_redirect_and_more"),
    ]

    operations = [
        migrations.CreateModel(
            name="MCPRefreshTokenFamily",
            fields=[
                ("token_family", models.UUIDField(primary_key=True, serialize=False)),
                ("consented_at", models.DateTimeField(db_index=True)),
            ],
            options={
                "verbose_name": "MCP refresh-token family",
                "verbose_name_plural": "MCP refresh-token families",
            },
        ),
        migrations.RunSQL(
            REVOKE_REFRESH_FAMILY_FROM_READONLY,
            reverse_sql=migrations.RunSQL.noop,
        ),
    ]
