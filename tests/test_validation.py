"""Tests for `mcp_sql.validation.validate_mcp_sql_settings`.

Pure dict-level startup validation: no DB, no app registry. The valid
baseline below mirrors the in-package shape; each test mutates one field to
assert the focused `ImproperlyConfigured` is raised.
"""

import copy
import os
import subprocess
import sys

import pytest
from django.core.exceptions import ImproperlyConfigured
from mcp_sql.apps import McpSqlConfig
from mcp_sql.oauth import MCPOAuth2Validator
from mcp_sql.tests.settings import MCP_SQL as BASE_MCP_SQL
from mcp_sql.validation import validate_mcp_sql_settings

VALID = {
    "PROFILES": {
        "default": {
            "ROLE": "mcp_readonly_role",
            "PERMISSION_CODENAME": "use_mcp_session",
            "GROUP_NAME": "mcp_sql_users",
            "ALLOWED_MODELS": ["auth.Permission"],
        },
    },
    "BAN_SELECT_STAR": True,
    "LIMITS": {"DEFAULT_LIMIT": 10, "HARD_LIMIT": 100, "BYTES_LIMIT": 256 * 1024},
    "VOLUME_ALERT_THRESHOLDS": {
        "allowed": {3600: 50, 86400: 150},
        "rejected": {3600: 50, 86400: 150},
    },
    "BAD_TOKEN_IP_THRESHOLD": 100,
    "BAD_TOKEN_IP_WINDOW_SECONDS": 21600,
}


def _cfg(**profile_overrides):
    cfg = copy.deepcopy(VALID)
    cfg["PROFILES"]["default"].update(profile_overrides)
    return cfg


class TestValidBaseline:
    def test_valid_config_passes(self):
        validate_mcp_sql_settings(copy.deepcopy(VALID))


class TestProfileRoleIdentifier:
    """A profile ROLE is interpolated unquoted into `SET LOCAL ROLE`, so it
    must be a safe PG identifier."""

    @pytest.mark.parametrize(
        "role",
        [
            "mcp_readonly_role; DROP TABLE x",  # injection attempt
            "mcp-readonly-role",  # hyphens are not unquoted-identifier-safe
            "1role",  # leading digit
            "role name",  # whitespace
            "",  # empty (also caught by the non-empty check, but explicit)
        ],
    )
    def test_unsafe_role_rejected(self, role):
        with pytest.raises(ImproperlyConfigured):
            validate_mcp_sql_settings(_cfg(ROLE=role))

    @pytest.mark.parametrize("role", ["mcp_readonly_role", "_priv", "Role2", "r"])
    def test_safe_role_accepted(self, role):
        validate_mcp_sql_settings(_cfg(ROLE=role))

    def test_role_with_trailing_newline_rejected(self):
        # `fullmatch`, not `match` — an anchored `$` alone still admits a
        # trailing newline into the SET LOCAL ROLE interpolation.
        with pytest.raises(ImproperlyConfigured):
            validate_mcp_sql_settings(_cfg(ROLE="mcp_readonly_role\n"))


class TestProfileShape:
    """`_validate_profiles` structural gates: at-least-one profile, non-empty
    + cross-profile-unique ROLE / PERMISSION_CODENAME / GROUP_NAME."""

    def test_empty_profiles_rejected(self):
        cfg = copy.deepcopy(VALID)
        cfg["PROFILES"] = {}
        with pytest.raises(ImproperlyConfigured, match="at least one profile"):
            validate_mcp_sql_settings(cfg)

    @pytest.mark.parametrize("field", ["ROLE", "PERMISSION_CODENAME", "GROUP_NAME"])
    def test_empty_field_rejected(self, field):
        with pytest.raises(ImproperlyConfigured, match="non-empty string"):
            validate_mcp_sql_settings(_cfg(**{field: ""}))

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("ROLE", "mcp_readonly_role"),
            ("PERMISSION_CODENAME", "use_mcp_session"),
            ("GROUP_NAME", "mcp_sql_users"),
        ],
    )
    def test_cross_profile_duplicate_rejected(self, field, value):
        cfg = copy.deepcopy(VALID)
        cfg["PROFILES"]["second"] = {
            "ROLE": "mcp_ro_second",
            "PERMISSION_CODENAME": "use_mcp_session_second",
            "GROUP_NAME": "mcp_sql_second_users",
            "ALLOWED_MODELS": [],
            field: value,  # collide with the default profile
        }
        with pytest.raises(ImproperlyConfigured, match="unique across profiles"):
            validate_mcp_sql_settings(cfg)


class TestReservedCodenames:
    """A profile codename colliding with a Django default model permission on
    the mcpquerylog content type would make provisioning ADOPT the existing
    permission row — silently binding its current holders to the tier."""

    @pytest.mark.parametrize(
        "codename",
        [
            "add_mcpquerylog",
            "change_mcpquerylog",
            "delete_mcpquerylog",
            "view_mcpquerylog",
        ],
    )
    def test_reserved_codename_rejected(self, codename):
        with pytest.raises(ImproperlyConfigured, match="default model permission"):
            validate_mcp_sql_settings(_cfg(PERMISSION_CODENAME=codename))


class TestAllowedModelsShape:
    @pytest.mark.parametrize(
        "entry",
        [
            "auth.Permission\n",  # fullmatch: `$` alone admits the newline
            "auth",  # no model part
            "auth.permission.extra",  # too many dots
            "auth.Permission; DROP TABLE x",
        ],
    )
    def test_malformed_entry_rejected(self, entry):
        with pytest.raises(ImproperlyConfigured, match=r"app_label\.ModelName"):
            validate_mcp_sql_settings(_cfg(ALLOWED_MODELS=[entry]))

    @pytest.mark.parametrize(
        "entry",
        [
            "auth.User",
            ("auth.User", {"exclude": ["password"]}),
            ("auth.User", {"fields": ("id", "username")}),
        ],
    )
    def test_well_formed_entry_accepted(self, entry):
        validate_mcp_sql_settings(_cfg(ALLOWED_MODELS=["auth.Permission", entry]))

    @pytest.mark.parametrize(
        "entry, message",
        [
            (("auth.User", {"fields": ["id"], "exclude": ["password"]}), "exactly one"),
            (("auth.User", {}), "exactly one"),
            (("auth.User", {"excludes": ["password"]}), "exactly one"),
            (("auth.User", ["password"]), "exactly one"),
            (("auth.User", {"exclude": []}), "non-empty list"),
            (("auth.User", {"exclude": "password"}), "non-empty list"),
            (("auth.User", {"exclude": [1]}), "non-empty list"),
            (("auth.User", {"exclude": [""]}), "non-empty list"),
            (("auth.User",), "must be 'app_label.ModelName' or"),
            (
                ("auth.User", {"exclude": ["a"]}, "x"),
                "must be 'app_label.ModelName' or",
            ),
            (None, "must be 'app_label.ModelName' or"),
            ((None, {"exclude": ["a"]}), "must match 'app_label.ModelName'"),
            (("auth", {"exclude": ["a"]}), "must match 'app_label.ModelName'"),
        ],
    )
    def test_malformed_column_rule_rejected(self, entry, message):
        with pytest.raises(ImproperlyConfigured, match=message):
            validate_mcp_sql_settings(_cfg(ALLOWED_MODELS=[entry]))

    @pytest.mark.parametrize(
        "second", ["auth.User", "auth.USER", ("auth.User", {"exclude": ["password"]})]
    )
    def test_model_listed_twice_rejected(self, second):
        with pytest.raises(ImproperlyConfigured, match="more than once"):
            validate_mcp_sql_settings(_cfg(ALLOWED_MODELS=["auth.User", second]))


class TestTopLevelInvariants:
    """The cross-field / numeric guards on the top-level settings dict, above
    the per-profile checks: TypedDict shape, LIMITS, VOLUME_ALERT_THRESHOLDS,
    and the BAD_TOKEN_IP_* tripwire knobs."""

    def test_malformed_shape_rejected(self):
        # A missing required top-level key fails the pydantic TypeAdapter,
        # which `validate_mcp_sql_settings` wraps as ImproperlyConfigured.
        cfg = copy.deepcopy(VALID)
        del cfg["BAN_SELECT_STAR"]
        with pytest.raises(ImproperlyConfigured, match="Invalid MCP_SQL settings"):
            validate_mcp_sql_settings(cfg)

    @pytest.mark.parametrize("key", ["DEFAULT_LIMIT", "HARD_LIMIT", "BYTES_LIMIT"])
    def test_non_positive_limit_rejected(self, key):
        cfg = copy.deepcopy(VALID)
        cfg["LIMITS"][key] = 0
        with pytest.raises(ImproperlyConfigured, match="must be positive"):
            validate_mcp_sql_settings(cfg)

    def test_default_limit_exceeding_hard_limit_rejected(self):
        cfg = copy.deepcopy(VALID)
        cfg["LIMITS"]["DEFAULT_LIMIT"] = cfg["LIMITS"]["HARD_LIMIT"] + 1
        with pytest.raises(ImproperlyConfigured, match="must not exceed HARD_LIMIT"):
            validate_mcp_sql_settings(cfg)

    @pytest.mark.parametrize("value", [{}, {"rows": {}}, {"bytes": {3600: 1}}])
    def test_volume_measures_are_optional(self, value):
        cfg = copy.deepcopy(VALID)
        cfg["VOLUME_ALERT_THRESHOLDS"] = value
        validate_mcp_sql_settings(cfg)
        del cfg["VOLUME_ALERT_THRESHOLDS"]
        validate_mcp_sql_settings(cfg)

    def test_unknown_volume_measure_rejected(self):
        cfg = copy.deepcopy(VALID)
        cfg["VOLUME_ALERT_THRESHOLDS"]["bogus"] = {3600: 50}
        with pytest.raises(ImproperlyConfigured, match="must be one of"):
            validate_mcp_sql_settings(cfg)

    def test_non_positive_volume_window_rejected(self):
        cfg = copy.deepcopy(VALID)
        cfg["VOLUME_ALERT_THRESHOLDS"]["allowed"] = {0: 50}
        with pytest.raises(ImproperlyConfigured, match="positive number of seconds"):
            validate_mcp_sql_settings(cfg)

    def test_non_positive_volume_threshold_rejected(self):
        cfg = copy.deepcopy(VALID)
        cfg["VOLUME_ALERT_THRESHOLDS"]["allowed"] = {3600: 0}
        with pytest.raises(ImproperlyConfigured, match="threshold 0 must be positive"):
            validate_mcp_sql_settings(cfg)

    @pytest.mark.parametrize(
        "key", ["BAD_TOKEN_IP_THRESHOLD", "BAD_TOKEN_IP_WINDOW_SECONDS"]
    )
    def test_non_positive_bad_token_knob_rejected(self, key):
        cfg = copy.deepcopy(VALID)
        cfg[key] = 0
        with pytest.raises(ImproperlyConfigured, match="must be positive"):
            validate_mcp_sql_settings(cfg)


class TestSessionContextImportCheck:
    """A typo'd SESSION_CONTEXT dotted path must fail every process at boot
    (`ready()`), not the first `profiles()` call (in practice: `migrate`) or
    — worse, for a web-only restart — the first MCP request."""

    def test_unimportable_path_rejected(self):
        with pytest.raises(ImproperlyConfigured, match="does not import"):
            validate_mcp_sql_settings(_cfg(SESSION_CONTEXT="no.such.module.hook"))

    def test_importable_path_accepted(self):
        # Any importable callable; fencing is Django-free so this never
        # depends on app loading.
        validate_mcp_sql_settings(
            _cfg(SESSION_CONTEXT="mcp_sql.fencing.fence_query_result")
        )

    def test_absent_and_none_accepted(self):
        validate_mcp_sql_settings(copy.deepcopy(VALID))
        validate_mcp_sql_settings(_cfg(SESSION_CONTEXT=None))


class TestTokenStorage:
    """The app must not start while DOT would store tokens in cleartext."""

    SETTING = "COMPLIANT_BCP_RFC9700_TOKEN_STORAGE"

    def _assert_refused(self):
        with pytest.raises(ImproperlyConfigured, match=self.SETTING):
            McpSqlConfig.validate_settings()  # what `ready()` calls

    def test_django_does_not_start(self):
        """A real boot, so the wiring from `ready()` is covered too."""
        code = (
            "import django; from django.conf import settings; "
            f"settings.OAUTH2_PROVIDER.pop({self.SETTING!r}); django.setup()"
        )
        result = subprocess.run(  # noqa: S603 — fixed argv, no shell
            [sys.executable, "-c", code],
            env={**os.environ, "DJANGO_SETTINGS_MODULE": "mcp_sql.tests.settings"},
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert result.returncode != 0
        assert "ImproperlyConfigured" in result.stderr
        assert self.SETTING in result.stderr

    def test_missing_setting_rejected(self, settings):
        settings.OAUTH2_PROVIDER = {
            k: v for k, v in settings.OAUTH2_PROVIDER.items() if k != self.SETTING
        }
        self._assert_refused()

    def test_empty_oauth2_provider_rejected(self, settings):
        settings.OAUTH2_PROVIDER = {}
        self._assert_refused()

    @pytest.mark.parametrize("value", [False, None, 1, "True", "False"])
    def test_anything_but_true_rejected(self, settings, value):
        settings.OAUTH2_PROVIDER = {**settings.OAUTH2_PROVIDER, self.SETTING: value}
        self._assert_refused()

    def test_dot_without_the_setting_rejected(self, monkeypatch):
        """A DOT older than 3.4 does not know the setting and would ignore it:
        its settings object raises `AttributeError` for the name."""
        monkeypatch.setattr("oauth2_provider.settings.oauth2_settings", object())
        self._assert_refused()

    def test_true_accepted(self, settings):
        settings.OAUTH2_PROVIDER = {**settings.OAUTH2_PROVIDER, self.SETTING: True}
        McpSqlConfig.validate_settings()


_REFRESH_ON = {**BASE_MCP_SQL, "REFRESH_TOKEN_MAX_AGE_SECONDS": 3600}


class TestRefreshTokens:
    @pytest.mark.parametrize(
        "value", [-1, True, False, "3600", 3600.0, None, 10 * 365 * 24 * 3600 + 1]
    )
    def test_invalid_cap_refused(self, value):
        with pytest.raises(ImproperlyConfigured):
            validate_mcp_sql_settings(
                {**BASE_MCP_SQL, "REFRESH_TOKEN_MAX_AGE_SECONDS": value}
            )

    @pytest.mark.parametrize("value", [None, False, 1, "true"])
    def test_on_needs_reuse_protection(self, settings, value):
        provider = {**settings.OAUTH2_PROVIDER, "REFRESH_TOKEN_REUSE_PROTECTION": value}
        settings.OAUTH2_PROVIDER = provider
        with pytest.raises(ImproperlyConfigured, match="REUSE_PROTECTION"):
            validate_mcp_sql_settings(_REFRESH_ON)
        validate_mcp_sql_settings(BASE_MCP_SQL)  # off needs nothing

    def test_on_accepts_any_idle_limit(self, settings):
        """An idle limit shorter than the cap is stricter, so it is welcome."""
        provider = {**settings.OAUTH2_PROVIDER, "REFRESH_TOKEN_REUSE_PROTECTION": True}
        for value in (0, 60, 3600, 7200):
            settings.OAUTH2_PROVIDER = {
                **provider,
                "REFRESH_TOKEN_EXPIRE_SECONDS": value,
            }
            validate_mcp_sql_settings(_REFRESH_ON)

    def test_on_needs_no_grace_period(self, settings):
        provider = {**settings.OAUTH2_PROVIDER, "REFRESH_TOKEN_REUSE_PROTECTION": True}
        settings.OAUTH2_PROVIDER = {**provider, "REFRESH_TOKEN_GRACE_PERIOD_SECONDS": 5}
        with pytest.raises(ImproperlyConfigured, match="GRACE_PERIOD"):
            validate_mcp_sql_settings(_REFRESH_ON)
        settings.OAUTH2_PROVIDER = provider
        validate_mcp_sql_settings(_REFRESH_ON)


class _StricterValidator(MCPOAuth2Validator):
    pass


class TestOAuthValidatorClass:
    def test_a_subclass_is_accepted(self, settings):
        settings.OAUTH2_PROVIDER = {
            **settings.OAUTH2_PROVIDER,
            "OAUTH2_VALIDATOR_CLASS": _StricterValidator,
        }
        validate_mcp_sql_settings(BASE_MCP_SQL)

    def test_the_stock_validator_is_refused(self, settings):
        provider = dict(settings.OAUTH2_PROVIDER)
        stock = "oauth2_provider.oauth2_validators.OAuth2Validator"
        settings.OAUTH2_PROVIDER = {**provider, "OAUTH2_VALIDATOR_CLASS": stock}
        with pytest.raises(ImproperlyConfigured, match="OAUTH2_VALIDATOR_CLASS"):
            validate_mcp_sql_settings(BASE_MCP_SQL)
        # Left out, DOT falls back to the same class.
        del provider["OAUTH2_VALIDATOR_CLASS"]
        settings.OAUTH2_PROVIDER = provider
        with pytest.raises(ImproperlyConfigured, match="OAUTH2_VALIDATOR_CLASS"):
            validate_mcp_sql_settings(BASE_MCP_SQL)
