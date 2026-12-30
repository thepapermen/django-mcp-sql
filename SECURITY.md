# Security policy

`django-mcp-sql` stands between an LLM agent and a database, so reports of ways
around it are very welcome.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately on GitHub:
[Report a vulnerability](https://github.com/thepapermen/django-mcp-sql/security/advisories/new)
(the repository's *Security* tab). Only the maintainers can read it.

Please include:

- the versions of `django-mcp-sql`, Django and PostgreSQL;
- the relevant part of your `MCP_SQL` settings, without secrets;
- the query or the HTTP request, what happened, and what you expected.

Please test on your own installation, never on someone else's.

## Supported versions

Fixes go into the newest release on
[PyPI](https://pypi.org/project/django-mcp-sql/). Older releases are not patched.

## What counts

Anything that breaks a guarantee in the
[security model](README.md#security-model--prompt-injection--untrusted-data) or in
[docs/architecture.md](docs/architecture.md), for example:

- reading a table, column or row outside the profile's whitelist, or learning the
  names of such tables or columns;
- writing to the database, or changing the session's role or settings;
- getting, keeping or using a token without the permission or MFA it requires;
- running a query or a tool call that leaves no audit row.

Not vulnerabilities in this package:

- an agent misusing data that you chose to expose to it. The README explains that
  risk and how to limit it;
- the settings of `example/`, which is a local demo and turns MFA off;
- a flaw in a dependency, unless this package makes it reachable. Please report it
  to that project.
