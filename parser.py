"""The query gate: PostgreSQL's own grammar (libpg_query, through postgast) and
the checks on its tree. No DB, no Django. See `docs/architecture.md`."""

import contextlib
import re
from collections.abc import Collection
from collections.abc import Iterable
from collections.abc import Iterator
from collections.abc import Mapping
from collections.abc import MutableSequence
from dataclasses import dataclass
from dataclasses import field
from importlib import import_module
from typing import Any
from typing import NoReturn
from typing import TypeAlias

from google.protobuf.message import Message
from mcp_sql.schemas import OutcomeReason

# Not `import`: mypy cannot read the stub that postgast 0.5.0 ships, and would stop
# in every project that uses this package.
postgast: Any = import_module("postgast")
pb: Any = import_module("postgast.pg_query_pb2")

# protobuf reads at most 100 nested messages, about 47 chained operators; this
# lifts it, for the whole process. libpg_query checks the depth itself. Not a
# public API; without it, deeper queries are refused.
with contextlib.suppress(ImportError, AttributeError):
    from google._upb import _message

    _message.SetAllowOversizeProtos(True)  # noqa: FBT003

DENIED_FUNCTIONS_EXACT: frozenset[str] = frozenset(
    {
        "copy",
        "current_setting",
        "set_config",
        # Connects to another server.
        "dblink",
        # These run SQL text, or read tables, given as an argument.
        "query_to_xml",
        "query_to_xmlschema",
        "query_to_xml_and_xmlschema",
        "table_to_xml",
        "table_to_xmlschema",
        "table_to_xml_and_xmlschema",
        "cursor_to_xml",
        "cursor_to_xmlschema",
        "schema_to_xml",
        "schema_to_xmlschema",
        "schema_to_xml_and_xmlschema",
        "database_to_xml",
        "database_to_xmlschema",
        "database_to_xml_and_xmlschema",
        "ts_stat",
        "ts_rewrite",
        "connectby",
        "xpath_table",
        # Server version, logins, network.
        "version",
        "current_database",
        "current_schema",
        "current_schemas",
        "current_user",
        "session_user",
        "system_user",
        "user",
        "current_role",
        "current_catalog",
        "inet_server_addr",
        "inet_server_port",
        "inet_client_addr",
        "inet_client_port",
        "txid_current",
        "txid_current_snapshot",
        "row_security_active",
        "nextval",
        "setval",
        "currval",
    }
)
DENIED_FUNCTIONS_PREFIX: tuple[str, ...] = (
    "dblink_",
    "lo_",
    "pg_",
    "has_",
    "crosstab_",
)
# tablefunc's `crosstab`, `crosstab2`, ... and an operator's own `crosstab<N>`.
_CROSSTAB = re.compile(r"crosstab[0-9]*")
# Return many rows per input row. Not every such function: the timeout and the
# row cap bound the rest.
DENIED_SRF_FUNCTIONS: frozenset[str] = frozenset(
    {
        "generate_series",
        "unnest",
        "generate_subscripts",
        "regexp_split_to_table",
        "regexp_matches",
        "json_array_elements",
        "json_array_elements_text",
        "jsonb_array_elements",
        "jsonb_array_elements_text",
        "json_each",
        "json_each_text",
        "jsonb_each",
        "jsonb_each_text",
        "json_object_keys",
        "jsonb_object_keys",
        "json_to_recordset",
        "jsonb_to_recordset",
        "json_populate_recordset",
        "jsonb_populate_recordset",
    }
)
# Return the whole row when written `alias.name`. Left out, as ordinary column
# names: `name`, `min`, `max`.
WHOLE_ROW_FUNCTIONS: frozenset[str] = frozenset(
    {
        "any_value",
        "array_agg",
        "concat",
        "json_agg",
        "json_agg_strict",
        "json_build_array",
        "jsonb_agg",
        "jsonb_agg_strict",
        "jsonb_build_array",
        "quote_literal",
        "quote_nullable",
        "record_out",
        "record_send",
        "row_to_json",
        "to_json",
        "to_jsonb",
    }
)
# Denied names, also ordinary column names, that `x.name` cannot call: they take
# no argument, or more than one.
NOT_CALLABLE_AS_FIELD: frozenset[str] = frozenset(
    {
        "version",
        "current_database",
        "current_schema",
        "current_user",
        "session_user",
        "system_user",
        "user",
        "current_role",
        "current_catalog",
        "inet_server_addr",
        "inet_server_port",
        "inet_client_addr",
        "inet_client_port",
        "txid_current",
        "txid_current_snapshot",
        "set_config",
        "setval",
    }
)
SYSTEM_SCHEMAS: frozenset[str] = frozenset({"pg_catalog", "information_schema"})
_POSITION_FIELDS: frozenset[str] = frozenset(
    {
        "location",
        "stmt_location",
        "stmt_len",
        "list_start",
        "list_end",
        "rexpr_list_start",
        "rexpr_list_end",
        "name_location",
    }
)
_WRAPPER = "SELECT * FROM ({}\n) AS mcp_sql_query LIMIT {}"

Relation: TypeAlias = tuple[str, str]
# The columns of a FROM item. `None` among them: there may be more.
Columns: TypeAlias = frozenset[str | None]
UNKNOWN: Columns = frozenset({None})
# The CTEs in scope: those of a WITH by name, each with its position; how many of
# them are visible; and the ones further out.
Ctes: TypeAlias = tuple[dict[str, tuple[int, Message]], int, "Ctes"] | None
# The columns of each FROM item by the names a query may call it, and all together.
_Rows: TypeAlias = tuple[dict[str | Relation, Columns], set[str | None]]


class QueryRejectedError(Exception):
    """`reason` goes to the audit row; `detail` to the agent and the audit row."""

    def __init__(self, reason: OutcomeReason, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class ParsedQuery:
    ast: Message
    # The statement as written, without its `;`.
    normalized_sql: str
    referenced_tables: set[str]


def parse_and_validate(
    raw_sql: str,
    *,
    allowed_tables: Collection[str],
    ban_select_star: bool = True,
    table_columns: Mapping[str, Collection[str]] | None = None,
) -> ParsedQuery:
    """Parse `raw_sql` and run every check, or raise `QueryRejectedError`.

    `allowed_tables` holds Django `db_table` names, `table_columns` the columns of
    each: with them, a column that has a denied function's name can be read."""
    statements = _parse(raw_sql)
    if not statements:
        _reject(OutcomeReason.PARSE_ERROR, "Empty SQL input")
    if len(statements) > 1:
        _reject(
            OutcomeReason.MULTI_STATEMENT,
            f"Got {len(statements)} statements; only one is allowed",
        )
    root = _unwrap(statements[0].stmt)
    if not isinstance(root, pb.SelectStmt):
        _reject(
            OutcomeReason.NON_SELECT_ROOT,
            f"Root is {type(root).__name__}, not a SELECT-shaped query",
        )
    # Security reasons before ergonomic ones: the audit row names the real problem.
    # The database may have columns that Django does not declare: hence `None`.
    walk = _walk(root)
    walk.known = {
        relation_of(table): frozenset({*map(pg_name, names), None})
        for table, names in (table_columns or {}).items()
    }
    _check_shape(walk)
    referenced = _check_tables(walk, allowed_tables)
    calls = list(_calls_as_fields(walk))
    _check_functions(walk, calls)
    if ban_select_star:
        _check_whole_rows(walk, calls)
    return ParsedQuery(root, _statement_text(raw_sql, statements[0]), referenced)


def render_checked(parsed: ParsedQuery, limit: int) -> str:
    """The SQL to run: the checked text itself, as a subquery with our LIMIT.

    Read back, it must be exactly the wrapper around the checked tree."""
    sql = _WRAPPER.format(parsed.normalized_sql, limit)
    statements = _parse(sql)
    (expected,) = _parse(_WRAPPER.format("SELECT 1", limit))
    found, blank = _wrapped(statements[0]), _wrapped(expected)
    same = len(statements) == 1 and _same_tree(_unwrap(found.subquery), parsed.ast)
    found.ClearField("subquery")
    blank.ClearField("subquery")
    if not same or not _same_tree(statements[0], expected):
        _reject(OutcomeReason.PARSE_ERROR, "SQL cannot be wrapped safely")
    return sql


def extract_limit(root: Message) -> int | None:
    """The query's own `LIMIT n` / `FETCH FIRST n`, or `None` if not a number."""
    limit = _unwrap(root.limit_count)
    if isinstance(limit, pb.A_Const):
        if limit.HasField("ival") and limit.ival.ival >= 0:
            return int(limit.ival.ival)
        if limit.fval.fval.isdecimal():  # beyond 32 bits, so beyond any cap
            return 2**31
    return None


def pg_name(name: str) -> str:
    """`name` as PostgreSQL cuts it: at 63 bytes, never inside a character."""
    return name.encode()[:63].decode(errors="ignore")


def relation_of(db_table: str) -> Relation:
    """The schema and name of a `db_table`, which may be `schema"."name`."""
    schema, dot, name = db_table.strip('"').partition('"."')
    return (pg_name(schema), pg_name(name)) if dot else ("public", pg_name(schema))


def _reject(reason: OutcomeReason, detail: str) -> NoReturn:
    raise QueryRejectedError(reason, detail)


def _parse(sql: str) -> list[Message]:
    if "\0" in sql:  # libpg_query would stop reading here
        _reject(OutcomeReason.PARSE_ERROR, "SQL contains a NUL character")
    try:
        return list(postgast.parse(sql).stmts)
    except Exception as exc:  # a syntax error, too deep, not UTF-8, ...
        raise QueryRejectedError(OutcomeReason.PARSE_ERROR, str(exc)) from exc


def _statement_text(raw_sql: str, statement: Message) -> str:
    raw = raw_sql.encode()[statement.stmt_location :]  # offsets are in bytes
    return (raw[: statement.stmt_len] if statement.stmt_len else raw).decode()


def _wrapped(statement: Message) -> Message:
    return statement.stmt.select_stmt.from_clause[0].range_subselect


def _same_tree(left: Any, right: Any) -> bool:
    """Equal but for text positions. A loop: a deep tree would overflow `==`."""
    todo = [(left, right)]
    while todo:
        a, b = todo.pop()
        if not isinstance(a, Message) or not isinstance(b, Message):
            if a != b:
                return False
            continue
        a_fields, b_fields = (
            {f.name: v for f, v in m.ListFields() if f.name not in _POSITION_FIELDS}
            for m in (a, b)
        )
        if a.DESCRIPTOR != b.DESCRIPTOR or a_fields.keys() != b_fields.keys():
            return False
        for name, x in a_fields.items():
            y = b_fields[name]
            if isinstance(x, MutableSequence):
                if len(x) != len(y):
                    return False
                todo.extend(zip(x, y, strict=True))
            else:
                todo.append((x, y))
    return True


def _unwrap(node: Message) -> Message | None:
    """The message inside libpg_query's `Node` wrapper."""
    while isinstance(node, pb.Node):
        kind = node.WhichOneof("node")
        if kind is None:
            return None
        node = getattr(node, kind)
    return node


def _children(node: Message) -> Iterator[tuple[str, Message]]:
    for descriptor, value in node.ListFields():
        if descriptor.message_type is not None:
            for item in (value,) if isinstance(value, Message) else value:
                child = _unwrap(item)
                if child is not None:
                    yield descriptor.name, child


def _names(parts: Iterable[Message]) -> list[str | None]:
    """The parts of a dotted name; `None` for `*` and for a subscript."""
    return [p.string.sval if p.HasField("string") else None for p in parts]


@dataclass(eq=False)
class _Scope:
    """A SELECT around a node, and the one around that."""

    select: Message
    outer: "_Scope | None"
    # Filled on first use, by `_read_from`.
    rows: "_Rows | None" = None


@dataclass
class _Walk:
    nodes: list[Message] = field(default_factory=list)
    # Each table reference, with the CTE it names.
    tables: list[tuple[Message, Message | None]] = field(default_factory=list)
    projected: list[Message] = field(default_factory=list)
    fields: list[tuple[Message, _Scope | None]] = field(default_factory=list)
    known: dict[Relation, Columns] = field(default_factory=dict)
    cte_at: dict[int, Message] = field(default_factory=dict)
    cte_columns: dict[int, Columns] = field(default_factory=dict)

    def of(self, kind: Any) -> list[Any]:
        return [n for n in self.nodes if isinstance(n, kind)]


def _walk(root: Message) -> _Walk:
    """Visit every node, with the CTEs and the SELECTs it sees.

    A CTE sees the ones before it and the SELECTs around its WITH; the SELECT the
    WITH belongs to sees all of its CTEs."""
    walk = _Walk()
    todo: list[tuple[Message, Ctes, _Scope | None, bool]] = [(root, None, None, False)]
    while todo:
        node, ctes, scope, in_projection = todo.pop()
        walk.nodes.append(node)
        if isinstance(node, pb.ColumnRef | pb.A_Indirection):
            walk.fields.append((node, scope))
            if in_projection and isinstance(node, pb.ColumnRef):
                walk.projected.append(node)
        elif isinstance(node, pb.RangeVar):
            cte = None if node.schemaname else _find_cte(node.relname, ctes)
            walk.tables.append((node, cte))
            if cte is not None:
                walk.cte_at[node.location] = cte
        select = isinstance(node, pb.SelectStmt)
        if select:
            own = [item.common_table_expr for item in node.with_clause.ctes]
            names = {cte.ctename: (i, cte) for i, cte in enumerate(own)}
            for i, cte in names.values():
                todo.append((cte, (names, i, ctes), scope, in_projection))
            ctes = (names, len(own), ctes) if own else ctes
            scope = _Scope(node, scope)
        for member, child in _children(node):
            if not select or member != "with_clause":
                projected = in_projection or (select and member == "target_list")
                todo.append((child, ctes, scope, projected))
    return walk


def _find_cte(name: str, ctes: Ctes) -> Message | None:
    while ctes is not None:
        names, visible, ctes = ctes
        position, cte = names.get(name, (visible, None))
        if position < visible:
            return cte
    return None


def _check_shape(walk: _Walk) -> None:
    for cte in walk.of(pb.CommonTableExpr):
        if not isinstance(_unwrap(cte.ctequery), pb.SelectStmt):
            _reject(
                OutcomeReason.WRITEABLE_CTE,
                f"CTE '{cte.ctename}': INSERT/UPDATE/DELETE inside WITH is not allowed",
            )
    unsupported = OutcomeReason.DISALLOWED_CONSTRUCT
    selects = walk.of(pb.SelectStmt)
    if any(s.with_clause.recursive for s in selects):
        _reject(unsupported, "WITH RECURSIVE is not supported on the MCP surface")
    if any(s.HasField("into_clause") for s in selects):
        _reject(
            OutcomeReason.SELECT_INTO, "SELECT INTO writes a new table: not allowed"
        )
    if any(s.HasField("limit_offset") for s in selects):
        _reject(
            unsupported,
            "OFFSET is not supported. Use keyset pagination "
            "(WHERE id > <last_seen_id> ORDER BY id LIMIT N) instead.",
        )
    if any(s.limit_option == pb.LIMIT_OPTION_WITH_TIES for s in selects):
        _reject(unsupported, "FETCH ... WITH TIES is not supported. Use LIMIT N.")
    if any(s.locking_clause for s in selects):
        _reject(unsupported, "Locking reads (FOR UPDATE / FOR SHARE) are not supported")


def _check_tables(walk: _Walk, allowed_tables: Collection[str]) -> set[str]:
    if walk.of(pb.RangeFunction) or walk.of(pb.RangeTableFunc) or walk.of(pb.JsonTable):
        _reject(
            OutcomeReason.DISALLOWED_CONSTRUCT,
            "Table-valued functions in FROM are not supported on the MCP surface",
        )
    allowed = {relation_of(table): table for table in allowed_tables}
    referenced = set()
    for table, cte in walk.tables:
        schema, name = table.schemaname, table.relname
        if schema in SYSTEM_SCHEMAS or schema.startswith("pg_"):
            _reject(OutcomeReason.SYSTEM_SCHEMA, f"Schema '{schema}' is off limits")
        if not schema and name.startswith("pg_"):
            _reject(OutcomeReason.SYSTEM_SCHEMA, f"Table '{name}' is in pg_*")
        if cte is not None:
            continue
        db_table = allowed.get((schema or "public", name))
        if db_table is None:
            full_name = f"{schema}.{name}" if schema else name
            _reject(
                OutcomeReason.DISALLOWED_TABLE,
                f"Table '{full_name}' is not on the MCP whitelist",
            )
        referenced.add(db_table)
    return referenced


def _check_functions(walk: _Walk, calls: list[tuple[str, str]]) -> None:
    for call in walk.of(pb.FuncCall):
        _check_function_name(_names(call.funcname)[-1] or "")
    for keyword in walk.of(pb.SQLValueFunction):  # current_user, current_date, ...
        op = pb.SQLValueFunctionOp.Name(keyword.op)
        _check_function_name(op.removeprefix("SVFOP_").lower())
    for _, name in calls:
        # Every `has_*` takes two arguments or more.
        if name not in NOT_CALLABLE_AS_FIELD and not name.startswith("has_"):
            _check_function_name(name)


def _check_function_name(name: str) -> None:
    if name in DENIED_SRF_FUNCTIONS:
        _reject(
            OutcomeReason.DISALLOWED_CONSTRUCT,
            f"Set-returning function '{name}' is not supported on the MCP surface",
        )
    if (
        name in DENIED_FUNCTIONS_EXACT
        or name.startswith(DENIED_FUNCTIONS_PREFIX)
        or _CROSSTAB.fullmatch(name)
    ):
        _reject(OutcomeReason.DISALLOWED_FUNCTION, f"Function '{name}' is denied")


def _check_whole_rows(walk: _Walk, calls: list[tuple[str, str]]) -> None:
    star = OutcomeReason.SELECT_STAR
    counted = {  # `count(t.*)` returns a number
        arg.column_ref.location
        for call in walk.of(pb.FuncCall)
        if _names(call.funcname)[-1] == "count"
        for arg in call.args
        if arg.HasField("column_ref")
    }
    stars = [r for r in walk.of(pb.ColumnRef) if r.location not in counted]
    if any(r.fields[-1].HasField("a_star") for r in stars) or any(
        i.indirection[-1].HasField("a_star") for i in walk.of(pb.A_Indirection)
    ):
        _reject(star, "SELECT * is rejected; enumerate columns explicitly")
    for row, name in calls:
        if name in WHOLE_ROW_FUNCTIONS:
            _reject(star, f"'{row}.{name}' calls a function on the whole row")
    aliases = {
        t.alias.aliasname if t.HasField("alias") else t.relname for t, _ in walk.tables
    }
    for ref in walk.projected:
        names = _names(ref.fields)
        if len(names) == 1 and names[0] in aliases:
            _reject(star, f"'{names[0]}' returns the whole row; name its columns")


# PostgreSQL reads `x.name` and `(x).name` as the call `name(x)` when `x` has no
# column `name`. The rest finds those; any doubt counts as a call.


def _calls_as_fields(walk: _Walk) -> Iterator[tuple[str, str]]:
    """Each `x.name` that may be a call, as `(x, name)`."""
    for node, scope in walk.fields:
        if isinstance(node, pb.ColumnRef):
            *schema, row, name = [None, *_names(node.fields)]
            if row and name:
                key = (schema[-1], row) if schema and schema[-1] else row
                if name not in _columns_of(key, scope, walk):
                    yield row, name
            continue
        for index, name in enumerate(_names(node.indirection)):
            if name and (index or name not in _row_columns(node, scope, walk)):
                yield "(...)", name


def _row_columns(node: Any, scope: _Scope | None, walk: _Walk) -> Columns:
    """The columns of `s` in `(s).name`, if `s` is a row and not a column."""
    names = _names(node.arg.column_ref.fields)
    if len(names) != 1 or names[0] is None:
        return UNKNOWN
    outer = scope
    while outer is not None:  # any column named `s`, even further out, comes first
        if not _read_from(outer, walk)[1].isdisjoint({names[0], None}):
            return UNKNOWN
        outer = outer.outer
    return _columns_of(names[0], scope, walk)


def _columns_of(row: str | Relation, scope: _Scope | None, walk: _Walk) -> Columns:
    """The columns of the nearest FROM item called `row` or `(schema, row)`."""
    while scope is not None:
        rows, _ = _read_from(scope, walk)
        if row in rows:
            return rows[row]
        scope = scope.outer
    return UNKNOWN


def _read_from(scope: _Scope, walk: _Walk) -> _Rows:
    if scope.rows is not None:
        return scope.rows
    rows, everything = scope.rows = {}, set()
    todo: list[Any] = [_unwrap(item) for item in scope.select.from_clause]
    while todo:
        item = todo.pop()
        if isinstance(item, pb.RangeTableSample):
            todo.append(_unwrap(item.relation))
            continue
        name, columns = item.alias.aliasname, _item_columns(item, walk)
        if isinstance(item, pb.JoinExpr) and not name:
            todo += [_unwrap(item.larg), _unwrap(item.rarg)]
            name = item.join_using_alias.aliasname
            columns = columns if name else frozenset()
        elif isinstance(item, pb.RangeVar) and not name:
            name = item.relname
            if item.location not in walk.cte_at:
                rows.setdefault((item.schemaname or "public", name), columns)
        rows.setdefault(name, columns)
        everything |= columns
    return scope.rows


def _item_columns(item: Any, walk: _Walk) -> Columns:
    if item.alias.colnames:  # may rename only the first columns
        return frozenset({*_names(item.alias.colnames), None})
    if isinstance(item, pb.RangeSubselect):
        return _output_columns(item.subquery.select_stmt)
    if not isinstance(item, pb.RangeVar):
        return UNKNOWN
    cte: Any = walk.cte_at.get(item.location)
    if cte is None:
        relation = (item.schemaname or "public", item.relname)
        return walk.known.get(relation, UNKNOWN)
    if cte.location not in walk.cte_columns:
        columns = _output_columns(cte.ctequery.select_stmt)
        if cte.aliascolnames:
            columns = frozenset({*_names(cte.aliascolnames), None})
        walk.cte_columns[cte.location] = columns
    return walk.cte_columns[cte.location]


def _output_columns(query: Any) -> Columns:
    while query.op != pb.SETOP_NONE:
        query = query.larg
    if query.values_lists:
        width = len(query.values_lists[0].list.items)
        return frozenset(f"column{i + 1}" for i in range(width))
    return frozenset(
        item.res_target.name or _output_name(item.res_target.val)
        for item in query.target_list
    )


def _output_name(value: Any) -> str | None:
    """The name of an unnamed column; `None` for a star, and unless certain."""
    value = _unwrap(value)
    while isinstance(value, pb.TypeCast | pb.SubLink):
        cast = isinstance(value, pb.TypeCast)
        if not cast:  # named like the first column of the subquery
            query = value.subselect.select_stmt
            if value.sub_link_type != pb.EXPR_SUBLINK or len(query.target_list) != 1:
                return None
            if name := query.target_list[0].res_target.name:
                return str(name)
        value = _unwrap(value.arg if cast else query.target_list[0].res_target.val)
        if cast and not isinstance(value, pb.ColumnRef | pb.FuncCall | pb.TypeCast):
            return None  # named after the type
    if isinstance(value, pb.ColumnRef):
        return _names(value.fields)[-1]
    if isinstance(value, pb.FuncCall):
        return _names(value.funcname)[-1]
    return None
