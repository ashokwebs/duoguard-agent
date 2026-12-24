"""
SQL query rewriting for DuoGuard (CWE-89, Python DB-API drivers).

Turns ``cur.execute(f"... WHERE id = '{x}'")`` into the same query with a
placeholder and the value passed as a parameter. The query text is read with SQL
quoting rules, and a value is only moved where the database accepts a bound value.

Table names, column names, keywords and lists cannot be bound, so queries that
insert them are not rewritten. ``CannotRewrite`` then says why.
"""

import ast
import re
from typing import List, NamedTuple, Optional, Tuple

from duoguard.source_edit import (
    CannotRewrite, Context, Edit, Hole, Part, Rewrite, UnreadableText, assigned_values,
    dotted_name, indent_of, only_assignment, render, same_when_repeated,
    span, text_parts,
)


class Driver(NamedTuple):
    placeholder: str
    double_quoted_text: bool = False  # "abc" can be a text value, not only a name
    backslash_escapes: bool = False


DRIVERS = {
    "sqlite3": Driver("?", double_quoted_text=True),
    "aiosqlite": Driver("?", double_quoted_text=True),
    "pyodbc": Driver("?"),
    "duckdb": Driver("?"),
    "psycopg2": Driver("%s"),
    "psycopg": Driver("%s"),
    "pymssql": Driver("%s"),
    "pymysql": Driver("%s", double_quoted_text=True, backslash_escapes=True),
    "MySQLdb": Driver("%s", double_quoted_text=True, backslash_escapes=True),
    "mysql.connector": Driver("%s", double_quoted_text=True, backslash_escapes=True),
    "django.db": Driver("%s", backslash_escapes=True),
}
# Their execute() takes other placeholders or other arguments.
OTHER_DATABASES = {
    "sqlalchemy", "flask_sqlalchemy", "asyncpg", "oracledb", "cx_Oracle", "databases", "peewee",
    "clickhouse_driver", "cassandra", "snowflake", "MySQLdb.converters", "aiomysql", "aiopg",
}

STATEMENTS = {"SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE", "WITH"}
COMPARISONS = {"=", "==", "<>", "!=", "<", ">", "<=", ">=", "LIKE", "ILIKE"}
ENDS_VALUE = {
    None, ")", ",", ";", "::", "AND", "OR", "ORDER", "GROUP", "LIMIT", "OFFSET", "RETURNING", "WHERE",
    "HAVING", "COLLATE", "ESCAPE", "UNION", "EXCEPT", "INTERSECT", "FOR", "FROM", "THEN", "ON",
}
NOT_A_COLUMN = {"WHERE", "AND", "OR", "NOT", "ON", "HAVING", "WHEN", "SELECT", "BY", "SET", "CASE"}
TEXT_FUNCTIONS = {"LOWER", "UPPER", "TRIM"}

SUMMARY = "The values are now passed as bind parameters, so the database never reads them as SQL."

TOKEN = re.compile(
    r"(?P<space>\s+)|(?P<word>[^\W\d][\w$]*)|(?P<number>\d[\w.]*)|(?P<comment>--|/\*)"
    r"|(?P<op>::|[<>=!~|&#@*/+^-]+|.)", re.S)


class Token(NamedTuple):
    kind: str  # space, word, number, op, text, name, hole, param
    text: str = ""  # SQL source, without inserted values
    parts: Tuple[Part, ...] = ()  # content of text, name and hole tokens
    glued: bool = False  # an inserted value touches a name, number or other value

    @property
    def has_value(self) -> bool:
        return any(isinstance(p, Hole) for p in self.parts)

    @property
    def key(self) -> str:
        return self.text.upper() if self.kind in ("word", "op") else self.kind


def _unclear(detail: str) -> CannotRewrite:
    return CannotRewrite(
        detail,
        "write the query as one fixed text with placeholders and pass the values separately, for "
        "example cursor.execute(\"... WHERE id = ?\", (value,)). sqlite3 and pyodbc use ?, "
        "psycopg2 and the MySQL drivers use %s",
    )


def _not_a_value() -> CannotRewrite:
    return CannotRewrite(
        "an inserted value is, or may be, a table name, a column name or another piece of SQL, "
        "and only values can be passed as parameters",
        "choose the name from a fixed set in the code, for example "
        "{\"name\": \"name\", \"date\": \"created_at\"}[sort], and pass only the values as parameters",
    )


def _value_list() -> CannotRewrite:
    return CannotRewrite(
        "IN (...) needs one placeholder for each value, and the number of values is not known here",
        "build the placeholders from the number of values, for example "
        "\", \".join(\"?\" for _ in values), and pass the values as parameters",
    )


# --------------------------------------------------------------------------
# Query text -> tokens
# --------------------------------------------------------------------------

def _tokens(parts: List[Part], driver: Driver, has_params: bool) -> List[Token]:
    tokens: List[Token] = []
    quote = ""
    content: List[Part] = []

    for part in _merge(parts):
        if isinstance(part, Hole):
            if quote:
                content.append(part)
            else:
                tokens.append(Token("hole", parts=(part,)))
            continue
        i = 0
        while i < len(part):
            char = part[i]
            if quote:
                if char == quote and part[i + 1:i + 2] == quote:
                    content.append(char)
                    i += 2
                    continue
                if char == quote:
                    is_text = quote == "'" or (quote == '"' and driver.double_quoted_text)
                    raw = "".join(p.replace(quote, quote * 2) for p in content if isinstance(p, str))
                    tokens.append(Token(
                        "text" if is_text else "name", quote + raw + quote, tuple(_merge(content))))
                    quote, content = "", []
                elif char == "\\" and driver.backslash_escapes:
                    raise _unclear("the query has a backslash inside a quoted text")
                elif driver.placeholder == "%s" and has_params and char == "%":
                    if part[i + 1:i + 2] != "%":
                        raise _unclear("the query has a placeholder inside a quoted text")
                    content.append("%")
                    i += 1
                else:
                    content.append(char)
                i += 1
                continue
            if char in "'\"`":
                quote = char
                i += 1
                continue
            if driver.placeholder == "?" and char == "?":
                tokens.append(Token("param", "?"))
                i += 1
                continue
            if driver.placeholder == "%s" and has_params and char == "%":
                following = part[i + 1:i + 2]
                if following not in ("s", "%"):
                    raise _unclear("the query uses named placeholders")
                tokens.append(Token("param", "%s") if following == "s" else Token("op", "%"))
                i += 2
                continue
            if char == ":" and re.match(r":[A-Za-z_]", part[i:]) and part[i - 1:i] != ":":
                raise _unclear("the query uses named placeholders")
            match = TOKEN.match(part, i)
            if match.lastgroup == "comment":
                raise _unclear("the query contains an SQL comment")
            tokens.append(Token(match.lastgroup, match.group()))
            i = match.end()
    if quote:
        raise _unclear("the quotes in the query are not closed")
    return _mark_glued(tokens)


def _merge(parts) -> List[Part]:
    merged: List[Part] = []
    for part in parts:
        if isinstance(part, str) and merged and isinstance(merged[-1], str):
            merged[-1] += part
        elif part != "":
            merged.append(part)
    return merged


def _mark_glued(tokens: List[Token]) -> List[Token]:
    def touches(index: int) -> bool:
        if not 0 <= index < len(tokens):
            return False
        token = tokens[index]
        return token.kind not in ("space", "op") or token.text == "."

    return [
        t._replace(glued=t.has_value and (touches(i - 1) or touches(i + 1)))
        for i, t in enumerate(tokens)
    ]


# --------------------------------------------------------------------------
# Where a value may be bound
# --------------------------------------------------------------------------

def _check_position(tokens: List[Token], index: int) -> str:
    """Returns "value" or "limit". Raises if a parameter is not certainly allowed here."""
    token = tokens[index]
    if token.glued or token.kind == "name":
        raise _not_a_value()

    def key(i: int) -> Optional[str]:
        return tokens[i].key if 0 <= i < len(tokens) else None

    before, after = key(index - 1), key(index + 1)
    if after not in ENDS_VALUE:
        raise _not_a_value()
    if before == "IN":
        raise _value_list()
    if before in COMPARISONS:
        column = index - 2 - (key(index - 2) == "NOT")
        if column >= 0 and (
            tokens[column].kind == "name" or key(column) == ")"
            or (tokens[column].text.startswith('"') and not tokens[column].has_value)
            or (tokens[column].kind == "word" and key(column) not in NOT_A_COLUMN)
        ):
            return "value"
        raise _not_a_value()
    if before == "BETWEEN" or (before == "AND" and key(index - 3) == "BETWEEN"):
        return "value"
    if before in ("LIMIT", "OFFSET") or (before == "," and key(index - 3) == "LIMIT"):
        return "limit"
    if before in ("(", ","):
        kind, is_only_item = _enclosing_list(tokens, index)
        if kind == "VALUES":
            return "value"
        if kind == "IN":
            if is_only_item and token.kind == "hole":
                raise _value_list()
            return "value"
        if kind in TEXT_FUNCTIONS and is_only_item and token.kind == "text":
            return "value"
    raise _not_a_value()


def _enclosing_list(tokens: List[Token], index: int) -> Tuple[str, bool]:
    """The word in front of the bracket around tokens[index], and if it is the only item."""
    stack: List[str] = []
    closed = ""
    for i in range(index):
        if tokens[i].key == "(":
            before = tokens[i - 1].key if i else ""
            stack.append("VALUES" if before == "," and closed == "VALUES" else before)
        elif tokens[i].key == ")" and stack:
            closed = stack.pop()
    alone = tokens[index - 1].key == "(" and index + 1 < len(tokens) and tokens[index + 1].key == ")"
    return (stack[-1] if stack else ""), alone


# --------------------------------------------------------------------------
# Inserted value -> parameter
# --------------------------------------------------------------------------

def _is_sql_text(value: ast.expr) -> bool:
    """True for text written or put together in the code, which is SQL if it is not in quotes."""
    if isinstance(value, ast.Constant):
        return isinstance(value.value, str) and not re.fullmatch(r"\s*-?\d+(\.\d+)?\s*", value.value)
    if isinstance(value, ast.IfExp):
        return _is_sql_text(value.body) or _is_sql_text(value.orelse)
    if isinstance(value, ast.BoolOp):
        return any(_is_sql_text(v) for v in value.values)
    if isinstance(value, ast.BinOp):
        return _is_sql_text(value.left) or _is_sql_text(value.right)
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute):
        return value.func.attr in ("join", "format")
    return isinstance(value, ast.JoinedStr)


def _is_escaped(value: ast.expr) -> bool:
    for node in ast.walk(value):
        if isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else dotted_name(node.func)
            if re.search(r"escape|quote|adapt|mogrify", name, re.I):
                return True
            if name in ("replace", "translate", "sub") and any(
                isinstance(a, ast.Constant) and isinstance(a.value, str) and re.search(r"['\"\\]", a.value)
                for a in node.args
            ):
                return True
    return False


def _formatted_int(hole: Hole) -> Optional[ast.expr]:
    """x if the hole is "%d" % x, which text_parts() returns as a small format of its own."""
    value = hole.value
    if (hole.is_str and isinstance(value, ast.BinOp) and isinstance(value.op, ast.Mod)
            and isinstance(value.left, ast.Constant) and value.left.value in ("%d", "%i")):
        return value.right.elts[0]
    return None


def _check_values(hole: Hole, quoted: bool, tree: ast.AST) -> None:
    values = [_formatted_int(hole) or hole.value]
    if isinstance(hole.value, ast.Name):
        values += assigned_values(tree, hole.value.id)
    if any(_is_escaped(v) for v in values):
        raise CannotRewrite(
            "a value is already escaped before it reaches the query",
            "pass the original value as a parameter. The driver escapes it, so doing it twice "
            "would change the value",
        )
    if not quoted and any(_is_sql_text(v) for v in values):
        raise _not_a_value()


def _spec(hole: Hole) -> str:
    return ast.unparse(hole.format_spec)[2:-1] if hole.format_spec else ""


def _is_str(value: ast.expr, ctx: Context) -> bool:
    if isinstance(value, ast.Name):
        return any(
            isinstance(n, ast.arg) and n.arg == value.id and n.annotation is not None
            and dotted_name(n.annotation) == "str"
            for scope in ctx.scopes(value)[:1] for n in ast.walk(getattr(scope, "args", ast.Pass()))
        ) and not assigned_values(ctx.tree, value.id)
    return isinstance(value, ast.JoinedStr) or (
        isinstance(value, ast.Call) and dotted_name(value.func) == "str")


def _parameter(token: Token, position: str, ctx: Context) -> str:
    """Python source of the value to bind."""
    quoted = token.kind == "text"
    for part in token.parts:
        if isinstance(part, Hole):
            _check_values(part, quoted, ctx.tree)

    if quoted:
        if len(token.parts) == 1 and token.parts[0].conversion == -1 and not _spec(token.parts[0]):
            hole = token.parts[0]
            source = ast.unparse(hole.value)
            return source if hole.is_str or _is_str(hole.value, ctx) else f"str({source})"
        try:
            return ast.unparse(ast.JoinedStr([
                ast.Constant(p) if isinstance(p, str)
                else ast.FormattedValue(p.value, p.conversion, p.format_spec) for p in token.parts
            ]))
        except ValueError:  # ast.unparse cannot nest these quotes before Python 3.12
            raise _unclear("an inserted value is too complex to move out of the query")

    hole = token.parts[0]
    value = _formatted_int(hole) or hole.value
    is_int = value is not hole.value or (_spec(hole) == "d" and hole.conversion == -1)
    is_formatted = (_spec(hole) or (hole.is_str and isinstance(value, ast.BinOp))) and not is_int
    if is_formatted or hole.conversion not in (-1, ord("r")):
        raise _unclear("a value is formatted while it is put into the query")
    if isinstance(value, ast.Call) and dotted_name(value.func) in ("str", "repr") and len(value.args) == 1:
        value = value.args[0]  # was only needed to build the text
    source = ast.unparse(value)
    if (is_int or position == "limit") and not (
            isinstance(value, ast.Call) and dotted_name(value.func) == "int"):
        return f"int({source})"
    return source


# --------------------------------------------------------------------------
# Call rewriting
# --------------------------------------------------------------------------

def _find_driver(tree: ast.AST) -> Driver:
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            modules |= {node.module} | {f"{node.module}.{a.name}" for a in node.names}
    prefixes = {".".join(m.split(".")[:n]) for m in modules for n in (1, 2)}
    found = {DRIVERS[m] for m in prefixes if m in DRIVERS}
    if len(found) != 1 or prefixes & OTHER_DATABASES:
        raise _unclear(
            "the file does not show which database driver runs this query, so the placeholder "
            "style (? or %s) is not known")
    return found.pop()


def _query_source(text: str, indent: str) -> str:
    if text.isprintable() and '"' not in text and "\\" not in text:
        return f'"{text}"'
    lines = text.split("\n")
    if (len(lines) > 1 and "".join(lines).isprintable() and '"""' not in text and "\\" not in text
            and not text.endswith('"') and all(l.startswith(indent) or not l.strip() for l in lines[1:])):
        return f'"""{text}"""'
    return repr(text)


def _rewrite_execute(call: ast.Call, ctx: Context, indent: str) -> Tuple[List[Edit], List[str]]:
    driver = _find_driver(ctx.tree)
    if call.keywords or not 1 <= len(call.args) <= 2 or any(isinstance(a, ast.Starred) for a in call.args):
        raise _unclear("the call takes arguments that DuoGuard cannot see")
    notes = []
    query = call.args[0]
    if isinstance(query, ast.Name):
        name = query.id
        assignment = only_assignment(ctx, query)
        if assignment is None:
            raise _unclear(f"'{name}' is not set exactly once right before this call, so the query is not certain")
        if not same_when_repeated(ctx, assignment):
            raise _unclear(f"a value in '{name}' may change between that line and this call")
        query = assignment.value
        notes.append(
            f"This call no longer uses '{name}'. Remove line {assignment.lineno} if nothing else needs it.")
    try:
        parts = text_parts(query)
    except UnreadableText as err:
        raise _unclear(f"the query {err}")
    if not any(isinstance(p, Hole) for p in parts):
        raise _unclear("no value is inserted into the query text here")

    old_params: List[ast.expr] = []
    if len(call.args) == 2:
        if (not isinstance(call.args[1], (ast.Tuple, ast.List))
                or any(isinstance(e, ast.Starred) for e in call.args[1].elts)):
            raise _unclear("the call already passes parameters, and DuoGuard cannot see how many")
        old_params = list(call.args[1].elts)

    tokens = _tokens(parts, driver, has_params=len(call.args) == 2)
    solid = [t for t in tokens if t.kind != "space"]
    while solid and solid[-1].key == ";":
        solid.pop()
    if any(t.key == ";" for t in solid):
        raise _unclear("the text holds more than one SQL statement")
    if solid[0].has_value:
        raise _not_a_value()
    if solid[0].key not in STATEMENTS:
        raise _unclear(f"a statement that starts with {solid[0].text} does not take parameters everywhere")
    if sum(t.kind == "param" for t in solid) != len(old_params):
        raise _unclear("the placeholders and the parameters of this call do not match one to one")

    text = ""
    params: List[str] = []
    position = -1
    loose_number = False
    for token in tokens:
        position += token.kind != "space"
        if token.has_value:
            where = _check_position(solid, position)
            params.append(_parameter(token, where, ctx))
            loose_number |= token.kind == "hole" and where == "value" and not params[-1].startswith("int(")
            text += driver.placeholder
        elif token.kind == "param":
            params.append(ast.unparse(old_params.pop(0)))
            text += driver.placeholder
        else:
            text += token.text.replace("%", "%%") if driver.placeholder == "%s" else token.text
    if loose_number:
        notes.append(
            "If a value without quotes in the old query is text and has to act as a number, convert it "
            "with int() first.")

    source = "(" + ", ".join(params) + ("," if len(params) == 1 else "") + ")"
    new_query = _query_source(text, indent)
    if len(call.args) == 2:
        return [Edit(*span(call.args[0]), new_query), Edit(*span(call.args[1]), source)], notes
    return [Edit(*span(call.args[0]), f"{new_query}, {source}")], notes


def rewrite_sql_call(source: str, line: int) -> Rewrite:
    """Rewrite the execute() call that starts on `line`. Raises CannotRewrite or SyntaxError."""
    tree = ast.parse(source)
    ctx = Context(tree)
    calls = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "execute"
        and n.lineno == line
    ]
    if len(calls) != 1:
        raise _unclear("there is not exactly one execute() call on this line")
    call = calls[0]
    if ctx.is_inside(call, ast.JoinedStr):
        raise _unclear("the call is written in a form DuoGuard cannot edit")
    edits, notes = _rewrite_execute(call, ctx, indent_of(source.split("\n")[line - 1]))
    replacement = render(source, line, call.end_lineno, edits, [])
    if replacement is None:
        raise _unclear("the call is laid out in a way DuoGuard cannot edit")
    return Rewrite(replacement, call.end_lineno, notes, SUMMARY)
