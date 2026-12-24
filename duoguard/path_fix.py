"""
Path rewriting for DuoGuard (CWE-22, Python).

``open("data/" + name)`` gets a check in front of it: the full path is resolved
and has to be inside the base folder. tarfile extraction gets ``filter="data"``,
which does the same check for each member.

The base folder has to be visible in the code. If it is not, the call is not
rewritten and ``CannotRewrite`` says how to do it by hand.
"""

import ast
from typing import Dict, List, Optional, Set, Tuple

from duoguard.source_edit import (
    CannotRewrite, Context, Edit, Hole, Rewrite, UnreadableText, dotted_name, indent_of,
    only_assignment, render, span, starts_statement, text_parts,
)

OPEN_FUNCTIONS = {"open", "io.open", "codecs.open", "gzip.open"}
RESOLVERS = {"os.path.realpath", "os.path.abspath"}
FOLDER_FUNCTIONS = RESOLVERS | {
    "os.path.join", "os.path.dirname", "os.path.normpath", "os.path.expanduser", "os.getcwd",
    "pathlib.Path", "pathlib.Path.cwd", "pathlib.Path.home",
}
FOLDER_METHODS = {"resolve", "absolute", "expanduser"}

SUMMARY = "The path is now resolved and must be inside the base folder. Any other path raises ValueError."
EXTRACT_SUMMARY = (
    "tarfile now refuses members that would be written outside the target folder (filter=\"data\"). "
    "This needs Python 3.12, or a 3.8 to 3.11 release with the security update. File owners and "
    "some permission bits are no longer restored."
)

BY_HAND = (
    "choose the folder the file has to be in, then check the full path before opening it: "
    "base = os.path.realpath(folder); path = os.path.realpath(os.path.join(base, name)); "
    "raise an error if os.path.commonpath([base, path]) != base"
)


def _refuse(reason: str) -> CannotRewrite:
    return CannotRewrite(reason, BY_HAND)


def _no_base() -> CannotRewrite:
    return _refuse("the code does not show which folder the file has to be in")


# --------------------------------------------------------------------------
# Finding the base folder
# --------------------------------------------------------------------------

def _is_fixed(node: ast.expr, ctx: Context, seen: Tuple[str, ...] = ()) -> bool:
    """True if the program itself decides this part of the path."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, ast.JoinedStr):
        return all(_is_fixed(v.value if isinstance(v, ast.FormattedValue) else v, ctx, seen)
                   for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
        return _is_fixed(node.left, ctx, seen) and _is_fixed(node.right, ctx, seen)
    if isinstance(node, ast.Name):
        return node.id == "__file__" or _is_fixed_name(node, ctx, seen)
    if isinstance(node, ast.Attribute):
        if node.attr in ("parent", "parents"):
            return _is_fixed(node.value, ctx, seen)
        return ctx.full_name(node) == "django.conf.settings." + node.attr
    if isinstance(node, ast.Subscript):
        if isinstance(node.value, ast.Attribute) and node.value.attr == "parents":
            return _is_fixed(node.value, ctx, seen)
        # app.config["UPLOAD_FOLDER"], os.environ["DATA_DIR"]
        return isinstance(node.slice, ast.Constant) and _is_settings(node.value, ctx)
    if isinstance(node, ast.Call):
        name = ctx.full_name(node.func)
        if name == "os.getenv" or (isinstance(node.func, ast.Attribute) and node.func.attr == "get"
                                   and _is_settings(node.func.value, ctx)):
            return bool(node.args) and all(isinstance(a, ast.Constant) for a in node.args)
        if node.keywords:
            return False
        if isinstance(node.func, ast.Attribute) and node.func.attr in FOLDER_METHODS and not node.args:
            return _is_fixed(node.func.value, ctx, seen)
        return name in FOLDER_FUNCTIONS and all(_is_fixed(a, ctx, seen) for a in node.args)
    return False


def _is_settings(node: ast.expr, ctx: Context) -> bool:
    return ctx.full_name(node) == "os.environ" or (
        isinstance(node, ast.Attribute) and node.attr == "config")


def _is_fixed_name(name: ast.Name, ctx: Context, seen: Tuple[str, ...]) -> bool:
    value = _value_of(name, ctx)
    return value is not None and name.id not in seen and _is_fixed(value, ctx, seen + (name.id,))


def _value_of(name: ast.Name, ctx: Context) -> Optional[ast.expr]:
    """The value of a name that is set once, in this function or at the top of the file."""
    scopes = ctx.scopes(name)
    if ctx.stores(scopes[0], name.id):
        assignment = only_assignment(ctx, name)
        return assignment.value if assignment else None
    if any(ctx.stores(s, name.id) for s in scopes[1:-1]):
        return None
    stores = [n for n in ast.walk(ctx.tree) if isinstance(n, ast.Name) and n.id == name.id
              and not isinstance(n.ctx, ast.Load) and ctx.scopes(n)[:1] == [ctx.tree]]
    changed = any(isinstance(n, ast.Global) and name.id in n.names for n in ast.walk(ctx.tree))
    if len(stores) != 1 or changed:
        return None
    statement = ctx.parents[stores[0]]
    if isinstance(statement, ast.Assign) and statement.targets == stores and statement in ctx.tree.body:
        return statement.value
    return None


def _split_path(path: ast.expr, ctx: Context) -> Tuple[str, List[ast.expr]]:
    """Python source of the base folder, and the parts of the path that the code does not fix."""
    if isinstance(path, ast.Call) and not path.keywords:
        name = ctx.full_name(path.func)
        if name in RESOLVERS or name in ("str", "os.fspath", "os.path.normpath"):
            if len(path.args) == 1:
                return _split_path(path.args[0], ctx)
        if name in ("os.path.join", "pathlib.Path"):
            fixed = 0
            while fixed < len(path.args) and _is_fixed(path.args[fixed], ctx):
                fixed += 1
            if name == "pathlib.Path" and len(path.args) == 1:
                return _split_path(path.args[0], ctx)
            if fixed == len(path.args) or not fixed:
                raise _no_base()
            base = path.args[0] if fixed == 1 else ast.Call(path.func, path.args[:fixed], [])
            return _folder(base, ctx), path.args[fixed:]
        if isinstance(path.func, ast.Attribute) and path.func.attr in FOLDER_METHODS and not path.args:
            return _split_path(path.func.value, ctx)
        if isinstance(path.func, ast.Attribute) and path.func.attr == "joinpath" and path.args:
            if _is_fixed(path.func.value, ctx):
                return _folder(path.func.value, ctx), path.args
    if isinstance(path, ast.BinOp) and isinstance(path.op, ast.Div):
        if _is_fixed(path.left, ctx):
            return _folder(path.left, ctx), [path.right]
        base, rest = _split_path(path.left, ctx)
        return base, rest + [path.right]
    return _split_text(path, ctx)


def _folder(node: ast.expr, ctx: Context) -> str:
    text = _known_text(node, ctx)
    if text is not None and not text.strip("/"):
        raise _refuse("the path starts at the top folder, so every file would be allowed")
    return ast.unparse(node)


def _known_text(node: ast.expr, ctx: Context) -> Optional[str]:
    if isinstance(node, ast.Name):
        value = _value_of(node, ctx)
        return None if value is None else _known_text(value, ctx)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _split_text(path: ast.expr, ctx: Context) -> Tuple[str, List[ast.expr]]:
    """For "data/" + name and f"{BASE}/{name}": the base ends at the last / before the value."""
    try:
        parts = text_parts(path)
    except UnreadableText:
        raise _no_base()
    prefix = []
    while parts and (isinstance(parts[0], str) or (
            parts[0].conversion == -1 and parts[0].format_spec is None and _is_fixed(parts[0].value, ctx))):
        prefix.append(parts.pop(0))
    if not parts:
        raise _no_base()
    if isinstance(prefix[-1] if prefix else None, Hole):
        # BASE + name: only a folder if BASE itself ends with /
        if not (_known_text(prefix[-1].value, ctx) or "").endswith("/"):
            raise _refuse("the folder and the file name are joined without a / that DuoGuard can see")
    else:
        text = prefix.pop() if prefix else ""
        folder, slash, _ = text.rpartition("/")
        if not slash:
            raise _no_base()
        if folder or not prefix:
            prefix.append(folder or "/")
    if len(prefix) == 1:
        node = ast.Constant(prefix[0]) if isinstance(prefix[0], str) else prefix[0].value
    else:
        node = ast.JoinedStr([
            ast.Constant(p) if isinstance(p, str) else ast.FormattedValue(p.value, -1, None)
            for p in prefix
        ])
    return _folder(node, ctx), [p.value for p in parts if isinstance(p, Hole)]


# --------------------------------------------------------------------------
# open()
# --------------------------------------------------------------------------

def _statement_of(call: ast.Call, ctx: Context) -> ast.stmt:
    """The statement around the call, if code in front of it runs just before the call."""
    node: ast.AST = call
    while not isinstance(node, ast.stmt):
        parent = ctx.parents[node]
        later = (
            isinstance(parent, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
                                ast.JoinedStr))
            or (isinstance(parent, ast.IfExp) and node is not parent.test)
            or (isinstance(parent, ast.BoolOp) and node is not parent.values[0])
        )
        if later:
            raise _refuse("the call only runs in some cases, so a check in front of it is not the same")
        node = parent
    if not isinstance(node, (ast.Expr, ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Return, ast.With,
                             ast.AsyncWith, ast.For, ast.AsyncFor, ast.If)):
        raise _refuse("a check cannot be put in front of this statement")
    return node


def _new_name(name: str, tree: ast.AST) -> str:
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    used |= {n.arg for n in ast.walk(tree) if isinstance(n, ast.arg)}
    candidate, number = name, 2
    while candidate in used:
        candidate, number = f"{name}_{number}", number + 1
    return candidate


def rewrite_open_call(source: str, line: int) -> Rewrite:
    """Put a path check in front of the open() on `line`. Raises CannotRewrite or SyntaxError."""
    tree = ast.parse(source)
    ctx = Context(tree)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno == line and n.args
             and ctx.full_name(n.func) in OPEN_FUNCTIONS]
    calls = [c for c in calls if not _is_fixed(c.args[0], ctx)]
    if not calls:
        raise _refuse("no built-in open() call with a path from outside was found on this line")
    if len(calls) > 1:
        raise _refuse("there is more than one open() call on this line")
    call = calls[0]
    path = call.args[0]
    if isinstance(path, ast.Starred):
        raise _no_base()

    built = path
    if isinstance(path, ast.Name):
        built = _value_of(path, ctx)
        if built is None or not ctx.stores(ctx.scopes(path)[0], path.id):
            raise _no_base()
    base, inserted = _split_path(built, ctx)

    statement = _statement_of(call, ctx)
    indent = len(indent_of(source.split("\n")[line - 1]).encode("utf-8"))
    # In `if name: open(...)` the check would run before the condition.
    if span(statement)[0] != (line, indent) or not starts_statement(tree, source, line):
        raise _refuse("a check cannot be put in front of this line")
    if any(isinstance(n, ast.NamedExpr) for n in ast.walk(statement)) or (
        isinstance(statement, (ast.With, ast.AsyncWith)) and
        {n.id for n in ast.walk(path) if isinstance(n, ast.Name)}
        & {n.id for i in statement.items if i.optional_vars for n in ast.walk(i.optional_vars)
           if isinstance(n, ast.Name)}
    ):
        raise _refuse("the path uses a value that is set in the same statement")

    base_name, path_name = _new_name("base_dir", tree), _new_name("safe_path", tree)
    before = [
        f"{base_name} = os.path.realpath({base})",
        f"{path_name} = os.path.realpath({ast.unparse(path)})",
        f"if os.path.commonpath([{base_name}, {path_name}]) != {base_name}:",
        '    raise ValueError("path is outside the allowed folder")',
    ]
    notes = ["Links inside the folder that point outside it are refused too."]
    if len(inserted) > 1:
        notes.append(
            "The path has several inserted parts, and each of them can still reach any place inside "
            "the base folder. Check them one by one if, for example, each user has a folder.")
    if ctx.needs_import(call, "os", BY_HAND):
        before.insert(0, "import os")
        notes.append("The import can be moved to the top of the file.")
    replacement = render(source, line, path.end_lineno, [Edit(*span(path), path_name)], before)
    if replacement is None:
        raise _refuse("the call is laid out in a way DuoGuard cannot edit")
    return Rewrite(replacement, path.end_lineno, notes, SUMMARY)


# --------------------------------------------------------------------------
# Archives
# --------------------------------------------------------------------------

def _archive_kind(node: ast.expr, ctx: Context) -> str:
    """"tarfile" or "zipfile" if the object certainly is one, else ""."""
    if isinstance(node, ast.Call):
        name = ctx.full_name(node.func)
        if name in ("tarfile.open", "tarfile.TarFile", "tarfile.TarFile.open"):
            return "tarfile"
        return "zipfile" if name == "zipfile.ZipFile" else ""
    if not isinstance(node, ast.Name):
        return ""
    stores = ctx.stores(ctx.scopes(node)[0], node.id)
    kinds: Set[str] = set()
    for store in stores:
        parent = ctx.parents[store]
        if isinstance(parent, ast.Assign) and store in parent.targets:
            kinds.add(_archive_kind(parent.value, ctx) if isinstance(parent.value, ast.Call) else "")
        elif isinstance(parent, ast.withitem):
            kinds.add(_archive_kind(parent.context_expr, ctx)
                      if isinstance(parent.context_expr, ast.Call) else "")
        else:
            return ""
    return kinds.pop() if len(kinds) == 1 else ""


def _extract_calls(ctx: Context) -> List[ast.Call]:
    return [n for n in ast.walk(ctx.tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr in ("extract", "extractall")]


def _filter_value(call: ast.Call) -> Optional[ast.expr]:
    return next((kw.value for kw in call.keywords if kw.arg == "filter"), None)


def safe_extract_lines(ctx: Context) -> Set[int]:
    """
    Lines where every extract() call checks member names already: tarfile with a
    safe filter, and zipfile, which always removes ".." and absolute paths.
    """
    safe: Dict[int, bool] = {}
    for call in _extract_calls(ctx):
        value = _filter_value(call)
        is_safe = _archive_kind(call.func.value, ctx) == "zipfile" or (
            isinstance(value, ast.Constant) and value.value in ("data", "tar"))
        line = call.func.end_lineno
        safe[line] = safe.get(line, True) and is_safe
    return {line for line, is_safe in safe.items() if is_safe}


def rewrite_extract_call(source: str, line: int) -> Rewrite:
    """Add filter="data" to the tarfile call on `line`. Raises CannotRewrite or SyntaxError."""
    tree = ast.parse(source)
    ctx = Context(tree)
    guidance = (
        "for tarfile, pass filter=\"data\". For other archives, resolve the target path of each "
        "member with os.path.realpath() and check that it is inside the target folder before writing it"
    )
    calls = [c for c in _extract_calls(ctx) if c.func.end_lineno == line]
    if len(calls) != 1 or calls[0].lineno != line or ctx.is_inside(calls[0], ast.JoinedStr):
        raise CannotRewrite("there is not exactly one extract call that starts on this line", guidance)
    call = calls[0]
    if _archive_kind(call.func.value, ctx) != "tarfile":
        raise CannotRewrite("the code does not show what kind of archive this is", guidance)
    if any(kw.arg in (None, "filter") for kw in call.keywords):
        raise CannotRewrite("the call already chooses its own filter, or hides its arguments", guidance)
    arguments = [*call.args, *(kw.value for kw in call.keywords)]
    if arguments:
        end = max(span(a)[1] for a in arguments)
        edit = Edit(end, end, ', filter="data"')
    else:
        end = span(call)[1]
        edit = Edit((end[0], end[1] - 1), (end[0], end[1] - 1), 'filter="data"')
    replacement = render(source, line, call.end_lineno, [edit], [])
    if replacement is None:
        raise CannotRewrite("the call is laid out in a way DuoGuard cannot edit", guidance)
    return Rewrite(replacement, call.end_lineno, [], EXTRACT_SUMMARY)


# --------------------------------------------------------------------------
# Recognising a path check in scanned code
# --------------------------------------------------------------------------

def _checked_name(test: ast.expr, ctx: Context) -> Optional[Tuple[str, str]]:
    """(path, base) for `commonpath([base, path]) != base` and `not path.is_relative_to(base)`."""
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotEq):
        call, base = test.left, test.comparators[0]
        if (isinstance(call, ast.Call) and ctx.full_name(call.func) == "os.path.commonpath"
                and len(call.args) == 1 and isinstance(call.args[0], (ast.List, ast.Tuple))
                and isinstance(base, ast.Name)):
            names = [getattr(e, "id", "") for e in call.args[0].elts]
            if len(names) == 2 and base.id in names and all(names):
                names.remove(base.id)
                return names[0], base.id
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        call = test.operand
        if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                and call.func.attr == "is_relative_to" and isinstance(call.func.value, ast.Name)
                and len(call.args) == 1 and isinstance(call.args[0], ast.Name)):
            return call.func.value.id, call.args[0].id
    return None


def _is_resolved(value: ast.expr, ctx: Context) -> bool:
    return isinstance(value, ast.Call) and (
        ctx.full_name(value.func) in RESOLVERS
        or (isinstance(value.func, ast.Attribute) and value.func.attr == "resolve"))


def checked_paths(ctx: Context) -> List[Tuple[str, str, int, int]]:
    """
    (path, base, first line, last line) where a resolved path is known to be inside
    a base folder, because the code leaves the block if it is not.
    """
    found = []
    for parent in ast.walk(ctx.tree):
        for field in ("body", "orelse", "finalbody"):
            block = getattr(parent, field, None)
            if not isinstance(block, list):
                continue
            for index, statement in enumerate(block):
                if not (isinstance(statement, ast.If) and not statement.orelse and isinstance(
                        statement.body[-1], (ast.Raise, ast.Return, ast.Continue, ast.Break))):
                    continue
                names = _checked_name(statement.test, ctx)
                if not names or not all(_last_value_is_resolved(n, block[:index], ctx) for n in names):
                    continue
                end = 0
                for later in block[index + 1:]:
                    if any(isinstance(n, ast.Name) and n.id in names and not isinstance(n.ctx, ast.Load)
                           for n in ast.walk(later)):
                        break
                    end = later.end_lineno
                if end:
                    found.append((*names, block[index + 1].lineno, end))
    return found


def _last_value_is_resolved(name: str, block: List[ast.stmt], ctx: Context) -> bool:
    for statement in reversed(block):
        stores = [n for n in ast.walk(statement)
                  if isinstance(n, ast.Name) and n.id == name and not isinstance(n.ctx, ast.Load)]
        if stores:
            return (isinstance(statement, ast.Assign) and statement.targets == stores
                    and _is_resolved(statement.value, ctx))
    return False
