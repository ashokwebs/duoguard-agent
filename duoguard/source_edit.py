"""
Shared parts of the Python fixes: reading text built from values, following
names back to imports, and editing the source without touching anything else.
"""

import ast
import re
import string
from dataclasses import dataclass, field
from typing import Callable, Dict, List, NamedTuple, Optional, Set, Tuple, Union

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


class CannotRewrite(Exception):
    """The call has no safe automatic rewrite."""

    def __init__(self, reason: str, guidance: str):
        super().__init__(reason)
        self.reason = reason
        self.guidance = guidance


class UnreadableText(Exception):
    """The text is built in a way that is not understood. The message has no subject."""


@dataclass
class Rewrite:
    replacement: str  # without the indentation of the first line
    end_line: int  # last original line covered by the replacement
    notes: List[str] = field(default_factory=list)
    summary: str = ""


class Hole(NamedTuple):
    """A Python value inserted into a text."""

    value: ast.expr
    is_str: bool = False
    conversion: int = -1
    format_spec: Optional[ast.expr] = None


Part = Union[str, Hole]


# --------------------------------------------------------------------------
# Python expression -> literal text and holes
# --------------------------------------------------------------------------

def dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        return f"{base}.{node.attr}" if base else ""
    return ""


def text_parts(node: ast.expr, is_value: Callable[[ast.expr], bool] = lambda n: True) -> List[Part]:
    """
    Split a text expression into literal text and inserted values. `is_value`
    decides if an operand of + that is not a literal can be one inserted value.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        parts: List[Part] = []
        for item in node.values:
            if isinstance(item, ast.FormattedValue):
                parts.append(Hole(item.value, False, item.conversion, item.format_spec))
            else:
                parts.extend(text_parts(item, is_value))
        return parts
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _operand_parts(node.left, is_value) + _operand_parts(node.right, is_value)
    if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod)
            and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)):
        return _percent_parts(node.left.value, node.right)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format" and isinstance(node.func.value, ast.Constant)
            and isinstance(node.func.value.value, str)):
        return _format_parts(node.func.value.value, node)
    raise UnreadableText("text is not written in this call, so its parts are unknown")


def _operand_parts(node: ast.expr, is_value: Callable[[ast.expr], bool]) -> List[Part]:
    try:
        return text_parts(node, is_value)
    except UnreadableText:
        if isinstance(node, ast.Constant) or not is_value(node):
            raise
        # Joined to a string with +, so it must be a string itself.
        return [Hole(node, is_str=True)]


def _percent_parts(template: str, right: ast.expr) -> List[Part]:
    pieces = re.split(r"(%(?:%|(?:0\d+)?(?:\.\d+)?[sdifxX]))", template)
    specs = [p for p in pieces[1::2] if p != "%%"]
    if any("%" in text for text in pieces[0::2]):
        raise UnreadableText("uses a % format that DuoGuard does not read")
    values = right.elts if isinstance(right, ast.Tuple) else [right]
    if len(specs) != len(values) or any(isinstance(v, ast.Starred) for v in values):
        raise UnreadableText("has a % format and values that do not match one to one")
    parts: List[Part] = []
    remaining = iter(values)
    for index, piece in enumerate(pieces):
        if index % 2 == 0:
            parts.append(piece)
        elif piece == "%%":
            parts.append("%")
        elif piece == "%s":
            parts.append(Hole(next(remaining)))
        else:
            value = ast.Tuple(elts=[next(remaining)], ctx=ast.Load())
            parts.append(Hole(ast.BinOp(ast.Constant(piece), ast.Mod(), value), is_str=True))
    return parts


def _format_parts(template: str, call: ast.Call) -> List[Part]:
    unclear = UnreadableText("uses a .format() call that DuoGuard does not read")
    by_name = {kw.arg: kw.value for kw in call.keywords}
    if None in by_name or any(isinstance(a, ast.Starred) for a in call.args):
        raise unclear
    parts: List[Part] = []
    auto = 0
    try:
        fields = list(string.Formatter().parse(template))
    except ValueError:
        raise unclear
    for text, name, spec, conversion in fields:
        parts.append(text)
        if name is None:
            continue
        if name == "":
            name, auto = str(auto), auto + 1
        if name.isdigit() and int(name) < len(call.args):
            value = call.args[int(name)]
        elif name in by_name:
            value = by_name[name]
        else:
            raise unclear
        if "{" in (spec or ""):
            raise unclear
        spec_node = ast.JoinedStr([ast.Constant(spec)]) if spec else None
        parts.append(Hole(value, False, ord(conversion) if conversion else -1, spec_node))
    return parts


def assigned_values(tree: ast.AST, name: str) -> List[ast.expr]:
    values: List[ast.expr] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                values.append(node.value)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            if isinstance(node.target, ast.Name) and node.target.id == name and node.value:
                values.append(node.value)
        elif isinstance(node, ast.arguments):
            positional = node.posonlyargs + node.args
            pairs = list(zip(reversed(positional), reversed(node.defaults)))
            pairs += [(a, d) for a, d in zip(node.kwonlyargs, node.kw_defaults) if d]
            values.extend(d for a, d in pairs if a.arg == name)
    return values


# --------------------------------------------------------------------------
# Names, scopes and imports
# --------------------------------------------------------------------------

class Context:
    """A parsed file, with the scope and the imports behind each name."""

    def __init__(self, tree: ast.Module):
        self.tree = tree
        self.parents: Dict[ast.AST, ast.AST] = {
            child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
        }
        self._globals: Dict[ast.AST, Set[str]] = {}
        self._bindings: Dict[Tuple[ast.AST, str], Set[Optional[str]]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Global):
                self._globals.setdefault(self._naming_scope(node), set()).update(node.names)
        for node in ast.walk(tree):
            self._bind(node)

    def scopes(self, node: ast.AST) -> List[ast.AST]:
        """Enclosing functions, innermost first, then the module."""
        found = []
        while node in self.parents:
            node = self.parents[node]
            if isinstance(node, (*FUNCTIONS, ast.Module)):
                found.append(node)
        return found

    def _bind(self, node: ast.AST) -> None:
        """Record what `node` binds: an imported name, or None for anything else."""
        names: Dict[str, Optional[str]] = {}
        if isinstance(node, ast.Import):
            names = {a.asname or a.name.split(".")[0]: a.name if a.asname else a.name.split(".")[0]
                     for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            names = {a.asname or a.name: f"{module}.{a.name}" for a in node.names}
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            parent = self.parents.get(node)
            if (isinstance(parent, ast.Assign) and isinstance(parent.value, ast.Constant)
                    and parent.value.value is None):
                return  # `except ImportError: module = None`
            names = {node.id: None}
        elif isinstance(node, ast.arg):
            names = {node.arg: None}
        elif isinstance(node, (*FUNCTIONS, ast.ClassDef)):
            names = {node.name: None}
        for name, target in names.items():
            scope = self._naming_scope(node)
            if name in self._globals.get(scope, ()):
                scope = self.tree
            self._bindings.setdefault((scope, name), set()).add(target)

    def _naming_scope(self, node: ast.AST) -> ast.AST:
        while node in self.parents:
            node = self.parents[node]
            if isinstance(node, (*FUNCTIONS, ast.ClassDef, ast.Lambda)):
                break
        return node

    def binding(self, name: str, node: ast.AST) -> Optional[Set[Optional[str]]]:
        """What the name can stand for at `node`, or None if this file does not bind it."""
        scope = node
        first = True
        while scope in self.parents:
            scope = self.parents[scope]
            if not isinstance(scope, (*FUNCTIONS, ast.ClassDef, ast.Lambda, ast.Module)):
                continue
            visible = first or not isinstance(scope, ast.ClassDef)  # methods skip class names
            if visible and (scope, name) in self._bindings:
                return self._bindings[scope, name]
            first = False
        return None

    def is_inside(self, node: ast.AST, kinds) -> bool:
        while node in self.parents:
            node = self.parents[node]
            if isinstance(node, kinds):
                return True
        return False

    def stores(self, scope: ast.AST, name: str) -> List[ast.AST]:
        """Everything in `scope` that sets `name`."""
        return [
            n for n in ast.walk(scope)
            if ((isinstance(n, ast.Name) and n.id == name and not isinstance(n.ctx, ast.Load))
                or (isinstance(n, ast.arg) and n.arg == name))
            and self.scopes(n)[:1] == [scope]
        ]

    def full_name(self, node: ast.AST) -> str:
        """
        The dotted name with imports followed: `sp.run` is `subprocess.run` after
        `import subprocess as sp`. Empty if the name can stand for something else.
        """
        if isinstance(node, ast.Attribute):
            base = self.full_name(node.value)
            return f"{base}.{node.attr}" if base else ""
        if not isinstance(node, ast.Name):
            return ""
        targets = self.binding(node.id, node)
        if targets is None:
            return node.id
        if len(targets) == 1:
            return next(iter(targets)) or ""
        return node.id if node.id in targets and None not in targets else ""

    def has_import(self, node: ast.AST, module: str) -> bool:
        """True if `import <module>` has certainly run when `node` runs."""
        def is_import(stmt: ast.AST) -> bool:
            # `import os.path` binds os as well.
            return isinstance(stmt, ast.Import) and any(
                a.name == module if a.asname == module else not a.asname and a.name.split(".")[0] == module
                for a in stmt.names
            )

        in_function = False
        for scope in self.scopes(node):
            ancestors = {node}
            current = node
            while current is not scope:
                current = self.parents[current]
                ancestors.add(current)
            if isinstance(scope, ast.Module) and in_function:
                # A later import may be too late: the function can be called before it.
                return any(is_import(s) and s.lineno < node.lineno
                           for s in ast.walk(scope) if self.scopes(s)[:1] == [scope])
            for block in ancestors:
                for field in ("body", "orelse", "finalbody"):
                    stmts = getattr(block, field, None)
                    if not isinstance(stmts, list) or not any(s in ancestors for s in stmts):
                        continue
                    for stmt in stmts:
                        if stmt in ancestors:
                            break
                        if is_import(stmt):
                            return True
            if any(is_import(s) for s in ast.walk(scope) if self.scopes(s)[:1] == [scope]):
                return False  # imported in this scope, but on another path
            in_function = True
        return False

    def needs_import(self, node: ast.AST, module: str, guidance: str) -> bool:
        """
        True if `import <module>` has to be put in front of `node`. Raises
        CannotRewrite if the name stands for something else there.
        """
        if self.binding(module, node) not in (None, {module}):
            raise CannotRewrite(
                f"the fix needs the module '{module}', but that name stands for something else here", guidance)
        if self.has_import(node, module):
            return False
        scope = self.scopes(node)[0]
        if isinstance(scope, ast.Module) or (scope, module) in self._bindings:
            return True
        # A new import would make the name local to the whole function, so earlier uses would fail.
        # The function depends on an import somewhere else already.
        return not any(isinstance(n, ast.Name) and n.id == module for n in ast.walk(scope))


def only_assignment(ctx: Context, use: ast.Name) -> Optional[ast.Assign]:
    """The one `name = ...` that certainly gave `use` its value, in the same function."""
    scope = ctx.scopes(use)[0]
    stores = ctx.stores(scope, use.id)
    if len(stores) != 1 or any(
        isinstance(n, (ast.Global, ast.Nonlocal)) and use.id in n.names for n in ast.walk(scope)
    ):
        return None
    assignment = ctx.parents[stores[0]]
    if not isinstance(assignment, ast.Assign) or assignment.targets != stores:
        return None
    # It has to stand in front of the use, in the same block or one around it.
    node: ast.AST = use
    while node is not scope:
        parent = ctx.parents[node]
        for name in ("body", "orelse", "finalbody"):
            block = getattr(parent, name, None)
            if isinstance(block, list) and node in block and assignment in block[:block.index(node)]:
                return assignment
        node = parent
    return None


PURE_FUNCTIONS = {"str", "int", "float", "len", "repr", "round", "abs"}
PURE_METHODS = {
    "strip", "lstrip", "rstrip", "lower", "upper", "title", "format", "join", "replace", "split",
    "isoformat", "strftime",
}
READING_METHODS = PURE_METHODS | set(dir(str)) | {"get", "items", "keys", "values", "copy"}


def same_when_repeated(ctx: Context, assignment: ast.Assign) -> bool:
    """True if evaluating the assigned value again later gives the same result."""
    names = set()
    paths = {dotted_name(n) + "." for n in ast.walk(assignment.value)
             if isinstance(n, (ast.Name, ast.Attribute)) and dotted_name(n)}
    for node in ast.walk(assignment.value):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, (ast.Await, ast.Yield, ast.YieldFrom, ast.NamedExpr)):
            return False
        elif isinstance(node, ast.Call):
            func = node.func
            constant_key = bool(node.args) and isinstance(node.args[0], ast.Constant)
            if not (dotted_name(func) in PURE_FUNCTIONS or (isinstance(func, ast.Attribute) and (
                    func.attr in PURE_METHODS or (func.attr == "get" and constant_key)))):
                return False
    scope = ctx.scopes(assignment)[0]
    reads_fields = any(isinstance(n, (ast.Attribute, ast.Subscript)) for n in ast.walk(assignment.value))
    for node in ast.walk(scope):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and span(node)[0] >= span(assignment)[1]
                and node.func.attr not in READING_METHODS and dotted_name(node.func.value)
                and any(p.startswith(dotted_name(node.func.value) + ".") for p in paths)):
            return False  # items.pop() changes items[0]
        is_set = isinstance(getattr(node, "ctx", None), (ast.Store, ast.Del))
        if not is_set or span(node)[0] < span(assignment)[1]:
            continue
        if isinstance(node, ast.Name) and node.id in names:
            return False
        if isinstance(node, (ast.Attribute, ast.Subscript)) and reads_fields:
            return False
    return True


# --------------------------------------------------------------------------
# Editing
# --------------------------------------------------------------------------

class Edit(NamedTuple):
    start: Tuple[int, int]
    end: Tuple[int, int]
    text: str


def span(node: ast.expr) -> Tuple[Tuple[int, int], Tuple[int, int]]:
    return (node.lineno, node.col_offset), (node.end_lineno, node.end_col_offset)


def apply_edits(source: str, edits: List[Edit]) -> str:
    # ast columns are UTF-8 byte offsets.
    lines = [line.encode("utf-8") for line in source.split("\n")]
    for edit in sorted(edits, key=lambda e: e.start, reverse=True):
        (first, start), (last, end) = edit.start, edit.end
        merged = lines[first - 1][:start] + edit.text.encode("utf-8") + lines[last - 1][end:]
        lines[first - 1:last] = [merged]
    return b"\n".join(lines).decode("utf-8")


def indent_of(line: str) -> str:
    return line[:len(line) - len(line.lstrip())]


def starts_statement(tree: ast.AST, source: str, line: int) -> bool:
    """True if a new statement can be put in front of `line`."""
    text = source.split("\n")[line - 1]
    column = len(indent_of(text).encode("utf-8"))
    return not text.lstrip().startswith("elif") and any(
        isinstance(n, ast.stmt) and n.lineno == line and n.col_offset == column for n in ast.walk(tree))


def render(source: str, line: int, end_line: int, edits: List[Edit], before: List[str]) -> Optional[str]:
    """
    The new code for lines line..end_line, without the indentation of the first
    line. `before` is put in front. None if the result would not be valid Python.
    """
    source_lines = source.split("\n")
    indent = indent_of(source_lines[line - 1])
    patched = apply_edits(source, edits).split("\n")
    new_lines = patched[line - 1:len(patched) - (len(source_lines) - end_line)]
    if any(l.strip() and not l.startswith(indent) for l in new_lines):
        return None
    new_lines = [indent + l for l in before] + new_lines
    try:
        ast.parse("\n".join(source_lines[:line - 1] + new_lines + source_lines[end_line:]))
    except (SyntaxError, ValueError):
        return None
    return "\n".join(l[len(indent):] if l.strip() else l for l in new_lines)
