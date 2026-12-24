"""
Shell command rewriting for DuoGuard (CWE-78, Python).

Turns ``os.system("prog " + x)`` and ``subprocess.*("prog ...", shell=True)``
into the same call with a list of arguments and no shell. The command is read
with POSIX shell quoting rules, and every inserted value becomes (part of) one
argument, so its content can never be split or run as shell code.

A command that really needs a shell, or whose meaning cannot be worked out from
the source, is not rewritten. ``CannotRewrite`` then carries the reason and what
to do by hand.
"""

import ast
import re
from typing import List, Optional, Tuple

from duoguard.source_edit import (
    CannotRewrite, Context, Edit, Hole, Part, Rewrite, UnreadableText, assigned_values,
    dotted_name, render, span, starts_statement, text_parts,
)

Word = List[Part]

SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}

# Only exist inside a shell, or behave differently there.
SHELL_WORDS = {
    ".", ":", "!", "{", "}", "alias", "bg", "break", "builtin", "case", "cd", "command",
    "continue", "declare", "eval", "exec", "exit", "export", "fg", "for", "function",
    "getopts", "hash", "if", "jobs", "let", "local", "pushd", "popd", "read", "readonly",
    "return", "set", "shift", "source", "time", "times", "trap", "type", "typeset",
    "ulimit", "umask", "unset", "until", "wait", "while",
}

# Programs that treat an argument as code when given -c / -e / -r.
CODE_RUNNERS = re.compile(
    r"^(?:(?:ba|da|z|k|c|tc|fi|a)?sh|su|python[\d.]*|perl|ruby|node|php)$"
)
# Programs that hand their arguments to another shell.
SHELL_FORWARDERS = {"ssh", "watch", "parallel"}

# Programs that run the program named by their first argument.
PROGRAM_WRAPPERS = {"sudo", "doas", "env", "nohup", "setsid", "xargs"}

SUMMARY = "Replaced the shell command with a list of arguments, so no shell reads the values."

STATUS_DECODERS = {
    "WEXITSTATUS", "WIFEXITED", "WIFSIGNALED", "WTERMSIG", "WIFSTOPPED",
    "WSTOPSIG", "WCOREDUMP", "waitstatus_to_exitcode",
}

SHELL_FEATURES = {
    "|": ("a pipe or ||",
          "run each program with its own subprocess.run([...]) call and pass the output on with "
          "capture_output=True and input="),
    ">": ("an output redirect", "open the file in Python and pass it as stdout="),
    "<": ("an input redirect", "open the file in Python and pass it as stdin="),
    "&": ("&& or a background &",
          "use one subprocess.run([...]) call per command and check returncode between them, "
          "or subprocess.Popen([...]) for a background job"),
    ";": ("several commands separated by ;", "use one subprocess.run([...]) call per command"),
    "\n": ("several command lines", "use one subprocess.run([...]) call per command"),
    "$": ("a shell variable or $(...)",
          "read variables with os.environ, or run the inner command first and use its output"),
    "`": ("a backtick command", "run the inner command first and use its output"),
    "*": ("a file wildcard", "expand it with glob.glob() and add the results to the list"),
    "?": ("a file wildcard", "expand it with glob.glob() and add the results to the list"),
    "[": ("a file wildcard", "expand it with glob.glob() and add the results to the list"),
    "~": ("a ~ home directory", "expand it with os.path.expanduser()"),
    "(": ("a subshell", "run the commands with separate subprocess.run([...]) calls"),
    ")": ("a subshell", "run the commands with separate subprocess.run([...]) calls"),
    "{": ("a brace expansion", "write the expanded arguments out in the list"),
    "}": ("a brace expansion", "write the expanded arguments out in the list"),
    "#": ("a shell comment", "remove the comment from the command"),
}


def _mark_shlex_calls(ctx: Context) -> None:
    """Mark calls to the shell's quote() and join(), not e.g. urllib.parse.quote()."""
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Call) and len(node.args) == 1:
            name = ctx.full_name(node.func)
            node.is_shell_quote = name in ("shlex.quote", "pipes.quote")
            node.is_shell_join = name == "shlex.join"


def _is_quote_call(node: ast.AST) -> bool:
    return getattr(node, "is_shell_quote", False)


def _unclear_command(detail: str) -> CannotRewrite:
    return CannotRewrite(
        detail,
        "build the command as a list where it is created, for example "
        "[\"prog\", \"--flag\", value], and pass that list to subprocess.run() without shell=True",
    )


def _command_parts(node: ast.expr) -> List[Part]:
    try:
        return text_parts(
            node, lambda n: _joined_items(n) is not None or not _looks_like_several_words(n))
    except UnreadableText as err:
        raise _unclear_command(f"the command {err}")


# --------------------------------------------------------------------------
# Literal text and holes -> argument words, following POSIX shell quoting
# --------------------------------------------------------------------------

def _needs_shell(char: str, has_values: bool) -> CannotRewrite:
    feature, advice = SHELL_FEATURES[char]
    if has_values:
        advice += (
            ". If the shell has to stay, keep the script fixed and pass values as parameters: "
            "subprocess.run([\"sh\", \"-c\", 'prog \"$1\" | other', \"sh\", value])"
        )
    else:
        advice += (
            ". This command has no inserted values, so nothing can be injected as it is written now"
        )
    return CannotRewrite(f"the command uses {feature}, which only works in a shell", advice)


def _split_words(parts: List[Part], tree: ast.AST) -> List[Word]:
    parts = [p for p in parts if p != ""]
    if parts and isinstance(parts[0], str):
        parts[0] = parts[0].lstrip(" \t\n")
    if parts and isinstance(parts[-1], str):
        parts[-1] = parts[-1].rstrip(" \t\n")
    has_values = any(isinstance(p, Hole) for p in parts)

    words: List[Word] = []
    word: Optional[Word] = None  # None: between words. []: an empty quoted word.
    quote = ""

    for part_index, part in enumerate(parts):
        if isinstance(part, Hole):
            _check_hole(part, quote, tree)
            word = (word or []) + [part]
            continue
        i = 0
        while i < len(part):
            char = part[i]
            i += 1
            if quote == "'":
                if char == "'":
                    quote = ""
                    continue
            elif quote == '"':
                if char == '"':
                    quote = ""
                    continue
                if char in "$`":
                    raise _needs_shell(char, has_values)
                if char == "\\" and part[i:i + 1] in ("$", "`", '"', "\\", "\n"):
                    char = part[i]
                    i += 1
                    if char == "\n":
                        continue
            elif char in " \t":
                if word is not None:
                    words.append(word)
                word = None
                continue
            elif char in "'\"":
                quote = char
                word = word if word is not None else []
                continue
            elif char == "\\":
                if i >= len(part):
                    raise _unclear_command("a backslash in the command has nothing fixed after it")
                char = part[i]
                i += 1
                if char == "\n":
                    continue
            elif char == "{" and part[i:i + 1] == "}":
                word = (word or []) + ["{}"]
                i += 1
                continue
            elif char in "|&;<>()$`*?[{}\n" or (char in "~#" and word is None):
                raise _needs_shell(char, has_values)
            word = (word or []) + [char]

    if quote:
        raise _unclear_command("the quotes in the command are not closed")
    if word is not None:
        words.append(word)

    return [_merge_text(w) for w in words]


def _merge_text(word: Word) -> Word:
    merged: Word = []
    for part in word:
        if isinstance(part, str) and merged and isinstance(merged[-1], str):
            merged[-1] += part
        else:
            merged.append(part)
    return merged or [""]


def _check_hole(hole: Hole, quote: str, tree: ast.AST) -> None:
    """Refuse values that are clearly shell text rather than one argument."""
    already_quoted = CannotRewrite(
        "a value is already escaped with shlex.quote() before it reaches this call",
        "pass the original value in an argument list. Without a shell the added quotes would "
        "become part of the argument",
    )
    if _is_quote_call(hole.value):
        if quote:
            raise already_quoted
        return
    spec = ast.unparse(hole.format_spec)[2:-1] if hole.format_spec else ""
    if not quote and (
        hole.conversion in (ord("r"), ord("a"))
        or (isinstance(hole.value, ast.Call) and dotted_name(hole.value.func) == "repr")
        or not re.fullmatch(r"(?:0\d+)?(?:\.\d+)?[a-zA-Z%]?", spec)
    ):
        raise CannotRewrite(
            "a value is inserted with quotes or padding that the shell would remove",
            "pass the plain value in an argument list, without repr() or padding",
        )
    if not quote and _joined_items(hole.value) is None and _looks_like_several_words(hole.value):
        raise _unclear_command("an inserted value holds more than one argument or shell syntax")
    items = _joined_items(hole.value)
    name = hole.value if items is None else items
    if not isinstance(name, ast.Name):
        return
    for value in assigned_values(tree, name.id):
        if any(_is_quote_call(n) for n in ast.walk(value)):
            raise already_quoted
        if not quote and items is None and _looks_like_several_words(value):
            raise CannotRewrite(
                f"'{name.id}' can hold more than one argument or shell syntax",
                f"make '{name.id}' a list and add it to the argument list with "
                f"*{name.id}",
            )


def _looks_like_several_words(value: ast.expr) -> bool:
    if isinstance(value, ast.Constant):
        return isinstance(value.value, str) and (
            not value.value or bool(re.search(r"[\s|&;<>()$`*?\[~\"'\\]", value.value))
        )
    if isinstance(value, ast.JoinedStr):
        return any(_looks_like_several_words(v) for v in value.values)
    if isinstance(value, ast.BinOp):
        return _looks_like_several_words(value.left) or _looks_like_several_words(value.right)
    if isinstance(value, ast.IfExp):
        return _looks_like_several_words(value.body) or _looks_like_several_words(value.orelse)
    if (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
            and value.func.attr == "format"):
        return _looks_like_several_words(value.func.value)
    return _joined_items(value) is not None


def _joined_items(node: ast.expr) -> Optional[ast.expr]:
    """The sequence behind " ".join(items) or shlex.join(items)."""
    if not (isinstance(node, ast.Call) and len(node.args) == 1 and not node.keywords):
        return None
    if getattr(node, "is_shell_join", False):
        return node.args[0]
    if (isinstance(node.func, ast.Attribute) and node.func.attr == "join"
            and isinstance(node.func.value, ast.Constant) and node.func.value.value == " "):
        return node.args[0]
    return None


def _check_program(words: List[Word]) -> None:
    if not words:
        raise _unclear_command("the command is empty")
    program = words[0]
    names = ["".join(p for p in w if isinstance(p, str)).rsplit("/", 1)[-1] for w in words]
    has_hole = [any(isinstance(p, Hole) for p in w) for w in words]

    wraps_hole = any(
        name in PROGRAM_WRAPPERS and isinstance(words[i + 1][0], Hole)
        for i, name in enumerate(names[:-1])
    )
    if has_hole[0] or wraps_hole:
        if wraps_hole or len(program) != 1 or dotted_name(program[0].value) != "sys.executable":
            raise CannotRewrite(
                "an inserted value decides which program runs, and a list does not make that safe",
                "choose the program from a fixed set in the code, for example "
                "{\"list\": [\"ls\", \"-l\"]}[action]",
            )
        names[0] = "python"
    elif re.match(r"[A-Za-z_]\w*=", program[0]):
        raise CannotRewrite(
            "the command sets an environment variable first, which only works in a shell",
            "pass env={**os.environ, \"NAME\": value} to subprocess.run([...])",
        )
    elif program[0] in SHELL_WORDS:
        raise CannotRewrite(
            f"'{program[0]}' is a shell command, not a program",
            "use the Python equivalent, for example cwd= instead of cd, env= instead of export",
        )
    elif program[0] == "echo" and any(
        isinstance(p, str) and ("\\" in p or re.fullmatch(r"-[neE]*[eE]", p)) for w in words[1:] for p in w
    ):
        raise CannotRewrite(
            "echo handles backslashes and -e differently inside and outside a shell",
            "print the text from Python, or use printf in an argument list",
        )

    if any(has_hole):
        for index, name in enumerate(names):
            runs_code = CODE_RUNNERS.match(name) and any(
                has_hole[j] and any(re.match(r"-\w*[cer]", names[k]) for k in range(index + 1, j + 1))
                for j in range(index + 1, len(words))
            )
            if runs_code or name in SHELL_FORWARDERS:
                raise CannotRewrite(
                    f"'{name}' runs its arguments as code, so an inserted value stays "
                    "injectable even in a list",
                    "keep the code argument fixed and pass values as separate parameters, for "
                    "example [\"sh\", \"-c\", 'prog \"$1\"', \"sh\", value]. For ssh, escape the "
                    "value with shlex.quote()",
                )


# --------------------------------------------------------------------------
# Argument words -> Python source
# --------------------------------------------------------------------------

def _text_source(text: str) -> str:
    if text.isprintable() and '"' not in text and "\\" not in text:
        return f'"{text}"'
    return repr(text)


def _word_source(word: Word) -> str:
    if len(word) == 1 and isinstance(word[0], str):
        return _text_source(word[0])
    # The list passes values untouched, so an escape made for the shell must go.
    word = [
        p._replace(value=p.value.args[0], is_str=True)
        if isinstance(p, Hole) and _is_quote_call(p.value) else p
        for p in word
    ]
    if any(isinstance(p, Hole) and _joined_items(p.value) is not None for p in word):
        items = _joined_items(word[0].value) if len(word) == 1 else None
        if items is None or any(_is_quote_call(n) for n in ast.walk(items)):
            raise _unclear_command("several joined values are inserted as one piece of shell text")
        return ast.unparse(ast.Starred(items, ast.Load()))
    if len(word) == 1 and word[0].conversion == -1 and word[0].format_spec is None:
        source = ast.unparse(word[0].value)
        return source if word[0].is_str else f"str({source})"
    values = [
        ast.Constant(p) if isinstance(p, str)
        else ast.FormattedValue(p.value, p.conversion, p.format_spec)
        for p in word
    ]
    return ast.unparse(ast.JoinedStr(values))


def command_words(parts: List[Part], tree: ast.AST = ast.Module([], [])) -> List[Word]:
    """Split a command like a POSIX shell. Raises CannotRewrite if it needs a shell."""
    words = _split_words(parts, tree)
    _check_program(words)
    return words


def _argument_list(command: ast.expr, tree: ast.AST) -> Tuple[str, List[str]]:
    words = command_words(_command_parts(command), tree)
    notes = []
    notes.append("A missing program now raises FileNotFoundError instead of giving exit code 127.")
    if any(isinstance(p, Hole) for w in words for p in w):
        notes.append(
            "Each inserted value is now exactly one argument, so make it a list if it was meant to "
            "hold several."
        )
        literal = [w == ["--"] for w in words]
        if any(isinstance(w[0], Hole) and not any(literal[:i]) for i, w in enumerate(words) if i):
            notes.append(
                "A value that starts with '-' can still be read as an option by the program: "
                "validate it, or put \"--\" before it if the program supports that."
            )
    try:
        source = "[" + ", ".join(_word_source(w) for w in words) + "]"
    except ValueError:  # ast.unparse cannot nest these quotes before Python 3.12
        raise _unclear_command("an inserted value is too complex to move into a list")
    return source, notes


# --------------------------------------------------------------------------
# How the exit status is used
# --------------------------------------------------------------------------

UNUSED, TRUTH, VALUE, DECODED = range(4)


def _status_use(ctx: Context, node: ast.AST, seen: Tuple[str, ...] = ()) -> int:
    """How the os.system() result is used. A failure is 256 there but 1 in returncode."""
    parent = ctx.parents.get(node)
    if isinstance(parent, ast.Expr):
        return UNUSED
    if isinstance(parent, (ast.If, ast.While, ast.IfExp, ast.Assert)) and parent.test is node:
        return TRUTH
    if isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not):
        return TRUTH
    if isinstance(parent, ast.BoolOp):
        return max(TRUTH, _status_use(ctx, parent, seen))
    if isinstance(parent, ast.Compare):
        others = [n for n in [parent.left, *parent.comparators] if n is not node]
        if not all(isinstance(n, ast.Constant) for n in others):
            return VALUE
        if any(n.value != 0 for n in others):
            return DECODED
        return TRUTH if all(isinstance(o, (ast.Eq, ast.NotEq)) for o in parent.ops) else VALUE
    if isinstance(parent, ast.BinOp) and not isinstance(parent.op, (ast.Add, ast.BitOr)):
        return DECODED
    if isinstance(parent, ast.Call) and dotted_name(parent.func).split(".")[-1] in STATUS_DECODERS:
        return DECODED
    targets = []
    if isinstance(parent, ast.Assign):
        targets = parent.targets
    elif isinstance(parent, (ast.AnnAssign, ast.NamedExpr)):
        targets = [parent.target]
    if not targets:
        return VALUE
    worst = _status_use(ctx, parent, seen) if isinstance(parent, ast.NamedExpr) else UNUSED
    for target in targets:
        if not isinstance(target, ast.Name):
            return VALUE
        if target.id in seen:
            continue
        for use in ast.walk(ctx.scopes(node)[0]):
            if isinstance(use, ast.Name) and use.id == target.id and isinstance(use.ctx, ast.Load):
                worst = max(worst, _status_use(ctx, use, seen + (target.id,)))
    return worst


# --------------------------------------------------------------------------
# Call rewriting
# --------------------------------------------------------------------------

def _shell_keyword(call: ast.Call) -> Optional[ast.keyword]:
    for kw in call.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return kw
    return None


def is_shell_call(node: ast.AST, ctx: Context) -> bool:
    """os.system() or subprocess.*(shell=True), under any name it was imported as."""
    if not isinstance(node, ast.Call):
        return False
    name = ctx.full_name(node.func)
    if name == "os.system":
        return True
    module, _, func = name.rpartition(".")
    return module == "subprocess" and func in SUBPROCESS_FUNCS and _shell_keyword(node) is not None


def _rewrite_call(call: ast.Call, ctx: Context) -> Tuple[List[Edit], List[str]]:
    if ctx.full_name(call.func) == "os.system":
        if len(call.args) != 1 or call.keywords:
            raise _unclear_command("os.system() is not called with one plain command")
        source, notes = _argument_list(call.args[0], ctx.tree)
        edits = [Edit(*span(call.func), "subprocess.run"), Edit(*span(call.args[0]), source)]
        if not isinstance(ctx.parents.get(call), ast.Expr):
            use = _status_use(ctx, call)
            if use == DECODED:
                raise CannotRewrite(
                    "the code decodes the os.system() status (a failure is 256 there, not 1)",
                    "use subprocess.run([...]).returncode, which is already the plain exit code, "
                    "and remove the decoding",
                )
            if use == VALUE:
                notes.append(
                    "returncode is the plain exit code (1), where os.system() returned a wait "
                    "status (256)."
                )
            end = span(call)[1]
            edits.append(Edit(end, end, ".returncode"))
        return edits, notes

    names = {kw.arg for kw in call.keywords}
    if None in names or len(call.args) > 1 or any(isinstance(a, ast.Starred) for a in call.args):
        raise _unclear_command("the call takes arguments that DuoGuard cannot see")
    if "executable" in names:
        raise CannotRewrite(
            "the call picks its own shell with executable=",
            "remove executable= and shell=True and pass the command as a list, if it does not use "
            "features of that shell",
        )
    command = call.args[0] if call.args else next(
        (kw.value for kw in call.keywords if kw.arg == "args"), None)
    if command is None:
        raise _unclear_command("the call has no command")

    shell_value = _shell_keyword(call).value
    edits = [Edit(*span(shell_value), "False")]
    if isinstance(command, (ast.List, ast.Tuple)):
        if not command.elts or _looks_like_several_words(command.elts[0]):
            raise _unclear_command("the list does not start with a plain program name")
        _check_program([
            [e.value] if isinstance(e, ast.Constant) and isinstance(e.value, str) else [Hole(e)]
            for e in command.elts
        ])
        return edits, ["With shell=True the shell ignored every list item after the first. "
                       "They are now passed to the program."]
    source, notes = _argument_list(command, ctx.tree)
    return edits + [Edit(*span(command), source)], notes


def rewrite_shell_calls(source: str, line: int) -> Rewrite:
    """
    Rewrite every shell call that starts on `line` of `source`.
    Raises CannotRewrite if any of them has no safe rewrite, SyntaxError if
    `source` is not valid Python.
    """
    tree = ast.parse(source)
    ctx = Context(tree)
    _mark_shlex_calls(ctx)
    calls = [n for n in ast.walk(tree) if is_shell_call(n, ctx) and n.lineno == line]
    if not calls:
        raise _unclear_command("no os.system() or shell=True call was found on this line")
    if any(inner is not outer and inner in calls for outer in calls for inner in ast.walk(outer)):
        raise _unclear_command("one shell command is nested inside another")

    end_line = max(c.end_lineno for c in calls)
    edits: List[Edit] = []
    notes: List[str] = []
    needs_import = False
    for call in calls:
        # Inside an f-string, positions and nested quotes only work from Python 3.12 on.
        in_fstring = any(isinstance(n, ast.JoinedStr) and call in ast.walk(n) for n in ast.walk(tree))
        if in_fstring or ast.get_source_segment(source, call.func) != dotted_name(call.func):
            raise _unclear_command("the call is written in a form DuoGuard cannot edit")
        call_edits, call_notes = _rewrite_call(call, ctx)
        edits += call_edits
        notes += [n for n in call_notes if n not in notes]
        needs_import = needs_import or (
            ctx.full_name(call.func) == "os.system" and ctx.needs_import(
                call, "subprocess", "import it under another name and call run([...]) from it without shell=True"))

    before = ["import subprocess"] if needs_import else []
    if needs_import and not starts_statement(tree, source, line):
        fixed = render(source, line, end_line, edits, []) or ""
        fixed = " ".join(l.strip() for l in fixed.split("\n"))
        raise CannotRewrite(
            "the fix needs 'import subprocess', which cannot be added at this line",
            f"add 'import subprocess' at the top of the file and use: {fixed}",
        )
    replacement = render(source, line, end_line, edits, before)
    if replacement is None:
        raise _unclear_command("the call is laid out in a way DuoGuard cannot edit")
    if needs_import:
        notes.append("The import can be moved to the top of the file.")
    return Rewrite(replacement, end_line, notes, SUMMARY)
