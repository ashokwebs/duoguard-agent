"""
Fixes for JavaScript and TypeScript: child_process.exec (CWE-78) and hardcoded
secrets (CWE-798).

There is no JavaScript parser here, only a scanner that separates code from
comments and texts. So only simple forms are rewritten: exec(`prog ${x}`) with
the command written in the call, and a secret that is a value of its own.
"""

import ast
import re
from typing import Dict, List, NamedTuple, Tuple

from duoguard.other_fixes import ROTATE, secret_advice, secret_kind, variable_name
from duoguard.shell_fix import command_words
from duoguard.source_edit import CannotRewrite, Hole, Part, Rewrite

EXEC = re.compile(r"(?<![\w$.])(?:([A-Za-z_$][\w$]*)\s*\.\s*)?(exec|execSync)\s*\(\s*(?=`)")
CHILD_PROCESS = r"""['"](?:node:)?child_process['"]"""
MAX_SOURCE = 1_000_000
SUMMARY = "Replaced the shell command with a program and a list of arguments, so no shell reads the values."
EXEC_ADVICE = (
    "pass the program and its arguments separately, for example execFile(\"prog\", [\"--flag\", value]), "
    "and do in JavaScript what the shell did (fs streams for redirects, one call per command). "
    "execFile() alone does not split a command line into arguments"
)


class Piece(NamedTuple):
    kind: str  # comment, string, template, regex
    start: int
    end: int
    holes: Tuple[Tuple[int, int], ...] = ()  # code inside ${...} of a template


def _refuse(reason: str) -> CannotRewrite:
    return CannotRewrite(reason, EXEC_ADVICE)


# --------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------

def scan(source: str) -> List[Piece]:
    """Everything in the file that is not plain code. Raises CannotRewrite if it is not closed."""
    if len(source) > MAX_SOURCE:
        raise _refuse("the file is too large, probably generated, so change its source instead")
    pieces: List[Piece] = []
    _scan_code(source, 0, pieces, in_template=False)
    return pieces


def _scan_code(source: str, i: int, pieces: List[Piece], in_template: bool) -> int:
    depth = 0
    last = ""  # last code before this position, to tell a regex from a division
    while i < len(source):
        char = source[i]
        if source.startswith("//", i):
            end = source.find("\n", i)
            end = len(source) if end < 0 else end
            pieces.append(Piece("comment", i, end))
        elif source.startswith("/*", i):
            end = source.find("*/", i) + 2
            if end < 2:
                raise _refuse("the file could not be read as JavaScript")
            pieces.append(Piece("comment", i, end))
        elif char in "'\"":
            end = _match_end(r"(['\"])(?:\\.|(?!\1)[^\\\n])*\1", source, i)
            pieces.append(Piece("string", i, end))
            last = "x"
        elif char == "`":
            end = _scan_template(source, i, pieces)
            last = "x"
        elif char == "/" and (not last or last[-1] in "(,=:[!&|?{};+-*%<>~^\n"
                              or re.search(r"\b(return|typeof|case|in|of|do|else|void|delete)$", last)):
            end = _match_end(r"/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/\w*", source, i)
            pieces.append(Piece("regex", i, end))
            last = "x"
        else:
            if char == "{":
                depth += 1
            elif char == "}":
                if in_template and not depth:
                    return i
                depth -= 1
            if not char.isspace():
                last = (last + char)[-12:]
            elif last and (last[-1].isalnum() or last[-1] in "_$"):
                last = last if not re.match(r"\s*[\w$]", source[i:i + 40]) else last + " "
            end = i + 1
        i = end
    if in_template:
        raise _refuse("the file could not be read as JavaScript")
    return i


def _match_end(pattern: str, source: str, i: int) -> int:
    match = re.compile(pattern, re.S).match(source, i)
    if not match:
        raise _refuse("the file could not be read as JavaScript")
    return match.end()


def _scan_template(source: str, start: int, pieces: List[Piece]) -> int:
    holes = []
    i = start + 1
    while i < len(source):
        if source[i] == "\\":
            i += 2
        elif source[i] == "`":
            pieces.append(Piece("template", start, i + 1, tuple(holes)))
            return i + 1
        elif source.startswith("${", i):
            end = _scan_code(source, i + 2, pieces, in_template=True)
            holes.append((i + 2, end))
            i = end + 1
        else:
            i += 1
    raise _refuse("the file could not be read as JavaScript")


def is_code(pieces: List[Piece], position: int) -> bool:
    """True outside comments and texts. Code inside ${...} counts as text."""
    return not any(p.start < position < p.end for p in pieces)


def _without_comments(source: str, pieces: List[Piece]) -> str:
    kept, position = [], 0
    for piece in sorted((p for p in pieces if p.kind == "comment"), key=lambda p: p.start):
        kept += [source[position:piece.start], " "]
        position = piece.end
    return "".join(kept) + source[position:]


def _line_start(source: str, line: int) -> int:
    position = 0
    for _ in range(line - 1):
        position = source.index("\n", position) + 1
    return position


# --------------------------------------------------------------------------
# exec -> execFile
# --------------------------------------------------------------------------

def _cooked(text: str) -> str:
    """The value of the literal text of a template."""
    escapes = {"n": "\n", "t": "\t", "\\": "\\", "`": "`", "$": "$", "'": "'", '"': '"', "\n": "", "{": "{"}

    def replace(match):
        if match.group(1) not in escapes:
            raise _refuse("the command uses an escape that DuoGuard does not read")
        return escapes[match.group(1)]

    return re.sub(r"\\(.)", replace, text, flags=re.S)


def _js_text(text: str) -> str:
    text = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t")
    return f'"{text}"'


def _js_word(word: List[Part], holes: Dict[str, str]) -> str:
    if all(isinstance(p, str) for p in word):
        return _js_text("".join(word))
    # A template, as before, so numbers still become text.
    return "`" + "".join(
        re.sub(r"([\\`]|\$(?=\{))", r"\\\1", p) if isinstance(p, str) else "${" + holes[p.value.id] + "}"
        for p in word
    ) + "`"


def _check_hole(expression: str, source: str) -> None:
    sources = [expression]
    if re.fullmatch(r"[A-Za-z_$][\w$]*", expression):
        sources += re.findall(rf"(?<![\w$.]){re.escape(expression)}\s*\+?=(?![=>])\s*([^;\n]*)", source)
        if any(re.search(r"""^(['"`]).*[\s|&;<>()$*?'"\\].*\1""", s) for s in sources[1:]):
            raise _refuse(f"'{expression}' can hold more than one argument or shell syntax")
    if any(re.search(r"\.join\s*\(", s) for s in sources):
        raise _refuse("an inserted value holds more than one argument")
    if any(re.search(r"quote|escape", s, re.I) for s in sources):
        raise _refuse("a value is already escaped for the shell before it reaches this call")
    if "\n" in expression or "//" in expression:
        raise _refuse("an inserted value is too complex to move into a list")


def _is_rebound(code: str, name: str, allowed: int) -> bool:
    """True if the name is also a variable, function or parameter somewhere in the file."""
    name = re.escape(name)
    declared = re.findall(rf"\b(?:function\*?|const|let|var|class)\s+{name}(?![\w$])", code)
    parameter = re.search(rf"[(,]\s*{name}\s*(?:,[^()]*)?\)\s*(?:=>|\{{)|(?<![\w$.]){name}\s*=>", code)
    return len(declared) > allowed or parameter is not None


def _function_source(code: str, owner: str, name: str) -> str:
    """How to call execFile here. `code` is the file without comments."""
    target = {"exec": "execFile", "execSync": "execFileSync"}[name]
    if owner:
        identifier = re.escape(owner)
        imported = re.search(
            rf"\b{identifier}\s*=\s*require\(\s*{CHILD_PROCESS}\s*\)(?!\s*\.)"
            rf"|\bimport\s+(?:\*\s*as\s+)?{identifier}\s+from\s+{CHILD_PROCESS}", code)
        if not imported or _is_rebound(code, owner, allowed=1):
            raise _refuse(f"'{owner}' is not certainly the child_process module")
        return f"{owner}.{target}"

    required = re.findall(rf"\{{([^{{}}]*)\}}\s*=\s*require\(\s*{CHILD_PROCESS}\s*\)", code)
    imports = re.findall(rf"\bimport\s*\{{([^{{}}]*)\}}\s*from\s*{CHILD_PROCESS}", code)
    names = {n.strip() for group in required + imports for n in group.split(",")}
    if name not in names or _is_rebound(code, name, allowed=0):
        raise _refuse(f"{name}() is not certainly the one from child_process")
    if target in names:
        return target
    if required:
        return f'require("child_process").{target}'
    return ""


def _check_other_arguments(source: str, start: int, pieces: List[Piece], code: str) -> None:
    """The options and the callback stay as they are, unless they can start a shell again."""
    depth, i = 0, start
    inside = {p.start: p.end for p in pieces}
    first = i
    arguments = []
    while i < len(source):
        if i in inside:
            i = inside[i]
            continue
        char = source[i]
        if char in ")]}" and not depth:
            arguments.append(source[first:i].strip())
            break
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and not depth:
            arguments.append(source[first:i].strip())
            first = i + 1
        i += 1
    for argument in filter(None, arguments):
        if argument.startswith("{"):
            if re.search(r"\bshell\b|\.\.\.", argument):
                raise _refuse("the options of this call may choose a shell")
        elif not re.match(r"(?:async\s*)?(?:function\b|\([^()]*\)\s*=>|[\w$]+\s*=>)", argument) and not (
            re.fullmatch(r"[\w$]+", argument) and (
                re.fullmatch(r"(?i)cb|callback|done|next", argument)
                or re.search(rf"\bfunction\s+{re.escape(argument)}\b", code))
        ):
            raise _refuse("the options of this call are set somewhere else and may choose a shell")


def rewrite_exec_call(source: str, line: int) -> Rewrite:
    """Rewrite the exec(`...`) or execSync(`...`) call that starts on `line`."""
    pieces = scan(source)
    start = _line_start(source, line)
    line_end = source.find("\n", start)
    line_end = len(source) if line_end < 0 else line_end
    calls = [m for m in EXEC.finditer(source, start) if m.start() < line_end]
    if len(calls) != 1:
        raise _refuse("there is not exactly one exec() call from child_process on this line")
    call = calls[0]
    if not is_code(pieces, call.start(2)) or not is_code(pieces, call.start()):
        raise _refuse("the call is inside another text")
    template = next((p for p in pieces if p.start == call.end() and p.kind == "template"), None)
    after = re.compile(r"\s*([,)])").match(source, template.end) if template else None
    if not after:
        raise _refuse("the command text is not written in this call")

    parts: List[Part] = []
    holes: Dict[str, str] = {}
    position = template.start + 1
    for hole_start, hole_end in template.holes:
        parts.append(_cooked(source[position:hole_start - 2]))
        expression = source[hole_start:hole_end].strip()
        _check_hole(expression, source)
        name = f"hole_{len(holes)}"
        holes[name] = expression
        parts.append(Hole(ast.Name(name, ast.Load())))
        position = hole_end + 1
    parts.append(_cooked(source[position:template.end - 1]))
    try:
        words = command_words(parts)
    except CannotRewrite as err:
        raise _refuse(err.reason)

    code = _without_comments(source, pieces)
    if after.group(1) == ",":
        _check_other_arguments(source, after.end(), pieces, code)

    arguments = ", ".join(_js_word(w, holes) for w in words[1:])
    new_arguments = f"{_js_word(words[0], holes)}, [{arguments}]"
    function = _function_source(code, call.group(1) or "", call.group(2))
    if not function:
        target = call.group(2).replace("exec", "execFile")
        raise CannotRewrite(
            f"the fix needs {target}, which this file does not import",
            f"add {target} to the import from child_process and use: {target}({new_arguments}, ...)"
            .replace(", ...)", ")" if after.group(1) == ")" else ", ...)"),
        )
    end_line = source.count("\n", 0, template.end) + 1
    text_end = source.find("\n", template.end)
    text_end = len(source) if text_end < 0 else text_end
    new_text = (source[start:call.start()] + function + "(" + new_arguments
                + source[template.end:text_end])
    notes = ["A missing program now gives an ENOENT error instead of exit code 127."]
    if holes:
        notes.append(
            "Each inserted value is now exactly one argument. A value that starts with '-' can still be "
            "read as an option by the program, so validate it.")
    notes.append("On Windows, .cmd and .bat programs such as npm need a shell and will not start this way.")
    return Rewrite(new_text.strip(), end_line, notes, SUMMARY)


# --------------------------------------------------------------------------
# Secrets
# --------------------------------------------------------------------------

def rewrite_script_secret(source: str, line: int, is_typescript: bool) -> Rewrite:
    pieces = scan(source)
    start = _line_start(source, line)
    text = source[start:].split("\n")[0]
    match = re.fullmatch(
        r"""(\s*(?:(?:export\s+)?(?:const|let|var)\s+)?([\w$.]+)\s*(?::\s*string\s*)?[=:]\s*)"""
        r"""(['"`])([^'"`\\$]+)\3(\s*[,;]?\s*)""", text)
    if not match or not is_code(pieces, start) or not is_code(pieces, start + match.start(3)):
        raise CannotRewrite("the secret is not a complete value of its own on this line", secret_advice())
    owner = match.group(2).split(".")[-1]
    default = secret_kind(match.group(4), owner)
    if not default:
        raise CannotRewrite("the secret is not a complete value of its own on this line", secret_advice())
    runs_in_node = re.search(r"\brequire\s*\(|\bmodule\.exports\b|\bprocess\.|['\"]node:", source)
    if not runs_in_node or re.search(r"\b(?:window|document)\.", source):
        raise CannotRewrite(
            "the code may run in a browser, where there are no environment variables and every value "
            "can be read by the visitor",
            secret_advice("a server or, for Node.js, from process.env"),
        )
    base = name = variable_name(owner, default)
    number = 2
    while re.search(rf"process\.env\.{name}\b", source):
        name, number = f"{base}_{number}", number + 1
    value = f"process.env.{name}" + (" as string" if is_typescript else "")
    return Rewrite(
        (match.group(1) + value + match.group(5)).strip(), line,
        [f"Set {name} before starting the program: without it the value is undefined.", ROTATE + "."],
        "The secret is now read from an environment variable, so it is not in the source code.")
