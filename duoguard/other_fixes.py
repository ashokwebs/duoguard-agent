"""
Fixes for hardcoded secrets (CWE-798) and unsafe loading of data (CWE-502), and
the advice for findings that need a person.
"""

import ast
import re
from typing import Dict, List, Optional, Set, Tuple

from duoguard.source_edit import CannotRewrite, Context, Edit, Rewrite, render, span

# --------------------------------------------------------------------------
# Hardcoded secrets
# --------------------------------------------------------------------------

ROTATE = "The old value stays in the git history, so replace it with a new one at the provider"
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
SECRET_NAME = re.compile(r"(?:api_key|secret_key|auth_token|client_secret)$", re.I)


def secret_kind(value: str, name: str) -> str:
    """The default variable name if the whole text is a secret, else ""."""
    if re.fullmatch(r"AKIA[0-9A-Z]{16}", value):
        return "AWS_ACCESS_KEY_ID"
    if re.fullmatch(r"glpat-[0-9a-zA-Z\-_]{20,}", value):
        return "GITLAB_API_TOKEN"
    if PRIVATE_KEY.match(value.strip()) and re.search(r"-----END [A-Z ]*PRIVATE KEY-----$", value.strip()):
        return "PRIVATE_KEY"
    if SECRET_NAME.search(name) and re.fullmatch(r"[A-Za-z0-9_\-]{24,}", value):
        return "APP_SECRET_KEY"
    return ""


def variable_name(name: str, default: str) -> str:
    """API_KEY for apiKey. The default if the name says too little or could be PATH, USER, ..."""
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).upper()
    says_enough = re.fullmatch(r"(?=.*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL))[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", words)
    return words if says_enough else default


def secret_advice(where: str = "the environment or a secret store") -> str:
    return f"load the value from {where} when the program runs, and keep it out of git. {ROTATE}"


def _owner_name(node: ast.Constant, ctx: Context) -> str:
    """The variable, argument or dictionary key that holds the text."""
    parent = ctx.parents.get(node)
    if isinstance(parent, ast.Assign) and len(parent.targets) == 1:
        parent = parent.targets[0]
    elif isinstance(parent, (ast.AnnAssign, ast.NamedExpr)):
        parent = parent.target
    elif isinstance(parent, ast.keyword):
        return parent.arg or ""
    elif isinstance(parent, ast.Dict) and node in parent.values:
        parent = parent.keys[parent.values.index(node)]
    elif isinstance(parent, ast.arguments):
        positional = parent.posonlyargs + parent.args
        pairs = list(zip(reversed(positional), reversed(parent.defaults)))
        pairs += list(zip(parent.kwonlyargs, parent.kw_defaults))
        return next((a.arg for a, default in pairs if default is node), "")
    else:
        return ""
    if isinstance(parent, ast.Subscript):
        parent = parent.slice
    if isinstance(parent, ast.Constant):
        return parent.value if isinstance(parent.value, str) else ""
    return getattr(parent, "id", getattr(parent, "attr", ""))


def _environment_names(secrets: List[Tuple[ast.Constant, str, str]], source: str) -> Dict[ast.Constant, str]:
    """A different variable for each different secret in the file."""
    by_value: Dict[str, str] = {}
    names: Dict[ast.Constant, str] = {}
    for node, owner, default in secrets:
        if node.value not in by_value:
            base = name = variable_name(owner, default)
            number = 2
            while name in by_value.values() or re.search(rf"environ\W+(?:get\W+)?{name}\b", source):
                name, number = f"{base}_{number}", number + 1
            by_value[node.value] = name
        names[node] = by_value[node.value]
    return names


def rewrite_python_secret(source: str, line: int) -> Rewrite:
    """Read the secrets that start on `line` from the environment."""
    tree = ast.parse(source)
    ctx = Context(tree)
    secrets = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            owner = _owner_name(node, ctx)
            if secret_kind(node.value, owner):
                secrets.append((node, owner, secret_kind(node.value, owner)))
    secrets.sort(key=lambda s: span(s[0]))
    here = [node for node, _, _ in secrets if node.lineno == line]
    if not here:
        raise CannotRewrite("the secret is not a complete text of its own on this line", secret_advice())
    for node in here:
        parent = ctx.parents[node]
        if isinstance(parent, (ast.Expr, ast.JoinedStr, ast.FormattedValue)) or (
                isinstance(parent, ast.Dict) and node in parent.keys):
            raise CannotRewrite("the secret is not used as a plain value here", secret_advice())
        if ctx.is_inside(node, ast.Compare):
            raise CannotRewrite(
                "the secret is compared with another value, and a missing environment variable could "
                "then match a missing value",
                "read the value at the start of the program, stop if it is not set, and compare with "
                f"hmac.compare_digest(). {ROTATE}",
            )

    names = _environment_names(secrets, source)
    end_line = max(node.end_lineno for node in here)
    edits = [Edit(*span(node), f'os.environ.get("{names[node]}")') for node in here]
    variables = " and ".join(dict.fromkeys(names[node] for node in here))
    notes = [f"Set {variables} before starting the program: without it the value is None.", ROTATE + "."]
    before = []
    if ctx.needs_import(here[0], "os", secret_advice()):
        before = ["import os"]
        notes.append("The import can be moved to the top of the file.")
    replacement = render(source, line, end_line, edits, before)
    if replacement is None:
        raise CannotRewrite("the secret is in a place where DuoGuard cannot edit the code", secret_advice())
    return Rewrite(replacement, end_line, notes,
                   "The secret is now read from an environment variable, so it is not in the source code.")


# --------------------------------------------------------------------------
# Loading data
# --------------------------------------------------------------------------

UNSAFE_YAML_LOADERS = {
    f"yaml.{c}{name}" for c in ("", "C") for name in ("Loader", "FullLoader", "UnsafeLoader")}
SAFE_YAML_LOADERS = {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.CBaseLoader"}


def _yaml_loader(call: ast.Call) -> Optional[ast.expr]:
    if len(call.args) > 1:
        return call.args[1]
    return next((kw.value for kw in call.keywords if kw.arg == "Loader"), None)


def is_safe_yaml_load(call: ast.Call, ctx: Context) -> bool:
    loader = _yaml_loader(call)
    return loader is not None and ctx.full_name(loader) in SAFE_YAML_LOADERS


def rewrite_load_call(source: str, line: int) -> Rewrite:
    """yaml.load() -> yaml.safe_load(). pickle has no replacement that reads the same data."""
    tree = ast.parse(source)
    ctx = Context(tree)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno == line]
    yaml_calls = [c for c in calls if ctx.full_name(c.func) == "yaml.load"]
    if not yaml_calls and any(isinstance(c.func, ast.Attribute) and c.func.attr == "load"
                              and ctx.full_name(c.func).endswith(".yaml.load") for c in calls):
        raise CannotRewrite("this yaml module is not from PyYAML", "use the safe loader of this library")
    if not yaml_calls:
        raise CannotRewrite(
            "pickle data can only be read by pickle, so changing this call alone would stop the "
            "program from reading its own data",
            "write the data with json.dumps() and read it with json.loads(), changing both places "
            "together. If it has to stay pickle, never load data from outside, and check an hmac "
            "signature before loading",
        )
    advice = "use yaml.safe_load(), and add the custom tags you need to a subclass of yaml.SafeLoader"
    if len(yaml_calls) > 1 or ctx.is_inside(yaml_calls[0], ast.JoinedStr):
        raise CannotRewrite("there is not exactly one plain yaml.load() call on this line", advice)
    call = yaml_calls[0]
    loader = _yaml_loader(call)
    if not call.args or len(call.args) > 2 or any(kw.arg != "Loader" for kw in call.keywords):
        raise CannotRewrite("the call takes arguments that DuoGuard cannot see", advice)
    if loader is not None and ctx.full_name(loader) not in UNSAFE_YAML_LOADERS:
        raise CannotRewrite("the call uses its own loader class", advice)
    if any(isinstance(n, (ast.Name, ast.Attribute)) and re.search(
            r"^(add_(multi_)?(constructor|representer)|add_(implicit|path)_resolver|YAMLObject)$",
            getattr(n, "attr", getattr(n, "id", ""))) for n in ast.walk(tree)):
        raise CannotRewrite("the file defines custom YAML tags, which safe_load() does not know", advice)
    if not isinstance(call.func, ast.Attribute):
        raise CannotRewrite("load was imported by name, so safe_load may not be available here", advice)

    stream = call.args[0]
    _, name_end = span(call.func)
    edits = [Edit((name_end[0], name_end[1] - len("load")), name_end, "safe_load")]
    if loader is not None:
        edits.append(Edit(span(stream)[1], span(loader)[1], ""))
    replacement = render(source, line, call.end_lineno, edits, [])
    if replacement is None:
        raise CannotRewrite("the call is laid out in a way DuoGuard cannot edit", advice)
    return Rewrite(
        replacement, call.end_lineno,
        ["Tags that create Python objects (!!python/...) now raise an error."],
        "yaml.safe_load() only creates plain data, so the input cannot run code.")


# --------------------------------------------------------------------------
# No automatic fix
# --------------------------------------------------------------------------

JS_PATH = (
    "resolve the path and check it before using it: const base = path.resolve(folder); "
    "const file = path.resolve(base, name); throw an error unless file.startsWith(base + path.sep)"
)
JS_SQL = (
    "write the query as one fixed text with placeholders and pass the values as a separate array. "
    "mysql and sqlite3 use ?, pg uses $1, $2"
)


def advice_only(cwe: str, suffix: str) -> CannotRewrite:
    is_script = suffix in (".js", ".ts")
    if cwe == "CWE-798":
        return CannotRewrite(f"DuoGuard does not rewrite {suffix} files", secret_advice())
    if cwe == "CWE-22" and is_script:
        return CannotRewrite("the code does not show which folder the file has to be in", JS_PATH)
    if cwe == "CWE-89" and is_script:
        return CannotRewrite("the placeholder style depends on the database library", JS_SQL)
    if cwe == "CWE-94":
        return CannotRewrite(
            "what the evaluated code may do is not known, so nothing can replace it safely",
            "use JSON.parse() for data, or a fixed table of allowed functions" if is_script else
            "use ast.literal_eval() if the input is only a number, text, list or dictionary, or a "
            "fixed dictionary of allowed functions",
        )
    if cwe == "CWE-918":
        return CannotRewrite(
            "the code does not show which hosts this request may reach",
            "compare the scheme and the host of the parsed URL with a fixed list before the request, "
            "and do not follow redirects to other hosts",
        )
    return CannotRewrite("DuoGuard has no rewrite for this kind of finding",
                         "check the input before it reaches this line")
